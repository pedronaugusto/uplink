//! Where a client gets the answer to a server's 401: the caller's store of
//! secrets, such as git's credential helpers. The client asks once per
//! origin, sends the answer with every later request there, and says
//! whether it was taken, so a store can keep a good secret and drop a bad
//! one, as git's `approve` and `reject` do.

const std = @import("std");
const expect = @import("shakedown").expect;
const Io = std.Io;
const wire = @import("uplink.wire");
const auth = wire.auth;

/// A store of secrets: a field of the type that keeps them, which its
/// functions find by `@fieldParentPtr`. The client holds a pointer to it.
const Credentials = @This();

/// The secret for `query`, or null to answer nothing: the 401 is then the
/// caller's. The client copies the slices once this has returned, so they
/// point into what outlives the call: the store's own memory, or the
/// query's `buffer` for what is made for this answer.
fillFn: *const fn (io: Io, c: *Credentials, query: Query) FillError!?Secret,
/// Whether the secret filled for `query` was taken (a response that is not
/// 401) or refused. Called once per filled secret; null when the store
/// does not care. The slices are the client's copies, valid during the
/// call.
doneFn: ?*const fn (io: Io, c: *Credentials, query: Query, secret: Secret, accepted: bool) void = null,

/// What is asked for.
pub const Query = struct {
    /// The URL the 401 answered.
    url: []const u8,
    /// `https`.
    secure: bool,
    host: []const u8,
    port: u16,
    /// The realm the challenge named, when it named one.
    realm: ?[]const u8,
    /// The strongest scheme the server offered that a secret can answer:
    /// `digest` or `basic` for a password, `bearer` for a token.
    scheme: auth.Scheme,
    /// Room a store may make its answer in, the secret's slices pointing
    /// into it: the client gives 1 KiB, and wipes it once it has copied
    /// the secret. Empty when a store is told how its secret went.
    buffer: []u8 = &.{},
};

/// A secret. One the answer's field cannot carry is refused (`done`), and
/// the request fails with `CredentialsUnavailable`.
pub const Secret = union(enum) {
    /// Answered by Digest when the server offers it, else Basic. Digest
    /// writes the user as it is unless the server takes its hash: then it
    /// holds no control character.
    password: struct { user: []const u8, password: []const u8 },
    /// Answered by Bearer, which carries it as it is: not empty, with no
    /// control character, a line's end among them, and no space at either end.
    token: []const u8,
};

/// Why no secret could be had.
pub const FillError = error{
    /// The store could not be asked: a helper that failed, say.
    CredentialsUnavailable,
    Canceled,
};

/// Ask for the secret.
pub fn fill(c: *Credentials, io: Io, query: Query) FillError!?Secret {
    return c.fillFn(io, c, query);
}

/// Say whether the secret was taken.
pub fn done(c: *Credentials, io: Io, query: Query, secret: Secret, accepted: bool) void {
    if (c.doneFn) |f| f(io, c, query, secret, accepted);
}

/// Secrets from a `.netrc`'s text, which the caller reads and keeps: the
/// entry for the host that asks, or the file's `default`, answers with its
/// login and password; an entry without both answers nothing. A quoted
/// value is unescaped into the query's `buffer`, and one it has no room for
/// is `CredentialsUnavailable`.
pub const Netrc = struct {
    text: []const u8,
    /// Private: the store's functions.
    filling: Credentials = .{ .fillFn = fillNetrc },

    /// The store, reading `n`, which must outlive the client.
    pub fn credentials(n: *Netrc) *Credentials {
        return &n.filling;
    }

    fn fillNetrc(_: Io, c: *Credentials, query: Query) FillError!?Secret {
        const n: *Netrc = @alignCast(@fieldParentPtr("filling", c));
        if (query.scheme == .bearer) return null;
        const entry = wire.netrc.find(n.text, query.host, query.buffer) catch return error.CredentialsUnavailable;
        const e = entry orelse return null;
        return .{ .password = .{ .user = e.login orelse return null, .password = e.password orelse return null } };
    }
};

test "a .netrc answers for its machine, and for no other without a default" {
    var netrc: Netrc = .{ .text = "machine example.com login alice password \"pa ss\"\n" };
    const c = netrc.credentials();
    const io = std.testing.io;
    var buffer: [16]u8 = undefined;
    const asked: Query = .{ .url = "https://example.com/", .secure = true, .host = "EXAMPLE.com", .port = 443, .realm = null, .scheme = .basic, .buffer = &buffer };
    const secret = (try c.fill(io, asked)).?;
    try std.testing.expectEqualStrings("alice", secret.password.user);
    try std.testing.expectEqualStrings("pa ss", secret.password.password);
    // The quoted value is where the query said to make it.
    try std.testing.expect(@as([*]const u8, &buffer) == secret.password.password.ptr);
    var other = asked;
    other.host = "example.org";
    try expect.equal(null, try c.fill(io, other));
    var roomless = asked;
    roomless.buffer = buffer[0..2];
    try expect.failure(error.CredentialsUnavailable, c.fill(io, roomless));
}
