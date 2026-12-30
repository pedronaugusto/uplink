//! What a client does with a response or failure that is not the end of a
//! request: which redirects it follows, and which failures and statuses it
//! tries again, how often and how long apart.

const std = @import("std");
const wire = @import("uplink.wire");
const aegis = @import("aegis");
const Io = std.Io;
const span = @import("../span.zig");
const url_mod = wire.url;

/// Which redirects are followed.
pub const Redirects = union(enum) {
    /// None: a 3xx is the caller's.
    none,
    /// Up to `max` in a row, as the policy allows.
    follow: Follow,

    pub const Follow = struct {
        /// More than this many in a row fails with `TooManyRedirects`.
        max: u8 = 10,
        /// Only to the request's own origin; a 3xx elsewhere is returned,
        /// whatever else would have refused it: past `max`, to an `http` URL
        /// or to one of another scheme.
        same_origin_only: bool = false,
        /// Follow an `https` URL to an `http` one, which sends the request
        /// in the clear. Off by default: `InsecureRedirect`.
        allow_downgrade: bool = false,
    };

    /// The default: follow up to ten, never from `https` to `http`.
    pub const default: Redirects = .{ .follow = .{} };
};

/// Errors a redirect raises.
pub const RedirectError = error{ TooManyRedirects, InsecureRedirect };

/// Whether a redirect from `from` to `to` is followed, `hops` having been
/// followed already: an error ends the request, and false hands the 3xx to
/// the caller. The origin comes first: what is not followed for it breaks no
/// other rule.
pub fn mayFollow(follow: Redirects.Follow, from: url_mod.Url, to: url_mod.Url, hops: u8) RedirectError!bool {
    if (follow.same_origin_only and !url_mod.sameOrigin(from, to)) return false;
    if (hops >= follow.max) return error.TooManyRedirects;
    if (from.secure and !to.secure and !follow.allow_downgrade) return error.InsecureRedirect;
    return true;
}

/// What follows a redirect status (RFC 9110 §15.4): the method to use
/// and whether the body goes with it. 301 and 302 turn a POST into a GET
/// without a body, as every client does; 303 turns anything but HEAD into
/// a GET; 307 and 308 keep the method and the body.
pub const Hop = struct { method: wire.Method, keep_body: bool };

/// How a redirect of `status` changes a request of `method`, or null when
/// the status is not a redirect that is followed.
pub fn hop(status: u10, method: wire.Method) ?Hop {
    return switch (status) {
        301, 302 => if (method.eql(.post)) .{ .method = .get, .keep_body = false } else .{ .method = method, .keep_body = true },
        303 => if (method.eql(.head)) .{ .method = .head, .keep_body = false } else .{ .method = .get, .keep_body = false },
        307, 308 => .{ .method = method, .keep_body = true },
        else => null,
    };
}

/// Which failures and statuses are tried again, and how long apart.
pub const Retries = struct {
    /// Attempts in all, the first included. With 1 and `connection` a request
    /// still goes once more when a kept connection fails under it.
    max_attempts: u8 = 3,
    /// Try again when the connection failed before any byte of a response
    /// arrived, and the request can be sent again: nothing of it went out,
    /// or it is idempotent, by its method or as `Request.idempotent` says, and
    /// its body can be sent twice. One that a kept connection fails under goes
    /// once more on another at once, not counted among the attempts.
    ///
    /// A request an HTTP/2 server says it did not process, by a reset with
    /// REFUSED_STREAM or by a GOAWAY, goes again whatever this says: the
    /// server acted on nothing in it, so what may be used once was not used.
    connection: bool = true,
    /// Try again on these statuses, waiting what `Retry-After` asks when it
    /// asks no more than `max_wait`. Only for a request whose body can be
    /// sent again, and that is idempotent, by its method or as
    /// `Request.idempotent` says, or whose status says the server did not act
    /// on it (429, 503). `transient` is the usual list.
    statuses: []const std.http.Status = &.{},
    /// The first wait; each later one may be twice the last, up to `cap`.
    /// The wait is a random time up to that ("full jitter"), so many
    /// clients failing at once do not come back at once.
    base: Io.Duration = .fromMilliseconds(100),
    cap: Io.Duration = .fromSeconds(10),
    /// The longest `Retry-After` honoured; a server asking for longer gets
    /// its response handed back instead.
    max_wait: Io.Duration = .fromSeconds(60),

    /// Nothing the server may have seen is sent again: for a caller who signs
    /// each request for one use, and sends the next itself. `.{ .max_attempts
    /// = 1 }` keeps the one resend of a kept connection that failed.
    pub const none: Retries = .{ .max_attempts = 1, .connection = false };
    /// 429, 502, 503 and 504.
    pub const transient: []const std.http.Status = &.{ .too_many_requests, .bad_gateway, .service_unavailable, .gateway_timeout };

    /// Whether `status` is one to try again.
    pub fn retriesStatus(r: Retries, status: std.http.Status) bool {
        for (r.statuses) |s| if (s == status) return true;
        return false;
    }

    /// The wait before attempt `next` (2 for the first retry): a random
    /// time up to `base` doubled each attempt, at most `cap`. `random` is
    /// a fresh random number.
    pub fn backoff(r: Retries, next: u8, random: u64) Io.Duration {
        aegis.assert.invariant(next >= 2, "next >= 2");
        const shift: u6 = @intCast(@min(next - 2, 40));
        const longest: Wait = .fromIoDurationClamped(r.cap, .exact);
        // Past what a Wait holds is past any cap.
        const grown = Wait.fromIoDurationClamped(r.base, .exact).mul(@as(u64, 1) << shift) catch longest;
        const ceiling = if (grown.compare(longest) == .gt) longest else grown;
        // A wait of up to every Wait is any random one.
        const choices = ceiling.add(.fromRaw(1)) catch return Wait.fromRaw(random).toIoDuration();
        const drawn = aegis.int.Checked(u64).init(random).rem(choices.raw()) catch aegis.assert.never("`choices` is the ceiling and one, never zero");
        return Wait.fromRaw(drawn.raw()).toIoDuration();
    }

    /// A wait as it is doubled and drawn: every clamped span, in nanoseconds.
    const Wait = aegis.units.Duration(.nanosecond, u64);
};

/// How long a `Retry-After` value asks to wait: seconds, or an HTTP date
/// against `now` on the calendar clock. Null when the value is neither. A
/// count past 4,294,967,295 seconds, 136 years, is held to that.
pub fn retryAfter(value: []const u8, now: wire.Second) ?Io.Duration {
    const text = std.mem.trim(u8, value, " \t");
    if (delaySeconds(text)) |n| return aegis.units.Duration(.second, u32).fromRaw(n).toIoDuration();
    const at = span.httpDate(text, now) orelse return null;
    // A date already past asks for no wait.
    return now.saturatingDurationTo(at).convertClamped(.nanosecond, u64, .exact).toIoDuration();
}

/// `delay-seconds` (RFC 9110 §10.2.3): digits alone, a sum past the largest
/// value held to it. Null for anything else.
fn delaySeconds(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    var n: u32 = 0;
    for (text) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n *| 10 +| (c - '0');
    }
    return n;
}

/// Whether a status says the server did not act on the request, so even one
/// that is not idempotent may be sent again.
pub fn notActedOn(status: std.http.Status) bool {
    return status == .too_early or status == .too_many_requests or status == .service_unavailable;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "redirects change the method as RFC 9110 and every browser do" {
    try testing.expect(hop(301, .post).?.method.eql(.get));
    try testing.expect(!hop(302, .post).?.keep_body);
    try testing.expect(hop(302, .put).?.method.eql(.put));
    try testing.expect(hop(303, .put).?.method.eql(.get));
    try testing.expect(hop(303, .head).?.method.eql(.head));
    try testing.expect(hop(307, .post).?.keep_body);
    try testing.expect(hop(308, .post).?.method.eql(.post));
    try expect.equal(null, hop(304, .get));
    try expect.equal(null, hop(300, .get));
}

test "a redirect is refused past its count, from https to http, and off its origin when asked" {
    const a = try url_mod.parse("https://a.test/");
    const plain = try url_mod.parse("http://a.test/");
    const other = try url_mod.parse("https://b.test/");
    try testing.expect(try mayFollow(.{}, a, other, 9));
    try expect.failure(error.TooManyRedirects, mayFollow(.{}, a, other, 10));
    try expect.failure(error.InsecureRedirect, mayFollow(.{}, a, plain, 0));
    try testing.expect(try mayFollow(.{ .allow_downgrade = true }, a, plain, 0));
    try testing.expect(try mayFollow(.{}, plain, a, 0));
    for ([_]url_mod.Url{ other, plain }) |to| for ([_]u8{ 0, 10 }) |hops| try testing.expect(!try mayFollow(.{ .same_origin_only = true }, a, to, hops));
    try expect.failure(error.TooManyRedirects, mayFollow(.{ .same_origin_only = true }, a, a, 10));
    try expect.failure(error.TooManyRedirects, mayFollow(.{ .max = 0 }, a, a, 0));
}

test "backoff grows from its base to its cap, at random below each" {
    const r: Retries = .{ .base = .fromMilliseconds(100), .cap = .fromSeconds(1) };
    try expect.equal(Io.Duration.fromMilliseconds(100), r.backoff(2, 100 * std.time.ns_per_ms));
    try expect.equal(Io.Duration.zero, r.backoff(2, 100 * std.time.ns_per_ms + 1));
    for (2..60) |n| {
        const d = r.backoff(@intCast(n), 0xdead_beef_cafe);
        try testing.expect(!span.shorter(.fromSeconds(1), d));
    }
    try expect.equal(Io.Duration.zero, (Retries{ .base = .zero }).backoff(3, 7));
    try expect.equal(Io.Duration.zero, (Retries{ .base = .fromSeconds(-1) }).backoff(3, 7));
    // A cap at the longest span: no overflow past it.
    const unbounded: Retries = .{ .base = .fromNanoseconds(std.math.maxInt(u64) / 2 + 1), .cap = .max };
    try expect.equal(Io.Duration.fromNanoseconds(12345), unbounded.backoff(2, 12345));
    try expect.equal(Io.Duration.fromNanoseconds(12345), unbounded.backoff(40, 12345));
    try testing.expect(r.retriesStatus(.ok) == false);
    try testing.expect((Retries{ .statuses = Retries.transient }).retriesStatus(.service_unavailable));
}

test "Retry-After is read as seconds or as a date" {
    try expect.equal(Io.Duration.fromSeconds(120), retryAfter(" 120 ", .fromRaw(0)).?);
    try expect.equal(Io.Duration.fromSeconds(37), retryAfter("Sun, 06 Nov 1994 08:49:37 GMT", .fromRaw(784111740)).?);
    try expect.equal(Io.Duration.zero, retryAfter("Sun, 06 Nov 1994 08:49:37 GMT", .fromRaw(784111800)).?);
    try expect.equal(null, retryAfter("soon", .fromRaw(0)));
    try expect.equal(null, retryAfter("-1", .fromRaw(0)));
    // Digits alone, and no count too long to be one.
    for ([_][]const u8{ "", "+5", "1_0", "0x5", "5 5", "1.5" }) |none| {
        errdefer std.debug.print("{s}\n", .{none});
        try expect.equal(null, retryAfter(none, .fromRaw(0)));
    }
    try expect.equal(Io.Duration.fromSeconds(5), retryAfter("0000000000005", .fromRaw(0)).?);
    const most: Io.Duration = .fromSeconds(std.math.maxInt(u32));
    for ([_][]const u8{ "4294967295", "4294967296", "42949672950", "99999999999", "99999999999999999999999999" }) |long| {
        errdefer std.debug.print("{s}\n", .{long});
        try expect.equal(most, retryAfter(long, .fromRaw(0)).?);
    }
    try testing.expect(span.shorter((Retries{}).max_wait, retryAfter("99999999999", .fromRaw(0)).?));
}
