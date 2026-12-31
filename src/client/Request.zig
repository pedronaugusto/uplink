//! A request: a value that owns nothing. Everything it points at must live
//! until the request's response has been returned, or, for a body the
//! caller writes, until `Outgoing.finish` returns.

const std = @import("std");
const Io = std.Io;
const wire = @import("uplink.wire");
const Method = wire.Method;
const Diagnostics = @import("../transport/Diagnostics.zig");
const policy = @import("policy.zig");

method: Method = .get,
/// An `http` or `https` URL. A space, a control character or a user and
/// password in it are refused.
url: []const u8,
/// Sent after uplink's own fields, in their order and case. `Host`,
/// `Content-Length` and `Transfer-Encoding` are uplink's to write and are
/// refused here. Every name and value is checked before a byte is sent.
/// An `Authorization` or `Cookie` given here is the caller's: the client
/// adds none of its own, and drops these, with `Proxy-Authorization`, when
/// a redirect leaves the origin.
headers: []const std.http.Header = &.{},
/// The names of fields of `headers`, beside the credentials above, whose values
/// are secret: over HTTP/2 and HTTP/3 they are in no table, here or at anyone who
/// passes them on (RFC 7541 §7.1, RFC 9204 §7.1).
never_index: []const []const u8 = &.{},
body: Body = .none,
/// Sent after the body, a checksum of it for one. HTTP/1.1 sends the body in
/// chunks then, its length unsaid; one with no body takes none (`InvalidBody`).
trailers: Trailers = .none,
/// The whole request — waiting for a connection, connecting, every
/// redirect and retry, the response's head — must be done by then, and
/// each read of its body too. It ends a read or a wait and nothing else, but
/// a write it comes in the middle of may have sent part of a message: that
/// ends the connection, over HTTP/2 for the requests that share it too,
/// which hear `ConnectionFailed`. Those that may be sent again are.
timeout: Io.Timeout = .none,
/// The client's redirect policy, for this request.
redirects: ?policy.Redirects = null,
/// The client's retry policy, for this request.
retries: ?policy.Retries = null,
/// Sending this request twice does what sending it once does, whatever its
/// method says: a `POST` with a key its server knows it by, or one that only
/// reads (RFC 9110 §9.2.2). It may then go again as an idempotent method's
/// may, the rest of the conditions kept. False: as the method says.
idempotent: bool = false,
/// Send this request in the first packets to a server that was reached before,
/// ahead of the handshake and a round trip sooner (0-RTT, RFC 8470), where it opens
/// an HTTP/3 connection to one that takes such requests. Whoever sees those packets
/// can send them again, to any server that would take them and as often as they
/// like, and who has the server's ticket keys later can read them: for what does no
/// harm however often it is done, a page to be read, whatever the method, and never
/// for what is secret for long. The answer is as safe as any other's.
///
/// What may be done again by anybody may be by this client: it is `idempotent` too.
/// What the server did not take goes once more after the handshake, whatever
/// `retries` says. A body goes ahead where it is bytes or a source of 16 KiB at most,
/// which is read whole before the connection is made: one that is slow holds up its own
/// request. With a longer one, with trailers or `expect_continue`, the request waits as
/// others do, and so does one whose client resumes nothing
/// (`tls.ClientOptions.resumption`). It is said of the origin of `url`: past a redirect
/// to another the request waits too.
///
/// A server takes such a request on the word of an earlier connection, which has to
/// have been opened by one that said so too.
early: bool = false,
/// Send the head with `Expect: 100-continue` and wait, up to the client's
/// `expect_continue_timeout`, for the server's go-ahead before the body,
/// so a refusal costs no upload. Only with a body.
expect_continue: bool = false,
/// Credentials sent from the first attempt, for this origin only: no
/// challenge needed, none answered.
auth: ?Auth = null,
/// How soon the answer is wanted beside the others on its connection, and
/// whether it is of use in parts (RFC 9218): sent as `Priority`, unless
/// `headers` names one. A server orders its answers by it, or does not; one that
/// does may let this one wait for the others, and `Timeouts.activity` counts
/// meanwhile. Null says nothing.
priority: ?wire.Priority = null,
/// Told of each 1xx answer that comes before the response, but for the
/// `100 Continue` that `expect_continue` waits for.
interim: ?*Interim = null,
/// Where a failure's details go.
diagnostics: ?*Diagnostics = null,
/// An extended `CONNECT` (RFC 8441, RFC 9220): with method `CONNECT`, the
/// protocol the request's stream is to carry, `websocket` for one, over
/// HTTP/2 or HTTP/3 to a server whose settings allow it. After a 2xx,
/// `Response.upgrade` hands the stream over. A connection that speaks
/// HTTP/1.1, or a server that does not allow it, is
/// `ExtendedConnectUnsupported`, with nothing sent.
protocol: ?[]const u8 = null,

/// What follows the head.
pub const Body = union(enum) {
    /// Nothing. `POST`, `PUT` and `PATCH` say `Content-Length: 0`.
    none,
    /// These bytes, with their length; sent again for a redirect or retry
    /// that needs the body.
    bytes: []const u8,
    /// What `reader` gives: `length` bytes with that `Content-Length`, or
    /// to its end in chunks, each piece as `reader` gives it. Read once: a
    /// redirect or retry that would send it again fails with `BodyNotReplayable`.
    reader: struct { reader: *Io.Reader, length: ?u64 = null },
    /// What a source gives each time it is opened: read from its start again
    /// for a redirect, a retry or a challenge. `FileBody` is a file's.
    source: *Source,
    /// `Client.begin` only: the caller writes it through `Outgoing.writer`,
    /// `length` bytes exactly, or in chunks.
    streamed: struct {
        length: ?u64 = null,
        /// One task writes it while another reads the response, over any version
        /// (`Outgoing.receive`): an answer that comes before the body's end is heard, one
        /// made of the body as it goes too. A wait of either for the server ends when both
        /// ways were silent for `Timeouts.activity`, and not when its own was. The
        /// request's hooks for what is received are called on the task that receives, and
        /// what is observed as sent is so once that begins.
        both_ways: bool = false,
    },

    /// Whether it can be sent more than once.
    pub fn replayable(b: Body) bool {
        return switch (b) {
            .none, .bytes, .source => true,
            .reader, .streamed => false,
        };
    }
};

/// A body that can be read from its start again. A field of the type that has
/// it, which the two functions find by `@fieldParentPtr`; it serves one
/// request at a time.
pub const Source = struct {
    /// The body from its start, valid until `closeFn`. Called for each time
    /// the request is written, before its head is, or before its connection is made
    /// where it may go `early`.
    openFn: *const fn (source: *Source, io: Io) OpenError!*Io.Reader,
    /// The reader `openFn` gave is done with, read to its end or not.
    closeFn: *const fn (source: *Source, io: Io) void,
    /// Its bytes, sent as `Content-Length`; null sends it in chunks.
    length: ?u64,

    pub const OpenError = error{ BodyReadFailed, OutOfMemory, Canceled };
};

/// What follows the body. A field that is needed before it, as `Host`,
/// `Content-Length`, `Content-Type` and the caller's credentials are, is
/// refused in it (`wire.fields.mayTrail`).
pub const Trailers = union(enum) {
    none,
    /// These, which a `Trailer` field announces. The values are read when the
    /// body has gone, so what reads the body may fill them in as it goes.
    fields: []const std.http.Header,
    /// Asked for them when the body has gone, for ones not known by name
    /// before; none are announced.
    after: *After,

    /// A field of the type that knows the trailers, which `fieldsFn` finds by
    /// `@fieldParentPtr`.
    pub const After = struct {
        /// The fields to send, valid until the request's response. Called for
        /// each time the body is sent.
        fieldsFn: *const fn (after: *After, io: Io) []const std.http.Header,
        /// What `Request.never_index` is for the head, which the call may set.
        never_index: []const []const u8 = &.{},
    };
};

/// What hears a request's 1xx answers: a `103 Early Hints`, for one. A field
/// of the type that acts on them, which `headFn` finds by `@fieldParentPtr`.
pub const Interim = struct {
    /// Called on the task that sends the request, while it waits for the
    /// response: what came while the body was sent is told of after it.
    /// `headers` are valid until the call returns.
    headFn: *const fn (interim: *Interim, io: Io, status: std.http.Status, headers: *const wire.fields.Headers) void,
};

/// Credentials sent with the request from the start.
pub const Auth = union(enum) {
    basic: struct { user: []const u8, password: []const u8 },
    /// A token, sent as `Bearer`.
    bearer: []const u8,
};
