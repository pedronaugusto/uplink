//! What a client does for a request, step by step, with how long each step
//! took, told as it happens, in one callback. An observer is called on the task
//! sending the request, and for an HTTP/3 connection made beside requests on a
//! task of the client's own; it must be quick, and may be called from several
//! tasks at once, by a client that makes such connections or is shared. Every
//! slice in an event is valid only during the call.
//!
//! Nothing is measured unless a client has an observer, so one that has
//! none pays for no clock reads.

const std = @import("std");
const expect = @import("shakedown").expect;
const Io = std.Io;

/// A field of the type that observes, which `eventFn` finds by
/// `@fieldParentPtr`; a client holds a pointer to it.
const Observer = @This();

eventFn: *const fn (o: *Observer, event: Event) void,

/// Tell the observer `event`.
pub fn emit(o: *Observer, event: Event) void {
    o.eventFn(o, event);
}

/// One step.
pub const Event = union(enum) {
    /// A kept connection was taken for the request.
    reused: struct { host: []const u8, port: u16 },
    /// A new connection was made: the name looked up and the address
    /// connected to, the proxy's when there is one.
    connected: struct {
        host: []const u8,
        port: u16,
        /// The address connected to; null for a Unix socket.
        peer: ?Io.net.IpAddress,
        /// The name's lookup; zero for an address.
        lookup: Io.Duration,
        /// The lookup and the connection together.
        took: Io.Duration,
    },
    /// A tunnel through the proxy was opened: `CONNECT` or SOCKS.
    tunnel: struct { took: Io.Duration },
    /// A TLS handshake finished, with the proxy or with the server:
    /// `resumed` from a ticket, `ech` with the server's name hidden.
    tls: struct { host: []const u8, proxy: bool, took: Io.Duration, resumed: bool = false, ech: bool = false },
    /// An HTTP/3 connection made beside the requests came to nothing, and they go
    /// over TCP: `error_name` says why.
    http3_failed: struct { host: []const u8, port: u16, error_name: []const u8 },
    /// The request's head and body were written.
    sent: struct { method: []const u8, url: []const u8 },
    /// The response's head arrived, `wait` after the request was written.
    head: struct { status: u16, wait: Io.Duration },
    /// A challenge is being answered and the request sent again: 401 from
    /// the server, 407 from the proxy.
    challenged: struct { status: u16 },
    /// A redirect is being followed to `url`.
    redirect: struct { status: u16, url: []const u8 },
    /// The request is being sent again after `delay`, attempt `attempt`
    /// (2 for the first retry): for a failed connection, `error_name` says
    /// why; for a status, `status` says which.
    retry: struct { attempt: u8, delay: Io.Duration, status: ?u16, error_name: ?[]const u8 },
    /// What the cache gave for `url`: `hit`, `stale`, `revalidated`,
    /// `synthesized`, or `miss` when it was the network's to answer, as
    /// `Response.cache` names it. Told once for each response, when it has come,
    /// a redirect or a status that is tried again too, and once, a `miss`, for a
    /// request that ends without one. Not told of a request the cache has no
    /// part in.
    cache: struct { url: []const u8, status: []const u8 },
    /// The cache's store refused a call, by name; the request went on
    /// without it.
    cache_failed: struct { error_name: []const u8 },
};

test "an observer is handed each event" {
    const Count = struct {
        n: u32 = 0,
        observing: Observer = .{ .eventFn = on },
        const Self = @This();
        fn on(o: *Observer, event: Event) void {
            const self: *Self = @alignCast(@fieldParentPtr("observing", o));
            switch (event) {
                .head => |h| if (h.status == 200) {
                    self.n += 1;
                },
                else => {},
            }
        }
    };
    var count: Count = .{};
    const o = &count.observing;
    o.emit(.{ .head = .{ .status = 200, .wait = .zero } });
    o.emit(.{ .tunnel = .{ .took = .zero } });
    try expect.equal(@as(u32, 1), count.n);
}
