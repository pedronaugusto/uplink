//! What a caller may set of an HTTP/2 connection (RFC 9113), at both ends.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;

/// The most streams a connection carries at once, whatever is asked: the
/// protocol state looks through them, and remembers 256 resets.
pub const most_streams = 250;

pub const Bytes = aegis.units.Bytes(u32);

/// A question whether the other end is there, asked of one that says nothing.
pub const Ping = struct {
    /// After how long without a byte it is asked. Servers may end a connection
    /// that is asked often: gRPC's take one in five minutes by default.
    after: Io.Duration = .fromSeconds(30),
    /// How long it has to say anything; then the connection is over, so at the
    /// latest `after` and `timeout` together since its last byte.
    timeout: Io.Duration = .fromSeconds(15),
};

/// A client's connections.
pub const Client = struct {
    /// What a server may send of one response before it is read, from 65,535
    /// bytes to 2^31-1.
    window: Bytes = .literal("1MiB"),
    /// What a server may have on its way in all the responses of a connection,
    /// from 65,535 bytes to 2^31-1.
    ///
    /// Over HTTP/2 a response that lies unread stops its own body and no other, so
    /// what a connection may keep of them is `streams` times `window`: 128 MiB as set
    /// here. HTTP/3's own rules count what is unread against the connection: once that
    /// much waits, no body on it goes on until a response is read, or ended
    /// (`Response.deinit`). A program that leaves responses open while it reads
    /// another has room here for a `window` of each.
    connection_window: Bytes = .literal("16MiB"),
    /// The most requests one connection carries at once, 1 to 250, and no more
    /// than its server allows; past it another is opened.
    streams: u32 = 128,
    /// Ask a silent server whether it is there: while a request waits for it,
    /// and before a request goes on a connection that has been silent that
    /// long. A request on one that is over fails with `ConnectionFailed`, or
    /// goes again as `Options.retries` has it. Null asks nothing: a
    /// connection whose other end is gone without a word is then found out by
    /// the timeouts alone. Over HTTP/3 a server is asked after for as long as the
    /// connection is kept, and null is 15 seconds for each of the two.
    ping: ?Ping = null,

    pub fn check(c: Client) void {
        checkWindow(c.window);
        checkWindow(c.connection_window);
        aegis.assert.invariant(c.streams >= 1 and c.streams <= most_streams, "a connection carries 1 to 250 streams");
    }
};

/// A server's connections.
pub const Server = struct {
    /// What a client may send of one request's body before the handler reads
    /// it, from 65,535 bytes to 2^31-1.
    window: Bytes = .literal("256KiB"),
    /// What a client may send of all the requests of a connection before their handlers
    /// read it, from 65,535 bytes to 2^31-1: what one connection may have the server
    /// keep of bodies. Once that much waits unread, no body on the connection goes on
    /// until a handler reads its own, or ends; requests without one are answered still.
    connection_window: Bytes = .literal("16MiB"),
    /// The most requests of one connection answered at once, 1 to 250; one
    /// past it is refused, and may be sent again.
    streams: u32 = 100,
    /// Ask a silent client whether it is there while a request of its is
    /// open, a WebSocket's among them; one that says nothing has its
    /// connection closed, which is the observer's `timed_out` as `activity`.
    /// Null asks nothing, but over HTTP/3, where it is 15 seconds for each of the
    /// two.
    ping: ?Ping = null,

    pub fn check(s: Server) void {
        checkWindow(s.window);
        checkWindow(s.connection_window);
        aegis.assert.invariant(s.streams >= 1 and s.streams <= most_streams, "a connection carries 1 to 250 streams");
    }
};

/// A window is no smaller than the protocol's own, which the other end may
/// fill before it has read the settings.
fn checkWindow(window: Bytes) void {
    aegis.assert.invariant(window.compare(.fromRaw(65_535)) != .lt and window.compare(.fromRaw(std.math.maxInt(u31))) != .gt, "a window is 65,535 to 2^31-1 bytes");
}
