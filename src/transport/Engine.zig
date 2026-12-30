//! What makes a client's connections for a version of HTTP that does not go
//! over a `Connection`: HTTP/3's, over QUIC. The client knows no more of it
//! than this, so a program that does not name one compiles none.

const Io = @import("std").Io;
const aegis = @import("aegis");
const Connection = @import("Connection.zig");
const Context = @import("Context.zig");
const Diagnostics = @import("Diagnostics.zig");
const Multiplexed = @import("Multiplexed.zig");
const Networks = @import("../net/Networks.zig");
const Target = @import("../net/dial.zig").Target;

const Engine = @This();

connectFn: *const fn (kept: *Kept, ctx: *Context, io: Io, route: *const Context.Route, options: Options) Error!*Multiplexed,
endFn: *const fn (kept: *Kept, ctx: *Context, io: Io) void,

/// What an engine keeps for one client, from its first connection on: null
/// until then. It says itself what it is.
pub const Kept = aegis.BlockingGuarded(?*anyopaque);

/// Why there is no connection.
pub const Error = Connection.OpenError || error{
    /// The machine's own socket could not be had, or broke: it says nothing of
    /// the server or of the way there.
    SocketFailed,
};

/// What `connect` needs besides the route.
pub const Options = struct {
    /// Where a failure's details go.
    diagnostics: ?*Diagnostics = null,
    /// The exchange's own deadline, on the awake clock: the connection must be
    /// done by then.
    deadline: ?Io.Timestamp = null,
    /// Where the connection goes, where an HTTPS record or `Alt-Svc` names a place
    /// of its own; null for the route's host and port. The certificate is asked
    /// for the route's host all the same.
    to: ?Target = null,
    /// The ECH configs the origin's HTTPS record publishes, to hide its name with;
    /// null for a client that uses none, or a record without.
    ech: ?[]const u8 = null,
    /// Addresses it does not go to, whatever has them: `ConnectionFailed` where
    /// there is no other.
    passes_over: Networks = .none,
};

/// A connection to `route`, its handshake done, with no exchange on it yet:
/// within the client's timeouts and `options.deadline`. What fails is told as
/// `Connection.open` tells it, but for `SocketFailed`.
pub fn connect(engine: *const Engine, kept: *Kept, ctx: *Context, io: Io, route: *const Context.Route, options: Options) Error!*Multiplexed {
    return engine.connectFn(kept, ctx, io, route, options);
}

/// The client ends: every connection was closed, and what is kept goes.
pub fn end(engine: *const Engine, kept: *Kept, ctx: *Context, io: Io) void {
    engine.endFn(kept, ctx, io);
}
