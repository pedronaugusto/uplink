//! What makes a client's connections for a version of HTTP that does not go
//! over a `Connection`: HTTP/3's, over QUIC. The client knows no more of it
//! than this, so a program that does not name one compiles none.

const Io = @import("std").Io;
const aegis = @import("aegis");
const Connection = @import("Connection.zig");
const Context = @import("Context.zig");
const Multiplexed = @import("Multiplexed.zig");

const Engine = @This();

connectFn: *const fn (kept: *Kept, ctx: *Context, io: Io, route: *const Context.Route, options: Connection.OpenOptions) Connection.OpenError!*Multiplexed,
endFn: *const fn (kept: *Kept, ctx: *Context, io: Io) void,

/// What an engine keeps for one client, from its first connection on: null
/// until then. It says itself what it is.
pub const Kept = aegis.BlockingGuarded(?*anyopaque);

/// A connection to `route`, its handshake done, with no exchange on it yet:
/// within the client's timeouts and `options.deadline`. What fails is told as
/// `Connection.open` tells it.
pub fn connect(engine: *const Engine, kept: *Kept, ctx: *Context, io: Io, route: *const Context.Route, options: Connection.OpenOptions) Connection.OpenError!*Multiplexed {
    return engine.connectFn(kept, ctx, io, route, options);
}

/// The client ends: every connection was closed, and what is kept goes.
pub fn end(engine: *const Engine, kept: *Kept, ctx: *Context, io: Io) void {
    engine.endFn(kept, ctx, io);
}
