//! One connection and what it is made of: the proxy, the layers, the
//! deadlines, the buffers and the bodies read from it.

/// One connection: a socket and the layers on it.
pub const Connection = @import("transport/Connection.zig");
/// What every connection a client makes shares.
pub const Context = @import("transport/Context.zig");
/// A proxy, read from settings or the environment.
pub const Proxy = @import("transport/Proxy.zig");
/// How a client answers its proxy.
pub const ProxyAuth = @import("transport/ProxyAuth.zig");
/// The I/O buffers connections and exchanges borrow.
pub const BufferPool = @import("transport/BufferPool.zig");
/// Datagrams beside a stream, where its connection has them.
pub const Datagrams = @import("transport/Datagrams.zig");
/// An exchange whose two messages go at the same time.
pub const Duplex = @import("transport/Duplex.zig");
/// The awake clock as a checked number.
pub const awake = @import("transport/awake.zig");
/// Why an exchange failed, in detail.
pub const Diagnostics = @import("transport/Diagnostics.zig");
/// Every step of a request, with its timing, as it happens.
pub const Observer = @import("transport/Observer.zig");
/// A message body as its framing delimits it.
pub const Body = @import("transport/Body.zig");
/// A message head gathered into a pooled buffer.
pub const Head = @import("transport/Head.zig");
/// A request's stream on a connection that carries several at once.
pub const Stream = @import("transport/Stream.zig");
/// A connection that carries several requests at once.
pub const Multiplexed = @import("transport/Multiplexed.zig");
/// What a caller may set of a connection that several requests share.
pub const http2 = @import("transport/http2.zig");
/// What makes connections for a version that goes over no `Connection`.
pub const Engine = @import("transport/Engine.zig");
/// One HTTP/2 connection, its requests multiplexed over it.
pub const H2 = @import("transport/H2.zig");
/// The frames an HTTP/2 connection has for its socket, both ends'.
pub const Outbox = @import("transport/Outbox.zig");
pub const Ring = @import("transport/Ring.zig");

test {
    _ = Connection;
    _ = Context;
    _ = Proxy;
    _ = ProxyAuth;
    _ = BufferPool;
    _ = Datagrams;
    _ = Duplex;
    _ = awake;
    _ = Diagnostics;
    _ = Observer;
    _ = Body;
    _ = Head;
    _ = Stream;
    _ = Multiplexed;
    _ = Engine;
    _ = H2;
    _ = @import("transport/H2Tunnel.zig");
    _ = Outbox;
    _ = Ring;
}
