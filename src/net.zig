//! Names and connections: resolvers that override and cache lookup, TCP
//! connections raced over a name's addresses by Happy Eyeballs within one
//! deadline, Unix sockets, and the socket options std's `Io` does not set.
//! Looking a name up and connecting with a timeout are reactor's.

/// Connect to a host by name or address.
pub const dial = @import("net/dial.zig");
/// How host names become addresses: the system's, overrides, a cache.
pub const Resolver = @import("net/Resolver.zig");
/// A resolver that speaks DNS itself: a stub over UDP and TCP, or any
/// transport, DNS over HTTPS among them.
pub const Dns = @import("net/Dns.zig");
/// A connected stream as a view, a socket or a named pipe's end: what
/// `dial.Dialed.stream` owns, and `Timed` works on.
pub const Endpoint = @import("net/stream.zig").Endpoint;
/// Whom to believe, by address: what a proxy or a load balancer says counts
/// from there alone.
pub const Networks = @import("net/Networks.zig");
/// One socket's operations, each ended at its deadline.
pub const Timed = @import("net/Timed.zig");

test {
    _ = dial;
    _ = Resolver;
    _ = Dns;
    _ = Timed;
    _ = Networks;
    _ = @import("net/watching.zig");
}
