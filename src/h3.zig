//! uplink over HTTP/3 (RFC 9114): what a program imports beside `uplink`, as
//! `uplink.h3`, to have its client ask for it and its server answer it. QUIC is
//! jumpgate's, which a program that does not import this fetches nothing of.
//!
//! The build makes the module where it is asked for:
//! `@import("uplink").h3(dependency)`, null while the package is still to be
//! fetched.
//!
//! A client is told by its options, `.http3 = .{ .negotiate = &h3.engine }`, or
//! another of `Client.Http3`'s ways.
//! A server's `uplink.Server` is served on a UDP socket by `serve`, beside its
//! own `serve` on TCP. Requests, responses and handlers are the same.

const client = @import("h3/client.zig");
const server = @import("h3/server.zig");

/// What makes a client's connections, for `Client.Options.http3`.
pub const engine = client.engine;
/// Serve a server's handler over HTTP/3.
pub const serve = server.serve;
/// Why `serve` returned before the server's `shutdown`.
pub const ServeError = server.ServeError;
