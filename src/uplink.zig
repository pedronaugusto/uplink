//! uplink: HTTP for Zig. A client with keep-alive and per-route limits,
//! HTTP/2 multiplexed, proxies of every common kind, TLS with client
//! certificates, timeouts and deadlines, kept in the kernel on reactor's
//! runtime, redirects, retries, cookies, authentication, decompression and its own
//! DNS when asked; a server with routing, files and compression; WebSocket
//! on both; a reverse proxy; and the codecs they are built from.

const std = @import("std");
const client = @import("client.zig");
const transport = @import("transport.zig");

/// An HTTP client: HTTP/1.1, and HTTP/2 where it is agreed.
pub const Client = client.Client;
/// A request: a value that owns nothing.
pub const Request = client.Request;
/// A file as a request's body, read again when the request is sent again.
pub const FileBody = client.FileBody;
/// A response: its head, and its body read through `reader`.
pub const Response = client.Response;
/// An HTTP server, its requests and its responses, its routers and files.
pub const server = @import("server.zig");
/// An HTTP server: HTTP/1.1, and HTTP/2.
pub const Server = server.Server;
/// WebSocket on the client and the server.
pub const ws = @import("ws.zig");
/// A server handler that sends each request on to an upstream through a
/// client, and answers with what came back.
pub const ReverseProxy = @import("ReverseProxy.zig");
/// A request whose body the caller writes.
pub const Outgoing = client.Outgoing;
/// A connection a response handed over: after a 101, or a `CONNECT`.
pub const Upgraded = client.Upgraded;
/// Which redirects a client follows.
pub const Redirects = client.policy.Redirects;
/// Which failures and statuses a client tries again.
pub const Retries = client.policy.Retries;
/// A cookie store, shareable between clients.
pub const CookieJar = client.CookieJar;
/// The hosts that asked to be reached over TLS alone (RFC 6797), which a
/// client learns and keeps to.
pub const Hsts = client.Hsts;
/// An HTTP cache (RFC 9111) a client consults before the network.
pub const Cache = client.Cache;
/// Where answers to servers' 401s come from: git's credential helpers.
pub const Credentials = client.Credentials;
/// The hook called before every attempt is written.
pub const Prepare = client.Prepare;
/// A resolver that speaks DNS itself: the stub over UDP and TCP, or DNS
/// over HTTPS.
pub const Dns = net.Dns;
/// DNS over HTTPS, a transport for `Dns`.
pub const Doh = client.Doh;
/// Every step of a request, with its timing, as it happens.
pub const Observer = transport.Observer;
/// A proxy, read from settings or the environment.
pub const Proxy = transport.Proxy;
/// How long each step of an exchange may take.
pub const Timeouts = transport.Context.Timeouts;
/// How connections are made: socket options, Happy Eyeballs, a Unix
/// socket.
pub const Dial = transport.Context.Dial;
/// Why an exchange failed, in detail.
pub const Diagnostics = transport.Diagnostics;
/// TLS: the options a client takes for cloak's TLS: authorities, client certificates, a key log.
pub const tls = @import("tls.zig");
/// Name lookup and connections.
pub const net = @import("net.zig");
/// The codecs, sans I/O.
pub const wire = @import("uplink.wire");
/// A request method: any token.
pub const Method = wire.Method;
/// A response status.
pub const Status = std.http.Status;
/// A field to send: a name and a value.
pub const Header = std.http.Header;
/// The HTTP version a message was exchanged in.
pub const Version = wire.Version;
/// A read-only view of a head's fields.
pub const Headers = wire.fields.Headers;

test {
    _ = client;
    _ = transport;
    _ = server;
    _ = ws;
    _ = ReverseProxy;
    _ = tls;
    _ = net;
    _ = @import("coding.zig");
    _ = wire;
    _ = @import("pool.zig");
}
