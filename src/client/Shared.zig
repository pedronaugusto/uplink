//! What every request of a client shares: the connections' context, the
//! pool of idle connections, the answers to servers' challenges, and the
//! options. A client is one of these; each request's run points at it.

const std = @import("std");
const aegis = @import("aegis");
const wire = @import("uplink.wire");
const h1 = wire.h1;
const tls = @import("../tls.zig");
const Resolver = @import("../net/Resolver.zig");
const Context = @import("../transport/Context.zig");
const Engine = @import("../transport/Engine.zig");
const Observer = @import("../transport/Observer.zig");
const Proxy = @import("../transport/Proxy.zig");
const Pool = @import("../pool/Pool.zig");
const CookieJar = @import("CookieJar.zig");
const Hsts = @import("Hsts.zig");
const Cache = @import("Cache.zig");
const Credentials = @import("Credentials.zig");
const OriginAuth = @import("OriginAuth.zig");
const Prepare = @import("Prepare.zig");
const Request = @import("Request.zig");
const Ways = @import("Ways.zig");
const policy = @import("policy.zig");

context: Context,
pool: Pool,
origin_auth: OriginAuth,
options: Options,
/// Private: what the HTTP/3 engine keeps for this client.
engine_kept: Engine.Kept = .init(null),
/// The ways to origins over HTTP/3, for a client that finds them out itself.
ways: Ways,

/// How a client connects and what it does with what comes back.
pub const Options = struct {
    /// The proxy requests go through: none, one, or for each request the one
    /// the environment names, by either set of rules (see
    /// `Proxy.fromEnvironment`), or a hook of yours.
    proxy: Proxy.Choice = .none,
    tls: tls.ClientOptions = .{},
    timeouts: Context.Timeouts = .{},
    pool: Pool.Options = .{},
    dial: Context.Dial = .{},
    /// What looks names up; null is the system's.
    resolver: ?Resolver = null,
    /// Keep the resolver's answers for a while; null keeps none.
    dns_cache: ?Resolver.Cache.Options = .{},
    /// Send `Accept-Encoding: gzip, deflate, zstd, br` unless a request names
    /// its own, and decode the bodies that come back under them. A request
    /// that names its own gets its body as it came: the codings it asked
    /// for are its to undo. A request with a `Range`, or a `HEAD`, is sent
    /// without it: a range of coded bytes cannot be decoded from its
    /// middle, and a `HEAD` would report the coded length.
    decompress: bool = true,
    /// The largest zstd window decoded: a body asking for more is refused
    /// as it is read. A client keeps one window of this size, plus a
    /// block, once it has decoded zstd.
    max_zstd_window: aegis.units.Bytes(u32) = .literal("8MiB"),
    /// The largest Brotli window decoded, RFC 7932's largest, so any stream a
    /// server may send: a client keeps one window of this size once it has
    /// decoded Brotli. A smaller one refuses a body asking for more as it is read.
    max_brotli_window: aegis.units.Bytes(u32) = .literal("16MiB"),
    redirects: policy.Redirects = .default,
    retries: policy.Retries = .{},
    /// Where cookies are kept and sent from; null keeps none.
    cookies: ?*CookieJar = null,
    /// The hosts that asked to be reached over TLS alone (RFC 6797): a request
    /// or a redirect to one by `http` goes by `https`, and a host that asks so
    /// is remembered, but not where `tls.verify` is `.none`. The caller's, and
    /// may serve several clients; null keeps none.
    hsts: ?*Hsts = null,
    /// An HTTP cache (RFC 9111) consulted before the network, and filled
    /// from it; the caller's, and may serve several clients.
    cache: ?*Cache = null,
    /// Where an answer to a server's 401 comes from; null answers none.
    credentials: ?*Credentials = null,
    /// Credentials sent to one origin from the first request on, for a client
    /// that has a service to talk to; null sends none.
    auth: ?FixedAuth = null,
    /// Sent with every request that does not name the field itself, before
    /// its own, and as though it had: under the same rules, and dropped by a
    /// redirect as they are. `Authorization`, `Cookie` and
    /// `Proxy-Authorization` are refused with `InvalidHeader`, as they would
    /// go to every server the client is sent to: `auth` and `cookies` are for
    /// those. They must live as long as the client.
    headers: []const std.http.Header = &.{},
    /// Sent as `User-Agent` unless a request names its own.
    user_agent: ?[]const u8 = null,
    /// Told every step of every request, with its timing.
    observer: ?*Observer = null,
    /// Called before every attempt is written.
    prepare: ?*Prepare = null,
    /// How long a request with `expect_continue` waits for the server's
    /// go-ahead before sending its body anyway.
    expect_continue_timeout: std.Io.Duration = .fromSeconds(1),
    /// The largest response head, and the most fields in one; past 64 KiB
    /// and 256 fields, those. Over HTTP/2 a head is as large as its fields'
    /// names and values together.
    limits: h1.Limits = .{},
    /// Whether requests go in HTTP/2, many at once over one connection
    /// per route. A `CONNECT`, a request with `Upgrade` and one sent whole
    /// to an HTTP proxy go in HTTP/1.1 regardless.
    http2: Http2 = .negotiate,
    /// The windows and the requests at once of an HTTP/2 connection, and
    /// whether a silent server is asked if it is there.
    http2_settings: Http2Settings = .{},
    /// Whether requests go in HTTP/3, whose code is a module of its own that
    /// a program adds in its build: `.{ .negotiate = &h3.engine }`.
    http3: Http3 = .off,
    /// Whether datagrams of `capsules` go beside their stream over HTTP/3 (RFC
    /// 9297), where the server takes them so too. Off, they go on the stream, as
    /// over the other versions. On, a server may have 128 of them kept for each
    /// connection, 1.5 KB each at most, until someone takes them.
    http3_datagrams: bool = false,

    /// Whether requests may go as streams of a shared connection, which alone
    /// takes an extended `CONNECT`.
    pub fn hasStreams(o: *const Options) bool {
        return o.http2 != .off or o.http3 != .off;
    }
};

pub const Http2Settings = @import("../transport/http2.zig").Client;

/// Credentials for one origin, sent there from the first request on and
/// nowhere else.
pub const FixedAuth = struct {
    /// An `http` or `https` URL, whose scheme, host and port count; its path
    /// does not. Every request fails with `InvalidUrl` or `UnsupportedScheme`
    /// when it is none.
    origin: []const u8,
    /// Sent with a request to that origin that brings no `Request.auth` and no
    /// `Authorization` of its own. A redirect that leaves the origin leaves
    /// them behind, and one that comes to it from another does not bring them
    /// back: who sent the client there does not speak for it.
    auth: Request.Auth,
};

/// When a client speaks HTTP/2.
pub const Http2 = enum {
    /// Never: HTTP/1.1 alone.
    off,
    /// Over TLS, when the server agrees it by ALPN; HTTP/1.1 otherwise.
    negotiate,
    /// As `negotiate` over TLS, and over plain TCP without asking (RFC
    /// 9113 §3.3), to a server known to speak it.
    prior_knowledge,
    /// As `negotiate` over TLS; over plain TCP, a request in HTTP/1.1 asks
    /// the server to switch (`Upgrade: h2c`, RFC 7540 §3.2), and a server
    /// that answers 101 is spoken to in HTTP/2 from then on, the request's
    /// response on stream 1. curl's `CURL_HTTP_VERSION_2_0`, git's
    /// `http.version=HTTP/2`.
    upgrade,
};

/// When a client speaks HTTP/3.
pub const Http3 = union(enum) {
    /// Never.
    off,
    /// To every `https` origin, without asking and with nothing to fall back
    /// on: for servers known to speak it. What HTTP/3 has no way for goes as
    /// without it: a request through a proxy or over a socket of
    /// `Dial.unix_socket` or `Dial.named_pipe`, a `CONNECT` that is not an
    /// extended one, an `Upgrade`, and all of a client whose TLS options leave out
    /// TLS 1.3.
    ///
    /// The windows, the requests at once and the question to a silent server
    /// are those of `http2_settings`; without a `ping` there a connection is
    /// asked every 15 seconds that it says nothing, as QUIC forgets a silent
    /// one.
    prior_knowledge: *const Engine,
    /// To an `https` origin that says it answers there: in its HTTPS record, where
    /// the resolver reads those (`net.Dns` does, the system's does not), or in the
    /// `Alt-Svc` of an answer over TLS that was checked, which the client keeps in
    /// memory for as long as the origin says.
    ///
    /// A connection that is there is used at once, HTTP/3's before TCP's. Where
    /// none is, HTTP/3 is tried alone for 100 ms, or until it fails, and then TCP
    /// beside it; the first connection made carries the request. An origin that TCP
    /// reached and HTTP/3 did not is asked over TCP alone for 5 minutes, twice as
    /// long each time it fails again, 48 hours at most. `Timeouts.connect` bounds
    /// each of the two dials, from its own beginning.
    ///
    /// What HTTP/3 has no way for goes over TCP, as with `prior_knowledge`; so
    /// does an extended `CONNECT` whose server takes none over HTTP/3, and
    /// a request to an origin whose HTTPS record hides its name (ECH) and
    /// names no HTTP/3.
    negotiate: *const Engine,
    /// As `negotiate`, and to an `https` origin that says nothing of HTTP/3 too, at
    /// its own port. Where one answers there, the first request is over HTTP/3
    /// already; where none does, it waits 100 ms for nothing, once in 5 minutes at
    /// first and once in 48 hours at last.
    race: *const Engine,

    /// What makes the connections; null where none are made.
    pub fn engine(h: Http3) ?*const Engine {
        return switch (h) {
            .off => null,
            .prior_knowledge, .negotiate, .race => |e| e,
        };
    }

    /// Whether the client finds out itself which origins to ask over HTTP/3.
    pub fn finds(h: Http3) bool {
        return switch (h) {
            .off, .prior_knowledge => false,
            .negotiate, .race => true,
        };
    }
};

/// Why a request failed.
pub const SendError = Resolver.LookupError || error{
    /// Not an `http` or `https` URL, one with a byte a request line
    /// cannot carry, or one whose host IDNA refuses (UTS #46 ToASCII).
    InvalidUrl,
    UnsupportedScheme,
    /// A field name or value that cannot be sent, or a field uplink writes
    /// itself.
    InvalidHeader,
    /// A Unix socket's or a named pipe's path names no file.
    FileNotFound,
    ConnectionFailed,
    /// A socket option `Dial.socket` asked for is one the system has none
    /// of, or refuses.
    OptionUnsupported,
    /// Every address was refused to this process.
    AccessDenied,
    /// The name has no address of `Dial.local_address`'s family.
    AddressFamilyMismatch,
    /// `Dial.named_pipe` on a system with no named pipes: Windows' alone.
    NamedPipeUnsupported,
    /// A timeout ran out: `Diagnostics.timeout` says which.
    TimedOut,
    /// The TLS handshake failed: `Diagnostics.tls_error` says why.
    TlsFailed,
    ClientCertificateRejected,
    ClientCertificateSchemeUnsupported,
    CertificateBundleUnreadable,
    /// The environment names a proxy that cannot be read.
    InvalidProxy,
    ProxyRefused,
    ProxyAuthenticationRequired,
    ProxyAuthMethodUnsupported,
    ProxyAddressUnsupported,
    ProxyHostUnreachable,
    /// A proxy's answer that is neither SOCKS nor HTTP.
    ProxyProtocolError,
    /// A response that is not HTTP/1.x.
    HttpProtocolError,
    /// A body reader that ended before its declared length.
    BodyIncomplete,
    /// A body kind the call does not take: `.streamed` to `send`, bytes, a
    /// reader or a source to `begin`; or trailers after no body, or after one
    /// of a declared length given to `begin`.
    InvalidBody,
    /// The request body's reader failed, or its source could not be opened.
    BodyReadFailed,
    /// A 307 or 308 asks for a body sent again that was read once.
    BodyNotReplayable,
    /// An extended `CONNECT` on a connection in HTTP/1.1, or to a server
    /// whose settings do not allow one: nothing was sent.
    ExtendedConnectUnsupported,
    /// More redirects in a row than the policy's `max`.
    TooManyRedirects,
    /// A redirect from `https` to `http`, which the policy refuses.
    InsecureRedirect,
    /// A `Location` that is no URL, or names a scheme other than `http`
    /// or `https`.
    InvalidRedirect,
    /// The credentials store could not be asked.
    CredentialsUnavailable,
    /// The prepare hook failed.
    PrepareFailed,
    /// A host name with no task to look it up beside the caller's, on a
    /// target with no lookup of its own.
    ConcurrencyUnavailable,
    OutOfMemory,
    Canceled,
};
