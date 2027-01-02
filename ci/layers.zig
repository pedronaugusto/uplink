//! Source layers, lowest first. Every production source has one explicit place.
const gantry = @import("gantry");

pub const layers: []const gantry.rules.Layer = &.{
    .{ .name = "wire grammar", .patterns = &.{
        "src/wire/fields.zig",
        "src/wire/version.zig",
        "src/wire/time.zig",
        "src/wire/cache.zig",
        "src/wire/sse.zig",
        "src/wire/range.zig",
        "src/wire/directives.zig",
        "src/wire/hsts.zig",
        "src/wire/netrc.zig",
        "src/wire/proxy.zig",
        "src/wire/dns.zig",
        "src/wire/ws.zig",
        "src/wire/huffman/codes.zig",
        "src/wire/hpack.zig",
        "src/wire/h2/frame.zig",
        "src/wire/uri.zig",
        "src/wire/huffman.zig",
        "src/wire/prefixed.zig",
        "src/wire/FieldTable.zig",
        "src/wire/varint.zig",
        "src/wire/structured.zig",
        "src/wire/priority.zig",
        "src/wire/capsule.zig",
        "src/wire/qpack/static.zig",
        "src/wire/qpack/Decoder.zig",
        "src/wire/qpack/Encoder.zig",
        "src/wire/qpack.zig",
        "src/wire/h3/frame.zig",
        "src/wire/h3/Settings.zig",
        "src/wire/h3/Control.zig",
        "src/wire/h3/Streams.zig",
        "src/wire/h3/Datagram.zig",
    } },
    .{ .name = "wire codecs", .patterns = &.{
        "src/wire/Method.zig",
        "src/wire/coding.zig",
        "src/wire/cookie.zig",
        "src/wire/form.zig",
        "src/wire/media.zig",
        "src/wire/multipart.zig",
        "src/wire/socks.zig",
        "src/wire/url.zig",
        "src/wire/alt_svc.zig",
    } },
    .{ .name = "wire messages", .patterns = &.{
        "src/wire/h1.zig",
        "src/wire/auth.zig",
        "src/wire/sigv4.zig",
    } },
    .{ .name = "wire connections", .patterns = &.{
        "src/wire/h2/Connection.zig",
        "src/wire/message.zig",
        "src/wire/h2.zig",
        "src/wire/h3/Incoming.zig",
        "src/wire/h3/Connection.zig",
        "src/wire/h3.zig",
    } },
    .{ .name = "wire", .patterns = &.{
        "src/wire.zig",
    } },
    .{ .name = "span", .patterns = &.{
        "src/span.zig",
    } },
    .{ .name = "sync", .patterns = &.{
        "src/sync.zig",
    } },
    .{ .name = "place", .patterns = &.{
        "src/place.zig",
    } },
    .{ .name = "tls certificates", .patterns = &.{
        "src/tls/Certificates.zig",
    } },
    .{ .name = "tls", .patterns = &.{
        "src/tls.zig",
    } },
    .{ .name = "net system", .patterns = &.{
        "src/net/stream.zig",
        "src/net/Timed.zig",
        "src/net/watching.zig",
        "src/net/dns/windows.zig",
    } },
    .{ .name = "net networks", .patterns = &.{
        "src/net/Networks.zig",
    } },
    .{ .name = "net resolver", .patterns = &.{
        "src/net/Resolver.zig",
    } },
    .{ .name = "net dns", .patterns = &.{
        "src/net/Dns.zig",
    } },
    .{ .name = "net dial", .patterns = &.{
        "src/net/dial.zig",
    } },
    .{ .name = "net", .patterns = &.{
        "src/net.zig",
    } },
    .{ .name = "transport clock", .patterns = &.{
        "src/transport/awake.zig",
    } },
    .{ .name = "transport values", .patterns = &.{
        "src/transport/Proxy.zig",
        "src/transport/Diagnostics.zig",
        "src/transport/BufferPool.zig",
        "src/transport/pooled.zig",
        "src/transport/Datagrams.zig",
        "src/transport/Duplex.zig",
        "src/transport/Ring.zig",
        "src/transport/http2.zig",
        "src/transport/Scratch.zig",
        "src/transport/collect.zig",
        "src/transport/Observer.zig",
        "src/transport/Body.zig",
        "src/transport/Head.zig",
        "src/transport/Outbox.zig",
    } },
    .{ .name = "coding", .patterns = &.{
        "src/coding/opening.zig",
        "src/coding/windows.zig",
        "src/coding/Decoder.zig",
        "src/coding/Encoder.zig",
        "src/coding.zig",
    } },
    .{ .name = "transport shared", .patterns = &.{
        "src/transport/ProxyAuth.zig",
    } },
    .{ .name = "transport context", .patterns = &.{
        "src/transport/Context.zig",
    } },
    .{ .name = "transport connection", .patterns = &.{
        "src/transport/Connection.zig",
    } },
    .{ .name = "transport multiplexed", .patterns = &.{
        "src/transport/Stream.zig",
        "src/transport/Multiplexed.zig",
        "src/transport/H2.zig",
        "src/transport/Engine.zig",
    } },
    .{ .name = "transport tunnels", .patterns = &.{
        "src/transport/H2Tunnel.zig",
    } },
    .{ .name = "transport", .patterns = &.{
        "src/transport.zig",
    } },
    .{ .name = "pool", .patterns = &.{
        "src/pool/Pool.zig",
        "src/pool.zig",
    } },
    .{ .name = "client values", .patterns = &.{
        "src/client/policy.zig",
        "src/client/ascii_host.zig",
        "src/client/Credentials.zig",
        "src/client/Prepare.zig",
    } },
    .{ .name = "client request", .patterns = &.{
        "src/client/Request.zig",
        "src/client/CookieJar.zig",
        "src/client/Hsts.zig",
        "src/client/Alternatives.zig",
        "src/client/Ways.zig",
        "src/client/CacheStore.zig",
        "src/client/CacheDisk.zig",
        "src/client/Cache.zig",
        "src/client/OriginAuth.zig",
        "src/client/Upgraded.zig",
        "src/client/receiving.zig",
    } },
    .{ .name = "client file body", .patterns = &.{
        "src/client/FileBody.zig",
    } },
    .{ .name = "client response", .patterns = &.{
        "src/client/Response.zig",
    } },
    .{ .name = "client shared", .patterns = &.{
        "src/client/Shared.zig",
    } },
    .{ .name = "client exchange", .patterns = &.{
        "src/client/Run.zig",
        "src/client/Outgoing.zig",
        "src/client/Client.zig",
    } },
    .{ .name = "client dns", .patterns = &.{
        "src/client/Doh.zig",
    } },
    .{ .name = "server hosts", .patterns = &.{
        "src/server/host.zig",
    } },
    .{ .name = "server origins", .patterns = &.{
        "src/server/origin.zig",
    } },
    .{ .name = "server patterns", .patterns = &.{
        "src/server/Pattern.zig",
    } },
    .{ .name = "ws compressor", .patterns = &.{
        "src/ws/Compressor.zig",
    } },
    .{ .name = "server tasks", .patterns = &.{
        "src/server/Tasks.zig",
    } },
    .{ .name = "server context", .patterns = &.{
        "src/server/Context.zig",
    } },
    .{ .name = "server streams", .patterns = &.{
        "src/server/Peer.zig",
        "src/server/Stream.zig",
    } },
    .{ .name = "server socket", .patterns = &.{
        "src/server/Socket.zig",
    } },
    .{ .name = "server h2 session", .patterns = &.{
        "src/server/h2/Session.zig",
    } },
    .{ .name = "server exchange", .patterns = &.{
        "src/server/Borrowed.zig",
        "src/server/Request.zig",
        "src/server/Response.zig",
    } },
    .{ .name = "server handler", .patterns = &.{
        "src/server/Handler.zig",
    } },
    .{ .name = "server answers", .patterns = &.{
        "src/server/answer.zig",
    } },
    .{ .name = "server h2", .patterns = &.{
        "src/server/h2/serve.zig",
        "src/server/h2.zig",
    } },
    .{ .name = "server connection", .patterns = &.{
        "src/server/Connection.zig",
    } },
    .{ .name = "server trial", .patterns = &.{
        "src/server/Trial.zig",
    } },
    .{ .name = "server", .patterns = &.{
        "src/server/Server.zig",
    } },
    .{ .name = "server routing", .patterns = &.{
        "src/server/Router.zig",
    } },
    .{ .name = "server guards", .patterns = &.{
        "src/server/Cors.zig",
        "src/server/CrossSite.zig",
    } },
    .{ .name = "server comptime routing", .patterns = &.{
        "src/server/routes.zig",
    } },
    .{ .name = "server content", .patterns = &.{
        "src/server/Content.zig",
    } },
    .{ .name = "server files", .patterns = &.{
        "src/server/Files.zig",
    } },
    .{ .name = "server namespace", .patterns = &.{
        "src/server.zig",
    } },
    .{ .name = "ws connection", .patterns = &.{
        "src/ws/Conn.zig",
        "src/ws/Writing.zig",
    } },
    .{ .name = "capsules connection", .patterns = &.{
        "src/capsules/Conn.zig",
    } },
    .{ .name = "client namespace", .patterns = &.{
        "src/client.zig",
    } },
    .{ .name = "ws", .patterns = &.{
        "src/ws.zig",
    } },
    .{ .name = "capsules", .patterns = &.{
        "src/capsules.zig",
    } },
    .{ .name = "reverse proxy", .patterns = &.{
        "src/ReverseProxy.zig",
    } },
    // The core module's root: the core is everything up to here.
    .{ .name = "core", .patterns = &.{
        "src/core.zig",
    } },
    // HTTP/3's module, over the core and QUIC.
    .{ .name = "h3 session", .patterns = &.{
        "src/h3/shake.zig",
        "src/h3/Sockets.zig",
        "src/h3/Datagrams.zig",
        "src/h3/Session.zig",
    } },
    .{ .name = "h3 exchange", .patterns = &.{
        "src/h3/tuning.zig",
        "src/h3/Exchange.zig",
    } },
    .{ .name = "h3 ends", .patterns = &.{
        "src/h3/client.zig",
        "src/h3/server.zig",
    } },
    .{ .name = "h3", .patterns = &.{
        "src/h3.zig",
    } },
    .{ .name = "public", .patterns = &.{
        "src/uplink.zig",
    } },
};

pub const entries: []const []const u8 = &.{};

pub const modules: []const gantry.NamedModule = &.{
    .{ .name = "uplink.wire", .path = "src/wire.zig", .from = "src/**" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/uplink.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3/**" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_both_ways_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_datagram_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_early_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_message_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_priority_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_proxy_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_rules_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_system_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_waits_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_ways_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_window_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/h3_ws_test.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/testing/H3Chain.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/testing/H3Raw.zig" },
    .{ .name = "uplink.core", .path = "src/core.zig", .from = "src/testing/H3World.zig" },
};

pub const references: []const gantry.rules.ReferenceRule = &.{
    .{ .name = "named dependencies", .unresolved_only = true, .except_targets = &.{
        "aegis",
        "airlock",
        "airlock.testing",
        "almanac",
        "builtin",
        "cloak",
        "warp",
        "xenoglyph",
        "json_schema",
        "jumpgate",
        "reactor",
        "reactor.testing",
        "shakedown",
        "std",
        "test_io",
        "uplink",
    } },
    .{ .name = "source siblings", .suffix = ".zig", .relative = true, .except_targets = &.{"src/**"} },
    // Two modules may not hold one file.
    .{ .name = "the public root reaches the core by uplink.core", .from = "src/uplink.zig", .relative = true, .suffix = ".zig" },
    .{ .name = "HTTP/3's root reaches the core by uplink.core", .from = "src/h3.zig", .relative = true, .suffix = ".zig", .except_targets = &.{"src/h3/**"} },
    .{ .name = "HTTP/3 reaches the core by uplink.core", .from = "src/h3/**", .relative = true, .suffix = ".zig", .except_targets = &.{"src/h3/**"} },
};

pub const required = blk: {
    var count: usize = 0;
    for (layers) |layer| count += layer.patterns.len;
    var paths: [count][]const u8 = undefined;
    var i: usize = 0;
    for (layers) |layer| for (layer.patterns) |path| {
        paths[i] = path;
        i += 1;
    };
    break :blk paths;
};

/// Tokens only their owner may spell. No uplink task waits on work started
/// with `io.async` or `Group.async`, which Zig 0.17 no longer promises runs
/// beside its caller: work another task waits on is started with
/// `io.concurrent`, or done inline. Nothing owns them.
pub const owned: []const gantry.rules.TokenRule = &.{
    .{ .name = "no waiting on async work", .tokens = &.{
        "async",
        "groupAsync",
    }, .owners = &.{} },
};
