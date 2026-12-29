//! TLS through the client, proved against `openssl s_server`: the versions,
//! the authorities, client certificates of every kind, certificate time,
//! and TLS inside a proxy's tunnel.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const shakedown = @import("shakedown");
const Client = @import("Client.zig");
const cloak = @import("cloak");
const Diagnostics = @import("../transport/Diagnostics.zig");
const Proxy = @import("../transport/Proxy.zig");
const openssl = @import("../testing/openssl.zig");
const tls = @import("../tls.zig");
const Pki = @import("../testing/Pki.zig");
const TestProxy = @import("../testing/Proxy.zig");
const Server = @import("../testing/Server.zig");
const serving = struct {
    const Server = @import("../server/Server.zig");
    const Request = @import("../server/Request.zig");
    const Response = @import("../server/Response.zig");
};

/// `GET /` over TLS to `port`: the status page, in `gpa`.
fn fetch(gpa: Allocator, io: Io, client: *Client, port: u16, diagnostics: ?*Diagnostics) ![]u8 {
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port});
    var response = try client.send(io, .{ .url = url, .diagnostics = diagnostics });
    defer response.deinit(io);
    return response.collect(gpa, io, .limited(1 << 20));
}

/// The authority in the test PKI's file `name`, as a snapshot a client takes.
fn trusting(io: Io, pki: *openssl.Pki, name: []const u8) !cloak.Trust.Snapshot {
    const pem = try pki.read(io, name);
    defer pki.gpa.free(pem);
    var builder: cloak.Trust = .init(pki.gpa);
    defer builder.deinit();
    try builder.addPem(pem, .{});
    return builder.freeze();
}

test "a server is checked against the authorities given" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var server = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_3" });
    defer server.stop(io);
    var client: Client = .init(gpa, .{ .tls = .{ .trust = trust } });
    defer client.deinit(io);
    const page = try fetch(gpa, io, &client, server.port, null);
    defer gpa.free(page);
    try testing.expect(std.mem.find(u8, page, "TLSv1.3") != null);

    // An authority that did not sign the server's certificate.
    const stranger = try trusting(io, pki, "stranger.pem");
    defer stranger.deinit();
    var refusing: Client = .init(gpa, .{ .tls = .{ .trust = stranger } });
    defer refusing.deinit(io);
    var diagnostics: Diagnostics = .{};
    try expect.failure(error.TlsFailed, fetch(gpa, io, &refusing, server.port, &diagnostics));
    try expect.equal(Diagnostics.Stage.tls, diagnostics.stage);
    try expect.equal(error.VerificationRejected, diagnostics.tls_error.?);
    try expect.equal(cloak.tls.Alert.unknown_ca, diagnostics.tls_alert.?);

    // Checking nothing, anything is taken.
    var trusting_all: Client = .init(gpa, .{ .tls = .{ .verify = .none } });
    defer trusting_all.deinit(io);
    const any = try fetch(gpa, io, &trusting_all, server.port, null);
    gpa.free(any);
}

test "a server that speaks only TLS 1.2 is answered in TLS 1.2" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    var server = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_2" });
    defer server.stop(io);
    var client: Client = .init(gpa, .{ .tls = .{ .verify = .none } });
    defer client.deinit(io);
    const page = try fetch(gpa, io, &client, server.port, null);
    defer gpa.free(page);
    try testing.expect(std.mem.find(u8, page, "TLSv1.2") != null);
}

test "a server is held to the lowest version and to a pinned key, as curl holds it for git" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var old = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_2" });
    defer old.stop(io);
    var tls13_only: Client = .init(gpa, .{ .tls = .{ .trust = trust, .min_version = .tls13 } });
    defer tls13_only.deinit(io);
    var diagnostics: Diagnostics = .{};
    try expect.failure(error.TlsFailed, fetch(gpa, io, &tls13_only, old.port, &diagnostics));

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const pem = try pki.read(io, "server.pem");
    defer gpa.free(pem);
    const cert = try cloak.certificates.certificate.parse(try firstCertificate(arena_state.allocator(), pem), .{});
    var pin: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert.spki, &pin, .{});
    var server = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_3" });
    defer server.stop(io);
    var pinned: Client = .init(gpa, .{ .tls = .{ .trust = trust, .pins = &.{ @splat(0), pin } } });
    defer pinned.deinit(io);
    const page = try fetch(gpa, io, &pinned, server.port, null);
    gpa.free(page);

    var other: Client = .init(gpa, .{ .tls = .{ .trust = trust, .pins = &.{@splat(0)} } });
    defer other.deinit(io);
    try expect.failure(error.TlsFailed, fetch(gpa, io, &other, server.port, &diagnostics));
    try expect.equal(error.VerificationRejected, diagnostics.tls_error.?);
    try expect.equal(error.PinMismatch, diagnostics.tls_verification.?);

    // With nothing else checked the leaf's key is checked against the pins
    // alone (git's `http.pinnedPubkey` under `http.sslVerify=false`).
    var leaf: Client = .init(gpa, .{ .tls = .{ .verify = .none, .pins = &.{ @splat(0), pin } } });
    defer leaf.deinit(io);
    const unverified = try fetch(gpa, io, &leaf, server.port, null);
    gpa.free(unverified);
    var mismatched: Client = .init(gpa, .{ .tls = .{ .verify = .none, .pins = &.{@splat(0)} } });
    defer mismatched.deinit(io);
    try expect.failure(error.TlsFailed, fetch(gpa, io, &mismatched, server.port, &diagnostics));
    try expect.equal(error.PinMismatch, diagnostics.tls_error.?);
}

/// How `openssl s_server -www` says the client signed: the scheme's name
/// from OpenSSL 3.2 on, and a type and a digest before it.
const SignedWith = struct {
    scheme: []const u8,
    type: []const u8,
    digest: ?[]const u8,

    fn of(kind: []const u8) SignedWith {
        if (std.mem.eql(u8, kind, "rsa")) return .{ .scheme = "rsa_pss_rsae_sha256", .type = "RSA-PSS", .digest = "SHA256" };
        if (std.mem.eql(u8, kind, "p256")) return .{ .scheme = "ecdsa_secp256r1_sha256", .type = "ECDSA", .digest = "SHA256" };
        if (std.mem.eql(u8, kind, "p384")) return .{ .scheme = "ecdsa_secp384r1_sha384", .type = "ECDSA", .digest = "SHA384" };
        return .{ .scheme = "ed25519", .type = "Ed25519", .digest = null };
    }

    fn on(s: SignedWith, page: []const u8) bool {
        if (hasLine(page, "Peer signature type: ", s.scheme)) return true;
        if (!hasLine(page, "Peer signature type: ", s.type)) return false;
        const digest = s.digest orelse return true;
        return hasLine(page, "Peer signing digest: ", digest);
    }

    fn hasLine(page: []const u8, label: []const u8, value: []const u8) bool {
        var lines = std.mem.splitScalar(u8, page, '\n');
        while (lines.next()) |line| {
            const rest = std.mem.trimEnd(u8, line, "\r");
            if (std.mem.startsWith(u8, rest, label) and std.mem.eql(u8, rest[label.len..], value)) return true;
        }
        return false;
    }
};

/// A client certificate and key from the test authority's files.
fn loadAuth(gpa: Allocator, io: Io, pki: *openssl.Pki, cert_name: []const u8, key_name: []const u8, pass: ?[]const u8) !cloak.ClientAuth {
    const cert_pem = try pki.read(io, cert_name);
    defer gpa.free(cert_pem);
    const key_pem = try pki.read(io, key_name);
    defer gpa.free(key_pem);
    const key = try cloak.PrivateKey.parse(gpa, key_pem, .{ .passphrase = pass });
    defer key.deinit();
    return cloak.ClientAuth.initPem(gpa, cert_pem, key, .{});
}

test "a server's demand for a client certificate is answered with ECDSA and Ed25519 keys, plain and encrypted" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var server = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_3", .verify_client = true });
    defer server.stop(io);
    for (openssl.kinds) |kind| for ([_]bool{ false, true }) |encrypted| {
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const key_name = try arena.print("{s}.{s}", .{ kind, if (encrypted) "enc.key" else "key" });
        const auth = try loadAuth(gpa, io, pki, try arena.print("{s}.pem", .{kind}), key_name, if (encrypted) openssl.passphrase else null);
        defer auth.deinit();
        var client: Client = .init(gpa, .{ .tls = .{ .trust = trust, .client_auth = auth } });
        defer client.deinit(io);
        const page = try fetch(gpa, io, &client, server.port, null);
        defer gpa.free(page);
        try testing.expect(SignedWith.of(kind).on(page));
        try testing.expect(std.mem.find(u8, page, "Verify return code: 0 (ok)") != null);
    };
    // No certificate, and one from an authority the server does not
    // trust, are refused, and named for what they are.
    var bare: Client = .init(gpa, .{ .tls = .{ .trust = trust } });
    defer bare.deinit(io);
    try expect.failure(error.ClientCertificateRejected, fetch(gpa, io, &bare, server.port, null));
    const stranger = try loadAuth(gpa, io, pki, "p256.stranger.pem", "p256.key", null);
    defer stranger.deinit();
    var refused: Client = .init(gpa, .{ .tls = .{ .trust = trust, .client_auth = stranger } });
    defer refused.deinit(io);
    var diagnostics: Diagnostics = .{};
    try expect.failure(error.ClientCertificateRejected, fetch(gpa, io, &refused, server.port, &diagnostics));
    try testing.expect(diagnostics.tls_error != null);
}

test "each handshake checks the server's certificate at the time it is made" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const pki = try openssl.Pki.make(gpa, test_io.io());
    defer pki.destroy();
    var server = try openssl.SServer.start(gpa, test_io.io(), pki, .{});
    defer server.stop(test_io.io());
    var clock: shakedown.Clock = .init(test_io.io(), .{ .real = Io.Clock.real.now(test_io.io()) });
    const io = clock.io();
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    const pem = try pki.read(io, "server.pem");
    defer gpa.free(pem);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const der = try firstCertificate(arena_state.allocator(), pem);
    const validity = (try std.crypto.Certificate.parse(.{ .buffer = der, .index = 0 })).validity;
    var client: Client = .init(gpa, .{ .tls = .{ .trust = trust } });
    defer client.deinit(io);
    var diagnostics: Diagnostics = .{};
    // TLS says `certificate_expired` for a certificate that has expired and
    // for one that is not yet valid.
    clock.stepReal(.fromNanoseconds(@as(i96, validity.not_after + 1) * std.time.ns_per_s));
    try expect.failure(error.TlsFailed, fetch(gpa, io, &client, server.port, &diagnostics));
    try expect.equal(error.VerificationRejected, diagnostics.tls_error.?);
    try expect.equal(cloak.tls.Alert.certificate_expired, diagnostics.tls_alert.?);
    diagnostics = .{};
    clock.stepReal(.fromNanoseconds(@as(i96, validity.not_before - 1) * std.time.ns_per_s));
    try expect.failure(error.TlsFailed, fetch(gpa, io, &client, server.port, &diagnostics));
    try expect.equal(cloak.tls.Alert.certificate_expired, diagnostics.tls_alert.?);
    clock.stepReal(.fromNanoseconds(@as(i96, validity.not_before + 1) * std.time.ns_per_s));
    const page = try fetch(gpa, io, &client, server.port, null);
    gpa.free(page);
}

/// The first certificate of a PEM file, as DER.
fn firstCertificate(arena: Allocator, pem: []const u8) ![]u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    const start = (std.mem.find(u8, pem, begin) orelse return error.TestUnexpectedResult) + begin.len;
    const stop = std.mem.findPos(u8, pem, start, end) orelse return error.TestUnexpectedResult;
    var base64: std.ArrayList(u8) = .empty;
    for (pem[start..stop]) |c| if (!std.ascii.isWhitespace(c)) try base64.append(arena, c);
    const der = try arena.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(base64.items));
    try std.base64.standard.Decoder.decode(der, base64.items);
    return der;
}

test "TLS to the server runs inside a CONNECT tunnel and inside SOCKS" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    var server = try openssl.SServer.start(gpa, io, pki, .{});
    defer server.stop(io);
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    for ([_]TestProxy.Kind{ .http, .socks }) |kind| {
        const proxy = try TestProxy.start(gpa, io, .{ .kind = kind, .credential = "user:secret" });
        defer proxy.stop();
        var proxy_url_buf: [96]u8 = undefined;
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const proxy_url = try std.mem.print(&proxy_url_buf, "{s}://user:secret@127.0.0.1:{d}", .{ if (kind == .http) "http" else "socks5h", proxy.port });
        var client: Client = .init(gpa, .{
            .tls = .{ .trust = trust },
            .proxy = .{ .fixed = try Proxy.parse(arena_state.allocator(), proxy_url, .lowercase) },
        });
        defer client.deinit(io);
        const page = try fetch(gpa, io, &client, server.port, null);
        defer gpa.free(page);
        try testing.expect(std.mem.find(u8, page, "Protocol") != null);
        const log = try proxy.lines(gpa);
        defer gpa.free(log);
        try testing.expect(std.mem.find(u8, log, "127.0.0.1:") != null);
    }
}

/// A proxy that speaks HTTP/2: each `CONNECT` is answered by connecting to its
/// authority and passing bytes both ways until either end ends.
const H2Proxy = struct {
    /// The `CONNECT`s it was asked, and the `proxy-authorization` it was shown.
    connects: std.atomic.Value(u32) = .init(0),
    authorized: std.atomic.Value(u32) = .init(0),
    require: ?[]const u8 = null,
    /// It takes a `CONNECT`, and answers after this long.
    late: Io.Duration = .zero,
    handler: serving.Server.Handler = .{ .handleFn = handle },

    fn handle(handler: *serving.Server.Handler, io: Io, request: *serving.Request, response: *serving.Response) anyerror!void {
        const p: *H2Proxy = @alignCast(@fieldParentPtr("handler", handler));
        if (!request.method.eql(.connect)) {
            response.status = .method_not_allowed;
            return response.end(io);
        }
        _ = p.connects.fetchAdd(1, .monotonic);
        try io.sleep(p.late, .awake);
        if (p.require) |want| {
            const shown = request.headers.get("proxy-authorization") orelse "";
            if (!std.mem.eql(u8, shown, want)) {
                response.status = .proxy_auth_required;
                try response.header("Proxy-Authenticate", "Basic realm=\"tunnel\"");
                return response.end(io);
            }
            _ = p.authorized.fetchAdd(1, .monotonic);
        }
        const colon = std.mem.findScalarLast(u8, request.target, ':').?;
        const port = try std.fmt.parseInt(u16, request.target[colon + 1 ..], 10);
        const address = try Io.net.IpAddress.parse(request.target[0..colon], port);
        const stream = try address.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var taken = try response.hijack(io);
        var up: Io.Future(void) = try io.concurrent(pass, .{ io, taken.reader, stream });
        defer up.cancel(io);
        var from_buffer: [16 << 10]u8 = undefined;
        var from = stream.reader(io, &from_buffer);
        while (true) {
            const n = from.interface.stream(taken.writer, .unlimited) catch break;
            if (n == 0) continue;
            taken.flush() catch break;
        }
    }

    fn pass(io: Io, from: *Io.Reader, stream: Io.net.Stream) void {
        var to_buffer: [16 << 10]u8 = undefined;
        var to = stream.writer(io, &to_buffer);
        while (true) {
            _ = from.stream(&to.interface, .unlimited) catch return;
            to.interface.flush() catch return;
        }
    }

    const Running = struct {
        server: serving.Server,
        listener: Io.net.Server,
        task: Io.Future(serving.Server.ServeError!void),
        port: u16,

        fn start(gpa: Allocator, io: Io, p: *H2Proxy, r: *Running) !void {
            return r.startOn(gpa, io, .{ .h2c = .only }, &p.handler);
        }

        fn startOn(r: *Running, gpa: Allocator, io: Io, options: serving.Server.Options, handler: *serving.Server.Handler) !void {
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, handler, options);
            r.task = io.concurrent(serving.Server.serve, .{ &r.server, io, &r.listener }) catch return error.SkipZigTest;
        }

        fn stop(r: *Running, io: Io) void {
            r.server.shutdown(io);
            r.task.await(io) catch |err| std.debug.print("the proxy's serve ended with {t}\n", .{err});
            r.server.deinit(io);
            r.listener.deinit(io);
        }
    };
};

fn throughH2Proxy(gpa: Allocator, io: Io, proxy_url: []const u8, trust: cloak.Trust.Snapshot, target_port: u16, diagnostics: ?*Diagnostics) ![]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var proxy = try Proxy.parse(arena_state.allocator(), proxy_url, .lowercase);
    proxy.http2 = true;
    var client: Client = .init(gpa, .{ .tls = .{ .trust = trust }, .proxy = .{ .fixed = proxy } });
    defer client.deinit(io);
    return fetch(gpa, io, &client, target_port, diagnostics);
}

test "TLS to the server runs inside a CONNECT stream of an HTTP/2 proxy" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    var target = try openssl.SServer.start(gpa, io, pki, .{});
    defer target.stop(io);
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var h2_proxy: H2Proxy = .{};
    var running: H2Proxy.Running = undefined;
    try H2Proxy.Running.start(gpa, io, &h2_proxy, &running);
    defer running.stop(io);
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}", .{running.port});
    const page = try throughH2Proxy(gpa, io, url, trust, target.port, null);
    defer gpa.free(page);
    try testing.expect(std.mem.find(u8, page, "Protocol") != null);
    try expect.equal(@as(u32, 1), h2_proxy.connects.load(.monotonic));
}

test "an HTTP/2 proxy that asks is answered on a new connection, and one that refuses says so" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    var target = try openssl.SServer.start(gpa, io, pki, .{});
    defer target.stop(io);
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var h2_proxy: H2Proxy = .{ .require = "Basic dXNlcjpzZWNyZXQ=" };
    var running: H2Proxy.Running = undefined;
    try H2Proxy.Running.start(gpa, io, &h2_proxy, &running);
    defer running.stop(io);
    var url_buf: [96]u8 = undefined;
    const answered = try std.mem.print(&url_buf, "http://user:secret@127.0.0.1:{d}", .{running.port});
    const page = try throughH2Proxy(gpa, io, answered, trust, target.port, null);
    defer gpa.free(page);
    try expect.equal(@as(u32, 1), h2_proxy.authorized.load(.monotonic));
    // No credential to answer with: the proxy's 407 is the failure.
    var bare_buf: [64]u8 = undefined;
    const bare = try std.mem.print(&bare_buf, "http://127.0.0.1:{d}", .{running.port});
    var diagnostics: Diagnostics = .{};
    try expect.failure(error.ProxyAuthenticationRequired, throughH2Proxy(gpa, io, bare, trust, target.port, &diagnostics));
    try expect.equal(@as(?u16, 407), diagnostics.proxy_status);
}

test "a proxy named http2 that does not speak it fails, and is not asked again over HTTP/1.1" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const pki = try openssl.Pki.make(gpa, std.testing.io);
            defer pki.destroy();
            const trust = try trusting(std.testing.io, pki, "server.pem");
            defer trust.deinit();
            // An HTTP/1.1 proxy given HTTP/2's preface: it never answers a CONNECT.
            const http1 = try TestProxy.start(gpa, io, .{});
            defer http1.stop();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}", .{http1.port});
            var arena_state: std.heap.ArenaAllocator = .init(gpa);
            defer arena_state.deinit();
            var proxy = try Proxy.parse(arena_state.allocator(), url, .lowercase);
            proxy.http2 = true;
            var client: Client = .init(gpa, .{
                .tls = .{ .trust = trust },
                .proxy = .{ .fixed = proxy },
                .timeouts = .{ .handshake = .fromMilliseconds(500) },
            });
            defer client.deinit(io);
            var page_url_buf: [64]u8 = undefined;
            const page_url = try std.mem.print(&page_url_buf, "https://127.0.0.1:{d}/", .{http1.port});
            if (client.send(io, .{ .url = page_url })) |response| {
                var unexpected = response;
                unexpected.deinit(io);
                return error.TestUnexpectedResult;
            } else |_| {}
            const log = try http1.lines(gpa);
            defer gpa.free(log);
            try expect.equal(@as(?usize, null), std.mem.find(u8, log, "CONNECT"));
        }
    }.inSim, .{});
}

test "an HTTP/2 proxy that does not answer a CONNECT is given up on at the limit there is, by its name" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var h2_proxy: H2Proxy = .{ .late = .fromSeconds(5) };
            var running: H2Proxy.Running = undefined;
            try H2Proxy.Running.start(gpa, io, &h2_proxy, &running);
            defer running.stop(io);
            var arena_state: std.heap.ArenaAllocator = .init(gpa);
            defer arena_state.deinit();
            var url_buf: [64]u8 = undefined;
            var proxy = try Proxy.parse(arena_state.allocator(), try std.mem.print(&url_buf, "http://127.0.0.1:{d}", .{running.port}), .lowercase);
            proxy.http2 = true;
            const limit: Io.Duration = .fromMilliseconds(200);
            const cases = [_]struct { Client.Options, Io.Timeout, Diagnostics.Timeout }{
                .{ .{ .timeouts = .{ .handshake = limit } }, .none, .handshake },
                .{ .{ .timeouts = .{ .handshake = null } }, .{ .duration = .{ .raw = limit, .clock = .awake } }, .deadline },
                .{ .{ .timeouts = .{ .handshake = null, .activity = limit } }, .none, .activity },
            };
            for (cases) |case| {
                var options = case[0];
                options.proxy = .{ .fixed = proxy };
                options.tls = .{ .verify = .none };
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(error.TimedOut, client.send(io, .{ .url = "https://127.0.0.1:1/", .timeout = case[1], .diagnostics = &diagnostics }));
                try expect.equal(Diagnostics.Stage.tunnel, diagnostics.stage);
                try expect.equal(@as(?Diagnostics.Timeout, case[2]), diagnostics.timeout);
            }
        }
    }.inSim, .{});
}

fn echoBody(io: Io, request: *serving.Request, response: *serving.Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(4 << 20));
    defer testing.allocator.free(body);
    const w = try response.writer(io);
    try w.writeAll(body);
    try response.end(io);
}

test "an https HTTP/2 proxy carries a body past the flow-control windows, both ways" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const pki = try openssl.Pki.make(gpa, std.testing.io);
            defer pki.destroy();
            const cert = try pki.read(std.testing.io, "server-ec.pem");
            defer gpa.free(cert);
            const key_pem = try pki.read(std.testing.io, "server-ec.key");
            defer gpa.free(key_pem);
            const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
            defer key.deinit();
            var identity = try cloak.Identity.initPem(gpa, cert, key, .{});
            defer identity.deinit();
            var builder: cloak.Trust = .init(gpa);
            defer builder.deinit();
            try builder.addPem(cert, .{});
            var trust = try builder.freeze();
            defer trust.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};

            var target: H2Proxy.Running = undefined;
            try target.startOn(gpa, io, .{ .tls = .{ .credentials = .{ .fixed = &credentials } } }, serving.Server.Handler.of(echoBody));
            defer target.stop(io);
            var h2_proxy: H2Proxy = .{};
            var proxying: H2Proxy.Running = undefined;
            try proxying.startOn(gpa, io, .{ .tls = .{ .credentials = .{ .fixed = &credentials } } }, &h2_proxy.handler);
            defer proxying.stop(io);

            var arena_state: std.heap.ArenaAllocator = .init(gpa);
            defer arena_state.deinit();
            var proxy_url_buf: [64]u8 = undefined;
            var proxy = try Proxy.parse(arena_state.allocator(), try std.mem.print(&proxy_url_buf, "https://127.0.0.1:{d}", .{proxying.port}), .lowercase);
            proxy.http2 = true;
            var client: Client = .init(gpa, .{ .tls = .{ .trust = trust }, .proxy = .{ .fixed = proxy } });
            defer client.deinit(io);

            const sent = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(sent);
            for (sent, 0..) |*b, i| b.* = @truncate(i *% 31);
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{target.port});
            // A second round reuses the tunnel the first left in the pool.
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = url, .method = .post, .body = .{ .bytes = sent } });
                defer response.deinit(io);
                // The other end is the proxy.
                try expect.equal(proxying.port, response.peer.?.getPort());
                const back = try response.collect(gpa, io, .limited(2 << 20));
                defer gpa.free(back);
                try expect.equalSlices(u8, sent, back);
            }
            try expect.equal(@as(u32, 1), h2_proxy.connects.load(.monotonic));
        }
    }.inSim, .{});
}

test "an https proxy named http2 that does not agree h2 by ALPN is refused by name" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    // `openssl s_server` given no `-alpn` agrees nothing.
    var no_alpn = try openssl.SServer.start(gpa, io, pki, .{});
    defer no_alpn.stop(io);
    const trust = try trusting(io, pki, "server.pem");
    defer trust.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}", .{no_alpn.port});
    try expect.failure(error.ProxyProtocolError, throughH2Proxy(gpa, io, url, trust, no_alpn.port, null));
}

test "a handshake that does not come is given up on at the handshake timeout" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .silent = true }));
            defer server.stop();
            var client: Client = .init(gpa, .{ .tls = .{ .verify = .none }, .timeouts = .{ .handshake = .fromMilliseconds(100) } });
            defer client.deinit(io);
            var diagnostics: Diagnostics = .{};
            try expect.failure(error.TimedOut, fetch(gpa, io, &client, server.port, &diagnostics));
            try expect.equal(Diagnostics.Timeout.handshake, diagnostics.timeout.?);
            try expect.equal(Diagnostics.Stage.tls, diagnostics.stage);
            try expect.equal(@as(u32, 0), client.stats().idle);
        }
    }.inSim, .{});
}

test "a session's secrets go to the key log the client was given, and nowhere else" {
    // Interop with openssl's s_server, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const io = test_io.io();
    const pki = try openssl.Pki.make(gpa, io);
    defer pki.destroy();
    var server = try openssl.SServer.start(gpa, io, pki, .{ .version = "-tls1_3" });
    defer server.stop(io);
    var log: Io.Writer.Allocating = .init(gpa);
    defer log.deinit();
    var client: Client = .init(gpa, .{ .tls = .{ .verify = .none, .key_log = &log.writer } });
    defer client.deinit(io);
    const page = try fetch(gpa, io, &client, server.port, null);
    gpa.free(page);
    try testing.expect(std.mem.find(u8, log.written(), "CLIENT_HANDSHAKE_TRAFFIC_SECRET ") != null);
    try testing.expect(std.mem.find(u8, log.written(), "CLIENT_TRAFFIC_SECRET_0 ") != null);
}

/// A TLS server for one exchange: it answers the first request's head with
/// `answer` and then ends the connection, with close_notify first when
/// `close_notify` says, else with the socket's bare close.
const OneAnswer = struct {
    listener: Io.net.Server,
    credentials: []const cloak.tls.Credential,
    answer: []const u8,
    close_notify: bool,

    fn serve(s: *OneAnswer, io: Io) void {
        const gpa = testing.allocator;
        const stream = s.listener.accept(io) catch return;
        defer stream.close(io);
        const n = tls.record_buffer_len;
        const buffers = gpa.alloc(u8, 4 * n) catch return;
        defer gpa.free(buffers);
        var socket_in = stream.reader(io, buffers[0..n]);
        var socket_out = stream.writer(io, buffers[n..][0..n]);
        var session: cloak.tls.Session = undefined;
        session.accept(gpa, io, .fromStream(&socket_in), .fromStream(&socket_out), buffers[2 * n ..][0..n], buffers[3 * n ..][0..n], .{ .credentials = s.credentials }) catch return;
        defer session.deinit();
        const in = session.reader();
        while (std.mem.find(u8, in.buffered(), "\r\n\r\n") == null) in.fillMore() catch return;
        const out = session.writer();
        out.writeAll(s.answer) catch return;
        out.flush() catch return;
        socket_out.interface.flush() catch return;
        if (s.close_notify) session.finish() catch return;
    }
};

test "a body to the connection's end over TLS is whole only when close_notify ends it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const pki = try openssl.Pki.make(gpa, std.testing.io);
            defer pki.destroy();
            const cert = try pki.read(std.testing.io, "server-ec.pem");
            defer gpa.free(cert);
            const key_pem = try pki.read(std.testing.io, "server-ec.key");
            defer gpa.free(key_pem);
            const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
            defer key.deinit();
            var identity = try cloak.Identity.initPem(gpa, cert, key, .{});
            defer identity.deinit();
            var builder: cloak.Trust = .init(gpa);
            defer builder.deinit();
            try builder.addPem(cert, .{});
            var trust = try builder.freeze();
            defer trust.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};

            for ([_]bool{ true, false }) |close_notify| {
                var server: OneAnswer = .{
                    .listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true }),
                    .credentials = &credentials,
                    .answer = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it",
                    .close_notify = close_notify,
                };
                defer server.listener.deinit(io);
                var task = io.concurrent(OneAnswer.serve, .{ &server, io }) catch return error.SkipZigTest;
                defer task.cancel(io);
                var client: Client = .init(gpa, .{ .tls = .{ .trust = trust } });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{server.listener.socket.address.getPort()});
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                if (close_notify) {
                    const body = try response.collect(gpa, io, .limited(1 << 10));
                    defer gpa.free(body);
                    try testing.expectEqualStrings("all of it", body);
                } else {
                    // A bare close may be anyone's: the body may have been cut.
                    try expect.failure(error.BodyIncomplete, response.collect(gpa, io, .limited(1 << 10)));
                }
            }
        }
    }.inSim, .{});
}

/// A key log whose write waits for `release` (a cancellation point), and says when it is entered.
const WaitingLog = struct {
    io: Io,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    writer: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *WaitingLog = @fieldParentPtr("writer", w);
        self.entered.set(self.io);
        self.release.wait(self.io) catch return error.WriteFailed;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        return n + data[data.len - 1].len * splat;
    }

    fn releaseLater(log: *WaitingLog, io: Io) void {
        io.sleep(.fromMilliseconds(150), .awake) catch {}; // the release comes either way
        log.release.set(io);
    }
};

fn sendOnce(client: *Client, io: Io, url: []const u8) !void {
    var response = try client.send(io, .{ .url = url });
    response.deinit(io);
}

test "a cancel that lands while the key log writes is the handshake's cancel, not the key log's" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const pki = try openssl.Pki.make(gpa, std.testing.io);
            defer pki.destroy();
            const cert = try pki.read(std.testing.io, "server-ec.pem");
            defer gpa.free(cert);
            const key_pem = try pki.read(std.testing.io, "server-ec.key");
            defer gpa.free(key_pem);
            const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
            defer key.deinit();
            var identity = try cloak.Identity.initPem(gpa, cert, key, .{});
            defer identity.deinit();
            var builder: cloak.Trust = .init(gpa);
            defer builder.deinit();
            try builder.addPem(cert, .{});
            var trust = try builder.freeze();
            defer trust.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};
            var server: OneAnswer = .{
                .listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true }),
                .credentials = &credentials,
                .answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                .close_notify = true,
            };
            defer server.listener.deinit(io);
            var task = io.concurrent(OneAnswer.serve, .{ &server, io }) catch return error.SkipZigTest;
            defer task.cancel(io);
            var log: WaitingLog = .{ .io = io };
            var client: Client = .init(gpa, .{ .tls = .{ .trust = trust, .key_log = &log.writer } });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{server.listener.socket.address.getPort()});
            var sending = io.concurrent(sendOnce, .{ &client, io, url }) catch return error.SkipZigTest;
            // The first key-log line is being written; the task is canceled there.
            log.entered.waitUncancelable(io);
            var releaser = io.concurrent(WaitingLog.releaseLater, .{ &log, io }) catch return error.SkipZigTest;
            defer releaser.await(io);
            try expect.failure(error.Canceled, sending.cancel(io));
        }
    }.inSim, .{});
}

/// Echoes a body, and counts the requests that reached it.
const Counting = struct {
    requests: std.atomic.Value(u32) = .init(0),
    handler: serving.Server.Handler = .{ .handleFn = handle },

    fn handle(handler: *serving.Server.Handler, io: Io, request: *serving.Request, response: *serving.Response) anyerror!void {
        const c: *Counting = @alignCast(@fieldParentPtr("handler", handler));
        _ = c.requests.fetchAdd(1, .monotonic);
        return echoBody(io, request, response);
    }
};

/// A POST of `sent` to `url`, answered 200 with the same bytes.
fn postEcho(client: *Client, io: Io, url: []const u8, sent: []const u8) !void {
    const gpa = testing.allocator;
    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = sent } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    const back = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(back);
    try testing.expectEqualStrings(sent, back);
}

test "a TLS connection the server closed while idle is replaced before a POST goes on it: direct, through a TLS proxy, and through an HTTP/2 one" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            const Through = enum { nothing, tls_proxy, http2_proxy };
            for (std.enums.values(Through)) |through| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("through {t}, HTTP/2 to the target: {}\n", .{ through, http2 });
                var counting: Counting = .{};
                var target: H2Proxy.Running = undefined;
                try target.startOn(gpa, io, .{ .http2 = http2, .tls = .{ .credentials = .{ .fixed = &pki.credentials } }, .timeouts = .{ .idle = .fromMilliseconds(50) } }, &counting.handler);
                defer target.stop(io);
                var tunnels: H2Proxy = .{};
                var proxying: H2Proxy.Running = undefined;
                try proxying.startOn(gpa, io, .{ .http2 = through == .http2_proxy, .tls = .{ .credentials = .{ .fixed = &pki.credentials } } }, &tunnels.handler);
                defer proxying.stop(io);
                var arena_state: std.heap.ArenaAllocator = .init(gpa);
                defer arena_state.deinit();
                var proxy_url_buf: [64]u8 = undefined;
                var proxy = try Proxy.parse(arena_state.allocator(), try std.mem.print(&proxy_url_buf, "https://127.0.0.1:{d}", .{proxying.port}), .lowercase);
                proxy.http2 = through == .http2_proxy;
                var options: Client.Options = .{ .tls = .{ .trust = pki.trust } };
                if (through != .nothing) options.proxy = .{ .fixed = proxy };
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{target.port});
                try postEcho(&client, io, url, "first");
                const opened = client.stats().connections_opened;
                try io.sleep(.fromMilliseconds(200), .awake);
                try postEcho(&client, io, url, "after the close");
                try expect.equal(2 * opened, client.stats().connections_opened);
                try expect.equal(@as(u64, 0), client.stats().reused);
                try expect.equal(@as(u32, 2), counting.requests.load(.monotonic));
                try expect.equal(@as(u32, if (through == .nothing) 0 else 2), tunnels.connects.load(.monotonic));
            };
        }
    }.inSim, .{});
}

/// A TLS server whose every answer has a record of TLS's own behind it, sent
/// once the client has read the answer: new keys, which to a look at the
/// socket are bytes like any other. Its connection's third answer has
/// close_notify behind that.
const Rekeying = struct {
    listener: Io.net.Server,
    credentials: []const cloak.tls.Credential,
    connections: std.atomic.Value(u32) = .init(0),
    requests: std.atomic.Value(u32) = .init(0),
    failure: ?anyerror = null,

    fn serve(s: *Rekeying, io: Io) void {
        for (0..2) |_| {
            const stream = s.listener.accept(io) catch return;
            defer stream.close(io);
            _ = s.connections.fetchAdd(1, .monotonic);
            s.converse(io, stream) catch |err| {
                // The client closes the last connection when the test ends.
                if (s.connections.load(.monotonic) == 1) s.failure = err;
                return;
            };
        }
    }

    fn converse(s: *Rekeying, io: Io, stream: Io.net.Stream) !void {
        const gpa = testing.allocator;
        const n = tls.record_buffer_len;
        const buffers = try gpa.alloc(u8, 4 * n);
        defer gpa.free(buffers);
        var socket_in = stream.reader(io, buffers[0..n]);
        var socket_out = stream.writer(io, buffers[n..][0..n]);
        var session: cloak.tls.Session = undefined;
        try session.accept(gpa, io, .fromStream(&socket_in), .fromStream(&socket_out), buffers[2 * n ..][0..n], buffers[3 * n ..][0..n], .{ .credentials = s.credentials });
        defer session.deinit();
        const in = session.reader();
        for (0..3) |_| {
            while (std.mem.find(u8, in.buffered(), "\r\n\r\nbody") == null) try in.fillMore();
            in.tossBuffered();
            _ = s.requests.fetchAdd(1, .monotonic);
            try session.writer().writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody");
            try session.writer().flush();
            try io.sleep(.fromMilliseconds(20), .awake);
            try session.keyUpdate(false);
        }
        try session.finish();
    }
};

test "a record of TLS's own leaves a kept connection usable, and a close behind one is seen" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            var server: Rekeying = .{
                .listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true }),
                .credentials = &pki.credentials,
            };
            defer server.listener.deinit(io);
            var task = io.concurrent(Rekeying.serve, .{ &server, io }) catch return error.SkipZigTest;
            defer task.cancel(io);
            var client: Client = .init(testing.allocator, .{ .tls = .{ .trust = pki.trust } });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{server.listener.socket.address.getPort()});
            for ([_]u64{ 1, 1, 1, 2 }) |opened| {
                try postEcho(&client, io, url, "body");
                try expect.equal(opened, client.stats().connections_opened);
                try io.sleep(.fromMilliseconds(100), .awake);
            }
            try expect.equal(@as(u64, 2), client.stats().reused);
            try expect.equal(@as(u32, 4), server.requests.load(.monotonic));
            if (server.failure) |err| return err;
        }
    }.inSim, .{});
}

/// A TLS server of HTTP/1.1 that answers a `GET` whole, and any other request
/// from its head alone, with a 413 in two records. Then it reads nothing more,
/// and the connection stays open.
const DeafTls = struct {
    credentials: []const cloak.tls.Credential,
    asked: std.atomic.Value(u32) = .init(0),
    group: Io.Group = .init,

    fn serve(s: *DeafTls, io: Io, listener: *Io.net.Server) void {
        defer s.group.cancel(io);
        while (true) {
            const stream = listener.accept(io) catch return;
            s.group.concurrent(io, converse, .{ s, io, stream }) catch stream.close(io);
        }
    }

    fn converse(s: *DeafTls, io: Io, stream: Io.net.Stream) void {
        defer stream.close(io);
        // Ended by the client's close, or by the test's cancel.
        s.answer(io, stream) catch return;
    }

    fn answer(s: *DeafTls, io: Io, stream: Io.net.Stream) !void {
        const gpa = testing.allocator;
        const n = tls.record_buffer_len;
        const buffers = try gpa.alloc(u8, 4 * n);
        defer gpa.free(buffers);
        var socket_in = stream.reader(io, buffers[0..n]);
        var socket_out = stream.writer(io, buffers[n..][0..n]);
        var session: cloak.tls.Session = undefined;
        try session.accept(gpa, io, .fromStream(&socket_in), .fromStream(&socket_out), buffers[2 * n ..][0..n], buffers[3 * n ..][0..n], .{ .credentials = s.credentials });
        defer session.deinit();
        const in = session.reader();
        const out = session.writer();
        while (true) {
            const end = while (true) {
                if (std.mem.find(u8, in.buffered(), "\r\n\r\n")) |at| break at + 4;
                try in.fillMore();
            };
            if (!std.mem.startsWith(u8, in.buffered(), "GET ")) break;
            in.toss(end);
            try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody");
            try out.flush();
            try socket_out.interface.flush();
        }
        _ = s.asked.fetchAdd(1, .monotonic);
        for ([_][]const u8{ "HTTP/1.1 4", "13 Content Too Large\r\nContent-Length: 0\r\n\r\n" }) |piece| {
            // Each record is there for a look or two before the next.
            try io.sleep(.fromMilliseconds(250), .awake);
            try out.writeAll(piece);
            try out.flush();
            try socket_out.interface.flush();
        }
        try io.sleep(.fromSeconds(60 * 60), .awake);
    }
};

test "an answer over TLS ends the body its server stopped reading, direct and through an HTTP/2 proxy" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            const body = try gpa.alloc(u8, 8 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            for ([_]bool{ false, true }) |tunneled| {
                errdefer std.debug.print("through an HTTP/2 proxy: {}\n", .{tunneled});
                var tunnels: H2Proxy = .{};
                var proxying: H2Proxy.Running = undefined;
                try proxying.startOn(gpa, io, .{ .tls = .{ .credentials = .{ .fixed = &pki.credentials } } }, &tunnels.handler);
                defer proxying.stop(io);
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
                defer listener.deinit(io);
                var server: DeafTls = .{ .credentials = &pki.credentials };
                // Ended before the proxy, whose tunnels wait on it.
                var serving_task = io.concurrent(DeafTls.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
                defer serving_task.cancel(io);
                var arena_state: std.heap.ArenaAllocator = .init(gpa);
                defer arena_state.deinit();
                var proxy_url_buf: [64]u8 = undefined;
                var proxy = try Proxy.parse(arena_state.allocator(), try std.mem.print(&proxy_url_buf, "https://127.0.0.1:{d}", .{proxying.port}), .lowercase);
                proxy.http2 = true;
                // A body that waits for a server that reads no more fails here.
                var options: Client.Options = .{ .tls = .{ .trust = pki.trust }, .timeouts = .{ .activity = .fromSeconds(10) } };
                if (tunneled) options.proxy = .{ .fixed = proxy };
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
                {
                    var response = try client.send(io, .{ .method = .put, .url = url, .body = .{ .bytes = body } });
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                const opened = client.stats().connections_opened;
                {
                    var outgoing = try client.begin(io, .{ .method = .post, .url = url });
                    defer outgoing.deinit(io);
                    try outgoing.writer().writeAll(body);
                    var response = try outgoing.finish(io);
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                // Part of a body is on each connection: the next request has another.
                const page = try fetch(gpa, io, &client, listener.socket.address.getPort(), null);
                defer gpa.free(page);
                try testing.expectEqualStrings("body", page);
                try expect.equal(3 * opened, client.stats().connections_opened);
                try expect.equal(@as(u32, 2), server.asked.load(.monotonic));
                try expect.equal(@as(u32, if (tunneled) 3 else 0), tunnels.connects.load(.monotonic));
            }
        }
    }.inSim, .{});
}
