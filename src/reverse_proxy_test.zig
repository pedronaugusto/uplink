//! The reverse proxy between uplink's own client and servers, over
//! loopback: what goes upstream, what comes back, bytes as they came both
//! ways, and the statuses a failing upstream is answered with.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const repeat = @import("shakedown").corpus.repeat;
const test_io = @import("testing/io.zig");
const ReverseProxy = @import("ReverseProxy.zig");
const Networks = @import("net/Networks.zig");
const Trial = @import("server/Trial.zig");
const ws = @import("ws.zig");
const Client = @import("client/Client.zig");
const CookieJar = @import("client/CookieJar.zig");
const Server = @import("server/Server.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");
const Cors = @import("server/Cors.zig");
const Router = @import("server/Router.zig");
const Scripted = @import("testing/Server.zig");

const Running = struct {
    server: Server,
    listener: Io.net.Server,
    task: Io.Future(Server.ServeError!void),
    port: u16,

    fn start(gpa: std.mem.Allocator, options: Server.Options, handler: *Server.Handler) !*Running {
        const io = test_io.io();
        const r = try gpa.create(Running);
        errdefer gpa.destroy(r);
        r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        errdefer r.listener.deinit(io);
        r.port = r.listener.socket.address.getPort();
        r.server = .init(gpa, handler, options);
        r.task = io.concurrent(Server.serve, .{ &r.server, io, &r.listener }) catch return error.SkipZigTest;
        return r;
    }

    fn stop(r: *Running) void {
        const io = test_io.io();
        r.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        r.task.await(io) catch {};
        r.server.deinit(io);
        r.listener.deinit(io);
        testing.allocator.destroy(r);
    }

    fn url(r: *const Running, buffer: []u8, path: []const u8) []const u8 {
        return std.mem.print(buffer, "http://127.0.0.1:{d}{s}", .{ r.port, path }) catch unreachable; // unreachable: callers pass room for a URL
    }

    fn wsUrl(r: *const Running, buffer: []u8, path: []const u8) []const u8 {
        return std.mem.print(buffer, "ws://127.0.0.1:{d}{s}", .{ r.port, path }) catch unreachable; // unreachable: callers pass room for a URL
    }

    /// Send `bytes` and read until the server ends the connection.
    fn raw(r: *const Running, gpa: std.mem.Allocator, bytes: []const u8) ![]u8 {
        const io = test_io.io();
        const address = try Io.net.IpAddress.parse("127.0.0.1", r.port);
        const stream = try address.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wbuf: [1024]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll(bytes);
        try w.interface.flush();
        var rbuf: [4096]u8 = undefined;
        var rd = stream.reader(io, &rbuf);
        return rd.interface.allocRemaining(gpa, .limited(1 << 20)) catch |err| switch (err) {
            error.ReadFailed => gpa.dupe(u8, ""),
            else => |e| e,
        };
    }
};

/// Where every test's client is: the one the tests trust.
const near: Networks = .{ .ranges = &.{.of("127.0.0.0/8")} };

/// An upstream, a proxy in front of it, and the client the proxy sends
/// through.
const Fixture = struct {
    upstream: *Running,
    front: *Running,
    client: Client,
    proxy: ReverseProxy,
    upstream_url: [64]u8,

    /// The three between them: which end speaks HTTP/2, from the first byte, and the
    /// windows of the proxy's connections to the upstream.
    const Speaks = struct { front: bool = false, upstream: bool = false, windows: @import("client/Shared.zig").Http2Settings = .{} };

    fn start(f: *Fixture, handler: *Server.Handler, path: []const u8, options: ReverseProxy.Options) !void {
        return f.startIn(.{}, handler, path, options);
    }

    fn startIn(f: *Fixture, speaks: Speaks, handler: *Server.Handler, path: []const u8, options: ReverseProxy.Options) !void {
        const gpa = testing.allocator;
        f.upstream = try Running.start(gpa, .{ .h2c = if (speaks.upstream) .only else .off }, handler);
        errdefer f.upstream.stop();
        f.client = .init(gpa, .{ .http2 = if (speaks.upstream) .prior_knowledge else .off, .http2_settings = speaks.windows });
        errdefer f.client.deinit(test_io.io());
        var with = options;
        with.upstream = f.upstream.url(&f.upstream_url, path);
        f.proxy = try .init(gpa, &f.client, with);
        f.front = try Running.start(gpa, .{ .h2c = if (speaks.front) .only else .off }, &f.proxy.handler);
    }

    fn stop(f: *Fixture) void {
        f.front.stop();
        f.client.deinit(test_io.io());
        f.upstream.stop();
    }
};

/// Answer with what came: the request line's method and target, every
/// field, a blank line, the body.
fn describe(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    const w = try response.writer(io);
    try w.print("{s} {s}\n", .{ request.method.name, request.target });
    for (request.headers.fields) |f| try w.print("{s}: {s}\n", .{ f.name, f.value });
    try w.print("\n{s}", .{body});
    try response.end(io);
}

fn sent(gpa: std.mem.Allocator, client: *Client, io: Io, request: @import("client/Request.zig")) ![]u8 {
    var response = try client.send(io, request);
    defer response.deinit(io);
    return response.collect(gpa, io, .limited(1 << 20));
}

/// The lines of `seen` that name `field`, one after the other.
fn linesOf(buffer: []u8, seen: []const u8, field: []const u8) []const u8 {
    var w: Io.Writer = .fixed(buffer);
    var lines = std.mem.splitScalar(u8, seen, '\n');
    while (lines.next()) |line| if (std.ascii.startsWithIgnoreCase(line, field) and line.len > field.len and line[field.len] == ':') {
        w.print("{s}|", .{line[field.len + 2 ..]}) catch unreachable; // unreachable: the tests pass room for their fields
    };
    return w.buffered();
}

test "who asked is said by the proxy, and by those before it only when they are trusted" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const from: Io.net.IpAddress = try .parse("192.0.2.9", 5000);
            const from6: Io.net.IpAddress = try .parse("2001:db8::9", 5000);
            const upstream = try Running.start(gpa, .{}, .of(describe));
            defer upstream.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = upstream.url(&url_buf, "");
            const claims: []const std.http.Header = &.{
                .{ .name = "Forwarded", .value = "for=198.51.100.1" },
                .{ .name = "X-Forwarded-For", .value = "198.51.100.1" },
                .{ .name = "X-Forwarded-Host", .value = "first.example" },
                .{ .name = "X-Forwarded-Proto", .value = "https" },
                .{ .name = "X-Forwarded-Port", .value = "443" },
            };
            const here = "for=\"192.0.2.9:5000\";host=a.example;proto=http|";
            const Case = struct { how: ReverseProxy.Forwarded = .both, trusted: bool = false, remote: ?Io.net.IpAddress, headers: []const std.http.Header = &.{}, forwarded: []const u8, for_: []const u8, host: []const u8, proto: []const u8, port: []const u8 = "" };
            for ([_]Case{
                .{ .remote = from, .forwarded = here, .for_ = "192.0.2.9|", .host = "a.example|", .proto = "http|" },
                .{ .remote = from6, .forwarded = "for=\"[2001:db8::9]:5000\";host=a.example;proto=http|", .for_ = "2001:db8::9|", .host = "a.example|", .proto = "http|" },
                .{ .remote = null, .forwarded = "for=unknown;host=a.example;proto=http|", .for_ = "", .host = "a.example|", .proto = "http|" },
                .{ .remote = from, .headers = claims, .forwarded = here, .for_ = "192.0.2.9|", .host = "a.example|", .proto = "http|" },
                .{ .remote = from, .headers = claims, .trusted = true, .forwarded = "for=198.51.100.1|" ++ here, .for_ = "198.51.100.1|192.0.2.9|", .host = "first.example|", .proto = "https|", .port = "443|" },
                .{ .remote = from6, .headers = claims, .trusted = true, .forwarded = "for=\"[2001:db8::9]:5000\";host=a.example;proto=http|", .for_ = "2001:db8::9|", .host = "a.example|", .proto = "http|" },
                .{ .remote = from, .headers = claims, .how = .standard, .forwarded = here, .for_ = "", .host = "", .proto = "" },
                .{ .remote = from, .headers = claims, .how = .x_forwarded, .forwarded = "", .for_ = "192.0.2.9|", .host = "a.example|", .proto = "http|" },
                .{ .remote = from, .headers = claims, .how = .none, .forwarded = "", .for_ = "", .host = "", .proto = "" },
                .{ .remote = from, .headers = claims, .how = .none, .trusted = true, .forwarded = "for=198.51.100.1|", .for_ = "198.51.100.1|", .host = "first.example|", .proto = "https|", .port = "443|" },
            }, 0..) |case, i| {
                errdefer std.debug.print("case: {d}\n", .{i});
                var proxy: ReverseProxy = try .init(gpa, &client, .{
                    .upstream = url,
                    .forwarded = case.how,
                    .trusted = if (case.trusted) .{ .ranges = &.{.of("192.0.2.0/24")} } else .none,
                });
                var got = try Trial.run(gpa, io, &proxy.handler, .{ .host = "a.example", .remote = case.remote, .headers = case.headers });
                defer got.deinit();
                var buf: [256]u8 = undefined;
                try testing.expectEqualStrings(case.forwarded, linesOf(&buf, got.body, "Forwarded"));
                try testing.expectEqualStrings(case.for_, linesOf(&buf, got.body, "X-Forwarded-For"));
                try testing.expectEqualStrings(case.host, linesOf(&buf, got.body, "X-Forwarded-Host"));
                try testing.expectEqualStrings(case.proto, linesOf(&buf, got.body, "X-Forwarded-Proto"));
                try testing.expectEqualStrings(case.port, linesOf(&buf, got.body, "X-Forwarded-Port"));
            }
        }
    }.inSim, .{});
}

/// Changes answers as `mode` says.
const Changing = struct {
    answered: ReverseProxy.Answered = .{ .answeredFn = change },
    mode: enum { fields, no_body, interim, fails, no_memory },

    fn change(a: *const ReverseProxy.Answered, _: Io, request: *const Request, answer: *ReverseProxy.Answer) anyerror!void {
        const c: *const Changing = @alignCast(@fieldParentPtr("answered", a));
        switch (c.mode) {
            .fields => {
                answer.status = .accepted;
                try answer.headers.append(answer.arena, .{ .name = "X-Path", .value = try std.mem.concat(answer.arena, u8, &.{ "was ", request.path }) });
            },
            .no_body => answer.status = .no_content,
            .interim => answer.status = .early_hints,
            .fails => return error.Unexpected,
            .no_memory => return error.OutOfMemory,
        }
    }
};

test "a hook changes an answer's status and fields before they go back, and its failure is a 500" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            var hook: Changing = .{ .mode = .fields };
            try f.start(.of(hello), "", .{ .upstream = undefined, .answered = &hook.answered });
            defer f.stop();
            for ([_]struct { @FieldType(Changing, "mode"), std.http.Status, []const u8 }{
                .{ .fields, .accepted, "hello" },
                .{ .no_body, .no_content, "" },
                .{ .interim, .internal_server_error, "" },
                .{ .fails, .internal_server_error, "" },
                .{ .no_memory, .internal_server_error, "" },
            }) |case| {
                hook.mode = case[0];
                errdefer std.debug.print("mode: {t}\n", .{case[0]});
                var got = try Trial.run(gpa, io, &f.proxy.handler, .{ .target = "/p" });
                defer got.deinit();
                try expect.equal(case[1], got.status);
                if (case[0] == .fields) try testing.expectEqualStrings("was /p", got.headers.get("x-path").?);
                if (case[0] == .fields or case[0] == .no_body) try testing.expectEqualStrings(case[2], got.body);
            }
        }
    }.inSim, .{});
}

/// Answers for the upstream, and says why it had to.
const Standing = struct {
    failed: ReverseProxy.Failed = .{ .failedFn = stand },
    fails: bool = false,

    fn stand(h: *const ReverseProxy.Failed, io: Io, _: *const Request, response: *Response, failure: ReverseProxy.Failure) anyerror!void {
        const s: *const Standing = @alignCast(@fieldParentPtr("failed", h));
        if (s.fails) return error.Unexpected;
        var buf: [64]u8 = undefined;
        try response.send(io, try std.mem.print(&buf, "{t} {t}", .{ failure.status, failure.err }));
    }
};

/// A switch nobody asked for.
fn switched(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", "echo");
    _ = try response.hijack(io);
}

/// Answers once the request's time, or a second, is over.
fn tardy(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromSeconds(1), .awake);
    try response.send(io, "late");
}

/// Gives each request `time` of its own before the proxy has it.
const Hurried = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    next: *Server.Handler,
    time: Io.Duration,

    fn handle(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const s: *Hurried = @alignCast(@fieldParentPtr("handler", h));
        request.limit(io, s.time);
        return s.next.handleFn(s.next, io, request, response);
    }
};

test "a hook answers for an upstream that could not, told why" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const gone = try Running.start(gpa, .{}, .of(hello));
            var gone_buf: [64]u8 = undefined;
            const gone_url = gone.url(&gone_buf, "");
            gone.stop();
            var hook: Standing = .{};
            for ([_]struct { *Server.Handler, bool, []const u8 }{
                .{ .of(hello), true, "bad_gateway ConnectionRefused" },
                .{ .of(switched), false, "bad_gateway InvalidAnswer" },
                .{ .of(tardy), false, "gateway_timeout TimedOut" },
            }) |case| {
                errdefer std.debug.print("wanted: {s}\n", .{case[2]});
                var f: Fixture = undefined;
                try f.start(case[0], "", .{ .upstream = undefined, .failed = &hook.failed });
                defer f.stop();
                var proxy = f.proxy;
                if (case[1]) proxy = try .init(gpa, &f.client, .{ .upstream = gone_url, .failed = &hook.failed });
                // The request's own time is the upstream's too, and its answer has more.
                var hurried: Hurried = .{ .next = &proxy.handler, .time = .fromMilliseconds(100) };
                hook.fails = false;
                {
                    var got = try Trial.run(gpa, io, &hurried.handler, .{});
                    defer got.deinit();
                    try testing.expect(std.mem.startsWith(u8, got.body, case[2][0..std.mem.findScalar(u8, case[2], ' ').?]));
                    if (!case[1]) try testing.expectEqualStrings(case[2], got.body);
                }
                hook.fails = true;
                var got = try Trial.run(gpa, io, &hurried.handler, .{});
                defer got.deinit();
                try expect.equal(std.http.Status.internal_server_error, got.status);
            }
        }
    }.inSim, .{});
}

/// Answers with the request's body, then its trailer as the answer's.
fn trailing(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    const w = try response.writer(io);
    try w.writeAll(body);
    try response.flush(io);
    if (request.trailers()) |t| for (t.fields) |f| try response.trailer(f.name, f.value);
    try response.end(io);
}

test "a request's trailer goes upstream after its body and the answer's comes back, in either version on either side" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]Fixture.Speaks{ .{}, .{ .front = true }, .{ .upstream = true }, .{ .front = true, .upstream = true } }) |speaks| {
                errdefer std.debug.print("HTTP/2 in front: {}, upstream: {}\n", .{ speaks.front, speaks.upstream });
                var f: Fixture = undefined;
                try f.startIn(speaks, .of(trailing), "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(gpa, .{ .http2 = if (speaks.front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var response = try client.send(io, .{
                    .method = .post,
                    .url = f.front.url(&buf, "/"),
                    .body = .{ .bytes = "the body" },
                    .trailers = .{ .fields = &.{ .{ .name = "X-Sum", .value = "8" }, .{ .name = "X-Forwarded-For", .value = "10.0.0.1" }, .{ .name = "Forwarded", .value = "for=10.0.0.1" } } },
                });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(64));
                defer gpa.free(body);
                try testing.expectEqualStrings("the body", body);
                const back = response.trailers().?;
                try testing.expectEqualStrings("8", back.get("x-sum").?);
                // Who asked is not for a trailer to say.
                try expect.equal(@as(usize, 1), back.count());
            }
        }
    }.inSim, .{});
}

/// Answers with the names of the fields that came never to be put in a table, those
/// of the trailer behind the head's, and sends one of its own so in both.
fn secretive(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(64));
    defer testing.allocator.free(body);
    response.never_index = &.{ "x-key", "x-sum" };
    try response.header("X-Key", "secret");
    try response.header("X-App", "1");
    const w = try response.writer(io);
    for (request.headers.fields) |f| if (f.never_index) try w.print("{s}|", .{f.name});
    try response.flush(io);
    if (request.trailers()) |t| for (t.fields) |f| if (f.never_index) try w.print("{s}|", .{f.name});
    try response.trailer("X-Sum", "8");
    try response.end(io);
}

test "a field that came never to be put in a table goes on so, both ways, in the head and in the trailer" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.startIn(.{ .front = true, .upstream = true }, .of(secretive), "", .{ .upstream = undefined });
            defer f.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{
                .method = .post,
                .url = f.front.url(&buf, "/"),
                .headers = &.{ .{ .name = "X-Token", .value = "secret" }, .{ .name = "X-App", .value = "1" } },
                .never_index = &.{ "x-token", "x-sum" },
                .body = .{ .bytes = "the body" },
                .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "8" }} },
            });
            defer response.deinit(io);
            for (response.headers.fields) |field| try expect.equal(std.mem.eql(u8, field.name, "x-key"), field.never_index);
            const body = try response.collect(gpa, io, .limited(64));
            defer gpa.free(body);
            try testing.expectEqualStrings("x-token|x-sum|", body);
            for (response.trailers().?.fields) |field| try testing.expect(field.never_index);
        }
    }.inSim, .{});
}

/// Takes early requests, but for those at `/waits`, which its server answers for it.
/// It would not do early what is asked for at `/once`, and says what it was told.
const Wary = struct {
    handler: Server.Handler = .{ .handleFn = handle, .takesEarlyFn = takes },

    fn handle(_: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const said = request.headers.get("early-data") orelse "";
        if (said.len != 0 and std.mem.eql(u8, request.path, "/once")) response.status = .too_early;
        try response.send(io, said);
    }

    fn takes(_: *Server.Handler, request: *const Request) bool {
        return !std.mem.eql(u8, request.path, "/waits");
    }
};

test "a request an earlier proxy took early goes on where the upstream knows of it, and its 425 comes back" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var wary: Wary = .{};
            const upstream = try Running.start(gpa, .{}, &wary.handler);
            defer upstream.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const Case = struct { early: bool, trusted: Networks = .none, headers: []const std.http.Header, target: []const u8 = "/", status: std.http.Status = .ok, said: []const u8 };
            const came: []const std.http.Header = &.{.{ .name = "Early-Data", .value = "1" }};
            for ([_]Case{
                .{ .early = true, .headers = &.{}, .said = "" },
                // From anybody: nobody has to be trusted for it.
                .{ .early = true, .headers = came, .said = "1" },
                // As it is from the proxy that is named for its word.
                .{ .early = true, .headers = came, .trusted = near, .said = "1" },
                // Named as the connection's own it counts none the less.
                .{ .early = true, .headers = &.{ came[0], .{ .name = "Connection", .value = "early-data" } }, .said = "1" },
                .{ .early = true, .headers = came, .target = "/once", .status = .too_early, .said = "1" },
                // An upstream of uplink's own says so of whatever its handler does not take.
                .{ .early = true, .headers = came, .target = "/waits", .status = .too_early, .said = "" },
                // The one value it has goes on, whatever came (RFC 8470 §5.1).
                .{ .early = true, .headers = &.{ .{ .name = "Early-Data", .value = "0" }, came[0] }, .said = "1" },
                // Answered here, and the upstream not asked.
                .{ .early = false, .headers = came, .status = .too_early, .said = "" },
            }, 0..) |case, i| for ([_]bool{ false, true }) |is_routed| {
                errdefer std.debug.print("case: {d}, behind a route that takes early requests: {}\n", .{ i, is_routed });
                const asked = upstream.server.stats(io).requests;
                var proxy: ReverseProxy = try .init(gpa, &client, .{ .upstream = upstream.url(&url_buf, ""), .early = case.early, .trusted = case.trusted });
                var router: Router = .init(gpa);
                defer router.deinit();
                try router.add("/", &proxy.handler);
                try router.takeEarly("/");
                var got = try Trial.run(gpa, io, if (is_routed) router.handler() else &proxy.handler, .{ .target = case.target, .headers = case.headers, .remote = try Io.net.IpAddress.parse("127.0.0.1", 5000) });
                defer got.deinit();
                try expect.equal(case.status, got.status);
                try testing.expectEqualStrings(case.said, got.body);
                try expect.equal(asked + @as(u64, if (case.early) 1 else 0), upstream.server.stats(io).requests);
            };
        }
    }.inSim, .{});
}

fn hinting(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.interim(io, .early_hints, &.{ .{ .name = "Link", .value = "</a.css>" }, .{ .name = "Keep-Alive", .value = "timeout=1" } });
    try response.send(io, "done");
}

/// Keeps the early answers it hears as `status link|`, and whether a field of
/// the hop's own came with one.
const Heard = struct {
    interim: @import("client/Request.zig").Interim = .{ .headFn = head },
    text: [64]u8 = undefined,
    len: usize = 0,
    hop: bool = false,

    fn head(i: *@import("client/Request.zig").Interim, _: Io, status: std.http.Status, headers: *const @import("uplink.wire").fields.Headers) void {
        const h: *Heard = @alignCast(@fieldParentPtr("interim", i));
        h.hop = h.hop or headers.get("keep-alive") != null;
        h.len += (std.mem.print(h.text[h.len..], "{d} {s}|", .{ @backingInt(status), headers.get("link") orelse "-" }) catch unreachable).len; // unreachable: the test's one fits
    }
};

test "an answer before the answer passes through, without its connection's fields" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]Fixture.Speaks{ .{}, .{ .front = true }, .{ .upstream = true } }) |speaks| {
                errdefer std.debug.print("HTTP/2 in front: {}, upstream: {}\n", .{ speaks.front, speaks.upstream });
                var f: Fixture = undefined;
                try f.startIn(speaks, .of(hinting), "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(gpa, .{ .http2 = if (speaks.front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var heard: Heard = .{};
                var response = try client.send(io, .{ .url = f.front.url(&buf, "/"), .interim = &heard.interim });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expectEqualStrings("103 </a.css>|", heard.text[0..heard.len]);
                try testing.expect(!heard.hop);
            }
        }
    }.inSim, .{});
}

/// A WebSocket that sends each message back, or refuses one at `/no`.
fn echoing(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/no")) {
        response.status = .forbidden;
        return response.send(io, "no");
    }
    var accepted: ws.Accepted = undefined;
    ws.accept(&accepted, testing.allocator, io, request, response, .{ .protocols = &.{"echo"} }) catch return;
    defer accepted.deinit();
    while (try accepted.conn.readMessage(testing.allocator, io, .limited(64))) |message| {
        defer testing.allocator.free(message.bytes);
        try accepted.conn.send(io, message.kind, message.bytes);
    }
}

test "a WebSocket passes through whichever version each side speaks, and so does its refusal" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]Fixture.Speaks{ .{}, .{ .front = true }, .{ .upstream = true }, .{ .front = true, .upstream = true } }) |speaks| {
                errdefer std.debug.print("HTTP/2 in front: {}, upstream: {}\n", .{ speaks.front, speaks.upstream });
                var f: Fixture = undefined;
                try f.startIn(speaks, .of(echoing), "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(gpa, .{ .http2 = if (speaks.front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                {
                    var opened: ws.Opened = undefined;
                    try ws.connect(&opened, &client, gpa, io, f.front.wsUrl(&buf, "/chat"), .{ .protocols = &.{"echo"} });
                    defer opened.deinit(io);
                    try testing.expectEqualStrings("echo", opened.protocol.?);
                    for ([_][]const u8{ "one", "two" }) |text| {
                        try opened.conn.send(io, .text, text);
                        const back = (try opened.conn.readMessage(gpa, io, .limited(64))).?;
                        defer gpa.free(back.bytes);
                        try testing.expectEqualStrings(text, back.bytes);
                    }
                }
                var refused: ws.Opened = undefined;
                try expect.failure(error.HandshakeRefused, ws.connect(&refused, &client, gpa, io, f.front.wsUrl(&buf, "/no"), .{}));
            }
        }
    }.inSim, .{});
}

/// Answers an `Upgrade` with what is no proof of its key.
fn unproven(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", "websocket");
    try response.header("Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    _ = try response.hijack(io);
}

test "a WebSocket over HTTP/2 whose upstream proves no key, or only answers 200, is refused with a 502" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]*Server.Handler{ .of(unproven), .of(hello) }) |upstream| {
                var f: Fixture = undefined;
                try f.startIn(.{ .front = true }, upstream, "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(gpa, .{ .http2 = .prior_knowledge });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .method = .connect, .protocol = "websocket", .url = f.front.url(&buf, "/"), .headers = &.{.{ .name = "Sec-WebSocket-Version", .value = "13" }} });
                defer response.deinit(io);
                try expect.equal(std.http.Status.bad_gateway, response.status);
            }
        }
    }.inSim, .{});
}

test "a request goes upstream under the upstream's path, its connection's fields left behind and Forwarded added" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(describe), "/base/?key=1", .{ .upstream = undefined, .trusted = near });
            defer f.stop();
            var client: Client = .init(gpa, .{ .decompress = false });
            defer client.deinit(io);
            var buf: [96]u8 = undefined;
            const seen = try sent(gpa, &client, io, .{
                .method = .post,
                .url = f.front.url(&buf, "/items/7?page=2"),
                .headers = &.{
                    .{ .name = "Connection", .value = "X-Hop" },
                    .{ .name = "X-Hop", .value = "dropped" },
                    .{ .name = "Keep-Alive", .value = "timeout=5" },
                    .{ .name = "TE", .value = "trailers, deflate" },
                    .{ .name = "Proxy-Authorization", .value = "Basic Zm9vOmJhcg==" },
                    .{ .name = "Forwarded", .value = "for=192.0.2.60;proto=https" },
                    .{ .name = "X-Kept", .value = "kept" },
                },
                .body = .{ .bytes = "the body" },
            });
            defer gpa.free(seen);
            try testing.expect(std.mem.startsWith(u8, seen, "POST /base/items/7?key=1&page=2\n"));
            var host_buf: [32]u8 = undefined;
            const host = try std.mem.print(&host_buf, "Host: 127.0.0.1:{d}\n", .{f.upstream.port});
            try testing.expect(std.mem.find(u8, seen, host) != null);
            for ([_][]const u8{ "X-Hop", "Keep-Alive", "Proxy-Authorization", "deflate" }) |gone| {
                try testing.expect(std.mem.find(u8, seen, gone) == null);
            }
            try testing.expect(std.mem.find(u8, seen, "TE: trailers\n") != null);
            try testing.expect(std.mem.find(u8, seen, "X-Kept: kept\n") != null);
            try testing.expect(std.mem.find(u8, seen, "Accept-Encoding: identity\n") != null);
            try testing.expect(std.mem.find(u8, seen, "Content-Length: 8\n") != null);
            try testing.expect(std.mem.find(u8, seen, "Forwarded: for=192.0.2.60;proto=https\n") != null);
            var forwarded_buf: [96]u8 = undefined;
            const forwarded = try std.mem.print(&forwarded_buf, ";host=\"127.0.0.1:{d}\";proto=http\n", .{f.front.port});
            try testing.expect(std.mem.find(u8, seen, "Forwarded: for=\"127.0.0.1:") != null);
            try testing.expect(std.mem.find(u8, seen, forwarded) != null);
            try testing.expect(std.mem.endsWith(u8, seen, "\n\nthe body"));
        }
    }.inSim, .{});
}

test "a proxied request of ordinary size takes nothing from the proxy's allocator" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(describe), "/", .{ .upstream = "" });
            defer f.stop();
            var counting: @import("shakedown").alloc.Counting = .init(gpa);
            f.proxy.gpa = counting.allocator();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..3) |_| {
                const got = try sent(gpa, &client, io, .{ .url = f.front.url(&buf, "/a?b=c"), .headers = &.{.{ .name = "X-Kept", .value = "yes" }} });
                defer gpa.free(got);
                try testing.expect(std.mem.find(u8, got, "X-Kept: yes") != null);
                try testing.expect(std.mem.find(u8, got, "Forwarded: ") != null);
            }
            try expect.equal(@as(u64, 0), counting.allocations);
        }
    }.inSim, .{});
}

test "a Cookie sent in pieces goes upstream as one field, where the first piece was" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(describe), "", .{ .upstream = undefined });
            defer f.stop();
            const front = try Running.start(gpa, .{ .h2c = .alongside_http1 }, &f.proxy.handler);
            defer front.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const seen = try sent(gpa, &client, io, .{ .url = front.url(&buf, "/"), .headers = &.{
                .{ .name = "cookie", .value = "a=1" },
                .{ .name = "x-between", .value = "1" },
                .{ .name = "cookie", .value = "b=2; c=3" },
                .{ .name = "cookie", .value = "sid=xyz" },
            } });
            defer gpa.free(seen);
            try testing.expect(std.mem.find(u8, seen, "cookie: a=1; b=2; c=3; sid=xyz\nx-between: 1\n") != null);
            try expect.equal(@as(usize, 1), std.mem.count(u8, seen, "cookie: "));
        }
    }.inSim, .{});
}

/// A chunked body in two flushed pieces, with a trailer.
fn chunked(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("Connection", "X-Upstream-Hop");
    try response.header("X-Upstream-Hop", "dropped");
    try response.header("Trailer", "X-Sum");
    const w = try response.writer(io);
    try w.writeAll("first,");
    try response.flush(io);
    try w.writeAll("second");
    try response.trailer("X-Sum", "11");
    try response.end(io);
}

test "a streamed answer comes back streamed, with its trailer and without its connection's fields" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var f: Fixture = undefined;
            try f.start(.of(chunked), "", .{ .upstream = undefined });
            defer f.stop();
            const got = try f.front.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nTE: trailers\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try testing.expect(std.mem.find(u8, got, "Transfer-Encoding: chunked\r\n") != null);
            try testing.expect(std.mem.find(u8, got, "X-Upstream-Hop") == null);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n0\r\nX-Sum: 11\r\n\r\n"));
            try testing.expect(std.mem.find(u8, got, "first,") != null);
            try testing.expect(std.mem.find(u8, got, "second") != null);
        }
    }.inSim, .{});
}

/// Answers with a trailer that holds fields that may not follow a body.
fn misplaced(_: ?*anyopaque, _: Scripted.Request) Scripted.Answer {
    return .{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nContent-Length: 9\r\nX-Sum: 2\r\nSet-Cookie: a=b\r\nKeep-Alive: 5\r\n\r\n" };
}

test "what may not follow a body is left out of the trailer that comes back" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const upstream = try Scripted.start(gpa, io, .{ .answer = misplaced });
            defer upstream.stop();
            var through: Client = .init(gpa, .{});
            defer through.deinit(io);
            var upstream_buf: [64]u8 = undefined;
            var proxy: ReverseProxy = try .init(gpa, &through, .{ .upstream = upstream.url(&upstream_buf, "") });
            const front = try Running.start(gpa, .{}, &proxy.handler);
            defer front.stop();
            const got = try front.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nTE: trailers\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try testing.expect(std.mem.endsWith(u8, got, "\r\n0\r\nX-Sum: 2\r\n\r\n"));
        }
    }.inSim, .{});
}

/// A mebibyte, its length not said.
const plenty = 4 << 20;

fn plentiful(io: Io, _: *Request, response: *Response) anyerror!void {
    try (try response.writer(io)).splatByteAll('p', plenty);
    return response.end(io);
}

test "a client that reads its answer slowly holds up no other's on the connection to the upstream they share" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var f: Fixture = undefined;
            // A stream's window is the larger one: were what is unread taken from the
            // connection's, one answer nobody reads would leave the others nothing.
            const windows: @import("client/Shared.zig").Http2Settings = .{ .window = .literal("1MiB"), .connection_window = .literal("64KiB") };
            try f.startIn(.{ .upstream = true, .windows = windows }, .of(plentiful), "", .{ .upstream = undefined });
            defer f.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = f.front.url(&url_buf, "/");
            // Its head is read, and of its body nothing: more than the sockets and the
            // windows between take, so that the proxy stands with it.
            var slowly = try client.send(io, .{ .url = url });
            defer slowly.deinit(io);
            try io.sleep(.fromSeconds(1), .awake);
            for (0..3) |_| {
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                try expect.equal(@as(usize, plenty), try response.reader(io).discardRemaining());
            }
            try expect.equal(@as(usize, plenty), try slowly.reader(io).discardRemaining());
            try expect.equal(@as(u64, 1), f.client.stats().connections_opened);
        }
    }.inSim, .{});
}

fn undeclared(io: Io, _: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    const piece: [4 << 10]u8 = @splat('u');
    for (0..256) |_| try w.writeAll(&piece);
    try response.end(io);
}

/// Counts the writes an `Io`'s sockets are asked for.
const Writes = @import("shakedown").Layer(std.atomic.Value(u32), .{
    .operate = struct {
        fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
            const layer = Writes.of(userdata);
            if (op == .net_write) _ = layer.state.fetchAdd(1, .monotonic);
            return layer.base.vtable.operate(layer.base.userdata, op);
        }
    }.operate,
});

test "a body of no declared length is written on a read's worth at a time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(undeclared), "", .{ .upstream = undefined });
            defer f.stop();
            var writes: Writes = .init(base, .init(0));
            var seamed: test_io.Seamed = .{};
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
            defer stream.close(base);
            const accepted = try listener.accept(base);
            var server: Server = .init(gpa, &f.proxy.handler, .{});
            defer server.deinit(base);
            var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(writes.io()), accepted });
            defer serving.await(base);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(base, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            try w.interface.flush();
            var rbuf: [4096]u8 = undefined;
            var r = stream.reader(base, &rbuf);
            const got = try r.interface.allocRemaining(gpa, .limited(2 << 20));
            defer gpa.free(got);
            try expect.equal(@as(usize, 1 << 20), std.mem.countScalar(u8, got[std.mem.find(u8, got, "\r\n\r\n").?..], 'u'));
            // At least 256 when each step of 4 KiB is flushed.
            try testing.expect(writes.state.load(.monotonic) <= 160);
        }
    }.inSim, .{});
}

/// Set once the client has read the event before.
var event_read: [2]Io.Event = .{ .unset, .unset };

/// Sends an event once the one before it has been read.
fn eventAfterEvent(io: Io, _: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    for ([_][]const u8{ "first;", "second;", "third;" }, 0..) |event, i| {
        if (i != 0) try event_read[i - 1].wait(io);
        try w.writeAll(event);
        try response.flush(io);
    }
    try response.end(io);
}

test "each event of a stream passes through before the next comes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            event_read = .{ .unset, .unset };
            var f: Fixture = undefined;
            try f.start(.of(eventAfterEvent), "", .{ .upstream = undefined });
            defer f.stop();
            var client: Client = .init(testing.allocator, .{ .timeouts = .{ .activity = .fromSeconds(10) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = f.front.url(&buf, "/") });
            defer response.deinit(io);
            const r = response.reader(io);
            for ([_][]const u8{ "first;", "second;", "third;" }, 0..) |event, i| {
                try testing.expectEqualStrings(event, try r.take(event.len));
                if (i < event_read.len) event_read[i].set(io);
            }
        }
    }.inSim, .{});
}

/// Gives each piece of the body back as it comes; at `/full` refuses the body after its
/// first four bytes.
fn answering(io: Io, request: *Request, response: *Response) anyerror!void {
    const from = request.reader(io);
    if (std.mem.eql(u8, request.path, "/full")) {
        try from.discardAll(4);
        response.status = .payload_too_large;
        return response.send(io, "enough");
    }
    const w = try response.writer(io);
    try response.flush(io);
    while (from.peekGreedy(1)) |came| {
        try w.writeAll(came);
        try response.flush(io);
        from.toss(came.len);
    } else |err| if (err != error.EndOfStream) return err;
    if (request.trailers()) |t| for (t.fields) |f| try response.trailer(f.name, f.value);
    try response.end(io);
}

test "what the upstream says of a body that still comes goes back at once, in either version on either side" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]Fixture.Speaks{ .{}, .{ .front = true }, .{ .upstream = true }, .{ .front = true, .upstream = true } }) |speaks| {
                errdefer std.debug.print("HTTP/2 in front: {}, upstream: {}\n", .{ speaks.front, speaks.upstream });
                var f: Fixture = undefined;
                try f.startIn(speaks, .of(answering), "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(testing.allocator, .{ .http2 = if (speaks.front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                for ([_]bool{ true, false }) |is_refused| {
                    errdefer std.debug.print("a refusal: {}\n", .{is_refused});
                    var out = try client.begin(io, .{
                        .method = .post,
                        .url = f.front.url(&buf, if (is_refused) "/full" else "/"),
                        .body = .{ .streamed = .{ .both_ways = true } },
                        .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "known" }} },
                    });
                    defer out.deinit(io);
                    const before = Io.Clock.awake.now(io);
                    try out.writer().writeAll("one,");
                    try out.flush(io);
                    var response = try out.receive(io);
                    defer response.deinit(io);
                    const from = response.reader(io);
                    if (is_refused) {
                        try expect.equal(std.http.Status.payload_too_large, response.status);
                        try testing.expectEqualStrings("enough", try from.take(6));
                    } else {
                        try testing.expectEqualStrings("one,", try from.take(4));
                        try out.writer().writeAll("two.");
                        try out.flush(io);
                        try testing.expectEqualStrings("two.", try from.take(4));
                    }
                    try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 1000);
                    try out.end(io);
                    try expect.equal(@as(usize, 0), try from.discardRemaining());
                    if (!is_refused) try testing.expectEqualStrings("known", response.trailers().?.get("x-sum").?);
                }
            }
        }
    }.inSim, .{});
}

/// Says something, and then nothing for an hour.
fn silent(io: Io, _: *Request, response: *Response) anyerror!void {
    try (try response.writer(io)).writeAll("said");
    try response.flush(io);
    try io.sleep(.fromSeconds(3600), .awake);
}

test "a shutdown ends a body and its answer that both go on, within its time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]Fixture.Speaks{ .{}, .{ .front = true }, .{ .upstream = true }, .{ .front = true, .upstream = true } }) |speaks| {
                errdefer std.debug.print("HTTP/2 in front: {}, upstream: {}\n", .{ speaks.front, speaks.upstream });
                var f: Fixture = undefined;
                try f.startIn(speaks, .of(silent), "", .{ .upstream = undefined });
                var client: Client = .init(testing.allocator, .{ .http2 = if (speaks.front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var out = try client.begin(io, .{ .method = .post, .url = f.front.url(&buf, "/"), .body = .{ .streamed = .{ .both_ways = true } } });
                defer out.deinit(io);
                try out.writer().writeAll("some");
                try out.flush(io);
                var response = try out.receive(io);
                defer response.deinit(io);
                try testing.expectEqualStrings("said", try response.reader(io).take(4));
                const before = Io.Clock.awake.now(io);
                f.front.stop();
                const took = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
                f.client.deinit(io);
                f.upstream.stop();
                // `Timeouts.shutdown` is 10 s.
                try testing.expect(took >= 9_000 and took < 12_000);
                try expect.failure(error.ReadFailed, response.reader(io).discardRemaining());
            }
        }
    }.inSim, .{});
}

/// Counts the tasks begun by themselves, and has none to spare where it is told so.
const Tasks = @import("shakedown").Layer(struct { begun: u32 = 0, has_none: bool = false }, .{
    .concurrent = struct {
        fn concurrent(userdata: ?*anyopaque, result_len: usize, result_alignment: std.mem.Alignment, context: []const u8, context_alignment: std.mem.Alignment, start: *const fn (*const anyopaque, *anyopaque) void) Io.ConcurrentError!*Io.AnyFuture {
            const layer = Tasks.of(userdata);
            if (layer.state.has_none) return error.ConcurrencyUnavailable;
            layer.state.begun += 1;
            return layer.base.vtable.concurrent(layer.base.userdata, result_len, result_alignment, context, context_alignment, start);
        }
    }.concurrent,
});

test "a task is begun for a body that is still to come and for no other, and without one it goes before its answer" {
    try test_io.simulated(struct {
        const head = "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n";
        const Case = struct { first: []const u8, rest: []const u8 = "", tasks: u32, has_none: bool = false };

        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(describe), "", .{ .upstream = undefined });
            defer f.stop();
            // The proxy's connection upstream is made by the first, and kept.
            for ([_]Case{
                .{ .first = head ++ "Content-Length: 0\r\n\r\n", .tasks = 0 },
                .{ .first = head ++ "Content-Length: 4\r\n\r\nbody", .tasks = 0 },
                .{ .first = head ++ "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n", .tasks = 0 },
                .{ .first = head ++ "Content-Length: 4\r\n\r\nbo", .rest = "dy", .tasks = 1 },
                .{ .first = head ++ "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n", .rest = "0\r\n\r\n", .tasks = 1 },
                .{ .first = head ++ "Content-Length: 4\r\n\r\nbo", .rest = "dy", .tasks = 0, .has_none = true },
            }, 0..) |case, i| {
                errdefer std.debug.print("case: {d}\n", .{i});
                var tasks: Tasks = .init(base, .{ .has_none = case.has_none });
                var seamed: test_io.Seamed = .{};
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
                defer stream.close(base);
                const accepted = try listener.accept(base);
                var server: Server = .init(gpa, &f.proxy.handler, .{});
                defer server.deinit(base);
                var wbuf: [256]u8 = undefined;
                var w = stream.writer(base, &wbuf);
                // There before the server reads.
                try w.interface.writeAll(case.first);
                try w.interface.flush();
                try base.sleep(.fromMilliseconds(10), .awake);
                var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(tasks.io()), accepted });
                defer serving.await(base);
                try base.sleep(.fromSeconds(1), .awake);
                try w.interface.writeAll(case.rest);
                try w.interface.flush();
                var rbuf: [1024]u8 = undefined;
                var r = stream.reader(base, &rbuf);
                const got = try r.interface.allocRemaining(gpa, .limited(1 << 16));
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
                if (i != 0) try testing.expect(std.mem.find(u8, got, "body") != null);
                try expect.equal(case.tasks, tasks.state.begun);
            }
        }
    }.inSim, .{});
}

fn hello(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, "hello");
}

test "a HEAD comes back with the length a GET would have" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var f: Fixture = undefined;
            try f.start(.of(hello), "", .{ .upstream = undefined });
            defer f.stop();
            const got = try f.front.raw(gpa, "HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try testing.expect(std.mem.find(u8, got, "Content-Length: 5\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n"));
        }
    }.inSim, .{});
}

test "a HEAD whose upstream says no length comes back saying none" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var f: Fixture = undefined;
            try f.start(.of(chunked), "", .{ .upstream = undefined });
            defer f.stop();
            const got = try f.front.raw(gpa, "HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try testing.expect(std.mem.find(u8, got, "Content-Length:") == null);
            // The head is all there is.
            try expect.equal(@as(?usize, got.len - 4), std.mem.find(u8, got, "\r\n\r\n"));
        }
    }.inSim, .{});
}

/// Answer with the body's bytes as they came, under the coding they came
/// in, and say what `Accept-Encoding` asked for.
fn coded(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    try response.header("X-Asked", request.headers.get("accept-encoding") orelse "nothing");
    if (request.headers.get("content-encoding")) |c| try response.header("Content-Encoding", c);
    try response.send(io, body);
}

test "coded bodies pass as they came, both ways, whatever either end decodes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // The upstream and the proxy's own server both decode request bodies
            // by default; neither may touch these bytes.
            const gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xcb\x48\xcd\xc9\xc9\x07\x00\x86\xa6\x10\x36\x05\x00\x00\x00";
            var f: Fixture = undefined;
            const upstream = try Running.start(gpa, .{ .decompress = false }, .of(coded));
            f.upstream = upstream;
            f.client = .init(gpa, .{});
            f.proxy = try .init(gpa, &f.client, .{ .upstream = upstream.url(&f.upstream_url, "") });
            f.front = try Running.start(gpa, .{}, &f.proxy.handler);
            defer f.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            var response = try client.send(io, .{
                .method = .put,
                .url = f.front.url(&url_buf, "/"),
                .headers = &.{ .{ .name = "Content-Encoding", .value = "gzip" }, .{ .name = "Accept-Encoding", .value = "gzip" } },
                .body = .{ .bytes = gzip },
            });
            defer response.deinit(io);
            try testing.expectEqualStrings("gzip", response.headers.get("x-asked").?);
            try testing.expectEqualStrings("gzip", response.headers.get("content-encoding").?);
            const back = try response.collect(gpa, io, .limited(1 << 10));
            defer gpa.free(back);
            try expect.equalSlices(u8, gzip, back);
        }
    }.inSim, .{});
}

test "a body in a coding the proxy's server does not know passes as it came, and one under a transfer coding is not passed on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            f.upstream = try Running.start(gpa, .{ .decompress = false }, .of(coded));
            f.client = .init(gpa, .{});
            f.proxy = try .init(gpa, &f.client, .{ .upstream = f.upstream.url(&f.upstream_url, "") });
            f.front = try Running.start(gpa, .{ .h2c = .alongside_http1 }, &f.proxy.handler);
            defer f.stop();
            var url_buf: [64]u8 = undefined;
            for ([_]Client.Options{ .{ .decompress = false }, .{ .decompress = false, .http2 = .prior_knowledge } }) |options| {
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var response = try client.send(io, .{
                    .method = .post,
                    .url = f.front.url(&url_buf, "/"),
                    .headers = &.{.{ .name = "Content-Encoding", .value = "snappy" }},
                    .body = .{ .bytes = "abc" },
                });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expectEqualStrings("snappy", response.headers.get("content-encoding").?);
                const back = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(back);
                try testing.expectEqualStrings("abc", back);
            }
            const got = try f.front.raw(gpa, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 501 "));
        }
    }.inSim, .{});
}

fn redirect(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .found;
    try response.header("Location", "/elsewhere");
    try response.send(io, "");
}

test "a redirect comes back to the client, not followed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(redirect), "", .{ .upstream = undefined });
            defer f.stop();
            var client: Client = .init(gpa, .{ .redirects = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = f.front.url(&buf, "/") });
            defer response.deinit(io);
            try expect.equal(std.http.Status.found, response.status);
            try testing.expectEqualStrings("/elsewhere", response.headers.get("location").?);
        }
    }.inSim, .{});
}

fn slow(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromMilliseconds(500), .awake);
    try response.send(io, "late");
}

test "an upstream that cannot be reached is a 502, and one out of time a 504" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(slow), "", .{ .upstream = undefined, .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } } });
            defer f.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var late = try client.send(io, .{ .url = f.front.url(&buf, "/") });
            defer late.deinit(io);
            try expect.equal(std.http.Status.gateway_timeout, late.status);

            // A port nothing listens on: the one a closed listener had.
            var closed = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            const port = closed.socket.address.getPort();
            closed.deinit(io);
            var upstream_buf: [64]u8 = undefined;
            var refused: ReverseProxy = try .init(gpa, &f.client, .{ .upstream = try std.mem.print(&upstream_buf, "http://127.0.0.1:{d}", .{port}) });
            const front = try Running.start(gpa, .{}, &refused.handler);
            defer front.stop();
            var gone = try client.send(io, .{ .url = front.url(&buf, "/") });
            defer gone.deinit(io);
            try expect.equal(std.http.Status.bad_gateway, gone.status);
        }
    }.inSim, .{});
}

/// Answers the first request of each connection, reads the second and closes.
fn onceEach(_: ?*anyopaque, request: Scripted.Request) Scripted.Answer {
    if (request.index == 0) return .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" };
    return .{ .close = true };
}

test "a GET whose kept connection to the upstream just closed is answered over a new one, a POST with a 502" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const upstream = try Scripted.start(gpa, io, .{ .answer = onceEach });
            defer upstream.stop();
            var through: Client = .init(gpa, .{});
            defer through.deinit(io);
            var upstream_buf: [64]u8 = undefined;
            var proxy: ReverseProxy = try .init(gpa, &through, .{ .upstream = upstream.url(&upstream_buf, "") });
            const front = try Running.start(gpa, .{}, &proxy.handler);
            defer front.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for ([_]struct { @FieldType(@import("client/Request.zig"), "method"), std.http.Status, u64 }{
                .{ .get, .ok, 1 },
                .{ .get, .ok, 3 },
                .{ .post, .bad_gateway, 4 },
            }) |case| {
                const method, const status, const asked = case;
                var response = try client.send(io, .{ .method = method, .url = front.url(&buf, "/") });
                defer response.deinit(io);
                try expect.equal(status, response.status);
                try expect.equal(asked, upstream.requests.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

/// Says who it is, promises more than it sends, and ends.
fn cutOff(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("X-From", "upstream");
    try response.setLength(10);
    try (try response.writer(io)).writeAll("four");
}

test "an answer for an upstream that failed has what a handler around the proxy said, and nothing of the upstream's" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]*Server.Handler{ .of(switched), .of(cutOff) }) |handler| {
                var f: Fixture = undefined;
                try f.start(handler, "", .{ .upstream = undefined });
                defer f.stop();
                var cors: Cors = try .init(&f.proxy.handler, .{ .origins = .{ .list = &.{"https://app.example"} } });
                var got = try Trial.run(gpa, io, &cors.handling, .{ .headers = &.{.{ .name = "Origin", .value = "https://app.example" }} });
                defer got.deinit();
                try expect.equal(std.http.Status.bad_gateway, got.status);
                try testing.expectEqualStrings("https://app.example", got.headers.get("access-control-allow-origin").?);
                try expect.equal(null, got.headers.get("x-from"));
            }
        }
    }.inSim, .{});
}

test "a proxy refuses a client that would add to what it forwards" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var jar: CookieJar = .init(gpa, .{});
            defer jar.deinit(io);
            var with_jar: Client = .init(gpa, .{ .cookies = &jar });
            defer with_jar.deinit(io);
            try expect.failure(error.ClientKeepsCookies, ReverseProxy.init(gpa, &with_jar, .{ .upstream = "http://127.0.0.1/" }));
            var named: Client = .init(gpa, .{ .user_agent = "me" });
            defer named.deinit(io);
            try expect.failure(error.ClientNamesItself, ReverseProxy.init(gpa, &named, .{ .upstream = "http://127.0.0.1/" }));
            var adding: Client = .init(gpa, .{ .headers = &.{.{ .name = "X-Api", .value = "1" }} });
            defer adding.deinit(io);
            try expect.failure(error.ClientAddsFields, ReverseProxy.init(gpa, &adding, .{ .upstream = "http://127.0.0.1/" }));
            var signing: Client = .init(gpa, .{ .auth = .{ .origin = "http://127.0.0.1/", .auth = .{ .bearer = "t" } } });
            defer signing.deinit(io);
            try expect.failure(error.ClientAddsFields, ReverseProxy.init(gpa, &signing, .{ .upstream = "http://127.0.0.1/" }));
            var plain: Client = .init(gpa, .{});
            defer plain.deinit(io);
            try expect.failure(error.InvalidUpstream, ReverseProxy.init(gpa, &plain, .{ .upstream = "ftp://127.0.0.1/" }));
        }
    }.inSim, .{});
}

/// Sends every request to `/v2` of the upstream, and names the proxy.
const Versioned = struct {
    rewrite: ReverseProxy.Rewrite = .{ .rewriteFn = rewriteFn },
    upstream_port: u16,

    fn rewriteFn(r: *const ReverseProxy.Rewrite, _: Io, request: *const Request, out: *ReverseProxy.Outbound) anyerror!void {
        const v: *const Versioned = @alignCast(@fieldParentPtr("rewrite", r));
        out.url = try out.arena.print("http://127.0.0.1:{d}/v2{s}", .{ v.upstream_port, request.path });
        try out.headers.append(out.arena, .{ .name = "X-Via", .value = "versioned" });
    }
};

test "a rewrite decides where a request goes and what it carries" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const upstream = try Running.start(gpa, .{}, .of(describe));
            defer upstream.stop();
            var versioned: Versioned = .{ .upstream_port = upstream.port };
            var through: Client = .init(gpa, .{});
            defer through.deinit(io);
            var proxy: ReverseProxy = try .init(gpa, &through, .{ .upstream = "http://unused.invalid/", .rewrite = &versioned.rewrite });
            const front = try Running.start(gpa, .{}, &proxy.handler);
            defer front.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const seen = try sent(gpa, &client, io, .{ .url = front.url(&buf, "/thing") });
            defer gpa.free(seen);
            try testing.expect(std.mem.startsWith(u8, seen, "GET /v2/thing\n"));
            try testing.expect(std.mem.find(u8, seen, "X-Via: versioned\n") != null);
        }
    }.inSim, .{});
}

/// Sends no field of the request on, but an `Accept-Encoding` of its own.
const Bare = struct {
    rewrite: ReverseProxy.Rewrite = .{ .rewriteFn = rewriteFn },
    codings: ?[]const u8,

    fn rewriteFn(r: *const ReverseProxy.Rewrite, _: Io, _: *const Request, out: *ReverseProxy.Outbound) anyerror!void {
        const b: *const Bare = @alignCast(@fieldParentPtr("rewrite", r));
        out.headers = .empty;
        if (b.codings) |codings| try out.headers.append(out.arena, .{ .name = "accept-encoding", .value = codings });
    }
};

/// "hello" under gzip.
const hello_gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xcb\x48\xcd\xc9\xc9\x07\x00\x86\xa6\x10\x36\x05\x00\x00\x00";

/// Answers "hello", under gzip with its length where that is offered, and says
/// what was.
fn helloCoded(io: Io, request: *Request, response: *Response) anyerror!void {
    const asked = request.headers.get("accept-encoding") orelse "";
    try response.header("X-Asked", asked);
    if (std.mem.find(u8, asked, "gzip") == null) return response.send(io, "hello");
    try response.header("Content-Encoding", "gzip");
    try response.send(io, hello_gzip);
}

test "an answer comes back as the upstream sent it though a rewrite leaves no Accept-Encoding, and a rewrite's own stands" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]?[]const u8{ null, "gzip" }, [_][]const u8{ "identity", "gzip" }, [_][]const u8{ "hello", hello_gzip }) |codings, asked, body| {
                var bare: Bare = .{ .codings = codings };
                var f: Fixture = undefined;
                try f.start(.of(helloCoded), "", .{ .upstream = undefined, .rewrite = &bare.rewrite });
                defer f.stop();
                var client: Client = .init(gpa, .{ .decompress = false });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .url = f.front.url(&url_buf, "/") });
                defer response.deinit(io);
                try testing.expectEqualStrings(asked, response.headers.get("x-asked").?);
                const back = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(back);
                try expect.equalSlices(u8, body, back);
            }
        }
    }.inSim, .{});
}

const passed_on = repeat("a page long enough to be worth a coding, were it to have one. ", 40);

/// Two kilobytes of text, whole at `/whole`, which stay as they are where the query says so.
fn page(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/plain");
    try response.header("ETag", "\"v1\"");
    try response.header("Cache-Control", if (std.mem.endsWith(u8, request.target, "?kept")) "public, no-transform" else "public");
    if (std.mem.eql(u8, request.path, "/whole")) return response.send(io, passed_on);
    const w = try response.writer(io);
    try w.writeAll(passed_on);
    try response.end(io);
}

test "a proxy on a server that compresses codes what it passes on, and not what says no-transform" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]bool{ false, true }) |http2| for ([_][]const u8{ "/whole", "/whole?kept", "/", "/?kept" }, 0..) |target, i| {
                errdefer std.debug.print("HTTP/2: {}, {s}\n", .{ http2, target });
                try passed(http2, target, i % 2 == 0);
            };
        }

        fn passed(http2: bool, target: []const u8, is_coded: bool) !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            f.upstream = try Running.start(gpa, .{}, .of(page));
            f.client = .init(gpa, .{});
            f.proxy = try .init(gpa, &f.client, .{ .upstream = f.upstream.url(&f.upstream_url, "") });
            f.front = try Running.start(gpa, .{ .h2c = if (http2) .only else .off, .compression = .{ .codecs = Server.offer(&.{.gzip}) } }, &f.proxy.handler);
            defer f.stop();
            var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = f.front.url(&url_buf, target) });
            defer response.deinit(io);
            try expect.equal(is_coded, response.headers.get("content-encoding") != null);
            try expect.equal(is_coded, response.headers.get("vary") != null);
            try testing.expectEqualStrings(if (is_coded) "W/\"v1\"" else "\"v1\"", response.headers.get("etag").?);
            const back = try response.collect(gpa, io, .limited(1 << 14));
            defer gpa.free(back);
            try testing.expectEqualStrings(passed_on, back);
        }
    }.inSim, .{});
}

/// A proxy whose rewrite fails as it is told, and what `forward` made of it.
const Failing = struct {
    rewrite: ReverseProxy.Rewrite = .{ .rewriteFn = rewriteFn },
    handler: Server.Handler = .{ .handleFn = handle },
    failure: anyerror,
    proxy: ReverseProxy = undefined,
    forwarded: ?ReverseProxy.Error = null,

    fn rewriteFn(r: *const ReverseProxy.Rewrite, _: Io, _: *const Request, _: *ReverseProxy.Outbound) anyerror!void {
        const f: *const Failing = @alignCast(@fieldParentPtr("rewrite", r));
        return f.failure;
    }

    fn handle(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const f: *Failing = @alignCast(@fieldParentPtr("handler", h));
        f.proxy.forward(io, request, response) catch |err| {
            f.forwarded = err;
            return err;
        };
    }
};

test "a rewrite that runs out of memory is OutOfMemory, any other failure RewriteFailed, each a 500" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var through: Client = .init(gpa, .{});
            defer through.deinit(test_io.io());
            inline for (.{ .{ error.OutOfMemory, error.OutOfMemory }, .{ error.NoSuchTenant, error.RewriteFailed } }) |case| {
                var failing: Failing = .{ .failure = case[0] };
                failing.proxy = try .init(gpa, &through, .{ .upstream = "http://unused.invalid/", .rewrite = &failing.rewrite });
                const front = try Running.start(gpa, .{}, &failing.handler);
                defer front.stop();
                const answer = try front.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
                defer gpa.free(answer);
                try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 500 "));
                try testing.expectEqual(@as(?ReverseProxy.Error, case[1]), failing.forwarded);
            }
        }
    }.inSim, .{});
}

test "a proxy whose task is canceled while it reaches the upstream ends with no answer, not a 502" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const shakedown = @import("shakedown");
            const upstream = try Running.start(gpa, .{}, .of(hello));
            defer upstream.stop();
            var through: Client = .init(gpa, .{});
            defer through.deinit(base);
            var upstream_url: [64]u8 = undefined;
            var proxy: ReverseProxy = try .init(gpa, &through, .{ .upstream = upstream.url(&upstream_url, "") });
            // The first connect the front's task makes is the proxy's, upstream.
            const plan = [_]shakedown.IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .netConnectIp, .n = 1 } }, .fault = .cancel }};
            const fio = try shakedown.FaultIo.init(gpa, base, .{ .plan = &plan });
            defer fio.deinit();
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, &proxy.handler, .{});
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(fio.io()), &r.listener }) catch return error.SkipZigTest;
            defer {
                r.server.shutdown(base);
                // serve ends with the shutdown; its result is not what the test checks
                r.task.await(base) catch {};
            }
            const canceled = try r.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(canceled);
            try testing.expectEqualStrings("", canceled);
            // The next request goes through.
            const again = try r.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(again);
            try testing.expect(std.mem.endsWith(u8, again, "\r\n\r\nhello"));
        }
    }.inSim, .{});
}

/// An upstream at work of its own, and how it ended.
const Upstream = struct {
    var started: std.atomic.Value(bool) = .init(false);
    var left: std.atomic.Value(bool) = .init(false);

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        if (std.mem.eql(u8, request.path, "/answering")) {
            const w = try response.writer(io);
            try w.writeAll("some");
            try response.flush(io);
        }
        started.store(true, .release);
        io.sleep(.fromSeconds(20), .awake) catch |err| {
            left.store(true, .release);
            return err;
        };
    }

    fn until(flag: *std.atomic.Value(bool), within: u32) !void {
        const io = test_io.io();
        for (0..within / 10) |_| {
            if (flag.load(.acquire)) return;
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        return error.TestNeverCame;
    }

    fn ask(client: *Client, url: []const u8) !void {
        const io = test_io.io();
        var response = try client.send(io, .{ .url = url });
        defer response.deinit(io);
        _ = try response.reader(io).discardRemaining();
    }
};

test "a client that leaves ends its request upstream, before the answer and in its middle, in either version on either side" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |front| for ([_]bool{ false, true }) |upstream| for ([_][]const u8{ "/", "/answering" }) |path| {
                errdefer std.debug.print("h2 in front {}, upstream {}, {s}\n", .{ front, upstream, path });
                Upstream.started.store(false, .release);
                Upstream.left.store(false, .release);
                var f: Fixture = undefined;
                try f.startIn(.{ .front = front, .upstream = upstream }, .of(Upstream.handle), "", .{ .upstream = undefined });
                defer f.stop();
                var client: Client = .init(gpa, .{ .http2 = if (front) .prior_knowledge else .off });
                defer client.deinit(io);
                var buffer: [64]u8 = undefined;
                var asking = io.concurrent(Upstream.ask, .{ &client, f.front.url(&buffer, path) }) catch return error.SkipZigTest;
                try Upstream.until(&Upstream.started, 10_000);
                // a canceled request ends as it does; what the test checks is the upstream's side
                _ = asking.cancel(io) catch {};
                try Upstream.until(&Upstream.left, 1_000);
            };
        }
    }.inSim, .{});
}

/// Switch to `echo` when asked, and echo lines until the client leaves;
/// switch to `other` when asked for `wrong`.
fn upgrading(io: Io, request: *Request, response: *Response) anyerror!void {
    const asked = request.headers.get("upgrade") orelse return response.send(io, "not asked");
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", if (std.mem.eql(u8, asked, "wrong")) "other" else asked);
    const taken = try response.hijack(io);
    while (true) {
        const line = taken.reader.takeDelimiterInclusive('\n') catch return;
        try taken.writer.writeAll(line);
        try taken.flush();
    }
}

test "an upgrade passes through: the upstream's 101, then each side's bytes to the other" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var f: Fixture = undefined;
            try f.start(.of(upgrading), "", .{ .upstream = undefined });
            defer f.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = f.front.url(&buf, "/"), .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "echo" } } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.switching_protocols, response.status);
            try testing.expectEqualStrings("echo", response.headers.get("upgrade").?);
            var upgraded = try response.upgrade(io);
            defer upgraded.close(io);
            for ([_][]const u8{ "ping\n", "and again\n" }) |line| {
                try upgraded.writer(io).writeAll(line);
                try upgraded.flush(io);
                const echoed = try upgraded.reader(io).takeDelimiterInclusive('\n');
                try testing.expectEqualStrings(line, echoed);
            }

            // An upstream that switches to a protocol not asked for is a 502.
            var wrong = try client.send(io, .{ .url = f.front.url(&buf, "/"), .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "wrong" } } });
            defer wrong.deinit(io);
            try expect.equal(std.http.Status.bad_gateway, wrong.status);
        }
    }.inSim, .{});
}

/// The front's failed exchanges whose error was a cancel.
const SeenCanceled = struct {
    count: std.atomic.Value(u32) = .init(0),
    observing: Server.Observer = .{ .eventFn = event },

    fn event(o: *Server.Observer, e: Server.Observer.Event) void {
        const seen: *SeenCanceled = @alignCast(@fieldParentPtr("observing", o));
        switch (e) {
            .failed => |f| if (std.mem.eql(u8, f.error_name, "Canceled")) {
                _ = seen.count.fetchAdd(1, .monotonic);
            },
            else => {},
        }
    }
};

test "a tunnel whose read is canceled ends its exchange as canceled, both sides closed, not as a stream that ended" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const shakedown = @import("shakedown");
            const upstream = try Running.start(gpa, .{}, .of(upgrading));
            defer upstream.stop();
            var through: Client = .init(gpa, .{});
            defer through.deinit(base);
            var upstream_url: [64]u8 = undefined;
            var proxy: ReverseProxy = try .init(gpa, &through, .{ .upstream = upstream.url(&upstream_url, "") });
            // Past the front's second write (the request upstream, then the 101 to the client), the next
            // read is a tunnel's: a cancel lands there.
            const plan = [_]shakedown.IoPlan.Entry{
                .{ .at = .{ .nth = .{ .call = .net_write, .n = 2 } }, .fault = .{ .short = std.math.maxInt(u32) } },
                .{ .at = .{ .nth = .{ .call = .net_read, .n = 1, .after = 0 } }, .fault = .cancel },
            };
            const fio = try shakedown.FaultIo.init(gpa, base, .{ .plan = &plan });
            defer fio.deinit();
            var seen: SeenCanceled = .{};
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, &proxy.handler, .{ .observer = &seen.observing });
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(fio.io()), &r.listener }) catch return error.SkipZigTest;
            defer {
                r.server.shutdown(base);
                // serve ends with the shutdown; its result is not what the test checks
                r.task.await(base) catch {};
            }
            const got = try r.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 101"));
            try expect.equal(@as(u32, 1), seen.count.load(.monotonic));
        }
    }.inSim, .{});
}
