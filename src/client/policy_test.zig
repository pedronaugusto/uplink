//! The client's policy against a server of the tests' own, over loopback:
//! redirects, retries, answers to challenges, cookies, per-route limits,
//! draining, deadlines and low speed, `Expect: 100-continue`, upgrades,
//! trailers, the observer and the prepare hook, proxies from the
//! environment, resolvers and Unix sockets.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const shakedown = @import("shakedown");
const Cache = @import("Cache.zig");
const Client = @import("Client.zig");
const CookieJar = @import("CookieJar.zig");
const Credentials = @import("Credentials.zig");
const Prepare = @import("Prepare.zig");
const Request = @import("Request.zig");
const policy = @import("policy.zig");
const wire = @import("uplink.wire");
const Method = wire.Method;
const Server = @import("../testing/Server.zig");
const H2Server = @import("../testing/H2Server.zig");
const TestProxy = @import("../testing/Proxy.zig");
const Diagnostics = @import("../transport/Diagnostics.zig");
const Body = @import("../transport/Body.zig");
const Observer = @import("../transport/Observer.zig");
const Proxy = @import("../transport/Proxy.zig");
const Resolver = @import("../net/Resolver.zig");
const sse = wire.sse;
const url_mod = wire.url;

/// A buffer an answer is printed into, one per server task.
threadlocal var answer_buf: [8 << 10]u8 = undefined;

fn print(comptime format: []const u8, args: anytype) []const u8 {
    return std.mem.print(&answer_buf, format, args) catch unreachable; // unreachable: the tests' answers fit
}

fn ok(body: []const u8) Server.Answer {
    return .{ .bytes = print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body }) };
}

fn redirect(status: u16, location: []const u8) Server.Answer {
    return .{ .bytes = print("HTTP/1.1 {d} Moved\r\nLocation: {s}\r\nContent-Length: 0\r\n\r\n", .{ status, location }) };
}

/// The method, body and content type a request arrived with.
fn echoOf(request: Server.Request) Server.Answer {
    const method = request.head[0..std.mem.findScalar(u8, request.head, ' ').?];
    var line_buf: [256]u8 = undefined;
    const line = std.mem.print(&line_buf, "{s}|{s}|{s}|{s}|{s}", .{
        method,
        request.body,
        Server.headerValue(request.head, "content-type") orelse "-",
        Server.headerValue(request.head, "authorization") orelse "-",
        Server.headerValue(request.head, "cookie") orelse "-",
    }) catch unreachable; // unreachable: the tests' requests fit
    return ok(line);
}

fn get(client: *Client, io: Io, request: Request) ![]u8 {
    var response = try client.send(io, request);
    defer response.deinit(io);
    return response.collect(testing.allocator, io, .limited(1 << 20));
}

fn redirecting(_: ?*anyopaque, request: Server.Request) Server.Answer {
    const path = Server.pathOf(request.head);
    if (std.mem.eql(u8, path, "/a")) return redirect(302, "/b");
    if (std.mem.eql(u8, path, "/b")) return ok("landed");
    if (std.mem.eql(u8, path, "/moved")) return redirect(301, "/echo");
    if (std.mem.eql(u8, path, "/other")) return redirect(303, "/echo");
    if (std.mem.eql(u8, path, "/keep")) return redirect(307, "/echo");
    if (std.mem.eql(u8, path, "/loop")) return redirect(302, "/loop");
    if (std.mem.eql(u8, path, "/dir/sub/rel")) return redirect(302, "../up/./x?q=1");
    if (std.mem.eql(u8, path, "/nowhere")) return .{ .bytes = "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n" };
    if (std.mem.eql(u8, path, "/gopher")) return redirect(302, "gopher://h/");
    return echoOf(request);
}

/// A source that counts how often it is opened and closed.
const Again = struct {
    source: Request.Source,
    fails: bool = false,
    reader: Io.Reader = undefined,
    opened: u32 = 0,
    closed: u32 = 0,

    fn open(source: *Request.Source, _: Io) Request.Source.OpenError!*Io.Reader {
        const a: *Again = @alignCast(@fieldParentPtr("source", source));
        if (a.fails) return error.BodyReadFailed;
        a.opened += 1;
        a.reader = .fixed("more");
        return &a.reader;
    }

    fn close(source: *Request.Source, _: Io) void {
        const a: *Again = @alignCast(@fieldParentPtr("source", source));
        a.closed += 1;
    }
};

test "redirects are followed as RFC 9110 has them, the method and body changed or kept" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = redirecting });
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            {
                var d: Diagnostics = .{};
                var response = try client.send(io, .{ .url = server.url(&buf, "/a"), .diagnostics = &d });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .unlimited);
                defer gpa.free(body);
                try testing.expectEqualStrings("landed", body);
                try testing.expect(std.mem.endsWith(u8, response.url, "/b"));
                try expect.equal(@as(u8, 1), d.redirects);
            }
            const typed: []const std.http.Header = &.{.{ .name = "Content-Type", .value = "text/plain" }};
            for ([_]struct { []const u8, Method, []const u8 }{
                .{ "/moved", .post, "GET||-|-|-" },
                .{ "/other", .put, "GET||-|-|-" },
                .{ "/keep", .post, "POST|x|text/plain|-|-" },
            }) |case| {
                const body = try get(&client, io, .{ .method = case[1], .url = server.url(&buf, case[0]), .headers = typed, .body = .{ .bytes = "x" } });
                defer gpa.free(body);
                try testing.expectEqualStrings(case[2], body);
            }
            {
                var source: Io.Reader = .fixed("once");
                try expect.failure(error.BodyNotReplayable, client.send(io, .{ .method = .post, .url = server.url(&buf, "/keep"), .body = .{ .reader = .{ .reader = &source, .length = 4 } } }));
            }
            // A source is opened for each time it is sent, and closed after each.
            for ([_]?u64{ 4, null }) |length| {
                var again: Again = .{ .source = .{ .openFn = Again.open, .closeFn = Again.close, .length = length } };
                const body = try get(&client, io, .{ .method = .post, .url = server.url(&buf, "/keep"), .headers = typed, .body = .{ .source = &again.source } });
                defer gpa.free(body);
                if (length != null) try testing.expectEqualStrings("POST|more|text/plain|-|-", body);
                try expect.equal([2]u32{ 2, 2 }, .{ again.opened, again.closed });
            }
            {
                var again: Again = .{ .fails = true, .source = .{ .openFn = Again.open, .closeFn = Again.close, .length = 4 } };
                try expect.failure(error.BodyReadFailed, client.send(io, .{ .method = .post, .url = server.url(&buf, "/keep"), .body = .{ .source = &again.source } }));
                try expect.equal(@as(u32, 0), again.closed);
            }
            try expect.failure(error.TooManyRedirects, client.send(io, .{ .url = server.url(&buf, "/loop") }));
            try expect.failure(error.TooManyRedirects, client.send(io, .{ .url = server.url(&buf, "/loop"), .redirects = .{ .follow = .{ .max = 2 } } }));
            try expect.failure(error.InvalidRedirect, client.send(io, .{ .url = server.url(&buf, "/gopher") }));
            // A URL of another scheme is elsewhere, and its 3xx the caller's.
            {
                var response = try client.send(io, .{ .url = server.url(&buf, "/gopher"), .redirects = .{ .follow = .{ .same_origin_only = true } } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.found, response.status);
                try testing.expectEqualStrings("gopher://h/", response.headers.get("location").?);
            }
            {
                var response = try client.send(io, .{ .url = server.url(&buf, "/loop"), .redirects = .none });
                defer response.deinit(io);
                try expect.equal(std.http.Status.found, response.status);
            }
            {
                var response = try client.send(io, .{ .url = server.url(&buf, "/nowhere") });
                defer response.deinit(io);
                try expect.equal(std.http.Status.found, response.status);
            }
            {
                var response = try client.send(io, .{ .url = server.url(&buf, "/dir/sub/rel") });
                defer response.deinit(io);
                try testing.expect(std.mem.endsWith(u8, response.url, "/dir/up/x?q=1"));
            }
            try expect.equal(@as(u32, 0), client.stats().in_use);
        }
    }.inSim, .{});
}

/// Redirects every request to the server whose port the context holds.
fn elsewhere(context: ?*anyopaque, request: Server.Request) Server.Answer {
    _ = request;
    const port: *const u16 = @ptrCast(@alignCast(context.?)); // safe: the test passes the other server's port
    var location_buf: [64]u8 = undefined;
    return redirect(302, std.mem.print(&location_buf, "http://127.0.0.1:{d}/echo", .{port.*}) catch unreachable); // unreachable: a URL of a port fits
}

test "a redirect to another origin drops the caller's credentials and cookies" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const target = try Server.start(gpa, io, .{ .answer = redirecting });
            defer target.stop();
            const first = try Server.start(gpa, io, .{ .context = &target.port, .answer = elsewhere });
            defer first.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, .{
                .url = first.url(&buf, "/"),
                .headers = &.{ .{ .name = "Authorization", .value = "Basic c2VjcmV0" }, .{ .name = "Cookie", .value = "a=1" } },
            });
            defer gpa.free(body);
            try testing.expectEqualStrings("GET||-|-|-", body);
            try expect.failure(error.TooManyRedirects, client.send(io, .{ .url = first.url(&buf, "/"), .redirects = .{ .follow = .{ .max = 0 } } }));
            var response = try client.send(io, .{ .url = first.url(&buf, "/"), .redirects = .{ .follow = .{ .same_origin_only = true } } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.found, response.status);
        }
    }.inSim, .{});
}

/// The two fields a test's client adds, and what the request says of its body.
fn addedOf(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (std.mem.eql(u8, Server.pathOf(request.head), "/moved")) return redirect(301, "/");
    var line_buf: [256]u8 = undefined;
    return ok(std.mem.print(&line_buf, "{s}|{s}|{s}", .{
        Server.headerValue(request.head, "x-api") orelse "-",
        Server.headerValue(request.head, "content-type") orelse "-",
        Server.headerValue(request.head, "accept") orelse "-",
    }) catch unreachable); // unreachable: the tests' fields fit
}

test "a client's own fields go with every request that does not name them, and as if it had" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = addedOf });
            defer server.stop();
            var client: Client = .init(gpa, .{ .headers = &.{ .{ .name = "X-Api", .value = "2" }, .{ .name = "Content-Type", .value = "application/json" } } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const cases = [_]struct { Request, []const u8 }{
                .{ .{ .url = "/" }, "2|application/json|-" },
                .{ .{ .url = "/", .headers = &.{.{ .name = "Accept", .value = "a/b" }} }, "2|application/json|a/b" },
                .{ .{ .url = "/", .headers = &.{.{ .name = "x-API", .value = "3" }} }, "3|application/json|-" },
                .{ .{ .url = "/", .headers = &.{ .{ .name = "X-Api", .value = "3" }, .{ .name = "content-type", .value = "text/csv" } } }, "3|text/csv|-" },
                // Turned into a GET, the request describes no body any more.
                .{ .{ .url = "/moved", .method = .post, .body = .{ .bytes = "{}" } }, "2|-|-" },
            };
            for (cases, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                var request = case[0];
                request.url = server.url(&buf, case[0].url);
                const body = try get(&client, io, request);
                defer gpa.free(body);
                try testing.expectEqualStrings(case[1], body);
            }
            const seen = try server.received(gpa);
            defer gpa.free(seen);
            try testing.expect(std.mem.find(u8, seen, "X-Api: 2\r\nContent-Type: application/json\r\nAccept: a/b\r\n") != null);
        }
    }.inSim, .{});
}

test "a field a client may not send with every request is refused before anything is sent" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = addedOf });
            defer server.stop();
            var buf: [64]u8 = undefined;
            for ([_]std.http.Header{
                .{ .name = "Authorization", .value = "Bearer t" },
                .{ .name = "cookie", .value = "a=1" },
                .{ .name = "Proxy-Authorization", .value = "Basic YTpi" },
                .{ .name = "Host", .value = "other" },
                .{ .name = "Content-Length", .value = "3" },
                .{ .name = "X A", .value = "1" },
                .{ .name = "X-A", .value = "1\r\nX-B: 2" },
            }) |bad| {
                errdefer std.debug.print("{s}\n", .{bad.name});
                var client: Client = .init(gpa, .{ .headers = &.{bad} });
                defer client.deinit(io);
                try expect.failure(error.InvalidHeader, client.send(io, .{ .url = server.url(&buf, "/") }));
            }
            try expect.equal(@as(u64, 0), server.accepted.load(.monotonic).raw());
        }
    }.inSim, .{});
}

test "a client's credentials go to their origin from the first request, and to no other" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const other = try Server.start(gpa, io, .{ .answer = redirecting });
            defer other.stop();
            // Answers with a redirect to `other`.
            const api = try Server.start(gpa, io, .{ .context = &other.port, .answer = elsewhere });
            defer api.stop();
            var origin_buf: [64]u8 = undefined;
            var buf: [64]u8 = undefined;
            var client: Client = .init(gpa, .{ .auth = .{ .origin = api.url(&origin_buf, "/v1"), .auth = .{ .bearer = "t0k" } } });
            defer client.deinit(io);
            // Sent to the API, and left behind by its redirect.
            const left = try get(&client, io, .{ .url = api.url(&buf, "/") });
            defer gpa.free(left);
            try testing.expectEqualStrings("GET||-|-|-", left);
            const seen = try api.received(gpa);
            defer gpa.free(seen);
            try testing.expect(std.mem.find(u8, seen, "\r\nAuthorization: Bearer t0k\r\n") != null);
            const direct = try get(&client, io, .{ .url = other.url(&buf, "/") });
            defer gpa.free(direct);
            try testing.expectEqualStrings("GET||-|-|-", direct);
        }
    }.inSim, .{});
}

test "a redirect to the origin of a client's credentials does not bring them, and a request's own come first" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const api = try Server.start(gpa, io, .{ .answer = redirecting });
            defer api.stop();
            const stranger = try Server.start(gpa, io, .{ .context = &api.port, .answer = elsewhere });
            defer stranger.stop();
            var origin_buf: [64]u8 = undefined;
            var buf: [64]u8 = undefined;
            var client: Client = .init(gpa, .{ .auth = .{ .origin = api.url(&origin_buf, ""), .auth = .{ .bearer = "t0k" } } });
            defer client.deinit(io);
            const sent_there = try get(&client, io, .{ .url = stranger.url(&buf, "/") });
            defer gpa.free(sent_there);
            try testing.expectEqualStrings("GET||-|-|-", sent_there);
            const direct = try get(&client, io, .{ .url = api.url(&buf, "/") });
            defer gpa.free(direct);
            try testing.expectEqualStrings("GET||-|Bearer t0k|-", direct);
            const own = try get(&client, io, .{ .url = api.url(&buf, "/"), .auth = .{ .bearer = "mine" } });
            defer gpa.free(own);
            try testing.expectEqualStrings("GET||-|Bearer mine|-", own);
            const written = try get(&client, io, .{ .url = api.url(&buf, "/"), .headers = &.{.{ .name = "Authorization", .value = "Key k" }} });
            defer gpa.free(written);
            try testing.expectEqualStrings("GET||-|Key k|-", written);
        }
    }.inSim, .{});
}

test "credentials for what is no origin, or that no field can carry, fail the request and send nothing" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = redirecting });
            defer server.stop();
            var origin_buf: [64]u8 = undefined;
            var buf: [64]u8 = undefined;
            const cases = [_]struct { Client.FixedAuth, Client.SendError }{
                .{ .{ .origin = "api.example", .auth = .{ .bearer = "t" } }, error.InvalidUrl },
                .{ .{ .origin = "ftp://api.example", .auth = .{ .bearer = "t" } }, error.UnsupportedScheme },
                .{ .{ .origin = server.url(&origin_buf, "/"), .auth = .{ .bearer = "t\r\nX: y" } }, error.InvalidHeader },
            };
            for (cases) |case| {
                var client: Client = .init(gpa, .{ .auth = case[0] });
                defer client.deinit(io);
                try expect.failure(case[1], client.send(io, .{ .url = server.url(&buf, "/") }));
            }
            try expect.equal(@as(u64, 0), server.accepted.load(.monotonic).raw());
        }
    }.inSim, .{});
}

test "a redirect off the origin keeps the proxy's answer, and the jar's cookies for where it leads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const target = try Server.start(gpa, io, .{ .answer = redirecting });
            defer target.stop();
            const first = try Server.start(gpa, io, .{ .context = &target.port, .answer = elsewhere });
            defer first.stop();
            const proxy = try TestProxy.start(gpa, io, .{ .credential = "u:p" });
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var jar: CookieJar = .init(gpa, .{});
            defer jar.deinit(io);
            var target_url: [64]u8 = undefined;
            try jar.store(io, try url_mod.parse(target.url(&target_url, "/")), "there=1");
            var proxy_url: [64]u8 = undefined;
            var client: Client = .init(gpa, .{
                .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://u:p@127.0.0.1:{d}", .{proxy.port}), .lowercase) },
                .cookies = &jar,
            });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, .{ .url = first.url(&buf, "/"), .headers = &.{.{ .name = "Cookie", .value = "mine=1" }} });
            defer gpa.free(body);
            try testing.expectEqualStrings("GET||-|-|there=1", body);
            const log = try proxy.lines(gpa);
            defer gpa.free(log);
            // A challenge, the answer, and the redirected request answered at once.
            try expect.equal(@as(usize, 3), std.mem.count(u8, log, "\n"));
            try testing.expect(std.mem.endsWith(u8, log, "/echo HTTP/1.1 [Basic ]\n"));
        }
    }.inSim, .{});
}

/// 503 to each connection's first request, then the request echoed.
fn unavailableFirst(context: ?*anyopaque, request: Server.Request) Server.Answer {
    const retry_after: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes its Retry-After
    if (request.index == 0) return .{ .bytes = print("HTTP/1.1 503 Busy\r\nRetry-After: {s}\r\nContent-Length: 0\r\n\r\n", .{retry_after.*}) };
    return echoOf(request);
}

test "statuses the retries cover are tried again after Retry-After or a backoff, within the deadline" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const fast: Client.Options = .{ .retries = .{ .statuses = policy.Retries.transient, .base = .fromMilliseconds(1), .cap = .fromMilliseconds(5) } };
            var buf: [64]u8 = undefined;
            for ([_][]const u8{ "0", "Thu, 01 Jan 1970 00:00:00 GMT" }) |after| {
                const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&after)), .answer = unavailableFirst }); // safe: the handler only reads it
                defer server.stop();
                var client: Client = .init(gpa, fast);
                defer client.deinit(io);
                var d: Diagnostics = .{};
                const body = try get(&client, io, .{ .method = .post, .url = server.url(&buf, "/"), .body = .{ .bytes = "b" }, .diagnostics = &d });
                defer gpa.free(body);
                try testing.expectEqualStrings("POST|b|-|-|-", body);
                try expect.equal(@as(u8, 1), d.retries);
                try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
            }
            {
                // Not covered by default, and not past what the caller waits for.
                const long: []const u8 = "3600";
                const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&long)), .answer = unavailableFirst }); // safe: the handler only reads it
                defer server.stop();
                var plain: Client = .init(gpa, .{});
                defer plain.deinit(io);
                var response = try plain.send(io, .{ .url = server.url(&buf, "/") });
                try expect.equal(std.http.Status.service_unavailable, response.status);
                response.deinit(io);
                var client: Client = .init(gpa, fast);
                defer client.deinit(io);
                var again = try client.send(io, .{ .url = server.url(&buf, "/") });
                defer again.deinit(io);
                try expect.equal(std.http.Status.service_unavailable, again.status);
                try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
            }
            {
                // A backoff that would end past the request's deadline is not waited.
                const five: []const u8 = "5";
                const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&five)), .answer = unavailableFirst }); // safe: the handler only reads it
                defer server.stop();
                var client: Client = .init(gpa, fast);
                defer client.deinit(io);
                var response = try client.send(io, .{ .url = server.url(&buf, "/"), .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.service_unavailable, response.status);
            }
        }
    }.inSim, .{});
}

/// The first request the server sees is met by a closed connection.
fn hangUpFirst(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.number == 0) return .{ .close = true };
    return echoOf(request);
}

test "a connection that fails before any answer is tried again when the request can go again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var buf: [64]u8 = undefined;
            const fast: Client.Options = .{ .retries = .{ .base = .fromMilliseconds(1) } };
            {
                const server = try Server.start(gpa, io, .{ .answer = hangUpFirst });
                defer server.stop();
                var client: Client = .init(gpa, fast);
                defer client.deinit(io);
                var d: Diagnostics = .{};
                const body = try get(&client, io, .{ .url = server.url(&buf, "/"), .diagnostics = &d });
                defer gpa.free(body);
                try testing.expectEqualStrings("GET||-|-|-", body);
                try expect.equal(@as(u8, 1), d.retries);
            }
            {
                // A POST may have reached the server: never sent twice.
                const server = try Server.start(gpa, io, .{ .answer = hangUpFirst });
                defer server.stop();
                var client: Client = .init(gpa, fast);
                defer client.deinit(io);
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = .post, .url = server.url(&buf, "/"), .body = .{ .bytes = "x" } }));
                try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

/// A server that wants `Mufasa:Circle of Life`, by the scheme the context
/// names.
fn guarded(context: ?*anyopaque, request: Server.Request) Server.Answer {
    const scheme: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes its scheme
    const given = Server.headerValue(request.head, "authorization") orelse "";
    const good = if (std.mem.eql(u8, scheme.*, "Basic"))
        std.mem.eql(u8, given, "Basic TXVmYXNhOkNpcmNsZSBvZiBMaWZl")
    else if (std.mem.eql(u8, scheme.*, "Bearer"))
        std.mem.eql(u8, given, "Bearer t0k3n")
    else
        // Digest: the first answer is told its nonce went stale.
        std.mem.find(u8, given, "nonce=\"n2\"") != null and std.mem.startsWith(u8, given, "Digest username=\"Mufasa\"");
    if (good) return echoOf(request);
    if (std.mem.eql(u8, scheme.*, "Digest")) {
        const stale = std.mem.find(u8, given, "nonce=\"n1\"") != null;
        return .{ .bytes = print("HTTP/1.1 401 No\r\nWWW-Authenticate: Digest realm=\"r\", qop=\"auth\", nonce=\"{s}\"{s}\r\nContent-Length: 0\r\n\r\n", .{ if (stale) "n2" else "n1", if (stale) ", stale=true" else "" }) };
    }
    return .{ .bytes = print("HTTP/1.1 401 No\r\nWWW-Authenticate: {s} realm=\"r\"\r\nContent-Length: 0\r\n\r\n", .{scheme.*}) };
}

const Store = struct {
    secret: Credentials.Secret,
    filled: u32 = 0,
    taken: u32 = 0,
    refused: u32 = 0,

    filling: Credentials = .{ .fillFn = fill, .doneFn = done },

    fn credentials(s: *Store) *Credentials {
        return &s.filling;
    }

    fn fill(_: Io, c: *Credentials, query: Credentials.Query) Credentials.FillError!?Credentials.Secret {
        const s: *Store = @alignCast(@fieldParentPtr("filling", c));
        std.debug.assert(std.mem.eql(u8, query.realm.?, "r"));
        s.filled += 1;
        return s.secret;
    }

    fn done(_: Io, c: *Credentials, _: Credentials.Query, _: Credentials.Secret, accepted: bool) void {
        const s: *Store = @alignCast(@fieldParentPtr("filling", c));
        if (accepted) s.taken += 1 else s.refused += 1;
    }
};

test "a 401 is answered from the caller's credentials once, and the answer sent from then on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var buf: [64]u8 = undefined;
            for ([_]struct { []const u8, Credentials.Secret }{
                .{ "Basic", .{ .password = .{ .user = "Mufasa", .password = "Circle of Life" } } },
                .{ "Bearer", .{ .token = "t0k3n" } },
                .{ "Digest", .{ .password = .{ .user = "Mufasa", .password = "Circle of Life" } } },
            }) |case| {
                const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&case[0])), .answer = guarded }); // safe: the handler only reads it
                defer server.stop();
                var store: Store = .{ .secret = case[1] };
                var client: Client = .init(gpa, .{ .credentials = store.credentials() });
                defer client.deinit(io);
                for (0..3) |_| {
                    const body = try get(&client, io, .{ .method = .put, .url = server.url(&buf, "/repo"), .body = .{ .bytes = "x" } });
                    defer gpa.free(body);
                    try testing.expect(std.mem.startsWith(u8, body, "PUT|x|-|"));
                }
                try expect.equal(@as(u32, 1), store.filled);
                try expect.equal(@as(u32, 1), store.taken);
                // 401, then the answer (Digest: twice, for the stale nonce), then
                // the answer at once for each later request.
                const extra: u32 = if (std.mem.eql(u8, case[0], "Digest")) 1 else 0;
                try expect.equal(@as(u64, 4 + extra), server.requests.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

test "a refused answer is reported and the 401 handed back, and a request's own credentials go unasked" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var buf: [64]u8 = undefined;
            const scheme: []const u8 = "Basic";
            const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&scheme)), .answer = guarded }); // safe: the handler only reads it
            defer server.stop();
            var store: Store = .{ .secret = .{ .password = .{ .user = "Mufasa", .password = "wrong" } } };
            var client: Client = .init(gpa, .{ .credentials = store.credentials() });
            defer client.deinit(io);
            var response = try client.send(io, .{ .url = server.url(&buf, "/") });
            try expect.equal(std.http.Status.unauthorized, response.status);
            response.deinit(io);
            try expect.equal(@as(u32, 1), store.refused);
            const body = try get(&client, io, .{ .url = server.url(&buf, "/"), .auth = .{ .basic = .{ .user = "Mufasa", .password = "Circle of Life" } } });
            defer gpa.free(body);
            try testing.expectEqualStrings("GET||-|Basic TXVmYXNhOkNpcmNsZSBvZiBMaWZl|-", body);
            try expect.equal(@as(u32, 1), store.filled);
        }
    }.inSim, .{});
}

/// Sets a cookie at `/login` and redirects home; echoes elsewhere.
fn session(_: ?*anyopaque, request: Server.Request) Server.Answer {
    const path = Server.pathOf(request.head);
    if (std.mem.eql(u8, path, "/login")) return .{ .bytes = "HTTP/1.1 302 Found\r\nSet-Cookie: sid=42; Path=/; HttpOnly\r\nSet-Cookie: lang=en\r\nLocation: /home\r\nContent-Length: 0\r\n\r\n" };
    return echoOf(request);
}

test "cookies set on a redirect go with the redirected request and every later one" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = session });
            defer server.stop();
            var jar: CookieJar = .init(gpa, .{});
            defer jar.deinit(io);
            var client: Client = .init(gpa, .{ .cookies = &jar });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const home = try get(&client, io, .{ .url = server.url(&buf, "/login") });
            defer gpa.free(home);
            try testing.expectEqualStrings("GET||-|-|sid=42; lang=en", home);
            const own = try get(&client, io, .{ .url = server.url(&buf, "/x"), .headers = &.{.{ .name = "Cookie", .value = "mine=1" }} });
            defer gpa.free(own);
            try testing.expectEqualStrings("GET||-|-|mine=1", own);
            try expect.equal(@as(u32, 2), jar.count());
        }
    }.inSim, .{});
}

/// A body that takes a while, so connections are held.
fn slowOk(_: ?*anyopaque, _: Server.Request) Server.Answer {
    return .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow", .piece = 2, .pause = .fromMilliseconds(20) };
}

test "a route at its limit makes requests wait their turn, or time out waiting" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = slowOk });
            defer server.stop();
            var client: Client = .init(gpa, .{ .pool = .{ .max_per_route = 1 } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/");
            const Task = struct {
                fn run(c: *Client, u: []const u8, out: *anyerror!void) void {
                    out.* = each(c, u);
                }
                fn each(c: *Client, u: []const u8) !void {
                    for (0..3) |_| {
                        const body = try get(c, test_io.io(), .{ .url = u });
                        defer testing.allocator.free(body);
                        if (!std.mem.eql(u8, body, "slow")) return error.TestUnexpectedResult;
                    }
                }
            };
            var group: Io.Group = .init;
            defer group.cancel(io);
            var results: [3]anyerror!void = undefined;
            for (&results) |*out| group.concurrent(io, Task.run, .{ &client, url, out }) catch return error.SkipZigTest;
            try group.await(io);
            for (results) |r| try r;
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
            // One held: the next waits until its deadline.
            var held = try client.send(io, .{ .url = url });
            defer held.deinit(io);
            var d: Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = url, .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }, .diagnostics = &d }));
            try expect.equal(Diagnostics.Stage.wait, d.stage);
            try expect.equal(Diagnostics.Timeout.deadline, d.timeout.?);
        }
    }.inSim, .{});
}

test "a client with a route limit closes its kept connections reading no connection it freed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            // Freed memory stays inaccessible on this allocator: a read of a closed
            // connection's bytes faults here, where another allocator hands them out
            // again and the read goes on with whatever is there.
            var quarantine: shakedown.alloc.Quarantine = .init(.{});
            defer quarantine.deinit();
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, .{ .answer = slowOk });
            defer server.stop();
            var client: Client = .init(quarantine.allocator(), .{ .pool = .{ .max_per_route = 1 } });
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/") });
            const body = try response.reader(io).allocRemaining(testing.allocator, .unlimited);
            defer testing.allocator.free(body);
            response.deinit(io);
            try expect.equal(@as(u32, 1), client.stats().idle);
            client.deinit(io);
        }
    }.inSim, .{});
}

fn kib(_: ?*anyopaque, _: Server.Request) Server.Answer {
    const body: [1000]u8 = @splat('k');
    return .{ .bytes = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3e8\r\n" ++ body ++ "\r\n0\r\n\r\n" };
}

test "a body left unread is drained when it is small, so the connection is kept" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = kib });
            defer server.stop();
            var buf: [64]u8 = undefined;
            for ([_]struct { u32, u64 }{ .{ 64 << 10, 1 }, .{ 10, 3 } }) |case| {
                var client: Client = .init(gpa, .{ .pool = .{ .drain = Body.Drain{ .bytes = .fromRaw(case[0]) } } });
                defer client.deinit(io);
                for (0..3) |_| {
                    var response = try client.send(io, .{ .url = server.url(&buf, "/") });
                    response.deinit(io);
                }
                try expect.equal(case[1], client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// A chunked body that trickles, a one-byte chunk every 20 ms for 10 s, as
/// an event stream's keep-alives do.
const trickling = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" ++ chunks: {
    const chunk = "1\r\n:\r\n";
    var all: [chunk.len * 500]u8 = undefined;
    for (0..500) |i| @memcpy(all[i * chunk.len ..][0..chunk.len], chunk);
    const done = all;
    break :chunks &done;
} ++ "0\r\n\r\n";

test "a body that does not end within the drain's time closes its connection, and deinit returns by it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .bytes = trickling, .piece = 6, .pause = .fromMilliseconds(20) }));
            defer server.stop();
            var buf: [64]u8 = undefined;
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var response = try client.send(io, .{ .url = server.url(&buf, "/") });
            const start = Io.Clock.awake.now(io);
            response.deinit(io);
            // The default drain's 100 ms, and room for a loaded machine; the body
            // itself would take 10 s.
            try testing.expect(start.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 2000);
            var again = try client.send(io, .{ .url = server.url(&buf, "/") });
            again.deinit(io);
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Sends, then drops the response unread, its drain reading the trickling body until a cancel lands.
fn dropDraining(client: *Client, io: Io, url: []const u8) !void {
    var response = try client.send(io, .{ .url = url });
    response.deinit(io);
    // deinit returns nothing: a cancel its drain met is still asked for here.
    try io.sleep(.fromSeconds(5), .awake);
}

test "a cancel that lands while a finished response drains its body is still asked for after deinit" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .bytes = trickling, .piece = 6, .pause = .fromMilliseconds(20) }));
            defer server.stop();
            var buf: [64]u8 = undefined;
            // A drain long enough that the cancel lands inside it.
            var client: Client = .init(gpa, .{ .pool = .{ .drain = .{ .time = .fromSeconds(10) } } });
            defer client.deinit(io);
            var task = try io.concurrent(dropDraining, .{ &client, io, server.url(&buf, "/") });
            try io.sleep(.fromMilliseconds(300), .awake);
            const start = Io.Clock.awake.now(io);
            try expect.failure(error.Canceled, task.cancel(io));
            try testing.expect(start.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 2000);
        }
    }.inSim, .{});
}

test "a request's deadline bounds its head and its body's reads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var buf: [64]u8 = undefined;
            const ms100: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
            {
                const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .silent = true }));
                defer server.stop();
                var client: Client = .init(gpa, .{});
                defer client.deinit(io);
                var d: Diagnostics = .{};
                try expect.failure(error.TimedOut, client.send(io, .{ .url = server.url(&buf, "/"), .timeout = ms100, .diagnostics = &d }));
                try expect.equal(Diagnostics.Timeout.deadline, d.timeout.?);
                try expect.equal(@as(u32, 0), client.stats().idle);
            }
            {
                const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789", .piece = 41, .pause = .fromSeconds(5) }));
                defer server.stop();
                var client: Client = .init(gpa, .{});
                defer client.deinit(io);
                var d: Diagnostics = .{};
                var response = try client.send(io, .{ .url = server.url(&buf, "/"), .timeout = ms100, .diagnostics = &d });
                defer response.deinit(io);
                try expect.failure(error.TimedOut, response.collect(gpa, io, .unlimited));
                try expect.equal(Diagnostics.Timeout.deadline, d.timeout.?);
            }
        }
    }.inSim, .{});
}

test "a connection slower than the low-speed limit is given up on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const trickle = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n" ++ "abcdefghijklmnopqrst";
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .bytes = trickle, .piece = 1, .pause = .fromMilliseconds(30) }));
            defer server.stop();
            var client: Client = .init(gpa, .{ .timeouts = .{ .low_speed = .{ .bytes_per_second = 1000, .window = .fromMilliseconds(200) } } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var d: Diagnostics = .{};
            const result = client.send(io, .{ .url = server.url(&buf, "/"), .diagnostics = &d });
            if (result) |r| {
                var response = r;
                defer response.deinit(io);
                try expect.failure(error.TimedOut, response.collect(gpa, io, .unlimited));
            } else |err| try expect.equal(error.TimedOut, err);
            try expect.equal(Diagnostics.Timeout.low_speed, d.timeout.?);
        }
    }.inSim, .{});
}

test "Expect: 100-continue sends the body on the go-ahead, or never when refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var buf: [64]u8 = undefined;
            for ([_]Server.Expect{ .go_ahead, .ignore, .hints, .refuse }) |expectation| {
                // Windows' Io cannot wait a bounded time on a socket: the body goes
                // at once, into a connection the server may have closed.
                if (expectation == .refuse and builtin.target.os.tag == .windows) continue;
                const server = try Server.start(gpa, io, .{ .answer = redirecting, .expect = expectation });
                defer server.stop();
                var client: Client = .init(gpa, .{ .expect_continue_timeout = .fromMilliseconds(50), .timeouts = .{ .activity = .fromSeconds(5) } });
                defer client.deinit(io);
                var response = try client.send(io, .{ .method = .put, .url = server.url(&buf, "/echo"), .body = .{ .bytes = "payload" }, .expect_continue = true });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .unlimited);
                defer gpa.free(body);
                const seen = try server.received(gpa);
                defer gpa.free(seen);
                try testing.expect(std.mem.find(u8, seen, "Expect: 100-continue\r\n") != null);
                if (expectation == .refuse) {
                    try expect.equal(std.http.Status.expectation_failed, response.status);
                    try testing.expect(std.mem.find(u8, seen, "payload") == null);
                } else {
                    try testing.expectEqualStrings("PUT|payload|-|-|-", body);
                }
            }
        }
    }.inSim, .{});
}

test "a written body waits for the go-ahead too, and goes nowhere when the server answers first" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            if (builtin.target.os.tag == .windows) return error.SkipZigTest;
            var buf: [64]u8 = undefined;
            for ([_]Server.Expect{ .go_ahead, .refuse }) |expectation| {
                const server = try Server.start(gpa, io, .{ .answer = redirecting, .expect = expectation });
                defer server.stop();
                var client: Client = .init(gpa, .{});
                defer client.deinit(io);
                var out = try client.begin(io, .{ .method = .put, .url = server.url(&buf, "/echo"), .body = .{ .streamed = .{ .length = 7 } }, .expect_continue = true });
                defer out.deinit(io);
                try out.writer().writeAll("payload");
                var response = try out.finish(io);
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .unlimited);
                defer gpa.free(body);
                if (expectation == .refuse) {
                    try expect.equal(std.http.Status.expectation_failed, response.status);
                } else try testing.expectEqualStrings("PUT|payload|-|-|-", body);
            }
        }
    }.inSim, .{});
}

fn switching(_: ?*anyopaque, _: Server.Request) Server.Answer {
    return .{ .bytes = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n", .echo = true };
}

test "a 101 hands the connection over, and so does a CONNECT through a proxy" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = switching });
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/"), .headers = &.{ .{ .name = "Upgrade", .value = "echo" }, .{ .name = "Connection", .value = "Upgrade" } } });
            var upgraded = try response.upgrade(io);
            response.deinit(io);
            try upgraded.writer(io).writeAll("ping");
            try upgraded.flush(io);
            try testing.expectEqualStrings("ping", try upgraded.reader(io).takeArray(4));
            upgraded.close(io);
            try expect.equal(@as(u32, 0), client.stats().in_use);

            const echo_server = try Server.start(gpa, io, .{ .answer = switching });
            defer echo_server.stop();
            const proxy = try TestProxy.start(gpa, io, .{});
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var proxy_url: [64]u8 = undefined;
            var through: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
            defer through.deinit(io);
            var tunnel = try through.send(io, .{ .method = .connect, .url = echo_server.url(&buf, "/") });
            try expect.equal(std.http.Status.ok, tunnel.status);
            var raw = try tunnel.upgrade(io);
            tunnel.deinit(io);
            // The tunnel reaches the server itself: it answers HTTP, then echoes.
            try raw.writer(io).writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try raw.flush(io);
            const head = try raw.reader(io).takeDelimiterInclusive('\n');
            try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 101"));
            raw.close(io);
            const log = try proxy.lines(gpa);
            defer gpa.free(log);
            try testing.expect(std.mem.startsWith(u8, log, "CONNECT 127.0.0.1:"));
        }
    }.inSim, .{});
}

test "a chunked body's trailer fields are read once the body is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixed("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Checksum\r\n\r\n2\r\nok\r\n0\r\nChecksum: abc\r\nX-Folded: a\r\n b\r\n\r\n"));
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = server.url(&buf, "/") });
                defer response.deinit(io);
                try expect.equal(null, response.trailers());
                const body = try response.collect(gpa, io, .unlimited);
                defer gpa.free(body);
                const t = response.trailers().?;
                try testing.expectEqualStrings("abc", t.get("checksum").?);
                try testing.expectEqualStrings("a   b", t.get("x-folded").?);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

const Recorder = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,
    observing: Observer = .{ .eventFn = on },

    fn observer(r: *Recorder) *Observer {
        return &r.observing;
    }

    fn on(o: *Observer, event: Observer.Event) void {
        const r: *Recorder = @alignCast(@fieldParentPtr("observing", o));
        const line = switch (event) {
            .head => |h| std.mem.print(r.buf[r.len..], "head{d} ", .{h.status}),
            else => std.mem.print(r.buf[r.len..], "{t} ", .{event}),
        } catch return;
        r.len += line.len;
    }
};

/// Adds the attempt's number as a field.
const Numbering = struct {
    texts: [8][4]u8 = undefined,
    preparing: Prepare = .{ .prepareFn = prepare },

    fn hook(n: *Numbering) *Prepare {
        return &n.preparing;
    }

    fn prepare(_: Io, p: *Prepare, attempt: *Prepare.Attempt) Prepare.Error!void {
        const n: *Numbering = @alignCast(@fieldParentPtr("preparing", p));
        const text = std.mem.print(&n.texts[attempt.number], "{d}", .{attempt.number}) catch unreachable; // unreachable: fewer than eight attempts
        attempt.add(.{ .name = "Content-Type", .value = text }) catch return error.PrepareFailed;
    }
};

/// Which retries send a request once more that a kept connection fails under.
const Resend = struct {
    retries: policy.Retries,
    goes: bool,

    const cases = [_]Resend{
        .{ .retries = .none, .goes = false },
        .{ .retries = .{ .connection = false }, .goes = false },
        .{ .retries = .{ .max_attempts = 1 }, .goes = true },
        .{ .retries = .{}, .goes = true },
    };
};

/// Answers the first request of each connection, reads the second and closes.
fn onceEach(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.index == 0) return echoOf(request);
    return .{ .close = true };
}

test "a request a kept connection fails under goes once more, prepared again, only when its retries cover connections" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for (Resend.cases, 0..) |case, number| {
                errdefer std.debug.print("case {d}\n", .{number});
                const server = try Server.start(gpa, io, .{ .answer = onceEach });
                defer server.stop();
                var numbering: Numbering = .{};
                var client: Client = .init(gpa, .{ .retries = case.retries, .prepare = numbering.hook() });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                gpa.free(try get(&client, io, .{ .url = server.url(&buf, "/") }));
                var d: Diagnostics = .{};
                const second = get(&client, io, .{ .url = server.url(&buf, "/"), .diagnostics = &d });
                if (case.goes) {
                    const body = try second;
                    defer gpa.free(body);
                    try testing.expectEqualStrings("GET||2|-|-", body);
                } else try expect.failure(error.ConnectionFailed, second);
                try expect.equal(@as(u8, 0), d.retries);
                try expect.equal(@as(u64, if (case.goes) 3 else 2), server.requests.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

test "a POST a kept connection fails under goes once more when its caller says it is idempotent and its body can go again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const Case = struct { says: bool, taken: bool = false };
            for ([_]Case{ .{ .says = true }, .{ .says = false }, .{ .says = true, .taken = true } }, 0..) |case, number| {
                errdefer std.debug.print("case {d}\n", .{number});
                const server = try Server.start(gpa, io, .{ .answer = onceEach });
                defer server.stop();
                var client: Client = .init(gpa, .{ .retries = .{ .max_attempts = 1 } });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                gpa.free(try get(&client, io, .{ .url = server.url(&buf, "/") }));
                var source: Io.Reader = .fixed("x");
                const second = get(&client, io, .{
                    .method = .post,
                    .url = server.url(&buf, "/"),
                    .body = if (case.taken) .{ .reader = .{ .reader = &source, .length = 1 } } else .{ .bytes = "x" },
                    .idempotent = case.says,
                });
                const goes = case.says and !case.taken;
                if (goes) {
                    const body = try second;
                    defer gpa.free(body);
                    try testing.expectEqualStrings("POST|x|-|-|-", body);
                } else try expect.failure(error.ConnectionFailed, second);
                // The `GET`, and the `POST` once or twice.
                try expect.equal(@as(u64, if (goes) 3 else 2), server.requests.load(.monotonic).raw());
                try expect.equal(@as(u64, if (goes) 2 else 1), server.accepted.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

/// The first request is answered with a 502.
fn badGatewayFirst(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.number == 0) return .{ .bytes = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n" };
    return echoOf(request);
}

test "a POST its caller says is idempotent is tried again after a failure and a status, as its retries have it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]@FieldType(Server.Handler, "answer"){ hangUpFirst, badGatewayFirst }) |answer| {
                const server = try Server.start(gpa, io, .{ .answer = answer });
                defer server.stop();
                var client: Client = .init(gpa, .{ .retries = .{ .base = .fromMilliseconds(1), .statuses = policy.Retries.transient } });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var d: Diagnostics = .{};
                const body = try get(&client, io, .{ .method = .post, .url = server.url(&buf, "/"), .body = .{ .bytes = "x" }, .idempotent = true, .diagnostics = &d });
                defer gpa.free(body);
                try testing.expectEqualStrings("POST|x|-|-|-", body);
                try expect.equal(@as(u8, 1), d.retries);
                try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
            }
        }
    }.inSim, .{});
}

/// Over HTTP/2, what `onceEach` does; notes the number each request was
/// prepared under.
const OnceEach = struct {
    var numbers: [8]u8 = undefined;
    var asked: usize = 0;

    fn on(c: *H2Server.Conn, event: wire.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        for (event.headers.fields) |f| if (std.mem.eql(u8, f.name, "content-type")) {
            numbers[asked] = f.value[0];
        };
        asked += 1;
        if (event.headers.stream != 1) return false;
        try c.answer(event.headers.stream, "200", true);
        return true;
    }
};

test "a request a kept HTTP/2 connection fails under goes once more, prepared again, only when its retries cover connections" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for (Resend.cases, 0..) |case, number| {
                errdefer std.debug.print("case {d}\n", .{number});
                const server = try H2Server.start(gpa, io, .{ .on = OnceEach.on });
                defer server.stop();
                OnceEach.asked = 0;
                var numbering: Numbering = .{};
                var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .retries = case.retries, .prepare = numbering.hook() });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                gpa.free(try get(&client, io, .{ .url = server.url(&buf, "/") }));
                const second = get(&client, io, .{ .url = server.url(&buf, "/") });
                if (case.goes) gpa.free(try second) else try expect.failure(error.ConnectionFailed, second);
                try testing.expectEqualStrings(if (case.goes) "112" else "11", OnceEach.numbers[0..OnceEach.asked]);
            }
        }
    }.inSim, .{});
}

test "the observer sees each step, and the prepare hook every attempt" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = redirecting });
            defer server.stop();
            var recorder: Recorder = .{};
            var numbering: Numbering = .{};
            var client: Client = .init(gpa, .{ .observer = recorder.observer(), .prepare = numbering.hook() });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, .{ .url = server.url(&buf, "/keep"), .method = .post, .body = .{ .bytes = "x" } });
            defer gpa.free(body);
            try testing.expectEqualStrings("POST|x|2|-|-", body);
            try testing.expectEqualStrings("connected sent head307 redirect reused sent head200 ", recorder.buf[0..recorder.len]);
        }
    }.inSim, .{});
}

/// Notes, per attempt, which fields the hook was shown.
const Shown = struct {
    lines: [4][128]u8 = undefined,
    lens: [4]usize = @splat(0),
    attempts: usize = 0,
    preparing: Prepare = .{ .prepareFn = prepare },

    fn prepare(_: Io, p: *Prepare, attempt: *Prepare.Attempt) Prepare.Error!void {
        const s: *Shown = @alignCast(@fieldParentPtr("preparing", p));
        var w: Io.Writer = .fixed(&s.lines[s.attempts]);
        for (attempt.headers) |h| w.print("{s} ", .{h.name}) catch return error.PrepareFailed;
        s.lens[s.attempts] = w.end;
        s.attempts += 1;
    }

    fn at(s: *const Shown, i: usize) []const u8 {
        return s.lines[i][0..s.lens[i]];
    }
};

test "the prepare hook is shown the fields an attempt sends, after a redirect those that still go" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const target = try Server.start(gpa, io, .{ .answer = redirecting });
            defer target.stop();
            const first = try Server.start(gpa, io, .{ .context = &target.port, .answer = elsewhere });
            defer first.stop();
            var shown: Shown = .{};
            var client: Client = .init(gpa, .{ .prepare = &shown.preparing });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, .{
                .method = .post,
                .url = first.url(&buf, "/"),
                .headers = &.{
                    .{ .name = "Authorization", .value = "Basic c2VjcmV0" },
                    .{ .name = "X-Kept", .value = "1" },
                    .{ .name = "Content-Type", .value = "text/plain" },
                },
                .body = .{ .bytes = "x" },
            });
            defer gpa.free(body);
            try testing.expectEqualStrings("GET||-|-|-", body);
            try expect.equal(@as(usize, 2), shown.attempts);
            try testing.expectEqualStrings("Authorization X-Kept Content-Type ", shown.at(0));
            try testing.expectEqualStrings("X-Kept ", shown.at(1));
        }
    }.inSim, .{});
}

test "a proxy is chosen from the environment per request, and no_proxy goes around it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = redirecting });
            defer server.stop();
            const proxy = try TestProxy.start(gpa, io, .{});
            defer proxy.stop();
            var env: std.process.Environ.Map = .init(gpa);
            defer env.deinit();
            var proxy_url: [64]u8 = undefined;
            try env.put("http_proxy", try std.mem.print(&proxy_url, "http://127.0.0.1:{d}", .{proxy.port}));
            try env.put("no_proxy", "bypass.test");
            const entries = [_]Resolver.Static.Entry{.{ .host = "bypass.test", .addresses = &.{.{ .ip4 = .loopback(0) }} }};
            var static: Resolver.Static = .init(&entries, .system);
            var client: Client = .init(gpa, .{ .proxy = .{ .environment = .{ .env = &env, .rules = .lowercase } }, .resolver = static.resolver() });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const via = try get(&client, io, .{ .url = server.url(&buf, "/echo") });
            defer gpa.free(via);
            var direct_url: [64]u8 = undefined;
            const direct = try get(&client, io, .{ .url = try std.mem.print(&direct_url, "http://bypass.test:{d}/echo", .{server.port}) });
            defer gpa.free(direct);
            const log = try proxy.lines(gpa);
            defer gpa.free(log);
            try expect.equal(@as(usize, 1), std.mem.count(u8, log, "\n"));
            try testing.expect(std.mem.startsWith(u8, log, "GET http://127.0.0.1:"));
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a Unix socket carries requests for any host, which the Host field still names" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            if (!Io.net.has_unix_sockets) return error.SkipZigTest;
            // In the node's own Unix namespace.
            const path = "/run/d.sock";
            const server = Server.startUnix(gpa, io, path, .{ .answer = redirecting }) catch return error.SkipZigTest;
            defer server.stop();
            var client: Client = .init(gpa, .{ .dial = .{ .unix_socket = path } });
            defer client.deinit(io);
            for (0..2) |_| {
                const body = try get(&client, io, .{ .url = "http://docker.local/v1/echo" });
                defer gpa.free(body);
                try testing.expectEqualStrings("GET||-|-|-", body);
            }
            const seen = try server.received(gpa);
            defer gpa.free(seen);
            try testing.expect(std.mem.find(u8, seen, "Host: docker.local\r\n") != null);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "an event of a response on its way into the cache is read as it comes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // One event, then nothing: the connection stays open.
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{
                .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\nb\r\ndata: one\n\n\r\n",
                .echo = true,
            }));
            defer server.stop();
            var memory: Cache.Memory = .init(gpa, .literal("1MiB"));
            defer memory.deinit(io);
            var cache: Cache = .init(memory.store(), .{});
            var client: Client = .init(gpa, .{ .cache = &cache, .timeouts = .{ .activity = .fromSeconds(1) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/events") });
            defer response.deinit(io);
            var data: [64]u8 = undefined;
            var events: sse.Reader = .init(response.readEnd(io), &data);
            try testing.expectEqualStrings("one", (try events.next()).?.data);
        }
    }.inSim, .{});
}

test "Server-Sent Events are read from a body as it streams" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const stream = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" ++
                "e\r\ndata: one\n\nid:\r\n" ++ "e\r\n 7\ndata: two\n\n\r\n" ++ "0\r\n\r\n";
            const server = try Server.start(gpa, io, Server.fixedAnswer(.{ .bytes = stream, .piece = 19, .pause = .fromMilliseconds(5) }));
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/events") });
            defer response.deinit(io);
            var data: [64]u8 = undefined;
            var events: sse.Reader = .init(response.readEnd(io), &data);
            try testing.expectEqualStrings("one", (try events.next()).?.data);
            const two = (try events.next()).?;
            try testing.expectEqualStrings("two", two.data);
            try testing.expectEqualStrings("7", two.id);
            try expect.equal(null, try events.next());
        }
    }.inSim, .{});
}

/// Wants `sid` sent and Basic answered; sets the cookie on the first
/// request.
fn sessionGuarded(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "authorization") == null) return .{ .bytes = "HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"r\"\r\nSet-Cookie: sid=1\r\nContent-Length: 0\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" };
}

test "a warm client with cookies, a kept answer and fields of its own still allocates nothing per request" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, .{ .answer = sessionGuarded });
            defer server.stop();
            var counting: shakedown.alloc.Counting = .init(testing.allocator);
            var jar: CookieJar = .init(testing.allocator, .{});
            defer jar.deinit(io);
            var store: Store = .{ .secret = .{ .password = .{ .user = "a", .password = "b" } } };
            var client: Client = .init(counting.allocator(), .{ .cookies = &jar, .credentials = store.credentials(), .headers = &.{.{ .name = "X-Api", .value = "2" }}, .timeouts = .{ .activity = .fromSeconds(30) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/");
            var body: [8]u8 = undefined;
            for (0..53) |i| {
                if (i == 3) counting = .{ .child = counting.child, .live_bytes = counting.live_bytes };
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                const n = try response.reader(io).readSliceShort(&body);
                try testing.expectEqualStrings("ok", body[0..n]);
            }
            try expect.equal(@as(u64, 0), counting.allocations);
            try expect.equal(@as(u64, 0), counting.frees);
            const seen = try server.received(testing.allocator);
            defer testing.allocator.free(seen);
            try testing.expect(std.mem.endsWith(u8, seen, "Authorization: Basic YTpi\r\nCookie: sid=1\r\nX-Api: 2\r\n\r\n"));
        }
    }.inSim, .{});
}

fn hostOf(_: ?*anyopaque, request: Server.Request) Server.Answer {
    var host_buf: [128]u8 = undefined;
    const host = Server.headerValue(request.head, "host") orelse "-";
    @memcpy(host_buf[0..host.len], host);
    return ok(host_buf[0..host.len]);
}

test "a host in Unicode goes as IDNA's ASCII form, to the resolver and in Host; one IDNA refuses is an invalid URL" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, .{ .answer = hostOf });
            defer server.stop();
            const entries = [_]Resolver.Static.Entry{.{ .host = "xn--bcher-kva.test", .addresses = &.{.{ .ip4 = .loopback(0) }} }};
            var static: Resolver.Static = .init(&entries, .system);
            var client: Client = .init(gpa, .{ .resolver = static.resolver() });
            defer client.deinit(io);
            var url: [64]u8 = undefined;
            const body = try get(&client, io, .{ .url = try std.mem.print(&url, "http://B\u{dc}cher.TEST:{d}/", .{server.port}) });
            defer gpa.free(body);
            var want: [64]u8 = undefined;
            try testing.expectEqualStrings(try std.mem.print(&want, "xn--bcher-kva.test:{d}", .{server.port}), body);
            // A ZERO WIDTH JOINER between letters: CheckJoiners refuses it.
            try expect.failure(error.InvalidUrl, client.send(io, .{ .url = "http://a\u{200d}b.test/" }));
            // Punycode that does not decode.
            try expect.failure(error.InvalidUrl, client.send(io, .{ .url = "http://xn--a-.test/" }));
        }
    }.inSim, .{});
}
