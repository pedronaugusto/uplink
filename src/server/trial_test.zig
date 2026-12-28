//! `Trial` against handlers whose answers are known, and against the same
//! handlers over a socket's server where the two could differ.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const test_io = @import("../testing/io.zig");
const Server = @import("Server.zig");
const Handler = @import("Handler.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Router = @import("Router.zig");
const Trial = @import("Trial.zig");

/// Says the request back: method, path, query, a field, the peer and the body.
fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 16));
    defer testing.allocator.free(body);
    const w = try response.writer(io);
    try w.print("{s}|{s}|{s}|{s}|{s}|{}|{s}", .{
        request.method.name,
        request.path,
        request.query orelse "-",
        request.headers.get("x-a") orelse "-",
        request.host,
        request.secure,
        body,
    });
    if (request.remote) |r| try w.print("|{f}", .{r});
    if (request.peer_certificate) |c| try w.print("|{s}", .{c});
    return response.end(io);
}

test "a handler is given the request as asked, and its answer is given back" {
    const gpa = testing.allocator;
    const io = testing.io;
    var got = try Trial.run(gpa, io, .of(echo), .{ .target = "/users/7?all=1", .headers = &.{.{ .name = "X-A", .value = "b" }} });
    defer got.deinit();
    try expect.equal(std.http.Status.ok, got.status);
    try testing.expectEqualStrings("GET|/users/7|all=1|b|localhost|false|", got.body);
    try testing.expect(got.whole and got.failed == null);
    try testing.expectEqualStrings("37", got.headers.get("content-length").?);
    try testing.expect(got.headers.get("date") != null);
    try testing.expect(std.mem.startsWith(u8, got.raw, "HTTP/1.1 200 OK\r\n"));
    var posted = try Trial.run(gpa, io, .of(echo), .{
        .method = .post,
        .target = "/",
        .host = "api.example:8443",
        .body = "a body",
        .secure = true,
        .remote = try .parse("192.0.2.7", 4000),
        .peer_certificate = "der",
    });
    defer posted.deinit();
    try testing.expectEqualStrings("POST|/|-|-|api.example:8443|true|a body|192.0.2.7:4000|der", posted.body);
}

/// What goes wrong, by path.
fn wrong(io: Io, request: *Request, response: *Response) anyerror!void {
    const path = request.path;
    if (std.mem.eql(u8, path, "/early")) return error.NotReady;
    if (std.mem.eql(u8, path, "/field")) return response.header("X", "a\r\nb");
    if (std.mem.eql(u8, path, "/short")) {
        try response.setLength(10);
        try (try response.writer(io)).writeAll("four");
        return;
    }
    if (std.mem.eql(u8, path, "/late")) {
        try (try response.writer(io)).writeAll("part");
        try response.flush(io);
        return error.LostIt;
    }
    if (std.mem.eql(u8, path, "/canceled")) return error.Canceled;
    unreachable; // unreachable: every path a test asks for is above
}

test "what a handler does wrong comes out as it does on the wire, with its error's name" {
    const gpa = testing.allocator;
    const io = testing.io;
    for ([_]struct { []const u8, u10, []const u8, []const u8, bool }{
        .{ "/early", 500, "NotReady", "", true },
        .{ "/field", 500, "InvalidHeader", "", true },
        .{ "/short", 200, "BodyIncomplete", "four", false },
        .{ "/late", 200, "LostIt", "part", false },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case[0]});
        var got = try Trial.run(gpa, io, .of(wrong), .{ .target = case[0] });
        defer got.deinit();
        try expect.equal(case[1], @backingInt(got.status));
        try testing.expectEqualStrings(case[2], got.failed.?);
        try testing.expectEqualStrings(case[3], got.body);
        try expect.equal(case[4], got.whole);
    }
    try expect.failure(error.Canceled, Trial.run(gpa, io, .of(wrong), .{ .target = "/canceled" }));
}

fn trailed(io: Io, _: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    for (0..2000) |i| try w.print("{d}\n", .{i});
    try response.trailer("X-Sum", "2000");
    return response.end(io);
}

fn takesOver(io: Io, request: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Upgrade", "echo");
    const h = try response.hijack(io);
    try h.writer.writeAll("over ");
    try h.writer.writeAll(request.path);
    return h.flush();
}

test "a long body, its trailer, a HEAD and a connection taken over are read as a client reads them" {
    const gpa = testing.allocator;
    const io = testing.io;
    var long = try Trial.run(gpa, io, .of(trailed), .{ .target = "/" });
    defer long.deinit();
    try testing.expectEqualStrings("chunked", long.headers.get("transfer-encoding").?);
    try testing.expect(std.mem.endsWith(u8, long.body, "\n1998\n1999\n"));
    try testing.expectEqualStrings("2000", long.trailers.get("x-sum").?);
    var head = try Trial.run(gpa, io, .of(echo), .{ .method = .head, .target = "/" });
    defer head.deinit();
    try testing.expectEqualStrings("", head.body);
    try testing.expectEqualStrings("27", head.headers.get("content-length").?);
    try testing.expect(head.whole);
    var over = try Trial.run(gpa, io, .of(takesOver), .{ .target = "/it", .headers = &.{ .{ .name = "Connection", .value = "upgrade" }, .{ .name = "Upgrade", .value = "echo" } } });
    defer over.deinit();
    try expect.equal(std.http.Status.switching_protocols, over.status);
    try testing.expectEqualStrings("over /it", over.body);
}

/// Takes the connection over and waits for the client, then says what came.
fn waits(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Upgrade", "echo");
    const h = try response.hijack(io);
    try h.writer.print("{t} ", .{try h.awaitReadable(io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } })});
    try h.writer.writeAll(if (h.reader.takeByte()) |_| "more" else |err| @errorName(err));
    return h.flush();
}

test "a handler that waits for the client of a connection it took over finds its end" {
    var got = try Trial.run(testing.allocator, testing.io, .of(waits), .{ .headers = &.{ .{ .name = "Connection", .value = "upgrade" }, .{ .name = "Upgrade", .value = "echo" } } });
    defer got.deinit();
    try testing.expectEqualStrings("ready EndOfStream", got.body);
}

fn onlyEarly(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .early_hints;
    return response.send(io, "");
}

test "a handler that ends with a 1xx is told so" {
    var got = try Trial.run(testing.allocator, testing.io, .of(onlyEarly), .{});
    defer got.deinit();
    try expect.equal(std.http.Status.early_hints, got.status);
    try testing.expect(!got.whole);
}

test "a request no client could send is refused, and one the server refuses is answered by it" {
    const gpa = testing.allocator;
    const io = testing.io;
    for ([_]Trial.Ask{
        .{ .target = "" },
        .{ .target = "/a b" },
        .{ .target = "/", .method = .{ .name = "GET /x" } },
        .{ .target = "/", .headers = &.{.{ .name = "X", .value = "a\r\nY: b" }} },
        .{ .target = "/", .headers = &.{.{ .name = "Content-Length", .value = "3" }} },
        .{ .target = "/", .headers = &.{.{ .name = "Host", .value = "a" }} },
    }) |ask| try expect.failure(error.InvalidRequest, Trial.run(gpa, io, .of(echo), ask));
    var nowhere = try Trial.run(gpa, io, .of(echo), .{ .target = "/", .host = "a,b" });
    defer nowhere.deinit();
    try expect.equal(std.http.Status.bad_request, nowhere.status);
    var large = try Trial.run(gpa, io, .of(echo), .{ .method = .post, .target = "/", .body = "too long", .options = .{ .max_body = .fromRaw(3) } });
    defer large.deinit();
    try expect.equal(std.http.Status.payload_too_large, large.status);
}

test "a router is tried whole, with the server's compression" {
    const gpa = testing.allocator;
    const io = testing.io;
    var router: Router = .init(gpa);
    defer router.deinit();
    try router.add("GET /long", .of(plainText));
    var got = try Trial.run(gpa, io, router.handler(), .{
        .target = "/long",
        .headers = &.{.{ .name = "Accept-Encoding", .value = "gzip" }},
        .options = .{ .compression = .{ .codecs = Server.offer(&.{.gzip}) } },
    });
    defer got.deinit();
    try testing.expectEqualStrings("gzip", got.headers.get("content-encoding").?);
    try testing.expect(std.mem.startsWith(u8, got.body, "\x1f\x8b"));
    var none = try Trial.run(gpa, io, router.handler(), .{ .target = "/other" });
    defer none.deinit();
    try expect.equal(std.http.Status.not_found, none.status);
    var other = try Trial.run(gpa, io, router.handler(), .{ .method = .post, .target = "/long" });
    defer other.deinit();
    try expect.equal(std.http.Status.method_not_allowed, other.status);
}

fn plainText(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/plain");
    return response.send(io, shakedown.corpus.repeat("a line of text\n", 500));
}

test "whichever allocation fails, a trial is an answer or a lack of memory, and nothing leaks" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn one(gpa: std.mem.Allocator) !void {
            var got = try Trial.run(gpa, testing.io, .of(plainText), .{ .target = "/" });
            defer got.deinit();
            // A server short of memory says so in its answer.
            if (got.status != .ok) return error.OutOfMemory;
        }
    }.one, .{});
}
