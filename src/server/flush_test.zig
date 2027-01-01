//! `Response.flush` under a coding: what a client can read of an answer that
//! is not at its end, over HTTP/1.1 and HTTP/2, and which answers it leaves as
//! they are.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const warp = @import("warp");
const wire = @import("uplink.wire");
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Client = @import("../client/Client.zig");
const ClientResponse = @import("../client/Response.zig");
const Cors = @import("Cors.zig");
const Router = @import("Router.zig");
const Server = @import("Server.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Trial = @import("Trial.zig");

const every_coding = [_]Server.Coding{ .gzip, .deflate, .zstd, .br };

/// A server on 127.0.0.1 that speaks both versions and compresses, and a
/// client of it that speaks one.
const Pair = struct {
    server: Server,
    listener: Io.net.Server,
    task: Io.Future(Server.ServeError!void),
    client: Client,
    url_buffer: [64]u8 = undefined,

    fn start(p: *Pair, handler: *Server.Handler, compression: Server.Compression, http2: bool) !void {
        try p.startWith(testing.allocator, handler, .{ .compression = compression }, http2);
    }

    /// The server has its memory from `gpa`, the client the testing allocator's.
    fn startWith(p: *Pair, gpa: std.mem.Allocator, handler: *Server.Handler, options: Server.Options, http2: bool) !void {
        const io = test_io.io();
        p.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        errdefer p.listener.deinit(io);
        var both = options;
        both.h2c = .alongside_http1;
        p.server = .init(gpa, handler, both);
        errdefer p.server.deinit(io);
        p.task = try io.concurrent(Server.serve, .{ &p.server, io, &p.listener });
        p.client = .init(testing.allocator, .{ .http2 = if (http2) .prior_knowledge else .off });
    }

    fn stop(p: *Pair) void {
        const io = test_io.io();
        p.client.deinit(io);
        p.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        p.task.await(io) catch {};
        p.server.deinit(io);
        p.listener.deinit(io);
    }

    fn url(p: *Pair, path: []const u8) ![]const u8 {
        return std.mem.print(&p.url_buffer, "http://127.0.0.1:{d}{s}", .{ p.listener.socket.address.getPort(), path });
    }
};

/// The byte every body here has at `at`: no two stretches of it are alike for long.
fn digit(at: usize) u8 {
    const mixed = @as(u64, at) *% 0x9e37_79b9_7f4a_7c15;
    return "0123456789abcdef"[@as(u4, @truncate((mixed ^ (mixed >> 29)) >> 32))]; // safe: any four bits will do
}

fn writeDigits(w: *Io.Writer, from: usize, len: usize) Io.Writer.Error!void {
    for (from..from + len) |at| try w.writeByte(digit(at));
}

fn expectDigits(r: *Io.Reader, from: usize, len: usize) !void {
    for (from..from + len) |at| try expect.equal(digit(at), try r.takeByte());
}

/// The lengths an answer is flushed in: a byte, what a buffer holds, and more than
/// any does.
const lens = [_]usize{ 1, 11, 4096, 70_001, 3, 200 };

/// Writes each of `lens` once the client has read the one before, so each can only
/// have arrived through `flush`. Flushed first, last and twice.
const Pieces = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    /// The client posts it for the head and for each piece.
    read: Io.Semaphore = .{},

    fn handle(h: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const p: *Pieces = @alignCast(@fieldParentPtr("handler", h));
        try response.header("Content-Type", "text/plain");
        try response.flush(io);
        try response.flush(io);
        try p.read.wait(io);
        const w = try response.writer(io);
        var at: usize = 0;
        for (lens) |len| {
            try writeDigits(w, at, len);
            at += len;
            try response.flush(io);
            try response.flush(io);
            try p.read.wait(io);
        }
        try response.trailer("X-Sum", "8");
        try response.end(io);
    }

    /// Read the answer as it is made, to its end and its trailer.
    fn readBy(p: *Pieces, io: Io, response: *ClientResponse) !void {
        p.read.post(io);
        const r = response.reader(io);
        var at: usize = 0;
        for (lens) |len| {
            try expectDigits(r, at, len);
            at += len;
            p.read.post(io);
        }
        try expect.failure(error.EndOfStream, r.takeByte());
        const trailers = response.trailers() orelse return error.TrailersMissing;
        try testing.expectEqualStrings("8", trailers.get("x-sum").?);
    }
};

test "each piece flushed is read, decoded, before the next is written, under every coding and in either version" {
    try test_io.simulated(struct {
        fn inSim() !void {
            inline for (every_coding) |coding| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("{t}, HTTP/2: {}\n", .{ coding, http2 });
                try piecewise(.{ .codecs = Server.offer(&.{coding}) }, http2);
            };
        }

        fn piecewise(compression: Server.Compression, http2: bool) !void {
            const io = test_io.io();
            var pieces: Pieces = .{};
            var pair: Pair = undefined;
            try pair.start(&pieces.handler, compression, http2);
            defer pair.stop();
            var response = try pair.client.send(io, .{ .url = try pair.url("/") });
            defer response.deinit(io);
            try testing.expectEqualStrings(compression.codecs.offered[0].name(), response.headers.get("content-encoding").?);
            try testing.expect(response.headers.get("content-length") == null);
            try pieces.readBy(io, &response);
        }
    }.inSim, .{});
}

test "what is flushed goes through a router and the CORS handler around it, whose Vary stays beside the coding's" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                var pieces: Pieces = .{};
                var router: Router = .init(testing.allocator);
                defer router.deinit();
                try router.add("GET /pieces", &pieces.handler);
                var cors: Cors = try .init(router.handler(), .{ .origins = .{ .list = &.{"https://app.example"} } });
                var pair: Pair = undefined;
                try pair.start(cors.handler(), .{ .codecs = Server.offer(&.{.gzip}) }, http2);
                defer pair.stop();
                var response = try pair.client.send(io, .{ .url = try pair.url("/pieces") });
                defer response.deinit(io);
                try testing.expectEqualStrings("gzip", response.headers.get("content-encoding").?);
                var varies: [2]bool = @splat(false);
                for (response.headers.fields) |f| if (std.ascii.eqlIgnoreCase(f.name, "vary")) {
                    if (std.ascii.eqlIgnoreCase(f.value, "origin")) varies[0] = true;
                    if (std.ascii.eqlIgnoreCase(f.value, "accept-encoding")) varies[1] = true;
                };
                try expect.equalSlices(bool, &.{ true, true }, &varies);
                try pieces.readBy(io, &response);
            }
        }
    }.inSim, .{});
}

/// An event stream, each event written once the client has read the one before.
const Events = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    read: Io.Semaphore = .{},

    fn handle(h: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const e: *Events = @alignCast(@fieldParentPtr("handler", h));
        try response.header("Content-Type", "text/event-stream");
        const w = try response.writer(io);
        for ([_][]const u8{ "one", "two" }) |data| {
            try wire.sse.writeEvent(w, .{ .data = data });
            try response.flush(io);
            try e.read.wait(io);
        }
        var buffer: [16]u8 = undefined;
        var event: wire.sse.EventWriter = try .begin(w, &buffer, .{});
        try event.interface.writeAll("three\nand more than its buffer holds");
        try event.end();
        try response.flush(io);
        try e.read.wait(io);
        try response.end(io);
    }
};

test "an event is read as it is sent, under a coding where the options name the stream's type and as it is where they do not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const codecs = Server.offer(&.{ .zstd, .gzip });
            for ([_]bool{ false, true }) |http2| for ([_]bool{ false, true }) |covered| {
                errdefer std.debug.print("HTTP/2: {}, covered: {}\n", .{ http2, covered });
                var made: Events = .{};
                var pair: Pair = undefined;
                try pair.start(&made.handler, if (covered) .{ .codecs = codecs, .types = &.{ "text/html", "Text/Event-Stream" } } else .{ .codecs = codecs }, http2);
                defer pair.stop();
                var response = try pair.client.send(io, .{ .url = try pair.url("/") });
                defer response.deinit(io);
                try expect.equal(covered, response.headers.get("content-encoding") != null);
                try expect.equal(covered, response.headers.get("vary") != null);
                var data: [64]u8 = undefined;
                var events: wire.sse.Reader = .init(response.readEnd(io), &data);
                for ([_][]const u8{ "one", "two", "three\nand more than its buffer holds" }) |wanted| {
                    try testing.expectEqualStrings(wanted, (try events.next()).?.data);
                    made.read.post(io);
                }
                try expect.equal(null, try events.next());
            };
        }
    }.inSim, .{});
}

const small_flushes = 1000;

/// Flushes after every byte, or at `/nothing` once, with no body.
fn bytewise(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/plain");
    if (std.mem.eql(u8, request.path, "/nothing")) {
        try response.flush(io);
        return response.end(io);
    }
    const w = try response.writer(io);
    for (0..small_flushes) |at| {
        try w.writeByte(digit(at));
        try response.flush(io);
    }
    // And some the last flush did not see.
    try writeDigits(w, small_flushes, 50);
    try response.end(io);
}

test "an answer flushed after every byte is whole, and so is one flushed with nothing in it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            inline for (every_coding) |coding| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("{t}, HTTP/2: {}\n", .{ coding, http2 });
                try whole(.{ .codecs = Server.offer(&.{coding}) }, http2);
            };
        }

        fn whole(compression: Server.Compression, http2: bool) !void {
            const io = test_io.io();
            var pair: Pair = undefined;
            try pair.start(.of(bytewise), compression, http2);
            defer pair.stop();
            for ([_]struct { []const u8, usize }{ .{ "/", small_flushes + 50 }, .{ "/nothing", 0 } }) |case| {
                var response = try pair.client.send(io, .{ .url = try pair.url(case[0]) });
                defer response.deinit(io);
                try testing.expectEqualStrings(compression.codecs.offered[0].name(), response.headers.get("content-encoding").?);
                const r = response.reader(io);
                try expectDigits(r, 0, case[1]);
                try expect.failure(error.EndOfStream, r.takeByte());
            }
        }
    }.inSim, .{});
}

/// Longer than any buffer, so that its front goes before it is flushed.
const begun = 200_000;
const declared = 300_000;

/// A body of a declared length that is under way under its coding when it is flushed.
const Begun = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    read: Io.Semaphore = .{},

    fn handle(h: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const b: *Begun = @alignCast(@fieldParentPtr("handler", h));
        try response.header("Content-Type", "text/plain");
        try response.setLength(declared);
        const w = try response.writer(io);
        try writeDigits(w, 0, begun);
        try testing.expect(response.headSent());
        try response.flush(io);
        try b.read.wait(io);
        try writeDigits(w, begun, declared - begun);
        try response.end(io);
    }
};

test "a flush reaches a body that went under its coding before the first one, its length declared" {
    try test_io.simulated(struct {
        fn inSim() !void {
            inline for (every_coding) |coding| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("{t}, HTTP/2: {}\n", .{ coding, http2 });
                try underWay(.{ .codecs = Server.offer(&.{coding}) }, http2);
            };
        }

        fn underWay(compression: Server.Compression, http2: bool) !void {
            const io = test_io.io();
            var made: Begun = .{};
            var pair: Pair = undefined;
            try pair.start(&made.handler, compression, http2);
            defer pair.stop();
            var response = try pair.client.send(io, .{ .url = try pair.url("/") });
            defer response.deinit(io);
            try testing.expectEqualStrings(compression.codecs.offered[0].name(), response.headers.get("content-encoding").?);
            const r = response.reader(io);
            try expectDigits(r, 0, begun);
            made.read.post(io);
            try expectDigits(r, begun, declared - begun);
            try expect.failure(error.EndOfStream, r.takeByte());
        }
    }.inSim, .{});
}

const front = "what is flushed is what a client reads, ";
const text = front ++ "and the rest of it comes after";

/// An answer flushed before its head went and ended after: what it is besides, by path.
fn variously(io: Io, request: *Request, response: *Response) anyerror!void {
    const path = request.path;
    try response.header("ETag", "\"v1\"");
    try response.header("Content-Type", if (std.mem.eql(u8, path, "/image")) "image/png" else "text/plain");
    if (std.mem.eql(u8, path, "/kept")) try response.header("Cache-Control", "max-age=60, No-Transform");
    if (std.mem.eql(u8, path, "/own")) try response.header("Content-Encoding", "x-own");
    if (std.mem.eql(u8, path, "/length")) try response.setLength(text.len);
    if (std.mem.eql(u8, path, "/none")) response.status = .no_content;
    if (std.mem.eql(u8, path, "/same")) response.status = .not_modified;
    if (response.status != .ok) {
        try response.flush(io);
        return response.end(io);
    }
    const w = try response.writer(io);
    try w.writeAll(front);
    try response.flush(io);
    try w.writeAll(text[front.len..]);
    if (std.mem.eql(u8, path, "/trailer")) try response.trailer("X-Sum", "8");
    try response.end(io);
}

/// One request and what the head of its answer says.
const Case = struct {
    method: wire.Method = .get,
    path: []const u8 = "/",
    accept: []const u8 = "gzip",
    coding: ?[]const u8 = null,
    varies: bool = false,
    length: ?[]const u8 = null,
    body: []const u8 = text,

    fn check(case: Case, pair: *Pair) !void {
        const io = test_io.io();
        const gpa = testing.allocator;
        // A client that names its codings gets the body as it came.
        var response = try pair.client.send(io, .{
            .method = case.method,
            .url = try pair.url(case.path),
            .headers = &.{.{ .name = "Accept-Encoding", .value = case.accept }},
        });
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(1 << 16));
        defer gpa.free(body);
        try expect.equal(case.varies, response.headers.get("vary") != null);
        if (case.coding) |coding| {
            try testing.expectEqualStrings(coding, response.headers.get("content-encoding").?);
        } else try testing.expect(response.headers.get("content-encoding") == null);
        if (case.length) |length| {
            try testing.expectEqualStrings(length, response.headers.get("content-length").?);
        } else try testing.expect(response.headers.get("content-length") == null);
        // A 304 has the tag of its 200, which is coded.
        const is_coded = if (case.coding) |coding| std.mem.eql(u8, coding, "gzip") else response.status == .not_modified;
        try testing.expectEqualStrings(if (is_coded) "W/\"v1\"" else "\"v1\"", response.headers.get("etag").?);
        if (is_coded and case.body.len != 0) {
            var plain: [2 * text.len]u8 = undefined;
            var inflating: warp.Decompressor = .init;
            const n = (try inflating.inflate(body, &plain, .{ .accept = .gzip })).out_len;
            try testing.expectEqualStrings(case.body, plain[0..n]);
        } else try testing.expectEqualStrings(case.body, body);
        if (std.mem.eql(u8, case.path, "/trailer")) try testing.expectEqualStrings("8", response.trailers().?.get("x-sum").?);
    }
};

test "a flush begins a coding where an answer of unknown length has one, with its Vary and a weak tag, and nowhere else" {
    const length = std.fmt.comptimePrint("{d}", .{text.len});
    const cases = [_]Case{
        .{ .coding = "gzip", .varies = true },
        .{ .path = "/trailer", .coding = "gzip", .varies = true },
        // Accepted, and not.
        .{ .accept = "br;q=1, gzip;q=0.1", .coding = "gzip", .varies = true },
        .{ .accept = "br", .varies = true },
        .{ .accept = "gzip;q=0", .varies = true },
        // A type that is not covered, and a coding the handler put it under.
        .{ .path = "/image" },
        .{ .path = "/own", .coding = "x-own" },
        // One that says it is to stay as it is.
        .{ .path = "/kept" },
        .{ .method = .head, .path = "/kept", .body = "" },
        // What has its length said has it said still.
        .{ .path = "/length", .length = length },
        // No body at all: a 204 says nothing of one, a 304 has the tag and the Vary
        // of its 200, and a HEAD the head of its GET.
        .{ .path = "/none", .body = "" },
        .{ .path = "/same", .varies = true, .body = "" },
        .{ .method = .head, .coding = "gzip", .varies = true, .body = "" },
        .{ .method = .head, .path = "/image", .body = "" },
        .{ .method = .head, .path = "/length", .length = length, .body = "" },
    };
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]bool{ false, true }) |http2| {
                var pair: Pair = undefined;
                try pair.start(.of(variously), .{ .codecs = Server.offer(&.{.gzip}) }, http2);
                defer pair.stop();
                for (cases) |case| {
                    errdefer std.debug.print("HTTP/2: {}, {s} {s}, {s}\n", .{ http2, case.method.name, case.path, case.accept });
                    try case.check(&pair);
                }
            }
        }
    }.inSim, .{});
}

test "an HTTP/1.0 client is flushed an answer without a coding, which ends with the connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pair: Pair = undefined;
            try pair.start(.of(variously), .{ .codecs = Server.offer(&.{.gzip}) }, false);
            defer pair.stop();
            const stream = try pair.listener.socket.address.connect(io, .{ .mode = .stream });
            defer stream.close(io);
            var out: [256]u8 = undefined;
            var w = stream.writer(io, &out);
            try w.interface.writeAll("GET / HTTP/1.0\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n");
            try w.interface.flush();
            var in: [1024]u8 = undefined;
            var r = stream.reader(io, &in);
            const got = try r.interface.allocRemaining(testing.allocator, .limited(1 << 16));
            defer testing.allocator.free(got);
            errdefer std.debug.print("{s}\n", .{got});
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n" ++ text));
            try testing.expect(std.mem.find(u8, got, "ETag: \"v1\"\r\n") != null);
            for ([_][]const u8{ "Content-Encoding", "Transfer-Encoding", "Vary" }) |name| {
                try expect.equal(null, std.mem.find(u8, got, name));
            }
        }
    }.inSim, .{});
}

/// Takes the connection over, after which the answer has no flush.
fn taking(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", "echo");
    try response.header("Content-Type", "text/plain");
    const taken = try response.hijack(io);
    try taken.writer.writeAll(text);
    try expect.failure(error.HeadSent, response.flush(io));
    try taken.flush();
}

/// The options of a server that compresses under `codings`.
fn compressing(comptime codings: []const Server.Coding) Server.Options {
    return .{ .compression = .{ .codecs = Server.offer(codings) } };
}

const accepts_all = [_]std.http.Header{.{ .name = "Accept-Encoding", .value = "gzip, deflate, zstd, br" }};

test "a connection taken over carries its bytes as they are, and has nothing to flush" {
    const headers = accepts_all ++ [_]std.http.Header{ .{ .name = "Connection", .value = "upgrade" }, .{ .name = "Upgrade", .value = "echo" } };
    var got = try Trial.run(testing.allocator, testing.io, .of(taking), .{ .headers = &headers, .options = compressing(&.{.gzip}) });
    defer got.deinit();
    try testing.expect(got.failed == null);
    try testing.expect(got.headers.get("content-encoding") == null);
    try testing.expectEqualStrings(text, got.body);
}

/// Three pieces, each flushed once; at `/again` also with nothing new, before them,
/// between them and after them.
fn repeating(io: Io, request: *Request, response: *Response) anyerror!void {
    const times: usize = if (std.mem.eql(u8, request.path, "/again")) 5 else 1;
    try response.header("Content-Type", "text/plain");
    for (1..times) |_| try response.flush(io);
    const w = try response.writer(io);
    for (0..3) |i| {
        try writeDigits(w, i * 100, 100);
        for (0..times) |_| try response.flush(io);
    }
    try response.end(io);
}

test "a flush with nothing new to push sends nothing" {
    inline for (every_coding) |coding| {
        errdefer std.debug.print("{t}\n", .{coding});
        var lengths: [2]usize = undefined;
        for ([_][]const u8{ "/once", "/again" }, &lengths) |path, *length| {
            var got = try Trial.run(testing.allocator, testing.io, .of(repeating), .{ .target = path, .headers = &accepts_all, .options = compressing(&.{coding}) });
            defer got.deinit();
            try testing.expect(got.whole and got.failed == null);
            try testing.expectEqualStrings(@tagName(coding), got.headers.get("content-encoding").?);
            length.* = got.raw.len;
        }
        try expect.equal(lengths[0], lengths[1]);
    }
}

/// 4096 digits at random, once, or at `/twice` two times with a flush between: a coding
/// halves them, and makes next to nothing of them only where it has them already.
fn same(io: Io, request: *Request, response: *Response) anyerror!void {
    var block: [4096]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(1);
    for (&block) |*byte| byte.* = "0123456789abcdef"[prng.random().int(u4)];
    try response.header("Content-Type", "text/plain");
    const w = try response.writer(io);
    try w.writeAll(&block);
    try response.flush(io);
    if (std.mem.eql(u8, request.path, "/twice")) try w.writeAll(&block);
    try response.end(io);
}

test "a flush keeps the compressor's window: what was sent before it is not sent again" {
    inline for (every_coding) |coding| {
        errdefer std.debug.print("{t}\n", .{coding});
        var lengths: [2]usize = undefined;
        for ([_][]const u8{ "/once", "/twice" }, &lengths) |path, *length| {
            var got = try Trial.run(testing.allocator, testing.io, .of(same), .{ .target = path, .headers = &accepts_all, .options = compressing(&.{coding}) });
            defer got.deinit();
            try testing.expect(got.whole and got.failed == null);
            length.* = got.body.len;
        }
        try testing.expect(lengths[1] > lengths[0]);
        try testing.expect(lengths[1] < lengths[0] + lengths[0] / 4);
    }
}

/// Has memory for the first `allowed` things its compressor is made of, or at
/// `/broken` for none that it comes to need once it is at work.
const Starved = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    memory: testing.FailingAllocator,
    allowed: usize = 0,

    fn handle(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const s: *Starved = @alignCast(@fieldParentPtr("handler", h));
        const memory = &s.memory;
        defer memory.fail_index = std.math.maxInt(usize);
        try response.header("Content-Type", "text/plain");
        try response.header("ETag", "\"v1\"");
        const w = try response.writer(io);
        if (std.mem.eql(u8, request.path, "/broken")) {
            try response.flush(io);
            memory.fail_index = memory.alloc_index;
            try w.writeAll(front);
            return response.flush(io);
        }
        try w.writeAll(front);
        memory.fail_index = memory.alloc_index + s.allowed;
        try response.flush(io);
        memory.fail_index = std.math.maxInt(usize);
        try w.writeAll(text[front.len..]);
        try response.end(io);
    }
};

test "an answer there is no memory to compress goes as it is, whatever of its compressor there was memory for" {
    try test_io.simulated(struct {
        fn inSim() !void {
            inline for (every_coding) |coding| {
                var allowed: usize = 0;
                while (try isStarved(coding, allowed)) allowed += 1;
                // The buffer its output is framed through, and its block.
                try testing.expect(allowed >= 2);
            }
        }

        /// Whether memory for no more than `allowed` was too little to compress with. Over
        /// HTTP/1.1, where nothing but the answer asks for memory meanwhile.
        fn isStarved(comptime coding: Server.Coding, allowed: usize) !bool {
            errdefer std.debug.print("{t}, {d} allowed\n", .{ coding, allowed });
            const io = test_io.io();
            var starved: Starved = .{ .memory = .init(testing.allocator, .{}), .allowed = allowed };
            var pair: Pair = undefined;
            try pair.startWith(starved.memory.allocator(), &starved.handler, .{ .compression = .{ .codecs = Server.offer(&.{coding}) } }, false);
            defer pair.stop();
            var response = try pair.client.send(io, .{ .url = try pair.url("/") });
            defer response.deinit(io);
            const sent_under = response.headers.get("content-encoding");
            try testing.expect(std.ascii.eqlIgnoreCase("accept-encoding", response.headers.get("vary").?));
            try testing.expectEqualStrings(if (sent_under == null) "\"v1\"" else "W/\"v1\"", response.headers.get("etag").?);
            if (sent_under) |name| {
                try testing.expectEqualStrings(coding.name(), name);
                // Brotli asks for more once it is at work, and an answer with none for
                // it then is cut: the test below.
                if (starved.memory.has_induced_failure) {
                    try testing.expect(coding == .br);
                    return false;
                }
            } else try testing.expect(starved.memory.has_induced_failure);
            const body = try response.collect(testing.allocator, io, .limited(1 << 10));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings(text, body);
            return sent_under == null;
        }
    }.inSim, .{});
}

/// Answers that stay open until their client says so, and ones that do not.
const Open = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    first: Io.Semaphore = .{},
    second: Io.Semaphore = .{},

    const whole = "a body given whole, a body given whole, a body given whole, a body given whole";

    fn handle(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const o: *Open = @alignCast(@fieldParentPtr("handler", h));
        try response.header("Content-Type", "text/plain");
        try response.header("ETag", "\"v1\"");
        if (std.mem.eql(u8, request.path, "/whole")) return response.send(io, whole);
        const w = try response.writer(io);
        if (std.mem.eql(u8, request.path, "/length")) {
            try response.setLength(begun);
            try writeDigits(w, 0, begun);
            return response.end(io);
        }
        try w.writeAll(front);
        try response.flush(io);
        if (std.mem.eql(u8, request.path, "/first")) try o.first.wait(io);
        if (std.mem.eql(u8, request.path, "/second")) try o.second.wait(io);
        try w.writeAll(text[front.len..]);
        try response.end(io);
    }

    /// Ask for `path` and read its front, or all of one whose length is known, into
    /// `response`, which its reader points into.
    fn ask(pair: *Pair, io: Io, path: []const u8, is_coded: bool, response: *ClientResponse) !void {
        errdefer std.debug.print("{s}, coded: {}\n", .{ path, is_coded });
        response.* = try pair.client.send(io, .{ .url = try pair.url(path) });
        errdefer response.deinit(io);
        try expect.equal(is_coded, response.headers.get("content-encoding") != null);
        try testing.expect(std.ascii.eqlIgnoreCase("accept-encoding", response.headers.get("vary").?));
        try testing.expectEqualStrings(if (is_coded) "W/\"v1\"" else "\"v1\"", response.headers.get("etag").?);
        const r = response.reader(io);
        if (std.mem.eql(u8, path, "/length")) {
            try expectDigits(r, 0, begun);
        } else {
            const begins = if (std.mem.eql(u8, path, "/whole")) whole else front;
            try testing.expectEqualStrings(begins, try r.take(begins.len));
            if (begins.ptr == front.ptr) return;
        }
        try expect.failure(error.EndOfStream, r.takeByte());
        if (!is_coded) try testing.expectEqualStrings(if (std.mem.eql(u8, path, "/whole")) std.fmt.comptimePrint("{d}", .{whole.len}) else std.fmt.comptimePrint("{d}", .{begun}), response.headers.get("content-length").?);
    }

    fn rest(response: *ClientResponse, io: Io) !void {
        const r = response.reader(io);
        try testing.expectEqualStrings(text[front.len..], try r.take(text.len - front.len));
        try expect.failure(error.EndOfStream, r.takeByte());
    }
};

test "past the most bodies compressed at once an answer goes as it is, and is compressed again once one has ended" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                var open: Open = .{};
                var pair: Pair = undefined;
                try pair.start(&open.handler, .{ .codecs = Server.offer(&.{.gzip}), .min_size = .literal("1B"), .max_open = 1 }, http2);
                defer pair.stop();
                var first: ClientResponse = undefined;
                try Open.ask(&pair, io, "/first", true, &first);
                defer first.deinit(io);
                var second: ClientResponse = undefined;
                try Open.ask(&pair, io, "/second", false, &second);
                defer second.deinit(io);
                for ([_][]const u8{ "/whole", "/length" }) |path| {
                    var known: ClientResponse = undefined;
                    try Open.ask(&pair, io, path, false, &known);
                    known.deinit(io);
                }
                open.first.post(io);
                try Open.rest(&first, io);
                // The server is done with an answer a moment after its client is.
                try io.sleep(.fromMilliseconds(200), .awake);
                // The second goes on as it began, and gives back no place it never had.
                for ([_][]const u8{ "/whole", "/length", "/other" }) |path| {
                    var next: ClientResponse = undefined;
                    try Open.ask(&pair, io, path, true, &next);
                    defer next.deinit(io);
                    if (std.mem.eql(u8, path, "/other")) try Open.rest(&next, io);
                    try io.sleep(.fromMilliseconds(200), .awake);
                }
                open.second.post(io);
                try Open.rest(&second, io);
            }
        }
    }.inSim, .{});
}

test "a compressor that fails in a flush ends the answer, which its client sees cut" {
    // Brotli's alone has more to ask for once it is at work.
    var starved: Starved = .{ .memory = .init(testing.allocator, .{}) };
    var got = try Trial.run(starved.memory.allocator(), testing.io, &starved.handler, .{ .target = "/broken", .headers = &accepts_all, .options = compressing(&.{.br}) });
    defer got.deinit();
    try testing.expectEqualStrings("WriteFailed", got.failed.?);
    try testing.expect(!got.whole);
    try testing.expectEqualStrings("br", got.headers.get("content-encoding").?);
}

/// Flushes for as long as it can, and keeps what it was told once it could not.
const Endless = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    over: Io.Event = .unset,
    first: ?anyerror = null,
    then: ?anyerror = null,
    at_end: ?anyerror = null,

    fn handle(h: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const e: *Endless = @alignCast(@fieldParentPtr("handler", h));
        defer e.over.set(io);
        try response.header("Content-Type", "text/plain");
        const w = try response.writer(io);
        for (0..20_000) |i| {
            // Less than any buffer holds, so that the flush is what writes it.
            try writeDigits(w, i * 100, 100);
            response.flush(io) catch |err| {
                e.first = err;
                break;
            };
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        e.then = if (response.flush(io)) |_| null else |err| err;
        e.at_end = if (response.end(io)) |_| null else |err| err;
    }
};

test "a flush whose client is gone fails as a write does, and so does all after it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            inline for (every_coding) |coding| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("{t}, HTTP/2: {}\n", .{ coding, http2 });
                var endless: Endless = .{};
                var pair: Pair = undefined;
                // Canceled, it would hear of that and not of the write.
                try pair.startWith(testing.allocator, &endless.handler, .{ .compression = .{ .codecs = Server.offer(&.{coding}) }, .cancel_gone = false }, http2);
                defer pair.stop();
                {
                    var response = try pair.client.send(io, .{ .url = try pair.url("/") });
                    defer response.deinit(io);
                    try expectDigits(response.reader(io), 0, 100);
                }
                try endless.over.wait(io);
                try expect.equal(error.WriteFailed, endless.first.?);
                try expect.equal(error.WriteFailed, endless.then.?);
                try expect.equal(error.WriteFailed, endless.at_end.?);
            };
        }
    }.inSim, .{});
}
