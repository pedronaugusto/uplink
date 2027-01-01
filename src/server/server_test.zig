//! The server over loopback: against uplink's own client, and against raw
//! bytes where the bytes are the point (pipelining, smuggling, limits).

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Client = @import("../client/Client.zig");
const Http2 = @import("../client/Shared.zig").Http2;
const FileBody = @import("../client/FileBody.zig");
/// The client's, beside the server's of the same name.
const Request_ = @import("../client/Request.zig");
const Server = @import("Server.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const repeat = @import("shakedown").corpus.repeat;

/// A server listening on 127.0.0.1, serving on a task of its own.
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
        r.halt();
        r.free();
    }

    /// Shut the server down and wait for `serve` to return.
    fn halt(r: *Running) void {
        const io = test_io.io();
        r.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        r.task.await(io) catch {};
    }

    fn free(r: *Running) void {
        const io = test_io.io();
        r.server.deinit(io);
        r.listener.deinit(io);
        testing.allocator.destroy(r);
    }

    fn url(r: *const Running, buffer: []u8, path: []const u8) []const u8 {
        return std.mem.print(buffer, "http://127.0.0.1:{d}{s}", .{ r.port, path }) catch unreachable; // unreachable: callers pass room for a URL
    }

    /// Send `bytes` on a fresh connection and read until the server
    /// closes it, or `limit` bytes.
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

fn hello(_: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/plain");
    if (std.mem.eql(u8, request.path, "/stream")) {
        const w = try response.writer(test_io.io());
        for (0..1000) |i| try w.print("line {d}\n", .{i});
        return response.end(test_io.io());
    }
    try response.send(test_io.io(), "hello");
}

test "a client's requests are answered over one kept connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..10) |_| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expectEqualStrings("text/plain", response.headers.get("content-type").?);
                try testing.expect(response.headers.get("date") != null);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("hello", body);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
            try expect.equal(@as(u64, 10), running.server.stats(io).requests);
        }
    }.inSim, .{});
}

/// An `Io` with no task to spare.
const Serial = @import("shakedown").Layer(u8, .{
    .concurrent = struct {
        fn concurrent(_: ?*anyopaque, _: usize, _: std.mem.Alignment, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque, *anyopaque) void) Io.ConcurrentError!*Io.AnyFuture {
            return error.ConcurrencyUnavailable;
        }
    }.concurrent,
    .groupConcurrent = struct {
        fn groupConcurrent(_: ?*anyopaque, _: *Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.groupConcurrent,
});

fn served(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, "served");
}

test "a connection served on an Io with no task to spare is read under its timeouts and answered" {
    // On the system's sockets: with no task to race them in, the head's
    // read and the answer's write are bounded on the calling thread, where
    // Windows' Io.Threaded refuses a timed socket operation of its own.
    const base = testing.io;
    const gpa = testing.allocator;
    var serial: Serial = .init(base, 0);
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
    defer listener.deinit(base);
    const client = try listener.socket.address.connect(base, .{ .mode = .stream });
    defer client.close(base);
    const accepted = try listener.accept(base);
    var server: Server = .init(gpa, .of(served), .{});
    defer server.deinit(base);
    var serving = try base.concurrent(Server.serveConnection, .{ &server, serial.io(), accepted });
    defer serving.await(base);
    var wbuf: [256]u8 = undefined;
    var w = client.writer(base, &wbuf);
    try w.interface.writeAll("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    try w.interface.flush();
    var rbuf: [1024]u8 = undefined;
    var r = client.reader(base, &rbuf);
    const answer = try r.interface.allocRemaining(gpa, .limited(1 << 16));
    defer gpa.free(answer);
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 200"));
    try testing.expect(std.mem.endsWith(u8, answer, "served"));
}

/// Keeps the names of the options a server says were refused.
const Refusals = struct {
    names: [4][]const u8 = undefined,
    len: usize = 0,
    observing: Server.Observer = .{ .eventFn = event },

    fn event(o: *Server.Observer, e: Server.Observer.Event) void {
        const r: *Refusals = @alignCast(@fieldParentPtr("observing", o));
        if (e != .option_refused) return;
        r.names[r.len] = e.option_refused.option;
        r.len += 1;
    }
};

test "a TCP connection that refuses an option is served without it, and the observer is told that one" {
    const io = testing.io;
    const gpa = testing.allocator;
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    var accepted = try listener.accept(io);
    // Said to be IPv6, so its traffic class is asked for by IPv6's option,
    // which an IPv4 socket has none of. Windows has none for either.
    accepted.socket.address = .{ .ip6 = .loopback(0) };
    var refusals: Refusals = .{};
    var server: Server = .init(gpa, .of(served), .{ .socket = .{ .nodelay = true, .receive_buffer = .literal("64KiB"), .traffic_class = 0x20 }, .observer = &refusals.observing });
    defer server.deinit(io);
    var wbuf: [256]u8 = undefined;
    var w = client.writer(io, &wbuf);
    try w.interface.writeAll("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    try w.interface.flush();
    server.serveConnection(io, accepted);
    var rbuf: [1024]u8 = undefined;
    var r = client.reader(io, &rbuf);
    const answer = try r.interface.allocRemaining(gpa, .limited(1 << 16));
    defer gpa.free(answer);
    try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 200"));
    try expect.equal(@as(usize, 1), refusals.len);
    try testing.expectEqualStrings("traffic_class", refusals.names[0]);
}

test "a body longer than the buffer is chunked, and one that fits goes with its length" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/stream") });
            defer response.deinit(io);
            try testing.expectEqualStrings("chunked", response.headers.get("transfer-encoding").?);
            const body = try response.collect(gpa, io, .limited(1 << 20));
            defer gpa.free(body);
            try testing.expect(std.mem.startsWith(u8, body, "line 0\nline 1\n"));
            try testing.expect(std.mem.endsWith(u8, body, "line 999\n"));
            const plain = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(plain);
            try testing.expect(std.mem.find(u8, plain, "Content-Length: 5\r\n") != null);
            try testing.expect(std.mem.find(u8, plain, "Connection: close\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, plain, "\r\n\r\nhello"));
        }
    }.inSim, .{});
}

/// Set by the test once it has read the first event: the handler sends the
/// second only then, so the first can only have arrived through `flush`.
var first_read: Io.Event = .unset;

fn events(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/event-stream");
    const w = try response.writer(io);
    try w.writeAll("data: one\n\n");
    try response.flush(io);
    try first_read.wait(io);
    try w.writeAll("data: two\n\n");
    try response.end(io);
}

test "a flushed response reaches its client as it is written, under a coding" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            first_read = .unset;
            const running = try Running.start(gpa, .{ .compression = .{ .codecs = Server.offer(&.{ .zstd, .gzip }), .min_size = .literal("1B"), .types = &.{"text/event-stream"} } }, .of(events));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/") });
            defer response.deinit(io);
            try testing.expectEqualStrings("zstd", response.headers.get("content-encoding").?);
            const r = response.reader(io);
            const first = try r.takeDelimiterInclusive('\n');
            try testing.expectEqualStrings("data: one\n", first);
            try expect.equal(@as(u8, '\n'), try r.takeByte());
            first_read.set(io);
            const rest = try r.allocRemaining(gpa, .limited(1 << 10));
            defer gpa.free(rest);
            try testing.expectEqualStrings("data: two\n\n", rest);
        }
    }.inSim, .{});
}

fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    try response.send(io, body);
}

test "pipelined requests are answered in order, each body read as framed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(echo));
            defer running.stop();
            const got = try running.raw(gpa, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\none" ++
                "POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n" ++
                "POST /c HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nthree");
            defer gpa.free(got);
            const first = std.mem.find(u8, got, "\r\n\r\none").?;
            const second = std.mem.find(u8, got, "\r\n\r\ntwo").?;
            const third = std.mem.find(u8, got, "\r\n\r\nthree").?;
            try testing.expect(first < second and second < third);
            try expect.equal(@as(usize, 3), std.mem.count(u8, got, "HTTP/1.1 200 OK\r\n"));
        }
    }.inSim, .{});
}

test "a client that expects 100 Continue gets it, and its body is echoed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .expect_continue_timeout = .fromSeconds(10) });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .method = .post, .url = running.url(&buf, "/"), .body = .{ .bytes = "payload" }, .expect_continue = true });
            defer response.deinit(io);
            const body = try response.collect(gpa, io, .limited(1 << 20));
            defer gpa.free(body);
            try testing.expectEqualStrings("payload", body);
        }
    }.inSim, .{});
}

fn echoLate(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.flush(io);
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    const w = try response.writer(io);
    try w.writeAll(body);
    try response.end(io);
}

test "no 100 Continue follows the response's head" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(echoLate));
            defer running.stop();
            const got = try running.raw(gpa, "POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try testing.expect(std.mem.find(u8, got, "100 Continue") == null);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n4\r\nbody\r\n0\r\n\r\n"));
        }
    }.inSim, .{});
}

test "smuggling patterns, bad heads and limits are refused, each closing its connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{ .max_body = .literal("1KiB"), .limits = .{ .max_head = .literal("1KiB") } }, .of(echo));
            defer running.stop();
            const cases = [_]struct { []const u8, []const u8 }{
                .{ "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\nHost: x\n\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/2.0\r\nHost: x\r\n\r\n", "HTTP/1.1 505 " },
                .{ "GET / HTTP/1.1\r\nHost: x\r\nPad: " ++ repeat("p", 1100) ++ "\r\n\r\n", "HTTP/1.1 431 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\n\r\n", "HTTP/1.1 413 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 200-ok\r\n\r\nx", "HTTP/1.1 417 " },
                .{ "GET * HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\nHost: \r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET http://user@a/ HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET http://a,b/ HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 400 " },
                .{ "CONNECT user@a:443 HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET / HTTP/1.1\r\nHost: x:8o\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET /a#b HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 400 " },
                .{ repeat("A", 1100) ++ " / HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 400 " },
                .{ "GET /" ++ repeat("a", 1100) ++ " HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 414 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;\r\nhello\r\n0\r\n\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" ++ repeat("f", 20) ++ "\r\n", "HTTP/1.1 400 " },
                .{ "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\n\r\n", "HTTP/1.1 400 " },
            };
            for (cases) |case| {
                const got = try running.raw(gpa, case[0]);
                defer gpa.free(got);
                testing.expect(std.mem.startsWith(u8, got, case[1])) catch |err| {
                    std.debug.print("sent {any}, got {any}\n", .{ case[0], got });
                    return err;
                };
                try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
                try expect.equal(@as(usize, 1), std.mem.count(u8, got, "Date: "));
            }
        }
    }.inSim, .{});
}

test "a HEAD is answered with the head a GET would have, and no body" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            const got = try running.raw(gpa, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try expect.equal(@as(usize, 2), std.mem.count(u8, got, "Content-Length: 5\r\n"));
            try expect.equal(@as(usize, 1), std.mem.count(u8, got, "hello"));
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
        }
    }.inSim, .{});
}

test "a HEAD whose handler streams its body is answered with the head alone, and keeps its connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            const got = try running.raw(gpa, "HEAD /stream HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.find(u8, got, "Transfer-Encoding: chunked\r\n") != null);
            const head_end = std.mem.find(u8, got, "\r\n\r\n").? + 4;
            try testing.expect(std.mem.startsWith(u8, got[head_end..], "HTTP/1.1 200 "));
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nhello"));
        }
    }.inSim, .{});
}

/// Declare a length and write nothing: the head alone, as a `HEAD`'s or
/// a 304's answer is.
fn lengthAlone(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.startsWith(u8, request.path, "/unchanged")) response.status = .not_modified;
    try response.setLength(5);
    if (std.mem.endsWith(u8, request.path, "/flushed")) try response.flush(io);
    try response.end(io);
}

test "a head with no body after it says its declared length, and keeps its connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(lengthAlone));
            defer running.stop();
            // As it is ended, or pushed out before that.
            const got = try running.raw(gpa, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nHEAD /flushed HTTP/1.1\r\nHost: x\r\n\r\n" ++
                "GET /unchanged/flushed HTTP/1.1\r\nHost: x\r\n\r\nGET /unchanged HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
            try expect.equal(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 304 Not Modified\r\n"));
            try expect.equal(@as(usize, 4), std.mem.count(u8, got, "Content-Length: 5\r\n"));
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n"));
        }
    }.inSim, .{});
}

fn failing(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/late")) {
        const w = try response.writer(io);
        try w.splatByteAll('x', 10_000);
        return error.Broken;
    }
    try response.header("X-Lost", "yes");
    return error.Broken;
}

test "a handler that fails before its head gets a 500, and after it a cut connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(failing));
            defer running.stop();
            const early = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            defer gpa.free(early);
            try testing.expect(std.mem.startsWith(u8, early, "HTTP/1.1 500 "));
            try testing.expect(std.mem.find(u8, early, "X-Lost") == null);
            var client: Client = .init(gpa, .{ .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/late") });
            defer response.deinit(io);
            try expect.failure(error.BodyIncomplete, response.collect(gpa, io, .limited(1 << 20)));
        }
    }.inSim, .{});
}

test "a gzip request body is decoded, its checksum verified" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const warp = @import("warp");
            const running = try Running.start(gpa, .{}, .of(echo));
            defer running.stop();
            var compressor: warp.Compressor = try .init(gpa, .{ .level = 6 });
            defer compressor.deinit();
            const frame: warp.Compressor.Frame = .{ .container = .gzip };
            var coded: [256]u8 = undefined;
            const n = try compressor.compress("a gzip request body", &coded, frame);
            var request: std.ArrayList(u8) = .empty;
            defer request.deinit(gpa);
            try request.print(gpa, "POST / HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{n});
            try request.appendSlice(gpa, coded[0..n]);
            const got = try running.raw(gpa, request.items);
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\na gzip request body"));
        }
    }.inSim, .{});
}

test "a coded HTTP/2 request body is decoded, also when all of it came before its handler ran" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const warp = @import("warp");
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(echo));
            defer running.stop();
            var compressor: warp.Compressor = try .init(gpa, .{ .level = 6 });
            defer compressor.deinit();
            const frame: warp.Compressor.Frame = .{ .container = .gzip };
            var coded: [256]u8 = undefined;
            const n = try compressor.compress("a gzip request body", &coded, frame);
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const headers = [_]std.http.Header{.{ .name = "Content-Encoding", .value = "gzip" }};
            // The first opens the connection, and the second's body comes with
            // its head.
            for (0..2) |_| {
                var response = try client.send(io, .{ .method = .post, .url = running.url(&buf, "/"), .headers = &headers, .body = .{ .bytes = coded[0..n] } });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings("a gzip request body", body);
            }
        }
    }.inSim, .{});
}

/// Answer with the body: as it came at `/raw`, its codings undone elsewhere.
fn echoCoded(io: Io, request: *Request, response: *Response) anyerror!void {
    if (!std.mem.eql(u8, request.path, "/raw")) return echo(io, request, response);
    const body = try request.rawReader(io).allocRemaining(testing.allocator, .limited(1 << 20));
    defer testing.allocator.free(body);
    try response.send(io, body);
}

test "a request body in a coding the server cannot read is handed over as it came, and 415 to a handler that wants it decoded" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(echoCoded));
            defer running.stop();
            var buf: [64]u8 = undefined;
            for ([_]bool{ false, true }) |h2| for ([_][]const u8{ "snappy", "gzip, br, zstd, deflate, gzip" }) |codings| {
                errdefer std.debug.print("HTTP/2: {}, {s}\n", .{ h2, codings });
                var client: Client = if (h2) h2Client(gpa) else .init(gpa, .{});
                defer client.deinit(io);
                const headers = [_]std.http.Header{.{ .name = "Content-Encoding", .value = codings }};
                {
                    var response = try client.send(io, .{ .method = .post, .url = running.url(&buf, "/"), .headers = &headers, .body = .{ .bytes = "abc" } });
                    defer response.deinit(io);
                    try expect.equal(std.http.Status.unsupported_media_type, response.status);
                }
                var response = try client.send(io, .{ .method = .post, .url = running.url(&buf, "/raw"), .headers = &headers, .body = .{ .bytes = "abc" } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings("abc", body);
            };
        }
    }.inSim, .{});
}

test "shutdown ends idle connections at once and lets an answer under way finish" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(hello));
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/") });
            const body = try response.collect(gpa, io, .limited(1 << 20));
            gpa.free(body);
            response.deinit(io);
            // The client keeps its connection; the server ends it at shutdown.
            running.halt();
            defer running.free();
            try expect.equal(@as(u32, 0), running.server.stats(io).open);
        }
    }.inSim, .{});
}

/// Shut a server with `options` down while a client is connected that has
/// sent nothing, which takes no part of the time the head or an answer has.
fn shutdownWhileSilent(options: Server.Options) !void {
    const io = test_io.io();
    const running = try Running.start(testing.allocator, options, .of(hello));
    defer running.free();
    const stream = try dialRaw(running);
    defer stream.close(io);
    while (running.server.stats(io).open == 0) try io.sleep(.fromMilliseconds(1), .awake);
    try io.sleep(.fromMilliseconds(50), .awake);
    const started = Io.Clock.awake.now(io);
    running.halt();
    try testing.expect(started.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 1000);
    try expect.equal(@as(u32, 0), running.server.stats(io).open);
}

test "shutdown ends a connection that has sent nothing at once, in every protocol" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const t = try ServerTls.make(testing.allocator);
            defer t.destroy(testing.allocator);
            try shutdownWhileSilent(.{});
            try shutdownWhileSilent(.{ .h2c = .alongside_http1 });
            try shutdownWhileSilent(.{ .h2c = .only });
            try shutdownWhileSilent(.{ .proxy_protocol = .{ .ranges = &.{.of("127.0.0.1")} } });
            try shutdownWhileSilent(.{ .tls = .{ .credentials = .{ .fixed = &t.credentials } } });
        }
    }.inSim, .{});
}

fn item(io: Io, request: *Request, response: *Response) anyerror!void {
    var buf: [128]u8 = undefined;
    const text = try std.mem.print(&buf, "item {s} of {s}", .{ request.param("id").?, request.param("list").? });
    try response.send(io, text);
}

test "a router serves its patterns, redirects, and answers 405 and 404" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const Router = @import("Router.zig");
            var router: Router = .init(gpa);
            defer router.deinit();
            try router.add("GET /lists/{list}/items/{id}", .of(item));
            try router.add("/files/", .of(hello));
            const running = try Running.start(gpa, .{}, router.handler());
            defer running.stop();
            const cases = [_]struct { []const u8, []const u8 }{
                .{ "GET /lists/a%20b/items/7 HTTP/1.1\r\nHost: x\r\n\r\n", "item 7 of a b" },
                .{ "HEAD /lists/a/items/7 HTTP/1.1\r\nHost: x\r\n\r\n", "Content-Length: 11\r\n" },
                .{ "DELETE /lists/a/items/7 HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 405 Method Not Allowed\r\n" },
                .{ "DELETE /lists/a/items/7 HTTP/1.1\r\nHost: x\r\n\r\n", "Allow: GET, HEAD\r\n" },
                .{ "GET /files HTTP/1.1\r\nHost: x\r\n\r\n", "Location: /files/\r\n" },
                .{ "GET /a/../files/x?q=1 HTTP/1.1\r\nHost: x\r\n\r\n", "Location: /files/x?q=1\r\n" },
                .{ "POST /files/../files HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 308 Permanent Redirect\r\n" },
                .{ "GET /nothing HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 404 Not Found\r\n" },
                .{ "GET /files/%zz HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 400 Bad Request\r\n" },
                .{ "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n", "HTTP/1.1 200 OK\r\n" },
                .{ "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "HTTP/1.1 405 Method Not Allowed\r\n" },
            };
            for (cases) |case| {
                var request: std.ArrayList(u8) = .empty;
                defer request.deinit(gpa);
                try request.appendSlice(gpa, case[0][0 .. case[0].len - 2]);
                try request.appendSlice(gpa, "Connection: close\r\n\r\n");
                const got = try running.raw(gpa, request.items);
                defer gpa.free(got);
                testing.expect(std.mem.find(u8, got, case[1]) != null) catch |err| {
                    std.debug.print("sent {s}\ngot {s}\n", .{ case[0], got });
                    return err;
                };
            }
        }
    }.inSim, .{});
}

/// Fills the scratch buffer, then hands the request to a router of its own.
const Within = struct {
    const Router = @import("Router.zig");
    var inner: *Router = undefined;

    fn outer(io: Io, request: *Request, response: *Response) anyerror!void {
        @memset(try request.scratchBuffer(io, 64), 'x');
        try testing.expectEqualStrings("a b", request.param("user").?);
        return inner.handler().handle(io, request, response);
    }

    fn both(io: Io, request: *Request, response: *Response) anyerror!void {
        @memset(try request.scratchBuffer(io, 64), 'y');
        var buf: [64]u8 = undefined;
        try response.send(io, try std.mem.print(&buf, "{s}|{s}", .{ request.param("user").?, request.param("name").? }));
    }
};

test "captures stay what the path said, whatever the handler writes to its scratch buffer or a router within it captures" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var inner: Within.Router = .init(gpa);
            defer inner.deinit();
            try inner.add("GET /u/{any}/{name}", .of(Within.both));
            Within.inner = &inner;
            var router: Within.Router = .init(gpa);
            defer router.deinit();
            try router.add("GET /u/{user}/{rest...}", .of(Within.outer));
            const running = try Running.start(gpa, .{}, router.handler());
            defer running.stop();
            const got = try running.raw(gpa, "GET /u/a%20b/c%20d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\na b|c d"));
        }
    }.inSim, .{});
}

fn page(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", if (std.mem.eql(u8, request.path, "/png")) "image/png" else "text/html; charset=utf-8");
    const lines: usize = if (std.mem.eql(u8, request.path, "/small")) 1 else if (std.mem.eql(u8, request.path, "/big")) 5000 else 60;
    const w = try response.writer(io);
    for (0..lines) |i| try w.print("<p>paragraph {d} of a page that compresses well</p>\n", .{i % 7});
    try response.end(io);
}

test "responses go compressed when the client accepts a coding, and as they are when not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .compression = .{ .codecs = Server.offer(&.{ .zstd, .gzip }) } }, .of(page));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const Case = struct { path: []const u8, coding: ?[]const u8, chunked: bool };
            for ([_]Case{
                .{ .path = "/", .coding = "zstd", .chunked = false },
                .{ .path = "/big", .coding = "zstd", .chunked = true },
                .{ .path = "/small", .coding = null, .chunked = false },
                .{ .path = "/png", .coding = null, .chunked = false },
            }) |case| {
                var response = try client.send(io, .{ .url = running.url(&buf, case.path) });
                defer response.deinit(io);
                try expect.equal(case.chunked, response.headers.get("transfer-encoding") != null);
                if (case.coding) |want| {
                    try testing.expectEqualStrings(want, response.headers.get("content-encoding").?);
                    try testing.expectEqualStrings("Accept-Encoding", response.headers.get("vary").?);
                } else try expect.equal(null, response.headers.get("content-encoding"));
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expect(std.mem.startsWith(u8, body, "<p>paragraph 0 of a page"));
            }
            // A client that asks for gzip only gets it.
            const got = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=0.5, zstd;q=0\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.find(u8, got, "Content-Encoding: gzip\r\n") != null);
            const plain = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(plain);
            try testing.expect(std.mem.find(u8, plain, "Content-Encoding") == null);
        }
    }.inSim, .{});
}

/// Text that codes to about half its length: hex digits of seeded noise.
fn hexNoise(out: []u8) void {
    var random: std.Random.DefaultPrng = .init(0x51);
    for (out) |*c| c.* = "0123456789abcdef"[random.random().int(u4)];
}

const BufferPool = @import("../transport/BufferPool.zig");

/// A long body given whole: text, or on `/noise` one that no coding shortens,
/// as long as the buffer its coded form goes in.
fn longWhole(io: Io, request: *Request, response: *Response) anyerror!void {
    const gpa = testing.allocator;
    const noise = std.mem.eql(u8, request.path, "/noise");
    const body = try gpa.alloc(u8, if (noise) BufferPool.Class.large.len() else 1 << 19);
    defer gpa.free(body);
    if (noise) {
        var random: std.Random.DefaultPrng = .init(0x52);
        random.random().bytes(body);
    } else hexNoise(body);
    try response.header("Content-Type", "text/plain");
    try response.header("ETag", "\"long\"");
    try response.send(io, body);
}

test "a body given whole goes compressed however long its coded form is, and as it is where that is no gain" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const text = try gpa.alloc(u8, 1 << 19);
            defer gpa.free(text);
            hexNoise(text);
            inline for ([_]Server.Coding{ .gzip, .zstd, .br }) |coding| {
                const name = coding.name();
                errdefer std.debug.print("{s}\n", .{name});
                const running = try Running.start(gpa, .{ .h2c = .alongside_http1, .compression = .{ .codecs = Server.offer(&.{coding}) } }, .of(longWhole));
                defer running.stop();
                var buf: [64]u8 = undefined;
                for ([_]bool{ false, true }) |h2| {
                    var client: Client = if (h2) h2Client(gpa) else .init(gpa, .{});
                    defer client.deinit(io);
                    var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                    defer response.deinit(io);
                    try testing.expectEqualStrings(name, response.headers.get("content-encoding").?);
                    try testing.expectEqualStrings("W/\"long\"", response.headers.get("etag").?);
                    try expect.equal(null, response.headers.get("content-length"));
                    const body = try response.collect(gpa, io, .limited(1 << 20));
                    defer gpa.free(body);
                    try testing.expect(std.mem.eql(u8, text, body));
                    var noise = try client.send(io, .{ .url = running.url(&buf, "/noise") });
                    defer noise.deinit(io);
                    try expect.equal(null, noise.headers.get("content-encoding"));
                    const same = try noise.collect(gpa, io, .limited(1 << 20));
                    defer gpa.free(same);
                    try expect.equal(BufferPool.Class.large.len(), same.len);
                }
                // On the wire, fewer bytes than the body has.
                var ask: [128]u8 = undefined;
                const got = try running.raw(gpa, try std.mem.print(&ask, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: {s}\r\nConnection: close\r\n\r\n", .{name}));
                defer gpa.free(got);
                try testing.expect(got.len > BufferPool.Class.large.len() and got.len < text.len * 3 / 4);
                // HTTP/1.0 has no chunks: the body as it is, its length said.
                const old = try running.raw(gpa, try std.mem.print(&ask, "GET / HTTP/1.0\r\nAccept-Encoding: {s}\r\n\r\n", .{name}));
                defer gpa.free(old);
                try testing.expect(std.mem.find(u8, old, "Content-Length: 524288\r\n") != null);
                try testing.expect(std.mem.endsWith(u8, old, text));
            }
        }
    }.inSim, .{});
}

test "a server offering Brotli writes it and a client reads it back, whole and streamed, on a kept encoder" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .compression = .{ .codecs = Server.offer(&.{.br}) } }, .of(page));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            // Each path twice: the second body of each is on the encoder the first gave back.
            for ([_][]const u8{ "/", "/big", "/", "/big" }) |path| {
                var response = try client.send(io, .{ .url = running.url(&buf, path) });
                defer response.deinit(io);
                try testing.expectEqualStrings("br", response.headers.get("content-encoding").?);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expect(std.mem.startsWith(u8, body, "<p>paragraph 0 of a page"));
            }
        }
    }.inSim, .{});
}

const cloak = @import("cloak");
const tls = @import("../tls.zig");
const Pki = @import("../testing/Pki.zig");
const Diagnostics = @import("../transport/Diagnostics.zig");
const openssl = @import("../testing/openssl.zig");

fn whoami(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.send(io, if (request.secure) "secure" else "plain");
}

/// Answers with the SHA-256 of the client's certificate, in hex, or `none`.
fn certificateOf(io: Io, request: *Request, response: *Response) anyerror!void {
    const der = request.peer_certificate orelse return response.send(io, "none");
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(der, &digest, .{});
    try response.send(io, &std.fmt.bytesToHex(digest, .lower));
}

/// The DER of a PEM certificate's one block.
fn derOf(gpa: std.mem.Allocator, pem: []const u8) ![]u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const start = (std.mem.find(u8, pem, begin) orelse return error.NoCertificate) + begin.len;
    const end = std.mem.find(u8, pem[start..], "-----END") orelse return error.NoCertificate;
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    for (pem[start..][0..end]) |c| if (!std.ascii.isWhitespace(c)) try text.append(gpa, c);
    const der = try gpa.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(text.items));
    errdefer gpa.free(der);
    try std.base64.standard.Decoder.decode(der, text.items);
    return der;
}

test "TLS is terminated with cloak, a client certificate asked for and checked" {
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
            const ca = try pki.read(std.testing.io, "ca.pem");
            defer gpa.free(ca);
            var authorities: cloak.Trust = .init(gpa);
            defer authorities.deinit();
            try authorities.addPem(ca, .{});
            var clients = try authorities.freeze();
            defer clients.deinit();
            var servers_builder: cloak.Trust = .init(gpa);
            defer servers_builder.deinit();
            try servers_builder.addPem(cert, .{});
            var servers = try servers_builder.freeze();
            defer servers.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &credentials }, .client_certificate = .required, .client_trust = clients } }, .of(whoami));
            defer running.stop();

            const client_cert = try pki.read(std.testing.io, "p256.pem");
            defer gpa.free(client_cert);
            const client_key_pem = try pki.read(std.testing.io, "p256.key");
            defer gpa.free(client_key_pem);
            const client_key = try cloak.PrivateKey.parse(gpa, client_key_pem, .{});
            defer client_key.deinit();
            var auth = try cloak.ClientAuth.initPem(gpa, client_cert, client_key, .{});
            defer auth.deinit();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
            {
                var client: Client = .init(gpa, .{ .tls = .{ .trust = servers, .client_auth = auth } });
                defer client.deinit(io);
                for (0..2) |round| {
                    var diagnostics: Diagnostics = .{};
                    var response = client.send(io, .{ .url = url, .diagnostics = &diagnostics }) catch |err| {
                        std.debug.print("round {d}: {t}, tls error {?t}, alert {?t}, stage {t}\n", .{ round, err, diagnostics.tls_error, diagnostics.tls_alert, diagnostics.stage });
                        return err;
                    };
                    defer response.deinit(io);
                    const body = try response.collect(gpa, io, .limited(1 << 20));
                    defer gpa.free(body);
                    try testing.expectEqualStrings("secure", body);
                }
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
            }
            {
                // No certificate: refused.
                var client: Client = .init(gpa, .{ .tls = .{ .trust = servers }, .retries = .none });
                defer client.deinit(io);
                try expect.failure(error.ClientCertificateRejected, client.send(io, .{ .url = url }));
            }
        }
    }.inSim, .{});
}

test "a request carries the client certificate the handshake proved, and none without one" {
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
            const ca = try pki.read(std.testing.io, "ca.pem");
            defer gpa.free(ca);
            var authorities: cloak.Trust = .init(gpa);
            defer authorities.deinit();
            try authorities.addPem(ca, .{});
            var clients = try authorities.freeze();
            defer clients.deinit();
            var servers_builder: cloak.Trust = .init(gpa);
            defer servers_builder.deinit();
            try servers_builder.addPem(cert, .{});
            var servers = try servers_builder.freeze();
            defer servers.deinit();
            const client_cert = try pki.read(std.testing.io, "p256.pem");
            defer gpa.free(client_cert);
            const client_key_pem = try pki.read(std.testing.io, "p256.key");
            defer gpa.free(client_key_pem);
            const client_key = try cloak.PrivateKey.parse(gpa, client_key_pem, .{});
            defer client_key.deinit();
            var auth = try cloak.ClientAuth.initPem(gpa, client_cert, client_key, .{});
            defer auth.deinit();
            const der = try derOf(gpa, client_cert);
            defer gpa.free(der);
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(der, &digest, .{});
            const expected = std.fmt.bytesToHex(digest, .lower);
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};
            for ([_]cloak.tls.ClientCertificate{ .optional, .required }) |asked| {
                const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &credentials }, .client_certificate = asked, .client_trust = clients } }, .of(certificateOf));
                defer running.stop();
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
                var client: Client = .init(gpa, .{ .tls = .{ .trust = servers, .client_auth = auth } });
                defer client.deinit(io);
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings(&expected, body);
                if (asked == .optional) {
                    // A client with no certificate to give.
                    var anonymous: Client = .init(gpa, .{ .tls = .{ .trust = servers } });
                    defer anonymous.deinit(io);
                    var plain = try anonymous.send(io, .{ .url = url });
                    defer plain.deinit(io);
                    const none = try plain.collect(gpa, io, .limited(1 << 20));
                    defer gpa.free(none);
                    try testing.expectEqualStrings("none", none);
                }
            }
            // A server that asks for none keeps none.
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &credentials } } }, .of(certificateOf));
            defer running.stop();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
            var client: Client = .init(gpa, .{ .tls = .{ .trust = servers, .client_auth = auth } });
            defer client.deinit(io);
            var response = try client.send(io, .{ .url = url });
            defer response.deinit(io);
            const body = try response.collect(gpa, io, .limited(1 << 20));
            defer gpa.free(body);
            try testing.expectEqualStrings("none", body);
        }
    }.inSim, .{});
}

/// What a client that trusts `trust` alone is answered at `port`, on a
/// connection of its own.
fn askTrusting(gpa: std.mem.Allocator, trust: cloak.Trust.Snapshot, port: u16) !std.http.Status {
    const io = test_io.io();
    var url_buf: [64]u8 = undefined;
    var client: Client = .init(gpa, .{ .tls = .{ .trust = trust } });
    defer client.deinit(io);
    var response = try client.send(io, .{ .url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{port}) });
    defer response.deinit(io);
    return response.status;
}

test "certificates changed while a server runs are the next handshake's, and a connection under way keeps its own" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var old: Pki = undefined;
            try old.init();
            defer old.deinit();
            var new: Pki = undefined;
            try new.init();
            defer new.deinit();
            var certificates: tls.Certificates = try .init(gpa, &old.credentials);
            defer certificates.deinit();
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .changing = &certificates } } }, .of(whoami));
            defer running.stop();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
            var before: Client = .init(gpa, .{ .tls = .{ .trust = old.trust } });
            defer before.deinit(io);
            for (0..2) |round| {
                var response = try before.send(io, .{ .url = url });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings("secure", body);
                if (round == 0) try certificates.replace(io, &new.credentials);
            }
            try expect.equal(@as(u64, 1), before.stats().connections_opened);
            try expect.equal(std.http.Status.ok, try askTrusting(gpa, new.trust, running.port));
            try expect.failure(error.TlsFailed, askTrusting(gpa, old.trust, running.port));
            // One that no handshake would take changes nothing.
            try expect.failure(error.InvalidCredentials, certificates.replace(io, &.{}));
            try expect.equal(std.http.Status.ok, try askTrusting(gpa, new.trust, running.port));
        }
    }.inSim, .{});
}

fn writeInfo(w: *Io.Writer, info: ?tls.Info) !void {
    const i = info orelse return w.writeAll("plain");
    try w.print("{t} {t} {t} {s} {s} {}", .{ i.version, i.suite, i.group.?, i.protocol, i.server_name, i.resumed });
}

fn agreed(io: Io, request: *Request, response: *Response) anyerror!void {
    try writeInfo(try response.writer(io), request.tls);
    try response.end(io);
}

/// Signs with a key the server's credentials are without.
const Elsewhere = struct {
    signer: cloak.tls.Session.Signer = .{ .sign = sign },
    key: cloak.PrivateKey,
    asked: std.atomic.Value(u32) = .init(0),

    fn sign(s: *cloak.tls.Session.Signer, io: Io, request: cloak.tls.Session.SignRequest, out: []u8) cloak.tls.Session.SignError!usize {
        const e: *Elsewhere = @alignCast(@fieldParentPtr("signer", s));
        _ = e.asked.fetchAdd(1, .monotonic);
        var noise: [128]u8 = undefined;
        const fresh = noise[0..e.key.noiseLength()];
        io.random(fresh);
        return (try request.signWith(e.key, fresh, out[0..cloak.PrivateKey.max_signature])).len;
    }
};

test "both ends are told what TLS agreed, as each end's settings had it, and the client whom it reached" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            var identity = try cloak.Identity.initExternal(gpa, &.{pki.server_leaf}, .{});
            defer identity.deinit();
            const elsewhere = [_]cloak.tls.Credential{.{ .identity = identity }};
            var signing: Elsewhere = .{ .key = pki.server_key };
            const Case = struct { server: ?tls.ServerOptions, client: tls.ClientOptions = .{}, http2: Http2 = .negotiate, said: ?[]const u8 };
            for ([_]Case{
                .{ .server = null, .said = "plain" },
                .{ .server = .{ .credentials = .{ .fixed = &pki.credentials }, .suites = &.{.chacha20_poly1305_sha256}, .groups = &.{.p256} }, .said = "tls13 chacha20_poly1305_sha256 p256 h2  false" },
                .{ .server = .{ .credentials = .{ .fixed = &pki.credentials } }, .client = .{ .suites = &.{.aes_256_gcm_sha384}, .groups = &.{.x25519} }, .http2 = .off, .said = "tls13 aes_256_gcm_sha384 x25519 http/1.1  false" },
                .{ .server = .{ .credentials = .{ .fixed = &pki.credentials }, .min_version = .tls13 }, .client = .{ .max_version = .tls12 }, .said = null },
                .{ .server = .{ .credentials = .{ .fixed = &pki.credentials }, .suites = &.{.aes_128_gcm_sha256} }, .client = .{ .suites = &.{.aes_256_gcm_sha384} }, .said = null },
                .{ .server = .{ .credentials = .{ .fixed = &elsewhere }, .signer = &signing.signer, .groups = &.{.x25519}, .suites = &.{.aes_128_gcm_sha256} }, .said = "tls13 aes_128_gcm_sha256 x25519 h2  false" },
            }, 0..) |case, i| {
                errdefer std.debug.print("case: {d}\n", .{i});
                const running = try Running.start(gpa, .{ .tls = case.server }, .of(agreed));
                defer running.stop();
                var with = case.client;
                with.trust = pki.trust;
                var client: Client = .init(gpa, .{ .http2 = case.http2, .tls = with });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}/", .{ if (case.server == null) "http" else "https", running.port });
                const said = case.said orelse {
                    try expect.failure(error.TlsFailed, client.send(io, .{ .url = url }));
                    continue;
                };
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                try expect.equal(running.port, response.peer.?.getPort());
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings(said, body);
                var buf: [256]u8 = undefined;
                var w: Io.Writer = .fixed(&buf);
                try writeInfo(&w, response.tls);
                try testing.expectEqualStrings(said, w.buffered());
            }
            try expect.equal(@as(u32, 1), signing.asked.load(.monotonic));
        }
    }.inSim, .{});
}

test "a server's certificate on a revocation list the client was given is refused, and one on none is taken" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const pki = try openssl.Pki.make(gpa, std.testing.io);
            defer pki.destroy();
            try pki.makeRevoked(std.testing.io);
            const cert = try pki.read(std.testing.io, "web.pem");
            defer gpa.free(cert);
            const key_pem = try pki.read(std.testing.io, "web.key");
            defer gpa.free(key_pem);
            const key = try cloak.PrivateKey.parse(gpa, key_pem, .{});
            defer key.deinit();
            var identity = try cloak.Identity.initPem(gpa, cert, key, .{});
            defer identity.deinit();
            const ca = try pki.read(std.testing.io, "ca.pem");
            defer gpa.free(ca);
            var authorities: cloak.Trust = .init(gpa);
            defer authorities.deinit();
            try authorities.addPem(ca, .{});
            var trust = try authorities.freeze();
            defer trust.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &credentials } } }, .of(whoami));
            defer running.stop();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
            for ([_]struct { []const u8, bool }{ .{ "none.crl", true }, .{ "web.crl", false } }) |case| {
                errdefer std.debug.print("list: {s}\n", .{case[0]});
                const list = try pki.read(std.testing.io, case[0]);
                defer gpa.free(list);
                var client: Client = .init(gpa, .{ .tls = .{ .trust = trust, .crls = &.{list} } });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                if (case[1]) {
                    var response = try client.send(io, .{ .url = url, .diagnostics = &diagnostics });
                    response.deinit(io);
                    continue;
                }
                try expect.failure(error.TlsFailed, client.send(io, .{ .url = url, .diagnostics = &diagnostics }));
                try testing.expectEqualStrings("Revoked", @errorName(diagnostics.tls_verification.?));
            }
        }
    }.inSim, .{});
}

/// Asks for TLS alone, over whatever it is asked by; `/away` leads to `http`.
fn strict(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("Strict-Transport-Security", "max-age=60");
    // Of a second field nothing is taken.
    try response.header("Strict-Transport-Security", "max-age=0");
    if (std.mem.eql(u8, request.path, "/away")) {
        var buf: [96]u8 = undefined;
        response.status = .found;
        try response.header("Location", try std.mem.print(&buf, "http://{s}/there", .{request.host}));
        return response.send(io, "");
    }
    try response.send(io, if (request.secure) "secure" else "plain");
}

test "a host that asked for TLS alone is reached so, redirects too, once a checked certificate said it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &pki.credentials } } }, .of(strict));
            defer running.stop();
            const plain = try Running.start(gpa, .{}, .of(strict));
            defer plain.stop();
            var hsts: @import("../client/Hsts.zig") = .init(gpa, .{});
            defer hsts.deinit(io);
            var url_buf: [96]u8 = undefined;
            var unchecked: Client = .init(gpa, .{ .hsts = &hsts, .tls = .{ .verify = .none } });
            defer unchecked.deinit(io);
            var client: Client = .init(gpa, .{ .hsts = &hsts, .tls = .{ .trust = pki.trust } });
            defer client.deinit(io);
            // Said in clear, or by a server nobody checked, or by an address, it is not taken.
            for ([_]struct { *Client, []const u8, []const u8, u16 }{ .{ &client, "http", "localhost", plain.port }, .{ &unchecked, "https", "localhost", running.port }, .{ &client, "https", "127.0.0.1", running.port } }) |case| {
                var response = try case[0].send(io, .{ .url = try std.mem.print(&url_buf, "{s}://{s}:{d}/", .{ case[1], case[2], case[3] }) });
                defer response.deinit(io);
                try expect.equal(@as(u32, 0), hsts.count());
            }
            for ([_][2][]const u8{ .{ "https", "away" }, .{ "http", "first" } }) |ask| {
                errdefer std.debug.print("by {s} to {s}\n", .{ ask[0], ask[1] });
                var response = try client.send(io, .{ .url = try std.mem.print(&url_buf, "{s}://localhost:{d}/{s}", .{ ask[0], running.port, ask[1] }) });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings("secure", body);
                try testing.expect(std.mem.startsWith(u8, response.url, "https://localhost:"));
                try expect.equal(@as(u32, 1), hsts.count());
            }
        }
    }.inSim, .{});
}

test "a connection past its longest life serves no more requests, over either version" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| for ([_]?Io.Duration{ null, .zero }) |life| {
                errdefer std.debug.print("HTTP/2: {}, life: {any}\n", .{ http2, life });
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(whoami));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off, .pool = .{ .max_lifetime = life } });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                for (0..3) |_| {
                    var response = try client.send(io, .{ .url = running.url(&url_buf, "/") });
                    defer response.deinit(io);
                    const body = try response.collect(gpa, io, .limited(1 << 10));
                    defer gpa.free(body);
                    try testing.expectEqualStrings("plain", body);
                }
                try expect.equal(@as(u64, if (life == null) 1 else 3), client.stats().connections_opened);
            };
        }
    }.inSim, .{});
}

/// Two early answers, then the answer; what may not go before one, or after.
fn hinted(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.interim(io, .early_hints, &.{.{ .name = "Link", .value = "</a.css>; rel=preload" }});
    try response.interim(io, .processing, &.{});
    for ([_]std.http.Status{ .@"continue", .switching_protocols, .ok }) |status| try expect.failure(error.InvalidHeader, response.interim(io, status, &.{}));
    for ([_]std.http.Header{ .{ .name = "Content-Length", .value = "3" }, .{ .name = "a b", .value = "c" }, .{ .name = "Link", .value = "a\r\nb: c" } }) |wrong| try expect.failure(error.InvalidHeader, response.interim(io, .early_hints, &.{wrong}));
    try response.header("X-Own", "1");
    try response.send(io, "done");
    try expect.failure(error.HeadSent, response.interim(io, .early_hints, &.{}));
}

/// Writes each early answer it is told of as `status link|`.
const Hearing = struct {
    interim: Request_.Interim = .{ .headFn = head },
    text: [256]u8 = undefined,
    len: usize = 0,

    fn head(i: *Request_.Interim, _: Io, status: std.http.Status, headers: *const @import("uplink.wire").fields.Headers) void {
        const h: *Hearing = @alignCast(@fieldParentPtr("interim", i));
        h.len += (std.mem.print(h.text[h.len..], "{d} {s}|", .{ @backingInt(status), headers.get("link") orelse "-" }) catch unreachable).len; // unreachable: the test's two fit
    }
};

test "answers before the answer reach the client in order, over either version, and no HTTP/1.0 client" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(hinted));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                for ([_]bool{ true, false, true }) |hears| {
                    var hearing: Hearing = .{};
                    var response = try client.send(io, .{ .url = running.url(&url_buf, "/"), .interim = if (hears) &hearing.interim else null });
                    defer response.deinit(io);
                    try expect.equal(std.http.Status.ok, response.status);
                    try testing.expectEqualStrings("1", response.headers.get("x-own").?);
                    try testing.expect(response.headers.get("link") == null);
                    try testing.expectEqualStrings(if (hears) "103 </a.css>; rel=preload|102 -|" else "", hearing.text[0..hearing.len]);
                }
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
            }
            const running = try Running.start(gpa, .{}, .of(hinted));
            defer running.stop();
            const old = try running.raw(gpa, "GET / HTTP/1.0\r\n\r\n");
            defer gpa.free(old);
            try testing.expect(std.mem.startsWith(u8, old, "HTTP/1.1 200 OK\r\n"));
        }
    }.inSim, .{});
}

/// "hello" under `deflate`: a zlib stream, whole.
const deflated = "\x78\x01\x01\x05\x00\xfa\xff" ++ "hello" ++ "\x06\x2c\x02\x15";

/// Says a request's body, what announces its trailers and its trailers.
fn trailed(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    const after = request.trailers();
    const sum = if (after) |t| t.get("x-sum") orelse "-" else "none";
    const w = try response.writer(io);
    try w.print("{d}|{s}|{s}", .{ body.len, request.headers.get("trailer") orelse "-", sum });
    return response.end(io);
}

/// The length of what was read through it, told after the body.
const Summed = struct {
    after: Request_.Trailers.After = .{ .fieldsFn = fields },
    text: [20]u8 = undefined,
    list: [1]std.http.Header = undefined,
    asked: u32 = 0,

    fn fields(after: *Request_.Trailers.After, _: Io) []const std.http.Header {
        const s: *Summed = @alignCast(@fieldParentPtr("after", after));
        s.asked += 1;
        s.list = .{.{ .name = "X-Sum", .value = std.mem.print(&s.text, "after {d}", .{s.asked}) catch unreachable }}; // unreachable: a u32 fits
        return &s.list;
    }
};

/// A body whole under its coding, and an end that never comes.
fn cutAfterCoding(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("Content-Encoding", "deflate");
    const w = try response.writer(io);
    try w.writeAll(deflated);
    try response.flush(io);
    return error.Cut;
}

test "a body cut short after its coding has ended fails, over either version" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(cutAfterCoding));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .url = running.url(&url_buf, "/") });
                defer response.deinit(io);
                const r = response.reader(io);
                try testing.expectEqualStrings("hello", try r.take(5));
                try expect.failure(error.ReadFailed, r.takeByte());
                try testing.expect(response.trailers() == null);
            }
        }
    }.inSim, .{});
}

test "a request's trailers follow its body, whatever kind of body, over either version" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const bytes = repeat("0123456789", 5000);
            const known: Request_.Trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "known" }} };
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(trailed));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = running.url(&url_buf, "/");
                var summed: Summed = .{};
                var sized: Io.Reader = .fixed(bytes);
                var unsized: Io.Reader = .fixed(bytes);
                for ([_]struct { Request_.Body, Request_.Trailers, []const u8 }{
                    .{ .{ .bytes = bytes }, known, "50000|X-Sum|known" },
                    .{ .{ .bytes = "" }, known, "0|X-Sum|known" },
                    .{ .{ .reader = .{ .reader = &sized, .length = bytes.len } }, known, "50000|X-Sum|known" },
                    .{ .{ .reader = .{ .reader = &unsized } }, .{ .after = &summed.after }, "50000|-|after 1" },
                    .{ .{ .bytes = "abc" }, .{ .fields = &.{} }, "3|-|none" },
                }) |case| {
                    errdefer std.debug.print("{s}\n", .{case[2]});
                    var response = try client.send(io, .{ .method = .post, .url = url, .body = case[0], .trailers = case[1] });
                    defer response.deinit(io);
                    const back = try response.collect(gpa, io, .limited(1 << 10));
                    defer gpa.free(back);
                    try testing.expectEqualStrings(case[2], back);
                }
                var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{} }, .trailers = known });
                defer out.deinit(io);
                try out.writer().writeAll("written");
                var response = try out.finish(io);
                defer response.deinit(io);
                const back = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(back);
                try testing.expectEqualStrings("7|X-Sum|known", back);
                var coded = try client.send(io, .{ .method = .post, .url = url, .headers = &.{.{ .name = "Content-Encoding", .value = "deflate" }}, .body = .{ .bytes = deflated }, .trailers = known });
                defer coded.deinit(io);
                const decoded = try coded.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(decoded);
                try testing.expectEqualStrings("5|X-Sum|known", decoded);
                // What has no place in a trailer, and a body with none for it.
                for ([_][]const u8{ "Content-Length", "host", "Authorization", "Trailer", "Content-Type", "If-Match", "a b", "" }) |name| {
                    try expect.failure(error.InvalidHeader, client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "x" }, .trailers = .{ .fields = &.{.{ .name = name, .value = "1" }} } }));
                }
                try expect.failure(error.InvalidHeader, client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "x" }, .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "a\r\nb" }} } }));
                try expect.failure(error.InvalidBody, client.send(io, .{ .url = url, .trailers = known }));
                try expect.failure(error.InvalidBody, client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = 3 } }, .trailers = known }));
            }
        }
    }.inSim, .{});
}

/// Says what trailer the request had before its body was read, all of it come
/// by then, and after.
fn trailedTwice(io: Io, request: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromSeconds(1), .awake);
    const before = request.trailers() != null;
    const body = try request.collect(testing.allocator, io, .limited(1 << 10));
    defer testing.allocator.free(body);
    const after = request.trailers() orelse return error.TestUnexpectedResult;
    var buf: [64]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "{} {s} {s}", .{ before, body, after.get("x-sum").? }));
}

test "a request's trailer is had once its body is read, however early it came" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(trailedTwice));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .method = .post, .url = running.url(&url_buf, "/"), .body = .{ .bytes = "abc" }, .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "7" }} } });
                defer response.deinit(io);
                const back = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(back);
                try testing.expectEqualStrings("false abc 7", back);
            }
        }
    }.inSim, .{});
}

/// Sends a POST to `/first` on to `/second`, which says its body back.
fn onward(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    if (std.mem.eql(u8, request.path, "/second")) return response.send(io, body);
    response.status = .permanent_redirect;
    try response.header("Location", "/second");
    return response.end(io);
}

test "a file sent as a body is sent whole again after a redirect, over either version" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const bytes = repeat("a line of the file\n", 4000);
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = "body", .data = bytes });
            const sent = try Io.Dir.cwd().openFile(io, "body", .{ .mode = .read_write });
            defer sent.close(io);
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(onward));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var buffer: [4096]u8 = undefined;
                var body: FileBody = try .init(io, sent, &buffer);
                var response = try client.send(io, .{ .method = .post, .url = running.url(&url_buf, "/first"), .body = .{ .source = &body.source } });
                defer response.deinit(io);
                const back = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(back);
                try testing.expectEqualStrings(bytes, back);
            }
            // One that has shrunk since its length was said is no whole body.
            const running = try Running.start(gpa, .{}, .of(onward));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            var buffer: [4096]u8 = undefined;
            var body: FileBody = try .init(io, sent, &buffer);
            try sent.setLength(io, 10);
            try expect.failure(error.BodyIncomplete, client.send(io, .{ .method = .post, .url = running.url(&url_buf, "/second"), .body = .{ .source = &body.source } }));
        }
    }.inSim, .{});
}

/// What takes longer than a second, by path.
fn tardy(io: Io, request: *Request, response: *Response) anyerror!void {
    const tick: Io.Duration = .fromMilliseconds(300);
    if (std.mem.eql(u8, request.path, "/endless")) {
        const w = try response.writer(io);
        while (true) {
            try w.writeAll("more\n");
            try response.flush(io);
            try io.sleep(tick, .awake);
        }
    }
    if (std.mem.eql(u8, request.path, "/longer")) {
        request.limit(io, .fromSeconds(5));
        for (0..6) |_| try io.sleep(tick, .awake);
        return response.send(io, "in time");
    }
    if (std.mem.eql(u8, request.path, "/unlimited")) {
        request.limit(io, null);
        try testing.expect(request.deadline() == .none);
        for (0..6) |_| try io.sleep(tick, .awake);
        return response.send(io, "in time");
    }
    if (std.mem.eql(u8, request.path, "/waits")) {
        // Another wait, ended with the request, which nothing was sent for.
        try request.deadline().sleep(io);
        return error.TimedOut;
    }
    const body = try request.collect(testing.allocator, io, .limited(1 << 10));
    defer testing.allocator.free(body);
    return response.send(io, body);
}

test "a request past its time loses its connection or its stream, and one that waited elsewhere is told so" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off, .timeouts = .{ .request = .fromSeconds(1) } }, .of(tardy));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                const started = Io.Clock.awake.now(io);
                {
                    var response = try client.send(io, .{ .url = running.url(&buf, "/endless") });
                    defer response.deinit(io);
                    if (response.collect(gpa, io, .limited(1 << 20))) |body| {
                        gpa.free(body);
                        return error.TestUnexpectedResult;
                    } else |_| {} // the body is cut, however the protocol says so
                }
                const took = started.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
                try testing.expect(took >= 900 and took <= 1500);
                for ([_]struct { []const u8, std.http.Status }{
                    .{ "/longer", .ok },
                    .{ "/unlimited", .ok },
                    .{ "/waits", .service_unavailable },
                    .{ "/echo", .ok },
                }) |case| {
                    errdefer std.debug.print("{s}\n", .{case[0]});
                    var response = try client.send(io, .{ .url = running.url(&buf, case[0]) });
                    defer response.deinit(io);
                    try expect.equal(case[1], response.status);
                }
                // A stream lost costs the others nothing.
                if (http2) try expect.equal(@as(u64, 1), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

test "a request whose body comes too slowly ends at its time, however steadily it comes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .timeouts = .{ .request = .fromSeconds(1), .linger = null } }, .of(tardy));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            try w.interface.writeAll("POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n");
            const started = Io.Clock.awake.now(io);
            for (0..100) |_| {
                w.interface.writeAll("x") catch break;
                w.interface.flush() catch break;
                try io.sleep(.fromMilliseconds(100), .awake);
            } else return error.TestUnexpectedResult;
            const took = started.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
            try testing.expect(took >= 900 and took <= 1500);
        }
    }.inSim, .{});
}

test "the time of a request that upgraded its connection to HTTP/2 is not the connection's" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .alongside_http1, .timeouts = .{ .request = .fromSeconds(2) } }, .of(echoVersion));
            defer running.stop();
            var client: Client = .init(testing.allocator, .{ .http2 = .upgrade, .retries = .none });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = running.url(&url_buf, "/") });
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .limited(64));
                defer testing.allocator.free(body);
                try testing.expectEqualStrings("h2 GET / ", body);
                try io.sleep(.fromSeconds(5), .awake);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Connect to `running` over a fresh socket.
fn dialRaw(running: *const Running) !Io.net.Stream {
    const address = try Io.net.IpAddress.parse("127.0.0.1", running.port);
    return address.connect(test_io.io(), .{ .mode = .stream });
}

/// Read from `stream` until it ends, and how long that took.
fn readToEnd(stream: Io.net.Stream, gpa: std.mem.Allocator) !struct { []u8, Io.Duration } {
    const io = test_io.io();
    const started = Io.Clock.awake.now(io);
    var rbuf: [64 << 10]u8 = undefined;
    var rd = stream.reader(io, &rbuf);
    // What came before the connection ended, cleanly or with a reset.
    while (rd.interface.bufferedLen() < rbuf.len) rd.interface.fillMore() catch break;
    return .{ try gpa.dupe(u8, rd.interface.buffered()), started.durationTo(Io.Clock.awake.now(io)) };
}

test "a connection the server ends with bytes unread ends with its FIN, not a reset that could take the answer with it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            // A head the server refuses, and far more after it than it reads
            // before it answers.
            const junk = try gpa.alloc(u8, 256 << 10);
            defer gpa.free(junk);
            @memset(junk, 'j');
            var wbuf: [4096]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\nno colon here\r\n\r\n");
            try w.interface.writeAll(junk);
            try w.interface.flush();
            var rbuf: [4096]u8 = undefined;
            var rd = stream.reader(io, &rbuf);
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(gpa);
            // The refusal, then the end of the stream; a reset would fail the read.
            while (true) {
                rd.interface.fillMore() catch |err| switch (err) {
                    error.EndOfStream => break,
                    error.ReadFailed => return rd.err orelse error.ReadFailed,
                };
                try got.appendSlice(gpa, rd.interface.buffered());
                rd.interface.tossBuffered();
            }
            try testing.expect(std.mem.startsWith(u8, got.items, "HTTP/1.1 400 "));
        }
    }.inSim, .{});
}

test "a head sent a byte at a time is cut off at the head timeout, whatever its pace" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .timeouts = .{ .head = .fromMilliseconds(200) } }, .of(hello));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            const Trickle = struct {
                fn run(s: Io.net.Stream) Io.Cancelable!void {
                    const tio = test_io.io();
                    var wbuf: [64]u8 = undefined;
                    var w = s.writer(tio, &wbuf);
                    w.interface.writeAll("GET / HTTP/1.1\r\n") catch return;
                    while (true) {
                        w.interface.writeAll("X: a\r\n") catch return;
                        w.interface.flush() catch return;
                        try tio.sleep(.fromMilliseconds(20), .awake);
                    }
                }
            };
            var trickle = io.concurrent(Trickle.run, .{stream}) catch return error.SkipZigTest;
            // the trickle ends canceled; its result is not what the test checks
            defer trickle.cancel(io) catch {};
            const got, const took = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try testing.expectEqualStrings("", got);
            try testing.expect(took.nanoseconds < 3 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

test "a request body left unread that does not end within the drain closes the connection, whatever its pace" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            const Trickle = struct {
                fn run(s: Io.net.Stream) Io.Cancelable!void {
                    const tio = test_io.io();
                    var wbuf: [128]u8 = undefined;
                    var w = s.writer(tio, &wbuf);
                    w.interface.writeAll("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n") catch return;
                    while (true) {
                        w.interface.writeAll("1\r\na\r\n") catch return;
                        w.interface.flush() catch return;
                        try tio.sleep(.fromMilliseconds(20), .awake);
                    }
                }
            };
            var trickle = io.concurrent(Trickle.run, .{stream}) catch return error.SkipZigTest;
            // the trickle ends canceled; its result is not what the test checks
            defer trickle.cancel(io) catch {};
            // The answer, then the connection's end at the drain's time (100 ms),
            // where the body would never end.
            const got, const took = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
            try testing.expect(took.nanoseconds < 3 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

test "a kept connection idle past the idle timeout is closed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .timeouts = .{ .idle = .fromMilliseconds(150) } }, .of(hello));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try w.interface.flush();
            const got, const took = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
            try testing.expect(took.nanoseconds >= 100 * std.time.ns_per_ms);
            try testing.expect(took.nanoseconds < 3 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

fn slow(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromMilliseconds(200), .awake);
    try response.send(io, "late but whole");
}

test "shutdown lets an answer under way finish, telling its client the connection closes" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(slow));
            const stream = try dialRaw(running);
            defer stream.close(io);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try w.interface.flush();
            // Once the handler runs, shut down.
            while (running.server.stats(io).requests == 0) try io.sleep(.fromMilliseconds(1), .awake);
            const Stop = struct {
                fn run(r: *Running) Io.Cancelable!void {
                    r.halt();
                }
            };
            var stopping = io.concurrent(Stop.run, .{running}) catch return error.SkipZigTest;
            const got, _ = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try stopping.await(io);
            running.free();
            try testing.expect(std.mem.find(u8, got, "Connection: close\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, got, "late but whole"));
        }
    }.inSim, .{});
}

test "shutdown lets the answer of a connection the accept loop serves itself finish" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            // The accept loop's, and none for a connection.
            var sparing: Sparing = .init(base, .init(1));
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(sparing.io());
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var server: Server = .init(gpa, .of(slow), .{});
            defer server.deinit(io);
            var serving = base.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
            // Awaited below; its result is not what the test checks.
            defer serving.cancel(base) catch {};
            const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
            defer stream.close(base);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(base, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try w.interface.flush();
            while (server.stats(base).requests == 0) try base.sleep(.fromMilliseconds(1), .awake);
            const Stop = struct {
                fn run(s: *Server, on: Io) void {
                    s.shutdown(on);
                }
            };
            var stopping = base.concurrent(Stop.run, .{ &server, io }) catch return error.SkipZigTest;
            defer stopping.await(base);
            const got, _ = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "late but whole"));
            stopping.await(base);
            try serving.await(base);
        }
    }.inSim, .{});
}

test "a server shut down while it is full returns from serve as one with room does" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .max_connections = 1 }, .of(hello));
            const stream = try dialRaw(running);
            defer stream.close(io);
            while (running.server.stats(io).open == 0) try io.sleep(.fromMilliseconds(1), .awake);
            // The accept loop is at its wait for room.
            try io.sleep(.fromMilliseconds(50), .awake);
            running.server.shutdown(io);
            const ended = running.task.await(io);
            running.free();
            try ended;
        }
    }.inSim, .{});
}

/// An `Io` that picks one start of a task in a group, refuses those before
/// it, and holds that task's end back, so whoever does not wait for the task
/// has returned before it ends. Where it is given a server it shuts that
/// down in the middle of the start.
const HeldStart = struct {
    const L = @import("shakedown").Layer(State, .{ .groupConcurrent = groupConcurrent });

    const State = struct {
        server: ?*Server = null,
        /// How many starts are refused before the one picked.
        refused: u32 = 0,
        starts: std.atomic.Value(u32) = .init(0),
        /// The picked task, until its end.
        running: std.atomic.Value(u32) = .init(0),
        /// The server's shutdown, once it was called.
        stopping: ?Io.Future(void) = null,
    };

    /// How long the task goes on after its function returned.
    const hold: Io.Duration = .fromSeconds(1);

    /// A copy of what the task is called with: the caller's is gone by then.
    const Context = struct { bytes: [256]u8 align(16) };

    fn groupConcurrent(userdata: ?*anyopaque, group: *Io.Group, context: []const u8, alignment: std.mem.Alignment, begin: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
        const l = L.of(userdata);
        const start = l.state.starts.fetchAdd(1, .monotonic);
        if (start < l.state.refused) return error.ConcurrencyUnavailable;
        if (start > l.state.refused) return l.base.vtable.groupConcurrent(l.base.userdata, group, context, alignment, begin);
        if (l.state.server) |server| {
            l.state.stopping = try l.base.concurrent(Server.shutdown, .{ server, l.base });
            // It goes as far as it can before the task is there; no one cancels the wait.
            l.base.sleep(.fromMilliseconds(10), .awake) catch {};
        }
        var copy: Context = undefined;
        @memcpy(copy.bytes[0..context.len], context);
        _ = l.state.running.fetchAdd(1, .monotonic);
        errdefer _ = l.state.running.fetchSub(1, .monotonic);
        try group.concurrent(l.base, run, .{ l, begin, copy });
    }

    fn run(l: *L, begin: *const fn (*const anyopaque) void, context: Context) void {
        begin(&context.bytes);
        // a cancel ends the hold early, and the task with it
        l.base.sleep(hold, .awake) catch {};
        _ = l.state.running.fetchSub(1, .monotonic);
    }

    /// Whether the task still runs, then waits for its end: a server it was
    /// left behind by is released only after it.
    fn leftRunning(l: *L) !bool {
        const left = l.state.running.load(.monotonic) != 0;
        while (l.state.running.load(.monotonic) != 0) try l.base.sleep(.fromMilliseconds(1), .awake);
        return left;
    }
};

test "no task of a server's runs on once serve and shutdown have returned, whichever start the shutdown came in" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            // The start of the accept loop's task; then, that one refused and
            // the loop on serve's own, the start of a connection's.
            for ([_]u32{ 0, 1 }) |refused| {
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                var server: Server = .init(testing.allocator, .of(hello), .{});
                defer server.deinit(base);
                var held: HeldStart.L = .init(base, .{ .server = &server, .refused = refused });
                var seamed: test_io.Seamed = .{};
                const first = try listener.socket.address.connect(base, .{ .mode = .stream });
                defer first.close(base);
                var serving = base.concurrent(Server.serve, .{ &server, seamed.over(held.io()), &listener }) catch return error.SkipZigTest;
                while (held.state.stopping == null) try base.sleep(.fromMilliseconds(1), .awake);
                held.state.stopping.?.await(base);
                // An accept on serve's own task returns at the next connection.
                const second = try listener.socket.address.connect(base, .{ .mode = .stream });
                defer second.close(base);
                const ended = serving.await(base);
                try testing.expect(!try HeldStart.leftRunning(&held));
                try ended;
            }
        }
    }.inSim, .{});
}

test "serve called after shutdown returns without accepting" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var server: Server = .init(testing.allocator, .of(hello), .{});
            defer server.deinit(base);
            const client = try listener.socket.address.connect(base, .{ .mode = .stream });
            defer client.close(base);
            server.shutdown(base);
            var held: HeldStart.L = .init(base, .{});
            var seamed: test_io.Seamed = .{};
            const ended = server.serve(seamed.over(held.io()), &listener);
            try testing.expect(!try HeldStart.leftRunning(&held));
            try ended;
            try expect.equal(@as(u64, 0), server.stats(base).accepted);
            // The connection is the listener's still.
            const waiting = try listener.accept(base);
            waiting.close(base);
        }
    }.inSim, .{});
}

test "a serve canceled while shutdown ends its accept loop returns once the loop's task has ended" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var server: Server = .init(testing.allocator, .of(hello), .{});
            defer server.deinit(base);
            var held: HeldStart.L = .init(base, .{});
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(held.io());
            var serving = base.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
            // serve ends with its cancel; what the test checks is when
            defer serving.cancel(base) catch {};
            try base.sleep(.fromMilliseconds(50), .awake);
            var stopping = base.concurrent(Server.shutdown, .{ &server, io }) catch return error.SkipZigTest;
            defer stopping.await(base);
            // The accept has taken its cancel, and the loop's task is held.
            try base.sleep(.fromMilliseconds(50), .awake);
            // its cancel, as above
            serving.cancel(base) catch {};
            try testing.expect(!try HeldStart.leftRunning(&held));
        }
    }.inSim, .{});
}

const server_ns = @import("../server.zig");

fn file(io: Io, _: *Request, response: *Response, captures: server_ns.Captures("GET /files/{name}/{rest...}")) anyerror!void {
    var buf: [128]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "{s}|{s}", .{ captures.name, captures.rest }));
}

test "comptime routes serve with typed captures, their escapes undone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var routes: server_ns.Routes(void, .{.{ "GET /files/{name}/{rest...}", file }}) = .init({});
            const running = try Running.start(gpa, .{}, routes.handler());
            defer running.stop();
            const got = try running.raw(gpa, "GET /files/a%20b/c/d%2Fe HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "a b|c/d/e"));
            const missing = try running.raw(gpa, "POST /files/a/b HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            defer gpa.free(missing);
            try testing.expect(std.mem.startsWith(u8, missing, "HTTP/1.1 405 "));
        }
    }.inSim, .{});
}

test "an HTTP/1.0 client that asks for its connection to be kept is told whether it is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(hello));
            defer running.stop();
            const ask = "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n";
            // The second is answered on the connection the first was told is
            // kept, and a body no length is known for ends with it.
            const got = try running.raw(gpa, ask ++ ask ++ "GET /stream HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
            defer gpa.free(got);
            try expect.equal(@as(usize, 3), std.mem.count(u8, got, "HTTP/1.1 200 "));
            try expect.equal(@as(usize, 2), std.mem.count(u8, got, "\r\nConnection: keep-alive\r\n"));
            try expect.equal(@as(usize, 1), std.mem.count(u8, got, "\r\nConnection: close\r\n"));
            const once = try running.raw(gpa, "GET / HTTP/1.0\r\n\r\n");
            defer gpa.free(once);
            try testing.expect(std.mem.find(u8, once, "\r\nConnection: close\r\n") != null);
        }
    }.inSim, .{});
}

test "a redirect keeps the whole of a query as long as a head may be" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "redirecting", .{});
            defer dir.close(io);
            try dir.createDirPath(io, "docs");
            try dir.writeFile(io, .{ .sub_path = "docs/index.html", .data = "index" });
            var files: server_ns.Files = .init(dir, .{});
            var router: server_ns.Router = .init(gpa);
            defer router.deinit();
            try router.add("/tree/", .of(hello));
            const query: [12_000]u8 = @splat('q');
            for ([_]struct { *Server.Handler, []const u8, []const u8 }{
                .{ files.handler(), "/docs", "/docs/" },
                .{ files.handler(), "/docs/index.html", "/docs/" },
                .{ router.handler(), "/tree", "/tree/" },
                .{ router.handler(), "/x/../tree/y", "/tree/y" },
            }) |case| {
                const running = try Running.start(gpa, .{}, case[0]);
                defer running.stop();
                const request = try std.mem.concat(gpa, u8, &.{ "GET ", case[1], "?", &query, " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" });
                defer gpa.free(request);
                const got = try running.raw(gpa, request);
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 301 "));
                const location = try std.mem.concat(gpa, u8, &.{ "\r\nLocation: ", case[2], "?", &query, "\r\n" });
                defer gpa.free(location);
                try testing.expect(std.mem.find(u8, got, location) != null);
            }
        }
    }.inSim, .{});
}

test "files are served with their validators, conditions and ranges" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "served", .{});
            defer dir.close(io);
            var text: [1000]u8 = undefined;
            for (&text, 0..) |*c, i| c.* = 'a' + @as(u8, @intCast(i % 26));
            try dir.writeFile(io, .{ .sub_path = "a.txt", .data = &text });
            try dir.createDirPath(io, "sub");
            try dir.writeFile(io, .{ .sub_path = "sub/index.html", .data = "<h1>index</h1>" });
            var files: server_ns.Files = .init(dir, .{});
            const running = try Running.start(gpa, .{}, files.handler());
            defer running.stop();

            const whole = try running.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(whole);
            try testing.expect(std.mem.find(u8, whole, "Content-Type: text/plain; charset=utf-8\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, whole, &text));
            const etag_at = std.mem.find(u8, whole, "ETag: ").? + "ETag: ".len;
            const etag = whole[etag_at .. etag_at + std.mem.findScalar(u8, whole[etag_at..], '\r').?];

            var request_buf: [512]u8 = undefined;
            const conditional = try running.raw(gpa, try std.mem.print(&request_buf, "GET /a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: {s}\r\nConnection: close\r\n\r\n", .{etag}));
            defer gpa.free(conditional);
            try testing.expect(std.mem.startsWith(u8, conditional, "HTTP/1.1 304 "));
            try testing.expect(std.mem.endsWith(u8, conditional, "\r\n\r\n"));

            const failed = try running.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"other\"\r\nConnection: close\r\n\r\n");
            defer gpa.free(failed);
            try testing.expect(std.mem.startsWith(u8, failed, "HTTP/1.1 412 "));

            const one = try running.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-9\r\nConnection: close\r\n\r\n");
            defer gpa.free(one);
            try testing.expect(std.mem.startsWith(u8, one, "HTTP/1.1 206 "));
            try testing.expect(std.mem.find(u8, one, "Content-Range: bytes 0-9/1000\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, one, "\r\n\r\nabcdefghij"));

            const two = try running.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1, -2\r\nConnection: close\r\n\r\n");
            defer gpa.free(two);
            try testing.expect(std.mem.find(u8, two, "multipart/byteranges; boundary=") != null);
            try testing.expect(std.mem.find(u8, two, "Content-Range: bytes 998-999/1000\r\n\r\nkl\r\n") != null);

            const beyond = try running.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=5000-\r\nConnection: close\r\n\r\n");
            defer gpa.free(beyond);
            try testing.expect(std.mem.startsWith(u8, beyond, "HTTP/1.1 416 "));
            try testing.expect(std.mem.find(u8, beyond, "Content-Range: bytes */1000\r\n") != null);

            const directory = try running.raw(gpa, "GET /sub HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(directory);
            try testing.expect(std.mem.find(u8, directory, "Location: /sub/\r\n") != null);
            const index = try running.raw(gpa, "GET /sub/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(index);
            try testing.expect(std.mem.endsWith(u8, index, "<h1>index</h1>"));
            const named = try running.raw(gpa, "GET /sub/index.html HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(named);
            try testing.expect(std.mem.find(u8, named, "Location: /sub/\r\n") != null);
            const escape = try running.raw(gpa, "GET /sub/%2E%2E/a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(escape);
            try testing.expect(std.mem.startsWith(u8, escape, "HTTP/1.1 404 "));
            const posted = try running.raw(gpa, "POST /a.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            defer gpa.free(posted);
            try testing.expect(std.mem.startsWith(u8, posted, "HTTP/1.1 405 "));
        }
    }.inSim, .{});
}

/// Counts the reads of files through it.
const Reads = struct {
    const L = @import("shakedown").Layer(std.atomic.Value(u32), .{ .fileReadPositional = readPositional });

    fn readPositional(userdata: ?*anyopaque, from: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
        const l = L.of(userdata);
        _ = l.state.fetchAdd(1, .monotonic);
        return l.base.vtable.fileReadPositional(l.base.userdata, from, data, offset);
    }
};

/// Serves connections over an `Io` that counts the reads of the awake clock,
/// and refuses to open a file where it is told to.
const Asked = struct {
    const State = struct { clock: u32 = 0, unreadable: bool = false };
    const L = @import("shakedown").Layer(State, .{ .now = now, .dirOpenFile = dirOpenFile });

    fn dirOpenFile(userdata: ?*anyopaque, dir: Io.Dir, path: []const u8, options: Io.Dir.OpenFileOptions) Io.File.OpenError!Io.File {
        const l = L.of(userdata);
        if (l.state.unreadable) return error.AccessDenied;
        return l.base.vtable.dirOpenFile(l.base.userdata, dir, path, options);
    }

    fn now(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const l = L.of(userdata);
        if (clock == .awake) l.state.clock += 1;
        return l.base.vtable.now(l.base.userdata, clock);
    }

    /// Serve `requests`, the last of which closes, on one connection: what was
    /// asked for them, and the answers.
    fn serve(gpa: std.mem.Allocator, state: State, options: Server.Options, handler: *Server.Handler, requests: []const u8) !struct { State, []u8 } {
        const base = test_io.io();
        var layer: L = .init(base, state);
        var seamed: test_io.Seamed = .{};
        var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
        defer listener.deinit(base);
        const client = try listener.socket.address.connect(base, .{ .mode = .stream });
        defer client.close(base);
        const accepted = try listener.accept(base);
        var server: Server = .init(gpa, handler, options);
        defer server.deinit(base);
        var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(layer.io()), accepted });
        var w = client.writer(base, &.{});
        try w.interface.writeAll(requests);
        var rbuf: [4096]u8 = undefined;
        var r = client.reader(base, &rbuf);
        const answers = r.interface.allocRemaining(gpa, .limited(1 << 20));
        serving.await(base);
        return .{ layer.state, try answers };
    }
};

test "a request's time is taken for an observer alone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const kept = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
            const last = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
            var each: [2]u32 = undefined;
            for (&each, [_]bool{ false, true }) |*reads, observed| {
                var seen: Seen = .{};
                const options: Server.Options = .{ .observer = if (observed) &seen.observing else null };
                const one, const a = try Asked.serve(gpa, .{}, options, .of(hello), last);
                defer gpa.free(a);
                const six, const b = try Asked.serve(gpa, .{}, options, .of(hello), kept ++ kept ++ kept ++ kept ++ kept ++ last);
                defer gpa.free(b);
                reads.* = six.clock - one.clock;
            }
            // Five requests more: for each, when it came and when it was answered.
            try expect.equal(each[0] + 10, each[1]);
        }
    }.inSim, .{});
}

/// The first value of the field `name` in `answer`.
fn fieldOf(answer: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, answer[0 .. std.mem.find(u8, answer, "\r\n\r\n") orelse answer.len], "\r\n");
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) return std.mem.trim(u8, line[colon + 1 ..], " ");
    }
    return null;
}

fn bodyOf(answer: []const u8) []const u8 {
    return answer[(std.mem.find(u8, answer, "\r\n\r\n") orelse return "") + 4 ..];
}

test "a file coded beforehand is sent for the one it stands beside, by the client's weights, with a tag of its own" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "coded", .{});
            defer dir.close(io);
            // As long as each other: the coding alone tells their tags apart.
            for ([_][2][]const u8{ .{ "app.js", "plain" }, .{ "app.js.br", "br br" }, .{ "app.js.gz", "gz gz" }, .{ "only.css", "a { }" } }) |entry| {
                try dir.writeFile(io, .{ .sub_path = entry[0], .data = entry[1] });
            }
            try dir.createDirPath(io, "only.css.br");
            var files: server_ns.Files = .init(dir, .{ .precompressed = &.{ .zstd, .br, .gzip } });
            const running = try Running.start(gpa, .{ .compression = .{ .codecs = Server.offer(&.{.gzip}), .min_size = .fromRaw(0) } }, files.handler());
            defer running.stop();
            const cases = [_]struct { []const u8, []const u8, ?[]const u8, []const u8 }{
                .{ "/app.js", "", null, "plain" },
                .{ "/app.js", "Accept-Encoding: gzip, br\r\n", "br", "br br" },
                .{ "/app.js", "Accept-Encoding: gzip, br;q=0.5\r\n", "gzip", "gz gz" },
                .{ "/app.js", "Accept-Encoding: zstd, gzip;q=0.1\r\n", "gzip", "gz gz" },
                .{ "/app.js", "Accept-Encoding: br;q=0, *;q=0.1\r\n", "gzip", "gz gz" },
                .{ "/app.js", "Accept-Encoding: zstd\r\n", null, "plain" },
                .{ "/app.js", "Accept-Encoding: br\r\nRange: bytes=0-1\r\n", "br", "br" },
                // A directory of that name is no file under a coding.
                .{ "/only.css", "Accept-Encoding: br\r\n", null, "a { }" },
                .{ "/app.js.br", "Accept-Encoding: br\r\n", null, "br br" },
            };
            for (cases, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                var buf: [256]u8 = undefined;
                const got = try running.raw(gpa, try std.mem.print(&buf, "GET {s} HTTP/1.1\r\nHost: x\r\n{s}Connection: close\r\n\r\n", .{ case[0], case[1] }));
                defer gpa.free(got);
                errdefer std.debug.print("{s}\n", .{got});
                try testing.expectEqualStrings(case[3], bodyOf(got));
                try expect.equal(@as(usize, 1), std.mem.count(u8, got, "\r\nVary: Accept-Encoding\r\n"));
                if (case[2]) |coding| {
                    try testing.expectEqualStrings(coding, fieldOf(got, "content-encoding").?);
                    try testing.expectEqualStrings("text/javascript; charset=utf-8", fieldOf(got, "content-type").?);
                    const tag = fieldOf(got, "etag").?;
                    try testing.expect(std.mem.endsWith(u8, tag[0 .. tag.len - 1], coding));
                } else try expect.equal(null, fieldOf(got, "content-encoding"));
            }
        }
    }.inSim, .{});
}

test "a name that is not there is answered with the fallback, and one that is refused with a plain 404" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "app", .{});
            defer dir.close(io);
            try dir.writeFile(io, .{ .sub_path = "index.html", .data = "the app" });
            try dir.createDirPath(io, "empty");
            const Case = struct { []const u8, []const u8, []const u8, []const u8 };
            const Set = struct { ?server_ns.Files.Fallback, []const Case };
            for ([_]Set{
                .{ .{ .file = "index.html" }, &.{
                    .{ "/users/7", "", "HTTP/1.1 200 ", "the app" },
                    .{ "/users/7", "Range: bytes=0-2\r\n", "HTTP/1.1 206 ", "the" },
                    .{ "/users/7", "If-None-Match: *\r\n", "HTTP/1.1 304 ", "" },
                    .{ "/empty/", "", "HTTP/1.1 200 ", "the app" },
                    .{ "/index.html/", "", "HTTP/1.1 200 ", "the app" },
                    .{ "/%2E%2E/etc/passwd", "", "HTTP/1.1 404 ", "not found\n" },
                } },
                .{ .{ .file = "index.html", .status = .not_found }, &.{
                    .{ "/users/7", "", "HTTP/1.1 404 ", "the app" },
                    .{ "/users/7", "If-None-Match: *\r\nRange: bytes=0-2\r\n", "HTTP/1.1 404 ", "the app" },
                    .{ "/", "", "HTTP/1.1 200 ", "the app" },
                } },
                .{ .{ .file = "gone.html" }, &.{.{ "/users/7", "", "HTTP/1.1 404 ", "not found\n" }} },
                .{ null, &.{.{ "/users/7", "", "HTTP/1.1 404 ", "not found\n" }} },
            }) |set| {
                var files: server_ns.Files = .init(dir, .{ .fallback = set[0], .cache_control = "max-age=5" });
                const running = try Running.start(gpa, .{}, files.handler());
                defer running.stop();
                for (set[1]) |case| {
                    errdefer std.debug.print("{s} {s}\n", .{ case[0], case[1] });
                    var buf: [256]u8 = undefined;
                    const got = try running.raw(gpa, try std.mem.print(&buf, "GET {s} HTTP/1.1\r\nHost: x\r\n{s}Connection: close\r\n\r\n", .{ case[0], case[1] }));
                    defer gpa.free(got);
                    errdefer std.debug.print("{s}\n", .{got});
                    try testing.expect(std.mem.startsWith(u8, got, case[2]));
                    try testing.expectEqualStrings(case[3], bodyOf(got));
                    try testing.expect((fieldOf(got, "cache-control") != null) == !std.mem.startsWith(u8, got, "HTTP/1.1 4"));
                }
            }
        }
    }.inSim, .{});
}

test "a directory's listing names what is served, sorted and escaped, and is off unless asked for" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "listed", .{});
            defer dir.close(io);
            try dir.createDirPath(io, "sub/deep");
            try dir.createDirPath(io, "with");
            try dir.writeFile(io, .{ .sub_path = "with/index.html", .data = "index" });
            // Names no system refuses, and one served nowhere: it has a backslash.
            for ([_][]const u8{ "b.txt", "a & b's.txt", "sub/z%2F.txt" }) |name| try dir.writeFile(io, .{ .sub_path = name, .data = "x" });
            if (@import("builtin").target.os.tag != .windows) for ([_][]const u8{ "a:<b>.txt", "back\\slash" }) |name| try dir.writeFile(io, .{ .sub_path = name, .data = "x" });
            var files: server_ns.Files = .init(dir, .{ .listing = true });
            const running = try Running.start(gpa, .{}, files.handler());
            defer running.stop();
            const root = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(root);
            const odd = if (@import("builtin").target.os.tag == .windows) "" else "<a href=\"a%3A%3Cb%3E.txt\">a:&lt;b&gt;.txt</a>\n";
            const wanted = try std.mem.concat(gpa, u8, &.{
                "<!doctype html>\n<meta charset=\"utf-8\">\n<pre>\n<a href=\"a%20%26%20b%27s.txt\">a &amp; b&#39;s.txt</a>\n",
                odd,
                "<a href=\"b.txt\">b.txt</a>\n<a href=\"sub/\">sub/</a>\n<a href=\"with/\">with/</a>\n</pre>\n",
            });
            defer gpa.free(wanted);
            try testing.expectEqualStrings(wanted, bodyOf(root));
            try testing.expectEqualStrings("text/html; charset=utf-8", fieldOf(root, "content-type").?);
            const sub = try running.raw(gpa, "GET /sub/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(sub);
            try testing.expect(std.mem.find(u8, sub, "<a href=\"deep/\">deep/</a>\n<a href=\"z%252F.txt\">z%2F.txt</a>\n") != null);
            // The link leads to the file.
            const linked = try running.raw(gpa, "GET /sub/z%252F.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(linked);
            try testing.expectEqualStrings("x", bodyOf(linked));
            const indexed = try running.raw(gpa, "GET /with/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(indexed);
            try testing.expectEqualStrings("index", bodyOf(indexed));
            const head = try running.raw(gpa, "HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(head);
            try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 "));
            try testing.expectEqualStrings("", bodyOf(head));
            var quiet: server_ns.Files = .init(dir, .{});
            const other = try Running.start(gpa, .{}, quiet.handler());
            defer other.stop();
            const none = try other.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(none);
            try testing.expect(std.mem.startsWith(u8, none, "HTTP/1.1 404 "));
        }
    }.inSim, .{});
}

fn guardedByName(io: Io, request: *Request, response: *Response) anyerror!void {
    const given = try request.basic(io) orelse {
        response.status = .unauthorized;
        try response.header("WWW-Authenticate", "Basic realm=\"here\"");
        return response.end(io);
    };
    // The name is where it was after the request's buffer is used for something else.
    @memset(try request.scratchBuffer(io, 1 << 10), 'x');
    if (!given.is("Aladdin", "open sesame")) response.status = .forbidden;
    return response.send(io, given.user);
}

test "a handler reads a request's Basic credentials, or that it has none" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(guardedByName));
            defer running.stop();
            for ([_][3][]const u8{
                .{ "", "HTTP/1.1 401 ", "" },
                .{ "Authorization: Bearer QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n", "HTTP/1.1 401 ", "" },
                .{ "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n", "HTTP/1.1 200 ", "Aladdin" },
                .{ "Authorization: Basic YTpi\r\n", "HTTP/1.1 403 ", "a" },
            }) |case| {
                var buf: [256]u8 = undefined;
                const got = try running.raw(gpa, try std.mem.print(&buf, "GET / HTTP/1.1\r\nHost: x\r\n{s}Connection: close\r\n\r\n", .{case[0]}));
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, case[1]));
                try testing.expectEqualStrings(case[2], bodyOf(got));
            }
        }
    }.inSim, .{});
}

/// Answers `GET / HTTP/1.1` and the like with what `handler` says, on one server for each call.
fn answerOf(gpa: std.mem.Allocator, handler: *Server.Handler, line: []const u8, head: []const u8) ![]u8 {
    const running = try Running.start(gpa, .{}, handler);
    defer running.stop();
    const request = try std.mem.concat(gpa, u8, &.{ line, "\r\nHost: api.example\r\n", head, "Connection: close\r\n\r\n" });
    defer gpa.free(request);
    return running.raw(gpa, request);
}

/// The `Access-Control-` and `Vary` lines of `answer`, in order.
fn corsOf(gpa: std.mem.Allocator, answer: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var lines = std.mem.splitSequence(u8, answer[0..std.mem.find(u8, answer, "\r\n\r\n").?], "\r\n");
    while (lines.next()) |line| if (std.mem.startsWith(u8, line, "Access-Control-") or std.mem.startsWith(u8, line, "Vary")) {
        try out.appendSlice(gpa, line);
        try out.append(gpa, '\n');
    };
    return out.toOwnedSlice(gpa);
}

/// Lets the pages of one origin's neighbours read.
const Neighbours = struct {
    judge: server_ns.Cors.Judge = .{ .allowsFn = allows },
    asked: usize = 0,

    fn allows(j: *server_ns.Cors.Judge, _: Io, _: *const Request, from: []const u8) bool {
        const n: *Neighbours = @alignCast(@fieldParentPtr("judge", j));
        n.asked += 1;
        return std.mem.endsWith(u8, from, ".example.com");
    }
};

test "a page of an origin that may is told so, any other is told nothing, and what a browser asks first stays here" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const Cors = server_ns.Cors;
            var neighbours: Neighbours = .{};
            const app: Cors.Options = .{
                .origins = .{ .list = &.{"https://app.example"} },
                .methods = &.{ "GET", "PUT" },
                .request_headers = .{ .list = &.{"X-Api"} },
                .response_headers = &.{"ETag"},
                .credentials = true,
                .max_age = .literal("10m"),
            };
            const from_app = "Origin: https://app.example\r\n";
            const asks = "Access-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: authorization, x-api, b@d\r\n";
            const vary_all = "Vary: Access-Control-Request-Method, Access-Control-Request-Headers\n";
            const Case = struct { Cors.Options, []const u8, []const u8, []const u8, []const u8 };
            for ([_]Case{
                .{ app, "GET", from_app, "200", "Vary: Origin\nAccess-Control-Allow-Origin: https://app.example\nAccess-Control-Allow-Credentials: true\nAccess-Control-Expose-Headers: ETag\n" },
                .{ app, "GET", "", "200", "Vary: Origin\n" },
                .{ app, "GET", "Origin: https://app.example.evil.example\r\n", "200", "Vary: Origin\n" },
                .{ app, "GET", "Origin: null\r\n", "200", "Vary: Origin\n" },
                .{ app, "OPTIONS", from_app ++ asks, "204", "Vary: Origin\nAccess-Control-Allow-Origin: https://app.example\nAccess-Control-Allow-Credentials: true\n" ++ vary_all ++
                    "Access-Control-Allow-Methods: GET\nAccess-Control-Allow-Methods: PUT\nAccess-Control-Allow-Headers: X-Api\nAccess-Control-Max-Age: 600\n" },
                .{ app, "OPTIONS", "Origin: https://other.example\r\n" ++ asks, "204", "Vary: Origin\n" ++ vary_all },
                // Of a proxy's early request the page reads that it came too early, and
                // what a browser asks first may be asked early.
                .{ app, "GET", from_app ++ "Early-Data: 1\r\n", "425", "Vary: Origin\nAccess-Control-Allow-Origin: https://app.example\nAccess-Control-Allow-Credentials: true\nAccess-Control-Expose-Headers: ETag\n" },
                .{ .{ .origins = .any, .request_headers = .any, .methods = &.{} }, "OPTIONS", from_app ++ "Early-Data: 1\r\n" ++ asks, "204", "Access-Control-Allow-Origin: *\n" ++ vary_all ++
                    "Access-Control-Allow-Headers: authorization\nAccess-Control-Allow-Headers: x-api\n" },
                // An `OPTIONS` that asks nothing of this kind is the handler's.
                .{ app, "OPTIONS", from_app, "200", "Vary: Origin\nAccess-Control-Allow-Origin: https://app.example\nAccess-Control-Allow-Credentials: true\nAccess-Control-Expose-Headers: ETag\n" },
                .{ .{ .origins = .any }, "GET", from_app, "200", "Access-Control-Allow-Origin: *\n" },
                .{ .{ .origins = .any, .request_headers = .any, .methods = &.{} }, "OPTIONS", from_app ++ asks, "204", "Access-Control-Allow-Origin: *\n" ++ vary_all ++
                    "Access-Control-Allow-Headers: authorization\nAccess-Control-Allow-Headers: x-api\n" },
                .{ .{ .origins = .{ .judge = &neighbours.judge } }, "GET", "Origin: https://a.example.com\r\n", "200", "Vary: Origin\nAccess-Control-Allow-Origin: https://a.example.com\n" },
                .{ .{ .origins = .{ .judge = &neighbours.judge } }, "GET", "Origin: null\r\n", "200", "Vary: Origin\n" },
            }, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                var cors: Cors = try .init(.of(hello), case[0]);
                var line_buf: [32]u8 = undefined;
                const got = try answerOf(gpa, cors.handler(), try std.mem.print(&line_buf, "{s} / HTTP/1.1", .{case[1]}), case[2]);
                defer gpa.free(got);
                try testing.expectEqualStrings(case[3], got["HTTP/1.1 ".len..][0..3]);
                const said = try corsOf(gpa, got);
                defer gpa.free(said);
                try testing.expectEqualStrings(case[4], said);
                try testing.expectEqualStrings(if (std.mem.eql(u8, case[3], "200")) "hello" else "", bodyOf(got));
            }
            try expect.equal(@as(usize, 1), neighbours.asked);
        }
    }.inSim, .{});
}

/// Says how the request stands to its client's handshake.
fn earliness(io: Io, request: *Request, response: *Response) anyerror!void {
    return response.send(io, @tagName(request.early));
}

/// Takes early requests, and answers none before its client is known.
const Careful = struct {
    handling: Server.Handler = .{ .handleFn = handled, .takesEarlyFn = takes },
    calls: std.atomic.Value(u32) = .init(0),

    fn handled(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const c: *Careful = @alignCast(@fieldParentPtr("handling", h));
        _ = c.calls.fetchAdd(1, .monotonic);
        response.status = .created;
        try response.header("X-Own", "1");
        try request.confirm(io);
        return response.send(io, @tagName(request.early));
    }

    fn takes(_: *Server.Handler, request: *const Request) bool {
        return request.method.eql(.get);
    }
};

/// Counts the answers, and the handlers that failed.
const Tally = struct {
    observer: Server.Observer = .{ .eventFn = heard },
    answered: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),

    fn heard(o: *Server.Observer, event: Server.Observer.Event) void {
        const t: *Tally = @alignCast(@fieldParentPtr("observer", o));
        switch (event) {
            .answered => _ = t.answered.fetchAdd(1, .monotonic),
            .failed => _ = t.failed.fetchAdd(1, .monotonic),
            else => {},
        }
    }
};

test "a request a proxy took early is answered 425, but where its route takes such ones" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var careful: Careful = .{};
            var router: server_ns.Router = .init(gpa);
            defer router.deinit();
            try router.add("GET /waits", .of(earliness));
            try router.add("GET /takes", .of(earliness));
            try router.takeEarly("GET /takes");
            try router.add("/careful", &careful.handling);
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                careful.calls = .init(0);
                var tally: Tally = .{};
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off, .observer = &tally.observer }, &router.handling);
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const Case = struct { path: []const u8, method: @import("uplink.wire").Method = .get, field: ?[]const u8, status: std.http.Status, says: []const u8 = "" };
                for ([_]Case{
                    .{ .path = "/waits", .field = null, .status = .ok, .says = "no" },
                    .{ .path = "/waits", .field = "1", .status = .too_early },
                    // Any other value is as good as the one it may have (RFC 8470 §5.1).
                    .{ .path = "/waits", .field = "0", .status = .too_early },
                    .{ .path = "/none", .field = "1", .status = .too_early },
                    .{ .path = "/takes", .field = null, .status = .ok, .says = "no" },
                    .{ .path = "/takes", .field = "1", .status = .ok, .says = "passed_on" },
                    .{ .path = "/careful", .field = null, .status = .created, .says = "no" },
                    // The handler waits by itself, which does not help here.
                    .{ .path = "/careful", .field = "1", .status = .too_early },
                    // It is not called for what it does not take.
                    .{ .path = "/careful", .method = .delete, .field = "1", .status = .too_early },
                }) |case| {
                    errdefer std.debug.print("{s} {s} {s}\n", .{ case.method.name, case.path, case.field orelse "-" });
                    const fields = [_]std.http.Header{.{ .name = "early-data", .value = case.field orelse "" }};
                    var response = try client.send(io, .{ .method = case.method, .url = running.url(&url_buf, case.path), .headers = if (case.field == null) &.{} else &fields });
                    defer response.deinit(io);
                    try expect.equal(case.status, response.status);
                    try expect.equal(case.status == .created, response.headers.get("x-own") != null);
                    const back = try response.collect(gpa, io, .limited(1 << 10));
                    defer gpa.free(back);
                    try testing.expectEqualStrings(case.says, back);
                }
                try expect.equal(@as(u32, 2), careful.calls.load(.monotonic));
                try expect.equal(@as(u32, 0), tally.failed.load(.monotonic));
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

test "what CORS cannot mean is refused as it is made" {
    const Cors = server_ns.Cors;
    const next: *Server.Handler = .of(hello);
    try expect.failure(error.CredentialsForAnyOrigin, Cors.init(next, .{ .origins = .any, .credentials = true }));
    for ([_][]const u8{ "https://app.example/", "*", "null", "app.example", "https://*.example/" }) |none| {
        try expect.failure(error.InvalidOrigin, Cors.init(next, .{ .origins = .{ .list = &.{none} } }));
        try expect.failure(error.InvalidOrigin, server_ns.CrossSite.init(next, .{ .trusted = &.{none} }));
    }
    try expect.failure(error.InvalidName, Cors.init(next, .{ .origins = .any, .methods = &.{"GET, PUT"} }));
    try expect.failure(error.InvalidName, Cors.init(next, .{ .origins = .any, .request_headers = .{ .list = &.{"X\r\nY"} } }));
    try expect.failure(error.InvalidName, Cors.init(next, .{ .origins = .any, .response_headers = &.{""} }));
}

test "a request that changes something is refused from a page of another site, and let through from anywhere else" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var guard: server_ns.CrossSite = try .init(.of(hello), .{ .trusted = &.{"https://app.example"} });
            const post = "POST / HTTP/1.1";
            const ws = "Upgrade: websocket\r\n";
            for ([_]struct { []const u8, []const u8, bool }{
                .{ post, "", true },
                .{ post, "Sec-Fetch-Site: same-origin\r\n", true },
                .{ post, "Sec-Fetch-Site: none\r\n", true },
                .{ post, "Sec-Fetch-Site: cross-site\r\n", false },
                .{ post, "Sec-Fetch-Site: same-site\r\n", false },
                // The browser's word goes before a comparison of names.
                .{ post, "Sec-Fetch-Site: cross-site\r\nOrigin: http://api.example\r\n", false },
                .{ post, "Sec-Fetch-Site: cross-site\r\nOrigin: https://app.example\r\n", true },
                .{ post, "Origin: https://api.example\r\n", true },
                .{ post, "Origin: https://api.example:8443\r\n", false },
                .{ post, "Origin: https://evil.example\r\n", false },
                .{ post, "Origin: null\r\n", false },
                .{ "DELETE / HTTP/1.1", "Origin: https://evil.example\r\n", false },
                .{ "GET / HTTP/1.1", "Sec-Fetch-Site: cross-site\r\n", true },
                .{ "OPTIONS / HTTP/1.1", "Origin: https://evil.example\r\n", true },
                .{ "GET / HTTP/1.1", ws ++ "Origin: https://evil.example\r\n", false },
                .{ "GET / HTTP/1.1", ws ++ "Origin: https://api.example\r\n", true },
                .{ "GET / HTTP/1.1", ws, true },
            }, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                const got = try answerOf(gpa, guard.handler(), case[0], case[1]);
                defer gpa.free(got);
                try testing.expectEqualStrings(if (case[2]) "200" else "403", got["HTTP/1.1 ".len..][0..3]);
            }
        }
    }.inSim, .{});
}

/// A page of a hundred bytes: in memory, or read a few at a time from a hook.
const Page = struct {
    const text = repeat("0123456789", 10);
    answering: Server.Handler = .{ .handleFn = handled },
    content: server_ns.Content = .{ .source = .{ .bytes = text }, .content_type = "text/plain", .etag = "\"v1\"" },
    at: server_ns.Content.At = .{ .length = text.len, .readFn = readFn },
    reads: usize = 0,
    /// Where the hook's source ends, whatever its length says.
    ends: usize = text.len,

    fn handled(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const p: *Page = @alignCast(@fieldParentPtr("answering", h));
        return p.content.serve(io, request, response);
    }

    fn readFn(a: *server_ns.Content.At, _: Io, offset: u64, buffer: []u8) anyerror!usize {
        const p: *Page = @alignCast(@fieldParentPtr("at", a));
        p.reads += 1;
        const from: usize = @intCast(offset);
        const n = @min(buffer.len, 7, p.ends -| from);
        @memcpy(buffer[0..n], text[from..][0..n]);
        return n;
    }

    fn ask(p: *Page, gpa: std.mem.Allocator, method: []const u8, line: []const u8) ![]u8 {
        const running = try Running.start(gpa, .{}, &p.answering);
        defer running.stop();
        var buf: [256]u8 = undefined;
        return running.raw(gpa, try std.mem.print(&buf, "{s} / HTTP/1.1\r\nHost: a\r\n{s}Connection: close\r\n\r\n", .{ method, line }));
    }
};

fn expectAnswer(answer: []const u8, status: []const u8, field: []const u8, body: []const u8) !void {
    errdefer std.debug.print("{s}\n", .{answer});
    try testing.expect(std.mem.startsWith(u8, answer, status));
    try testing.expect(std.mem.find(u8, answer, field) != null);
    try testing.expectEqualStrings(body, answer[std.mem.find(u8, answer, "\r\n\r\n").? + 4 ..]);
}

test "bytes in memory and a source of the caller's are answered with ranges and conditions alike" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            for ([_]bool{ false, true }) |hooked| {
                var held: Page = .{};
                if (hooked) held.content.source = .{ .at = &held.at };
                const cases = [_]struct { []const u8, []const u8, []const u8, []const u8, []const u8 }{
                    .{ "GET", "", "HTTP/1.1 200 ", "\r\nContent-Length: 100\r\n", Page.text },
                    .{ "HEAD", "", "HTTP/1.1 200 ", "\r\nContent-Length: 100\r\n", "" },
                    .{ "GET", "Range: bytes=95-\r\n", "HTTP/1.1 206 ", "\r\nContent-Range: bytes 95-99/100\r\n", "56789" },
                    .{ "GET", "Range: bytes=100-\r\n", "HTTP/1.1 416 ", "\r\nContent-Range: bytes */100\r\n", "" },
                    .{ "GET", "Range: bytes=0-1\r\nIf-Range: \"v0\"\r\n", "HTTP/1.1 200 ", "\r\nAccept-Ranges: bytes\r\n", Page.text },
                    .{ "GET", "If-None-Match: \"v1\"\r\n", "HTTP/1.1 304 ", "\r\nETag: \"v1\"\r\n", "" },
                    .{ "GET", "If-Match: \"v0\"\r\n", "HTTP/1.1 412 ", "\r\nContent-Length: 0\r\n", "" },
                    // Answered after the method did what it does: nothing is asked of it.
                    .{ "POST", "Content-Length: 0\r\nIf-Match: \"v0\"\r\nRange: bytes=0-1\r\n", "HTTP/1.1 200 ", "\r\nContent-Length: 100\r\n", Page.text },
                };
                for (cases, 0..) |case, i| {
                    errdefer std.debug.print("hooked {}, case {d}\n", .{ hooked, i });
                    held.reads = 0;
                    const got = try held.ask(gpa, case[0], case[1]);
                    defer gpa.free(got);
                    try expectAnswer(got, case[2], case[3], case[4]);
                    if (case[4].len == 0) try expect.equal(@as(usize, 0), held.reads);
                }
            }
        }
    }.inSim, .{});
}

test "several ranges of a source come as the parts of one body, as long as its length says" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var held: Page = .{};
            held.content.source = .{ .at = &held.at };
            // Longer than any buffer a part's head was made in.
            const media = "application/x-long; note=" ++ repeat("n", 600);
            held.content.content_type = media;
            const got = try held.ask(gpa, "GET", "Range: bytes=0-1, 10-12, -1\r\n");
            defer gpa.free(got);
            const body = got[std.mem.find(u8, got, "\r\n\r\n").? + 4 ..];
            const name = "boundary=";
            const boundary = got[std.mem.find(u8, got, name).? + name.len ..][0..24];
            const wanted = try gpa.print("--{0s}\r\nContent-Type: {1s}\r\nContent-Range: bytes 0-1/100\r\n\r\n01\r\n" ++
                "--{0s}\r\nContent-Type: {1s}\r\nContent-Range: bytes 10-12/100\r\n\r\n012\r\n" ++
                "--{0s}\r\nContent-Type: {1s}\r\nContent-Range: bytes 99-99/100\r\n\r\n9\r\n--{0s}--\r\n", .{ boundary, media });
            defer gpa.free(wanted);
            try testing.expectEqualStrings(wanted, body);
            var length_buf: [64]u8 = undefined;
            try testing.expect(std.mem.find(u8, got, try std.mem.print(&length_buf, "\r\nContent-Length: {d}\r\n", .{body.len})) != null);
        }
    }.inSim, .{});
}

test "content that cannot be what it says is refused before its head, or cut after it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var unquoted: Page = .{};
            unquoted.content.etag = "v1";
            const refused = try unquoted.ask(gpa, "GET", "");
            defer gpa.free(refused);
            try testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 500 "));
            var broken: Page = .{};
            broken.content.content_type = "text/plain\r\nX: y";
            const kept = try broken.ask(gpa, "GET", "Range: bytes=0-1, 3-4\r\n");
            defer gpa.free(kept);
            try testing.expect(std.mem.startsWith(u8, kept, "HTTP/1.1 500 "));
            // A source that ends early: nothing says the body is whole.
            var short: Page = .{ .ends = 40 };
            short.content.source = .{ .at = &short.at };
            const cut = try short.ask(gpa, "GET", "");
            defer gpa.free(cut);
            try testing.expect(std.mem.startsWith(u8, cut, "HTTP/1.1 500 ") or !std.mem.endsWith(u8, cut, Page.text));
            // A page for what is not there is whole, whatever is asked of it.
            var missing: Page = .{};
            missing.content.status = .not_found;
            const whole = try missing.ask(gpa, "GET", "Range: bytes=0-1\r\nIf-None-Match: \"v1\"\r\n");
            defer gpa.free(whole);
            try expectAnswer(whole, "HTTP/1.1 404 ", "\r\nContent-Length: 100\r\n", Page.text);
        }
    }.inSim, .{});
}

/// `answer` without its `Date` line.
fn undated(gpa: std.mem.Allocator, answer: []const u8) ![]u8 {
    const line = std.mem.find(u8, answer, "\r\nDate: ") orelse return gpa.dupe(u8, answer);
    const end = std.mem.findPos(u8, answer, line + 2, "\r\n").?;
    return std.mem.concat(gpa, u8, &.{ answer[0..line], answer[end..] });
}

// RFC 9110 §13.2.1: a condition is ignored where the answer without it would be
// neither a 2xx nor a 412. A 304 or a 412 would tell that the file exists.
test "a file that cannot be opened is answered as one that is not there, whatever the request's conditions" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "unreadable", .{});
            defer dir.close(io);
            try dir.writeFile(io, .{ .sub_path = "a.txt", .data = "secret" });
            var files: server_ns.Files = .init(dir, .{ .cache_control = "max-age=5" });
            _, const whole = try Asked.serve(gpa, .{}, .{}, files.handler(), "GET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(whole);
            try testing.expect(std.mem.startsWith(u8, whole, "HTTP/1.1 200 "));
            const name = "ETag: ";
            const at = std.mem.find(u8, whole, name).? + name.len;
            const etag = whole[at..][0..std.mem.findScalar(u8, whole[at..], '\r').?];

            _, const missing = try Asked.serve(gpa, .{}, .{}, files.handler(), "GET /b.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(missing);
            try testing.expect(std.mem.startsWith(u8, missing, "HTTP/1.1 404 "));
            const wanted = try undated(gpa, missing);
            defer gpa.free(wanted);
            const past = "Thu, 01 Jan 1970 00:00:00 GMT";
            const future = "Fri, 31 Dec 9999 23:59:59 GMT";
            for ([_][2][]const u8{
                .{ "X-None", "of them" },
                .{ "If-None-Match", "*" },
                .{ "If-None-Match", etag },
                .{ "If-None-Match", "\"other\"" },
                .{ "If-Match", "*" },
                .{ "If-Match", etag },
                .{ "If-Match", "\"other\"" },
                .{ "If-Modified-Since", past },
                .{ "If-Modified-Since", future },
                .{ "If-Unmodified-Since", past },
                .{ "If-Unmodified-Since", future },
            }) |field| {
                errdefer std.debug.print("{s}: {s}\n", .{ field[0], field[1] });
                var ask: [256]u8 = undefined;
                _, const got = try Asked.serve(gpa, .{ .unreadable = true }, .{}, files.handler(), try std.mem.print(&ask, "GET /a.txt HTTP/1.1\r\nHost: x\r\n{s}: {s}\r\nConnection: close\r\n\r\n", .{ field[0], field[1] }));
                defer gpa.free(got);
                const answer = try undated(gpa, got);
                defer gpa.free(answer);
                try testing.expectEqualStrings(wanted, answer);
            }
        }
    }.inSim, .{});
}

test "the root is served by its empty name and by a dot, and by a dot without its slash redirected" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "served", .{});
            defer dir.close(io);
            try dir.writeFile(io, .{ .sub_path = "index.html", .data = "<h1>root</h1>" });
            var files: server_ns.Files = .init(dir, .{});
            const running = try Running.start(gpa, .{}, files.handler());
            defer running.stop();
            for ([_][]const u8{ "/", "/./" }) |path| {
                var request_buf: [64]u8 = undefined;
                const got = try running.raw(gpa, try std.mem.print(&request_buf, "GET {s} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", .{path}));
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
                try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n<h1>root</h1>"));
            }
            const dot = try running.raw(gpa, "GET /. HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(dot);
            try testing.expect(std.mem.find(u8, dot, "Location: /./\r\n") != null);
        }
    }.inSim, .{});
}

test "a HEAD for a file is answered with its length, the file not read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(base, "served", .{});
            defer dir.close(base);
            try dir.writeFile(base, .{ .sub_path = "big.txt", .data = repeat("x", 100_000) });
            var reads: Reads.L = .init(base, .init(0));
            var files: server_ns.Files = .init(dir, .{});
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, files.handler(), .{});
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(reads.io()), &r.listener }) catch return error.SkipZigTest;
            defer r.halt();
            const whole = try r.raw(gpa, "HEAD /big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(whole);
            try testing.expect(std.mem.startsWith(u8, whole, "HTTP/1.1 200 "));
            try testing.expect(std.mem.find(u8, whole, "Content-Length: 100000\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, whole, "\r\n\r\n"));
            // Ranges are a GET's alone: one range, several, and one past the end.
            for ([_][]const u8{ "10-90009", "0-50000, 60000-", "500000-" }) |ranges| {
                var request_buf: [128]u8 = undefined;
                const ranged = try r.raw(gpa, try std.mem.print(&request_buf, "HEAD /big.txt HTTP/1.1\r\nHost: x\r\nRange: bytes={s}\r\nConnection: close\r\n\r\n", .{ranges}));
                defer gpa.free(ranged);
                try testing.expect(std.mem.startsWith(u8, ranged, "HTTP/1.1 200 "));
                try testing.expect(std.mem.find(u8, ranged, "Content-Length: 100000\r\n") != null);
                try testing.expect(std.mem.endsWith(u8, ranged, "\r\n\r\n"));
            }
            try expect.equal(@as(u32, 0), reads.state.load(.monotonic));
            // A GET reads it.
            const got = try r.raw(gpa, "GET /big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, repeat("x", 100_000)));
            try testing.expect(reads.state.load(.monotonic) != 0);
        }
    }.inSim, .{});
}

test "a file sent under a coding has a weak tag, so a range asked for with it gets the whole file" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "served", .{});
            defer dir.close(io);
            const text = repeat("a line of text\n", 7000);
            try dir.writeFile(io, .{ .sub_path = "big.txt", .data = text });
            var files: server_ns.Files = .init(dir, .{});
            const running = try Running.start(gpa, .{ .compression = .{ .codecs = Server.offer(&.{.gzip}) } }, files.handler());
            defer running.stop();
            const Tag = struct {
                fn of(answer: []const u8) []const u8 {
                    const at = std.mem.find(u8, answer, "ETag: ").? + "ETag: ".len;
                    return answer[at..std.mem.findScalarPos(u8, answer, at, '\r').?];
                }
            };

            const coded = try running.raw(gpa, "GET /big.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
            defer gpa.free(coded);
            try testing.expect(std.mem.find(u8, coded, "Content-Encoding: gzip\r\n") != null);
            const weak = Tag.of(coded);
            try testing.expect(std.mem.startsWith(u8, weak, "W/\""));
            var request_buf: [512]u8 = undefined;
            const resumed = try running.raw(gpa, try std.mem.print(&request_buf, "GET /big.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=10-\r\nIf-Range: {s}\r\nConnection: close\r\n\r\n", .{weak}));
            defer gpa.free(resumed);
            try testing.expect(std.mem.startsWith(u8, resumed, "HTTP/1.1 200 "));
            try testing.expect(std.mem.endsWith(u8, resumed, "\r\n\r\n" ++ text));
            const unchanged = try running.raw(gpa, try std.mem.print(&request_buf, "GET /big.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: {s}\r\nConnection: close\r\n\r\n", .{weak}));
            defer gpa.free(unchanged);
            try testing.expect(std.mem.startsWith(u8, unchanged, "HTTP/1.1 304 "));
            // Unless it asks for the coding again, a client is told of the file
            // as it is.
            try testing.expectEqualStrings(weak[2..], Tag.of(unchanged));

            // As it is, the file keeps its strong tag, and ranges go by it.
            const strong = Tag.of(resumed);
            try testing.expectEqualStrings(weak[2..], strong);
            const rest = try running.raw(gpa, try std.mem.print(&request_buf, "GET /big.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=10-\r\nIf-Range: {s}\r\nConnection: close\r\n\r\n", .{strong}));
            defer gpa.free(rest);
            try testing.expect(std.mem.startsWith(u8, rest, "HTTP/1.1 206 "));
        }
    }.inSim, .{});
}

test "a HEAD and a 304 have the tag and Vary of the GET's answer, and a HEAD its coding and no length it cannot know" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(io, "served", .{});
            defer dir.close(io);
            try dir.writeFile(io, .{ .sub_path = "big.txt", .data = repeat("a line of text\n", 7000) });
            try dir.writeFile(io, .{ .sub_path = "small.txt", .data = "short" });
            try dir.writeFile(io, .{ .sub_path = "big.png", .data = repeat("not text", 1000) });
            var files: server_ns.Files = .init(dir, .{});
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off, .compression = .{ .codecs = Server.offer(&.{.gzip}) } }, files.handler());
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                for ([_]struct { []const u8, ?[]const u8 }{ .{ "/big.txt", "gzip" }, .{ "/small.txt", null }, .{ "/big.png", null } }) |case| {
                    errdefer std.debug.print("{s}\n", .{case[0]});
                    var url_buf: [64]u8 = undefined;
                    const url = running.url(&url_buf, case[0]);
                    const accepts: std.http.Header = .{ .name = "Accept-Encoding", .value = "gzip" };
                    var got = try client.send(io, .{ .url = url, .headers = &.{accepts} });
                    defer got.deinit(io);
                    try expect.equal(case[1] != null, got.headers.get("content-encoding") != null);
                    const tag = got.headers.get("etag").?;
                    try expect.equal(case[1] != null, std.mem.startsWith(u8, tag, "W/"));

                    var head = try client.send(io, .{ .method = .head, .url = url, .headers = &.{accepts} });
                    defer head.deinit(io);
                    try expect.equal(std.http.Status.ok, head.status);
                    var unchanged = try client.send(io, .{ .url = url, .headers = &.{ accepts, .{ .name = "If-None-Match", .value = tag } } });
                    defer unchanged.deinit(io);
                    try expect.equal(std.http.Status.not_modified, unchanged.status);
                    for ([_]*const @TypeOf(got.headers){ &head.headers, &unchanged.headers }) |alone| {
                        try testing.expectEqualStrings(tag, alone.get("etag").?);
                        try expect.equal(got.headers.get("vary") != null, alone.get("vary") != null);
                    }
                    try expect.equal(null, unchanged.headers.get("content-encoding"));
                    if (case[1]) |coding| {
                        try testing.expectEqualStrings(coding, head.headers.get("content-encoding").?);
                        try expect.equal(null, head.headers.get("content-length"));
                    } else {
                        try expect.equal(null, head.headers.get("content-encoding"));
                        try testing.expectEqualStrings(got.headers.get("content-length").?, head.headers.get("content-length").?);
                    }
                }
            }
        }
    }.inSim, .{});
}

fn upgrading(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", "echo");
    const taken = try response.hijack(io);
    // Echo one line back.
    const line = try taken.reader.takeDelimiterInclusive('\n');
    try taken.writer.writeAll(line);
    try taken.flush();
}

test "a file request whose task is canceled at its stat ends with no answer, not a 404" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(base, "served", .{});
            defer dir.close(base);
            try dir.writeFile(base, .{ .sub_path = "a.txt", .data = "text" });
            const plan = [_]@import("shakedown").IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .dirStatFile, .n = 1 } }, .fault = .cancel }};
            const fio = try @import("shakedown").FaultIo.init(gpa, base, .{ .plan = &plan });
            defer fio.deinit();
            var files: server_ns.Files = .init(dir, .{});
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, files.handler(), .{});
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(fio.io()), &r.listener }) catch return error.SkipZigTest;
            defer r.halt();
            const answer = try r.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(answer);
            try testing.expectEqualStrings("", answer);
            // The next request is answered.
            const again = try r.raw(gpa, "GET /a.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(again);
            try testing.expect(std.mem.endsWith(u8, again, "\r\n\r\ntext"));
        }
    }.inSim, .{});
}

test "a file asked for by a name longer than any is a 404, and on POSIX the name never reaches a stat" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            // On the node's disk, which goes with the simulation.
            const dir = try Io.Dir.cwd().createDirPathOpen(base, "served", .{});
            defer dir.close(base);
            const long: [200]u8 = @splat('n');
            try dir.writeFile(base, .{ .sub_path = &long, .data = "text" });
            // A stat would end the request unanswered, where it is not what is asked first.
            const all = [_]@import("shakedown").IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .dirStatFile, .n = 1 } }, .fault = .cancel }};
            const plan: []const @import("shakedown").IoPlan.Entry = if (@import("builtin").target.os.tag == .windows) &.{} else &all;
            const past: [256]u8 = @splat('n');
            for ([_][]const u8{ &past, "sub/" ++ &past, &past ++ "/a.txt", &past ++ "/" }) |name| {
                const fio = try @import("shakedown").FaultIo.init(gpa, base, .{ .plan = plan });
                defer fio.deinit();
                const answer = try asked(gpa, base, fio.io(), dir, name);
                defer gpa.free(answer);
                try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 404 "));
            }
            // A link that leads to such a name is one that leads nowhere.
            try dir.symLink(base, &past, "link", .{});
            if (@import("builtin").optimize == .debug) {
                const fio = try @import("shakedown").FaultIo.init(gpa, base, .{ .plan = plan });
                defer fio.deinit();
                const answer = try asked(gpa, base, fio.io(), dir, "link");
                defer gpa.free(answer);
                try testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 404 "));
            }
            // A long name that a file has is served.
            const answer = try asked(gpa, base, base, dir, &long);
            defer gpa.free(answer);
            try testing.expect(std.mem.endsWith(u8, answer, "\r\n\r\ntext"));
        }

        /// What a server of `dir` on `served_on` answers to a request for `name`.
        fn asked(gpa: std.mem.Allocator, base: Io, served_on: Io, dir: Io.Dir, name: []const u8) ![]u8 {
            var files: server_ns.Files = .init(dir, .{});
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, files.handler(), .{});
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(served_on), &r.listener }) catch return error.SkipZigTest;
            defer r.halt();
            const request = try std.mem.concat(gpa, u8, &.{ "GET /", name, " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" });
            defer gpa.free(request);
            return r.raw(gpa, request);
        }
    }.inSim, .{});
}

test "a name this system has for no file is a 404 from the system's own disk, over HTTP/1.1 and HTTP/2" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.txt", .data = "text" });
    const long: [300]u8 = @splat('n');
    // Longer than any path of Windows', which is 32,767 units.
    const longest: [40_000]u8 = @splat('n');
    const cases = [_]struct { []const u8, std.http.Status }{
        .{ &long, .not_found },
        .{ "a%3Fb", .not_found },
        .{ "a%22b", .not_found },
        .{ "a%3Fb/c.txt", .not_found },
        .{ "a%3Fb/", .not_found },
        .{ &longest, .not_found },
        .{ "a.txt", .ok },
    };
    // Each way a file is looked for has the name.
    for ([_]server_ns.Files.Options{ .{}, .{ .precompressed = &.{ .br, .gzip }, .fallback = .{ .file = "no?such", .status = .ok }, .listing = true } }) |options| {
        var files: server_ns.Files = .init(tmp.dir, options);
        // HTTP/2 takes a head of 64 KiB whatever `max_head` is.
        for ([_]Server.Options{ .{ .limits = .{ .max_head = .literal("64KiB"), .max_fields = 100 } }, .{ .h2c = .only } }, [_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |server_options, client_options| {
            const running = try Running.start(gpa, server_options, files.handler());
            defer running.stop();
            var client: Client = .init(gpa, client_options);
            defer client.deinit(io);
            for (cases) |case| {
                const name, const status = case;
                errdefer std.debug.print("{s}, {t}\n", .{ name[0..@min(name.len, 40)], client_options.http2 });
                const url = try gpa.print("http://127.0.0.1:{d}/{s}", .{ running.port, name });
                defer gpa.free(url);
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                try expect.equal(status, response.status);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
            }
        }
    }
}

test "a handler takes the connection over after a 101, and speaks its own protocol" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(upgrading));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/"), .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "echo" } } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.switching_protocols, response.status);
            var upgraded = try response.upgrade(io);
            defer upgraded.close(io);
            try upgraded.writer(io).writeAll("ping\n");
            try upgraded.flush(io);
            const echoed = try upgraded.reader(io).takeDelimiterInclusive('\n');
            try testing.expectEqualStrings("ping\n", echoed);
        }
    }.inSim, .{});
}

test "a connection is handed over once its request's body is read, or not at all" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{ .drain = .{ .bytes = .literal("1KiB") } }, .of(upgrading));
            defer running.stop();
            const head = "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: echo\r\n";
            for ([_][]const u8{ "\r\nping\n", "Content-Length: 4\r\n\r\nabcdping\n", "Transfer-Encoding: chunked\r\n\r\n4\r\nab\nd\r\n0\r\n\r\nping\n" }) |rest| {
                const sent = try std.mem.concat(gpa, u8, &.{ head, rest });
                defer gpa.free(sent);
                const got = try running.raw(gpa, sent);
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 101 "));
                try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nping\n"));
            }
            // A client that waits to be asked for its body is, before the 101.
            const waited = try running.raw(gpa, head ++ "Expect: 100-continue\r\nContent-Length: 4\r\n\r\nabcdping\n");
            defer gpa.free(waited);
            try testing.expect(std.mem.startsWith(u8, waited, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 "));
            try testing.expect(std.mem.endsWith(u8, waited, "\r\n\r\nping\n"));
            // More than the server drains: the handler's failure, and no 101.
            const long = try running.raw(gpa, head ++ "Content-Length: 1025\r\n\r\nping\n");
            defer gpa.free(long);
            try testing.expect(std.mem.startsWith(u8, long, "HTTP/1.1 500 "));
        }
    }.inSim, .{});
}

/// Answers on an `Io` of its own, which ends as the handler returns; what is
/// asked of it after that is counted.
const OwnIo = struct {
    const L = @import("shakedown").Layer(struct { returned: bool = false, after: u32 = 0 }, .{ .now = now, .netShutdown = netShutdown });
    var layer: L = undefined;
    var seamed: test_io.Seamed = .{};

    fn now(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        const l = L.of(userdata);
        if (l.state.returned) l.state.after += 1;
        return l.base.vtable.now(l.base.userdata, clock);
    }

    fn netShutdown(userdata: ?*anyopaque, handle: Io.net.Socket.Handle, how: Io.net.ShutdownHow) Io.net.ShutdownError!void {
        const l = L.of(userdata);
        if (l.state.returned) l.state.after += 1;
        return l.base.vtable.netShutdown(l.base.userdata, handle, how);
    }

    fn answer(io: Io, request: *Request, response: *Response) anyerror!void {
        layer = .init(io, .{});
        const own = seamed.over(layer.io());
        defer layer.state.returned = true;
        if (std.mem.eql(u8, request.path, "/taken")) {
            const taken = try response.hijack(own);
            try taken.writer.writeAll("taken");
            return taken.flush();
        }
        const w = try response.writer(own);
        try w.splatByteAll('x', 5000);
        return error.Broken;
    }
};

test "a connection asks nothing more of a handler's own Io once the handler has returned" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(OwnIo.answer));
            defer running.stop();
            for ([_][]const u8{ "/taken", "/broken" }) |path| {
                var request_buf: [64]u8 = undefined;
                // The answer ends with the connection, which the server closed.
                const got = try running.raw(gpa, try std.mem.print(&request_buf, "GET {s} HTTP/1.1\r\nHost: x\r\n\r\n", .{path}));
                defer gpa.free(got);
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
                try expect.equal(@as(u32, 0), OwnIo.layer.state.after);
            }
        }
    }.inSim, .{});
}

fn trailing(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    const t = request.trailers().?;
    const w = try response.writer(io);
    try w.writeAll(body);
    try w.splatByteAll('.', 5000);
    try response.trailer("X-Checksum", t.get("x-checksum").?);
    try response.end(io);
}

test "trailers are read from a chunked request and written after a chunked response" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(trailing));
            defer running.stop();
            const got = try running.raw(gpa, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody\r\n0\r\nX-Checksum: 42\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.find(u8, got, "Transfer-Encoding: chunked\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, got, "0\r\nX-Checksum: 42\r\n\r\n"));
        }
    }.inSim, .{});
}

/// Answer `body` with a trailer, set before anything goes out, or after the
/// head for `/late`; `/declared` says the length first.
fn briefly(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/late")) {
        try response.setLength(4);
        try response.flush(io);
        try expect.failure(error.HeadSent, response.trailer("X-Checksum", "42"));
        try (try response.writer(io)).writeAll("body");
        return response.end(io);
    }
    if (std.mem.eql(u8, request.path, "/declared")) try response.setLength(4);
    try response.trailer("X-Checksum", "42");
    if (std.mem.eql(u8, request.path, "/sent")) return response.send(io, "body");
    const w = try response.writer(io);
    if (!std.mem.eql(u8, request.path, "/empty")) try w.writeAll("body");
    try response.end(io);
}

test "a trailer follows a body that fits the buffer, an empty one too, and is refused where none can go" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(briefly));
            defer running.stop();
            for ([_]struct { []const u8, []const u8 }{
                .{ "/", "\r\n\r\n4\r\nbody\r\n0\r\nX-Checksum: 42\r\n\r\n" },
                .{ "/sent", "\r\n\r\n4\r\nbody\r\n0\r\nX-Checksum: 42\r\n\r\n" },
                .{ "/declared", "\r\n\r\n4\r\nbody\r\n0\r\nX-Checksum: 42\r\n\r\n" },
                .{ "/empty", "\r\n\r\n0\r\nX-Checksum: 42\r\n\r\n" },
            }) |case| {
                var request_buf: [128]u8 = undefined;
                const got = try running.raw(gpa, try std.mem.print(&request_buf, "GET {s} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", .{case[0]}));
                defer gpa.free(got);
                try testing.expect(std.mem.find(u8, got, "Transfer-Encoding: chunked\r\n") != null);
                try testing.expect(std.mem.endsWith(u8, got, case[1]));
            }
            // An HTTP/1.0 client's protocol has no trailer; a head that gave
            // the length leaves no place for one.
            const old = try running.raw(gpa, "GET / HTTP/1.0\r\n\r\n");
            defer gpa.free(old);
            try testing.expect(std.mem.find(u8, old, "Content-Length: 4\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, old, "\r\n\r\nbody"));
            const late = try running.raw(gpa, "GET /late HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(late);
            try testing.expect(std.mem.endsWith(u8, late, "Content-Length: 4\r\nConnection: close\r\n\r\nbody"));
        }
    }.inSim, .{});
}

/// Tries a trailer of fields that are needed before the body, then one of its
/// own.
fn misplacing(io: Io, _: *Request, response: *Response) anyerror!void {
    for ([_][]const u8{ "Content-Length", "transfer-encoding", "Set-Cookie", "Content-Type", "Trailer", "a b" }) |name| {
        try expect.failure(error.InvalidHeader, response.trailer(name, "1"));
    }
    try response.trailer("X-Sum", "4");
    try response.send(io, "body");
}

test "a field that is needed before the body is refused in the trailer" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(misplacing));
            defer running.stop();
            const got = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\n4\r\nbody\r\n0\r\nX-Sum: 4\r\n\r\n"));
        }
    }.inSim, .{});
}

/// Asks for more scratch at each step, a byte left in each buffer.
fn growing(io: Io, request: *Request, response: *Response) anyerror!void {
    var buffers: [3][]u8 = undefined;
    for (&buffers, [_]usize{ 100, 5_000, 20_000 }, "abc") |*buffer, len, byte| {
        buffer.* = try request.scratchBuffer(io, len);
        try testing.expect(buffer.*.len >= len);
        buffer.*[0] = byte;
    }
    // What was handed out before a larger one stays the handler's.
    try response.send(io, &.{ buffers[0][0], buffers[1][0], buffers[2][0] });
}

test "scratch buffers grown twice are all kept for the request, and all given back after it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(growing));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            // A buffer not given back would be the test allocator's to report.
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(64));
                defer gpa.free(body);
                try testing.expectEqualStrings("abc", body);
            }
        }
    }.inSim, .{});
}

const Seen = struct {
    answered: std.atomic.Value(u32) = .init(0),
    refused: std.atomic.Value(u32) = .init(0),
    observing: Server.Observer = .{ .eventFn = event },

    fn event(o: *Server.Observer, e: Server.Observer.Event) void {
        const seen: *Seen = @alignCast(@fieldParentPtr("observing", o));
        switch (e) {
            .answered => |a| if (a.status == 200) {
                _ = seen.answered.fetchAdd(1, .monotonic);
            },
            .refused => _ = seen.refused.fetchAdd(1, .monotonic),
            else => {},
        }
    }
};

/// Write a body no 204 has, and leave its end to the server.
fn bodyUnderNoContent(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .no_content;
    try (try response.writer(io)).writeAll("x");
}

const SeenFailure = struct {
    name: ?[]const u8 = null,
    head_sent: bool = false,
    others: u32 = 0,
    observing: Server.Observer = .{ .eventFn = event },

    fn event(o: *Server.Observer, e: Server.Observer.Event) void {
        const seen: *SeenFailure = @alignCast(@fieldParentPtr("observing", o));
        switch (e) {
            .failed => |f| {
                seen.name = f.error_name;
                seen.head_sent = f.head_sent;
            },
            .answered => seen.others += 1,
            else => {},
        }
    }
};

test "a response the server cannot end is answered 500, and the observer is told" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]Client.Options{ .{ .http2 = .off }, .{ .http2 = .prior_knowledge } }) |options| {
                var seen: SeenFailure = .{};
                const running = try Running.start(gpa, .{ .h2c = .alongside_http1, .observer = &seen.observing }, .of(bodyUnderNoContent));
                {
                    defer running.stop();
                    var client: Client = .init(gpa, options);
                    defer client.deinit(io);
                    var buf: [64]u8 = undefined;
                    var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                    defer response.deinit(io);
                    try expect.equal(std.http.Status.internal_server_error, response.status);
                }
                try testing.expectEqualStrings("BodyNotAllowed", seen.name.?);
                try testing.expect(!seen.head_sent);
                try expect.equal(@as(u32, 0), seen.others);
            }
        }
    }.inSim, .{});
}

test "the observer is told each answer and each refusal" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            var seen: Seen = .{};
            const running = try Running.start(gpa, .{ .observer = &seen.observing }, .of(hello));
            defer running.stop();
            const ok = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(ok);
            const bad = try running.raw(gpa, "GET / HTTP/1.1\r\n\r\n");
            defer gpa.free(bad);
            try expect.equal(@as(u32, 2), seen.answered.load(.monotonic));
            try expect.equal(@as(u32, 1), seen.refused.load(.monotonic));
        }
    }.inSim, .{});
}

test "past max_connections a connection waits for one to end" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .max_connections = 1 }, .of(hello));
            defer running.stop();
            const first = try dialRaw(running);
            var wbuf: [256]u8 = undefined;
            var w = first.writer(io, &wbuf);
            try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try w.interface.flush();
            var rbuf: [512]u8 = undefined;
            var r = first.reader(io, &rbuf);
            _ = try r.interface.peekDelimiterInclusive('o');
            // The first is open and kept: a second is accepted by the system only.
            try expect.equal(@as(u32, 1), running.server.stats(io).open);
            const Second = struct {
                fn run(rn: *Running, out: *[]u8) Io.Cancelable!void {
                    out.* = rn.raw(testing.allocator, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") catch &.{};
                }
            };
            var second_out: []u8 = &.{};
            var second = io.concurrent(Second.run, .{ running, &second_out }) catch return error.SkipZigTest;
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(u64, 1), running.server.stats(io).accepted);
            first.close(io);
            try second.await(io);
            defer gpa.free(second_out);
            try testing.expect(std.mem.endsWith(u8, second_out, "hello"));
            try expect.equal(@as(u64, 2), running.server.stats(io).accepted);
        }
    }.inSim, .{});
}

test "a server the system has no descriptor for waits longer between accepts, and serves once it has one" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const none: [10]Io.net.Server.AcceptError = @splat(error.ProcessFdQuotaExceeded);
            var short: Failing.L = .init(base, .{ .left = &none });
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, .of(hello), .{});
            defer r.server.deinit(base);
            const started = Io.Clock.awake.now(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(short.io()), &r.listener }) catch return error.SkipZigTest;
            defer r.halt();
            const got = try r.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
            // 5 ms doubled to 640 ms, then a second twice.
            const took = started.durationTo(Io.Clock.awake.now(base));
            try testing.expect(took.nanoseconds >= Io.Duration.fromMilliseconds(3_275).nanoseconds);
            try testing.expect(took.nanoseconds < Io.Duration.fromSeconds(5).nanoseconds);
        }
    }.inSim, .{});
}

/// Fails the accepts asked for with `left`, one after another, and then
/// accepts.
const Failing = struct {
    const L = @import("shakedown").Layer(struct { left: []const Io.net.Server.AcceptError }, .{ .netAccept = netAccept });

    fn netAccept(userdata: ?*anyopaque, server: Io.net.Socket.Handle, options: Io.net.Server.AcceptOptions) Io.net.Server.AcceptError!Io.net.Socket {
        const l = L.of(userdata);
        if (l.state.left.len != 0) {
            defer l.state.left = l.state.left[1..];
            return l.state.left[0];
        }
        return l.base.vtable.netAccept(l.base.userdata, server, options);
    }
};

test "a connection that fails as it is accepted leaves the server serving, and a listener that fails ends it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const one = [_]Io.net.Server.AcceptError{ error.ConnectionAborted, error.ProtocolFailure, error.BlockedByFirewall, error.Unexpected, error.Unexpected };
            var first: Failing.L = .init(base, .{ .left = &one });
            const r = try gpa.create(Running);
            defer gpa.destroy(r);
            r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer r.listener.deinit(base);
            r.port = r.listener.socket.address.getPort();
            r.server = .init(gpa, .of(hello), .{});
            defer r.server.deinit(base);
            var seamed: test_io.Seamed = .{};
            r.task = base.concurrent(Server.serve, .{ &r.server, seamed.over(first.io()), &r.listener }) catch return error.SkipZigTest;
            defer r.halt();
            const got = try r.raw(gpa, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "hello"));
            try expect.equal(@as(usize, 0), first.state.left.len);

            const listeners = [_]Io.net.Server.AcceptError{error.SocketNotListening};
            var gone: Failing.L = .init(base, .{ .left = &listeners });
            var server: Server = .init(gpa, .of(hello), .{});
            defer server.deinit(base);
            var over_gone: test_io.Seamed = .{};
            try expect.failure(error.AcceptFailed, server.serve(over_gone.over(gone.io()), &r.listener));
        }
    }.inSim, .{});
}

/// `curl` with `args` against the running server; its output, or null
/// without curl, which only a hosted runner must have. Never through a proxy
/// the environment names (`--noproxy '*'`): the server is on this machine, and
/// curl took `http_proxy` for its loopback requests too, so a run under a
/// proxy failed both curl tests (`curl: (7) Failed to connect to 127.0.0.1
/// port 9`, the gates' dead proxy).
fn curl(gpa: std.mem.Allocator, args: []const []const u8) !?[]u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ "curl", "-sS", "--max-time", "20", "--noproxy", "*" });
    try argv.appendSlice(gpa, args);
    const result = std.process.run(gpa, test_io.io(), .{ .argv = argv.items }) catch return null;
    defer gpa.free(result.stderr);
    if (result.term != .exited or result.term.exited != 0) {
        std.debug.print("curl failed: {s}\n", .{result.stderr});
        gpa.free(result.stdout);
        return error.CurlFailed;
    }
    return result.stdout;
}

test "curl speaks HTTP/2 to the server by prior knowledge, and HTTP/1.1 beside it" {
    // Interop with curl, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    // A curl built without HTTP/2, as Windows ships one, proves nothing here.
    const version = try curl(gpa, &.{"--version"}) orelse return error.SkipZigTest;
    defer gpa.free(version);
    if (std.mem.find(u8, version, "HTTP2") == null) return error.SkipZigTest;
    const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(echoVersion));
    defer running.stop();
    var url_buf: [64]u8 = undefined;
    const out = try curl(gpa, &.{ "--http2-prior-knowledge", "-d", "hello h2", running.url(&url_buf, "/x") }) orelse return error.SkipZigTest;
    defer gpa.free(out);
    try testing.expectEqualStrings("h2 POST /x hello h2", out);
    const many = try curl(gpa, &.{ "--http2-prior-knowledge", running.url(&url_buf, "/a"), running.url(&url_buf, "/b") }) orelse return error.SkipZigTest;
    defer gpa.free(many);
    try testing.expect(std.mem.find(u8, many, "h2 GET /") != null);
    const h1 = try curl(gpa, &.{running.url(&url_buf, "/plain")}) orelse return error.SkipZigTest;
    defer gpa.free(h1);
    try testing.expectEqualStrings("http1_1 GET /plain ", h1);
}

fn echoVersion(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    var buf: [256]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "{t} {s} {s} {s}", .{ request.version, request.method.name, request.path, body }));
}

fn h2Echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(16 << 20));
    defer testing.allocator.free(body);
    if (std.mem.eql(u8, request.path, "/echo")) return response.send(io, body);
    if (std.mem.eql(u8, request.path, "/trailers")) {
        const w = try response.writer(io);
        try w.writeAll(body);
        try response.trailer("X-Seen", request.headers.get("x-sent") orelse "none");
        return response.end(io);
    }
    var buf: [256]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "{t} {s} {s} {d}", .{ request.version, request.method.name, request.path, body.len }));
}

/// Collects the body, and answers with how many allocations that took and as
/// many bytes again as came.
fn collectCounted(io: Io, request: *Request, response: *Response) anyerror!void {
    var no_resize: @import("shakedown").alloc.NoResize = .init(testing.allocator);
    var counting: @import("shakedown").alloc.Counting = .init(no_resize.allocator());
    const gpa = counting.allocator();
    const body = try request.collect(gpa, io, .limited(1 << 20));
    defer gpa.free(body);
    var digits: [20]u8 = undefined;
    try response.header("X-Allocations", try std.mem.print(&digits, "{d}", .{counting.allocations}));
    try response.send(io, body);
}

test "a body of a declared length is collected in one allocation, by the server and by the client" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .alongside_http1 }, .of(collectCounted));
            defer running.stop();
            const sent = try testing.allocator.alloc(u8, 256 << 10);
            defer testing.allocator.free(sent);
            hexNoise(sent);
            var buf: [64]u8 = undefined;
            for ([_]bool{ false, true }) |h2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{h2});
                var client: Client = if (h2) h2Client(testing.allocator) else .init(testing.allocator, .{});
                defer client.deinit(io);
                var response = try client.send(io, .{ .method = .post, .url = running.url(&buf, "/"), .body = .{ .bytes = sent } });
                defer response.deinit(io);
                try testing.expectEqualStrings("1", response.headers.get("x-allocations").?);
                var no_resize: @import("shakedown").alloc.NoResize = .init(testing.allocator);
                var counting: @import("shakedown").alloc.Counting = .init(no_resize.allocator());
                const gpa = counting.allocator();
                const back = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(back);
                try testing.expect(std.mem.eql(u8, sent, back));
                try expect.equal(@as(u64, 1), counting.allocations);
            }
        }
    }.inSim, .{});
}

fn h2Client(gpa: std.mem.Allocator) Client {
    return .init(gpa, .{ .http2 = .prior_knowledge });
}

test "the client speaks HTTP/2 by prior knowledge, its requests over one connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..5) |_| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/x?q=1") });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try expect.equal(.h2, response.version);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("h2 GET /x 0", body);
            }
            {
                var response = try client.send(io, .{ .url = running.url(&buf, "/post"), .method = .post, .body = .{ .bytes = "twelve bytes" } });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("h2 POST /post 12", body);
            }
            {
                var response = try client.send(io, .{ .url = running.url(&buf, "/head"), .method = .head });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try expect.equal(0, body.len);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
            try expect.equal(@as(u64, 7), running.server.stats(io).requests);
        }
    }.inSim, .{});
}

/// Sets a part of one answer, then sends another in its place.
fn instead(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("X-Dropped", "yes");
    response.reset(io);
    response.status = .bad_gateway;
    try response.send(io, "instead");
}

test "an answer sent in another's place goes on the request's HTTP/2 stream" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(instead));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                defer response.deinit(io);
                try expect.equal(std.http.Status.bad_gateway, response.status);
                try testing.expect(response.headers.get("x-dropped") == null);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings("instead", body);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a request in HTTP/1.1 asks to upgrade, and the connection goes on in HTTP/2, as curl's does" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .upgrade });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            // A request with a body is answered in HTTP/1.1, as Apache's and
            // nghttpx's answer it.
            {
                var response = try client.send(io, .{ .url = running.url(&buf, "/post"), .method = .post, .body = .{ .bytes = "twelve bytes" } });
                defer response.deinit(io);
                try expect.equal(.http1_1, response.version);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("http1_1 POST /post 12", body);
            }
            // The next, on the connection kept, switches it: its response comes on
            // stream 1, and every request after it goes on the HTTP/2 connection.
            for ([_][]const u8{ "/x?q=1", "/y" }, [_][]const u8{ "h2 GET /x 0", "h2 GET /y 0" }) |path, want| {
                var response = try client.send(io, .{ .url = running.url(&buf, path) });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try expect.equal(.h2, response.version);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings(want, body);
            }
            {
                var response = try client.send(io, .{ .url = running.url(&buf, "/echo"), .method = .post, .body = .{ .bytes = "over h2" } });
                defer response.deinit(io);
                try expect.equal(.h2, response.version);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("over h2", body);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
            try expect.equal(@as(u64, 4), running.server.stats(io).requests);

            // A `HEAD` that switches a connection has no body on stream 1.
            var other: Client = .init(gpa, .{ .http2 = .upgrade });
            defer other.deinit(io);
            var head = try other.send(io, .{ .url = running.url(&buf, "/head"), .method = .head });
            defer head.deinit(io);
            try expect.equal(.h2, head.version);
            const none = try head.collect(gpa, io, .limited(1 << 20));
            defer gpa.free(none);
            try expect.equal(0, none.len);
        }
    }.inSim, .{});
}

test "a server that does not switch is spoken to in HTTP/1.1, asked again on every request" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(h2Echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .upgrade });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/x") });
                defer response.deinit(io);
                try expect.equal(.http1_1, response.version);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try testing.expectEqualStrings("http1_1 GET /x 0", body);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "curl asks the server to upgrade, and is answered in HTTP/2" {
    // Interop with curl, a process on the system's sockets: in the conformance suite.
    const gpa = testing.allocator;
    const version = try curl(gpa, &.{"--version"}) orelse return error.SkipZigTest;
    defer gpa.free(version);
    if (std.mem.find(u8, version, "HTTP2") == null) return error.SkipZigTest;
    const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(echoVersion));
    defer running.stop();
    var url_buf: [64]u8 = undefined;
    const out = try curl(gpa, &.{ "--http2", "-w", "|%{http_version}", running.url(&url_buf, "/x") }) orelse return error.SkipZigTest;
    defer gpa.free(out);
    try testing.expectEqualStrings("h2 GET /x |2", out);
    // curl asks with a body too; the server answers that in HTTP/1.1.
    const posted = try curl(gpa, &.{ "--http2", "-d", "hello", "-w", "|%{http_version}", running.url(&url_buf, "/x") }) orelse return error.SkipZigTest;
    defer gpa.free(posted);
    try testing.expectEqualStrings("http1_1 POST /x hello|1.1", posted);
}

test "bodies past every window go both ways over HTTP/2, and trailers come after" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const big = try gpa.alloc(u8, 3 << 20);
            defer gpa.free(big);
            for (big, 0..) |*b, i| b.* = @truncate(i *% 7);
            {
                var response = try client.send(io, .{ .url = running.url(&buf, "/echo"), .method = .post, .body = .{ .bytes = big } });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(16 << 20));
                defer gpa.free(body);
                try expect.equalSlices(u8, big, body);
            }
            {
                var source: Io.Reader = .fixed(big[0 .. 1 << 20]);
                var response = try client.send(io, .{ .url = running.url(&buf, "/trailers"), .method = .put, .headers = &.{.{ .name = "X-Sent", .value = "yes" }}, .body = .{ .reader = .{ .reader = &source, .length = null } } });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(16 << 20));
                defer gpa.free(body);
                try expect.equalSlices(u8, big[0 .. 1 << 20], body);
                try testing.expectEqualStrings("yes", response.trailers().?.get("x-seen").?);
            }
            // One that fits the response's buffer, and one with nothing in it.
            for ([_][]const u8{ "brief", "" }) |brief| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/trailers"), .method = .put, .body = .{ .bytes = brief } });
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                try testing.expectEqualStrings(brief, body);
                try testing.expectEqualStrings("none", response.trailers().?.get("x-seen").?);
            }
            {
                var out = try client.begin(io, .{ .url = running.url(&buf, "/echo"), .method = .post, .body = .{ .streamed = .{ .length = 5000 } }, .expect_continue = true });
                defer out.deinit(io);
                try out.writer().splatByteAll('z', 5000);
                var response = try out.finish(io);
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(body);
                try expect.equal(5000, body.len);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

fn cookies(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.send(io, request.headers.get("cookie") orelse "none");
}

test "a request's cookies split over HTTP/2 fields reach the handler as one Cookie" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(cookies));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = running.url(&buf, "/"), .headers = &.{ .{ .name = "Cookie", .value = "a=1" }, .{ .name = "Cookie", .value = "session=x" } } });
            defer response.deinit(io);
            const body = try response.collect(gpa, io, .limited(1 << 10));
            defer gpa.free(body);
            try testing.expectEqualStrings("a=1; session=x", body);
        }
    }.inSim, .{});
}

/// Set two cookies, and say whether one that would add a field was refused.
fn signsIn(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.setCookie(.{ .name = "__Host-id", .value = "31d4", .max_age = .literal("1h") });
    try response.setCookie(.{ .name = "lang", .value = "en", .secure = false, .http_only = false });
    response.setCookie(.{ .name = "x", .value = "1\r\nX-Added: yes" }) catch |err| switch (err) {
        error.InvalidHeader => return response.send(io, "refused"),
        else => |e| return e,
    };
    return response.send(io, "taken");
}

test "cookies a handler sets go out as a field each, and one that would add a field is refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(signsIn));
            defer running.stop();
            const answer = try running.raw(gpa, "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            defer gpa.free(answer);
            try testing.expect(std.mem.find(u8, answer, "\r\nSet-Cookie: __Host-id=31d4; Max-Age=3600; Path=/; Secure; HttpOnly; SameSite=Lax\r\n") != null);
            try testing.expect(std.mem.find(u8, answer, "\r\nSet-Cookie: lang=en; Path=/; SameSite=Lax\r\n") != null);
            try testing.expect(std.mem.find(u8, answer, "X-Added") == null);
            try testing.expect(std.mem.endsWith(u8, answer, "\r\n\r\nrefused"));
        }
    }.inSim, .{});
}

/// What `leaving` and its client leave unread at once: a quarter of a stream's
/// window on the server, and all of one on the client.
const left_up = 256 << 10;
const left_down = 1 << 20;

/// Echo `/echo`, answer `/down` with `left_down` bytes, and any other after
/// a second, its data come by then and unread.
fn leaving(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/echo")) return h2Echo(io, request, response);
    if (std.mem.eql(u8, request.path, "/down")) {
        const w = try response.writer(io);
        const chunk: [16 << 10]u8 = @splat('d');
        for (0..left_down / chunk.len) |_| try w.writeAll(&chunk);
        return response.end(io);
    }
    try io.sleep(.fromSeconds(1), .awake);
    return response.send(io, "left");
}

test "data an HTTP/2 stream's reader leaves unread takes nothing from the streams after it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(leaving));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .timeouts = .{ .activity = .fromSeconds(30) } });
            defer client.deinit(io);
            var up_buf: [64]u8 = undefined;
            var down_buf: [64]u8 = undefined;
            var echo_buf: [64]u8 = undefined;
            const up = running.url(&up_buf, "/up");
            const down = running.url(&down_buf, "/down");
            const body = try gpa.alloc(u8, left_down);
            defer gpa.free(body);
            @memset(body, 'u');
            // More than the connection's window both ways, 16 MiB.
            for (0..(16 << 20) / left_up + 2) |_| {
                var response = try client.send(io, .{ .url = up, .method = .post, .body = .{ .bytes = body[0..left_up] } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
            }
            for (0..(16 << 20) / left_down + 2) |_| {
                var unread = try client.send(io, .{ .url = down });
                defer unread.deinit(io);
                // Its answer comes a second later, behind the other's data.
                var after = try client.send(io, .{ .url = up });
                defer after.deinit(io);
                try expect.equal(std.http.Status.ok, after.status);
            }
            var response = try client.send(io, .{ .url = running.url(&echo_buf, "/echo"), .method = .post, .body = .{ .bytes = body } });
            defer response.deinit(io);
            const echoed = try response.collect(gpa, io, .limited(left_down));
            defer gpa.free(echoed);
            try expect.equalSlices(u8, body, echoed);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Answers with the request's body, written on as it is read.
fn pour(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/small")) return response.send(io, "small");
    const w = try response.writer(io);
    _ = try request.reader(io).streamRemaining(w);
    return response.end(io);
}

test "a handler pours an HTTP/2 request's body into its own response" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(pour));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try gpa.alloc(u8, 64 << 10);
            defer gpa.free(body);
            for (body, 0..) |*b, i| b.* = @truncate(i *% 31);
            var response = try client.send(io, .{ .url = running.url(&buf, "/pour"), .method = .post, .body = .{ .bytes = body } });
            defer response.deinit(io);
            const back = try response.collect(gpa, io, .limited(1 << 20));
            defer gpa.free(back);
            try expect.equalSlices(u8, body, back);
        }
    }.inSim, .{});
}

/// A writer that has another request of the same client answered before it
/// takes what it is given.
const Asking = struct {
    client: *Client,
    url: []const u8,
    asked: u32 = 0,
    took: usize = 0,
    interface: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const a: *Asking = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on an Asking's interface
        const io = test_io.io();
        var response = a.client.send(io, .{ .url = a.url }) catch return error.WriteFailed;
        defer response.deinit(io);
        a.asked += 1;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += splat * data[data.len - 1].len;
        a.took += n;
        return n;
    }
};

test "a writer that takes an HTTP/2 response's body may use the connection meanwhile" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(pour));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var small_buf: [64]u8 = undefined;
            const body: [20_000]u8 = @splat('p');
            var response = try client.send(io, .{ .url = running.url(&buf, "/pour"), .method = .post, .body = .{ .bytes = &body } });
            defer response.deinit(io);
            var taker: Asking = .{ .client = &client, .url = running.url(&small_buf, "/small") };
            try expect.equal(body.len, try response.reader(io).streamRemaining(&taker.interface));
            try expect.equal(body.len, taker.took);
            try testing.expect(taker.asked != 0);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "requests at once share one HTTP/2 connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = running.url(&buf, "/echo");
            // The first opens the connection the rest share.
            {
                var response = try client.send(io, .{ .url = url });
                response.deinit(io);
            }
            const One = struct {
                fn run(c: *Client, u: []const u8, n: usize, ok: *std.atomic.Value(u32)) Io.Cancelable!void {
                    const tio = test_io.io();
                    var payload: [20000]u8 = undefined;
                    @memset(&payload, @truncate(n));
                    var response = c.send(tio, .{ .url = u, .method = .post, .body = .{ .bytes = &payload } }) catch return;
                    defer response.deinit(tio);
                    const body = response.collect(testing.allocator, tio, .limited(1 << 20)) catch return;
                    defer testing.allocator.free(body);
                    if (std.mem.eql(u8, body, &payload)) _ = ok.fetchAdd(1, .monotonic);
                }
            };
            var ok: std.atomic.Value(u32) = .init(0);
            var group: Io.Group = .init;
            for (0..16) |i| group.concurrent(io, One.run, .{ &client, url, i, &ok }) catch return error.SkipZigTest;
            try group.await(io);
            try expect.equal(@as(u32, 16), ok.load(.monotonic));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "first requests at once to an HTTP/2 server open one connection between them" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = running.url(&buf, "/echo");
            const One = struct {
                fn run(c: *Client, u: []const u8, ok: *std.atomic.Value(u32)) void {
                    var response = c.send(test_io.io(), .{ .url = u }) catch return;
                    response.deinit(test_io.io());
                    _ = ok.fetchAdd(1, .monotonic);
                }
            };
            var ok: std.atomic.Value(u32) = .init(0);
            var group: Io.Group = .init;
            defer group.cancel(io);
            for (0..16) |_| group.concurrent(io, One.run, .{ &client, url, &ok }) catch return error.SkipZigTest;
            try group.await(io);
            try expect.equal(@as(u32, 16), ok.load(.monotonic));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "an HTTP/2 connection no one asks for again is closed once it is past its time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const once = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer once.stop();
            const often = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer often.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .pool = .{ .idle_timeout = .fromSeconds(2) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var often_buf: [64]u8 = undefined;
            {
                var response = try client.send(io, .{ .url = once.url(&buf, "/") });
                response.deinit(io);
            }
            for (0..4) |_| {
                var response = try client.send(io, .{ .url = often.url(&often_buf, "/") });
                response.deinit(io);
                try io.sleep(.fromSeconds(1), .awake);
            }
            var held = client.shared.pool.state.acquireUncancelable(io);
            defer held.deinit(io);
            try expect.equal(@as(usize, 1), held.value().multiplexed.items.len);
            try expect.equal(often.port, held.value().multiplexed.items[0].h.route.port);
        }
    }.inSim, .{});
}

test "a client keeps no more unused HTTP/2 connections than its pool may, the longest unused closed first" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var servers: [3]*Running = undefined;
            var started: usize = 0;
            defer for (servers[0..started]) |s| s.stop();
            for (&servers) |*s| {
                s.* = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
                started += 1;
            }
            for ([_]u16{ 0, 2 }) |most| {
                errdefer std.debug.print("{d} at most\n", .{most});
                var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .pool = .{ .max_idle = most, .idle_timeout = null } });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                // The first is used again, so the second is unused longest.
                for ([_]usize{ 0, 1, 0, 2 }) |i| {
                    var response = try client.send(io, .{ .url = servers[i].url(&buf, "/") });
                    response.deinit(io);
                }
                var held = client.shared.pool.state.acquireUncancelable(io);
                defer held.deinit(io);
                const kept = held.value().multiplexed.items;
                try expect.equal(@as(usize, most), kept.len);
                for (kept) |m| try testing.expect(m.h.route.port != servers[1].port);
            }
        }
    }.inSim, .{});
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

test "an HTTP/2 upload goes in as few writes as the windows and its source allow" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var writes: Writes = .init(test_io.io(), .init(0));
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(writes.io());
            var client = h2Client(gpa);
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = running.url(&buf, "/count");
            const big = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(big);
            @memset(big, 'u');
            // The first opens the connection.
            for ([_]enum { none, bytes, reader, writer }{ .none, .bytes, .reader, .writer }) |how| {
                writes.state.store(0, .monotonic);
                var source: Io.Reader = .fixed(big);
                var response = switch (how) {
                    .none => try client.send(io, .{ .url = url }),
                    .bytes => try client.send(io, .{ .url = url, .method = .post, .body = .{ .bytes = big } }),
                    .reader => try client.send(io, .{ .url = url, .method = .post, .body = .{ .reader = .{ .reader = &source, .length = big.len } } }),
                    .writer => streamed: {
                        var out = try client.begin(io, .{ .url = url, .method = .post, .body = .{ .streamed = .{ .length = big.len } } });
                        defer out.deinit(io);
                        for (0..big.len >> 10) |_| try out.writer().writeAll(big[0 .. 1 << 10]);
                        break :streamed try out.finish(io);
                    },
                };
                defer response.deinit(io);
                const body = try response.collect(gpa, io, .limited(1 << 10));
                defer gpa.free(body);
                const n = writes.state.load(.monotonic);
                errdefer std.debug.print("{t}: {d} writes\n", .{ how, n });
                switch (how) {
                    .none => {},
                    .bytes => {
                        try testing.expectEqualStrings("h2 POST /count 1048576", body);
                        // 64 KiB a write, with room for the windows' edges.
                        try testing.expect(n <= 40);
                    },
                    // A frame of 16 KiB a write, its head and end beside it.
                    .reader, .writer => try testing.expect(n <= 72),
                }
            }
        }
    }.inSim, .{});
}

/// Reads the request's body into its own stack, and answers with a few bytes.
fn sip(io: Io, request: *Request, response: *Response) anyerror!void {
    var body: [64]u8 = undefined;
    _ = try request.reader(io).readSliceShort(&body);
    try response.send(io, "a small answer");
}

test "a small exchange on a warm HTTP/2 connection allocates nothing, at the client or the server" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Counting = @import("shakedown").alloc.Counting;
            var at_server: Counting = .init(testing.allocator);
            var at_client: Counting = .init(testing.allocator);
            const running = try Running.start(at_server.allocator(), .{ .h2c = .alongside_http1 }, .of(sip));
            defer running.stop();
            var client = h2Client(at_client.allocator());
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = running.url(&buf, "/");
            for (0..40) |i| {
                if (i == 20) for ([_]*Counting{ &at_server, &at_client }) |c| {
                    c.* = .{ .child = c.child, .live_bytes = c.live_bytes };
                };
                var response = try client.send(io, if (i % 2 == 0) .{ .url = url } else .{ .url = url, .method = .post, .body = .{ .bytes = "twelve bytes" } });
                defer response.deinit(io);
                var body: [64]u8 = undefined;
                const n = try response.reader(io).readSliceShort(&body);
                try testing.expectEqualStrings("a small answer", body[0..n]);
            }
            for ([_]*const Counting{ &at_server, &at_client }) |c| {
                try expect.equal(@as(u64, 0), c.allocations);
                try expect.equal(@as(u64, 0), c.frees);
            }
        }
    }.inSim, .{});
}

/// Counts the tasks an `Io` is asked to wake.
const Wakes = @import("shakedown").Layer(std.atomic.Value(u32), .{
    .futexWake = struct {
        fn futexWake(userdata: ?*anyopaque, ptr: *const u32, max_waiters: u32) void {
            const layer = Wakes.of(userdata);
            _ = layer.state.fetchAdd(1, .monotonic);
            layer.base.vtable.futexWake(layer.base.userdata, ptr, max_waiters);
        }
    }.futexWake,
});

/// Answers as many milliseconds later as the path says.
fn later(io: Io, request: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromMilliseconds(try std.fmt.parseInt(i64, request.path[1..], 10)), .awake);
    try response.send(io, "in its turn");
}

test "an HTTP/2 answer wakes the request it is for, and not every other on the connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(later));
            defer running.stop();
            var wakes: Wakes = .init(test_io.io(), .init(0));
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(wakes.io());
            var client = h2Client(gpa);
            defer client.deinit(io);
            const One = struct {
                fn run(tio: Io, c: *Client, r: *const Running, n: usize, ok: *std.atomic.Value(u32)) Io.Cancelable!void {
                    var path: [16]u8 = undefined;
                    var buf: [64]u8 = undefined;
                    const url = r.url(&buf, std.mem.print(&path, "/{d}", .{1000 + 10 * n}) catch return);
                    var response = c.send(tio, .{ .url = url }) catch return;
                    defer response.deinit(tio);
                    var body: [32]u8 = undefined;
                    const len = response.reader(tio).readSliceShort(&body) catch return;
                    if (std.mem.eql(u8, body[0..len], "in its turn")) _ = ok.fetchAdd(1, .monotonic);
                }
            };
            var ok: std.atomic.Value(u32) = .init(0);
            // The first opens the connection the rest share.
            try One.run(io, &client, running, 0, &ok);
            wakes.state.store(0, .monotonic);
            const at_once = 64;
            var group: Io.Group = .init;
            for (0..at_once) |n| group.concurrent(io, One.run, .{ io, &client, running, n, &ok }) catch return error.SkipZigTest;
            try group.await(io);
            try expect.equal(@as(u32, at_once + 1), ok.load(.monotonic));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
            // One for its answer and one to hand on the reading, with room for
            // the locks' own; it was one per request still waiting, per frame.
            try testing.expect(wakes.state.load(.monotonic) <= 8 * at_once);
        }
    }.inSim, .{});
}

test "requests waiting for a full route go on its HTTP/2 connection as it has room for them" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(slow));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .pool = .{ .max_per_route = 1 } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = running.url(&buf, "/");
            const One = struct {
                fn run(c: *Client, u: []const u8, ok: *std.atomic.Value(u32)) Io.Cancelable!void {
                    const tio = test_io.io();
                    var response = c.send(tio, .{ .url = u, .timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } } }) catch return;
                    defer response.deinit(tio);
                    const body = response.collect(testing.allocator, tio, .limited(1 << 10)) catch return;
                    defer testing.allocator.free(body);
                    if (std.mem.eql(u8, body, "late but whole")) _ = ok.fetchAdd(1, .monotonic);
                }
            };
            // The first of a few opens the connection the others wait for; then
            // there are more at once than the 100 streams the server allows, and
            // the rest wait for one to end.
            for ([_]u32{ 4, 110 }) |n| {
                var ok: std.atomic.Value(u32) = .init(0);
                var group: Io.Group = .init;
                defer group.cancel(io);
                for (0..n) |_| group.concurrent(io, One.run, .{ &client, url, &ok }) catch return error.SkipZigTest;
                try group.await(io);
                try expect.equal(n, ok.load(.monotonic));
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "an HTTP/2 connection idle past the pool's idle timeout is closed, and the next request opens another" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, .of(h2Echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .pool = .{ .idle_timeout = .fromMilliseconds(50) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..2) |round| {
                var response = try client.send(io, .{ .url = running.url(&buf, "/") });
                response.deinit(io);
                if (round == 0) try io.sleep(.fromMilliseconds(120), .awake);
            }
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

const dns = @import("uplink.wire").dns;
const Doh = @import("../client/Doh.zig");
const Dns = @import("../net/Dns.zig");

test "a query goes as an HTTP POST and its answer comes back with the query's id" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const media_type = "application/dns-message";
            const Answer = struct {
                /// One A record for any question, its owner the question's name.
                fn handle(hio: Io, request: *Request, response: *Response) anyerror!void {
                    if (!request.method.eql(.post) or !std.mem.eql(u8, request.headers.get("content-type") orelse "", media_type)) {
                        response.status = .bad_request;
                        return response.send(hio, "");
                    }
                    const query = try request.collect(testing.allocator, hio, .limited(512));
                    defer testing.allocator.free(query);
                    const m = try dns.Message.parse(query);
                    // A cacheable query: id 0.
                    if (m.id != 0) return error.IdNotZero;
                    var out: [512]u8 = undefined;
                    @memcpy(out[0..m.answers_at], query[0..m.answers_at]);
                    std.mem.writeInt(u16, out[2..4], 0x8180, .big);
                    std.mem.writeInt(u16, out[6..8], 1, .big);
                    std.mem.writeInt(u16, out[10..12], 0, .big);
                    const record = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6\x33\x64\x07";
                    @memcpy(out[m.answers_at..][0..record.len], record);
                    try response.header("Content-Type", media_type);
                    try response.send(hio, out[0 .. m.answers_at + record.len]);
                }
            };
            var server: Server = .init(testing.allocator, .of(Answer.handle), .{});
            defer server.deinit(io);
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var serving = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
            defer {
                server.shutdown(io);
                // serve ends with the shutdown; its result is not what the test checks
                serving.await(io) catch {};
            }
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            var doh: Doh = .{ .client = &client, .url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/dns-query", .{listener.socket.address.getPort()}) };
            var d: Dns = .{ .transport = doh.transport() };
            var out: [4]Io.net.IpAddress = undefined;
            const got = try d.resolver().lookup(io, "doh.test", 443, .ip4, &out, .none);
            try expect.equal(1, got.len);
            try expect.equalSlices(u8, &.{ 198, 51, 100, 7 }, &got[0].ip4.bytes);

            // A client with no memory for the request says so, and the lookup
            // that this side's resources ran out: no server failed.
            var none: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
            var starved: Client = .init(none.allocator(), .{});
            defer starved.deinit(io);
            doh.client = &starved;
            var query_buf: [512]u8 = undefined;
            var answer: [dns.max_message]u8 = undefined;
            const query = try dns.writeQuery(&query_buf, 7, "doh.test", .a);
            try expect.failure(error.OutOfMemory, doh.transport().exchange(io, query, &answer));
            try expect.failure(error.OutOfMemory, d.https(testing.allocator, io, "doh.test"));
            for ([_]?Io.net.IpAddress.Family{ .ip4, null }) |family| {
                try expect.failure(error.SystemResources, d.resolver().lookup(io, "doh.test", 443, family, &out, .none));
            }
        }
    }.inSim, .{});
}

test "over TLS both ends agree HTTP/2 by ALPN, and requests at once share its connection" {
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
            var servers_builder: cloak.Trust = .init(gpa);
            defer servers_builder.deinit();
            try servers_builder.addPem(cert, .{});
            var servers = try servers_builder.freeze();
            defer servers.deinit();
            const credentials = [_]cloak.tls.Credential{.{ .identity = identity }};
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &credentials } } }, .of(h2Echo));
            defer running.stop();
            var client: Client = .init(gpa, .{ .tls = .{ .trust = servers } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "https://127.0.0.1:{d}/echo", .{running.port});
            {
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                try expect.equal(.h2, response.version);
            }
            // Streams read and write the one session at once, with bodies past
            // every window both ways.
            const One = struct {
                fn run(c: *Client, u: []const u8, n: usize, ok: *std.atomic.Value(u32)) Io.Cancelable!void {
                    const tio = test_io.io();
                    const payload = testing.allocator.alloc(u8, 300 << 10) catch return;
                    defer testing.allocator.free(payload);
                    for (payload, 0..) |*b, i| b.* = @truncate(i *% (n + 3));
                    var response = c.send(tio, .{ .url = u, .method = .post, .body = .{ .bytes = payload } }) catch return;
                    defer response.deinit(tio);
                    const body = response.collect(testing.allocator, tio, .limited(1 << 20)) catch return;
                    defer testing.allocator.free(body);
                    if (response.version == .h2 and std.mem.eql(u8, body, payload)) _ = ok.fetchAdd(1, .monotonic);
                }
            };
            var ok: std.atomic.Value(u32) = .init(0);
            var group: Io.Group = .init;
            for (0..8) |i| group.concurrent(io, One.run, .{ &client, url, i, &ok }) catch return error.SkipZigTest;
            try group.await(io);
            try expect.equal(@as(u32, 8), ok.load(.monotonic));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// A response far larger than any socket buffer, and a request that only
/// says it came.
fn floodOrNote(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/flood")) {
        const w = try response.writer(io);
        const chunk: [16 << 10]u8 = @splat('x');
        for (0..4096) |_| try w.writeAll(&chunk);
        return response.end(io);
    }
    Noted.arrived.store(true, .release);
    return response.send(io, "noted");
}

const Noted = struct {
    var arrived: std.atomic.Value(bool) = .init(false);
};

test "the server reads a client's frames while its writes wait on that client, which reads nothing" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const wire = @import("uplink.wire");
            const h2 = wire.h2;
            Noted.arrived.store(false, .release);
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(floodOrNote));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);

            // A client with every window open as wide as it goes, which never reads.
            var streams: [8]h2.Connection.Stream = @splat(.{});
            var block: [1024]u8 = undefined;
            var field_bytes: [1024]u8 = undefined;
            var fields: [16]wire.hpack.Field = undefined;
            var db: [wire.hpack.Table.bytesFor(4096)]u8 = undefined;
            var de: [wire.hpack.Table.entriesFor(4096)]wire.hpack.Table.Entry = undefined;
            var eb: [wire.hpack.Table.bytesFor(4096)]u8 = undefined;
            var ee: [wire.hpack.Table.entriesFor(4096)]wire.hpack.Table.Entry = undefined;
            var proto: h2.Connection = .init(.client, .{ .enable_push = false, .initial_window_size = std.math.maxInt(u31) }, .{ .connection_window = h2.Connection.Limits.max_window }, .{
                .streams = &streams,
                .block = &block,
                .field_bytes = &field_bytes,
                .fields = &fields,
                .decoder_bytes = &db,
                .decoder_entries = &de,
                .encoder_bytes = &eb,
                .encoder_entries = &ee,
            });
            var wbuf: [4096]u8 = undefined;
            var sw = stream.writer(io, &wbuf);
            var scratch: [1024]u8 = undefined;
            try proto.start(&sw.interface);
            const flood = [_]wire.hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "127.0.0.1" }, .{ .name = ":path", .value = "/flood" } };
            try proto.writeHeaders(&sw.interface, try proto.open(), &flood, true, &scratch);
            try sw.interface.flush();
            // The response fills the buffers between the two ends long before it
            // ends: the server's writes wait from here on.
            try io.sleep(.fromMilliseconds(300), .awake);
            const note = [_]wire.hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "127.0.0.1" }, .{ .name = ":path", .value = "/note" } };
            try proto.writeHeaders(&sw.interface, try proto.open(), &note, true, &scratch);
            try sw.interface.flush();
            // The second request is read and answered by its handler all the same.
            var waited: u32 = 0;
            while (!Noted.arrived.load(.acquire) and waited < 1000) : (waited += 1) try io.sleep(.fromMilliseconds(10), .awake);
            try testing.expect(Noted.arrived.load(.acquire));
        }
    }.inSim, .{});
}

const zone = @import("../testing/zone.zig");
const Observer = @import("../transport/Observer.zig");

/// A server certificate for 127.0.0.1 and localhost, and the trust a client
/// checks it against.
const ServerTls = struct {
    pki: *openssl.Pki,
    cert: []u8,
    key_pem: []u8,
    key: cloak.PrivateKey,
    identity: cloak.Identity,
    builder: cloak.Trust,
    servers: cloak.Trust.Snapshot,
    credentials: [1]cloak.tls.Credential,

    /// Its PKI made by the system's openssl, read from the system's disk:
    /// the test's fixture, not what it tests.
    fn make(gpa: std.mem.Allocator) !*ServerTls {
        const t = try gpa.create(ServerTls);
        errdefer gpa.destroy(t);
        t.pki = try openssl.Pki.make(gpa, std.testing.io);
        errdefer t.pki.destroy();
        t.cert = try t.pki.read(std.testing.io, "server-ec.pem");
        errdefer gpa.free(t.cert);
        t.key_pem = try t.pki.read(std.testing.io, "server-ec.key");
        errdefer gpa.free(t.key_pem);
        t.key = try cloak.PrivateKey.parse(gpa, t.key_pem, .{});
        errdefer t.key.deinit();
        t.identity = try cloak.Identity.initPem(gpa, t.cert, t.key, .{});
        errdefer t.identity.deinit();
        t.builder = .init(gpa);
        errdefer t.builder.deinit();
        try t.builder.addPem(t.cert, .{});
        t.servers = try t.builder.freeze();
        t.credentials = .{.{ .identity = t.identity }};
        return t;
    }

    fn destroy(t: *ServerTls, gpa: std.mem.Allocator) void {
        t.servers.deinit();
        t.builder.deinit();
        t.identity.deinit();
        t.key.deinit();
        gpa.free(t.key_pem);
        gpa.free(t.cert);
        t.pki.destroy();
        gpa.destroy(t);
    }
};

/// Counts the reads of a socket under way at once, and fails one write when
/// asked to.
const OneReader = struct {
    reading: std.atomic.Value(u32) = .init(0),
    most: std.atomic.Value(u32) = .init(0),
    fail_write: std.atomic.Value(bool) = .init(false),

    const L = @import("shakedown").Layer(OneReader, .{ .operate = operate, .batchAwaitConcurrent = batchAwaitConcurrent });

    fn begun(o: *OneReader) void {
        _ = o.most.fetchMax(o.reading.fetchAdd(1, .acq_rel) + 1, .acq_rel);
    }

    fn over(o: *OneReader) void {
        _ = o.reading.fetchSub(1, .acq_rel);
    }

    fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const l = L.of(userdata);
        if (op == .net_write and l.state.fail_write.swap(false, .acq_rel)) return .{ .net_write = error.ConnectionResetByPeer };
        if (op == .net_read) l.state.begun();
        defer if (op == .net_read) l.state.over();
        return l.base.vtable.operate(l.base.userdata, op);
    }

    fn batchAwaitConcurrent(userdata: ?*anyopaque, b: *Io.Batch, timeout: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
        const l = L.of(userdata);
        // One operation with a time to end by, as `operateTimeout` asks.
        const reads = b.storage.len == 1 and b.submitted.head != .none and b.storage[0].submission.operation == .net_read;
        if (reads) l.state.begun();
        defer if (reads) l.state.over();
        return l.base.vtable.batchAwaitConcurrent(l.base.userdata, b, timeout);
    }
};

const Held = struct {
    var let_go: std.atomic.Value(bool) = .init(false);
};

/// Answer `/held` once `Held.let_go` says so, or after ten seconds, and
/// anything else at once.
fn heldBack(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/held")) {
        var waited: u32 = 0;
        while (!Held.let_go.load(.acquire) and waited < 1000) : (waited += 1) try io.sleep(.fromMilliseconds(10), .awake);
    }
    response.status = .no_content;
    return response.send(io, "");
}

fn statusOf(client: *Client, io: Io, method: @import("uplink.wire").Method, url: []const u8) Client.SendError!std.http.Status {
    var response = try client.send(io, .{ .method = method, .url = url });
    defer response.deinit(io);
    return response.status;
}

test "a write that fails on a shared HTTP/2 connection leaves reading it to the task that reads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            Held.let_go.store(false, .release);
            // A server that asks for a certificate may refuse the client
            // after its handshake: why a write failed is then looked for in
            // what it sent.
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &t.credentials }, .client_certificate = .optional, .client_trust = t.servers } }, .of(heldBack));
            defer running.stop();
            var counted: OneReader.L = .init(base, .{});
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(counted.io());
            var client: Client = .init(gpa, .{ .tls = .{ .trust = t.servers }, .retries = .none });
            defer client.deinit(io);
            var held_buf: [64]u8 = undefined;
            const held_url = try std.mem.print(&held_buf, "https://127.0.0.1:{d}/held", .{running.port});
            var other_buf: [64]u8 = undefined;
            const other_url = try std.mem.print(&other_buf, "https://127.0.0.1:{d}/other", .{running.port});

            var waiting = io.concurrent(statusOf, .{ &client, io, .get, held_url }) catch return error.SkipZigTest;
            // Only so a test that failed ends; after `await` it does nothing.
            defer if (waiting.cancel(io)) |_| {} else |_| {};
            // The first request has gone, and its task reads for its answer.
            try base.sleep(.fromMilliseconds(500), .awake);
            counted.state.fail_write.store(true, .release);
            // On Windows a reset may be how a refusal of the client's certificate
            // shows, and is told as one where the server asked for it.
            const told = if (@import("builtin").target.os.tag == .windows) error.ClientCertificateRejected else error.ConnectionFailed;
            try expect.failure(told, statusOf(&client, io, .post, other_url));
            try expect.equal(@as(u32, 1), counted.state.most.load(.acquire));
            // It reads on, and what the server sends it is its own.
            Held.let_go.store(true, .release);
            try expect.equal(std.http.Status.no_content, try waiting.await(io));
            try expect.equal(@as(u32, 1), counted.state.most.load(.acquire));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Counts the client's TLS handshakes with the target, resumed and with ECH.
const Handshakes = struct {
    full: std.atomic.Value(u32) = .init(0),
    resumed: std.atomic.Value(u32) = .init(0),
    ech: std.atomic.Value(u32) = .init(0),
    observing: Observer = .{ .eventFn = on },

    fn observer(h: *Handshakes) *Observer {
        return &h.observing;
    }

    fn on(o: *Observer, event: Observer.Event) void {
        const h: *Handshakes = @alignCast(@fieldParentPtr("observing", o));
        switch (event) {
            .tls => |t| {
                _ = (if (t.resumed) &h.resumed else &h.full).fetchAdd(1, .monotonic);
                if (t.ech) _ = h.ech.fetchAdd(1, .monotonic);
            },
            else => {},
        }
    }
};

/// `n` requests to `url`, each on a connection of its own.
fn fetchEach(gpa: std.mem.Allocator, client: *Client, url: []const u8, n: usize) !void {
    const io = test_io.io();
    for (0..n) |_| {
        var diagnostics: Diagnostics = .{};
        var response = client.send(io, .{ .url = url, .diagnostics = &diagnostics }) catch |err| {
            std.debug.print("{t}: tls error {?t}, alert {?t}, stage {t}\n", .{ err, diagnostics.tls_error, diagnostics.tls_alert, diagnostics.stage });
            return err;
        };
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(1 << 20));
        defer gpa.free(body);
        try testing.expectEqualStrings("secure", body);
    }
}

fn untilClose(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    try w.splatByteAll('x', 10_000);
    if (std.mem.eql(u8, request.path, "/cut")) return error.Broken;
}

/// The answer to an HTTP/1.0 request for `path` over TLS, whose body ends
/// where the server's close_notify does.
fn overTls10(gpa: std.mem.Allocator, running: *const Running, t: *const ServerTls, path: []const u8) ![]u8 {
    const io = test_io.io();
    const stream = try dialRaw(running);
    defer stream.close(io);
    var buffers: [4][tls.record_buffer_len]u8 = undefined;
    var in = stream.reader(io, &buffers[0]);
    var out = stream.writer(io, &buffers[1]);
    var session: cloak.tls.Session = undefined;
    try session.open(gpa, io, .fromStream(&in), .fromStream(&out), &buffers[2], &buffers[3], .{
        .identity = tls.reference("127.0.0.1"),
        .trust = .{ .snapshot = t.servers },
    });
    defer session.deinit();
    try session.writer().print("GET {s} HTTP/1.0\r\n\r\n", .{path});
    try session.writer().flush();
    try out.interface.flush();
    return session.reader().allocRemaining(gpa, .limited(1 << 20));
}

test "a body cut short to an HTTP/1.0 client over TLS ends without a close_notify, a whole one with it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            const running = try Running.start(gpa, .{ .http2 = false, .tls = .{ .credentials = .{ .fixed = &t.credentials } } }, .of(untilClose));
            defer running.stop();
            const whole = try overTls10(gpa, running, t, "/");
            defer gpa.free(whole);
            try testing.expect(std.mem.find(u8, whole, "Connection: close\r\n") != null);
            try testing.expect(std.mem.endsWith(u8, whole, "\r\n\r\n" ++ repeat("x", 10_000)));
            try expect.failure(error.ReadFailed, overTls10(gpa, running, t, "/cut"));
        }
    }.inSim, .{});
}

/// Takes the connection over, fills all but the last of the 256 KiB a
/// simulated socket holds, and leaves more than that unflushed.
fn filling(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .switching_protocols;
    try response.header("Connection", "Upgrade");
    try response.header("Upgrade", "flood");
    const taken = try response.hijack(io);
    try taken.writer.splatByteAll('x', 248 << 10);
    try taken.flush();
    try taken.writer.splatByteAll('y', 14 << 10);
}

test "a connection taken over over TLS closes within the linger's time, whatever its client reads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            for ([_]?Io.Duration{ .fromSeconds(1), null }) |linger| {
                const running = try Running.start(gpa, .{ .http2 = false, .timeouts = .{ .linger = linger }, .tls = .{ .credentials = .{ .fixed = &t.credentials } } }, .of(filling));
                defer running.stop();
                const stream = try dialRaw(running);
                defer stream.close(io);
                var buffers: [4][tls.record_buffer_len]u8 = undefined;
                var in = stream.reader(io, &buffers[0]);
                var out = stream.writer(io, &buffers[1]);
                var session: cloak.tls.Session = undefined;
                try session.open(gpa, io, .fromStream(&in), .fromStream(&out), &buffers[2], &buffers[3], .{
                    .identity = tls.reference("127.0.0.1"),
                    .trust = .{ .snapshot = t.servers },
                });
                defer session.deinit();
                try session.writer().writeAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: flood\r\n\r\n");
                try session.writer().flush();
                try out.interface.flush();
                // Nothing of the answer is read.
                try io.sleep(.fromSeconds(3), .awake);
                const stats = running.server.stats(io);
                try expect.equal(@as(u64, 1), stats.accepted);
                try expect.equal(@as(u32, 0), stats.open);
            }
        }
    }.inSim, .{});
}

test "a client resumes its sessions from the server's tickets, unless either end is without them" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            var url_buf: [64]u8 = undefined;
            const Case = struct { tickets: bool, resumption: bool };
            for ([_]Case{ .{ .tickets = true, .resumption = true }, .{ .tickets = false, .resumption = true }, .{ .tickets = true, .resumption = false } }) |case| {
                const running = try Running.start(gpa, .{ .http2 = false, .tls = .{ .credentials = .{ .fixed = &t.credentials }, .tickets = if (case.tickets) .{ .own = .{} } else .none } }, .of(whoami));
                defer running.stop();
                const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/", .{running.port});
                var seen: Handshakes = .{};
                var client: Client = .init(gpa, .{
                    .tls = .{ .trust = t.servers, .resumption = if (case.resumption) .{} else null },
                    .pool = .{ .max_idle_per_route = 0 },
                    .observer = seen.observer(),
                });
                defer client.deinit(io);
                try fetchEach(gpa, &client, url, 3);
                try expect.equal(@as(u64, 3), client.stats().connections_opened);
                // The first is a full handshake; each after it resumes from a
                // ticket the one before was given.
                const resumed: u32 = if (case.tickets and case.resumption) 2 else 0;
                try expect.equal(resumed, seen.resumed.load(.monotonic));
                try expect.equal(3 - resumed, seen.full.load(.monotonic));
            }
        }
    }.inSim, .{});
}

/// An ECH key: its config, a list of it to publish, and the key a server holds.
const EchKey = struct {
    pair: cloak.tls.ech.KeyPair,
    config_buf: [128]u8 = undefined,
    config: []u8 = &.{},
    list_buf: [140]u8 = undefined,
    list: []u8 = &.{},
    server: cloak.tls.ech.Key = undefined,

    fn init(k: *EchKey, seed: u8, id: u8) !void {
        k.* = .{ .pair = cloak.tls.ech.keyPair(&@as([32]u8, @splat(seed))) };
        errdefer k.pair.deinit();
        k.config = try cloak.tls.ech.writeConfig(&k.config_buf, .{ .id = id, .public_key = k.pair.public, .public_name = "localhost", .max_name_length = 32 });
        k.list = try cloak.tls.ech.writeList(&k.list_buf, &.{k.config});
        k.server = try .init(testing.allocator, k.config, k.pair.secret.expose());
    }

    fn deinit(k: *EchKey) void {
        k.server.deinit();
        k.pair.deinit();
    }
};

test "an origin is reached as its HTTPS record says, its name hidden by ECH, and a stale config is retried once" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            var held: EchKey = undefined;
            try held.init(1, 1);
            defer held.deinit();
            var stale: EchKey = undefined;
            try stale.init(2, 2);
            defer stale.deinit();
            const Case = struct {
                /// The keys the server holds.
                server: []const cloak.tls.ech.Key,
                /// The config list the record publishes.
                published: []const u8,
                connections: u64,
                ech: u32,
            };
            const keys = [_]cloak.tls.ech.Key{held.server};
            for ([_]Case{
                // The record's config is the server's: accepted.
                .{ .server = &keys, .published = held.list, .connections = 1, .ech = 1 },
                // A config the server no longer holds: it refuses, authenticated as
                // the public name, with its own; the retry is accepted.
                .{ .server = &keys, .published = stale.list, .connections = 2, .ech = 1 },
                // A server with ECH off: refused with no retry configs; the retry
                // goes without ECH.
                .{ .server = &.{}, .published = held.list, .connections = 2, .ech = 0 },
            }) |case| {
                const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &t.credentials }, .ech_keys = case.server } }, .of(whoami));
                defer running.stop();
                // The URL names port 443; the record sends the client to the
                // server's port, and its address is the name's.
                const record_port = zone.port(running.port);
                const entries = [_]zone.Entry{.{
                    .name = "localhost",
                    .a = &.{.{ 127, 0, 0, 1 }},
                    .https = &.{.{ .params = &.{
                        .{ .key = .alpn, .value = zone.alpn(&.{"h2"}) },
                        .{ .key = .port, .value = &record_port },
                        .{ .key = .ech, .value = case.published },
                    } }},
                }};
                var z: zone.Zone = .{ .entries = &entries };
                var d: Dns = .{ .transport = z.transport() };
                var seen: Handshakes = .{};
                var client: Client = .init(gpa, .{ .tls = .{ .certificate_compression = .none, .resumption = null, .trust = t.servers }, .resolver = d.resolver(), .observer = seen.observer() });
                defer client.deinit(io);
                try fetchEach(gpa, &client, "https://localhost/", 1);
                try expect.equal(case.connections, client.stats().connections_opened);
                try expect.equal(case.ech, seen.ech.load(.monotonic));
            }
        }
    }.inSim, .{});
}

test "an HTTPS record whose endpoint fails, or that speaks no protocol the client does, leaves the origin dialed as it is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &t.credentials } } }, .of(whoami));
            defer running.stop();
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "https://localhost:{d}/", .{running.port});
            // A closed port, and a record that speaks only HTTP/3.
            var closed = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            const closed_port = zone.port(closed.socket.address.getPort());
            closed.deinit(io);
            var name_buf: [64]u8 = undefined;
            const name = try std.mem.print(&name_buf, "_{d}._https.localhost", .{running.port});
            for ([_][]const zone.Param{
                &.{.{ .key = .port, .value = &closed_port }},
                &.{ .{ .key = .alpn, .value = zone.alpn(&.{"h3"}) }, .{ .key = .no_default_alpn, .value = "" } },
            }) |params| {
                const entries = [_]zone.Entry{
                    .{ .name = "localhost", .a = &.{.{ 127, 0, 0, 1 }} },
                    .{ .name = name, .https = &.{.{ .target = "localhost", .params = params }} },
                };
                var z: zone.Zone = .{ .entries = &entries };
                var d: Dns = .{ .transport = z.transport() };
                var client: Client = .init(gpa, .{ .tls = .{ .trust = t.servers }, .resolver = d.resolver() });
                defer client.deinit(io);
                try fetchEach(gpa, &client, url, 1);
            }
        }
    }.inSim, .{});
}

/// What a handler that waits for its client to leave saw.
const Leaving = struct {
    var started: std.atomic.Value(bool) = .init(false);
    /// 0 while it waits, 1 when the client left, 2 when the wait ended
    /// otherwise.
    var seen: std.atomic.Value(u8) = .init(0);
    /// How the wait ended when it was not the client leaving: what a red
    /// on a host this road cannot run says.
    var ended: ?anyerror = null;
    /// The case under way.
    var scheme: []const u8 = "";

    fn reset() void {
        started.store(false, .release);
        seen.store(0, .release);
        ended = null;
    }

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        started.store(true, .release);
        const left = request.gone(io, .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } }) catch |err| {
            ended = err;
            seen.store(2, .release);
            return err;
        };
        seen.store(if (left) 1 else 2, .release);
        if (!left) try response.send(io, "stayed");
    }

    fn until(flag: anytype, want: anytype) !void {
        const io = test_io.io();
        var waited: u32 = 0;
        while (flag.load(.acquire) != want and waited < 1000) : (waited += 1) try io.sleep(.fromMilliseconds(10), .awake);
        if (flag.load(.acquire) != want) std.log.err("{s}: after {d} ms the handler had {s}", .{ scheme, waited * 10, switch (seen.load(.acquire)) {
            0 => if (started.load(.acquire)) "not learned the client left" else "not started",
            1 => "learned the client left",
            else => if (ended) |err| @errorName(err) else "found the client still there",
        } });
        try expect.equal(want, flag.load(.acquire));
    }
};

fn sendTo(client: *Client, url: []const u8) !void {
    var response = try client.send(test_io.io(), .{ .url = url });
    response.deinit(test_io.io());
}

test "a handler learns its client left while it computes: a canceled request, over HTTP/1.1 and TLS" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            const Case = struct { options: Server.Options, scheme: []const u8, client: Client.Options };
            const cases = [_]Case{
                .{ .options = .{}, .scheme = "http", .client = .{} },
                .{ .options = .{ .http2 = false, .tls = .{ .credentials = .{ .fixed = &t.credentials } } }, .scheme = "https", .client = .{ .tls = .{ .trust = t.servers } } },
            };
            for (cases) |case| {
                Leaving.reset();
                Leaving.scheme = case.scheme;
                const running = try Running.start(gpa, case.options, .of(Leaving.handle));
                defer running.stop();
                var client: Client = .init(gpa, case.client);
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}/", .{ case.scheme, running.port });
                var sending = io.concurrent(sendTo, .{ &client, url }) catch return error.SkipZigTest;
                try Leaving.until(&Leaving.started, true);
                // The client gives up on the request while its handler computes.
                // a canceled send ends as it does; what the test checks is the handler's side
                _ = sending.cancel(io) catch {};
                try Leaving.until(&Leaving.seen, @as(u8, 1));
            }
        }
    }.inSim, .{});
}

fn asking(io: Io, request: *Request, response: *Response) anyerror!void {
    const now: Io.Timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } };
    if (std.mem.eql(u8, request.path, "/early")) {
        // The body comes first.
        try expect.failure(error.BodyUnread, request.gone(io, now));
        return response.send(io, "unread");
    }
    return response.send(io, if (try request.gone(io, now)) "left" else "here");
}

test "a client that stays is there, its pipelined requests kept for their turn, and a body is read before the question" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const running = try Running.start(gpa, .{}, .of(asking));
            defer running.stop();
            const got = try running.raw(gpa, "POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello" ++
                "GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try expect.equal(@as(usize, 3), std.mem.count(u8, got, "HTTP/1.1 200 "));
            try testing.expect(std.mem.find(u8, got, "unread") != null);
            try expect.equal(@as(usize, 2), std.mem.count(u8, got, "here"));
        }
    }.inSim, .{});
}

test "a handler learns its client left while it computes: a stream the client resets, over HTTP/2" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const wire = @import("uplink.wire");
            const h2 = wire.h2;
            Leaving.reset();
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(Leaving.handle));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            var streams: [8]h2.Connection.Stream = @splat(.{});
            var block: [1024]u8 = undefined;
            var field_bytes: [1024]u8 = undefined;
            var fields: [16]wire.hpack.Field = undefined;
            var db: [wire.hpack.Table.bytesFor(4096)]u8 = undefined;
            var de: [wire.hpack.Table.entriesFor(4096)]wire.hpack.Table.Entry = undefined;
            var eb: [wire.hpack.Table.bytesFor(4096)]u8 = undefined;
            var ee: [wire.hpack.Table.entriesFor(4096)]wire.hpack.Table.Entry = undefined;
            var proto: h2.Connection = .init(.client, .{ .enable_push = false }, .{}, .{
                .streams = &streams,
                .block = &block,
                .field_bytes = &field_bytes,
                .fields = &fields,
                .decoder_bytes = &db,
                .decoder_entries = &de,
                .encoder_bytes = &eb,
                .encoder_entries = &ee,
            });
            var wbuf: [4096]u8 = undefined;
            var sw = stream.writer(io, &wbuf);
            var scratch: [1024]u8 = undefined;
            try proto.start(&sw.interface);
            const head = [_]wire.hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "127.0.0.1" }, .{ .name = ":path", .value = "/" } };
            const id = try proto.open();
            try proto.writeHeaders(&sw.interface, id, &head, true, &scratch);
            try sw.interface.flush();
            try Leaving.until(&Leaving.started, true);
            // The client gives up on the stream while its handler computes.
            try proto.reset(&sw.interface, id, .cancel);
            try sw.interface.flush();
            try Leaving.until(&Leaving.seen, @as(u8, 1));
        }
    }.inSim, .{});
}

/// Waits for its client to leave, and then puts things in order for longer than a look
/// for a client is away.
fn tidies(io: Io, request: *Request, response: *Response) anyerror!void {
    Working.started.store(true, .release);
    if (!try request.gone(io, .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } })) return response.send(io, "stayed");
    return Working.work(io, .fromMilliseconds(500));
}

test "a handler that waits for its client to leave is told, and not canceled for it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |is_h2| {
                errdefer std.debug.print("over HTTP/2: {}\n", .{is_h2});
                Working.reset();
                const running = try Running.start(gpa, .{ .h2c = if (is_h2) .only else .off }, .of(tidies));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (is_h2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url: [64]u8 = undefined;
                var sending = io.concurrent(sendTo, .{ &client, running.url(&url, "/") }) catch return error.SkipZigTest;
                try Working.untilStarted();
                try io.sleep(.fromMilliseconds(50), .awake);
                // a canceled send ends as it does; what the test checks is the handler's side
                _ = sending.cancel(io) catch {};
                try Working.expectEnd(Working.finished, .fromSeconds(5));
            }
        }
    }.inSim, .{});
}

/// A handler at work of its own, which never asks for its client, and how it ended.
const Working = struct {
    var started: std.atomic.Value(bool) = .init(false);
    var ended: std.atomic.Value(u8) = .init(0);

    const canceled = 1;
    const finished = 2;

    fn reset() void {
        started.store(false, .release);
        ended.store(0, .release);
    }

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        if (std.mem.eql(u8, request.path, "/quick")) return response.send(io, "quick");
        if (request.length() != 0) _ = try request.reader(io).discardRemaining();
        const before = if (std.mem.eql(u8, request.path, "/finish")) io.swapCancelProtection(.blocked) else null;
        defer if (before) |protection| {
            _ = io.swapCancelProtection(protection);
        };
        started.store(true, .release);
        try work(io, .fromSeconds(5));
        try response.send(io, "worked");
    }

    fn work(io: Io, time: Io.Duration) !void {
        io.sleep(time, .awake) catch |err| {
            ended.store(canceled, .release);
            return err;
        };
        ended.store(finished, .release);
    }

    fn expectEnd(want: u8, within: Io.Duration) !void {
        const io = test_io.io();
        const since = Io.Clock.awake.now(io);
        while (ended.load(.acquire) == 0 and since.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < within.toMilliseconds()) try io.sleep(.fromMilliseconds(10), .awake);
        try expect.equal(want, ended.load(.acquire));
    }

    fn untilStarted() !void {
        const io = test_io.io();
        for (0..1000) |_| {
            if (started.load(.acquire)) return;
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        return error.TestHandlerNeverStarted;
    }
};

test "a handler at work of its own is canceled when its client leaves, over every version on TCP and TLS, with no body and with one read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            const Case = struct { options: Server.Options, scheme: []const u8, client: Client.Options };
            const secure: @FieldType(Server.Options, "tls") = .{ .credentials = .{ .fixed = &t.credentials } };
            const cases = [_]Case{
                .{ .options = .{}, .scheme = "http", .client = .{} },
                .{ .options = .{ .http2 = false, .tls = secure }, .scheme = "https", .client = .{ .tls = .{ .trust = t.servers } } },
                .{ .options = .{ .h2c = .only }, .scheme = "http", .client = .{ .http2 = .prior_knowledge } },
                .{ .options = .{ .tls = secure }, .scheme = "https", .client = .{ .tls = .{ .trust = t.servers } } },
            };
            for (cases, 0..) |case, i| for ([_]Request_.Body{ .none, .{ .bytes = "body" } }) |body| {
                errdefer std.debug.print("case {d}, {t}\n", .{ i, body });
                Working.reset();
                const running = try Running.start(gpa, case.options, .of(Working.handle));
                defer running.stop();
                var client: Client = .init(gpa, case.client);
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}/", .{ case.scheme, running.port });
                var sending = io.concurrent(sendBodyTo, .{ &client, url, body }) catch return error.SkipZigTest;
                try Working.untilStarted();
                // a canceled send ends as it does; what the test checks is the handler's side
                _ = sending.cancel(io) catch {};
                try Working.expectEnd(Working.canceled, .fromSeconds(1));
            };
        }
    }.inSim, .{});
}

fn sendBodyTo(client: *Client, url: []const u8, body: Request_.Body) !void {
    var response = try client.send(test_io.io(), .{ .url = url, .method = if (body == .none) .get else .post, .body = body });
    response.deinit(test_io.io());
}

test "a handler that blocks cancelation finishes though its client left, and the server serves on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            Working.reset();
            const running = try Running.start(gpa, .{}, .of(Working.handle));
            defer running.stop();
            const stream = try dialRaw(running);
            {
                defer stream.close(io);
                var w = stream.writer(io, &.{});
                try w.interface.writeAll("GET /finish HTTP/1.1\r\nHost: x\r\n\r\n");
                try Working.untilStarted();
            }
            try Working.expectEnd(Working.finished, .fromSeconds(10));
            const got = try running.raw(gpa, "GET /quick HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nquick"));
        }
    }.inSim, .{});
}

test "a client that closes its sending side behind its request has a quick handler's answer" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(Working.handle));
            defer running.stop();
            const stream = try dialRaw(running);
            defer stream.close(io);
            var w = stream.writer(io, &.{});
            try w.interface.writeAll("GET /quick HTTP/1.1\r\nHost: x\r\n\r\n");
            try stream.shutdown(io, .send);
            const got, _ = try readToEnd(stream, gpa);
            defer gpa.free(got);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nquick"));
        }
    }.inSim, .{});
}

test "requests sent behind one a handler works on are kept for their turn, and the client is there" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            Working.reset();
            const running = try Running.start(gpa, .{}, .of(Working.handle));
            defer running.stop();
            const got = try running.raw(gpa, "GET /work HTTP/1.1\r\nHost: x\r\n\r\nGET /quick HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            defer gpa.free(got);
            try expect.equal(@as(u8, Working.finished), Working.ended.load(.acquire));
            try testing.expect(std.mem.find(u8, got, "worked") != null);
            try testing.expect(std.mem.endsWith(u8, got, "\r\n\r\nquick"));
        }
    }.inSim, .{});
}

test "a client that closes its sending side and waits counts as gone from a handler that works on, unless the server says that it does not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ true, false }) |cancels| {
                Working.reset();
                const running = try Running.start(gpa, .{ .cancel_gone = cancels }, .of(Working.handle));
                defer running.stop();
                const stream = try dialRaw(running);
                defer stream.close(io);
                var w = stream.writer(io, &.{});
                try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                try stream.shutdown(io, .send);
                const got, _ = try readToEnd(stream, gpa);
                defer gpa.free(got);
                try expect.equal(@as(u8, if (cancels) Working.canceled else Working.finished), Working.ended.load(.acquire));
                try expect.equal(!cancels, std.mem.endsWith(u8, got, "\r\n\r\nworked"));
            }
        }
    }.inSim, .{});
}

test "a server told so has every handler finish, whoever left, over HTTP/2 as well" {
    try test_io.simulated(struct {
        fn inSim() !void {
            Working.reset();
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .cancel_gone = false }, .of(Working.handle));
            defer running.stop();
            {
                var client: RawClient = undefined;
                try client.connect(running, .{ .enable_push = false });
                defer client.close();
                const id = try client.request("GET", "/", &.{}, true);
                try Working.untilStarted();
                try client.proto.reset(&client.writer.interface, id, .cancel);
                try client.writer.interface.flush();
            }
            try Working.expectEnd(Working.finished, .fromSeconds(10));
        }
    }.inSim, .{});
}

/// Answers whole and works on after it, past several looks for its client.
const WorksOn = struct {
    var ended: std.atomic.Value(u8) = .init(0);

    fn handle(io: Io, _: *Request, response: *Response) anyerror!void {
        try response.send(io, "whole");
        return workOn(io);
    }

    /// As `handle`, with a wait for the client beside the answer, which ends after it.
    fn handleAsking(io: Io, request: *Request, response: *Response) anyerror!void {
        var waiting = try io.concurrent(Request.gone, .{ request, io, Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(300), .clock = .awake } } });
        // awaited below; what it says is not what the test checks
        defer _ = waiting.cancel(io) catch {};
        try io.sleep(.fromMilliseconds(50), .awake);
        try response.send(io, "whole");
        _ = try waiting.await(io);
        return workOn(io);
    }

    fn workOn(io: Io) !void {
        io.sleep(.fromSeconds(1), .awake) catch |err| {
            ended.store(1, .release);
            return err;
        };
        ended.store(2, .release);
    }
};

test "what a handler does after its whole answer is not canceled when the client leaves" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |is_h2| {
                errdefer std.debug.print("over HTTP/2: {}\n", .{is_h2});
                WorksOn.ended.store(0, .release);
                const running = try Running.start(gpa, .{ .h2c = if (is_h2) .only else .off }, .of(WorksOn.handle));
                defer running.stop();
                {
                    var client: Client = .init(gpa, .{ .http2 = if (is_h2) .prior_knowledge else .off });
                    defer client.deinit(io);
                    var url: [64]u8 = undefined;
                    var response = try client.send(io, .{ .url = running.url(&url, "/") });
                    defer response.deinit(io);
                    const got = try response.collect(gpa, io, .limited(64));
                    defer gpa.free(got);
                    try testing.expectEqualStrings("whole", got);
                }
                for (0..300) |_| {
                    if (WorksOn.ended.load(.acquire) != 0) break;
                    try io.sleep(.fromMilliseconds(10), .awake);
                }
                try expect.equal(@as(u8, 2), WorksOn.ended.load(.acquire));
            }
        }
    }.inSim, .{});
}

test "nor is it where the handler waited for its client when the answer went out" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            WorksOn.ended.store(0, .release);
            const running = try Running.start(testing.allocator, .{}, .of(WorksOn.handleAsking));
            defer running.stop();
            {
                const stream = try dialRaw(running);
                defer stream.close(io);
                var w = stream.writer(io, &.{});
                try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                try io.sleep(.fromMilliseconds(150), .awake);
            }
            for (0..300) |_| {
                if (WorksOn.ended.load(.acquire) != 0) break;
                try io.sleep(.fromMilliseconds(10), .awake);
            }
            try expect.equal(@as(u8, 2), WorksOn.ended.load(.acquire));
        }
    }.inSim, .{});
}

/// Says how long it is to work, in milliseconds, in its path.
fn worksFor(io: Io, request: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromMilliseconds(try std.fmt.parseUnsigned(u32, request.path[1..], 10)), .awake);
    try response.send(io, "worked");
}

test "a cancel for one request reaches no other, beside it or after it in its place" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(worksFor));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{ .enable_push = false });
            defer client.close();
            const beside = try client.request("GET", "/2500", &.{}, true);
            for (0..20) |i| {
                // Reset at each moment of its work: as it begins, in its middle, as it ends.
                const given_up = try client.request("GET", "/10", &.{}, true);
                try test_io.io().sleep(.fromMilliseconds(@intCast(i)), .awake);
                try client.proto.reset(&client.writer.interface, given_up, .cancel);
                const after = try client.request("GET", "/30", &.{}, true);
                try expect.equal(@as(u10, 200), (try client.answer(after)).status);
            }
            try expect.equal(@as(u10, 200), (try client.answer(beside)).status);
        }
    }.inSim, .{});
}

test "a connection that carries many slow requests in turn cancels none of them" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{}, .of(worksFor));
            defer running.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url: [64]u8 = undefined;
            for ([_][]const u8{ "/0", "/99", "/100", "/101", "/199", "/200", "/201", "/350", "/0", "/250" }) |path| {
                var response = try client.send(io, .{ .url = running.url(&url, path) });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                _ = try response.reader(io).discardRemaining();
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "over TLS a close_notify alone leaves the client there, and the end of its socket behind it does not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const t = try ServerTls.make(gpa);
            defer t.destroy(gpa);
            for ([_]bool{ false, true }) |leaves| {
                errdefer std.debug.print("leaves: {}\n", .{leaves});
                Working.reset();
                const running = try Running.start(gpa, .{ .http2 = false, .tls = .{ .credentials = .{ .fixed = &t.credentials } } }, .of(Working.handle));
                defer running.stop();
                const stream = try dialRaw(running);
                defer stream.close(io);
                var buffers: [4][tls.record_buffer_len]u8 = undefined;
                var in = stream.reader(io, &buffers[0]);
                var out = stream.writer(io, &buffers[1]);
                var session: cloak.tls.Session = undefined;
                try session.open(gpa, io, .fromStream(&in), .fromStream(&out), &buffers[2], &buffers[3], .{
                    .identity = tls.reference("127.0.0.1"),
                    .trust = .{ .snapshot = t.servers },
                });
                defer session.deinit();
                try session.writer().writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                try session.writer().flush();
                try out.interface.flush();
                try Working.untilStarted();
                try session.finish();
                try out.interface.flush();
                if (leaves) try stream.shutdown(io, .send);
                try Working.expectEnd(if (leaves) Working.canceled else Working.finished, .fromSeconds(10));
            }
        }
    }.inSim, .{});
}

test "a client whose connection is reset is gone from a handler at work" {
    // On the system's sockets: a simulated one has no reset.
    const gpa = testing.allocator;
    const io = testing.io;
    Working.reset();
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var server: Server = .init(gpa, .of(Working.handle), .{});
    defer server.deinit(io);
    var serving = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
    // serve ends with the shutdown; its result is not what the test checks
    defer serving.await(io) catch {};
    defer server.shutdown(io);
    const client = try listener.socket.address.connect(io, .{ .mode = .stream });
    {
        errdefer client.close(io);
        var w = client.writer(io, &.{});
        try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        for (0..1000) |_| {
            if (Working.started.load(.acquire)) break;
            try io.sleep(.fromMilliseconds(10), .awake);
        } else return error.TestHandlerNeverStarted;
    }
    @import("reactor").net.reset(io, client.socket);
    for (0..1000) |_| {
        if (Working.ended.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try expect.equal(@as(u8, Working.canceled), Working.ended.load(.acquire));
}

/// Works before it reads the body, and says how each went.
const WorksFirst = struct {
    var worked: std.atomic.Value(bool) = .init(false);
    var read: std.atomic.Value(u8) = .init(0);

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        try io.sleep(.fromSeconds(1), .awake);
        worked.store(true, .release);
        _ = request.reader(io).discardRemaining() catch |err| {
            read.store(1, .release);
            return err;
        };
        read.store(2, .release);
        try response.send(io, "read");
    }
};

test "a handler whose client left with the body on its way hears of it where it reads" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            WorksFirst.worked.store(false, .release);
            WorksFirst.read.store(0, .release);
            const running = try Running.start(testing.allocator, .{}, .of(WorksFirst.handle));
            defer running.stop();
            {
                const stream = try dialRaw(running);
                defer stream.close(io);
                var w = stream.writer(io, &.{});
                try w.interface.writeAll("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhalf");
                try io.sleep(.fromMilliseconds(50), .awake);
            }
            for (0..300) |_| {
                if (WorksFirst.read.load(.acquire) != 0) break;
                try io.sleep(.fromMilliseconds(10), .awake);
            }
            try testing.expect(WorksFirst.worked.load(.acquire));
            try expect.equal(@as(u8, 1), WorksFirst.read.load(.acquire));
        }
    }.inSim, .{});
}

test "with no task to spare a handler at work finishes though its client left" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            Working.reset();
            var serial: Serial = .init(base, 0);
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
            const accepted = accepted: {
                defer stream.close(base);
                const accepted = try listener.accept(base);
                errdefer accepted.close(base);
                var w = stream.writer(base, &.{});
                try w.interface.writeAll("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                break :accepted accepted;
            };
            var server: Server = .init(testing.allocator, .of(Working.handle), .{});
            defer server.deinit(base);
            var seamed: test_io.Seamed = .{};
            server.serveConnection(seamed.over(serial.io()), accepted);
            try expect.equal(@as(u8, Working.finished), Working.ended.load(.acquire));
        }
    }.inSim, .{});
}

/// An HTTP/2 client of raw frames on a socket of its own: what the test
/// says, when it says it, its protocol state kept as a client's is.
const RawClient = struct {
    const wire = @import("uplink.wire");
    const h2 = wire.h2;
    const hpack = wire.hpack;

    stream: Io.net.Stream,
    proto: h2.Connection,
    reader: Io.net.Stream.Reader,
    writer: Io.net.Stream.Writer,
    /// The last frame, still in the reader: its event's bytes are the reader's.
    taken: usize = 0,
    /// What the server's GOAWAY said, once it came.
    told: ?h2.ErrorCode = null,
    /// The RST_STREAM frames that came, those of a stream that had ended too.
    resets: u32 = 0,
    streams: [128]h2.Connection.Stream = @splat(.{}),
    block: [4096]u8 = undefined,
    field_bytes: [4096]u8 = undefined,
    fields: [32]hpack.Field = undefined,
    db: [hpack.Table.bytesFor(4096)]u8 = undefined,
    de: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,
    eb: [hpack.Table.bytesFor(4096)]u8 = undefined,
    ee: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,
    read_buffer: [32 << 10]u8 = undefined,
    write_buffer: [4096]u8 = undefined,

    /// Connect to `running` and say the preface and `settings`.
    fn connect(c: *RawClient, running: *const Running, settings: h2.Settings) !void {
        try c.over(try dialRaw(running), settings);
    }

    /// Speak on `stream`, which is the client's from here on.
    fn over(c: *RawClient, stream: Io.net.Stream, settings: h2.Settings) !void {
        const io = test_io.io();
        c.* = .{ .stream = stream, .proto = undefined, .reader = undefined, .writer = undefined };
        c.reader = stream.reader(io, &c.read_buffer);
        c.writer = stream.writer(io, &c.write_buffer);
        c.proto = .init(.client, settings, .{}, .{
            .streams = &c.streams,
            .block = &c.block,
            .field_bytes = &c.field_bytes,
            .fields = &c.fields,
            .decoder_bytes = &c.db,
            .decoder_entries = &c.de,
            .encoder_bytes = &c.eb,
            .encoder_entries = &c.ee,
        });
        errdefer stream.close(io);
        try c.proto.start(&c.writer.interface);
        try c.writer.interface.flush();
    }

    fn close(c: *RawClient) void {
        c.stream.close(test_io.io());
    }

    /// Send the head of a `method` for `path`, `more` after its pseudo-fields.
    fn request(c: *RawClient, method: []const u8, path: []const u8, more: []const hpack.Field, end: bool) !u31 {
        var head: [16]hpack.Field = undefined;
        head[0..4].* = .{ .{ .name = ":method", .value = method }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "127.0.0.1" }, .{ .name = ":path", .value = path } };
        @memcpy(head[4..][0..more.len], more);
        return c.requestAs(head[0 .. 4 + more.len], end);
    }

    /// Send a request's head of `head` alone.
    fn requestAs(c: *RawClient, head: []const hpack.Field, end: bool) !u31 {
        var scratch: [2048]u8 = undefined;
        const id = try c.proto.open();
        try c.proto.writeHeaders(&c.writer.interface, id, head, end, &scratch);
        try c.writer.interface.flush();
        return id;
    }

    /// Send all of `bytes` on `id`, one frame at a time, which the windows
    /// have room for.
    fn data(c: *RawClient, id: u31, bytes: []const u8, end: bool) !void {
        var rest = bytes;
        while (true) {
            const n = try c.proto.writeData(&c.writer.interface, id, rest, end);
            rest = rest[n..];
            if (rest.len == 0) break;
            try testing.expect(n != 0);
        }
        try c.writer.interface.flush();
    }

    /// Send all of `bytes` on `id` and end it, reading for the windows where they are
    /// shut: what comes meanwhile is passed over.
    fn upload(c: *RawClient, id: u31, bytes: []const u8) !void {
        var rest = bytes;
        while (rest.len != 0) {
            const n = try c.proto.writeData(&c.writer.interface, id, rest, true);
            try c.writer.interface.flush();
            rest = rest[n..];
            if (n == 0) _ = try c.next();
        }
    }

    /// Send a frame as it is, whatever the protocol says of it.
    fn frame(c: *RawClient, frame_type: h2.FrameType, flags: u8, id: u31, payload: []const u8) !void {
        try h2.writeFrame(&c.writer.interface, .{ .len = @intCast(payload.len), .type = frame_type, .flags = flags, .stream = id }, &.{payload});
        try c.writer.interface.flush();
    }

    /// Read a frame: what it says, or null when that is nothing. Data is
    /// given back as it comes.
    fn next(c: *RawClient) !?h2.Connection.Event {
        const r = &c.reader.interface;
        const w = &c.writer.interface;
        r.toss(c.taken);
        c.taken = 0;
        const head = h2.Head.parse((try r.peek(h2.head_len))[0..h2.head_len]);
        const whole = h2.head_len + @as(usize, head.len);
        if (head.type == .rst_stream) c.resets += 1;
        const event = try c.proto.receive(w, head, (try r.peek(whole))[h2.head_len..]);
        c.taken = whole;
        if (event) |e| switch (e) {
            .data => |d| try c.proto.giveBack(w, d.stream, d.bytes.len),
            .goaway => |g| c.told = g.code,
            else => {},
        };
        try w.flush();
        return event;
    }

    /// What came of a stream: its response to the end, or a reset.
    const Answer = struct { status: u10 = 0, len: usize = 0, reset: ?h2.ErrorCode = null };

    /// Read until `id` has its answer.
    fn answer(c: *RawClient, id: u31) !Answer {
        var a: Answer = .{};
        while (true) {
            switch ((try c.next()) orelse continue) {
                .headers => |hd| if (hd.stream == id) {
                    if (a.status == 0) a.status = try std.fmt.parseUnsigned(u10, hd.fields[0].value, 10);
                    if (hd.end_stream) return a;
                },
                .data => |d| if (d.stream == id) {
                    a.len += d.bytes.len;
                    if (d.end_stream) return a;
                },
                .reset => |rs| if (rs.stream == id) {
                    a.reset = rs.code;
                    return a;
                },
                else => {},
            }
        }
    }

    /// Read until the server ends the connection: the code its GOAWAY
    /// said, null when it said none.
    fn ended(c: *RawClient) !?h2.ErrorCode {
        while (true) _ = c.next() catch |err| switch (err) {
            error.EndOfStream, error.ReadFailed, error.WriteFailed => return c.told,
            else => |e| return e,
        };
    }
};

test "an HTTP/2 request whose fields are too many or too large is answered 431, and the connection goes on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const hpack = RawClient.hpack;
            var seen: Seen = .{};
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .observer = &seen.observing }, .of(hello));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const start = [_]hpack.Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "127.0.0.1" }, .{ .name = ":path", .value = "/" } };
            // More fields than a head may have.
            const many = start ++ @as([300]hpack.Field, @splat(.{ .name = "x-a", .value = "1" }));
            // Seventy KiB once decoded: a KiB in the table, named seventy times.
            const large = start ++ @as([70]hpack.Field, @splat(.{ .name = "x-b", .value = repeat("b", 1024) }));
            // The encoder asks for room as if none were in its table.
            const scratch = try testing.allocator.alloc(u8, 80 << 10);
            defer testing.allocator.free(scratch);
            for ([_][]const hpack.Field{ &many, &large }) |head| for ([_]bool{ true, false }) |whole| {
                const id = try client.proto.open();
                try client.proto.writeHeaders(&client.writer.interface, id, head, whole, scratch);
                try client.writer.interface.flush();
                try expect.equal(@as(u10, 431), (try client.answer(id)).status);
                // One whose body is still to come is told to keep it.
                if (whole) try expect.equal(@as(u32, 0), client.resets) else while (client.resets == 0) {
                    _ = try client.next();
                }
                client.resets = 0;
            };
            const after = try client.request("GET", "/", &.{}, true);
            try expect.equal(@as(u10, 200), (try client.answer(after)).status);
            try expect.equal(@as(u32, 4), seen.refused.load(.monotonic));
        }
    }.inSim, .{});
}

/// Reads its request's body to the end, and keeps why it could not and how
/// long that took.
const ReadsAll = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    failure: ?anyerror = null,
    took: Io.Duration = .zero,

    fn handle(h: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const r: *ReadsAll = @alignCast(@fieldParentPtr("handler", h));
        const began = Io.Clock.awake.now(io);
        defer r.took = began.durationTo(Io.Clock.awake.now(io));
        _ = request.reader(io).discardRemaining() catch |err| {
            r.failure = err;
            return err;
        };
        try response.send(io, "read");
    }
};

test "with no memory for a request's HTTP/2 trailers, the read of its body fails at once" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var starved: testing.FailingAllocator = .init(testing.allocator, .{});
            var reads: ReadsAll = .{};
            const running = try Running.start(starved.allocator(), .{ .h2c = .only }, &reads.handler);
            defer running.stop();
            var raw: RawClient = undefined;
            try raw.connect(running, .{});
            defer raw.close();
            const id = try raw.request("POST", "/", &.{}, false);
            try io.sleep(.fromMilliseconds(100), .awake);
            starved.fail_index = starved.alloc_index;
            starved.resize_fail_index = starved.resize_index;
            // Longer than any buffer the server has spare.
            const value: [20 << 10]u8 = @splat('v');
            var scratch: [32 << 10]u8 = undefined;
            try raw.proto.writeHeaders(&raw.writer.interface, id, &.{.{ .name = "x-sum", .value = &value }}, true, &scratch);
            try raw.writer.interface.flush();
            _ = try raw.ended();
            starved.fail_index = std.math.maxInt(usize);
            starved.resize_fail_index = std.math.maxInt(usize);
            running.halt();
            try testing.expect(starved.has_induced_failure);
            try expect.equal(error.ReadFailed, reads.failure.?);
            try testing.expect(reads.took.nanoseconds < Io.Duration.fromSeconds(1).nanoseconds);
        }
    }.inSim, .{});
}

/// Counts the connections that ran past the activity timeout, or whose client
/// did not say it was there.
const Unheard = struct {
    observer: Server.Observer = .{ .eventFn = hear },
    count: u32 = 0,

    fn hear(o: *Server.Observer, event: Server.Observer.Event) void {
        const u: *Unheard = @alignCast(@fieldParentPtr("observer", o));
        if (event == .timed_out and event.timed_out.phase == .activity) u.count += 1;
    }
};

/// Answers ten seconds later.
fn unhurried(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromSeconds(10), .awake);
    try response.send(io, "done");
}

test "a silent client is asked whether it is there while its request is answered, and one that is gone is let go" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]?Server.Http2Settings{ null, .{ .ping = .{ .after = .fromSeconds(2), .timeout = .fromSeconds(1) } } }) |settings| {
                errdefer std.debug.print("asks: {}\n", .{settings != null});
                var unheard: Unheard = .{};
                const running = try Running.start(testing.allocator, .{ .h2c = .only, .observer = &unheard.observer, .http2_settings = settings orelse .{} }, .of(unhurried));
                defer running.stop();
                // One that waits for its answer says so when asked.
                var client: Client = h2Client(testing.allocator);
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .url = running.url(&url_buf, "/") });
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try expect.equal(@as(u32, 0), unheard.count);
                // One that reads nothing does not.
                var silent: RawClient = undefined;
                try silent.connect(running, .{});
                defer silent.close();
                const id = try silent.request("GET", "/", &.{}, true);
                try io.sleep(.fromSeconds(5), .awake);
                try expect.equal(@as(u32, @intFromBool(settings != null)), unheard.count);
                if (settings != null) {
                    _ = try silent.ended();
                } else try expect.equal(@as(u10, 200), (try silent.answer(id)).status);
            }
        }
    }.inSim, .{});
}

test "a server that says it is there when asked is waited for" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(unhurried));
            defer running.stop();
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none, .http2_settings = .{ .ping = .{ .after = .fromSeconds(2), .timeout = .fromSeconds(1) } } });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = running.url(&url_buf, "/") });
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try io.sleep(.fromSeconds(5), .awake);
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a server's HTTP/2 connections allow what it was set" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .http2_settings = .{ .window = .literal("128KiB"), .connection_window = .literal("256KiB"), .streams = 2 } }, .of(unhurried));
            defer running.stop();
            var raw: RawClient = undefined;
            try raw.connect(running, .{});
            defer raw.close();
            while (raw.proto.send_window == 65_535) _ = try raw.next();
            try expect.equal(@as(i64, 256 << 10), raw.proto.send_window);
            try expect.equal(@as(u32, 128 << 10), raw.proto.remote.initial_window_size);
            try expect.equal(@as(?u32, 2), raw.proto.remote.max_concurrent_streams);
            // A client that sends one request at a time opens another
            // connection for the second.
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .http2_settings = .{ .streams = 1 } });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = running.url(&url_buf, "/");
            const Twice = struct {
                fn ask(c: *Client, to: []const u8) anyerror!void {
                    var response = try c.send(test_io.io(), .{ .url = to });
                    defer response.deinit(test_io.io());
                    try expect.equal(.ok, response.status);
                }
            };
            var other = io.concurrent(Twice.ask, .{ &client, url }) catch return error.SkipZigTest;
            const own = Twice.ask(&client, url);
            try other.await(io);
            try own;
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Waits for its client to leave, ends a task of its own and says how that
/// ended; `/after` is answered.
fn endingItsOwn(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/after")) return response.send(io, "after");
    var own = try io.concurrent(Io.sleep, .{ io, Io.Duration.fromSeconds(3600), Io.Clock.awake });
    // a wait that fails ends the task as the client's leaving does
    _ = request.gone(io, .none) catch {};
    try own.cancel(io);
    try response.send(io, "never canceled");
}

test "a handler that ends with a cancel its own task never had ends its stream alone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(endingItsOwn));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const id = try client.request("GET", "/", &.{}, true);
            try io.sleep(.fromMilliseconds(50), .awake);
            try client.proto.reset(&client.writer.interface, id, .cancel);
            try client.writer.interface.flush();
            client.proto.release(id);
            // The handler has returned by now.
            try io.sleep(.fromMilliseconds(50), .awake);
            const after = try client.request("GET", "/after", &.{}, true);
            try expect.equal(@as(u10, 200), (try client.answer(after)).status);
        }
    }.inSim, .{});
}

/// Ends with a cancel: at once, or for `/sleep` once its task is canceled.
fn canceling(io: Io, request: *Request, _: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/sleep")) try io.sleep(.fromSeconds(3600), .awake);
    return error.Canceled;
}

test "with no task to spare an HTTP/2 connection ends when its handler ends with a cancel" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            for ([_][]const u8{ "/", "/sleep" }) |path| {
                var serial: Serial = .init(base, 0);
                var seamed: test_io.Seamed = .{};
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
                var client: RawClient = undefined;
                try client.over(stream, .{});
                defer client.close();
                const accepted = try listener.accept(base);
                var server: Server = .init(testing.allocator, .of(canceling), .{ .h2c = .only });
                defer server.deinit(base);
                var serving = base.concurrent(Server.serveConnection, .{ &server, seamed.over(serial.io()), accepted }) catch return error.SkipZigTest;
                defer serving.cancel(base);
                // Both ends' settings said and acknowledged: nothing of the
                // client's is on its way when the server closes.
                while (!client.proto.remote_known or client.proto.local_pending != null) _ = try client.next();
                const id = try client.request("GET", path, &.{}, true);
                if (std.mem.eql(u8, path, "/sleep")) {
                    try base.sleep(.fromMilliseconds(50), .awake);
                    serving.cancel(base);
                }
                try expect.equal(.cancel, (try client.answer(id)).reset.?);
                try expect.equal(null, try client.ended());
            }
        }
    }.inSim, .{});
}

/// Send a whole answer, or one whose length is not kept to, then fail.
fn failsAfter(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/short")) {
        try response.setLength(5);
        try (try response.writer(io)).writeAll("cut");
        try response.flush(io);
    } else try response.send(io, "whole");
    return error.CleanupFailed;
}

test "a handler that fails after its whole HTTP/2 answer takes nothing back" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(failsAfter));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const whole = try client.request("GET", "/", &.{}, true);
            const answer = try client.answer(whole);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(@as(usize, 5), answer.len);
            // An answer that is not whole is reset, and that is the first
            // reset to come.
            const short = try client.request("GET", "/short", &.{}, true);
            try expect.equal(.internal_error, (try client.answer(short)).reset.?);
            try expect.equal(@as(u32, 1), client.resets);
            // A client still sending its body is told to stop, no more.
            const sending = try client.request("POST", "/", &.{}, false);
            try expect.equal(@as(usize, 5), (try client.answer(sending)).len);
            try expect.equal(.no_error, (try client.answer(sending)).reset.?);
        }
    }.inSim, .{});
}

/// Answer with where the request was for: its host, path and query.
fn whereTo(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    try w.print("{s} {s} {s}", .{ request.host, request.path, request.query orelse "-" });
    try response.end(io);
}

/// The answer to `target` as a request to `running` that also asks to
/// switch to HTTP/2, which it is sent in.
fn switched(running: *const Running, target: []const u8, buffer: []u8) ![]const u8 {
    const io = test_io.io();
    const stream = try dialRaw(running);
    var client: RawClient = undefined;
    {
        errdefer stream.close(io);
        var wbuf: [256]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.print("GET {s} HTTP/1.1\r\nHost: b.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", .{target});
        try w.interface.flush();
        // Nothing follows the head until the client says its preface.
        var rbuf: [256]u8 = undefined;
        var rd = stream.reader(io, &rbuf);
        try testing.expectEqualStrings("HTTP/1.1 101 Switching Protocols\r\n", try rd.interface.takeDelimiterInclusive('\n'));
        while ((try rd.interface.takeDelimiterInclusive('\n')).len != 2) {}
        try expect.equal(@as(usize, 0), rd.interface.bufferedLen());
    }
    try client.over(stream, .{});
    defer client.close();
    client.proto.upgradeClient();
    var len: usize = 0;
    while (true) switch ((try client.next()) orelse continue) {
        .data => |d| {
            @memcpy(buffer[len..][0..d.bytes.len], d.bytes);
            len += d.bytes.len;
            if (d.end_stream) return buffer[0..len];
        },
        .reset => return error.Reset,
        else => {},
    };
}

test "a request that switches to HTTP/2 is for the host, path and query its target names" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .alongside_http1 }, .of(whereTo));
            defer running.stop();
            var buffer: [64]u8 = undefined;
            try testing.expectEqualStrings("b.example /x q=1", try switched(running, "/x?q=1", &buffer));
            try testing.expectEqualStrings("a.example /x q=1", try switched(running, "http://a.example/x?q=1", &buffer));
            try testing.expectEqualStrings("a.example / q", try switched(running, "http://a.example?q", &buffer));
            try testing.expectEqualStrings("a.example / -", try switched(running, "http://a.example", &buffer));
        }
    }.inSim, .{});
}

test "a CONNECT that asks to switch to HTTP/2 is answered in HTTP/1.1" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const Router = @import("Router.zig");
            var router: Router = .init(gpa);
            defer router.deinit();
            try router.add("GET /", .of(hello));
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1 }, router.handler());
            defer running.stop();
            const got = try running.raw(gpa, "CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\nConnection: Upgrade, HTTP2-Settings, close\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
            defer gpa.free(got);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 405 "));
        }
    }.inSim, .{});
}

test "an HTTP/2 request whose :path names a host is reset" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(whereTo));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const absolute = try client.request("GET", "http://a.example/x", &.{}, true);
            try expect.equal(.protocol_error, (try client.answer(absolute)).reset.?);
            const id = try client.request("GET", "/x", &.{}, true);
            try expect.equal(@as(u10, 200), (try client.answer(id)).status);
        }
    }.inSim, .{});
}

test "a request that declares data and ends short of it is reset" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(h2Echo));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const short = try client.request("POST", "/echo", &.{.{ .name = "content-length", .value = "5" }}, true);
            try expect.equal(.protocol_error, (try client.answer(short)).reset.?);
            const cut = try client.request("POST", "/echo", &.{.{ .name = "content-length", .value = "5" }}, false);
            try client.data(cut, "four", false);
            var scratch: [64]u8 = undefined;
            try client.proto.writeHeaders(&client.writer.interface, cut, &.{.{ .name = "x-sum", .value = "1" }}, true, &scratch);
            try client.writer.interface.flush();
            try expect.equal(.protocol_error, (try client.answer(cut)).reset.?);
            const none = try client.request("POST", "/echo", &.{.{ .name = "content-length", .value = "0" }}, true);
            try expect.equal(@as(u10, 200), (try client.answer(none)).status);
        }
    }.inSim, .{});
}

/// A handler that answers only once its client is gone.
fn waitsForever(io: Io, request: *Request, _: *Response) anyerror!void {
    while (!try request.gone(io, .none)) {}
}

test "a client that reads no answer to what it sends has its connection ended, however fast it sends" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(waitsForever));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            // Once every stream it may have is open, each request more is
            // refused, which is a frame for the client to read.
            const get = "\x82\x84\x86\x41\x01a";
            const h2 = RawClient.h2;
            const w = &client.writer.interface;
            var sent: u31 = 0;
            const ended = while (sent < 300_000) : (sent += 1) {
                h2.writeFrame(w, .{ .len = get.len, .type = .headers, .flags = h2.Flags.end_headers | h2.Flags.end_stream, .stream = 2 * sent + 1 }, &.{get}) catch break true;
            } else false;
            try testing.expect(ended);
        }
    }.inSim, .{});
}

/// Answer `/echo` with the body, and anything else with a 404 that leaves
/// its body unread, once some of it has come.
fn echoOrNotFound(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/echo")) return h2Echo(io, request, response);
    _ = try request.carrier.stream.awaitReadable(io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    try io.sleep(.fromMilliseconds(5), .awake);
    response.status = .not_found;
    try response.send(io, "");
}

test "bodies no handler reads leave an HTTP/2 connection its whole window" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(echoOrNotFound));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            // The server's settings and the connection's window first.
            while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
            const body = try testing.allocator.alloc(u8, 200 << 10);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            // Twice the window in all, none of it read.
            const window: usize = @intCast(client.proto.send_window);
            for (0..2 * window / body.len) |_| {
                const id = try client.request("POST", "/none", &.{}, false);
                try client.data(id, body, true);
                try expect.equal(@as(u10, 404), (try client.answer(id)).status);
                client.proto.release(id);
            }
            const id = try client.request("POST", "/echo", &.{}, false);
            try client.data(id, body, true);
            const answer = try client.answer(id);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(body.len, answer.len);
        }
    }.inSim, .{});
}

/// Read a body whole at `/read`, and after ten seconds at `/late`; answer without it at
/// `/early`, a second later; elsewhere leave it unread until the client is gone.
fn readOrLeave(io: Io, request: *Request, response: *Response) anyerror!void {
    const is_late = std.mem.eql(u8, request.path, "/late");
    if (is_late) try io.sleep(.fromSeconds(10), .awake);
    if (is_late or std.mem.eql(u8, request.path, "/read")) {
        _ = try request.reader(io).discardRemaining();
        return response.send(io, "read");
    }
    if (std.mem.eql(u8, request.path, "/early")) {
        try io.sleep(.fromSeconds(1), .awake);
        return response.send(io, "unread");
    }
    _ = try request.carrier.stream.awaitGone(io, .none);
}

/// A connection's window of four streams'.
const four_streams: Server.Options = .{ .h2c = .only, .http2_settings = .{ .window = .literal("64KiB"), .connection_window = .literal("256KiB") } };
const one_stream: [64 << 10]u8 = @splat('x');
const two_connections: [512 << 10]u8 = @splat('x');

test "bodies that wait for their handlers stop an HTTP/2 connection's at its window, until they are read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, four_streams, .of(readOrLeave));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
            // Every byte the connection's window lets go, none of it read.
            for (0..4) |_| try client.data(try client.request("POST", "/late", &.{}, false), &one_stream, true);
            try test_io.io().sleep(.fromSeconds(1), .awake);
            try client.proto.ping(&client.writer.interface, "are you?".*);
            try client.writer.interface.flush();
            while (true) if (try client.next()) |event| if (event == .ping_ack) break;
            try expect.equal(@as(i64, 0), client.proto.send_window);
            // A request without a body is answered; one with a body waits for them.
            try expect.equal(@as(u10, 200), (try client.answer(try client.request("GET", "/read", &.{}, true))).status);
            const id = try client.request("POST", "/read", &.{}, false);
            const before = Io.Clock.awake.now(test_io.io());
            try client.upload(id, &one_stream);
            const seconds = before.durationTo(Io.Clock.awake.now(test_io.io())).toSeconds();
            try testing.expect(seconds >= 8 and seconds <= 9);
            try expect.equal(@as(u10, 200), (try client.answer(id)).status);
        }
    }.inSim, .{});
}

test "an HTTP/2 request that ends with its body unread gives the connection back what it held" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]enum { answered, reset }{ .answered, .reset }) |how| {
                const running = try Running.start(testing.allocator, four_streams, .of(readOrLeave));
                defer running.stop();
                var client: RawClient = undefined;
                try client.connect(running, .{});
                defer client.close();
                while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
                // Three windows of the connection's, none of it read.
                for (0..12) |_| {
                    const id = try client.request("POST", if (how == .answered) "/early" else "/none", &.{}, false);
                    while (client.proto.send_window < one_stream.len) _ = try client.next();
                    try client.data(id, &one_stream, false);
                    switch (how) {
                        .answered => try expect.equal(@as(u10, 200), (try client.answer(id)).status),
                        .reset => {
                            try client.proto.reset(&client.writer.interface, id, .cancel);
                            try client.writer.interface.flush();
                        },
                    }
                    client.proto.release(id);
                }
                const id = try client.request("POST", "/read", &.{}, false);
                try client.upload(id, &two_connections);
                try expect.equal(@as(u10, 200), (try client.answer(id)).status);
                // Whole again, but for what is not yet worth a frame.
                try testing.expect(client.proto.send_window >= 128 << 10);
            }
        }
    }.inSim, .{});
}

test "an HTTP/2 client that waits for the window hears of it as the request that held it ends, with nothing else to send" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for ([_]enum { answered, reset }{ .answered, .reset }) |how| {
                // One body holds the connection's whole window.
                const running = try Running.start(testing.allocator, .{ .h2c = .only, .http2_settings = .{ .window = .literal("64KiB"), .connection_window = .literal("64KiB") } }, .of(readOrLeave));
                defer running.stop();
                var client: RawClient = undefined;
                try client.connect(running, .{});
                defer client.close();
                while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
                const holds = try client.request("POST", if (how == .answered) "/early" else "/none", &.{}, false);
                try client.data(holds, &one_stream, false);
                // Its head has come before the other ends.
                const waits = try client.request("POST", "/read", &.{}, false);
                if (how == .reset) {
                    try test_io.io().sleep(.fromSeconds(1), .awake);
                    try client.proto.reset(&client.writer.interface, holds, .cancel);
                    try client.writer.interface.flush();
                }
                try client.upload(waits, &one_stream);
                try expect.equal(@as(u10, 200), (try client.answer(waits)).status);
            }
        }
    }.inSim, .{});
}

test "a body of a MiB comes whole over HTTP/2 before its handler reads, and sixteen on a connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(readOrLeave));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
            const body = try testing.allocator.alloc(u8, 1 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var ids: [16]u31 = undefined;
            // All of it goes with no word of the server's between.
            for (&ids) |*id| {
                id.* = try client.request("POST", "/late", &.{}, false);
                try client.data(id.*, body, true);
            }
            try expect.equal(@as(i64, 0), client.proto.send_window);
            // Their answers come together: the last one asked for need not be the last to come.
            var answered: usize = 0;
            while (answered < ids.len) if (try client.next()) |event| switch (event) {
                .headers => |head| {
                    try testing.expectEqualStrings("200", head.fields[0].value);
                    answered += 1;
                },
                else => {},
            };
        }
    }.inSim, .{});
}

test "an HTTP/2 connection with bodies unread below its window carries the others for as long as they are read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, four_streams, .of(readOrLeave));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
            for (0..3) |_| try client.data(try client.request("POST", "/none", &.{}, false), &one_stream, false);
            const body = try testing.allocator.alloc(u8, 4 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            const id = try client.request("POST", "/read", &.{}, false);
            try client.upload(id, body);
            try expect.equal(@as(u10, 200), (try client.answer(id)).status);
            // The three are held still.
            try testing.expect(client.proto.send_window <= one_stream.len);
        }
    }.inSim, .{});
}

/// A byte repeated, more of it than the writer's buffer holds.
fn padded(io: Io, _: *Request, response: *Response) anyerror!void {
    try (try response.writer(io)).splatByteAll('x', padding);
}
const padding = 100_000;

test "a byte repeated goes to an HTTP/2 stream many to a frame, and not in one for each time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(padded));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            _ = try client.request("GET", "/", &.{}, true);
            var got: usize = 0;
            var frames: usize = 0;
            while (true) switch ((try client.next()) orelse continue) {
                .data => |d| {
                    got += d.bytes.len;
                    frames += 1;
                    if (d.end_stream) break;
                },
                else => {},
            };
            try expect.equal(@as(usize, padding), got);
            try testing.expect(frames < 200);
        }
    }.inSim, .{});
}

test "a body past max_body is a 413 over HTTP/2 too, declared or not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .max_body = .literal("1KiB") }, .of(h2Echo));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const body: [1025]u8 = @splat('x');
            // Refused from its head, the body never sent.
            const declared = try client.request("POST", "/echo", &.{.{ .name = "content-length", .value = "1025" }}, false);
            try expect.equal(@as(u10, 413), (try client.answer(declared)).status);
            // Found out as it is read, and the client told to stop sending.
            const counted = try client.request("POST", "/echo", &.{}, false);
            try client.data(counted, &body, false);
            try expect.equal(@as(u10, 413), (try client.answer(counted)).status);
            try expect.equal(.no_error, (try client.answer(counted)).reset.?);
            const whole = try client.request("POST", "/echo", &.{}, false);
            try client.data(whole, body[0..1024], true);
            const answer = try client.answer(whole);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(@as(usize, 1024), answer.len);
        }
    }.inSim, .{});
}

/// Echo a request's body, or a taken-over stream's first byte.
fn echoOrTunnel(io: Io, request: *Request, response: *Response) anyerror!void {
    if (request.protocol == null) return h2Echo(io, request, response);
    const taken = try response.hijack(io);
    const byte = try taken.reader.takeByte();
    try taken.writer.writeByte(byte);
    try taken.flush();
}

test "a stream that moves nothing for the activity timeout is reset, and one taken over keeps its own time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .timeouts = .{ .activity = .fromMilliseconds(150) } }, .of(echoOrTunnel));
            defer running.stop();
            // The body never ends.
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const started = Io.Clock.awake.now(io);
            const unsent = try client.request("POST", "/echo", &.{}, false);
            try client.data(unsent, "some", false);
            try expect.equal(.cancel, (try client.answer(unsent)).reset.?);
            const took = started.durationTo(Io.Clock.awake.now(io));
            try testing.expect(took.nanoseconds >= 100 * std.time.ns_per_ms);
            try testing.expect(took.nanoseconds < 3 * std.time.ns_per_s);
            // A stream another protocol took over is quiet as long as that likes.
            const tunnel = try client.requestAs(&.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":protocol", .value = "echo" },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":authority", .value = "127.0.0.1" },
                .{ .name = ":path", .value = "/" },
            }, false);
            try io.sleep(.fromMilliseconds(600), .awake);
            try client.data(tunnel, "x", true);
            const echoed = try client.answer(tunnel);
            try expect.equal(@as(u10, 200), echoed.status);
            try expect.equal(@as(usize, 1), echoed.len);
            try expect.equal(null, echoed.reset);
            // The answer has no window to go into.
            var shut: RawClient = undefined;
            try shut.connect(running, .{ .initial_window_size = 0 });
            defer shut.close();
            const unread = try shut.request("GET", "/x", &.{}, true);
            const answer = try shut.answer(unread);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(.cancel, answer.reset.?);
        }
    }.inSim, .{});
}

const form_boundary = "the-boundary-between-the-parts-of-a-form-as-browsers-write-it";

/// Answers with each part of the request's form, its name and its data.
fn formed(io: Io, request: *Request, response: *Response) anyerror!void {
    const multipart = @import("uplink.wire").multipart;
    const in = request.reader(io);
    // A look at the body takes nothing from it.
    try expect.equal(@as(u8, '-'), try in.peekByte());
    var head_buffer: [256]u8 = undefined;
    var part_buffer: [64]u8 = undefined;
    var form: multipart.Reader = .init(in, form_boundary, &head_buffer, &part_buffer);
    const w = try response.writer(io);
    while (try form.next()) |part| {
        try w.print("{s}=", .{part.name});
        _ = try form.body().streamRemaining(w);
        try w.writeByte(';');
    }
    try response.end(io);
}

test "a request's body is read through a buffer over HTTP/1.1 and HTTP/2, a form in its parts" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const running = try Running.start(gpa, .{ .h2c = .alongside_http1, .limits = .{ .max_head = .literal("64KiB"), .max_fields = 100 } }, .of(formed));
            defer running.stop();
            const delimiter = "--" ++ form_boundary;
            const long: [20_000]u8 = @splat('x');
            const body = delimiter ++ "\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n" ++
                delimiter ++ "\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n" ++ long ++ "\r\n" ++ delimiter ++ "--\r\n";
            // A head that leaves its buffer little room, and one that takes
            // a larger buffer.
            const filler: [32 << 10]u8 = @splat('f');
            for ([_]Client.Options{ .{}, .{ .http2 = .prior_knowledge } }) |options| for ([_]usize{ 1, 2900, filler.len }) |len| {
                var client: Client = .init(gpa, options);
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var response = try client.send(io, .{
                    .method = .post,
                    .url = running.url(&buf, "/"),
                    .headers = &.{.{ .name = "X-Filler", .value = filler[0..len] }},
                    .body = .{ .bytes = body },
                });
                defer response.deinit(io);
                const got = try response.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(got);
                try testing.expectEqualStrings("a=one;b=" ++ long ++ ";", got);
            };
        }
    }.inSim, .{});
}

/// Looks at a stream's first bytes, then takes it over and echoes four.
fn lookedAt(io: Io, request: *Request, response: *Response) anyerror!void {
    _ = try request.reader(io).peekByte();
    const taken = try response.hijack(io);
    // What it looked at is there to read: nothing is waited for.
    try expect.equal(.ready, try taken.awaitReadable(io, .{ .duration = .{ .raw = .zero, .clock = .awake } }));
    try testing.expectEqualStrings("what", try taken.reader.take(4));
    try taken.writer.writeAll("what");
    try taken.flush();
}

test "a stream taken over begins with what its reader had looked at" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(lookedAt));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const tunnel = try client.requestAs(&.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":protocol", .value = "echo" },
                .{ .name = ":scheme", .value = "http" },
                .{ .name = ":authority", .value = "127.0.0.1" },
                .{ .name = ":path", .value = "/" },
            }, false);
            try client.data(tunnel, "wh", false);
            try test_io.io().sleep(.fromMilliseconds(50), .awake);
            try client.data(tunnel, "at", true);
            const echoed = try client.answer(tunnel);
            try expect.equal(@as(u10, 200), echoed.status);
            try expect.equal(@as(usize, 4), echoed.len);
        }
    }.inSim, .{});
}

/// Handlers under way at once, and the most there were.
const Crowd = struct {
    var now: u32 = 0;
    var most: u32 = 0;

    fn handle(io: Io, _: *Request, response: *Response) anyerror!void {
        now += 1;
        defer now -= 1;
        most = @max(most, now);
        try io.sleep(.fromSeconds(1), .awake);
        try response.send(io, "");
    }
};

test "no more handlers run for a connection than the streams it may have, whatever became of their streams" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]bool{ false, true }) |cancels| {
                errdefer std.debug.print("cancels: {}\n", .{cancels});
                Crowd.now = 0;
                Crowd.most = 0;
                const running = try Running.start(testing.allocator, .{ .h2c = .only, .cancel_gone = cancels }, .of(Crowd.handle));
                defer running.stop();
                var client: RawClient = undefined;
                try client.connect(running, .{});
                defer client.close();
                // The client leaves each stream as soon as it has asked.
                const get = "\x82\x84\x86\x41\x01a";
                const h2 = RawClient.h2;
                var id: u31 = 1;
                for (0..150) |_| {
                    try client.frame(.headers, h2.Flags.end_headers | h2.Flags.end_stream, id, get);
                    try client.frame(.rst_stream, 0, id, "\x00\x00\x00\x08");
                    id += 2;
                }
                try io.sleep(.fromMilliseconds(500), .awake);
                try expect.equal(@as(u32, if (cancels) 0 else 100), Crowd.now);
                // Once they return the connection answers as before.
                try io.sleep(.fromSeconds(1), .awake);
                try client.frame(.headers, h2.Flags.end_headers | h2.Flags.end_stream, id, get);
                try io.sleep(.fromMilliseconds(500), .awake);
                try expect.equal(@as(u32, 1), Crowd.now);
                if (cancels) try testing.expect(Crowd.most <= 100) else try expect.equal(@as(u32, 100), Crowd.most);
            }
        }
    }.inSim, .{});
}

test "an HTTP/2 connection says its preface and ends what frame it begins in time, or is closed" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const Case = struct { timeouts: Server.Timeouts, begin: ?[]const u8 };
            const cases = [_]Case{
                // Nothing at all.
                .{ .timeouts = .{ .head = .fromMilliseconds(150) }, .begin = null },
                // A header block, begun and left; one that goes on, no
                // frame of it cut short.
                .{ .timeouts = .{ .head = .fromMilliseconds(150) }, .begin = "\x00\x40\x00\x01\x04\x00\x00\x00\x01" },
                .{ .timeouts = .{ .head = .fromMilliseconds(150) }, .begin = "\x00\x00\x01\x01\x00\x00\x00\x00\x01\x82" },
                // Data for no stream, begun and left.
                .{ .timeouts = .{ .idle = .fromMilliseconds(150) }, .begin = "\x00\x40\x00\x00\x00\x00\x00\x00\x01" },
            };
            for (cases) |case| {
                const running = try Running.start(gpa, .{ .h2c = .only, .timeouts = case.timeouts }, .of(h2Echo));
                defer running.stop();
                const stream = try dialRaw(running);
                const started = Io.Clock.awake.now(io);
                if (case.begin) |bytes| {
                    var client: RawClient = undefined;
                    try client.over(stream, .{});
                    defer client.close();
                    // Its answer to the server's settings goes before them, not among them.
                    while (!client.proto.remote_known) _ = try client.next();
                    try client.writer.interface.writeAll(bytes);
                    try client.writer.interface.flush();
                    try expect.equal(null, try client.ended());
                } else {
                    defer stream.close(io);
                    const got, _ = try readToEnd(stream, gpa);
                    gpa.free(got);
                }
                const took = started.durationTo(Io.Clock.awake.now(io));
                try testing.expect(took.nanoseconds >= 100 * std.time.ns_per_ms);
                try testing.expect(took.nanoseconds < 5 * std.time.ns_per_s);
            }
        }
    }.inSim, .{});
}

test "an HTTP/2 connection is idle from its last stream's end, and as long as one is open it is not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only, .timeouts = .{ .idle = .fromMilliseconds(50) } }, .of(slow));
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            // The answer takes four times the idle timeout.
            const id = try client.request("GET", "/", &.{}, true);
            try expect.equal(@as(u10, 200), (try client.answer(id)).status);
            const answered = Io.Clock.awake.now(io);
            try expect.equal(null, try client.ended());
            const took = answered.durationTo(Io.Clock.awake.now(io));
            try testing.expect(took.nanoseconds >= 30 * std.time.ns_per_ms);
            try testing.expect(took.nanoseconds < 5 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

test "shutdown ends an HTTP/2 connection with no stream open at once" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(hello));
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const id = try client.request("GET", "/", &.{}, true);
            try expect.equal(@as(u10, 200), (try client.answer(id)).status);
            try io.sleep(.fromMilliseconds(100), .awake);
            const started = Io.Clock.awake.now(io);
            running.halt();
            const took = started.durationTo(Io.Clock.awake.now(io));
            running.free();
            try testing.expect(took.nanoseconds < std.time.ns_per_s);
            _ = try client.ended();
        }
    }.inSim, .{});
}

test "shutdown lets an HTTP/2 stream under way finish, says so, and ends the connection its client leaves open" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const running = try Running.start(testing.allocator, .{ .h2c = .only }, .of(slow));
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const id = try client.request("GET", "/", &.{}, true);
            while (running.server.stats(io).requests == 0) try io.sleep(.fromMilliseconds(1), .awake);
            const Stop = struct {
                fn run(r: *Running) Io.Cancelable!void {
                    r.halt();
                }
            };
            const started = Io.Clock.awake.now(io);
            var stopping = io.concurrent(Stop.run, .{running}) catch return error.SkipZigTest;
            const answer = try client.answer(id);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(@as(usize, "late but whole".len), answer.len);
            try expect.equal(.no_error, (try client.ended()).?);
            try stopping.await(io);
            const took = started.durationTo(Io.Clock.awake.now(io));
            running.free();
            // The answer's time and the linger's, well short of the shutdown's.
            try testing.expect(took.nanoseconds < 5 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

test "with no task to spare an HTTP/2 stream's handler reads its body and writes past its window" {
    // On the system's sockets, as the HTTP/1.1 connection's test above.
    const base = test_io.io();
    const gpa = testing.allocator;
    var serial: Serial = .init(base, 0);
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
    defer listener.deinit(base);
    const stream = try listener.socket.address.connect(base, .{ .mode = .stream });
    var client: RawClient = undefined;
    try client.over(stream, .{});
    const accepted = try listener.accept(base);
    var server: Server = .init(gpa, .of(h2Echo), .{ .h2c = .only });
    defer server.deinit(base);
    var serving = try base.concurrent(Server.serveConnection, .{ &server, serial.io(), accepted });
    defer serving.await(base);
    // The client's end is what ends the connection.
    defer client.close();
    while (client.proto.send_window == 65535 or !client.proto.remote_known) _ = try client.next();
    const body = try gpa.alloc(u8, 200 << 10);
    defer gpa.free(body);
    @memset(body, 'x');
    for (0..2) |_| {
        const id = try client.request("POST", "/echo", &.{}, false);
        // The handler waits for its body before any of it is sent.
        try base.sleep(.fromMilliseconds(20), .awake);
        try client.data(id, body, true);
        const answer = try client.answer(id);
        try expect.equal(@as(u10, 200), answer.status);
        try expect.equal(body.len, answer.len);
        client.proto.release(id);
    }
}

/// What `inFull` answers with. In the function it was a copy on the task's stack in a Debug build for x86-64, four times
/// the stack's size.
const mebibyte: [1 << 20]u8 = @splat('w');

/// Answers in full: a few bytes, a thousand, or a mebibyte.
fn inFull(io: Io, request: *Request, response: *Response) anyerror!void {
    const n: usize = if (std.mem.eql(u8, request.path, "/small")) 5 else if (std.mem.eql(u8, request.path, "/thousand")) 1000 else mebibyte.len;
    try response.send(io, mebibyte[0..n]);
}

test "with no task to spare a request's time ends the write of an HTTP/2 answer its client does not take" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            var serial: Serial = .init(base, 0);
            var seamed: test_io.Seamed = .{};
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var client: RawClient = undefined;
            try client.over(try listener.socket.address.connect(base, .{ .mode = .stream }), .{ .initial_window_size = std.math.maxInt(u31) });
            defer client.close();
            // Windows that hold the whole answer, which is more than the
            // socket's buffers do.
            try client.frame(.window_update, 0, 0, &.{ 0x7f, 0, 0, 0 });
            const accepted = try listener.accept(base);
            var server: Server = .init(testing.allocator, .of(inFull), .{ .h2c = .only, .timeouts = .{ .activity = null, .request = .fromMilliseconds(300) } });
            defer server.deinit(base);
            _ = try client.request("GET", "/", &.{}, true);
            const started = Io.Clock.awake.now(base);
            var serving = base.concurrent(Server.serveConnection, .{ &server, seamed.over(serial.io()), accepted }) catch return error.SkipZigTest;
            serving.await(base);
            const took = started.durationTo(Io.Clock.awake.now(base));
            try testing.expect(took.nanoseconds >= 300 * std.time.ns_per_ms);
            try testing.expect(took.nanoseconds < 5 * std.time.ns_per_s);
        }
    }.inSim, .{});
}

test "an HTTP/2 answer known whole goes in one write, its head and its body" {
    // On the system's sockets, as the test above.
    const base = test_io.io();
    var writes: Writes = .init(base, .init(0));
    var serial: Serial = .init(writes.io(), 0);
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
    defer listener.deinit(base);
    var client: RawClient = undefined;
    try client.over(try listener.socket.address.connect(base, .{ .mode = .stream }), .{});
    const accepted = try listener.accept(base);
    // A write with a limit goes another way where there is no task to spare.
    var server: Server = .init(testing.allocator, .of(inFull), .{ .h2c = .only, .timeouts = .{ .activity = null } });
    defer server.deinit(base);
    var serving = try base.concurrent(Server.serveConnection, .{ &server, serial.io(), accepted });
    defer serving.await(base);
    defer client.close();
    try expect.equal(@as(usize, 5), (try client.answer(try client.request("GET", "/small", &.{}, true))).len);
    // The settings' answers are written by the time the next request is.
    try base.sleep(.fromMilliseconds(20), .awake);
    writes.state.store(0, .monotonic);
    try expect.equal(@as(usize, 5), (try client.answer(try client.request("GET", "/small", &.{}, true))).len);
    try expect.equal(@as(u32, 1), writes.state.load(.monotonic));
}

/// Counts the positional reads an `Io`'s files are asked for.
const PositionalReads = @import("shakedown").Layer(std.atomic.Value(u32), .{
    .fileReadPositional = struct {
        fn fileReadPositional(userdata: ?*anyopaque, from: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
            const layer = PositionalReads.of(userdata);
            _ = layer.state.fetchAdd(1, .monotonic);
            return layer.base.vtable.fileReadPositional(layer.base.userdata, from, data, offset);
        }
    }.fileReadPositional,
});

test "a large file is read and written in large steps" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const base = test_io.io();
            const dir = try Io.Dir.cwd().createDirPathOpen(base, "large", .{});
            defer dir.close(base);
            const text = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(text);
            for (text, 0..) |*c, i| c.* = @truncate((i *% 7) >> 3);
            try dir.writeFile(base, .{ .sub_path = "a.bin", .data = text });
            var files: server_ns.Files = .init(dir, .{});
            var writes: Writes = .init(base, .init(0));
            var reads: PositionalReads = .init(writes.io(), .init(0));
            var seamed: test_io.Seamed = .{};
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            const client = try listener.socket.address.connect(base, .{ .mode = .stream });
            defer client.close(base);
            const accepted = try listener.accept(base);
            var server: Server = .init(gpa, files.handler(), .{});
            defer server.deinit(base);
            var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(reads.io()), accepted });
            defer serving.await(base);
            var wbuf: [256]u8 = undefined;
            var w = client.writer(base, &wbuf);
            try w.interface.writeAll("GET /a.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            try w.interface.flush();
            var rbuf: [4096]u8 = undefined;
            var r = client.reader(base, &rbuf);
            const answer = try r.interface.allocRemaining(gpa, .limited(2 << 20));
            defer gpa.free(answer);
            try testing.expect(std.mem.endsWith(u8, answer, text));
            try testing.expect(reads.state.load(.monotonic) <= 16);
            // A write the socket takes in part is one more; 52 of them at least
            // in steps of 4 KiB.
            try testing.expect(writes.state.load(.monotonic) <= 40);
        }
    }.inSim, .{});
}

test "a window that opens for one HTTP/2 stream wakes that stream, and none of the others waiting" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const h2 = RawClient.h2;
            const base = test_io.io();
            var wakes: Wakes = .init(base, .init(0));
            var seamed: test_io.Seamed = .{};
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var client: RawClient = undefined;
            try client.over(try listener.socket.address.connect(base, .{ .mode = .stream }), .{ .initial_window_size = 0 });
            const accepted = try listener.accept(base);
            var server: Server = .init(testing.allocator, .of(inFull), .{ .h2c = .only });
            defer server.deinit(base);
            var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(wakes.io()), accepted });
            defer serving.await(base);
            defer client.close();
            // Six answers wait, each with its head gone and its window shut.
            var first: u31 = 0;
            for (0..6) |i| {
                const id = try client.request("GET", "/thousand", &.{}, true);
                if (i == 0) first = id;
            }
            var heads: usize = 0;
            while (heads != 6) if (try client.next()) |e| {
                if (e == .headers) heads += 1;
            };
            try base.sleep(.fromMilliseconds(20), .awake);
            wakes.state.store(0, .monotonic);
            // The first's window opens by ten bytes at a time.
            const r = &client.reader.interface;
            r.toss(client.taken);
            client.taken = 0;
            const rounds = 20;
            for (0..rounds) |_| {
                try client.frame(.window_update, 0, first, &.{ 0, 0, 0, 10 });
                while (true) {
                    const head = h2.Head.parse((try r.take(h2.head_len))[0..h2.head_len]);
                    try r.discardAll(head.len);
                    if (head.type != .data) continue;
                    try expect.equal(first, head.stream);
                    try expect.equal(@as(usize, 10), head.len);
                    break;
                }
            }
            // The stream and the sending task, and a lock's now and then: eight
            // and more when every task on the connection wakes.
            try testing.expect(wakes.state.load(.monotonic) <= 4 * rounds);
        }
    }.inSim, .{});
}

test "an HTTP/2 connection at rest gives back what a large answer took" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var counting: @import("shakedown").alloc.Counting = .init(gpa);
            const running = try Running.start(counting.allocator(), .{ .h2c = .alongside_http1 }, .of(inFull));
            defer running.stop();
            var client = h2Client(gpa);
            defer client.deinit(io);
            var before: usize = 0;
            for ([_][]const u8{ "/small", "/large" }) |path| {
                var buf: [64]u8 = undefined;
                {
                    var response = try client.send(io, .{ .url = running.url(&buf, path) });
                    defer response.deinit(io);
                    _ = try response.reader(io).discardRemaining();
                }
                try io.sleep(.fromMilliseconds(20), .awake);
                if (before == 0) before = counting.live_bytes;
            }
            try testing.expect(counting.live_bytes <= before + (32 << 10));
        }
    }.inSim, .{});
}

/// An `Io` that has as many tasks to spare for groups as its state says.
const Sparing = @import("shakedown").Layer(std.atomic.Value(u32), .{
    .groupConcurrent = struct {
        fn groupConcurrent(userdata: ?*anyopaque, group: *Io.Group, context: []const u8, alignment: std.mem.Alignment, begin: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            const layer = Sparing.of(userdata);
            if (layer.state.load(.monotonic) == 0) return error.ConcurrencyUnavailable;
            _ = layer.state.fetchSub(1, .monotonic);
            return layer.base.vtable.groupConcurrent(layer.base.userdata, group, context, alignment, begin);
        }
    }.groupConcurrent,
});

test "a stream there is no task left to answer is refused, and those that have one go on" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            // Tasks for all until the first stream has its own. How many that
            // takes is the system's: a read's deadline may be kept by one.
            var sparing: Sparing = .init(base, .init(std.math.maxInt(u32)));
            var seamed: test_io.Seamed = .{};
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var client: RawClient = undefined;
            try client.over(try listener.socket.address.connect(base, .{ .mode = .stream }), .{});
            const accepted = try listener.accept(base);
            var server: Server = .init(testing.allocator, .of(h2Echo), .{ .h2c = .only });
            defer server.deinit(base);
            var serving = try base.concurrent(Server.serveConnection, .{ &server, seamed.over(sparing.io()), accepted });
            defer serving.await(base);
            defer client.close();
            const first = try client.request("POST", "/echo", &.{}, false);
            while (server.stats(base).requests == 0) try base.sleep(.fromMilliseconds(1), .awake);
            sparing.state.store(0, .monotonic);
            const second = try client.request("POST", "/echo", &.{}, false);
            try expect.equal(.refused_stream, (try client.answer(second)).reset.?);
            try client.data(first, "whole", true);
            const answer = try client.answer(first);
            try expect.equal(@as(u10, 200), answer.status);
            try expect.equal(@as(usize, 5), answer.len);
        }
    }.inSim, .{});
}

test "an HTTP/2 request is routed by its host field when it has no authority, and names one host" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const Router = @import("Router.zig");
            var router: Router = .init(gpa);
            defer router.deinit();
            try router.add("GET example.com/", .of(hello));
            const running = try Running.start(gpa, .{ .h2c = .only }, router.handler());
            defer running.stop();
            var client: RawClient = undefined;
            try client.connect(running, .{});
            defer client.close();
            const cases = [_]struct { ?[]const u8, ?[]const u8, u10 }{
                .{ null, "example.com", 200 },
                .{ "example.com", null, 200 },
                .{ "example.com", "Example.com:80", 200 },
                .{ "other.example", null, 404 },
                .{ "example.com", "other.example", 400 },
                .{ "example.com,other.example", null, 400 },
                .{ null, "example.com/a", 400 },
            };
            for (cases) |case| {
                const authority, const field, const status = case;
                var head: [5]RawClient.hpack.Field = undefined;
                head[0..3].* = .{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":path", .value = "/" } };
                var n: usize = 3;
                if (authority) |a| {
                    head[n] = .{ .name = ":authority", .value = a };
                    n += 1;
                }
                if (field) |f| {
                    head[n] = .{ .name = "host", .value = f };
                    n += 1;
                }
                const id = try client.requestAs(head[0..n], true);
                try expect.equal(status, (try client.answer(id)).status);
            }
        }
    }.inSim, .{});
}

/// Says who asked, and whether over TLS.
fn asker(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    if (request.remote) |r| try w.print("{f}", .{r}) else try w.writeAll("none");
    try w.print(" {}", .{request.secure});
    try response.end(io);
}

/// Keeps why connections were refused for their PROXY header.
const Unproxied = struct {
    observer: Server.Observer = .{ .eventFn = hear },
    names: [64]u8 = undefined,
    len: usize = 0,

    fn hear(o: *Server.Observer, event: Server.Observer.Event) void {
        const r: *Unproxied = @alignCast(@fieldParentPtr("observer", o));
        if (event == .proxy_refused) r.len += (std.mem.print(r.names[r.len..], "{s}|", .{event.proxy_refused.error_name}) catch unreachable).len; // unreachable: each test refuses one
    }
};

test "the PROXY protocol says who asked, from the balancers named and from no one else" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const request = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
            const v2 = "\r\n\r\n\x00\r\nQUIT\n" ++ "\x21\x11\x00\x11" ++ "\xc0\x00\x02\x01" ++ "\xc6\x33\x64\x01" ++ "\xdc\x04" ++ "\x01\xbb" ++ "\x04\x00\x02ab";
            const Case = struct { sent: []const u8, said: ?[]const u8, refused: []const u8 = "", from: []const u8 = "127.0.0.0/8" };
            for ([_]Case{
                .{ .sent = "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n" ++ request, .said = "192.0.2.1:56324 false" },
                .{ .sent = "PROXY TCP6 2001:db8::1 2001:db8::2 56324 443\r\n" ++ request, .said = "[2001:db8::1]:56324 false" },
                .{ .sent = v2 ++ request, .said = "192.0.2.1:56324 false" },
                .{ .sent = "PROXY UNKNOWN\r\n" ++ request, .said = "127.0.0.1:" },
                .{ .sent = request, .said = null, .refused = "InvalidProxyHeader|" },
                .{ .sent = "PROXY TCP4 192.0.2.1", .said = null, .refused = "TimedOut|" },
                .{ .sent = "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n" ++ request, .said = null, .refused = "NotTrusted|", .from = "10.0.0.0/8" },
            }, 0..) |case, i| {
                errdefer std.debug.print("case: {d}\n", .{i});
                var refusals: Unproxied = .{};
                const running = try Running.start(gpa, .{ .observer = &refusals.observer, .proxy_protocol = .{ .ranges = &.{try .parse(case.from)} } }, .of(asker));
                defer running.stop();
                const got = try running.raw(gpa, case.sent);
                defer gpa.free(got);
                if (case.said) |said| {
                    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
                    const body = got[std.mem.find(u8, got, "\r\n\r\n").? + 4 ..];
                    try testing.expect(std.mem.startsWith(u8, body, said));
                } else try expect.equal(@as(usize, 0), got.len);
                try testing.expectEqualStrings(case.refused, refusals.names[0..refusals.len]);
            }
        }
    }.inSim, .{});
}

/// One connection carried on to `port` as a balancer does: `header`, then
/// each side's bytes.
fn balance(io: Io, listener: *Io.net.Server, port: u16, header: []const u8) anyerror!void {
    const in = try listener.accept(io);
    defer in.close(io);
    const out = try (try Io.net.IpAddress.parse("127.0.0.1", port)).connect(io, .{ .mode = .stream });
    defer out.close(io);
    var up = try io.concurrent(carry, .{ io, in, out, header });
    // Its end is the client's, which is no failure here.
    defer up.cancel(io) catch {};
    carry(io, out, in, "") catch {};
}

fn carry(io: Io, from: Io.net.Stream, to: Io.net.Stream, first: []const u8) anyerror!void {
    var in: [1024]u8 = undefined;
    var out: [1024]u8 = undefined;
    var r = from.reader(io, &in);
    var w = to.writer(io, &out);
    try w.interface.writeAll(first);
    while (true) {
        try w.interface.flush();
        _ = try r.interface.stream(&w.interface, .limited(out.len));
    }
}

test "the PROXY protocol's header comes before TLS, and HTTP/2 hears who asked too" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            const running = try Running.start(gpa, .{ .tls = .{ .credentials = .{ .fixed = &pki.credentials } }, .proxy_protocol = .{ .ranges = &.{.of("127.0.0.1")} } }, .of(asker));
            defer running.stop();
            for ([_]Http2{ .off, .negotiate }) |http2| {
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
                defer listener.deinit(io);
                var balancer = try io.concurrent(balance, .{ io, &listener, running.port, "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n" });
                // Its end is the client's, which is no failure here.
                defer balancer.cancel(io) catch {};
                var client: Client = .init(gpa, .{ .http2 = http2, .tls = .{ .trust = pki.trust } });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .url = try std.mem.print(&buf, "https://127.0.0.1:{d}/", .{listener.socket.address.getPort()}) });
                defer response.deinit(io);
                try expect.equal(@as(@TypeOf(response.version), if (http2 == .off) .http1_1 else .h2), response.version);
                const body = try response.collect(gpa, io, .limited(64));
                defer gpa.free(body);
                try testing.expectEqualStrings("192.0.2.1:56324 true", body);
            }
        }
    }.inSim, .{});
}

/// Gives what comes back as it comes, read in one task and answered in another, and the
/// request's trailer after it. At `/ticks` five pieces of its own go first, 20 s apart.
fn converse(io: Io, request: *Request, response: *Response) anyerror!void {
    try request.bothWays(io);
    var room: [16 << 10]u8 = undefined;
    var between: Io.Queue(u8) = .init(&room);
    const Reading = struct {
        fn run(within: Io, from: *Io.Reader, to: *Io.Queue(u8)) anyerror!void {
            defer to.close(within);
            while (true) {
                const came = from.peekGreedy(1) catch |err| {
                    if (err == error.EndOfStream) return;
                    return err;
                };
                try to.putAll(within, came);
                from.toss(came.len);
            }
        }
    };
    var reading = try io.concurrent(Reading.run, .{ io, request.reader(io), &between });
    // Where the answer fails, why the reading ended is no matter.
    defer reading.cancel(io) catch {};
    const w = try response.writer(io);
    try response.flush(io);
    if (std.mem.eql(u8, request.path, "/ticks")) for (0..5) |_| {
        try io.sleep(.fromSeconds(20), .awake);
        try w.writeAll("tick");
        try response.flush(io);
    };
    var piece: [4 << 10]u8 = undefined;
    while (between.get(io, &piece, 1)) |n| {
        try w.writeAll(piece[0..n]);
        try response.flush(io);
    } else |err| if (err == error.Canceled) return err;
    try reading.await(io);
    if (request.trailers()) |t| for (t.fields) |f| try response.trailer(f.name, f.value);
    try response.end(io);
}

test "one task writes a body while another reads the answer to it, at the client and at the server, over either version" {
    try test_io.simulated(struct {
        const known: Request_.Trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "known" }} };

        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const bytes = try gpa.alloc(u8, 4 << 20);
            defer gpa.free(bytes);
            for (bytes, 0..) |*b, i| b.* = @truncate(i % 251);
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(converse));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off, .timeouts = .{ .activity = .fromSeconds(30) } });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                try eachInTurn(io, &client, running.url(&buf, "/"), 0);
                // One way is silent for longer than any wait may be, while the other is not.
                try eachInTurn(io, &client, running.url(&buf, "/ticks"), 5);
                try atOnce(io, &client, running.url(&buf, "/"), bytes);
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
                try expect.equal(@as(u32, 0), client.stats().in_use);
            }
        }

        /// Each piece is answered before the next is sent, and the head before the first.
        fn eachInTurn(io: Io, client: *Client, url: []const u8, ticks: usize) !void {
            var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .both_ways = true } }, .trailers = known });
            defer out.deinit(io);
            try out.flush(io);
            var response = try out.receive(io);
            defer response.deinit(io);
            const from = response.reader(io);
            for (0..ticks) |_| try testing.expectEqualStrings("tick", try from.take(4));
            for ([_][]const u8{ "one,", "two,", "six." }) |piece| {
                try out.writer().writeAll(piece);
                try out.flush(io);
                try testing.expectEqualStrings(piece, try from.take(4));
            }
            try out.end(io);
            try expect.equal(@as(usize, 0), try from.discardRemaining());
            try testing.expectEqualStrings("known", response.trailers().?.get("x-sum").?);
        }

        /// More than all the buffers and windows on the way take.
        fn atOnce(io: Io, client: *Client, url: []const u8, bytes: []const u8) !void {
            const gpa = testing.allocator;
            var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = bytes.len, .both_ways = true } } });
            defer out.deinit(io);
            const Writing = struct {
                fn run(to: *@import("../client/Outgoing.zig"), within: Io, all: []const u8) anyerror!void {
                    try to.writer().writeAll(all);
                    try to.end(within);
                }
            };
            var writing = try io.concurrent(Writing.run, .{ &out, io, bytes });
            // Before the response is let go of; a failure to write is told below.
            errdefer writing.cancel(io) catch {};
            var response = try out.receive(io);
            defer response.deinit(io);
            const back = response.collect(gpa, io, .limited(bytes.len + 1)) catch |err| {
                writing.cancel(io) catch |why| std.debug.print("the body: {t}\n", .{why});
                return err;
            };
            defer gpa.free(back);
            try writing.await(io);
            try expect.equalSlices(u8, bytes, back);
        }
    }.inSim, .{});
}

/// Answers without a look at the body: a refusal at `/full`, else a success.
fn curt(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/full")) response.status = .payload_too_large;
    try response.send(io, "said");
}

test "an answer is heard while the body waits for more, and one the server has no use for is left" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| for ([_][]const u8{ "/full", "/brief" }) |path| {
                errdefer std.debug.print("HTTP/2: {}, {s}\n", .{ http2, path });
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(curt));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var out = try client.begin(io, .{ .method = .post, .url = running.url(&buf, path), .body = .{ .streamed = .{ .both_ways = true } } });
                defer out.deinit(io);
                try out.writer().writeAll("some");
                try out.flush(io);
                const before = Io.Clock.awake.now(io);
                {
                    var response = try out.receive(io);
                    defer response.deinit(io);
                    try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 100);
                    const is_refused = path[1] == 'f';
                    try expect.equal(if (is_refused) std.http.Status.payload_too_large else .ok, response.status);
                    try expect.equal(is_refused, out.isLeft());
                    const said = try response.collect(gpa, io, .limited(64));
                    defer gpa.free(said);
                    try testing.expectEqualStrings("said", said);
                    // Of a success the caller says so.
                    out.leave(io);
                    try testing.expect(out.answered());
                    try out.writer().writeAll("which goes nowhere");
                    try out.end(io);
                }
                try expect.failure(error.ExchangeOver, out.receive(io));
                // The connection goes on where the version has a way to say it, and no
                // half of a body is taken for the next request where it has none.
                var next = try client.send(io, .{ .url = running.url(&buf, "/") });
                defer next.deinit(io);
                try expect.equal(std.http.Status.ok, next.status);
                try expect.equal(@as(u64, if (http2) 1 else 2), client.stats().connections_opened);
            };
        }
    }.inSim, .{});
}

test "a body that is given up fails its answer, and the server does not take it for whole" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                const running = try Running.start(gpa, .{ .h2c = if (http2) .only else .off }, .of(converse));
                defer running.stop();
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var buf: [64]u8 = undefined;
                var out = try client.begin(io, .{ .method = .post, .url = running.url(&buf, "/"), .body = .{ .streamed = .{ .both_ways = true } } });
                defer out.deinit(io);
                const Writing = struct {
                    fn run(to: *@import("../client/Outgoing.zig"), within: Io) anyerror!void {
                        try to.writer().writeAll("one,");
                        try to.flush(within);
                        try within.sleep(.fromSeconds(1), .awake);
                        to.giveUp(within);
                    }
                };
                var writing = try io.concurrent(Writing.run, .{ &out, io });
                // Told by the answer.
                errdefer writing.cancel(io) catch {};
                var response = try out.receive(io);
                defer response.deinit(io);
                // The one that writes ends before the response is let go of.
                errdefer writing.cancel(io) catch {};
                const from = response.reader(io);
                try testing.expectEqualStrings("one,", try from.take(4));
                // It waits for more now, and is not left to wait.
                try expect.failure(error.ReadFailed, from.take(4));
                try writing.await(io);
            }
        }
    }.inSim, .{});
}
