//! HTTP over a Windows named pipe between uplink's own client and server:
//! the server on a pipe listener, the client by `Dial.named_pipe`, the
//! connection kept between requests as a socket's is. Off Windows the
//! client says the system has none.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const reactor = @import("reactor");
const test_io = @import("testing/io.zig");
const sync = @import("sync.zig");
const Client = @import("client/Client.zig");
const Server = @import("server/Server.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");

test "off Windows a named pipe is refused by name, nothing sent" {
    if (builtin.target.os.tag == .windows) return error.SkipZigTest;
    const io = test_io.io();
    var client: Client = .init(testing.allocator, .{ .dial = .{ .named_pipe = "\\\\.\\pipe\\uplink-test" } });
    defer client.deinit(io);
    try expect.failure(error.NamedPipeUnsupported, client.send(io, .{ .url = "http://daemon/v1.45/version" }));
}

/// Answer with the path asked for, and whether the peer had an address.
fn named(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.header("X-Remote", if (request.remote == null) "none" else "ip");
    try response.send(io, request.path);
}

test "a client and a server speak HTTP over a named pipe, the connection kept" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = test_io.io();
    var random: [8]u8 = undefined;
    io.random(&random);
    var name_buffer: [64]u8 = undefined;
    const name = try std.mem.print(&name_buffer, "\\\\.\\pipe\\uplink-test-{x}", .{&random});
    var listener = try reactor.net.listenPipe(io, name, .{ .security = .{ .sddl = "D:P(A;;GA;;;OW)(A;;GA;;;SY)" } });
    defer listener.deinit(io);
    var server: Server = .init(gpa, .of(named), .{});
    defer server.deinit(io);
    var serving = io.concurrent(Server.servePipe, .{ &server, io, &listener }) catch return error.SkipZigTest;
    defer {
        server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        serving.await(io) catch {};
    }
    var client: Client = .init(gpa, .{ .dial = .{ .named_pipe = name } });
    defer client.deinit(io);
    for ([_][]const u8{ "/v1.45/version", "/v1.45/info" }) |path| {
        var url_buffer: [64]u8 = undefined;
        var response = try client.send(io, .{ .url = try std.mem.print(&url_buffer, "http://docker{s}", .{path}) });
        defer response.deinit(io);
        try expect.equal(std.http.Status.ok, response.status);
        try testing.expectEqualStrings("none", response.headers.get("x-remote").?);
        const body = try response.collect(gpa, io, .limited(1 << 10));
        defer gpa.free(body);
        try testing.expectEqualStrings(path, body);
    }
    try expect.equal(@as(u64, 1), client.stats().connections_opened);
}

/// Answer after longer than the server's activity timeout, the client silent
/// meanwhile.
fn patient(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromMilliseconds(300), .awake);
    try response.send(io, "patient");
}

test "an HTTP/2 answer over a named pipe may take longer than the activity timeout" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = test_io.io();
    var random: [8]u8 = undefined;
    io.random(&random);
    var name_buffer: [64]u8 = undefined;
    const name = try std.mem.print(&name_buffer, "\\\\.\\pipe\\uplink-test-{x}", .{&random});
    var listener = try reactor.net.listenPipe(io, name, .{ .security = .{ .sddl = "D:P(A;;GA;;;OW)(A;;GA;;;SY)" } });
    defer listener.deinit(io);
    var server: Server = .init(gpa, .of(patient), .{ .h2c = .only, .timeouts = .{ .activity = .fromMilliseconds(100) } });
    defer server.deinit(io);
    var serving = io.concurrent(Server.servePipe, .{ &server, io, &listener }) catch return error.SkipZigTest;
    defer {
        server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        serving.await(io) catch {};
    }
    var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .dial = .{ .named_pipe = name } });
    defer client.deinit(io);
    var response = try client.send(io, .{ .url = "http://docker/" });
    defer response.deinit(io);
    const body = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(body);
    try testing.expectEqualStrings("patient", body);
}

/// What a handler learned of its client, over a pipe.
const Left = struct {
    var started: sync.Latch = .init(.clear);
    var was_there: sync.Latch = .init(.clear);
    var is_told: sync.Latch = .init(.clear);
    var is_canceled: sync.Latch = .init(.clear);

    fn reset() void {
        for ([_]*sync.Latch{ &started, &was_there, &is_told, &is_canceled }) |latch| latch.store(.clear, .release);
    }

    /// Ask for the client from time to time, and wait for nothing.
    fn asks(io: Io, request: *Request, _: *Response) anyerror!void {
        const now: Io.Timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } };
        if (!try request.gone(io, now)) was_there.store(.set, .release);
        started.store(.set, .release);
        for (0..1000) |_| {
            if (try request.gone(io, now)) return is_told.store(.set, .release);
            try io.sleep(.fromMilliseconds(10), .awake);
        }
    }

    /// Work that asks for nobody.
    fn works(io: Io, _: *Request, _: *Response) anyerror!void {
        started.store(.set, .release);
        io.sleep(.fromSeconds(10), .awake) catch |err| {
            is_canceled.store(.set, .release);
            return err;
        };
    }

    fn until(io: Io, latch: *sync.Latch) !void {
        for (0..500) |_| {
            if (latch.load(.acquire) == .set) return;
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        return error.TestNeverSaid;
    }
};

test "a named pipe's client that closes its end is gone, for the handler that asks and for the server" {
    if (builtin.target.os.tag != .windows) return error.SkipZigTest;
    // No other `Io` reads a pipe without waiting.
    if (!test_io.evented) return error.SkipZigTest;
    const io = test_io.io();
    for ([_]bool{ false, true }) |cancels| {
        errdefer std.debug.print("cancels: {}\n", .{cancels});
        Left.reset();
        var random: [8]u8 = undefined;
        io.random(&random);
        var name_buffer: [64]u8 = undefined;
        const name = try std.mem.print(&name_buffer, "\\\\.\\pipe\\uplink-test-{x}", .{&random});
        var listener = try reactor.net.listenPipe(io, name, .{ .security = .{ .sddl = "D:P(A;;GA;;;OW)(A;;GA;;;SY)" } });
        defer listener.deinit(io);
        var server: Server = .init(testing.allocator, if (cancels) .of(Left.works) else .of(Left.asks), .{ .cancel_gone = cancels });
        defer server.deinit(io);
        var serving = io.concurrent(Server.servePipe, .{ &server, io, &listener }) catch return error.SkipZigTest;
        defer {
            server.shutdown(io);
            // serve ends with the shutdown; its result is not what the test checks
            serving.await(io) catch {};
        }
        {
            var client = try reactor.net.connectPipe(io, name, .{});
            defer client.deinit(io);
            try client.borrow().writeStreamingAll(io, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            try Left.until(io, &Left.started);
        }
        try Left.until(io, if (cancels) &Left.is_canceled else &Left.is_told);
        try expect.equal(!cancels, Left.was_there.load(.acquire) == .set);
    }
}
