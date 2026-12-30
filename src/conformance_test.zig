//! The conformance suite: one round trip per feature over the system's
//! sockets, run on every `Io` the tests run on (`Io.Threaded`, and reactor's
//! runtime on each kernel backend the target has). The client and server
//! suites run on shakedown's simulated network (`test_io.simulated`), in
//! virtual time and once; this is where each feature they cover still meets
//! a real kernel's sockets on each backend. What only the system shows stays
//! in its own suite beside: socket options, the system's peek, named pipes,
//! sendfile, and interop with openssl, curl and the others.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const reactor = @import("reactor");
const expect = @import("shakedown").expect;
const test_io = @import("testing/io.zig");
const Pki = @import("testing/Pki.zig");
const TestProxy = @import("testing/Proxy.zig");
const TestServer = @import("testing/Server.zig");
const Client = @import("client/Client.zig");
const Server = @import("server/Server.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");
const Files = @import("server.zig").Files;
const Context = @import("transport/Context.zig");
const H2 = @import("transport/H2.zig");
const Proxy = @import("transport/Proxy.zig");
const sync = @import("sync.zig");
const ws = @import("ws.zig");
const ReverseProxy = @import("ReverseProxy.zig");
const Http2 = @import("client/Shared.zig").Http2;
const Version = @import("uplink.wire").Version;

/// uplink's server on 127.0.0.1, on a port of the system's choosing.
const Running = struct {
    server: Server,
    listener: Io.net.Server,
    task: Io.Future(Server.ServeError!void),
    port: u16,

    fn start(r: *Running, options: Server.Options, handler: *Server.Handler) !void {
        const io = test_io.io();
        r.listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        errdefer r.listener.deinit(io);
        r.port = r.listener.socket.address.getPort();
        r.server = .init(testing.allocator, handler, options);
        r.task = io.concurrent(Server.serve, .{ &r.server, io, &r.listener }) catch return error.SkipZigTest;
    }

    fn stop(r: *Running) void {
        const io = test_io.io();
        r.server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        r.task.await(io) catch {};
        r.server.deinit(io);
        r.listener.deinit(io);
    }

    /// Wait until the server has closed every connection it had: its side of
    /// each is over, what it says last included.
    fn untilClosed(r: *Running) !void {
        const io = test_io.io();
        const until = Io.Clock.awake.now(io).addDuration(.fromSeconds(60));
        while (r.server.stats(io).open != 0) {
            if (Io.Clock.awake.now(io).nanoseconds > until.nanoseconds) return error.ServerKeptConnection;
            try io.sleep(.fromMilliseconds(5), .awake);
        }
    }

    /// `untilClosed`, and the close has come to the socket of the connection
    /// `client` keeps, which the system may hand it a moment later. Nothing
    /// is taken from it: after an answer only the close is left to come.
    fn untilClosedAt(r: *Running, client: *Client) !void {
        try r.untilClosed();
        const io = test_io.io();
        const conn = conn: {
            var held = client.shared.pool.state.acquireUncancelable(io);
            defer held.deinit(io);
            const kept = held.value();
            if (kept.len != 0) break :conn kept.idle[0].kind.h1;
            if (kept.multiplexed.items.len != 0) break :conn H2.of(kept.multiplexed.items[0].h).conn;
            return error.NoConnectionKept;
        };
        const stream = conn.endpoint().socketStream().?;
        try reactor.wait(io, .{ .readable = stream.socket.handle }, .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } });
    }

    fn url(r: *const Running, buffer: []u8, scheme: []const u8, path: []const u8) []const u8 {
        return std.mem.print(buffer, "{s}://127.0.0.1:{d}{s}", .{ scheme, r.port, path }) catch unreachable; // unreachable: callers pass room for a URL
    }
};

fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    try response.send(io, body);
}

/// The body of a POST of `sent` to `url`, as the response says and `version`.
fn post(client: *Client, io: Io, url: []const u8, sent: []const u8, version: Version) !void {
    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = sent } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    try expect.equal(version, response.version);
    const body = try response.collect(testing.allocator, io, .limited(1 << 20));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings(sent, body);
}

test "HTTP/1.1: two requests on one kept connection, a body each way" {
    const io = test_io.io();
    var running: Running = undefined;
    try running.start(.{}, .of(echo));
    defer running.stop();
    var client: Client = .init(testing.allocator, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = running.url(&buf, "http", "/");
    try post(&client, io, url, "one", .http1_1);
    try post(&client, io, url, "two", .http1_1);
    try expect.equal(@as(u64, 1), client.stats().connections_opened);
}

test "HTTP/1.1 over a Unix socket" {
    const gpa = testing.allocator;
    const io = test_io.io();
    if (!Io.net.has_unix_sockets) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try std.mem.print(&path_buf, "{s}/c.sock", .{dir});
    if (path.len >= 104) return error.SkipZigTest;
    const server = TestServer.startUnix(gpa, io, path, TestServer.fixed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")) catch return error.SkipZigTest;
    defer server.stop();
    var client: Client = .init(gpa, .{ .dial = .{ .unix_socket = path } });
    defer client.deinit(io);
    var response = try client.send(io, .{ .url = "http://unix.local/" });
    defer response.deinit(io);
    const body = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(body);
    try testing.expectEqualStrings("ok", body);
}

/// An `Io` that counts the reads of a socket begun with nothing there, each
/// of which waits in the system. Only a Unix socket's test counts by it.
const WaitingReads = @import("shakedown").Layer(sync.Counter, .{
    .operate = struct {
        fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
            const l = WaitingReads.of(userdata);
            if (op == .net_read) count(l, op.net_read.socket_handle);
            return l.base.vtable.operate(l.base.userdata, op);
        }
    }.operate,
    .batchAwaitConcurrent = struct {
        fn awaitBatch(userdata: ?*anyopaque, b: *Io.Batch, timeout: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
            const l = WaitingReads.of(userdata);
            // One operation with a time to end by, as `operateTimeout` asks.
            if (b.storage.len == 1 and b.submitted.head != .none) {
                const op = b.storage[0].submission.operation;
                if (op == .net_read) count(l, op.net_read.socket_handle);
            }
            return l.base.vtable.batchAwaitConcurrent(l.base.userdata, b, timeout);
        }
    }.awaitBatch,
});

fn count(l: *WaitingReads, handle: Io.net.Socket.Handle) void {
    reactor.wait(l.base, .{ .readable = handle }, .{ .duration = .{ .raw = .zero, .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => _ = l.state.fetchAddWrapping(.fromRaw(1), .acq_rel),
        // Not a read that waits: the operation itself says what it is.
        error.Canceled, error.Unsupported, error.Unexpected => {},
    };
}

/// Answers its one request a while after it came, and closes a while after
/// that, so the client waits for each.
fn answerLate(io: Io, listener: *Io.net.Server) void {
    const stream = listener.accept(io) catch return;
    defer stream.close(io);
    var read_buffer: [1024]u8 = undefined;
    var in = reactor.net.unixReader(stream, io, &read_buffer);
    while (std.mem.find(u8, in.interface.buffered(), "\r\n\r\n") == null) in.interface.fillMore() catch return;
    io.sleep(.fromMilliseconds(100), .awake) catch return;
    var out = stream.writer(io, &.{});
    out.interface.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the close") catch return;
    io.sleep(.fromMilliseconds(100), .awake) catch return;
}

/// The path of a Unix socket `name` under `tmp`. On POSIX from the working
/// directory, so that it fits a socket's address wherever the tree is; on
/// Windows whole and written with /, as the driver takes it.
fn socketPath(io: Io, tmp: *testing.TmpDir, name: []const u8, buffer: *[Io.Dir.max_path_bytes]u8) ![]const u8 {
    if (builtin.target.os.tag != .windows) return std.mem.print(buffer, ".zig-cache/tmp/{s}/{s}", .{ &tmp.sub_path, name });
    var dir_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    std.mem.replaceScalar(u8, dir, '\\', '/');
    return std.mem.print(buffer, "{s}/{s}", .{ dir, name });
}

/// std's listener at `address`. Windows opens it only in a process that has
/// made a Unix socket through Winsock, as a connect of reactor's does that
/// finds no one there.
fn listenUnix(io: Io, address: *const Io.net.UnixAddress) !Io.net.Server {
    if (builtin.target.os.tag == .windows) {
        if (reactor.net.connectUnix(io, address)) |made| {
            var stream = made;
            stream.deinit(io);
            return error.TestUnexpectedResult;
        } else |_| {} // nothing listens yet: refused, by whichever name
    }
    return address.listen(io, .{});
}

test "a client over a Unix socket hears its server's close, and no read of it waits in the system" {
    // A runtime's own reads hear the close; on Linux every read does.
    if (test_io.evented or !misses_close) return error.SkipZigTest;
    const gpa = testing.allocator;
    const base = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Unbounded, and ended at a deadline.
    for ([_]Context.Timeouts{ .{}, .{ .activity = .fromSeconds(30) } }, [_][]const u8{ "1", "2" }) |timeouts, name| {
        var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
        const path = try socketPath(base, &tmp, name, &path_buf);
        var listener = try listenUnix(base, &try Io.net.UnixAddress.init(path));
        defer listener.deinit(base);
        var answering = base.concurrent(answerLate, .{ base, &listener }) catch return error.SkipZigTest;
        defer answering.cancel(base);
        var layer: WaitingReads = .init(base, .init(.fromRaw(0)));
        const io = layer.io();
        var client: Client = .init(gpa, .{ .dial = .{ .unix_socket = path }, .timeouts = timeouts });
        defer client.deinit(io);
        var response = try client.send(io, .{ .url = "http://unix.local/" });
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(1 << 10));
        defer gpa.free(body);
        try testing.expectEqualStrings("until the close", body);
        try expect.equal(@as(u64, 0), layer.state.load(.acquire).raw());
    }
}

/// Counts the options a server says were refused.
const Refusals = struct {
    count: sync.Counter = .init(.fromRaw(0)),
    observing: Server.Observer = .{ .eventFn = event },

    fn event(o: *Server.Observer, e: Server.Observer.Event) void {
        const r: *Refusals = @alignCast(@fieldParentPtr("observing", o));
        if (e == .option_refused) _ = r.count.fetchAddWrapping(.fromRaw(1), .acq_rel);
    }
};

test "a server on a Unix listener answers with the options it has by default, which are TCP's" {
    if (!Io.net.has_unix_sockets) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try socketPath(io, &tmp, "o", &path_buf);
    var listener = try listenUnix(io, &try Io.net.UnixAddress.init(path));
    defer listener.deinit(io);
    var refusals: Refusals = .{};
    var server: Server = .init(gpa, .of(noContent), .{ .observer = &refusals.observing });
    defer server.deinit(io);
    var serving = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
    // The shutdown ends it; its result is not what the test checks.
    defer serving.await(io) catch {};
    defer server.shutdown(io);
    var client: Client = .init(gpa, .{ .dial = .{ .unix_socket = path } });
    defer client.deinit(io);
    var response = try client.send(io, .{ .url = "http://unix.local/" });
    defer response.deinit(io);
    try expect.equal(std.http.Status.no_content, response.status);
    // Told before the answer was written, had one been asked for and refused.
    try expect.equal(@as(u64, 0), refusals.count.load(.acquire).raw());
}

test "a server on a Unix listener hears its client's close, and no read of it waits in the system" {
    if (test_io.evented or !misses_close) return error.SkipZigTest;
    const base = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const address = try Io.net.UnixAddress.init(try socketPath(base, &tmp, "s", &path_buf));
    var listener = try listenUnix(base, &address);
    defer listener.deinit(base);
    var layer: WaitingReads = .init(base, .init(.fromRaw(0)));
    const io = layer.io();
    // No idle limit: only the close ends the connection.
    var server: Server = .init(testing.allocator, .of(noContent), .{ .timeouts = .{ .idle = null } });
    defer server.deinit(io);
    var serving = base.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
    // The shutdown ends it; its result is not what the test checks.
    defer serving.await(base) catch {};
    defer server.shutdown(io);
    {
        var stream = try reactor.net.connectUnix(base, &address);
        defer stream.deinit(base);
        var out = stream.borrow().writer(base, &.{});
        for (0..2) |_| {
            try base.sleep(.fromMilliseconds(100), .awake);
            try out.interface.writeAll("GET / HTTP/1.1\r\nHost: unix.local\r\n\r\n");
            var buffer: [512]u8 = undefined;
            var in = reactor.net.unixReader(stream.borrow().*, base, &buffer);
            while (std.mem.find(u8, in.interface.buffered(), "\r\n\r\n") == null) try in.interface.fillMore();
            try testing.expect(std.mem.startsWith(u8, in.interface.buffered(), "HTTP/1.1 204 "));
        }
        try base.sleep(.fromMilliseconds(100), .awake);
    }
    const until = Io.Clock.awake.now(base).addDuration(.fromSeconds(60));
    while (server.stats(io).open != 0) {
        if (Io.Clock.awake.now(base).nanoseconds > until.nanoseconds) return error.ServerKeptConnection;
        try base.sleep(.fromMilliseconds(5), .awake);
    }
    try expect.equal(@as(u64, 0), layer.state.load(.acquire).raw());
}

test "a server that closes a connection over a Unix socket hears its client's close, and no read of it waits in the system" {
    if (test_io.evented or !misses_close) return error.SkipZigTest;
    const base = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const address = try Io.net.UnixAddress.init(try socketPath(base, &tmp, "l", &path_buf));
    var listener = try listenUnix(base, &address);
    defer listener.deinit(base);
    var layer: WaitingReads = .init(base, .init(.fromRaw(0)));
    const io = layer.io();
    // Only the client's close ends the wait for it.
    var server: Server = .init(testing.allocator, .of(noContent), .{ .timeouts = .{ .linger = .fromSeconds(600) } });
    defer server.deinit(io);
    var serving = base.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
    // The shutdown ends it; its result is not what the test checks.
    defer serving.await(base) catch {};
    defer server.shutdown(io);
    {
        var stream = try reactor.net.connectUnix(base, &address);
        defer stream.deinit(base);
        var out = stream.borrow().writer(base, &.{});
        try out.interface.writeAll("GET / HTTP/1.1\r\nHost: unix.local\r\nConnection: close\r\n\r\n");
        var buffer: [512]u8 = undefined;
        var in = reactor.net.unixReader(stream.borrow().*, base, &buffer);
        // The server has ended its side, and waits for this one's end.
        _ = try in.interface.discardRemaining();
        try base.sleep(.fromMilliseconds(100), .awake);
        try expect.equal(@as(u64, 1), server.stats(io).open);
    }
    const until = Io.Clock.awake.now(base).addDuration(.fromSeconds(60));
    while (server.stats(io).open != 0) {
        if (Io.Clock.awake.now(base).nanoseconds > until.nanoseconds) return error.ServerKeptConnection;
        try base.sleep(.fromMilliseconds(5), .awake);
    }
    try expect.equal(@as(u64, 0), layer.state.load(.acquire).raw());
}

/// uplink's server on a Unix listener, and a client that is a socket alone. A
/// shutdown gives what is under way a minute, far past the time each test has:
/// after it a cancel would end a read that an abort had not.
const OverUnix = struct {
    tmp: testing.TmpDir,
    path_buffer: [Io.Dir.max_path_bytes]u8,
    listener: Io.net.Server,
    server: Server,
    serving: Io.Future(Server.ServeError!void),
    client: reactor.net.owned.Stream,

    const within: Io.Duration = .fromSeconds(10);

    fn start(o: *OverUnix, options: Server.Options, handler: *Server.Handler) !void {
        if (!Io.net.has_unix_sockets) return error.SkipZigTest;
        const io = test_io.io();
        o.tmp = testing.tmpDir(.{});
        errdefer o.tmp.cleanup();
        const address = try Io.net.UnixAddress.init(try socketPath(io, &o.tmp, "u", &o.path_buffer));
        o.listener = try listenUnix(io, &address);
        errdefer o.listener.deinit(io);
        var asked = options;
        asked.timeouts.shutdown = .fromSeconds(60);
        o.server = .init(testing.allocator, handler, asked);
        errdefer o.server.deinit(io);
        o.serving = io.concurrent(Server.serve, .{ &o.server, io, &o.listener }) catch return error.SkipZigTest;
        // The shutdown ends it; its result is not what the test checks.
        errdefer o.serving.await(io) catch {};
        errdefer o.server.shutdown(io);
        o.client = try reactor.net.connectUnix(io, &address);
    }

    fn stop(o: *OverUnix) void {
        const io = test_io.io();
        o.client.deinit(io);
        o.server.shutdown(io);
        o.serving.await(io) catch {}; // as in `start`
        o.server.deinit(io);
        o.listener.deinit(io);
        o.tmp.cleanup();
    }

    fn say(o: *OverUnix, bytes: []const u8) !void {
        var out = o.client.borrow().writer(test_io.io(), &.{});
        try out.interface.writeAll(bytes);
    }

    /// How long from `began` until the server had no connection left, the
    /// client's end of it open all the while.
    fn untilEnded(o: *OverUnix, began: Io.Timestamp) !Io.Duration {
        const io = test_io.io();
        while (o.server.stats(io).accepted == 0 or o.server.stats(io).open != 0) {
            if (began.durationTo(Io.Clock.awake.now(io)).nanoseconds > within.nanoseconds) return error.ServerKeptConnection;
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        return began.durationTo(Io.Clock.awake.now(io));
    }
};

test "a shutdown ends a connection over a Unix socket whose client keeps it open and says nothing" {
    const io = test_io.io();
    var over: OverUnix = undefined;
    try over.start(.{ .timeouts = .{ .idle = null } }, .of(noContent));
    defer over.stop();
    try over.say("GET / HTTP/1.1\r\nHost: unix.local\r\n\r\n");
    var buffer: [512]u8 = undefined;
    var in = reactor.net.unixReader(over.client.borrow().*, io, &buffer);
    while (std.mem.find(u8, in.interface.buffered(), "\r\n\r\n") == null) try in.interface.fillMore();
    try testing.expect(std.mem.startsWith(u8, in.interface.buffered(), "HTTP/1.1 204 "));
    // The server waits for the next request.
    try io.sleep(.fromMilliseconds(100), .awake);
    try expect.equal(@as(u32, 1), over.server.stats(io).open);
    const began = Io.Clock.awake.now(io);
    over.server.shutdown(io);
    try testing.expect(began.durationTo(Io.Clock.awake.now(io)).nanoseconds < OverUnix.within.nanoseconds);
    try expect.equal(@as(u32, 0), over.server.stats(io).open);
}

const quiet_time: Io.Duration = .fromMilliseconds(200);

test "the activity timeout ends a request over a Unix socket whose client neither sends its body nor closes" {
    const io = test_io.io();
    var over: OverUnix = undefined;
    try over.start(.{ .timeouts = .{ .idle = null, .activity = quiet_time } }, .of(echo));
    defer over.stop();
    const began = Io.Clock.awake.now(io);
    try over.say("POST / HTTP/1.1\r\nHost: unix.local\r\nContent-Length: 5\r\n\r\n");
    try testing.expect((try over.untilEnded(began)).nanoseconds >= quiet_time.nanoseconds);
}

fn endless(io: Io, _: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    while (true) try w.splatByteAll('x', 1 << 14);
}

test "the activity timeout of a write over a Unix socket ends the read that waits beside it, over HTTP/2" {
    const io = test_io.io();
    var over: OverUnix = undefined;
    try over.start(.{ .h2c = .only, .timeouts = .{ .idle = null, .activity = quiet_time } }, .of(endless));
    defer over.stop();
    const began = Io.Clock.awake.now(io);
    // A GET with all the window HTTP/2 has for its answer, of which nothing is
    // read: the answer fills the socket, and its write waits.
    try over.say("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++ "\x00\x04\x7f\xff\xff\xff" ++ // SETTINGS: INITIAL_WINDOW_SIZE
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00" ++ "\x7f\xff\x00\x00" ++ // WINDOW_UPDATE of the connection
        "\x00\x00\x0f\x01\x05\x00\x00\x00\x01" ++ "\x82\x86\x84\x41\x0aunix.local"); // HEADERS: GET http / unix.local
    try testing.expect((try over.untilEnded(began)).nanoseconds >= quiet_time.nanoseconds);
}

fn noContent(io: Io, _: *Request, response: *Response) anyerror!void {
    response.status = .no_content;
    return response.send(io, "");
}

/// Whether the system's own waiting read of a Unix socket can miss the other
/// end's close.
const misses_close = builtin.target.os.tag == .windows or builtin.target.os.tag.isDarwin();

/// Answers a request on `listener` from its head alone with a 413, and reads
/// nothing more: the connection stays open until the test's cancel.
fn refuseAtHead(io: Io, listener: *Io.net.Server) void {
    const stream = listener.accept(io) catch return;
    defer stream.close(io);
    var read_buffer: [1024]u8 = undefined;
    var in = stream.reader(io, &read_buffer);
    while (std.mem.find(u8, in.interface.buffered(), "\r\n\r\n") == null) in.interface.fillMore() catch return;
    var write_buffer: [256]u8 = undefined;
    var out = stream.writer(io, &write_buffer);
    out.interface.writeAll("HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n") catch return;
    out.interface.flush() catch return;
    io.sleep(.fromSeconds(60 * 60), .awake) catch return;
}

test "an answer over a Unix socket ends a small body its server stopped reading" {
    const gpa = testing.allocator;
    const io = test_io.io();
    if (!Io.net.has_unix_sockets) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try std.mem.print(&path_buf, "{s}/d.sock", .{dir});
    if (path.len >= 104) return error.SkipZigTest;
    var listener = (try Io.net.UnixAddress.init(path)).listen(io, .{}) catch return error.SkipZigTest;
    defer listener.deinit(io);
    var serving = io.concurrent(refuseAtHead, .{ io, &listener }) catch return error.SkipZigTest;
    defer serving.cancel(io);
    // A body that waits for a server that reads no more fails here.
    var client: Client = .init(gpa, .{ .dial = .{ .unix_socket = path }, .timeouts = .{ .activity = .fromSeconds(10) } });
    defer client.deinit(io);
    // More than a Unix socket holds on macOS, and less than TCP does.
    const body = try gpa.alloc(u8, 40 << 10);
    defer gpa.free(body);
    @memset(body, 'x');
    var response = try client.send(io, .{ .method = .post, .url = "http://unix.local/", .body = .{ .bytes = body } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.payload_too_large, response.status);
}

test "HTTP/2 by prior knowledge and by an h2c upgrade: two requests on one connection" {
    const io = test_io.io();
    var running: Running = undefined;
    try running.start(.{ .h2c = .alongside_http1 }, .of(echo));
    defer running.stop();
    var buf: [64]u8 = undefined;
    const url = running.url(&buf, "http", "/");
    for ([_]Client.Options{ .{ .http2 = .prior_knowledge }, .{ .http2 = .upgrade } }) |options| {
        var client: Client = .init(testing.allocator, options);
        defer client.deinit(io);
        // An upgrade answers its first request in HTTP/2 once switched.
        var first = try client.send(io, .{ .url = url });
        defer first.deinit(io);
        testing.allocator.free(try first.collect(testing.allocator, io, .limited(1 << 10)));
        try post(&client, io, url, "on the same connection", .h2);
        try expect.equal(@as(u64, 1), client.stats().connections_opened);
    }
}

test "a connection the server closed while idle is replaced before a POST goes on it, plain and TLS, over HTTP/1.1 and HTTP/2" {
    const io = test_io.io();
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    for ([_][]const u8{ "http", "https" }, [_]Http2{ .prior_knowledge, .negotiate }) |scheme, over_h2| {
        const secure = over_h2 == .negotiate;
        var running: Running = undefined;
        try running.start(.{
            .tls = if (secure) .{ .credentials = .{ .fixed = &pki.credentials } } else null,
            .h2c = if (secure) .off else .alongside_http1,
            .timeouts = .{ .idle = .fromMilliseconds(50) },
        }, .of(echo));
        defer running.stop();
        var buf: [64]u8 = undefined;
        const url = running.url(&buf, scheme, "/");
        for ([_]Http2{ .off, over_h2 }, [_]Version{ .http1_1, .h2 }) |http2, version| {
            errdefer std.debug.print("{s}, {t}\n", .{ scheme, version });
            var client: Client = .init(testing.allocator, .{ .http2 = http2, .tls = .{ .trust = pki.trust } });
            defer client.deinit(io);
            try post(&client, io, url, "first", version);
            try running.untilClosedAt(&client);
            try post(&client, io, url, "after the close", version);
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
            try expect.equal(@as(u64, 0), client.stats().reused);
        }
    }
}

fn certificateSeen(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.send(io, if (request.peer_certificate != null) "a client certificate" else "none");
}

test "TLS from cloak on both ends: HTTP/1.1 and HTTP/2 agreed by ALPN, a client certificate proved" {
    const io = test_io.io();
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    var running: Running = undefined;
    try running.start(.{ .tls = .{ .credentials = .{ .fixed = &pki.credentials }, .client_certificate = .required, .client_trust = pki.client_trust } }, .of(certificateSeen));
    defer running.stop();
    var buf: [64]u8 = undefined;
    const url = running.url(&buf, "https", "/");
    for ([_]Http2{ .off, .negotiate }, [_]Version{ .http1_1, .h2 }) |http2, version| {
        var client: Client = .init(testing.allocator, .{ .http2 = http2, .tls = .{ .trust = pki.trust, .client_auth = pki.client_auth } });
        defer client.deinit(io);
        var response = try client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(version, response.version);
        const body = try response.collect(testing.allocator, io, .limited(1 << 10));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("a client certificate", body);
    }
}

fn wsEcho(io: Io, request: *Request, response: *Response) anyerror!void {
    var accepted: ws.Accepted = undefined;
    ws.accept(&accepted, testing.allocator, io, request, response, .{}) catch return;
    defer accepted.deinit();
    while (true) {
        const next = accepted.conn.readMessage(testing.allocator, io, .limited(1 << 20)) catch return;
        const message = next orelse return;
        defer testing.allocator.free(message.bytes);
        try accepted.conn.send(io, message.kind, message.bytes);
    }
}

test "WebSocket by an HTTP/1.1 Upgrade and by an HTTP/2 extended CONNECT: a message echoed" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var running: Running = undefined;
    try running.start(.{ .h2c = .alongside_http1 }, .of(wsEcho));
    defer running.stop();
    var buf: [64]u8 = undefined;
    const url = running.url(&buf, "ws", "/");
    for ([_]Http2{ .off, .prior_knowledge }) |http2| {
        var client: Client = .init(gpa, .{ .http2 = http2 });
        defer client.deinit(io);
        var opened: ws.Opened = undefined;
        try ws.connect(&opened, &client, gpa, io, url, .{});
        defer opened.deinit(io);
        try testing.expect((opened.stream.carrier == .stream) == (http2 != .off));
        try opened.conn.send(io, .text, "hello");
        const back = (try opened.conn.readMessage(gpa, io, .limited(1 << 10))).?;
        defer gpa.free(back.bytes);
        try testing.expectEqualStrings("hello", back.bytes);
    }
}

fn greet(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, "through the tunnel");
}

test "a tunnel through an HTTP proxy (CONNECT) and through SOCKS5h carries TLS" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    var running: Running = undefined;
    try running.start(.{ .tls = .{ .credentials = .{ .fixed = &pki.credentials } } }, .of(greet));
    defer running.stop();
    for ([_]TestProxy.Kind{ .http, .socks }) |kind| {
        const proxy = try TestProxy.start(gpa, io, .{ .kind = kind });
        defer proxy.stop();
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        var proxy_url: [64]u8 = undefined;
        var client: Client = .init(gpa, .{
            .tls = .{ .trust = pki.trust },
            .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "{s}://127.0.0.1:{d}", .{ if (kind == .http) "http" else "socks5h", proxy.port }), .lowercase) },
        });
        defer client.deinit(io);
        var target: [64]u8 = undefined;
        var response = try client.send(io, .{ .url = try std.mem.print(&target, "https://server.test:{d}/", .{running.port}) });
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(1 << 10));
        defer gpa.free(body);
        try testing.expectEqualStrings("through the tunnel", body);
        const log = try proxy.lines(gpa);
        defer gpa.free(log);
        try testing.expect(std.mem.find(u8, log, "server.test:") != null);
    }
}

const page_text = @import("shakedown").corpus.repeat("a line of text, coded on the way and decoded on arrival\n", 64);

fn page(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.header("Content-Type", "text/plain");
    try response.send(io, page_text);
}

test "bodies coded gzip, zstd and Brotli are decoded" {
    const io = test_io.io();
    for ([_]Server.Compression{ .{ .codecs = Server.offer(&.{.gzip}) }, .{ .codecs = Server.offer(&.{.zstd}) }, .{ .codecs = Server.offer(&.{.br}) } }) |compression| {
        var running: Running = undefined;
        try running.start(.{ .compression = compression }, .of(page));
        defer running.stop();
        var client: Client = .init(testing.allocator, .{});
        defer client.deinit(io);
        var buf: [64]u8 = undefined;
        var response = try client.send(io, .{ .url = running.url(&buf, "http", "/") });
        defer response.deinit(io);
        try testing.expectEqualStrings(@tagName(compression.codecs.offered[0]), response.headers.get("content-encoding").?);
        const body = try response.collect(testing.allocator, io, .limited(1 << 16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings(page_text, body);
    }
}

test "a file is served from the system's disk, whole and by range" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.txt", .data = page_text });
    var files: Files = .init(tmp.dir, .{});
    var running: Running = undefined;
    try running.start(.{}, files.handler());
    defer running.stop();
    var client: Client = .init(gpa, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = running.url(&buf, "http", "/a.txt");
    {
        var response = try client.send(io, .{ .url = url });
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(1 << 16));
        defer gpa.free(body);
        try testing.expectEqualStrings(page_text, body);
    }
    var response = try client.send(io, .{ .url = url, .headers = &.{.{ .name = "Range", .value = "bytes=2-5" }} });
    defer response.deinit(io);
    try expect.equal(std.http.Status.partial_content, response.status);
    const body = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(body);
    try testing.expectEqualStrings(page_text[2..6], body);
}

test "a request through an HTTP proxy in absolute form" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var running: Running = undefined;
    try running.start(.{}, .of(greet));
    defer running.stop();
    const proxy = try TestProxy.start(gpa, io, .{});
    defer proxy.stop();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var proxy_url: [64]u8 = undefined;
    var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    var response = try client.send(io, .{ .url = running.url(&buf, "http", "/") });
    defer response.deinit(io);
    const body = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(body);
    try testing.expectEqualStrings("through the tunnel", body);
    const log = try proxy.lines(gpa);
    defer gpa.free(log);
    try testing.expect(std.mem.startsWith(u8, log, "GET http://127.0.0.1:"));
}

test "an activity timeout ends a request its server leaves unanswered, as TimedOut" {
    const io = test_io.io();
    const server = try TestServer.start(testing.allocator, io, TestServer.fixedAnswer(.{ .silent = true }));
    defer server.stop();
    var client: Client = .init(testing.allocator, .{ .timeouts = .{ .activity = .fromMilliseconds(100) } });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    try expect.failure(error.TimedOut, client.send(io, .{ .url = server.url(&buf, "/") }));
}

fn sendOnce(client: *Client, io: Io, url: []const u8) Client.SendError!void {
    var response = try client.send(io, .{ .url = url });
    response.deinit(io);
}

test "a request canceled while it waits on its server ends Canceled" {
    const io = test_io.io();
    const server = try TestServer.start(testing.allocator, io, TestServer.fixedAnswer(.{ .silent = true }));
    defer server.stop();
    var client: Client = .init(testing.allocator, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    var sending = io.concurrent(sendOnce, .{ &client, io, server.url(&buf, "/") }) catch return error.SkipZigTest;
    // The request is out, and its response waited for.
    while (server.requests.load(.acquire).raw() == 0 and server.accepted.load(.acquire).raw() == 0) try io.sleep(.fromMilliseconds(5), .awake);
    try io.sleep(.fromMilliseconds(20), .awake);
    try expect.failure(error.Canceled, sending.cancel(io));
}

/// A handler that waits, as one computing would, for its client to leave.
const Leaving = struct {
    var started: std.atomic.Value(bool) = .init(false);
    var left: std.atomic.Value(bool) = .init(false);

    fn handle(io: Io, request: *Request, response: *Response) anyerror!void {
        started.store(true, .release);
        const gone = try request.gone(io, .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } });
        left.store(gone, .release);
        if (!gone) try response.send(io, "stayed");
    }

    fn until(flag: *std.atomic.Value(bool)) !void {
        const io = test_io.io();
        var waited: u32 = 0;
        while (!flag.load(.acquire) and waited < 1000) : (waited += 1) try io.sleep(.fromMilliseconds(10), .awake);
        try testing.expect(flag.load(.acquire));
    }
};

test "a handler learns its client left while it computes" {
    const io = test_io.io();
    Leaving.started.store(false, .release);
    Leaving.left.store(false, .release);
    var running: Running = undefined;
    try running.start(.{}, .of(Leaving.handle));
    defer running.stop();
    var client: Client = .init(testing.allocator, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    var sending = io.concurrent(sendOnce, .{ &client, io, running.url(&buf, "http", "/") }) catch return error.SkipZigTest;
    try Leaving.until(&Leaving.started);
    // the canceled send ends as it does; the handler's side is what is checked
    sending.cancel(io) catch {};
    try Leaving.until(&Leaving.left);
}

fn upstreamOf(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/ws")) return wsEcho(io, request, response);
    return echo(io, request, response);
}

test "a reverse proxy passes a request on, and an upgrade's bytes both ways" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var upstream: Running = undefined;
    try upstream.start(.{}, .of(upstreamOf));
    defer upstream.stop();
    var outbound: Client = .init(gpa, .{});
    defer outbound.deinit(io);
    var upstream_url: [64]u8 = undefined;
    var proxy: ReverseProxy = try .init(gpa, &outbound, .{ .upstream = upstream.url(&upstream_url, "http", "") });
    var front: Running = undefined;
    try front.start(.{}, &proxy.handler);
    defer front.stop();
    var client: Client = .init(gpa, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    try post(&client, io, front.url(&buf, "http", "/echo"), "passed on", .http1_1);
    var opened: ws.Opened = undefined;
    try ws.connect(&opened, &client, gpa, io, front.url(&buf, "ws", "/ws"), .{});
    defer opened.deinit(io);
    try opened.conn.send(io, .text, "both ways");
    const back = (try opened.conn.readMessage(gpa, io, .limited(1 << 10))).?;
    defer gpa.free(back.bytes);
    try testing.expectEqualStrings("both ways", back.bytes);
}
