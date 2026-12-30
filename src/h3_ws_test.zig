//! WebSockets over HTTP/3 (RFC 9220), by the `ws` every version has. Each is a
//! stream of a connection that carries others beside it, on shakedown's simulated
//! network, whose time costs nothing: what happens after minutes is tested too.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
const shake = @import("h3/shake.zig");
const tuning = @import("h3/tuning.zig");
const World = @import("testing/H3World.zig");
const ws = core.ws;
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const normal = wire.ws.Close.normal;

const url = "wss" ++ World.url["https".len..];
const second: Io.Duration = .fromSeconds(1);
/// More than any window a stream has at first, and than a buffer.
const large = 3 << 20;
/// What a message is read into at most.
const room: Io.Limit = .limited(1 << 24);

/// Sends every message back until the other end closes. A handshake it is not
/// asked for it answers with where HTTP/3 is.
const Echo = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    options: ws.AcceptOptions = .{ .protocols = &.{"echo"} },
    /// The version of the last WebSocket's request.
    version: ?wire.Version = null,
    /// The code of the last close.
    closed: ?u16 = null,
    /// Why the last that failed did.
    failed: ?anyerror = null,
    /// Of the fields that ask for an `Upgrade`, how many came over HTTP/3.
    upgrades: u32 = 0,

    fn of(world: *const World) *Echo {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Echo = @alignCast(@fieldParentPtr("handler", handler));
        if (request.protocol == null and request.headers.get("upgrade") == null) {
            try response.header("alt-svc", "h3=\"alt.test:8443\"");
            return response.send(io, "no WebSocket");
        }
        at.version = request.version;
        if (request.version == .h3) for ([_][]const u8{ "connection", "upgrade", "host", "sec-websocket-key" }) |name| {
            if (request.headers.get(name) != null) at.upgrades += 1;
        };
        var accepted: ws.Accepted = undefined;
        try ws.accept(&accepted, testing.allocator, io, request, response, at.options);
        defer accepted.deinit();
        if (std.mem.eql(u8, request.path, "/late")) try io.sleep(.fromSeconds(3), .awake);
        converse(io, &accepted.conn) catch |err| {
            at.failed = err;
            return err;
        };
        at.closed = accepted.conn.peer_close.?.code;
    }

    fn converse(io: Io, conn: *ws.Conn) anyerror!void {
        while (try conn.readMessage(testing.allocator, io, room)) |message| {
            defer testing.allocator.free(message.bytes);
            if (std.mem.eql(u8, message.bytes, "close")) {
                try conn.close(io, 4000, "as asked");
                continue;
            }
            if (std.mem.eql(u8, message.bytes, "fail")) return error.AsAsked;
            try conn.send(io, message.kind, message.bytes);
        }
    }
};

fn versionOf(opened: *const ws.Opened) wire.Version {
    return switch (opened.stream.carrier) {
        .stream => |s| s.shared.version,
        .conn => .http1_1,
    };
}

/// Whether `payload` comes back whole.
fn expectEcho(io: Io, opened: *ws.Opened, payload: []const u8) anyerror!void {
    try opened.conn.send(io, .binary, payload);
    const back = try opened.conn.readMessage(testing.allocator, io, room) orelse return error.Closed;
    defer testing.allocator.free(back.bytes);
    try expect.equalSlices(u8, payload, back.bytes);
}

fn filled(len: usize) ![]u8 {
    const bytes = try testing.allocator.alloc(u8, len);
    for (bytes, 0..) |*b, i| b.* = @truncate(i % 251);
    return bytes;
}

test "WebSockets over HTTP/3 converse as streams of one connection, and either side closes one" {
    var echo: Echo = .{};
    try World.play(.{ .handler = &echo.handler, .link = .{ .loss_per_million = 20_000 } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Echo.of(world);
            var first: ws.Opened = undefined;
            try ws.connect(&first, client, testing.allocator, io, url ++ "/", .{ .protocols = &.{"echo"} });
            defer first.deinit(io);
            var other: ws.Opened = undefined;
            try ws.connect(&other, client, testing.allocator, io, url ++ "/", .{ .compression = null });
            defer other.deinit(io);
            try expect.equal(wire.Version.h3, versionOf(&first));
            try expect.equal(wire.Version.h3, at.version.?);
            try expect.equal(first.stream.carrier.stream.shared, other.stream.carrier.stream.shared);
            try expect.equal(@as(u32, 0), at.upgrades);
            try testing.expectEqualStrings("echo", first.protocol.?);
            const payload = try filled(300_000);
            defer testing.allocator.free(payload);
            for ([_]*ws.Opened{ &first, &other }) |opened| {
                try expectEcho(io, opened, "hello over QUIC");
                try expectEcho(io, opened, payload);
            }

            try first.conn.close(io, normal, "done");
            try expect.equal(normal, first.conn.peer_close.?.code);
            try expect.equal(@as(?u16, normal), at.closed);

            try expectEcho(io, &other, "still there");
            try other.conn.send(io, .text, "close");
            try testing.expect(try other.conn.readMessage(testing.allocator, io, room) == null);
            try expect.equal(@as(u16, 4000), other.conn.peer_close.?.code);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.ask);
}

test "a WebSocket whose stream is reset by either side fails alone" {
    var echo: Echo = .{};
    try World.play(.{ .handler = &echo.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Echo.of(world);
            var beside: ws.Opened = undefined;
            try ws.connect(&beside, client, testing.allocator, io, url ++ "/", .{});
            defer beside.deinit(io);
            {
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{});
                defer opened.deinit(io);
                try opened.conn.send(io, .text, "fail");
                try expect.failure(error.ConnectionFailed, opened.conn.readMessage(testing.allocator, io, room));
                try expect.equal(error.AsAsked, at.failed.?);
            }
            {
                // Nothing goes to one that takes no more of it, whoever reads.
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{});
                defer opened.deinit(io);
                try opened.conn.send(io, .text, "fail");
                try io.sleep(second, .awake);
                try expect.failure(error.ConnectionFailed, opened.conn.send(io, .text, "more"));
            }
            try expectEcho(io, &beside, "after the server's");
            {
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/late", .{ .compression = null });
                defer opened.deinit(io);
                const payload = try filled(large);
                defer testing.allocator.free(payload);
                var sending = try io.concurrent(ws.Conn.send, .{ &opened.conn, io, .binary, payload });
                try io.sleep(second, .awake);
                // Part of the message went, and nothing can follow it.
                try expect.failure(error.Canceled, sending.cancel(io));
            }
            try io.sleep(.fromSeconds(5), .awake);
            try expect.equal(error.ConnectionFailed, at.failed.?);
            try expectEcho(io, &beside, "after the client's");
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.ask);
}

test "a WebSocket whose messages nobody reads yet holds its sender back, and no other" {
    var echo: Echo = .{};
    try World.play(.{ .handler = &echo.handler }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            var beside: ws.Opened = undefined;
            try ws.connect(&beside, client, testing.allocator, io, url ++ "/", .{});
            defer beside.deinit(io);
            var late: ws.Opened = undefined;
            try ws.connect(&late, client, testing.allocator, io, url ++ "/late", .{ .compression = null });
            defer late.deinit(io);
            const payload = try filled(large);
            defer testing.allocator.free(payload);
            const before = Io.Clock.awake.now(io);
            var sent: Io.Timestamp = before;
            var sending = try io.concurrent(sendTimed, .{ &late.conn, io, payload, &sent });
            // what the send came to is the awaited result below
            defer sending.cancel(io) catch {};
            for (0..20) |_| {
                const asked = Io.Clock.awake.now(io);
                try expectEcho(io, &beside, "hello");
                try testing.expect(asked.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 50);
                try io.sleep(.fromMilliseconds(100), .awake);
            }
            const back = (try late.conn.readMessage(testing.allocator, io, room)).?;
            defer testing.allocator.free(back.bytes);
            try expect.equalSlices(u8, payload, back.bytes);
            try sending.await(io);
            try testing.expect(before.durationTo(sent).toMilliseconds() >= 2_900);
        }

        /// Say when the whole message was sent.
        fn sendTimed(conn: *ws.Conn, io: Io, payload: []const u8, sent: *Io.Timestamp) anyerror!void {
            try conn.send(io, .binary, payload);
            sent.* = Io.Clock.awake.now(io);
        }
    }.ask);
}

test "a WebSocket that says nothing for minutes stays, and its connection ends once it is closed" {
    var echo: Echo = .{};
    try World.play(.{
        .handler = &echo.handler,
        .client = .{ .timeouts = .{ .activity = .fromSeconds(2) } },
        .server = .{ .timeouts = .{ .idle = .fromSeconds(2), .activity = .fromSeconds(2) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (1..3) |opened_by_now| {
                try sayNothing(io, client);
                try expect.equal(@as(?anyerror, null), Echo.of(world).failed);
                try expect.equal(@as(u64, opened_by_now), client.stats().connections_opened);
                // No request is left, and the server ends it after its idle time.
                try io.sleep(.fromSeconds(10), .awake);
            }
        }

        /// Open a WebSocket, leave it alone, and close it.
        fn sayNothing(io: Io, client: *Client) anyerror!void {
            var opened: ws.Opened = undefined;
            try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{});
            defer opened.deinit(io);
            try io.sleep(.fromSeconds(5 * 60), .awake);
            try expectEcho(io, &opened, "still there");
            try opened.conn.close(io, normal, "");
            try expect.equal(normal, opened.conn.peer_close.?.code);
        }
    }.ask);
}

test "a WebSocket's pings are answered while nothing else is said, and find out a peer that is gone" {
    for ([_]?Io.Duration{ second, null }) |interval| {
        var echo: Echo = .{ .options = .{ .conn = .{ .ping_interval = interval } } };
        try World.play(.{ .handler = &echo.handler }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Echo.of(world);
                const every = at.options.conn.ping_interval;
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{ .conn = .{ .ping_interval = every } });
                defer opened.deinit(io);
                var reading = try io.concurrent(readOne, .{ &opened.conn, io });
                defer _ = reading.cancel(io);
                try io.sleep(.fromSeconds(60), .awake);
                try expect.equal(@as(?anyerror, null), at.failed);
                try opened.conn.send(io, .text, "hello");
                try io.sleep(second, .awake);
                try expect.equal(@as(?anyerror, null), reading.await(io));

                reading = try io.concurrent(readOne, .{ &opened.conn, io });
                world.part();
                // Its own pings tell within seconds, the connection's in half a minute.
                try io.sleep(.fromSeconds(if (every != null) 5 else 35), .awake);
                const want: anyerror = if (every != null) error.TimedOut else error.ConnectionFailed;
                try expect.equal(want, at.failed.?);
                try expect.equal(want, reading.await(io).?);
            }

            /// Why no message came.
            fn readOne(conn: *ws.Conn, io: Io) ?anyerror {
                const message = conn.readMessage(testing.allocator, io, .limited(64)) catch |err| return err;
                testing.allocator.free((message orelse return error.Closed).bytes);
                return null;
            }
        }.ask);
    }
}

/// A server that speaks HTTP/3 and whose settings say nothing, so it takes no
/// extended `CONNECT`.
const Plain = struct {
    /// The control stream's type, and a SETTINGS frame with nothing in it.
    control: []const u8 = "\x00\x04\x00",
    /// The connections it took.
    accepted: u32 = 0,

    fn serve(plain: *Plain, world: *World, io: Io) anyerror!void {
        const context = &world.server.context;
        const socket = try world.address.bind(io, .{ .mode = .dgram });
        const endpoint = jumpgate.Endpoint.adopt(testing.allocator, io, socket, .{}, .{ .is_serving = true }) catch |err| {
            socket.close(io);
            return err;
        };
        defer endpoint.deinit(io);
        while (true) try plain.hold(context, io, try endpoint.accept(io));
    }

    fn hold(plain: *Plain, context: *core.serving.Context, io: Io, incoming: jumpgate.endpoint.Incoming) anyerror!void {
        var shaking: shake.Server = undefined;
        defer shaking.deinit();
        const offered = try shaking.options(context, io, &context.options.tls.?);
        const connection = try incoming.accept(io, .{
            .tls = offered,
            .tuning = tuning.server(&context.options.http2_settings, false),
            .handshake = .{ .timeout = .literal("10s"), .answerer = shaking.answerer.calls() },
        });
        defer connection.deinit(io);
        plain.accepted += 1;
        const control = try connection.open(io, .{ .direction = .unidirectional });
        defer control.deinit(io);
        try expect.equal(plain.control.len, try control.tryWrite(io, plain.control));
        try connection.closed(io);
    }
};

test "an extended CONNECT to a server whose settings take none is refused with nothing sent" {
    var echo: Echo = .{};
    try World.play(.{ .handler = &echo.handler, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var plain: Plain = .{};
            var serving = try server_io.concurrent(Plain.serve, .{ &plain, world, server_io });
            // it serves until it is canceled here
            defer serving.cancel(server_io) catch {};
            const request: core.client.Request = .{ .method = .connect, .url = World.url ++ "/", .protocol = "websocket" };
            try expect.failure(error.ExtendedConnectUnsupported, client.send(io, request));
            try expect.failure(error.ExtendedConnectUnsupported, client.begin(io, request));
            try expect.equal(@as(u32, 1), plain.accepted);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.ask);
}

test "a WebSocket goes over TCP where the origin's HTTP/3 takes none" {
    // Every one is the first on a connection of its own.
    for ([_]Client.Options{ .{ .pool = .{ .max_idle = 0 } }, .{ .pool = .{ .max_idle = 0 }, .http2 = .off } }) |options| {
        var echo: Echo = .{};
        try World.play(.{ .handler = &echo.handler, .serves = false, .web = .{}, .http3 = .{ .negotiate = &h3.engine }, .client = options }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const server_io = world.server_node.io();
                var plain: Plain = .{};
                var serving = try server_io.concurrent(Plain.serve, .{ &plain, world, server_io });
                // it serves until it is canceled here
                defer serving.cancel(server_io) catch {};
                // Which says where HTTP/3 is.
                var response = try client.send(io, .{ .url = World.url ++ "/" });
                response.deinit(io);
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{});
                defer opened.deinit(io);
                try expect.equal(@as(u32, 1), plain.accepted);
                try expect.equal(if (world.setup.client.http2 == .off) wire.Version.http1_1 else wire.Version.h2, versionOf(&opened));
                try expectEcho(io, &opened, "hello either way");
            }
        }.ask);
    }
}

test "a WebSocket goes over TCP where the origin's HTTP/3 has not sent its settings five seconds after the handshake" {
    var echo: Echo = .{};
    try World.play(.{ .handler = &echo.handler, .serves = false, .web = .{}, .http3 = .{ .negotiate = &h3.engine } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var plain: Plain = .{ .control = "\x00" };
            var serving = try server_io.concurrent(Plain.serve, .{ &plain, world, server_io });
            // it serves until it is canceled here
            defer serving.cancel(server_io) catch {};
            // The first says where HTTP/3 is, and the second has it made ready.
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = World.url ++ "/" });
                response.deinit(io);
            }
            try io.sleep(second, .awake);
            try expect.equal(@as(u32, 1), plain.accepted);
            for ([_]i64{ 4000, 0 }) |least| {
                const before = Io.Clock.awake.now(io);
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, url ++ "/", .{});
                defer opened.deinit(io);
                const ms = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
                errdefer std.debug.print("took {d} ms\n", .{ms});
                try testing.expect(ms >= least - 50 and ms < least + 50);
                try expect.equal(wire.Version.h2, versionOf(&opened));
                try expectEcho(io, &opened, "hello either way");
            }
            try expect.equal(@as(u32, 1), plain.accepted);
        }
    }.ask);
}
