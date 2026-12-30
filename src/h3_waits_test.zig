//! What a task of an HTTP/3 connection waits for, and what ends its wait: peers
//! made by hand, on shakedown's simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const shake = @import("h3/shake.zig");
const tuning = @import("h3/tuning.zig");
const Raw = @import("testing/H3Raw.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

const second: Io.Duration = .fromSeconds(1);
/// A round trip is 20 milliseconds.
const steady: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } };

/// The milliseconds since `before`.
fn since(io: Io, before: Io.Timestamp) i64 {
    return before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
}

/// Reads a request to its end, and greets one that has `Raw.late` in its head or
/// in its trailers.
const Late = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    in_trailers: bool,
    /// Whether its client gives up what it sends, and not the answer.
    resets: bool = false,
    taken: u32 = 0,

    fn of(world: *const World) *Late {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Late = @alignCast(@fieldParentPtr("handler", handler));
        _ = try request.reader(io).discardRemaining();
        const fields = if (at.in_trailers) request.trailers() orelse return error.NoTrailers else request.headers;
        try testing.expectEqualStrings(Raw.late.value, fields.get(Raw.late.name) orelse return error.NoField);
        at.taken += 1;
        try response.send(io, "hello");
    }
};

test "a request's section that waits for an entry is read once that is here, with nothing else sent" {
    for ([_]bool{ false, true }) |in_trailers| {
        var late: Late = .{ .in_trailers = in_trailers };
        try World.play(.{ .link = steady, .handler = &late.handler }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Late.of(world);
                var raw: Raw = undefined;
                try raw.open(world, io, client);
                defer raw.deinit(io);
                const stream = try raw.ask(io, .{ .refers = !at.in_trailers, .ends = !at.in_trailers });
                defer stream.deinit(io);
                if (at.in_trailers) {
                    try stream.write(io, "\x01\x03" ++ Raw.late_section);
                    try stream.finish(io);
                }
                try io.sleep(second, .awake);
                try expect.equal(@as(u32, 0), at.taken);
                const before = Io.Clock.awake.now(io);
                const encoder = try raw.insert(io);
                defer encoder.deinit(io);
                var first: [64]u8 = undefined;
                try testing.expect(try stream.read(io, &first) != 0);
                try testing.expect(since(io, before) < 100);
                try expect.equal(@as(u32, 1), at.taken);
            }
        }.ask);
    }
}

test "a request given up either way while its section waits for an entry is let go at once, and the client's encoder is told" {
    for ([_]bool{ false, false, true, true }, [_]bool{ false, true, false, true }) |in_trailers, resets| {
        errdefer std.debug.print("in trailers: {}, resets: {}\n", .{ in_trailers, resets });
        var late: Late = .{ .in_trailers = in_trailers, .resets = resets };
        try World.play(.{ .link = steady, .handler = &late.handler }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Late.of(world);
                var raw: Raw = undefined;
                try raw.open(world, io, client);
                defer raw.deinit(io);
                const stream = try raw.ask(io, .{ .refers = !at.in_trailers, .ends = false });
                defer stream.deinit(io);
                if (at.in_trailers) try stream.write(io, "\x01\x03" ++ Raw.late_section);
                try io.sleep(second, .awake);
                const before = Io.Clock.awake.now(io);
                const cancelled = @backingInt(wire.h3.ErrorCode.request_cancelled);
                if (at.resets) try stream.reset(io, cancelled) else try stream.stop(io, cancelled);
                // The first stream is given up (Stream Cancellation, RFC 9204 §4.4.2).
                try expect.equal(@as(u8, 0x40), try decoderSays(&raw, io));
                try testing.expect(since(io, before) < 100);
                try expect.equal(@as(u32, 0), at.taken);
            }
        }.ask);
    }
}

/// The first byte on the server's decoder stream behind its type. The others it
/// opened are kept meanwhile, as the connection ends with any of them.
fn decoderSays(raw: *Raw, io: Io) anyerror!u8 {
    var theirs: [3]jumpgate.Stream = undefined;
    var count: usize = 0;
    defer for (theirs[0..count]) |stream| stream.deinit(io);
    while (count < theirs.len) {
        const stream = try raw.connection.accept(io, .unidirectional);
        theirs[count] = stream;
        count += 1;
        var byte: [1]u8 = undefined;
        if (try stream.read(io, &byte) == 0) return error.Ended;
        if (byte[0] != 0x03) continue;
        if (try stream.read(io, &byte) == 0) return error.Ended;
        return byte[0];
    }
    return error.NoDecoder;
}

/// A server that speaks HTTP/3 by hand. It answers one request with a head that
/// refers to an entry, and a second later brings that or gives the answer up.
const Slow = struct {
    const Then = enum { inserts, resets };

    fn serve(world: *World, io: Io, then: Then) anyerror!void {
        const context = &world.server.context;
        const socket = try world.address.bind(io, .{ .mode = .dgram });
        const endpoint = jumpgate.Endpoint.adopt(testing.allocator, io, socket, .{}, .{ .is_serving = true }) catch |err| {
            socket.close(io);
            return err;
        };
        defer endpoint.deinit(io);
        const incoming = try endpoint.accept(io);
        var shaking: shake.Server = undefined;
        defer shaking.deinit();
        const offered = try shaking.options(context, io, &context.options.tls.?);
        const connection = try incoming.accept(io, .{
            .tls = offered,
            .tuning = tuning.server(&context.options.http2_settings, false),
            .handshake = .{ .timeout = .literal("10s"), .answerer = shaking.answerer.calls() },
        });
        defer connection.deinit(io);
        const control = try connection.open(io, .{ .direction = .unidirectional });
        defer control.deinit(io);
        // The control stream's type, and a SETTINGS frame with nothing in it.
        try control.write(io, "\x00\x04\x00");
        const stream = try connection.accept(io, .bidirectional);
        defer stream.deinit(io);
        // A HEADERS frame of `:status: 200` and the entry.
        try stream.write(io, "\x01\x04" ++ Raw.late_section[0..2] ++ "\xd9" ++ Raw.late_section[2..]);
        if (then == .inserts) try stream.finish(io);
        try io.sleep(second, .awake);
        if (then == .resets) {
            try stream.reset(io, @backingInt(wire.h3.ErrorCode.internal_error));
            return connection.closed(io);
        }
        const encoder = try connection.open(io, .{ .direction = .unidirectional });
        defer encoder.deinit(io);
        try encoder.write(io, Raw.late_entry);
        try connection.closed(io);
    }
};

test "an answer's section that waits for an entry is read once that is here" {
    var late: Late = .{ .in_trailers = false };
    try World.play(.{ .link = steady, .handler = &late.handler, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(Slow.serve, .{ world, server_io, .inserts });
            // it serves until it is canceled here
            defer serving.cancel(server_io) catch {};
            const before = Io.Clock.awake.now(io);
            var response = try client.send(io, .{ .url = World.url ++ "/" });
            defer response.deinit(io);
            const took = since(io, before);
            try testing.expect(took >= 1000 and took < 1500);
            try testing.expectEqualStrings(Raw.late.value, response.headers.get(Raw.late.name) orelse return error.NoField);
        }
    }.ask);
}

test "an answer given up while its section waits for an entry fails its request at once" {
    var late: Late = .{ .in_trailers = false };
    try World.play(.{ .link = steady, .handler = &late.handler, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(Slow.serve, .{ world, server_io, .resets });
            // it serves until it is canceled here
            defer serving.cancel(server_io) catch {};
            const before = Io.Clock.awake.now(io);
            try expect.failure(error.ConnectionFailed, client.send(io, .{ .url = World.url ++ "/", .retries = .none }));
            const took = since(io, before);
            try testing.expect(took >= 1000 and took < 1500);
        }
    }.ask);
}

/// Greets.
fn hello(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, "hello");
}

test "a connection that is over for a fault is let go, whatever its client sent behind that" {
    try World.play(.{ .link = steady, .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            // SETTINGS again, and more behind it than one read takes.
            const behind: [8 << 10]u8 = @splat(0);
            try raw.control.write(io, "\x04\x00" ++ behind);
            try raw.connection.closed(io);
            try io.sleep(second, .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
        }
    }.ask);
}

/// Answers while another task waits for the client to leave.
const Beside = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    /// Whether the answer is one its client takes; otherwise it is longer than the
    /// client's window.
    is_short: bool,
    /// How long the other task waits, where that has an end.
    within: ?Io.Duration = null,
    /// What the wait came to, and whether the handler is done.
    came: ?(Request.GoneError!bool) = null,
    is_done: bool = false,

    fn of(world: *const World) *Beside {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Beside = @alignCast(@fieldParentPtr("handler", handler));
        defer at.is_done = true;
        const timeout: Io.Timeout = if (at.within) |time| .{ .duration = .{ .raw = time, .clock = .awake } } else .none;
        var leaving = try io.concurrent(Request.gone, .{ request, io, timeout });
        // what it came to is taken below
        defer _ = leaving.cancel(io) catch false;
        if (!at.is_short) {
            try expect.failure(error.WriteFailed, response.send(io, &long));
            at.came = leaving.await(io);
            return;
        }
        try response.send(io, "hello");
        try io.sleep(second, .awake);
        at.came = if (at.within == null) leaving.cancel(io) else leaving.await(io);
    }

    const long: [3 << 20]u8 = @splat('x');
};

test "a wait for the client to leave ends as this end gives the answer up" {
    var beside: Beside = .{ .is_short = false };
    const options: Server.Options = .{ .timeouts = .{ .activity = second } };
    try World.play(.{ .link = steady, .handler = &beside.handler, .server = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Beside.of(world);
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const stream = try raw.ask(io, .{});
            defer stream.deinit(io);
            try io.sleep(.fromSeconds(5), .awake);
            try testing.expect(at.is_done);
            try expect.equal(true, try at.came.?);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
        }
    }.ask);
}

test "a wait for the client to leave goes on past an answer its client has, until it is canceled or its time is over" {
    for ([_]?Io.Duration{ null, .fromSeconds(3) }) |within| {
        var beside: Beside = .{ .is_short = true, .within = within };
        try World.play(.{ .link = steady, .handler = &beside.handler }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Beside.of(world);
                var response = try client.send(io, .{ .url = World.url ++ "/" });
                defer response.deinit(io);
                try io.sleep(.fromMilliseconds(500), .awake);
                try testing.expect(!at.is_done);
                try io.sleep(.fromSeconds(4), .awake);
                try testing.expect(at.is_done);
                if (at.within == null) try expect.failure(error.Canceled, at.came.?) else try expect.equal(false, try at.came.?);
            }
        }.ask);
    }
}

/// Reads the body on one task and answers on another, and keeps what each is told.
const Both = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    end: End,
    read: ?anyerror = null,
    wrote: ?anyerror = null,

    /// Which of the two gives the request up: the one that writes, as nobody takes
    /// the answer, or the one that reads, as the trailers are none.
    const End = enum { of_writer, of_reader };

    fn of(world: *const World) *Both {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Both = @alignCast(@fieldParentPtr("handler", handler));
        var reading = try io.concurrent(readAll, .{ at, request.reader(io) });
        defer reading.cancel(io);
        response.send(io, &Beside.long) catch |err| {
            at.wrote = err;
        };
        reading.await(io);
    }

    fn readAll(at: *Both, body: *Io.Reader) void {
        _ = body.discardRemaining() catch |err| {
            at.read = err;
        };
    }

    /// Send a body without an end, or for half a second and trailers that name a
    /// path, until the server wants no more; and take nothing.
    fn ask(world: *World, io: Io, client: *Client) anyerror!void {
        const at = Both.of(world);
        var raw: Raw = undefined;
        try raw.open(world, io, client);
        defer raw.deinit(io);
        const stream = try raw.ask(io, .{ .ends = false });
        defer stream.deinit(io);
        const piece = "\x00\x40\xc8" ++ @as([200]u8, @splat('x'));
        const before = Io.Clock.awake.now(io);
        while (at.end == .of_writer or since(io, before) < 500) {
            stream.write(io, piece) catch |err| if (err == error.Stopped) break else return err;
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        if (at.end == .of_reader) try stream.write(io, "\x01\x03\x00\x00\xc1");
        try io.sleep(second, .awake);
        try expect.equal(@as(?anyerror, error.ReadFailed), at.read);
        try expect.equal(@as(?anyerror, error.WriteFailed), at.wrote);
        const code: wire.h3.ErrorCode = if (at.end == .of_writer) .request_cancelled else .message_error;
        try expect.equal(jumpgate.Stream.Fate.Sending{ .stopped = @backingInt(code) }, stream.fate(io).sending);
        try expect.equal(@as(u32, 1), world.server.stats(io).open);
    }
};

test "a request read by one task and answered by another ends for both as either gives it up, and the connection stays" {
    const lossy: shakedown.Sim.Net.Link = .{
        .latency = .{ .uniform = .{ .min = .fromMilliseconds(5), .max = .fromMilliseconds(20) } },
        .loss_per_million = 50_000,
        .reorder_per_million = 50_000,
    };
    for (std.enums.values(Both.End)) |end| for (1..9) |seed| {
        errdefer std.debug.print("{t}, seed {d}\n", .{ end, seed });
        var both: Both = .{ .end = end };
        try World.play(.{
            .seed = seed,
            .link = lossy,
            .handler = &both.handler,
            .server = .{ .timeouts = .{ .activity = second } },
        }, Both.ask);
    };
}
