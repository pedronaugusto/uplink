//! Datagrams beside a request's stream over HTTP/3 (RFC 9297), by the `capsules`
//! every version has, on shakedown's simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const Raw = @import("testing/H3Raw.zig");
const World = @import("testing/H3World.zig");
const capsules = core.capsules;
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

const own: wire.capsule.Type = @fromBackingInt(0x29);
/// 100 kB a second, so that what is sent stands in line.
const narrow: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 100_000 };

/// What a request's handler does with what comes, by its path, and what it saw.
const Peer = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    /// The capsules and the datagrams the last handler took, and how many capsules
    /// it had when the first datagram came.
    capsules: usize = 0,
    datagrams: usize = 0,
    before: ?usize = null,
    /// The longest datagram.
    longest: usize = 0,
    /// Of `/late`: the numbers of the first datagram there was and of the last,
    /// how many it took before the capsule, and how many gave way.
    first: ?u8 = null,
    last: u8 = 0,
    turn: ?usize = null,
    dropped: u64 = 0,
    overflowed: u64 = 0,
    /// The number it waits for, the last there is.
    until: u8 = 99,
    /// Why the body of a request that has no use for datagrams ended.
    ended: ?anyerror = null,

    fn of(world: *const World) *Peer {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const at: *Peer = @alignCast(@fieldParentPtr("handler", handler));
        if (request.protocol == null) {
            _ = request.reader(io).discardRemaining() catch |err| {
                at.ended = err;
                return err;
            };
            return response.send(io, "");
        }
        var conn = try capsules.accept(io, request, response, "test");
        if (std.mem.eql(u8, request.path, "/late")) return at.takeLate(io, &conn);
        const is_counted = std.mem.eql(u8, request.path, "/count");
        while (try conn.receive(io)) |message| {
            if (message.kind == .datagram) {
                at.datagrams += 1;
                at.longest = @max(at.longest, message.value.len);
                if (at.before == null) at.before = at.capsules;
                if (!is_counted) try conn.send(io, message.value[0..@min(message.value.len, 100)], .{});
                continue;
            }
            at.capsules += 1;
            if (std.mem.eql(u8, message.value, "bye")) return;
            if (std.mem.eql(u8, message.value, "end") or !is_counted) try conn.sendCapsule(io, message.kind, message.value);
        }
    }

    /// Take nothing for a minute, and then all there is, up to the last.
    fn takeLate(at: *Peer, io: Io, conn: *capsules.Conn) anyerror!void {
        try io.sleep(.fromSeconds(60), .awake);
        while (try conn.receive(io)) |message| {
            if (message.kind != .datagram) {
                at.turn = at.datagrams;
                continue;
            }
            const number = message.value[0];
            if (at.first == null) at.first = number else try testing.expect(number > at.last);
            at.last = number;
            at.datagrams += 1;
            if (number == at.until) break;
        }
        at.dropped = conn.dropped(io);
        at.overflowed = conn.overflowed(io);
        try conn.sendCapsule(io, own, "taken");
    }
};

fn setup(peer: *Peer, link: shakedown.Sim.Net.Link) World.Setup {
    return .{ .handler = &peer.handler, .link = link, .client = .{ .http3_datagrams = true }, .server = .{ .http3_datagrams = true } };
}

fn open(out: *capsules.Opened, client: *Client, io: Io, comptime path: []const u8) !void {
    try capsules.connect(out, client, testing.allocator, io, World.url ++ path, "test", &.{});
    try expect.equal(wire.Version.h3, out.stream.carrier.stream.shared.version);
}

fn expectMessage(conn: *capsules.Conn, io: Io, kind: wire.capsule.Type, value: []const u8) !void {
    const message = try conn.receive(io) orelse return error.Ended;
    try expect.equal(kind, message.kind);
    try expect.equalSlices(u8, value, message.value);
}

test "datagrams go beside their streams, and each request of a connection gets its own" {
    var peer: Peer = .{};
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var one: capsules.Opened = undefined;
            try open(&one, client, io, "/");
            defer one.deinit(io);
            var two: capsules.Opened = undefined;
            try open(&two, client, io, "/");
            defer two.deinit(io);
            try expect.equal(one.stream.carrier.stream.shared, two.stream.carrier.stream.shared);
            for (0..50) |i| {
                var texts: [2][16]u8 = undefined;
                const first = try std.mem.print(&texts[0], "one {d}", .{i});
                const second = try std.mem.print(&texts[1], "two {d}", .{i});
                try one.conn.send(io, first, .{});
                try two.conn.send(io, second, .{});
                // Whoever looks first takes what is the other's too.
                if (i % 2 == 0) {
                    try expectMessage(&one.conn, io, .datagram, first);
                    try expectMessage(&two.conn, io, .datagram, second);
                } else {
                    try expectMessage(&two.conn, io, .datagram, second);
                    try expectMessage(&one.conn, io, .datagram, first);
                }
            }
            try one.conn.sendCapsule(io, own, "on the stream");
            try expectMessage(&one.conn, io, own, "on the stream");

            const most = one.conn.maxDatagram(io) orelse return error.NoneBeside;
            try testing.expect(most > 1000);
            const long = try testing.allocator.alloc(u8, most + 1);
            defer testing.allocator.free(long);
            @memset(long, 'l');
            try expect.failure(error.TooLarge, one.conn.send(io, long, .{}));
            try one.conn.send(io, long[0..most], .{});
            try expectMessage(&one.conn, io, .datagram, long[0..100]);
            try expect.equal(most, Peer.of(world).longest);
        }
    }.ask);
}

test "where one end takes no datagrams beside the stream they go on it" {
    for ([_][2]bool{ .{ false, false }, .{ false, true }, .{ true, false } }) |takes| {
        var peer: Peer = .{};
        var given = setup(&peer, .{});
        given.client.http3_datagrams = takes[0];
        given.server.http3_datagrams = takes[1];
        try World.play(given, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                var opened: capsules.Opened = undefined;
                try open(&opened, client, io, "/");
                defer opened.deinit(io);
                try testing.expect(opened.conn.maxDatagram(io) == null);
                try opened.conn.send(io, "by the stream", .{});
                try expectMessage(&opened.conn, io, .datagram, "by the stream");
                // More than a packet carries.
                try opened.conn.send(io, &@as([5000]u8, @splat('l')), .{});
                try expectMessage(&opened.conn, io, .datagram, &@as([100]u8, @splat('l')));
                try expect.equal(@as(usize, 5000), Peer.of(world).longest);
            }
        }.ask);
    }
}

test "a datagram does not wait behind the capsules sent before it" {
    var peer: Peer = .{};
    try World.play(setup(&peer, narrow), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Peer.of(world);
            var opened: capsules.Opened = undefined;
            try open(&opened, client, io, "/count");
            defer opened.deinit(io);
            // Half a second of them, less than the stream's first window.
            const count = 5;
            for (0..count) |_| try opened.conn.sendCapsule(io, own, &@as([10_000]u8, @splat('c')));
            try opened.conn.send(io, "now", .{});
            try opened.conn.sendCapsule(io, own, "end");
            try expectMessage(&opened.conn, io, own, "end");
            try testing.expect(at.before.? < count);
            try expect.equal(@as(usize, count + 1), at.capsules);
        }
    }.ask);
}

test "of what nobody takes the oldest gives way and is counted, and the stream has its turn among the rest" {
    var peer: Peer = .{};
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Peer.of(world);
            var late: capsules.Opened = undefined;
            try open(&late, client, io, "/late");
            defer late.deinit(io);
            var beside: capsules.Opened = undefined;
            try open(&beside, client, io, "/count");
            defer beside.deinit(io);
            // The handler of the second takes what is the first's.
            for (0..100) |i| {
                try late.conn.send(io, &@as([1000]u8, @splat(@intCast(i))), .{});
                try beside.conn.sendCapsule(io, own, "end");
                try expectMessage(&beside.conn, io, own, "end");
            }
            try late.conn.sendCapsule(io, own, "among them");
            try expectMessage(&late.conn, io, own, "taken");
            try testing.expect(at.dropped > 0);
            try expect.equal(@as(u64, 100), at.dropped + at.datagrams);
            try expect.equal(at.dropped, @as(u64, at.first.?));
            try expect.equal(@as(u8, 99), at.last);
            // A flood of datagrams does not hold a capsule back for good.
            try expect.equal(@as(?usize, 64), at.turn);
        }
    }.ask);
}

test "an end that receives nothing is told how many gave way, and one that sends too much how many never went" {
    var peer: Peer = .{ .until = 199 };
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Peer.of(world);
            var opened: capsules.Opened = undefined;
            try open(&opened, client, io, "/late");
            defer opened.deinit(io);
            for (0..200) |i| {
                try opened.conn.send(io, &@as([1000]u8, @splat(@intCast(i))), .{});
                try io.sleep(.fromMilliseconds(5), .awake);
            }
            try expectMessage(&opened.conn, io, own, "taken");
            try expect.equal(@as(u64, 0), opened.conn.displaced(io));
            try expect.equal(@as(u64, 72), at.overflowed);
            try expect.equal(@as(usize, 128), at.datagrams);
            try expect.equal(@as(u64, 0), at.dropped);
        }
    }.ask);
    peer = .{};
    try World.play(setup(&peer, narrow), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Peer.of(world);
            var opened: capsules.Opened = undefined;
            try open(&opened, client, io, "/count");
            defer opened.deinit(io);
            for (0..200) |_| try opened.conn.send(io, &@as([1000]u8, @splat('d')), .{});
            // Those that still wait take turns with the stream: they go first.
            try io.sleep(.fromSeconds(10), .awake);
            try opened.conn.sendCapsule(io, own, "end");
            try expectMessage(&opened.conn, io, own, "end");
            try testing.expect(opened.conn.displaced(io) > 0);
            try expect.equal(@as(u64, 200), at.datagrams + opened.conn.displaced(io));
        }
    }.ask);
}

test "a datagram that did not go within its time is dropped" {
    var counts: [2]usize = undefined;
    for (&counts, [_]?Io.Duration{ null, .fromMilliseconds(50) }) |*count, lasts| {
        var peer: Peer = .{};
        const Sending = struct {
            var time: ?Io.Duration = null;

            fn ask(_: *World, io: Io, client: *Client) anyerror!void {
                var opened: capsules.Opened = undefined;
                try open(&opened, client, io, "/count");
                defer opened.deinit(io);
                // A second of them.
                for (0..100) |_| try opened.conn.send(io, &@as([1000]u8, @splat('d')), .{ .lasts = time });
                try opened.conn.sendCapsule(io, own, "end");
                try expectMessage(&opened.conn, io, own, "end");
            }
        };
        Sending.time = lasts;
        try World.play(setup(&peer, narrow), Sending.ask);
        count.* = peer.datagrams;
    }
    try expect.equal(@as(usize, 100), counts[0]);
    try testing.expect(counts[1] > 0);
    try testing.expect(counts[1] < 50);
}

test "a wait for datagrams ends with the stream, with the connection, and by a cancel" {
    var peer: Peer = .{};
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var one: capsules.Opened = undefined;
            try open(&one, client, io, "/");
            defer one.deinit(io);
            var two: capsules.Opened = undefined;
            try open(&two, client, io, "/");
            defer two.deinit(io);
            var three: capsules.Opened = undefined;
            try open(&three, client, io, "/");
            defer three.deinit(io);

            try one.conn.sendCapsule(io, own, "bye");
            try testing.expect(try one.conn.receive(io) == null);

            var waiting = try io.concurrent(capsules.Conn.receive, .{ &two.conn, io });
            try io.sleep(.fromSeconds(1), .awake);
            try expect.failure(error.Canceled, waiting.cancel(io));

            // Nothing comes any more, which QUIC finds out by itself.
            world.part();
            defer world.heal();
            try expect.failure(error.ReadFailed, three.conn.receive(io));
            try expect.failure(error.WriteFailed, three.conn.send(io, "too late", .{}));
        }
    }.ask);
}

test "of two tasks on one stream each is told of its own cancel, and not of the other's" {
    var peer: Peer = .{};
    // Both ways go by the stream.
    try World.play(.{ .handler = &peer.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var one: capsules.Opened = undefined;
            try open(&one, client, io, "/late");
            defer one.deinit(io);
            var two: capsules.Opened = undefined;
            try open(&two, client, io, "/late");
            defer two.deinit(io);
            // More than the server takes while nobody reads there.
            const payload = try testing.allocator.alloc(u8, 3 << 20);
            defer testing.allocator.free(payload);
            @memset(payload, 'x');
            var writing = try io.concurrent(capsules.Conn.sendCapsule, .{ &one.conn, io, own, payload });
            var reading = try io.concurrent(capsules.Conn.receive, .{ &two.conn, io });
            try io.sleep(.fromSeconds(1), .awake);
            try expect.failure(error.Canceled, writing.cancel(io));
            try expect.failure(error.Canceled, reading.cancel(io));
            try two.conn.sendCapsule(io, own, "still");

            // Nothing comes any more, which QUIC finds out by itself.
            world.part();
            defer world.heal();
            try expect.failure(error.ReadFailed, one.conn.receive(io));
            try expect.failure(error.WriteFailed, two.conn.sendCapsule(io, own, "too late"));
        }
    }.ask);
}

test "a datagram that overtakes its request is kept for it" {
    var peer: Peer = .{};
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const first = try raw.ask(io, .{ .protocol = "test", .ends = false });
            defer first.deinit(io);
            var buffer: [64]u8 = undefined;
            // The first request's handler is there, and takes what comes.
            _ = try raw.connection.sendDatagram(io, "\x00one", .{});
            try testing.expectEqualStrings("\x00one", (try raw.connection.receiveDatagram(io, &buffer)).bytes);
            // For the second request, stream 4, which is not there yet.
            _ = try raw.connection.sendDatagram(io, "\x01two", .{});
            try io.sleep(.fromSeconds(1), .awake);
            const second = try raw.ask(io, .{ .protocol = "test", .ends = false });
            defer second.deinit(io);
            try testing.expectEqualStrings("\x01two", (try raw.connection.receiveDatagram(io, &buffer)).bytes);
        }
    }.ask);
}

/// A datagram for a GET, behind its request or before it.
fn Useless(comptime overtakes: bool) type {
    return struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const first = try raw.ask(io, .{ .protocol = "test", .ends = false });
            defer first.deinit(io);
            var buffer: [64]u8 = undefined;
            // The first request's handler is there, and takes what comes.
            _ = try raw.connection.sendDatagram(io, "\x00one", .{});
            try testing.expectEqualStrings("\x00one", (try raw.connection.receiveDatagram(io, &buffer)).bytes);
            if (overtakes) {
                _ = try raw.connection.sendDatagram(io, "\x01two", .{});
                try io.sleep(.fromMilliseconds(100), .awake);
            }
            const second = try raw.ask(io, .{ .ends = false });
            defer second.deinit(io);
            try io.sleep(.fromMilliseconds(100), .awake);
            if (!overtakes) _ = try raw.connection.sendDatagram(io, "\x01two", .{});
            try io.sleep(.fromSeconds(1), .awake);
            const code = @backingInt(wire.h3.ErrorCode.datagram_error);
            try expect.equal(jumpgate.Stream.Fate{ .sending = .{ .stopped = code }, .receiving = .{ .reset = code } }, second.fate(io));
            try expect.equal(@as(?anyerror, error.ReadFailed), Peer.of(world).ended);
            _ = try raw.connection.sendDatagram(io, "\x00three", .{});
            try testing.expectEqualStrings("\x00three", (try raw.connection.receiveDatagram(io, &buffer)).bytes);
        }
    };
}

test "a datagram for a request that has no use for any gives that one up alone, also when it comes first" {
    inline for ([_]bool{ false, true }) |overtakes| {
        errdefer std.debug.print("before the request: {}\n", .{overtakes});
        var peer: Peer = .{};
        try World.play(setup(&peer, .{}), Useless(overtakes).ask);
    }
}

test "none goes to a client that wants no more of its answer" {
    var peer: Peer = .{};
    try World.play(setup(&peer, .{}), struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const stream = try raw.ask(io, .{ .protocol = "test", .ends = false });
            defer stream.deinit(io);
            var buffer: [64]u8 = undefined;
            _ = try raw.connection.sendDatagram(io, "\x00one", .{});
            try testing.expectEqualStrings("\x00one", (try raw.connection.receiveDatagram(io, &buffer)).bytes);
            try stream.stop(io, @backingInt(wire.h3.ErrorCode.request_cancelled));
            try io.sleep(.fromMilliseconds(100), .awake);
            _ = try raw.connection.sendDatagram(io, "\x00two", .{});
            try io.sleep(.fromSeconds(1), .awake);
            // The handler took it, and its own to the client did not go.
            try expect.equal(@as(usize, 2), Peer.of(world).datagrams);
            var into: [1]jumpgate.Connection.Received = undefined;
            try expect.equal(@as(usize, 0), raw.connection.takeDatagrams(io, &into, &buffer).len);
        }
    }.ask);
}

/// A datagram that ends the connection, and the code it ends with.
fn Refused(comptime data: []const u8, comptime code: wire.h3.ErrorCode) type {
    return struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const stream = try raw.ask(io, .{ .protocol = "test", .ends = false });
            defer stream.deinit(io);
            _ = try raw.connection.sendDatagram(io, data, .{});
            try raw.connection.closed(io);
            const ending = raw.connection.ending(io) orelse return error.StillOpen;
            try testing.expect(ending == .peer and ending.peer == .application);
            try expect.equal(@as(u62, @backingInt(code)), ending.peer.application);
        }
    };
}

test "a datagram that says no stream, or one its client may not open, ends the connection" {
    var peer: Peer = .{};
    // The first of two bytes of a number.
    try World.play(setup(&peer, .{}), Refused("\x40", .datagram_error).ask);
    // The request after 16382 others.
    try World.play(setup(&peer, .{}), Refused("\x7f\xffx", .id_error).ask);
}
