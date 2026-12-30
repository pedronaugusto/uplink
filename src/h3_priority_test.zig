//! The order a server's answers go in (RFC 9218), on a network so slow that they
//! stand in line for it: which was whole first says which went first.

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
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const Priority = wire.Priority;

/// 100 kB a second: an answer alone takes two.
const narrow: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 100_000 };
const large = 200_000;
/// What is asked for comes at its whole length.
const uncoded: Client.Options = .{ .decompress = false };

fn answer(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, &@as([large]u8, @splat('x')));
}

/// One answer of many: what its request said, and when it was whole, counted
/// from `began`.
const Asked = struct {
    says: ?Priority,
    err: ?anyerror = error.NotAsked,
    took: Io.Duration = .zero,

    fn ask(asked: *Asked, io: Io, client: *Client, began: Io.Timestamp) void {
        asked.err = if (asked.whole(io, client)) |_| null else |err| err;
        asked.took = began.durationTo(Io.Clock.awake.now(io));
    }

    fn whole(asked: *const Asked, io: Io, client: *Client) anyerror!void {
        var response = try client.send(io, .{ .url = World.url ++ "/", .priority = asked.says });
        defer response.deinit(io);
        try expect.equal(wire.Version.h3, response.version);
        try expect.equal(@as(usize, large), try response.reader(io).discardRemaining());
    }

    /// Ask for all of them at once, in their order.
    fn all(asked: []Asked, io: Io, client: *Client) anyerror!void {
        const began = Io.Clock.awake.now(io);
        var group: Io.Group = .init;
        defer group.cancel(io);
        for (asked) |*one| try group.concurrent(io, ask, .{ one, io, client, began });
        try group.await(io);
        for (asked) |one| if (one.err) |err| return err;
    }

    fn isBefore(one: *const Asked, other: *const Asked) bool {
        return one.took.nanoseconds < other.took.nanoseconds;
    }
};

test "answers go in the order their requests ask for, whichever was asked for first" {
    try World.play(.{ .link = narrow, .handler = .of(answer), .client = uncoded }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var asked = [_]Asked{ .{ .says = .{ .urgency = 6 } }, .{ .says = null }, .{ .says = .{ .urgency = 1 } } };
            try Asked.all(&asked, io, client);
            try testing.expect(asked[2].isBefore(&asked[1]));
            try testing.expect(asked[1].isBefore(&asked[0]));
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "answers of use in parts share the network, as those nobody said anything of, and others go one by one" {
    const Case = struct { says: ?Priority, shares: bool };
    for ([_]Case{
        .{ .says = null, .shares = true },
        .{ .says = .{ .incremental = true }, .shares = true },
        .{ .says = .{}, .shares = false },
    }) |case| {
        var both: [2]Asked = @splat(.{ .says = case.says });
        var pair: Pair = .{ .asked = &both };
        try World.play(.{ .link = narrow, .handler = .of(answer), .client = .{ .decompress = false, .observer = &pair.observer } }, Pair.ask);
        const first = @min(both[0].took.toMilliseconds(), both[1].took.toMilliseconds());
        const last = @max(both[0].took.toMilliseconds(), both[1].took.toMilliseconds());
        // Together they take four seconds: one by one the first has its two.
        if (case.shares) try testing.expect(first * 5 > last * 4) else try testing.expect(first * 3 < last * 2);
    }
}

test "an answer that waits behind others for longer than a silence may last is no silence" {
    // The least window there is, so that the server's handlers wait for it.
    var options = uncoded;
    options.http2_settings.window = .literal("64KiB");
    try World.play(.{
        .link = narrow,
        .handler = .of(answer),
        .client = options,
        .server = .{ .timeouts = .{ .activity = .fromSeconds(1) } },
    }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            // Eight seconds of answers that go first.
            var asked: [5]Asked = @splat(.{ .says = .{ .urgency = 0 } });
            asked[0].says = .{ .urgency = 7 };
            try Asked.all(&asked, io, client);
            for (asked[1..]) |*one| try testing.expect(one.isBefore(&asked[0]));
        }
    }.ask);
}

/// Hands the body of a test what it asks.
const Pair = struct {
    observer: core.transport.Observer = .{ .eventFn = ignore },
    asked: *[2]Asked,

    fn ignore(_: *core.transport.Observer, _: core.transport.Observer.Event) void {}

    fn ask(world: *World, io: Io, client: *Client) anyerror!void {
        const pair: *Pair = @alignCast(@fieldParentPtr("observer", world.setup.client.observer.?));
        return Asked.all(pair.asked, io, client);
    }
};

/// Answers with the request's own `Priority`.
fn repeat(io: Io, request: *Request, response: *Response) anyerror!void {
    try response.send(io, request.headers.get("priority") orelse "none");
}

test "a request says its priority as it was given, and its own field goes before the option" {
    try World.play(.{ .handler = .of(repeat) }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const own: []const std.http.Header = &.{.{ .name = "priority", .value = "u=2" }};
            const Case = struct { ?Priority, []const std.http.Header, []const u8 };
            for ([_]Case{
                .{ null, &.{}, "none" },
                .{ .{}, &.{}, "u=3" },
                .{ .{ .urgency = 1, .incremental = true }, &.{}, "u=1, i" },
                .{ .{ .urgency = 1 }, own, "u=2" },
            }) |case| {
                var response = try client.send(io, .{ .url = World.url ++ "/", .priority = case[0], .headers = case[1] });
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .limited(64));
                defer testing.allocator.free(body);
                try testing.expectEqualStrings(case[2], body);
            }
        }
    }.ask);
}

/// A client made by hand, for what the one of this package does not say: how soon
/// an answer is wanted, beside its request (PRIORITY_UPDATE, RFC 9218 §7.2).
const Raw = struct {
    endpoint: jumpgate.Endpoint,
    shaking: shake.Client,
    connection: jumpgate.endpoint.Connection,
    control: jumpgate.endpoint.Stream,

    fn open(raw: *Raw, world: *World, io: Io, client: *Client) anyerror!void {
        const context = &client.shared.context;
        raw.endpoint = try .bind(testing.allocator, io, &.{ .ip4 = .unspecified(0) }, .{});
        errdefer raw.endpoint.deinit(io);
        errdefer raw.shaking.deinit();
        const offered = try raw.shaking.options(context, io, "server.test", .unpublished);
        raw.connection = try raw.endpoint.connect(io, &world.address, .{
            .tls = offered,
            .shaking = .{ .tuning = tuning.client(&context.http2), .timeout = .literal("10s"), .answerer = raw.shaking.answerer.calls() },
        });
        errdefer raw.connection.deinit(io);
        raw.control = try raw.connection.open(io, .unidirectional);
        errdefer raw.control.deinit(io);
        // The control stream's type, and a SETTINGS frame with nothing in it.
        try raw.control.write(io, "\x00\x04\x00");
    }

    fn deinit(raw: *Raw, io: Io) void {
        raw.control.deinit(io);
        raw.connection.deinit(io);
        raw.shaking.deinit();
        raw.endpoint.deinit(io);
    }

    /// Say `priority` of the answer on `stream`.
    fn want(raw: *Raw, io: Io, stream: u62, priority: Priority) anyerror!void {
        var buffer: [32]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try wire.h3.writePriorityUpdate(&w, stream, priority);
        try raw.control.write(io, w.buffered());
    }

    /// Ask for `/` on the next stream, whose `Priority` field is `field`.
    fn ask(raw: *Raw, io: Io, field: ?[]const u8) anyerror!Reading {
        var buffer: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        // The prefix of a section that takes nothing from the table, GET, https,
        // the authority, and the path `/`.
        try w.writeAll("\x00\x00\xd1\xd7\x50\x10server.test:8443\xc1");
        if (field) |value| {
            try w.writeAll("\x27\x01priority");
            try w.writeByte(@intCast(value.len));
            try w.writeAll(value);
        }
        const stream = try raw.connection.open(io, .bidirectional);
        errdefer stream.deinit(io);
        // A HEADERS frame, whose length is one byte below 64.
        try stream.write(io, &.{ 0x01, @intCast(w.end) });
        try stream.write(io, w.buffered());
        try stream.finish(io);
        return .{ .stream = stream };
    }
};

/// An answer on its way to `Raw`, and when it was whole, counted from `began`.
const Reading = struct {
    stream: jumpgate.endpoint.Stream,
    err: ?anyerror = error.NotRead,
    took: Io.Duration = .zero,

    fn read(r: *Reading, io: Io, began: Io.Timestamp) void {
        r.err = if (r.whole(io)) |_| null else |err| err;
        r.took = began.durationTo(Io.Clock.awake.now(io));
    }

    fn whole(r: *Reading, io: Io) anyerror!void {
        var buffer: [4096]u8 = undefined;
        var count: usize = 0;
        while (true) {
            const n = try r.stream.read(io, &buffer);
            if (n == 0) break;
            count += n;
        }
        try testing.expect(count > large);
    }

    /// Read all of them to their end, side by side.
    fn all(readings: []Reading, io: Io) anyerror!void {
        const began = Io.Clock.awake.now(io);
        var group: Io.Group = .init;
        defer group.cancel(io);
        for (readings) |*one| try group.concurrent(io, read, .{ one, io, began });
        try group.await(io);
        for (readings) |one| if (one.err) |err| return err;
    }

    fn deinitAll(readings: []const Reading, io: Io) void {
        for (readings) |one| one.stream.deinit(io);
    }

    fn isBefore(one: *const Reading, other: *const Reading) bool {
        return one.took.nanoseconds < other.took.nanoseconds;
    }
};

/// Time for what was sent last to be there.
const there: Io.Duration = .fromMilliseconds(500);

test "a priority said beside a request goes before the request's own, also when it comes first" {
    try World.play(.{ .link = narrow, .handler = .of(answer) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            // Of two for one request the later holds.
            try raw.want(io, 8, .{ .urgency = 7 });
            try raw.want(io, 8, .{ .urgency = 0 });
            try io.sleep(there, .awake);
            var readings: [3]Reading = undefined;
            for (&readings, [_]?[]const u8{ null, "u=2", "u=6" }, 0..) |*one, field, i| {
                errdefer Reading.deinitAll(readings[0..i], io);
                one.* = try raw.ask(io, field);
            }
            defer Reading.deinitAll(&readings, io);
            try Reading.all(&readings, io);
            try testing.expect(readings[2].isBefore(&readings[1]));
            try testing.expect(readings[1].isBefore(&readings[0]));
        }
    }.ask);
}

/// `answer`, which counts the times it was done.
const Counting = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    done: u32 = 0,

    fn handle(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const counting: *Counting = @alignCast(@fieldParentPtr("handler", handler));
        try answer(io, request, response);
        counting.done += 1;
    }
};

test "a priority said once the handler is done moves what is left of its answer" {
    var counting: Counting = .{};
    try World.play(.{ .link = narrow, .handler = &counting.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            var readings: [2]Reading = undefined;
            readings[0] = try raw.ask(io, "u=3");
            defer readings[0].stream.deinit(io);
            readings[1] = try raw.ask(io, "u=3");
            defer readings[1].stream.deinit(io);
            try io.sleep(there, .awake);
            // Both answers are whole in QUIC, and the first is under way.
            const at: *Counting = @alignCast(@fieldParentPtr("handler", world.setup.handler));
            try expect.equal(@as(u32, 2), at.done);
            try raw.want(io, 4, .{ .urgency = 1 });
            try Reading.all(&readings, io);
            try testing.expect(readings[1].isBefore(&readings[0]));
        }
    }.ask);
}

test "of the priorities said for requests to come sixteen are kept, those of the last requests" {
    try World.play(.{ .link = narrow, .handler = .of(answer) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            // Those of the first four are dropped, whichever came first.
            for (0..20) |i| try raw.want(io, @intCast(4 * (19 - i)), .{ .urgency = 1 });
            try io.sleep(there, .awake);
            var readings: [5]Reading = undefined;
            for (&readings, 0..) |*one, i| {
                errdefer Reading.deinitAll(readings[0..i], io);
                one.* = try raw.ask(io, "u=6");
            }
            defer Reading.deinitAll(&readings, io);
            try Reading.all(&readings, io);
            for (readings[0..4]) |*one| try testing.expect(readings[4].isBefore(one));
        }
    }.ask);
}

test "a priority of an answer that is over changes nothing, and one of a request nobody may make ends the connection" {
    try World.play(.{ .handler = .of(answer) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            for (0..2) |i| {
                var one = try raw.ask(io, null);
                defer one.stream.deinit(io);
                try one.whole(io);
                try io.sleep(there, .awake);
                try raw.want(io, @intCast(4 * i), .{ .urgency = 0 });
                try io.sleep(there, .awake);
            }
            try testing.expect(raw.connection.ending(io) == null);
            try raw.want(io, 4 << 40, .{});
            try raw.connection.closed(io);
            const ending = raw.connection.ending(io) orelse return error.StillOpen;
            try testing.expect(ending == .peer and ending.peer == .application);
            try expect.equal(@as(u62, @backingInt(wire.h3.ErrorCode.id_error)), ending.peer.application);
        }
    }.ask);
}
