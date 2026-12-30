//! The order a server's answers go in (RFC 9218), on a network so slow that they
//! stand in line for it: which was whole first says which went first.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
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
