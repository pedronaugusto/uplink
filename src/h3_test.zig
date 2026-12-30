//! The test root of HTTP/3's module, built over the core as a program's build
//! has it: a client and a server of uplink's on the simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

test {
    _ = @import("h3.zig");
}

const greeting = "hello over QUIC";

fn hello(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, greeting);
}

/// Sends the request's body back as it comes.
fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    _ = try request.reader(io).streamRemaining(w);
    try response.end(io);
}

/// More than any window either end begins with.
const large = 3 << 20;

/// `/large` is answered with `large` bytes, anything else with the greeting.
fn largeOrSmall(io: Io, request: *Request, response: *Response) anyerror!void {
    if (!std.mem.eql(u8, request.path, "/large")) return response.send(io, greeting);
    const w = try response.writer(io);
    var chunk: [4096]u8 = undefined;
    var sent: usize = 0;
    while (sent < large) : (sent += chunk.len) {
        fill(&chunk, sent);
        try w.writeAll(&chunk);
    }
    try response.end(io);
}

/// The bytes every large body has at `offset`.
fn fill(bytes: []u8, offset: usize) void {
    for (bytes, 0..) |*byte, i| byte.* = @truncate(((offset + i) *% 0x9e37_79b9) >> 16); // safe: any byte will do
}

fn expectGreeting(io: Io, client: *Client, target: []const u8) anyerror!void {
    var response = try client.send(io, .{ .url = target });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    try testing.expect(response.version == .h3);
    const body = try response.collect(testing.allocator, io, .limited(1 << 10));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings(greeting, body);
}

/// `largeOrSmall`, which says how long it was at a large body it could not send.
const Watched = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    gave_up: ?Io.Duration = null,

    fn of(handler: *Server.Handler) *Watched {
        return @alignCast(@fieldParentPtr("handler", handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const before = Io.Clock.awake.now(io);
        largeOrSmall(io, request, response) catch |err| {
            Watched.of(handler).gave_up = before.durationTo(Io.Clock.awake.now(io));
            return err;
        };
    }
};

/// Takes the request's body before it greets.
fn swallow(io: Io, request: *Request, response: *Response) anyerror!void {
    _ = try request.reader(io).discardRemaining();
    try response.send(io, greeting);
}

/// Lets the request's body wait.
fn sleepOn(io: Io, _: *Request, response: *Response) anyerror!void {
    try io.sleep(.fromSeconds(8), .awake);
    try response.send(io, greeting);
}

/// Read a large body to its end and check each byte; `got` is how much came.
fn expectLarge(io: Io, response: *core.client.Response, got: *usize) anyerror!void {
    var chunk: [4096]u8 = undefined;
    var wanted: [4096]u8 = undefined;
    while (true) {
        const n = try response.reader(io).readSliceShort(&chunk);
        fill(wanted[0..n], got.*);
        try expect.equalSlices(u8, wanted[0..n], chunk[0..n]);
        got.* += n;
        if (n < chunk.len) break;
    }
    try expect.equal(@as(usize, large), got.*);
}

/// What became of one request of many.
const Result = struct {
    err: ?anyerror = null,
    /// What the response says of a read that failed.
    cause: ?anyerror = null,
    /// How much of a large body came.
    got: usize = 0,
    took: Io.Duration = .zero,

    const Kind = enum { small, whole, part };

    fn ask(result: *Result, io: Io, client: *Client, kind: Kind) void {
        const before = Io.Clock.awake.now(io);
        defer result.took = before.durationTo(Io.Clock.awake.now(io));
        result.fetch(io, client, kind) catch |err| {
            result.err = err;
        };
    }

    fn fetch(result: *Result, io: Io, client: *Client, kind: Kind) anyerror!void {
        if (kind == .small) return expectGreeting(io, client, World.url ++ "/small");
        var response = try client.send(io, .{ .url = World.url ++ "/large" });
        defer response.deinit(io);
        result.read(io, &response, kind) catch |err| {
            if (err == error.ReadFailed) result.cause = response.failure();
            return err;
        };
    }

    fn read(result: *Result, io: Io, response: *core.client.Response, kind: Kind) anyerror!void {
        if (kind == .whole) return expectLarge(io, response, &result.got);
        var some: [10_000]u8 = undefined;
        try response.reader(io).readSliceAll(&some);
        result.got = some.len;
    }

    /// Fail with the first that failed, every one that did told.
    fn check(results: []const Result, kindOf: *const fn (i: usize) Kind) anyerror!void {
        var first: ?anyerror = null;
        for (results, 0..) |result, i| {
            const err = result.err orelse continue;
            std.debug.print("request {d}, {t}: {t}, {t}, after {d} bytes and {d} ms\n", .{ i, kindOf(i), err, result.cause orelse err, result.got, result.took.toMilliseconds() });
            if (first == null) first = err;
        }
        if (first) |err| return err;
    }
};

/// A network at its worst that still carries.
const bad: shakedown.Sim.Net.Link = .{
    .latency = .{ .uniform = .{ .min = .fromMilliseconds(5), .max = .fromMilliseconds(20) } },
    .loss_per_million = 50_000,
    .duplicate_per_million = 20_000,
    .reorder_per_million = 50_000,
};

test "requests are answered over HTTP/3, one after the other on one connection" {
    try World.play(.{ .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..3) |_| try expectGreeting(io, client, World.url ++ "/");
            const stats = world.server.stats(io);
            try expect.equal(@as(u64, 1), stats.accepted);
            try expect.equal(@as(u64, 3), stats.requests);
        }
    }.ask);
}

test "a body goes both ways as it comes, over a network that loses, repeats and reorders" {
    for ([_]u64{ 1, 2, 3, 4 }) |seed| try World.play(.{ .seed = seed, .link = bad, .handler = .of(echo) }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 300_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.ok, response.status);
            const got = try response.collect(testing.allocator, io, .limited(sent.len + 1));
            defer testing.allocator.free(got);
            try expect.equalSlices(u8, sent, got);
        }
    }.ask);
}

test "a response nobody reads holds up no other on its connection" {
    try World.play(.{ .handler = .of(largeOrSmall) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var slow = try client.send(io, .{ .url = World.url ++ "/large" });
            defer slow.deinit(io);
            for (0..20) |_| try expectGreeting(io, client, World.url ++ "/small");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            var got: usize = 0;
            try expectLarge(io, &slow, &got);
        }
    }.ask);
}

test "many requests at once share one connection, some of them given up" {
    try World.play(.{ .link = bad, .handler = .of(largeOrSmall) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            // The first opens the connection the others share.
            try expectGreeting(io, client, World.url ++ "/small");
            var results: [24]Result = @splat(.{});
            var group: Io.Group = .init;
            defer group.cancel(io);
            for (&results, 0..) |*result, i| try group.concurrent(io, Result.ask, .{ result, io, client, kindOf(i) });
            try group.await(io);
            try Result.check(&results, kindOf);
            try expectGreeting(io, client, World.url ++ "/small");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }

        fn kindOf(i: usize) Result.Kind {
            return ([_]Result.Kind{ .small, .whole, .part })[i % 3];
        }
    }.ask);
}

/// 100 kB a second.
const narrow: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 100_000 };

test "a large answer takes the time a slow network needs, longer than the server waits for one that stands still" {
    // The client opens its window by an eighth, which takes over a second.
    try World.play(.{
        .link = narrow,
        .handler = .of(largeOrSmall),
        .server = .{ .timeouts = .{ .activity = .fromSeconds(1) } },
    }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            var results: [1]Result = .{.{}};
            results[0].ask(io, client, .whole);
            try Result.check(&results, whole);
        }

        fn whole(_: usize) Result.Kind {
            return .whole;
        }
    }.ask);
}

test "a large request takes the time a slow network needs, longer than the client waits for one that stands still" {
    // QUIC has the last of the body long before the server does, and until then
    // there is no answer to read.
    try World.play(.{
        .link = narrow,
        .handler = .of(swallow),
        .client = .{ .retries = .none, .timeouts = .{ .activity = .fromMilliseconds(500) } },
    }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 500_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.ok, response.status);
        }
    }.ask);
}

test "an answer its client never reads is given up after the activity timeout, and the connection stays" {
    var watched: Watched = .{};
    try World.play(.{
        .handler = &watched.handler,
        .server = .{ .timeouts = .{ .activity = .fromSeconds(2) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, .{ .url = World.url ++ "/large" });
            defer response.deinit(io);
            try io.sleep(.fromSeconds(10), .awake);
            const gave_up = Watched.of(world.setup.handler).gave_up orelse return error.HandlerStillWrites;
            // The client's machine takes a window of it, so the silence begins
            // once more at most.
            try testing.expect(gave_up.toMilliseconds() >= 2000 and gave_up.toMilliseconds() < 5000);
            var got: usize = 0;
            try expect.failure(error.ReadFailed, expectLarge(io, &response, &got));
            try expect.equal(error.ConnectionFailed, response.failure());
            try expectGreeting(io, client, World.url ++ "/small");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a request whose body the server never reads fails after the client's activity timeout, and the connection stays" {
    try World.play(.{
        .handler = .of(sleepOn),
        .client = .{ .retries = .none, .timeouts = .{ .activity = .fromSeconds(2) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 1 << 20);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            const before = Io.Clock.awake.now(io);
            try expect.failure(error.TimedOut, client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } }));
            const took = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
            try testing.expect(took >= 2000 and took < 5000);
            // Another is not answered in its time either, on the same connection.
            try expect.failure(error.TimedOut, client.send(io, .{ .url = World.url ++ "/" }));
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a request head past the server's limits is answered with a 431, and the connection stays" {
    try World.play(.{
        .handler = .of(hello),
        .server = .{ .limits = .{ .max_head = .literal("2KiB"), .max_fields = 100 } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            {
                const long: [3000]u8 = @splat('a');
                var response = try client.send(io, .{ .url = World.url ++ "/", .headers = &.{.{ .name = "x-long", .value = &long }} });
                defer response.deinit(io);
                try expect.equal(std.http.Status.request_header_fields_too_large, response.status);
            }
            try expectGreeting(io, client, World.url ++ "/");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a server that is not there fails the request in the client's own time" {
    try World.play(.{ .handler = .of(hello), .serves = false, .client = .{ .retries = .none, .timeouts = .{ .connect = .fromSeconds(2) } } }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const before = Io.Clock.awake.now(io);
            var diagnostics: core.transport.Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = World.url ++ "/", .diagnostics = &diagnostics }));
            try expect.equal(core.transport.Diagnostics.Timeout.connect, diagnostics.timeout.?);
            const took = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
            try testing.expect(took >= 2000 and took < 4000);
        }
    }.ask);
}
