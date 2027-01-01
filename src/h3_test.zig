//! The test root of HTTP/3's module, built over the core as a program's build
//! has it: a client and a server of uplink's on the simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
const Raw = @import("testing/H3Raw.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const Interim = core.client.Request.Interim;

test {
    _ = h3;
    _ = @import("h3/Datagrams.zig");
    _ = @import("h3_both_ways_test.zig");
    _ = @import("h3_datagram_test.zig");
    _ = @import("h3_early_test.zig");
    _ = @import("h3_message_test.zig");
    _ = @import("h3_priority_test.zig");
    _ = @import("h3_proxy_test.zig");
    _ = @import("h3_rules_test.zig");
    _ = @import("h3_system_test.zig");
    _ = @import("h3_waits_test.zig");
    _ = @import("h3_ways_test.zig");
    _ = @import("h3_window_test.zig");
    _ = @import("h3_ws_test.zig");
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

/// `/large` is answered with `large` bytes, `/echo` with the request's own, and
/// anything else with the greeting.
fn largeOrSmall(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/echo")) return echo(io, request, response);
    if (!std.mem.eql(u8, request.path, "/large")) return response.send(io, greeting);
    try writeLarge(try response.writer(io));
    try response.end(io);
}

fn writeLarge(w: *Io.Writer) Io.Writer.Error!void {
    var chunk: [4096]u8 = undefined;
    var sent: usize = 0;
    while (sent < large) : (sent += chunk.len) {
        fill(&chunk, sent);
        try w.writeAll(&chunk);
    }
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
    return readLarge(response.reader(io), got);
}

fn readLarge(r: *Io.Reader, got: *usize) anyerror!void {
    var chunk: [4096]u8 = undefined;
    var wanted: [4096]u8 = undefined;
    while (true) {
        const n = try r.readSliceShort(&chunk);
        fill(wanted[0..n], got.*);
        try expect.equalSlices(u8, wanted[0..n], chunk[0..n]);
        got.* += n;
        if (n < chunk.len) break;
    }
    try expect.equal(@as(usize, large), got.*);
}

/// Send a body and have it back.
fn expectEcho(io: Io, client: *Client, len: usize) anyerror!void {
    const sent = try testing.allocator.alloc(u8, len);
    defer testing.allocator.free(sent);
    fill(sent, 0);
    var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/echo", .body = .{ .bytes = sent } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    const got = try response.collect(testing.allocator, io, .limited(sent.len + 1));
    defer testing.allocator.free(got);
    try expect.equalSlices(u8, sent, got);
}

/// What the server said of the waits that ran out.
const Seen = struct {
    observer: Server.Observer = .{ .eventFn = hear },
    ran_out: std.EnumArray(Server.Timeout, u32) = .initFill(0),

    fn of(world: *const World) *Seen {
        return @alignCast(@fieldParentPtr("observer", world.setup.server.observer.?));
    }

    fn hear(observer: *Server.Observer, event: Server.Observer.Event) void {
        const seen: *Seen = @alignCast(@fieldParentPtr("observer", observer));
        switch (event) {
            .timed_out => |wait| seen.ran_out.getPtr(wait.phase).* += 1,
            else => {},
        }
    }
};

/// What became of one request of many.
const Result = struct {
    err: ?anyerror = null,
    /// What the response says of a read that failed.
    cause: ?anyerror = null,
    /// How much of a large body came.
    got: usize = 0,
    took: Io.Duration = .zero,

    /// A small answer; a large one, or the front of it; a body sent back.
    const Kind = enum { small, whole, part, echo };

    fn ask(result: *Result, io: Io, client: *Client, kind: Kind) void {
        const before = Io.Clock.awake.now(io);
        defer result.took = before.durationTo(Io.Clock.awake.now(io));
        result.fetch(io, client, kind) catch |err| {
            result.err = err;
        };
    }

    fn fetch(result: *Result, io: Io, client: *Client, kind: Kind) anyerror!void {
        if (kind == .small) return expectGreeting(io, client, World.url ++ "/small");
        if (kind == .echo) return expectEcho(io, client, 100_000);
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
            try expectEcho(io, client, 300_000);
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

test "a request names its host once, by :authority or Host or both alike, and is a 400 otherwise" {
    const Case = struct { u10, ?[]const u8, ?[]const u8 };
    const cases = [_]Case{
        .{ 200, "server.test:8443", null },
        .{ 200, null, "server.test:8443" },
        .{ 200, "server.test:8443", "SERVER.test:8443" },
        .{ 400, null, null },
        .{ 400, "", null },
        .{ 400, null, "" },
        .{ 400, "server.test:8443", "other.test" },
        .{ 400, "somebody@server.test:8443", null },
    };
    try World.play(.{ .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var direct: Direct = .{ .context = &client.shared.context };
            try direct.open(io);
            defer direct.close(io);
            for (cases) |case| {
                const wanted, const authority, const host = case;
                errdefer std.debug.print("authority {?s}, host {?s}\n", .{ authority, host });
                var fields: [5]wire.hpack.Field = undefined;
                var n = try (wire.message.Pseudo{ .method = "GET", .scheme = "https", .authority = authority, .path = "/" }).put(&fields);
                if (host) |value| {
                    fields[n] = .{ .name = "host", .value = value };
                    n += 1;
                }
                const stream = try direct.connection.open(io, fields[0..n], .{ .end_stream = true });
                defer stream.finish(io);
                try stream.awaitHead(io, null);
                try expect.equal(@as(?u10, wanted), stream.status);
            }
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
        }
    }.ask);
}

test "a client sends no head larger than the server says it takes, and the connection stays" {
    try World.play(.{ .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            // The server's settings come with the first answer.
            try expectGreeting(io, client, World.url ++ "/");
            const long: [40_000]u8 = @splat('~');
            try expect.failure(error.InvalidHeader, client.send(io, .{ .url = World.url ++ "/", .headers = &.{.{ .name = "x-long", .value = &long }} }));
            try expectGreeting(io, client, World.url ++ "/");
            const stats = world.server.stats(io);
            try expect.equal(@as(u64, 1), stats.accepted);
            try expect.equal(@as(u64, 2), stats.requests);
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

// How a connection ends.

test "a large answer is whole however long a slow network takes past the server's idle time" {
    try World.play(.{
        .link = narrow,
        .handler = .of(largeOrSmall),
        .server = .{ .timeouts = .{ .idle = .fromSeconds(1) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var results: [1]Result = .{.{}};
            results[0].ask(io, client, .whole);
            try Result.check(&results, whole);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }

        fn whole(_: usize) Result.Kind {
            return .whole;
        }
    }.ask);
}

test "a connection nobody asks anything on ends after the server's idle time, and the next request opens another" {
    var seen: Seen = .{};
    try World.play(.{
        .handler = .of(hello),
        .server = .{ .timeouts = .{ .idle = .fromSeconds(2) }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expectGreeting(io, client, World.url ++ "/");
            try io.sleep(.fromSeconds(1), .awake);
            // The time begins again with each request.
            try expectGreeting(io, client, World.url ++ "/");
            try io.sleep(.fromMilliseconds(1500), .awake);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.idle));
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expectGreeting(io, client, World.url ++ "/");
            try expect.equal(@as(u64, 2), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a shutdown lets an answer arrive that a slow network still carries" {
    try World.play(.{
        .link = narrow,
        .handler = .of(largeOrSmall),
        .server = .{ .timeouts = .{ .shutdown = .fromSeconds(120) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, .{ .url = World.url ++ "/large" });
            defer response.deinit(io);
            const before = Io.Clock.awake.now(io);
            var stopping = try world.stopServer();
            var got: usize = 0;
            const read = expectLarge(io, &response, &got);
            stopping.await(world.server_node.io());
            try read;
            // It ends with the answer, not with its time.
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 100_000);
        }
    }.ask);
}

test "a shutdown whose time runs out cuts the answer, and the client says that it is not whole" {
    try World.play(.{
        .link = narrow,
        .handler = .of(largeOrSmall),
        .server = .{ .timeouts = .{ .shutdown = .fromSeconds(2) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, .{ .url = World.url ++ "/large" });
            defer response.deinit(io);
            const before = Io.Clock.awake.now(io);
            var stopping = try world.stopServer();
            var got: usize = 0;
            const read = expectLarge(io, &response, &got);
            const took = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
            stopping.await(world.server_node.io());
            try expect.failure(error.ReadFailed, read);
            try expect.equal(error.ConnectionFailed, response.failure());
            try testing.expect(got > 0 and got < large);
            // What the network had taken before comes first.
            try testing.expect(took >= 2000 and took < 10_000);
        }
    }.ask);
}

test "a request on its way when the server begins to shut down is answered" {
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(50) } },
        .handler = .of(hello),
        .client = .{ .retries = .none },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expectGreeting(io, client, World.url ++ "/");
            var stopping = try world.stopServer();
            // The client hears of it when half of this one's time is over.
            const asked = expectGreeting(io, client, World.url ++ "/");
            stopping.await(world.server_node.io());
            try asked;
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expect.equal(@as(u64, 2), world.server.stats(io).requests);
        }
    }.ask);
}

/// Greets before it takes the request's body, and counts what it took.
const Eager = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    taken: ?usize = null,

    fn of(handler: *Server.Handler) *Eager {
        return @alignCast(@fieldParentPtr("handler", handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        try response.send(io, greeting);
        Eager.of(handler).taken = try request.reader(io).discardRemaining();
    }
};

test "a request that is answered before all of it arrived still arrives whole, though its client is closed" {
    var eager: Eager = .{};
    try World.play(.{ .link = narrow, .handler = &eager.handler }, struct {
        fn ask(world: *World, io: Io, _: *Client) anyerror!void {
            // As much as goes without waiting for the server's leave.
            const sent = try testing.allocator.alloc(u8, 60_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            {
                var client: Client = .init(testing.allocator, world.clientOptions());
                defer client.deinit(io);
                var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try expect.equal(null, Eager.of(world.setup.handler).taken);
            }
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(?usize, sent.len), Eager.of(world.setup.handler).taken);
        }
    }.ask);
}

test "a request on its way on a slow network arrives after its client was closed, though it takes longer than a server may take nothing" {
    var eager: Eager = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 1600 },
        .handler = &eager.handler,
        .client = .{ .timeouts = .{ .connect = .fromSeconds(60), .handshake = .fromSeconds(60) } },
        .server = .{ .timeouts = .{ .handshake = .fromSeconds(60) } },
    }, struct {
        fn ask(world: *World, io: Io, _: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 60_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            var before: Io.Timestamp = undefined;
            {
                var client: Client = .init(testing.allocator, world.clientOptions());
                defer client.deinit(io);
                var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .limited(1 << 10));
                defer testing.allocator.free(body);
                try testing.expectEqualStrings(greeting, body);
                before = Io.Clock.awake.now(io);
            }
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() > 30_000);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(?usize, sent.len), Eager.of(world.setup.handler).taken);
        }
    }.ask);
}

test "a client that is closed waits two minutes at most for a server that takes a little at a time" {
    var eager: Eager = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 400 },
        .handler = &eager.handler,
        .client = .{ .timeouts = .{ .connect = .fromSeconds(300), .handshake = .fromSeconds(300), .activity = .fromSeconds(60) } },
        .server = .{ .timeouts = .{ .handshake = .fromSeconds(300) } },
    }, struct {
        fn ask(world: *World, io: Io, _: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 60_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            var before: Io.Timestamp = undefined;
            {
                var client: Client = .init(testing.allocator, world.clientOptions());
                defer client.deinit(io);
                var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                before = Io.Clock.awake.now(io);
            }
            const seconds = before.durationTo(Io.Clock.awake.now(io)).toSeconds();
            errdefer std.debug.print("took {d} s\n", .{seconds});
            try testing.expect(seconds >= 119 and seconds <= 121);
        }
    }.ask);
}

test "a connection has its room on its route until what is on its way arrived" {
    var eager: Eager = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) }, .bandwidth = 10_000 },
        .handler = &eager.handler,
        .client = .{ .pool = .{ .max_idle = 0, .max_per_route = 1 } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 60_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            {
                var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent } });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
            }
            try expect.equal(@as(?usize, null), Eager.of(world.setup.handler).taken);
            var asking = try io.concurrent(expectGreeting, .{ io, client, World.url ++ "/" });
            // what it came to is the awaited result below
            defer asking.cancel(io) catch {};
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try asking.await(io);
            try expect.equal(@as(u64, 2), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a client whose network is gone gives its requests up in their time, and closes at once" {
    try World.play(.{
        .link = steady,
        .handler = .of(largeOrSmall),
        .client = .{ .retries = .none, .timeouts = .{ .activity = .fromSeconds(1) } },
    }, struct {
        fn ask(world: *World, io: Io, _: *Client) anyerror!void {
            for ([_]Result.Kind{ .small, .echo }) |kind| {
                errdefer std.debug.print("{t}\n", .{kind});
                var before: Io.Timestamp = undefined;
                {
                    var client: Client = .init(testing.allocator, world.clientOptions());
                    defer client.deinit(io);
                    try expectGreeting(io, &client, World.url ++ "/small");
                    world.part();
                    var result: Result = .{};
                    result.ask(io, &client, kind);
                    try expect.equal(@as(?anyerror, error.TimedOut), result.err);
                    before = Io.Clock.awake.now(io);
                }
                try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 100);
                world.heal();
            }
        }
    }.ask);
}

test "a client that never says it has the last of an answer keeps its connection no longer than the activity timeout" {
    var seen: Seen = .{};
    try World.play(.{
        .link = steady,
        .handler = .of(hello),
        .server = .{ .timeouts = .{ .activity = .fromSeconds(2) }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expectGreeting(io, client, World.url ++ "/");
            var results: [1]Result = .{.{}};
            var asking = try io.concurrent(Result.ask, .{ &results[0], io, client, .small });
            defer asking.cancel(io);
            // The request arrived, and nothing after it does.
            try io.sleep(.fromMilliseconds(15), .awake);
            world.mute();
            asking.await(io);
            try Result.check(&results, small);
            try io.sleep(.fromMilliseconds(1500), .awake);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
            try io.sleep(.fromSeconds(4), .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.activity));
            world.heal();
        }

        fn small(_: usize) Result.Kind {
            return .small;
        }
    }.ask);
}

/// Greets without a look at the request's body, and is done with it later.
fn curt(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, greeting);
    try io.sleep(.fromMilliseconds(200), .awake);
}

test "a client that never ends a request it was told to stop keeps its connection no longer than the activity timeout" {
    var seen: Seen = .{};
    try World.play(.{
        .link = steady,
        .handler = .of(curt),
        .server = .{ .timeouts = .{ .activity = .fromSeconds(2) }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var direct: Direct = .{ .context = &client.shared.context };
            try direct.open(io);
            defer direct.close(io);
            const stream = try direct.connection.open(io, &.{
                .{ .name = ":method", .value = "POST" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "server.test:8443" },
                .{ .name = ":path", .value = "/" },
            }, .{});
            defer stream.finish(io);
            try stream.awaitHead(io, null);
            try expect.equal(@as(?u10, 200), stream.status);
            // The server hears that the answer is here, and not that the
            // request ends.
            try io.sleep(.fromMilliseconds(100), .awake);
            world.mute();
            try io.sleep(.fromMilliseconds(1500), .awake);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
            try io.sleep(.fromSeconds(4), .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.activity));
            world.heal();
        }
    }.ask);
}

/// How long after a request began it, or its server, is struck.
const Struck = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    after: Io.Duration,

    fn of(world: *const World) *Struck {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(_: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        return largeOrSmall(io, request, response);
    }
};

/// A handler at one of its waits, and how it came out of it.
const Waiting = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    way: Way,
    end: End,
    told: ?anyerror = null,
    /// At the server's end: whether the cancel reached it too, at a wait of its own.
    is_canceled: bool = false,
    /// How many requests came.
    asked: u32 = 0,
    /// The connection is over, as the handler of a second request heard.
    over: Io.Event = .unset,

    /// It reads the request's body; writes its answer; gives an answer whole;
    /// waits for its client to leave; or does work of its own until after the
    /// connection's end, and answers then.
    const Way = enum { read, write, send, gone, work };

    /// How the connection ends under it.
    const End = enum { silence, close, shutdown };

    const whole: [large]u8 = @splat('x');

    fn of(world: *const World) *Waiting {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const waiting: *Waiting = @alignCast(@fieldParentPtr("handler", handler));
        waiting.asked += 1;
        if (waiting.asked == 2) {
            // At the server's own end the first is to be canceled at its work.
            if (try request.gone(io, .none) and waiting.end != .shutdown) waiting.over.set(io);
            return;
        }
        waiting.wait(io, request, response) catch |err| {
            waiting.told = err;
            if (waiting.end == .shutdown and err != error.Canceled) io.sleep(.fromSeconds(60), .awake) catch |canceled| {
                waiting.is_canceled = canceled == error.Canceled;
                io.recancel();
            };
            return err;
        };
    }

    fn wait(waiting: *Waiting, io: Io, request: *Request, response: *Response) anyerror!void {
        switch (waiting.way) {
            .read => _ = request.reader(io).discardRemaining() catch return request.failure(),
            .write => writeLarge(try response.writer(io)) catch return response.failure(),
            .send => try response.send(io, &whole),
            .gone => return if (try request.gone(io, .none)) error.ClientGone else error.ClientStays,
            .work => {
                try waiting.over.wait(io);
                try response.send(io, greeting);
            },
        }
    }

    /// What it is told. One that waits for something of the connection's hears that
    /// it is over, though the server's own end cancels it at the same moment; one
    /// that waits for nothing of it hears of the cancel alone.
    fn expected(waiting: *const Waiting) anyerror {
        return switch (waiting.way) {
            .read => error.ConnectionFailed,
            .write, .send => error.WriteFailed,
            .gone => error.ClientGone,
            .work => if (waiting.end == .shutdown) error.Canceled else error.WriteFailed,
        };
    }
};

test "a handler hears that its connection is over, whichever way it waits and whoever ended it, and is canceled only by the server's end" {
    for (std.enums.values(Waiting.End)) |end| for (std.enums.values(Waiting.Way)) |way| {
        errdefer std.debug.print("{t} at {t}\n", .{ way, end });
        var waiting: Waiting = .{ .way = way, .end = end };
        try World.play(.{
            .handler = &waiting.handler,
            .server = .{ .timeouts = .{ .activity = null, .shutdown = .fromSeconds(2) } },
        }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Waiting.of(world);
                var raw: Raw = undefined;
                try raw.open(world, io, client);
                defer raw.deinit(io);
                const stream = try raw.ask(io, .{ .ends = at.way != .read });
                defer stream.deinit(io);
                try io.sleep(.fromSeconds(1), .awake);
                try expect.equal(@as(?anyerror, null), at.told);
                // One that waits on the connection, and tells the one at work of
                // its end.
                const beside = if (at.way == .work) try raw.ask(io, .{}) else null;
                defer if (beside) |other| other.deinit(io);
                if (beside != null) try io.sleep(.fromSeconds(1), .awake);
                switch (at.end) {
                    .silence => world.part(),
                    .close => raw.connection.close(io, @backingInt(wire.h3.ErrorCode.no_error), ""),
                    .shutdown => {
                        var stopping = try world.stopServer();
                        stopping.await(world.server_node.io());
                    },
                }
                // A silence is found out within 30 seconds: the client is asked
                // after 15, and has 15 to answer.
                try io.sleep(.fromSeconds(35), .awake);
                try expect.equal(@as(?anyerror, at.expected()), at.told);
                try expect.equal(at.end == .shutdown and at.way != .work, at.is_canceled);
                try expect.equal(@as(u32, 0), world.server.stats(io).open);
            }
        }.ask);
    };
}

/// A handler at work of its own, which waits for nothing of its connection's.
const Laboring = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    /// Those at work, those canceled, and those that finished.
    at_work: u32 = 0,
    canceled: u32 = 0,
    finished: u32 = 0,

    fn of(world: *const World) *Laboring {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const laboring: *Laboring = @alignCast(@fieldParentPtr("handler", handler));
        laboring.at_work += 1;
        defer laboring.at_work -= 1;
        io.sleep(.fromSeconds(20), .awake) catch |err| {
            laboring.canceled += 1;
            return err;
        };
        laboring.finished += 1;
        try response.send(io, greeting);
    }

    /// Waits for its client to leave, and works on then.
    fn tidies(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const laboring: *Laboring = @alignCast(@fieldParentPtr("handler", handler));
        laboring.at_work += 1;
        defer laboring.at_work -= 1;
        if (!try request.gone(io, .none)) return response.send(io, greeting);
        io.sleep(.fromSeconds(20), .awake) catch |err| {
            laboring.canceled += 1;
            return err;
        };
        laboring.finished += 1;
    }
};

test "a handler that waits for its client to refuse the answer is told, and not canceled for it" {
    var laboring: Laboring = .{ .handler = .{ .handleFn = Laboring.tidies } };
    try World.play(.{ .handler = &laboring.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Laboring.of(world);
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const given_up = try raw.ask(io, .{});
            defer given_up.deinit(io);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u32, 1), at.at_work);
            try given_up.stop(io, @backingInt(wire.h3.ErrorCode.request_cancelled));
            try io.sleep(.fromSeconds(30), .awake);
            try expect.equal(@as(u32, 0), at.canceled);
            try expect.equal(@as(u32, 1), at.finished);
        }
    }.ask);
}

test "a handler at work of its own is canceled when its client refuses the answer or the connection is over, and no other is" {
    for ([_]bool{ true, false }) |cancels| {
        errdefer std.debug.print("cancels: {}\n", .{cancels});
        var laboring: Laboring = .{};
        try World.play(.{ .handler = &laboring.handler, .server = .{ .cancel_gone = cancels } }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = Laboring.of(world);
                const does = world.setup.server.cancel_gone;
                const given_up = @backingInt(wire.h3.ErrorCode.request_cancelled);
                var raw: Raw = undefined;
                try raw.open(world, io, client);
                defer raw.deinit(io);
                const whole = try raw.ask(io, .{});
                defer whole.deinit(io);
                // Its body is still to come: where it is read says that it will not.
                const part = try raw.ask(io, .{ .ends = false });
                defer part.deinit(io);
                const stays = try raw.ask(io, .{});
                defer stays.deinit(io);
                try io.sleep(.fromSeconds(1), .awake);
                try expect.equal(@as(u32, 3), at.at_work);
                try whole.stop(io, given_up);
                try part.stop(io, given_up);
                try io.sleep(.fromSeconds(1), .awake);
                try expect.equal(@as(u32, if (does) 1 else 0), at.canceled);
                // The others finish, long after.
                try io.sleep(.fromSeconds(20), .awake);
                try expect.equal(@as(u32, if (does) 2 else 3), at.finished);
                const last = try raw.ask(io, .{});
                defer last.deinit(io);
                try io.sleep(.fromSeconds(1), .awake);
                raw.connection.close(io, @backingInt(wire.h3.ErrorCode.no_error), "");
                try io.sleep(.fromSeconds(1), .awake);
                try expect.equal(@as(u32, if (does) 2 else 0), at.canceled);
                try io.sleep(.fromSeconds(20), .awake);
                try expect.equal(@as(u32, 0), at.at_work);
                try expect.equal(@as(u32, 0), world.server.stats(io).open);
            }
        }.ask);
    }
}

test "a peer that is silent is gone at the end of the ping's own time, at both ends" {
    var seen: Seen = .{};
    var waiting: Waiting = .{ .way = .gone, .end = .silence };
    try World.play(.{
        .handler = &waiting.handler,
        .client = .{ .retries = .none, .http2_settings = .{ .ping = ping } },
        .server = .{ .timeouts = .{ .activity = null }, .http2_settings = .{ .ping = ping }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Waiting.of(world);
            var result: Result = .{};
            var asking = try io.concurrent(Result.ask, .{ &result, io, client, .small });
            defer asking.cancel(io);
            try io.sleep(.fromSeconds(1), .awake);
            world.part();
            // The last word was a second old then, and 45 seconds end it.
            try io.sleep(.fromSeconds(40), .awake);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
            try expect.equal(@as(?anyerror, null), at.told);
            try expect.equal(@as(?anyerror, null), result.err);
            try io.sleep(.fromSeconds(10), .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
            try expect.equal(@as(?anyerror, error.ClientGone), at.told);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.activity));
            asking.await(io);
            try expect.equal(@as(?anyerror, error.ConnectionFailed), result.err);
            try testing.expect(result.took.toMilliseconds() < 50_000);
        }
    }.ask);
}

test "a request does not go on a connection whose server was silent for the ping's time while nobody waited" {
    try World.play(.{
        .handler = .of(hello),
        .client = .{ .retries = .none, .http2_settings = .{ .ping = ping } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expectGreeting(io, client, World.url ++ "/");
            world.part();
            // QUIC has not given it up by then: it asked after 30.
            try io.sleep(.fromSeconds(50), .awake);
            world.heal();
            const before = Io.Clock.awake.now(io);
            try expectGreeting(io, client, World.url ++ "/");
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 1_000);
            try expect.equal(@as(u64, 2), world.server.stats(io).accepted);
        }
    }.ask);
}

const ping: core.transport.http2.Ping = .{ .after = .fromSeconds(30), .timeout = .fromSeconds(15) };

/// Every round trip of the handshake, the request and the answer takes 20 ms.
const steady: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } };

test "a server that ends at any moment fails its request or has answered it, and nothing is left" {
    var moment: i64 = 0;
    while (moment <= 200) : (moment += 8) {
        errdefer std.debug.print("after {d} ms\n", .{moment});
        var struck: Struck = .{ .after = .fromMilliseconds(moment) };
        try World.play(.{
            .link = steady,
            .handler = &struck.handler,
            .server = .{ .timeouts = .{ .shutdown = .zero } },
            .client = .{ .retries = .none, .timeouts = .{ .connect = .fromSeconds(2) } },
        }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                var result: Result = .{};
                var asking = try io.concurrent(Result.ask, .{ &result, io, client, .echo });
                defer asking.cancel(io);
                try io.sleep(Struck.of(world).after, .awake);
                var stopping = try world.stopServer();
                stopping.await(world.server_node.io());
                asking.await(io);
                const err = result.err orelse return;
                switch (err) {
                    error.ConnectionFailed, error.TlsFailed, error.TimedOut => {},
                    else => return err,
                }
                try testing.expect(result.took.toMilliseconds() < 3000);
            }
        }.ask);
    }
}

test "a request canceled at any moment says so, and the next on its client is answered" {
    try World.play(.{ .link = steady, .handler = .of(largeOrSmall) }, struct {
        fn ask(world: *World, io: Io, _: *Client) anyerror!void {
            for ([_]struct { Result.Kind, i64 }{ .{ .echo, 5 }, .{ .whole, 25 } }) |case| {
                const kind, const step = case;
                var moment: i64 = 0;
                while (moment <= 200) : (moment += step) {
                    errdefer std.debug.print("{t}, after {d} ms\n", .{ kind, moment });
                    var client: Client = .init(testing.allocator, world.clientOptions());
                    defer client.deinit(io);
                    // Once where its connection is to be made, and once where it is there.
                    for (0..2) |_| {
                        var result: Result = .{};
                        var asking = try io.concurrent(Result.ask, .{ &result, io, &client, kind });
                        io.sleep(.fromMilliseconds(moment), .awake) catch |err| {
                            asking.cancel(io);
                            return err;
                        };
                        asking.cancel(io);
                        if (result.err) |err| try expect.equal(@as(anyerror, error.Canceled), result.cause orelse err);
                        try expectGreeting(io, &client, World.url ++ "/small");
                    }
                }
            }
            // Every client is closed, and no connection of theirs is left.
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
        }
    }.ask);
}

// The times there are for a wait.

test "a handshake that comes to a stop is given up in its time, at both ends" {
    var seen: Seen = .{};
    try World.play(.{
        .link = steady,
        .handler = .of(hello),
        .client = .{ .retries = .none, .timeouts = .{ .handshake = .fromSeconds(1) } },
        .server = .{ .timeouts = .{ .handshake = .fromSeconds(2) }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var result: Result = .{};
            var asking = try io.concurrent(Result.ask, .{ &result, io, client, .small });
            defer asking.cancel(io);
            // The server has the client's first word, and the client not its answer.
            try io.sleep(.fromMilliseconds(15), .awake);
            world.part();
            asking.await(io);
            try expect.equal(@as(?anyerror, error.TimedOut), result.err);
            try testing.expect(result.took.toMilliseconds() >= 1000 and result.took.toMilliseconds() < 1500);
            try io.sleep(.fromMilliseconds(1500), .awake);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.handshake));
            try expect.equal(@as(u32, 0), world.server.stats(io).open);
            world.heal();
            try expectGreeting(io, client, World.url ++ "/");
        }
    }.ask);
}

test "a request's head that does not come to its end is given up in its time, and the connection stays" {
    var seen: Seen = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(50) } },
        .handler = .of(hello),
        .client = .{ .retries = .none },
        .server = .{ .limits = .{ .max_head = .literal("64KiB") }, .timeouts = .{ .head = .fromSeconds(1) }, .observer = &seen.observer },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expectGreeting(io, client, World.url ++ "/");
            var asked: anyerror!void = {};
            var asking = try io.concurrent(long, .{ io, client, &asked });
            defer asking.cancel(io);
            // As much of the head is there as goes without a word from the server.
            try io.sleep(.fromMilliseconds(75), .awake);
            world.part();
            try io.sleep(.fromMilliseconds(1500), .awake);
            try expect.equal(@as(u32, 1), Seen.of(world).ran_out.get(.head));
            world.heal();
            asking.await(io);
            try expect.failure(error.ConnectionFailed, asked);
            try expectGreeting(io, client, World.url ++ "/");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expect.equal(@as(u64, 2), world.server.stats(io).requests);
        }

        /// A head of some thirty packets, in letters no code makes shorter.
        fn long(io: Io, client: *Client, asked: *anyerror!void) void {
            const value: [40_000]u8 = @splat('~');
            var response = client.send(io, .{ .url = World.url ++ "/", .headers = &.{.{ .name = "x-long", .value = &value }} }) catch |err| {
                asked.* = err;
                return;
            };
            response.deinit(io);
        }
    }.ask);
}

test "an answer that takes longer than a request may is cut, and the connection stays" {
    var watched: Watched = .{};
    try World.play(.{
        .link = narrow,
        .handler = &watched.handler,
        .server = .{ .timeouts = .{ .request = .fromSeconds(1) } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, .{ .url = World.url ++ "/large" });
            defer response.deinit(io);
            var got: usize = 0;
            try expect.failure(error.ReadFailed, expectLarge(io, &response, &got));
            try expect.equal(error.ConnectionFailed, response.failure());
            const gave_up = Watched.of(world.setup.handler).gave_up orelse return error.HandlerStillWrites;
            try testing.expect(gave_up.toMilliseconds() >= 1000 and gave_up.toMilliseconds() < 1500);
            try expectGreeting(io, client, World.url ++ "/small");
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

// What goes beside a body.

/// "hello" under `deflate`: a zlib stream, whole.
const deflated = "\x78\x01\x01\x05\x00\xfa\xff" ++ "hello" ++ "\x06\x2c\x02\x15";

/// A body whole under its coding, and an end that never comes. Cut once the client has
/// read it: a stream's reset overtakes what was sent before.
const CutAfterCoding = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    read: Io.Semaphore = .{},

    fn of(handler: *Server.Handler) *CutAfterCoding {
        return @alignCast(@fieldParentPtr("handler", handler));
    }

    fn answer(handler: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const cut: *CutAfterCoding = .of(handler);
        try response.header("Content-Encoding", "deflate");
        const w = try response.writer(io);
        try w.writeAll(deflated);
        try response.flush(io);
        try cut.read.wait(io);
        return error.Cut;
    }
};

/// Sends back the request's body, and its trailers after that.
fn trailing(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    _ = try request.reader(io).streamRemaining(w);
    if (request.trailers()) |sent| for (sent.fields) |field| try response.trailer(field.name, field.value);
    try response.end(io);
}

test "trailers follow a body both ways, whether it is empty, small or large" {
    try World.play(.{ .link = bad, .handler = .of(trailing) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const sent = try testing.allocator.alloc(u8, 200_000);
            defer testing.allocator.free(sent);
            fill(sent, 0);
            const trailers: core.client.Request.Trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "8" }} };
            for ([_]usize{ 0, 100, sent.len }) |len| {
                errdefer std.debug.print("{d} bytes\n", .{len});
                var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = sent[0..len] }, .trailers = trailers });
                defer response.deinit(io);
                try expectTrailing(io, &response, sent[0..len], "8");
            }
            var written = try client.begin(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .streamed = .{} }, .trailers = trailers });
            defer written.deinit(io);
            try written.writer().writeAll(sent);
            var response = try written.finish(io);
            defer response.deinit(io);
            try expectTrailing(io, &response, sent, "8");
            // The body's coding ends well before its trailers come.
            var early = try client.begin(io, .{ .method = .post, .url = World.url ++ "/", .headers = &.{.{ .name = "Content-Encoding", .value = "deflate" }}, .body = .{ .streamed = .{} }, .trailers = trailers });
            defer early.deinit(io);
            try early.writer().writeAll(deflated);
            try early.flush(io);
            try io.sleep(.fromSeconds(1), .awake);
            var coded = try early.finish(io);
            defer coded.deinit(io);
            try expectTrailing(io, &coded, "hello", "8");
            // One without has none back.
            var without = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = "x" } });
            defer without.deinit(io);
            try expectTrailing(io, &without, "x", null);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }

        fn expectTrailing(io: Io, response: *core.client.Response, body: []const u8, sum: ?[]const u8) anyerror!void {
            try expect.equal(std.http.Status.ok, response.status);
            const got = try response.collect(testing.allocator, io, .limited(body.len + 1));
            defer testing.allocator.free(got);
            try expect.equalSlices(u8, body, got);
            const back = if (response.trailers()) |trailers| trailers.get("x-sum") else null;
            if (sum) |wanted| try testing.expectEqualStrings(wanted, back orelse return error.TrailersMissing) else try testing.expect(back == null);
        }
    }.ask);
}

test "a body cut short after its coding has ended fails" {
    var cut: CutAfterCoding = .{};
    try World.play(.{ .link = bad, .handler = &cut.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, .{ .url = World.url ++ "/" });
            defer response.deinit(io);
            const r = response.reader(io);
            try testing.expectEqualStrings("hello", try r.take(5));
            CutAfterCoding.of(world.setup.handler).read.post(io);
            try expect.failure(error.ReadFailed, r.takeByte());
            try testing.expect(response.trailers() == null);
        }
    }.ask);
}

/// Writes each of `lens` once the client has read the one before, so each can only
/// have arrived through `flush`. Flushed first, last and twice, with a trailer.
const Pieces = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    /// The client posts it for the head and for each piece.
    read: Io.Semaphore = .{},

    const lens = [_]usize{ 1, 11, 4096, 70_001, 3, 200 };

    fn of(handler: *Server.Handler) *Pieces {
        return @alignCast(@fieldParentPtr("handler", handler));
    }

    fn answer(handler: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const pieces: *Pieces = .of(handler);
        try response.header("Content-Type", "text/plain");
        for (0..2) |_| try response.flush(io);
        try pieces.read.wait(io);
        const w = try response.writer(io);
        var at: usize = 0;
        for (lens) |len| {
            for (at..at + len) |offset| try w.writeByte(byteAt(offset));
            at += len;
            for (0..2) |_| try response.flush(io);
            try pieces.read.wait(io);
        }
        try response.trailer("X-Sum", "8");
        try response.end(io);
    }

    fn byteAt(offset: usize) u8 {
        var byte: [1]u8 = undefined;
        fill(&byte, offset);
        return byte[0];
    }
};

test "each piece flushed is read, decoded, before the next is written, under every coding" {
    inline for ([_]Server.Coding{ .gzip, .deflate, .zstd, .br }) |coding| {
        errdefer std.debug.print("{t}\n", .{coding});
        var pieces: Pieces = .{};
        try World.play(.{ .link = bad, .handler = &pieces.handler, .server = .{ .compression = .{ .codecs = Server.offer(&.{coding}) } } }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const made: *Pieces = .of(world.setup.handler);
                var response = try client.send(io, .{ .url = World.url ++ "/" });
                defer response.deinit(io);
                try testing.expect(response.version == .h3);
                try testing.expectEqualStrings(coding.name(), response.headers.get("content-encoding").?);
                try testing.expectEqualStrings("accept-encoding", response.headers.get("vary").?);
                made.read.post(io);
                const r = response.reader(io);
                var at: usize = 0;
                for (Pieces.lens) |len| {
                    for (at..at + len) |offset| try expect.equal(Pieces.byteAt(offset), try r.takeByte());
                    at += len;
                    made.read.post(io);
                }
                try expect.failure(error.EndOfStream, r.takeByte());
                const trailers = response.trailers() orelse return error.TrailersMissing;
                try testing.expectEqualStrings("8", trailers.get("x-sum").?);
            }
        }.ask);
    }
}

/// Two early answers, then the answer.
fn hinted(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.interim(io, .early_hints, &.{.{ .name = "Link", .value = "</a.css>; rel=preload" }});
    try response.interim(io, .processing, &.{});
    try response.send(io, greeting);
}

/// Writes each early answer it is told of as `status link|`.
const Hearing = struct {
    interim: Interim = .{ .headFn = head },
    text: [256]u8 = undefined,
    len: usize = 0,

    fn head(interim: *Interim, _: Io, status: std.http.Status, headers: *const wire.fields.Headers) void {
        const hearing: *Hearing = @alignCast(@fieldParentPtr("interim", interim));
        const written = std.mem.print(hearing.text[hearing.len..], "{d} {s}|", .{ @backingInt(status), headers.get("link") orelse "-" }) catch unreachable; // unreachable: the test's two fit
        hearing.len += written.len;
    }
};

test "answers before the answer reach who asks to hear them, in order, and nobody else is held up by them" {
    try World.play(.{ .handler = .of(hinted) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for ([_]bool{ true, false, true }) |hears| {
                var hearing: Hearing = .{};
                var response = try client.send(io, .{ .url = World.url ++ "/", .interim = if (hears) &hearing.interim else null });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expect(response.headers.get("link") == null);
                const body = try response.collect(testing.allocator, io, .limited(1 << 10));
                defer testing.allocator.free(body);
                try testing.expectEqualStrings(greeting, body);
                try testing.expectEqualStrings(if (hears) "103 </a.css>; rel=preload|102 -|" else "", hearing.text[0..hearing.len]);
            }
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a client that asks whether its body is wanted sends it once the server says so" {
    try World.play(.{
        .link = steady,
        .handler = .of(swallow),
        .client = .{ .expect_continue_timeout = .fromSeconds(10) },
    }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const before = Io.Clock.awake.now(io);
            var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = "payload" }, .expect_continue = true });
            defer response.deinit(io);
            try expect.equal(std.http.Status.ok, response.status);
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 1000);
        }
    }.ask);
}

/// A connection asked of the engine, for requests no `Client` sends over HTTP/3.
const Direct = struct {
    context: *core.transport.Context,
    kept: core.transport.Engine.Kept = .init(null),
    connection: *core.transport.Multiplexed = undefined,

    fn open(direct: *Direct, io: Io) anyerror!void {
        errdefer h3.engine.end(&direct.kept, direct.context, io);
        const route: core.transport.Context.Route = try .init(true, "server.test", 8443, null);
        direct.connection = try h3.engine.connect(&direct.kept, direct.context, io, &route, .{});
    }

    fn close(direct: *Direct, io: Io) void {
        direct.connection.close(io);
        h3.engine.end(&direct.kept, direct.context, io);
    }
};

/// Takes the stream over, and writes a large body while it reads one.
const Both = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    got: usize = 0,

    fn of(world: *const World) *Both {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const both: *Both = @alignCast(@fieldParentPtr("handler", handler));
        const taken = try response.hijack(io);
        var reading = try io.concurrent(readLarge, .{ taken.reader, &both.got });
        // what the read came to is the awaited result below
        defer reading.cancel(io) catch {};
        try writeLarge(taken.writer);
        try taken.flush();
        try reading.await(io);
    }
};

test "a connection goes where it is told to, and the certificate is asked for the origin's name" {
    try World.play(.{ .link = steady, .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const ctx = &client.shared.context;
            var kept: core.transport.Engine.Kept = .init(null);
            defer h3.engine.end(&kept, ctx, io);
            // Nobody is at the origin's own port, and nothing answers to the
            // other place's name.
            const there: core.net.dial.Target = .{ .host = "nowhere.test", .port = 8443, .hints = &.{world.address} };
            const origin: core.transport.Context.Route = try .init(true, "server.test", 443, null);
            const connection = try h3.engine.connect(&kept, ctx, io, &origin, .{ .to = there });
            connection.close(io);
            const other: core.transport.Context.Route = try .init(true, "other.test", 443, null);
            try expect.failure(error.TlsFailed, h3.engine.connect(&kept, ctx, io, &other, .{ .to = there }));
        }
    }.ask);
}

test "an address the system lets nothing go to costs a connection nothing, and one that swallows what is sent there the attempt delay" {
    try World.play(.{ .link = steady, .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const ctx = &client.shared.context;
            const route: core.transport.Context.Route = try .init(true, "server.test", 443, null);
            // A socket that was not set up for it may not send to everybody, and
            // no machine has the other.
            for ([_][]const u8{ "255.255.255.255", "10.8.0.9" }, [_]i64{ 20, 270 }) |first, least| {
                errdefer std.debug.print("first: {s}\n", .{first});
                const there: core.net.dial.Target = .{ .host = "nowhere.test", .port = 8443, .hints = &.{ try .parse(first, 8443), world.address } };
                var kept: core.transport.Engine.Kept = .init(null);
                defer h3.engine.end(&kept, ctx, io);
                const before = Io.Clock.awake.now(io);
                const connection = try h3.engine.connect(&kept, ctx, io, &route, .{ .to = there });
                defer connection.close(io);
                const ms = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
                errdefer std.debug.print("took {d} ms\n", .{ms});
                try testing.expect(ms >= least and ms < least + 30);
                try testing.expect(connection.peer.?.eql(&world.address));
            }
        }
    }.ask);
}

test "of two addresses that answer the first is the connection, and the other keeps none" {
    // Slower than the delay, so that both are asked.
    try World.play(.{ .link = .{ .latency = .{ .fixed = .fromMilliseconds(200) } }, .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const ctx = &client.shared.context;
            var kept: core.transport.Engine.Kept = .init(null);
            defer h3.engine.end(&kept, ctx, io);
            const there: core.net.dial.Target = .{ .host = "nowhere.test", .port = 8443, .hints = &.{ world.address, world.address } };
            const route: core.transport.Context.Route = try .init(true, "server.test", 443, null);
            const before = Io.Clock.awake.now(io);
            const connection = try h3.engine.connect(&kept, ctx, io, &route, .{ .to = there });
            defer connection.close(io);
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds() < 500);
            try io.sleep(.fromSeconds(2), .awake);
            try expect.equal(@as(u32, 1), world.server.stats(io).open);
        }
    }.ask);
}

/// A server's key for a hidden name, and the configs an HTTPS record publishes.
const Hidden = struct {
    pair: cloak.tls.ech.KeyPair,
    config_room: [128]u8,
    list_room: [140]u8,
    list: []u8,
    key: cloak.tls.ech.Key,

    fn init(hidden: *Hidden, seed: u8) !void {
        hidden.pair = cloak.tls.ech.keyPair(&@as([32]u8, @splat(seed)));
        errdefer hidden.pair.deinit();
        const config = try cloak.tls.ech.writeConfig(&hidden.config_room, .{ .id = seed, .public_key = hidden.pair.public, .public_name = "server.test" });
        hidden.list = try cloak.tls.ech.writeList(&hidden.list_room, &.{config});
        hidden.key = try .init(testing.allocator, config, hidden.pair.secret.expose());
    }

    fn deinit(hidden: *Hidden) void {
        hidden.key.deinit();
        hidden.pair.deinit();
    }
};

test "a server's name goes hidden with the configs it published, and a server that took back its own is asked once more" {
    var held: Hidden = undefined;
    try held.init(1);
    defer held.deinit();
    var stale: Hidden = undefined;
    try stale.init(2);
    defer stale.deinit();
    const keys = [_]cloak.tls.ech.Key{held.key};
    const Case = struct { keys: []const cloak.tls.ech.Key, published: []const u8, is_hidden: bool };
    for ([_]Case{
        .{ .keys = &keys, .published = held.list, .is_hidden = true },
        // Refused, with the configs the server has now.
        .{ .keys = &keys, .published = stale.list, .is_hidden = true },
        // Refused with none: it uses none any more.
        .{ .keys = &.{}, .published = held.list, .is_hidden = false },
    }) |case| {
        var asked: Asked = .{ .configs = case.published, .is_hidden = case.is_hidden };
        try World.play(.{ .link = steady, .handler = &asked.handler, .ech_keys = case.keys, .client = .{ .tls = .{ .resumption = null } } }, Asked.ask);
    }
}

/// What the test above asks with, and expects.
const Asked = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    configs: []const u8,
    is_hidden: bool,

    fn answer(_: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        return hello(io, request, response);
    }

    fn ask(world: *World, io: Io, client: *Client) anyerror!void {
        const asked: *Asked = @alignCast(@fieldParentPtr("handler", world.setup.handler));
        const ctx = &client.shared.context;
        var kept: core.transport.Engine.Kept = .init(null);
        defer h3.engine.end(&kept, ctx, io);
        const route: core.transport.Context.Route = try .init(true, "server.test", 8443, null);
        const connection = try h3.engine.connect(&kept, ctx, io, &route, .{ .ech = asked.configs });
        defer connection.close(io);
        try expect.equal(asked.is_hidden, connection.tls.?.ech);
    }
};

test "a CONNECT's stream that a handler takes over carries a large body each way at once" {
    var both: Both = .{};
    try World.play(.{ .link = bad, .handler = &both.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            // A client's own CONNECT goes over TCP.
            var direct: Direct = .{ .context = &client.shared.context };
            try direct.open(io);
            defer direct.close(io);
            const tunnel = try direct.connection.open(io, &.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":authority", .value = "elsewhere.test:443" },
            }, .{});
            defer tunnel.finish(io);
            try tunnel.awaitHead(io, null);
            try expect.equal(@as(?u10, 200), tunnel.status);
            tunnel.unbound = true;
            var buffer: [4096]u8 = undefined;
            tunnel.interface.buffer = &buffer;
            var sending = try io.concurrent(sendLarge, .{ tunnel, io });
            // what the sends came to is the awaited result below
            defer sending.cancel(io) catch {};
            var got: usize = 0;
            try readLarge(tunnel.reader(io), &got);
            try sending.await(io);
            try expect.equal(@as(usize, large), Both.of(world).got);
        }

        fn sendLarge(tunnel: *core.transport.Stream, io: Io) anyerror!void {
            var chunk: [4096]u8 = undefined;
            var sent: usize = 0;
            while (sent < large) : (sent += chunk.len) {
                fill(&chunk, sent);
                try tunnel.send(io, &chunk, sent + chunk.len == large, null);
            }
        }
    }.ask);
}
