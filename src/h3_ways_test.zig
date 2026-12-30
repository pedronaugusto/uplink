//! How a client comes to HTTP/3 (`Http3.negotiate`): the origin is one machine,
//! that speaks TCP alone, and `alt.test` another that speaks HTTP/3 for it. What
//! a request waits is the simulated network's time, so it is told exactly.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const shakedown = @import("shakedown");
const reactor_testing = @import("reactor.testing");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
const RawServer = @import("testing/H3RawServer.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const Resolver = core.net.Resolver;
const Observer = core.transport.Observer;

const negotiate: World.Http3 = .{ .negotiate = &h3.engine };
/// Every request is the first on a connection of its own.
const cold: Client.Options = .{ .pool = .{ .max_idle = 0 } };
const greeting = "hello either way";

/// Greets, and says where HTTP/3 is.
const Origin = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    alt_svc: []const u8 = "h3=\"alt.test:8443\"",
    /// The one that speaks HTTP/3 does not speak for the origin.
    is_other: bool = false,
    /// How often it said so.
    misdirected: u32 = 0,
    /// What the last request over HTTP/3 said in `Alt-Used`.
    used: [32]u8 = undefined,
    used_len: usize = 0,

    fn of(world: *const World) *Origin {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const origin: *Origin = @alignCast(@fieldParentPtr("handler", handler));
        if (request.version == .h3) {
            const used = request.headers.get("alt-used") orelse "";
            @memcpy(origin.used[0..used.len], used);
            origin.used_len = used.len;
            if (origin.is_other) {
                origin.misdirected += 1;
                response.status = .misdirected_request;
            }
        }
        if (origin.alt_svc.len != 0) try response.header("alt-svc", origin.alt_svc);
        if (std.mem.eql(u8, request.path, "/slow")) {
            for (0..60) |_| {
                try (try response.writer(io)).writeAll("a");
                try response.flush(io);
                try io.sleep(.fromSeconds(1), .awake);
            }
            return;
        }
        try response.send(io, greeting);
    }
};

/// The network's names, and the records the origin's name has: HTTP/3 at
/// `alt.test`, and HTTP/2 at the origin itself.
const Published = struct {
    interface: Resolver.Interface = .{ .lookupFn = lookup, .serviceFn = service },

    fn lookup(io: Io, _: *Resolver.Interface, host: []const u8, port: u16, family: ?Io.net.IpAddress.Family, out: []Io.net.IpAddress) Resolver.LookupError![]Io.net.IpAddress {
        const system: Resolver = .system;
        return system.lookup(io, host, port, family, out, .none);
    }

    fn service(gpa: std.mem.Allocator, _: Io, _: *Resolver.Interface, name: []const u8) Resolver.ServiceError!?Resolver.Binding {
        if (!std.mem.eql(u8, name, "_8443._https.server.test")) return null;
        return try Resolver.Binding.init(gpa, &.{
            // `alpn` "h3", and `no-default-alpn`.
            .{ .target = "alt.test", .service = .{ .priority = 1, .target = "alt.test", .params = "\x00\x01\x00\x03\x02h3\x00\x02\x00\x00" } },
            .{ .target = "server.test", .service = .{ .priority = 2, .target = "server.test", .params = "\x00\x01\x00\x03\x02h2" } },
        });
    }
};

/// Says after 900 ms that no name has records.
const Hesitant = struct {
    interface: Resolver.Interface = .{ .lookupFn = Published.lookup, .serviceFn = service },

    fn service(_: std.mem.Allocator, io: Io, _: *Resolver.Interface, _: []const u8) Resolver.ServiceError!?Resolver.Binding {
        try io.sleep(.fromMilliseconds(900), .awake);
        return null;
    }
};

/// Counts the HTTP/3 connections that came to nothing.
const Told = struct {
    observer: Observer = .{ .eventFn = hear },
    failed: u32 = 0,

    fn of(world: *const World) *Told {
        return @alignCast(@fieldParentPtr("observer", world.setup.client.observer.?));
    }

    fn hear(o: *Observer, event: Observer.Event) void {
        const told: *Told = @alignCast(@fieldParentPtr("observer", o));
        switch (event) {
            .http3_failed => told.failed += 1,
            else => {},
        }
    }
};

/// How many milliseconds a request and its whole answer take, over `version`.
fn took(io: Io, client: *Client, version: wire.Version) anyerror!i64 {
    const before = Io.Clock.awake.now(io);
    var response = try client.send(io, .{ .url = World.url ++ "/" });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    const body = try response.collect(testing.allocator, io, .limited(1 << 10));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings(greeting, body);
    try expect.equal(version, response.version);
    return before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
}

/// Whether HTTP/3 to the origin is left alone.
fn rests(io: Io, client: *Client) bool {
    return client.shared.ways.known.of(io, "server.test", 8443).rests;
}

fn within(ms: i64, least: i64, most: i64) !void {
    if (ms >= least and ms < most) return;
    std.debug.print("took {d} ms, not {d} to {d}\n", .{ ms, least, most });
    return error.TestUnexpectedResult;
}

test "a client learns from an answer where HTTP/3 is, and goes there from the next request on" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try within(try took(io, client, .h2), 0, 50);
            // TCP is there, and carries the next while HTTP/3 is made ready.
            try within(try took(io, client, .h2), 0, 50);
            try io.sleep(.fromSeconds(1), .awake);
            for (0..3) |_| try within(try took(io, client, .h3), 0, 50);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expect.equal(@as(u64, 1), world.web.stats(io).accepted);
            const at = Origin.of(world);
            try testing.expectEqualStrings("alt.test:8443", at.used[0..at.used_len]);
        }
    }.ask);
}

test "a record that names HTTP/3 leads the first request there" {
    var origin: Origin = .{ .alt_svc = "" };
    var published: Published = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = .{ .resolver = .{ .interface = &published.interface } } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try within(try took(io, client, .h3), 0, 50);
            try expect.equal(@as(u64, 0), world.web.stats(io).accepted);
            // No `Alt-Svc` led there.
            try expect.equal(@as(usize, 0), Origin.of(world).used_len);
        }
    }.ask);
}

test "requests that come at once wait for one HTTP/3 connection" {
    var origin: Origin = .{ .alt_svc = "" };
    var published: Published = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = .{ .resolver = .{ .interface = &published.interface } } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var results: [8]?anyerror = @splat(error.NotAsked);
            var group: Io.Group = .init;
            defer group.cancel(io);
            for (&results) |*result| try group.concurrent(io, one, .{ result, io, client });
            try group.await(io);
            for (results) |result| if (result) |err| return err;
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expect.equal(@as(u64, 0), world.web.stats(io).accepted);
        }

        fn one(result: *?anyerror, io: Io, client: *Client) void {
            result.* = if (took(io, client, .h3)) |_| null else |err| err;
        }
    }.ask);
}

test "where UDP is cut one request waits 100 ms, and the others nothing until HTTP/3 has rested" {
    var origin: Origin = .{};
    var told: Told = .{};
    var options = cold;
    options.observer = &told.observer;
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            world.part();
            try within(try took(io, client, .h2), 0, 50);
            try within(try took(io, client, .h2), 100, 150);
            // HTTP/3 is still tried, and nobody waits for it any more.
            try testing.expect(!rests(io, client));
            try within(try took(io, client, .h2), 0, 50);
            try io.sleep(.fromSeconds(4), .awake);
            try testing.expect(rests(io, client));
            for (0..3) |_| try within(try took(io, client, .h2), 0, 50);
            try expect.equal(@as(u32, 1), Told.of(world).failed);
            // Five minutes later it is tried again, and then left for ten.
            try io.sleep(.fromSeconds(5 * 60), .awake);
            try within(try took(io, client, .h2), 100, 150);
            try io.sleep(.fromSeconds(6 * 60), .awake);
            try within(try took(io, client, .h2), 0, 50);
            try expect.equal(@as(u32, 2), Told.of(world).failed);
            // The network lets it through by the time it has rested.
            world.heal();
            try io.sleep(.fromSeconds(5 * 60), .awake);
            try within(try took(io, client, .h3), 0, 50);
            try testing.expect(!rests(io, client));
        }
    }.ask);
}

test "a slow way over HTTP/3 leaves the request to TCP, and is there for the next" {
    var origin: Origin = .{ .alt_svc = "" };
    var published: Published = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(60) } },
        .web = .{},
        .http3 = negotiate,
        .handler = &origin.handler,
        .client = .{ .resolver = .{ .interface = &published.interface } },
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try within(try took(io, client, .h2), 100, 115);
            try io.sleep(.fromSeconds(1), .awake);
            try testing.expect(!rests(io, client));
            // One round trip.
            try within(try took(io, client, .h3), 120, 150);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
        }
    }.ask);
}

test "an HTTP/3 connection that is there before TCP's carries the request, though TCP was begun" {
    var origin: Origin = .{ .alt_svc = "" };
    var published: Published = .{};
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(60) } },
        .web = .{ .latency = .{ .fixed = .fromMilliseconds(60) } },
        .http3 = negotiate,
        .handler = &origin.handler,
        .client = .{ .resolver = .{ .interface = &published.interface } },
    }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            // Two round trips: TCP alone would take three, begun at 100 ms.
            try within(try took(io, client, .h3), 240, 300);
            try testing.expect(!rests(io, client));
        }
    }.ask);
}

test "HTTP/3 that is refused sends the request to TCP at once" {
    const Case = struct { is_stranger: bool = false, alt_svc: []const u8 = "h3=\"alt.test:8443\"" };
    for ([_]Case{
        // Its certificate is not the origin's.
        .{ .is_stranger = true },
        .{ .alt_svc = "h3=\"nowhere.test:8443\"" },
    }) |case| {
        var origin: Origin = .{ .alt_svc = case.alt_svc };
        var told: Told = .{};
        var options = cold;
        options.observer = &told.observer;
        try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = options, .is_stranger = case.is_stranger }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                for (0..4) |i| {
                    try within(try took(io, client, .h2), 0, 50);
                    try expect.equal(i != 0, rests(io, client));
                }
                try expect.equal(@as(u32, 1), Told.of(world).failed);
            }
        }.ask);
    }
}

test "an origin at a public address leads its client to no private one" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .web_ip = "203.0.113.3", .http3 = negotiate, .handler = &origin.handler, .client = cold }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..4) |_| try within(try took(io, client, .h2), 0, 50);
            try expect.equal(@as(u64, 0), world.server.stats(io).accepted);
        }
    }.ask);
}

test "the lookup of an origin's records and the connection to it have one connect timeout together" {
    var origin: Origin = .{};
    var hesitant: Hesitant = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = .{
        .retries = .none,
        .timeouts = .{ .connect = .fromSeconds(1) },
        .resolver = .{ .interface = &hesitant.interface },
    } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            world.partAll();
            const before = Io.Clock.awake.now(io);
            var diagnostics: core.transport.Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = World.url ++ "/", .diagnostics = &diagnostics }));
            try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 1000, 1050);
            try expect.equal(core.transport.Diagnostics.Timeout.connect, diagnostics.timeout.?);
        }
    }.ask);
}

/// A machine that gives no socket for datagrams, and counts who asks for one.
const Socketless = struct {
    asked: u32 = 0,

    const L = shakedown.Layer(Socketless, .{ .netBindIp = refuse });

    fn refuse(userdata: ?*anyopaque, _: *const Io.net.IpAddress, _: Io.net.IpAddress.BindOptions) Io.net.IpAddress.BindError!Io.net.Socket {
        L.of(userdata).state.asked += 1;
        return error.SystemResources;
    }
};

test "a client whose machine has no socket for HTTP/3 asks for one once in a minute, and nothing counts against the origin" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler }, struct {
        fn ask(world: *World, _: Io, _: *Client) anyerror!void {
            var socketless: Socketless.L = .init(world.client_node.io(), .{});
            var seam: reactor_testing.Seam = undefined;
            seam.init(socketless.io());
            const io = seam.io();
            for ([_]Client.Options{ .{}, cold }) |options| {
                errdefer std.debug.print("asked {d} times\n", .{socketless.state.asked});
                socketless.state.asked = 0;
                var own = world.clientOptions();
                own.pool = options.pool;
                var client: Client = .init(testing.allocator, own);
                defer client.deinit(io);
                for (0..100) |_| _ = try took(io, &client, .h2);
                try expect.equal(@as(u32, 1), socketless.state.asked);
                try testing.expect(!rests(io, &client));
                try io.sleep(.fromSeconds(60), .awake);
                for (0..10) |_| _ = try took(io, &client, .h2);
                try expect.equal(@as(u32, 2), socketless.state.asked);
            }
        }
    }.ask);
}

test "a machine with no network at all remembers nothing of HTTP/3" {
    var origin: Origin = .{};
    var options = cold;
    options.retries = .none;
    options.timeouts.connect = .fromSeconds(2);
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try within(try took(io, client, .h2), 0, 50);
            world.partAll();
            const before = Io.Clock.awake.now(io);
            var diagnostics: core.transport.Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = World.url ++ "/", .diagnostics = &diagnostics }));
            try expect.equal(core.transport.Diagnostics.Timeout.connect, diagnostics.timeout.?);
            try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 2000, 2200);
            try io.sleep(.fromSeconds(2), .awake);
            try testing.expect(!rests(io, client));
            world.heal();
            try within(try took(io, client, .h3), 0, 50);
        }
    }.ask);
}

test "a client is closed while HTTP/3 is still tried" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = cold }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            world.part();
            _ = try took(io, client, .h2);
            const before = Io.Clock.awake.now(io);
            {
                var other: Client = .init(testing.allocator, world.clientOptions());
                defer other.deinit(io);
                _ = try took(io, &other, .h2);
                _ = try took(io, &other, .h2);
            }
            try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 100, 200);
        }
    }.ask);
}

test "a place that does not speak for the origin is asked once, and forgotten" {
    var origin: Origin = .{ .is_other = true };
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = cold }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const at = Origin.of(world);
            _ = try took(io, client, .h2);
            // A 421 counts for nothing else, and the origin says no more now.
            at.alt_svc = "";
            for (0..2) |_| _ = try took(io, client, .h2);
            try expect.equal(@as(u32, 1), at.misdirected);
            try testing.expect(client.shared.ways.known.of(io, "server.test", 8443).said == null);
        }
    }.ask);
}

/// A request on an HTTP/3 connection whose server is out of reach by then, on a
/// machine that `sleeps` meanwhile or does not.
fn Silent(comptime sleeps: bool) type {
    return struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            _ = try took(io, client, .h3);
            world.part();
            var group: Io.Group = .init;
            defer group.cancel(io);
            if (sleeps) try group.concurrent(io, nap, .{ world, io });
            // As long as QUIC takes to say that nobody is there.
            try within(try took(io, client, .h2), 1_000, 60_000);
            try expect.equal(!sleeps, rests(io, client));
            try group.await(io);
        }

        fn nap(world: *World, io: Io) Io.Cancelable!void {
            try io.sleep(.fromSeconds(5), .awake);
            world.client_node.suspendFor(.fromSeconds(60 * 60));
        }
    };
}

test "a request under which HTTP/3 falls silent goes again over TCP, which counts against HTTP/3 where the machine did not sleep" {
    inline for ([_]bool{ false, true }) |sleeps| {
        var origin: Origin = .{};
        try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler }, Silent(sleeps).ask);
    }
}

test "an HTTP/3 connection that says nothing for the activity timeout carries no other request, and HTTP/3 rests" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = .{ .timeouts = .{ .activity = .fromSeconds(5) } } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            _ = try took(io, client, .h3);
            world.part();
            const before = Io.Clock.awake.now(io);
            try expect.failure(error.TimedOut, client.send(io, .{ .url = World.url ++ "/" }));
            try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 5000, 5100);
            for (0..3) |_| try within(try took(io, client, .h2), 0, 50);
            try expect.equal(true, rests(io, client));
        }
    }.ask);
}

/// Send a request that is not sent twice, over `version`.
fn post(io: Io, client: *Client, version: wire.Version) anyerror!void {
    var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = "x" } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    try expect.equal(version, response.version);
}

/// Take one connection after another, and end each at its first request.
fn hangUp(world: *World, io: Io) anyerror!void {
    while (true) {
        var raw: RawServer = undefined;
        try raw.open(world, io, RawServer.plain);
        defer raw.deinit(io);
        const stream = try raw.connection.accept(io, .bidirectional);
        defer stream.deinit(io);
        raw.connection.close(io, @backingInt(wire.h3.ErrorCode.internal_error), "");
        // Its last packet goes before the socket does.
        try io.sleep(.fromMilliseconds(100), .awake);
    }
}

test "HTTP/3 that shakes hands and answers nothing rests, for twice as long each time" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = cold, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(hangUp, .{ world, server_io });
            // it takes connections until it is canceled here
            defer serving.cancel(server_io) catch {};
            _ = try took(io, client, .h2);
            for ([_]i64{ 5, 10 }) |minutes| {
                errdefer std.debug.print("minutes: {d}\n", .{minutes});
                // The server may have acted on it, so its caller is told.
                try expect.failure(error.ConnectionFailed, post(io, client, .h3));
                try expect.equal(false, rests(io, client));
                for (0..3) |_| try post(io, client, .h2);
                try expect.equal(true, rests(io, client));
                try io.sleep(.fromSeconds(minutes * 60 - 1), .awake);
                try expect.equal(true, rests(io, client));
                try io.sleep(.fromSeconds(1), .awake);
            }
            // One that may go again does, over TCP.
            _ = try took(io, client, .h2);
            try expect.equal(true, rests(io, client));
        }
    }.ask);
}

/// Has the server end its connection once a request has it, before anything of
/// the request is on it.
const Parting = struct {
    prepare: core.client.Prepare = .{ .prepareFn = part },
    is_due: bool = false,
    has_connection: Io.Event = .unset,

    fn of(world: *const World) *Parting {
        return @alignCast(@fieldParentPtr("prepare", world.setup.client.prepare.?));
    }

    fn part(io: Io, p: *core.client.Prepare, _: *core.client.Prepare.Attempt) core.client.Prepare.Error!void {
        const parting: *Parting = @alignCast(@fieldParentPtr("prepare", p));
        if (!parting.is_due or parting.has_connection.isSet()) return;
        parting.has_connection.set(io);
        // The server's word is here by then.
        try io.sleep(.fromMilliseconds(200), .awake);
    }

    fn serve(world: *World, io: Io) anyerror!void {
        var raw: RawServer = undefined;
        try raw.open(world, io, RawServer.plain);
        defer raw.deinit(io);
        try Parting.of(world).has_connection.wait(io);
        raw.connection.close(io, @backingInt(wire.h3.ErrorCode.no_error), "");
        // Its last packet goes before the socket does.
        try io.sleep(.fromMilliseconds(100), .awake);
    }
};

test "a request whose connection ends before anything of it was sent goes on another, whatever its method" {
    var origin: Origin = .{};
    var parting: Parting = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .serves = false, .client = .{ .retries = .none, .prepare = &parting.prepare } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(Parting.serve, .{ world, server_io });
            // it is over by then, or the test has failed
            defer serving.cancel(server_io) catch {};
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            Parting.of(world).is_due = true;
            try post(io, client, .h2);
            try testing.expect(Parting.of(world).has_connection.isSet());
            try expect.equal(@as(u64, 3), world.web.stats(io).requests);
        }
    }.ask);
}

/// Take one connection, and reset each of its requests with `code`: how many, in
/// `refused`.
fn refuseEach(world: *World, io: Io, code: wire.h3.ErrorCode, refused: *u32) anyerror!void {
    var raw: RawServer = undefined;
    try raw.open(world, io, RawServer.plain);
    defer raw.deinit(io);
    while (true) {
        const stream = try raw.connection.accept(io, .bidirectional);
        defer stream.deinitWith(io, @backingInt(code));
        refused.* += 1;
    }
}

test "a request that HTTP/3 refused twice goes over TCP" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var refused: u32 = 0;
            var serving = try server_io.concurrent(refuseEach, .{ world, server_io, .request_rejected, &refused });
            // it refuses until it is canceled here
            defer serving.cancel(server_io) catch {};
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            try post(io, client, .h2);
            try expect.equal(@as(u32, 2), refused);
        }
    }.ask);
}

test "a request that the server wants over an earlier version goes over TCP, whatever its method, and HTTP/3 rests" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .serves = false, .client = .{ .retries = .none } }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var refused: u32 = 0;
            var serving = try server_io.concurrent(refuseEach, .{ world, server_io, .version_fallback, &refused });
            // it refuses until it is canceled here
            defer serving.cancel(server_io) catch {};
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            for (0..2) |_| {
                try post(io, client, .h2);
                try expect.equal(@as(u32, 1), refused);
                try expect.equal(true, rests(io, client));
            }
        }
    }.ask);
}

test "a request that does not get through while the server is still heard says nothing against HTTP/3" {
    var origin: Origin = .{};
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..2) |_| _ = try took(io, client, .h2);
            try io.sleep(.fromSeconds(1), .awake);
            var slow = try client.send(io, .{ .url = World.url ++ "/slow" });
            defer slow.deinit(io);
            try expect.equal(wire.Version.h3, slow.version);
            // The slow answer goes on coming for as long as its server waits to
            // hear that it does.
            world.mute();
            try within(try took(io, client, .h2), 1_000, 90_000);
            try expect.equal(false, rests(io, client));
        }
    }.ask);
}

test "a client that races asks an origin over HTTP/3 that said nothing of it" {
    var origin: Origin = .{ .alt_svc = "" };
    // One machine that speaks HTTP/3 alone.
    try World.play(.{ .http3 = .{ .race = &h3.engine }, .handler = &origin.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..2) |_| try within(try took(io, client, .h3), 0, 50);
            try expect.equal(@as(u64, 1), world.server.stats(io).accepted);
            try expect.equal(@as(usize, 0), Origin.of(world).used_len);
        }
    }.ask);
    var told: Told = .{};
    var options = cold;
    options.observer = &told.observer;
    // And one that speaks TCP alone.
    try World.play(.{ .web = .{}, .http3 = .{ .race = &h3.engine }, .handler = &origin.handler, .client = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try within(try took(io, client, .h2), 100, 150);
            try within(try took(io, client, .h2), 0, 50);
            try io.sleep(.fromSeconds(4), .awake);
            try within(try took(io, client, .h2), 0, 50);
            try expect.equal(@as(u32, 1), Told.of(world).failed);
        }
    }.ask);
}

test "a client that only goes by what an origin says sends nothing over UDP to one that says nothing" {
    var origin: Origin = .{ .alt_svc = "" };
    var told: Told = .{};
    var options = cold;
    options.observer = &told.observer;
    try World.play(.{ .web = .{}, .http3 = negotiate, .handler = &origin.handler, .client = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            for (0..3) |_| try within(try took(io, client, .h2), 0, 50);
            try io.sleep(.fromSeconds(4), .awake);
            try expect.equal(@as(u32, 0), Told.of(world).failed);
        }
    }.ask);
}
