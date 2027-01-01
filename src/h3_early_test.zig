//! Requests ahead of a client's handshake (0-RTT, RFC 8470): which go so, what a
//! server does with one, and what becomes of one it does not take. The server is 50
//! ms away, so a round trip is told from two by the simulated network's time.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
const RawServer = @import("testing/H3RawServer.zig");
const Sockets = @import("h3/Sockets.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const Resolver = core.net.Resolver;

const far: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(50) } };
/// Another origin on the same machine, with `World.Setup.is_two`.
const other = "https://alt.test:8443";
/// A connection is of use for five seconds after its last request.
const forgetful: Client.Options = .{ .pool = .{ .idle_timeout = .fromSeconds(5) } };
const taking: Server.Options = .{ .http3_early = .{ .max_remembered = 64 } };

/// Answers with what it was told of each request, and takes early what is asked for
/// below `/early`.
const Site = struct {
    handler: Server.Handler = .{ .handleFn = answer, .takesEarlyFn = takes },
    calls: u32 = 0,
    /// How the latest stood as its handler was called.
    told: Request.Early = .no,
    /// Whether its connection had agreed on anything by then.
    is_agreed: bool = false,
    observer: Server.Observer = .{ .eventFn = hear },
    unproven: u32 = 0,
    failed: u32 = 0,

    fn of(world: *const World) *Site {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn takes(_: *Server.Handler, request: *const Request) bool {
        return std.mem.startsWith(u8, request.path, "/early");
    }

    fn answer(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const site: *Site = @alignCast(@fieldParentPtr("handler", handler));
        site.calls += 1;
        site.told = request.early;
        site.is_agreed = request.tls != null;
        if (std.mem.eql(u8, request.path, "/early/careful")) try request.confirm(io);
        if (std.mem.eql(u8, request.path, "/early/later") and request.early != .no) return error.TooEarly;
        if (std.mem.eql(u8, request.path, "/away")) {
            response.status = .temporary_redirect;
            try response.header("Location", other ++ "/early");
            return response.send(io, "");
        }
        // As a client of the handler's says it of what is behind it.
        if (std.mem.eql(u8, request.path, "/early/broken")) return error.ConnectionFailed;
        const is_refused = std.mem.eql(u8, request.path, "/early/never") or (std.mem.eql(u8, request.path, "/early/not") and request.early != .no);
        if (is_refused) response.status = .too_early;
        try response.header("X-Early", @tagName(request.early));
        const w = try response.writer(io);
        _ = try request.reader(io).streamRemaining(w);
        try response.end(io);
    }

    fn hear(o: *Server.Observer, event: Server.Observer.Event) void {
        const site: *Site = @alignCast(@fieldParentPtr("observer", o));
        switch (event) {
            .handshake_failed => |failure| site.unproven += @intFromBool(std.mem.eql(u8, failure.error_name, "HandshakeUnfinished")),
            .failed => site.failed += 1,
            else => {},
        }
    }
};

/// What came of a request.
const Got = struct {
    status: std.http.Status,
    version: wire.Version,
    is_resumed: bool,
    /// As the answer says, once it was made.
    early: Request.Early,
    len: usize,
    ms: i64,
};

fn send(io: Io, client: *Client, request: core.client.Request) anyerror!Got {
    const before = Io.Clock.awake.now(io);
    var response = try client.send(io, request);
    defer response.deinit(io);
    const says = response.headers.get("x-early") orelse return error.TestUnexpectedResult;
    const len = try response.reader(io).discardRemaining();
    return .{
        .status = response.status,
        .version = response.version,
        .is_resumed = response.tls.?.resumed,
        .early = std.meta.stringToEnum(Request.Early, says).?,
        .len = len,
        .ms = before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(),
    };
}

fn sendInto(got: *anyerror!Got, io: Io, client: *Client, request: core.client.Request) void {
    got.* = send(io, client, request);
}

/// Be at the server with the word, and come back when it takes early requests and
/// the connection is gone.
fn visit(io: Io, client: *Client) anyerror!void {
    const got = try send(io, client, .{ .url = World.url ++ "/first", .early = true });
    try expect.equal(.no, got.early);
    try expect.equal(false, got.is_resumed);
    try io.sleep(.fromSeconds(25), .awake);
}

fn within(ms: i64, least: i64, most: i64) !void {
    if (ms >= least and ms < most) return;
    std.debug.print("took {d} ms, not {d} to {d}\n", .{ ms, least, most });
    return error.TestUnexpectedResult;
}

test "a request that goes ahead of the handshake is answered a round trip sooner, and its handler knows" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try visit(io, client);
            const got = try send(io, client, .{ .url = World.url ++ "/early", .early = true });
            try within(got.ms, 100, 150);
            try expect.equal(.ahead, got.early);
            try testing.expect(got.is_resumed);
            try testing.expect(!Site.of(world).is_agreed);
            // The connection goes on as any other: both tables are in use, and more
            // than a window goes each way.
            const large: [300_000]u8 = @splat('u');
            for (0..3) |_| {
                const next = try send(io, client, .{ .method = .post, .url = World.url ++ "/early", .early = true, .body = .{ .bytes = &large } });
                try expect.equal(.no, next.early);
                try expect.equal(large.len, next.len);
                try testing.expect(Site.of(world).is_agreed);
            }
            try expect.equal(@as(u64, 2), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a request waits for its client's handshake, but where its handler takes early ones or waits by itself" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            try visit(io, client);
            const waited = try send(io, client, .{ .url = World.url ++ "/", .early = true });
            try within(waited.ms, 200, 250);
            try expect.equal(.no, told.told);
            try testing.expect(told.is_agreed);
            try io.sleep(.fromSeconds(25), .awake);
            const careful = try send(io, client, .{ .url = World.url ++ "/early/careful", .early = true });
            try within(careful.ms, 200, 250);
            try expect.equal(.ahead, told.told);
            try expect.equal(.no, careful.early);
            try expect.equal(@as(u32, 3), told.calls);
        }
    }.ask);
}

test "a request ahead of its handshake is no proxy's before that is done, whatever its field says" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            const field: []const std.http.Header = &.{.{ .name = "Early-Data", .value = "1" }};
            try visit(io, client);
            const got = try send(io, client, .{ .url = World.url ++ "/early", .early = true, .headers = field });
            try expect.equal(.ahead, got.early);
            try testing.expect(!told.is_agreed);
            try io.sleep(.fromSeconds(25), .awake);
            // Its handler waits, and hears then that this helps nothing: what goes again
            // after the handshake has the field still.
            told.calls = 0;
            const before = Io.Clock.awake.now(io);
            var response = try client.send(io, .{ .url = World.url ++ "/early/careful", .early = true, .headers = field });
            defer response.deinit(io);
            try expect.equal(std.http.Status.too_early, response.status);
            try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 300, 350);
            try expect.equal(.passed_on, told.told);
            try expect.equal(@as(u32, 2), told.calls);
        }
    }.ask);
}

test "nothing is taken early of a client that does not prove its address, and it has what it takes the next time" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const request: core.client.Request = .{ .url = World.url ++ "/early", .early = true, .retries = .none };
            try visit(io, client);
            // As one whose network is another since: it has its ticket and no token.
            const gpa = client.shared.context.gpa;
            const tokens = try Sockets.tokens(&client.shared.engine_kept, io);
            tokens.deinit(gpa);
            tokens.* = try .init(gpa, .{});
            const waited = try send(io, client, request);
            try expect.equal(.no, waited.early);
            try testing.expect(waited.is_resumed);
            try within(waited.ms, 200, 250);
            try io.sleep(.fromSeconds(25), .awake);
            const got = try send(io, client, request);
            try expect.equal(.ahead, got.early);
            try within(got.ms, 100, 150);
        }
    }.ask);
}

test "a handler that fails early is answered for as any other, whatever its error is called" {
    var site: Site = .{};
    var options = taking;
    options.observer = &site.observer;
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            try visit(io, client);
            var response = try client.send(io, .{ .url = World.url ++ "/early/broken", .early = true, .retries = .none });
            defer response.deinit(io);
            try expect.equal(.ahead, told.told);
            try expect.equal(std.http.Status.internal_server_error, response.status);
            try expect.equal(@as(u32, 1), told.failed);
        }
    }.ask);
}

test "a handler that ends with TooEarly has a request ahead of its handshake go again after it" {
    var site: Site = .{};
    var options = taking;
    options.observer = &site.observer;
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            try visit(io, client);
            told.calls = 0;
            const got = try send(io, client, .{ .url = World.url ++ "/early/later", .early = true, .retries = .none });
            try expect.equal(.ok, got.status);
            try expect.equal(.no, got.early);
            try expect.equal(@as(u32, 2), told.calls);
            try expect.equal(@as(u32, 0), told.failed);
        }
    }.ask);
}

test "a request of a client that never proves to be there reaches no handler but one that takes such" {
    var site: Site = .{};
    var options = taking;
    options.observer = &site.observer;
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = options }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            try visit(io, client);
            const Case = struct { path: []const u8, calls: u32 };
            for ([_]Case{
                .{ .path = World.url ++ "/", .calls = 0 },
                .{ .path = World.url ++ "/early", .calls = 1 },
                // Called, and it waits for good.
                .{ .path = World.url ++ "/early/careful", .calls = 1 },
            }) |case| {
                errdefer std.debug.print("{s}\n", .{case.path});
                told.calls = 0;
                told.unproven = 0;
                var got: anyerror!Got = error.NotAsked;
                var asking: Io.Group = .init;
                defer asking.cancel(io);
                try asking.concurrent(io, sendInto, .{ &got, io, client, core.client.Request{ .url = case.path, .early = true, .timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } } } });
                try io.sleep(.fromMilliseconds(75), .awake);
                world.mute();
                try io.sleep(.fromSeconds(15), .awake);
                try expect.equal(case.calls, told.calls);
                try expect.equal(@as(u32, 1), told.unproven);
                try expect.equal(@as(u32, 0), told.failed);
                try expect.equal(@as(u32, 0), world.server.stats(io).open);
                world.heal();
                try io.sleep(.fromSeconds(15), .awake);
                // A ticket for the next.
                try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/", .early = true })).status);
                try io.sleep(.fromSeconds(25), .awake);
            }
        }
    }.ask);
}

test "what the server does not take goes again after the handshake, once and with its body" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            // A server takes none for its first ten seconds.
            try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/early", .early = true })).status);
            try io.sleep(.fromSeconds(6), .awake);
            told.calls = 0;
            const body: [4000]u8 = @splat('b');
            const got = try send(io, client, .{ .method = .post, .url = World.url ++ "/early", .early = true, .body = .{ .bytes = &body }, .retries = .none });
            try expect.equal(.no, got.early);
            try testing.expect(got.is_resumed);
            try expect.equal(body.len, got.len);
            try within(got.ms, 200, 250);
            try expect.equal(@as(u32, 1), told.calls);
            // Nothing of the one refused is left on the connection.
            for (0..5) |_| try expect.equal(body.len, (try send(io, client, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = &body } })).len);
            try expect.equal(@as(u64, 2), world.server.stats(io).accepted);
        }
    }.ask);
}

test "a server whose settings are others since takes nothing early" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const options = &world.server.context.options;
            const Change = enum { none, fewer_fields, datagrams, no_datagrams };
            for (std.enums.values(Change)) |change| {
                errdefer std.debug.print("{t}\n", .{change});
                try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/early", .early = true })).status);
                try io.sleep(.fromSeconds(25), .awake);
                switch (change) {
                    .none => {},
                    .fewer_fields => options.limits.max_fields -= 1,
                    .datagrams => options.http3_datagrams = true,
                    .no_datagrams => options.http3_datagrams = false,
                }
                const got = try send(io, client, .{ .url = World.url ++ "/early", .early = true });
                try expect.equal(if (change == .none) Request.Early.ahead else .no, got.early);
                try io.sleep(.fromSeconds(25), .awake);
            }
        }
    }.ask);
}

test "a 425 to a request that went ahead has it go once more, and any other is handed over" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const told = Site.of(world);
            const Case = struct { path: []const u8, early: bool = true, calls: u32, status: std.http.Status };
            for ([_]Case{
                .{ .path = World.url ++ "/early/not", .calls = 2, .status = .ok },
                .{ .path = World.url ++ "/early/never", .calls = 2, .status = .too_early },
                .{ .path = World.url ++ "/early/never", .early = false, .calls = 1, .status = .too_early },
            }) |case| {
                errdefer std.debug.print("{s}, early: {}\n", .{ case.path, case.early });
                try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/", .early = true })).status);
                try io.sleep(.fromSeconds(25), .awake);
                told.calls = 0;
                const got = try send(io, client, .{ .url = case.path, .early = case.early, .retries = .none });
                try expect.equal(case.status, got.status);
                try expect.equal(.no, got.early);
                try expect.equal(case.calls, told.calls);
                try io.sleep(.fromSeconds(25), .awake);
            }
        }
    }.ask);
}

test "nothing goes ahead but what the caller said may, and all of which can go again" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const url = World.url ++ "/early";
            const long: [16 * 1024 + 1]u8 = @splat('l');
            var reader: Io.Reader = .fixed("read once");
            const Case = struct { request: core.client.Request, goes: bool = false };
            for ([_]Case{
                .{ .request = .{ .url = url, .early = true }, .goes = true },
                .{ .request = .{ .url = url } },
                .{ .request = .{ .url = url, .idempotent = true } },
                .{ .request = .{ .method = .post, .url = url, .early = true, .body = .{ .bytes = long[0 .. long.len - 1] } }, .goes = true },
                .{ .request = .{ .method = .post, .url = url, .early = true, .body = .{ .bytes = &long } } },
                .{ .request = .{ .method = .post, .url = url, .early = true, .body = .{ .reader = .{ .reader = &reader, .length = 9 } } } },
                .{ .request = .{ .method = .post, .url = url, .early = true, .body = .{ .bytes = "summed" }, .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "1" }} } } },
                .{ .request = .{ .method = .post, .url = url, .early = true, .body = .{ .bytes = "asks first" }, .expect_continue = true } },
            }, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/", .early = true })).status);
                try io.sleep(.fromSeconds(25), .awake);
                const got = try send(io, client, case.request);
                try expect.equal(.ok, got.status);
                try expect.equal(if (case.goes) Request.Early.ahead else .no, got.early);
                try io.sleep(.fromSeconds(25), .awake);
            }
        }
    }.ask);
}

test "a redirect to another origin goes there after the handshake, as the caller's word was about the first" {
    var site: Site = .{};
    try World.play(.{ .link = far, .is_two = true, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const early: core.client.Request = .{ .url = other ++ "/early", .early = true };
            _ = try send(io, client, early);
            try io.sleep(.fromSeconds(25), .awake);
            // It takes such requests.
            try expect.equal(.ahead, (try send(io, client, early)).early);
            try io.sleep(.fromSeconds(25), .awake);
            // This goes on a connection that is there, so not ahead of anything yet.
            _ = try send(io, client, .{ .url = World.url ++ "/" });
            const got = try send(io, client, .{ .url = World.url ++ "/away", .early = true });
            try expect.equal(.ok, got.status);
            try expect.equal(.no, got.early);
            try testing.expect(got.is_resumed);
        }
    }.ask);
}

/// A name with two addresses, a server of its own at each.
const Two = struct {
    site: Site = .{},
    resolved: Resolver.Static,
    /// What is lost of what goes between the client and the first.
    lost: enum { requests, answers },
    path: []const u8,
    /// How often a handler is asked, at both.
    calls: u32,

    fn of(world: *const World) *Two {
        return @alignCast(@fieldParentPtr("site", Site.of(world)));
    }

    fn ask(world: *World, io: Io, client: *Client) anyerror!void {
        const two = Two.of(world);
        try world.sim.net().link(world.client_node, world.web_node, far);
        const second_io = world.web_seam.io();
        var options = taking;
        options.tls = .{ .credentials = .{ .fixed = &world.own.credentials } };
        var second: Server = .init(testing.allocator, &two.site.handler, options);
        defer second.deinit(second_io);
        const socket = try world.web_address.bind(second_io, .{ .mode = .dgram });
        var serving = second_io.concurrent(h3.serve, .{ &second, second_io, socket }) catch |err| {
            socket.close(second_io);
            return err;
        };
        const asked = two.askBoth(world, io, client, &second);
        second.shutdown(second_io);
        const served = serving.await(second_io);
        try asked;
        try served;
    }

    fn askBoth(two: *Two, world: *World, io: Io, client: *Client, second: *Server) anyerror!void {
        const second_io = world.web_seam.io();
        try visit(io, client);
        try expect.equal(@as(u64, 0), second.stats(second_io).accepted);
        errdefer std.debug.print("after the visit\n", .{});
        two.site.calls = 0;
        switch (two.lost) {
            .requests => world.mute(),
            .answers => world.hush(),
        }
        const got = try send(io, client, .{ .url = two.path, .early = true, .retries = .none });
        try expect.equal(.ok, got.status);
        // The second is tried 250 ms after the first, and takes two round trips: its
        // handshake and the request.
        try within(got.ms, 450, 500);
        try expect.equal(.no, got.early);
        try expect.equal(@as(u64, 1), second.stats(second_io).requests);
        // The connection that lost goes at both ends, and the request with it. That of
        // the visit is closed as the next is made, which the first does not hear where it
        // hears nothing: its idle time ends it, 30 s after the last it heard.
        try io.sleep(.fromSeconds(45), .awake);
        try expect.equal(two.calls, two.site.calls);
        try expect.equal(@as(u32, 0), world.server.stats(world.server_node.io()).open);
    }
};

test "a request that went ahead to a name's first address is asked of the one that answers, and goes ahead there no more" {
    const addresses: [2]Io.net.IpAddress = .{ try .parse("10.8.0.2", 8443), try .parse("10.8.0.3", 8443) };
    for ([_]Two{
        .{ .resolved = undefined, .lost = .requests, .path = World.url ++ "/early", .calls = 1 },
        // The first acted on it, as its caller said that it may.
        .{ .resolved = undefined, .lost = .answers, .path = World.url ++ "/early", .calls = 2 },
        // And this handler was never asked by it: its client did not come to prove itself.
        .{ .resolved = undefined, .lost = .answers, .path = World.url ++ "/", .calls = 1 },
    }) |case| {
        errdefer std.debug.print("lost: {t}, {s}\n", .{ case.lost, case.path });
        var two = case;
        two.resolved = .init(&.{.{ .host = "server.test", .addresses = &addresses }}, .system);
        var options = forgetful;
        options.resolver = two.resolved.resolver();
        try World.play(.{ .link = far, .handler = &two.site.handler, .client = options, .server = taking }, Two.ask);
    }
}

test "neither end does it by itself: a server that was not told to, and a client that resumes nothing" {
    for ([_]bool{ false, true }) |serves| {
        errdefer std.debug.print("the server takes early requests: {}\n", .{serves});
        var site: Site = .{};
        var client_options = forgetful;
        if (serves) client_options.tls.resumption = null;
        try World.play(.{ .link = far, .handler = &site.handler, .client = client_options, .server = if (serves) taking else .{} }, struct {
            fn ask(_: *World, io: Io, client: *Client) anyerror!void {
                try visit(io, client);
                const got = try send(io, client, .{ .url = World.url ++ "/early", .early = true });
                try expect.equal(.no, got.early);
                try expect.equal(client.shared.context.tls.resumption != null, got.is_resumed);
                try within(got.ms, 200, 250);
            }
        }.ask);
    }
}

/// A body that is read anew for each time it goes, and how often that was.
const Counted = struct {
    source: core.client.Request.Source = .{ .openFn = open, .closeFn = close, .length = text.len },
    reader: Io.Reader = undefined,
    opened: u32 = 0,

    const text = "read anew";

    fn open(source: *core.client.Request.Source, _: Io) core.client.Request.Source.OpenError!*Io.Reader {
        const counted: *Counted = @alignCast(@fieldParentPtr("source", source));
        counted.opened += 1;
        counted.reader = .fixed(text);
        return &counted.reader;
    }

    fn close(_: *core.client.Request.Source, _: Io) void {}
};

test "a body that a source gives goes ahead where its length is known, and is read anew for what was not taken" {
    var site: Site = .{};
    try World.play(.{ .link = far, .handler = &site.handler, .client = forgetful, .server = taking }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const Case = struct { knows_length: bool = true, early: Request.Early, opened: u32 };
            // A server takes none for its first ten seconds.
            try expect.equal(.ok, (try send(io, client, .{ .url = World.url ++ "/", .early = true })).status);
            try io.sleep(.fromSeconds(6), .awake);
            for ([_]Case{
                .{ .early = .no, .opened = 2 },
                .{ .early = .ahead, .opened = 1 },
                .{ .knows_length = false, .early = .no, .opened = 1 },
            }, 0..) |case, i| {
                errdefer std.debug.print("case {d}\n", .{i});
                var counted: Counted = .{};
                if (!case.knows_length) counted.source.length = null;
                const got = try send(io, client, .{ .method = .post, .url = World.url ++ "/early", .early = true, .body = .{ .source = &counted.source } });
                try expect.equal(.ok, got.status);
                try expect.equal(case.early, got.early);
                try expect.equal(Counted.text.len, got.len);
                try expect.equal(case.opened, counted.opened);
                try io.sleep(.fromSeconds(25), .awake);
            }
        }
    }.ask);
}

/// A body that comes a second after it is asked for. A cancel meanwhile is taken by
/// its reader, which says as every reader does that it failed.
const Slow = struct {
    source: core.client.Request.Source = .{ .openFn = open, .closeFn = close, .length = Counted.text.len },
    reader: Io.Reader = undefined,
    buffer: [16]u8 = undefined,
    io: Io = undefined,
    is_over: bool = false,

    fn open(source: *core.client.Request.Source, io: Io) core.client.Request.Source.OpenError!*Io.Reader {
        const slow: *Slow = @alignCast(@fieldParentPtr("source", source));
        slow.io = io;
        slow.is_over = false;
        slow.reader = .{ .vtable = &.{ .stream = stream }, .buffer = &slow.buffer, .seek = 0, .end = 0 };
        return &slow.reader;
    }

    fn close(_: *core.client.Request.Source, _: Io) void {}

    fn stream(r: *Io.Reader, w: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
        const slow: *Slow = @alignCast(@fieldParentPtr("reader", r));
        if (slow.is_over) return error.EndOfStream;
        slow.io.sleep(.fromSeconds(1), .awake) catch return error.ReadFailed;
        slow.is_over = true;
        try w.writeAll(Counted.text);
        return Counted.text.len;
    }
};

test "a cancel while a body is read ends a request that was to go ahead, and nothing of it goes" {
    for ([_]bool{ false, true }) |finds| {
        errdefer std.debug.print("the client finds HTTP/3 itself: {}\n", .{finds});
        var site: Site = .{};
        var published: Published = .{};
        var options = forgetful;
        if (finds) options.resolver = .{ .interface = &published.interface };
        try World.play(.{
            .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } },
            .web = if (finds) .{} else null,
            .http3 = if (finds) .{ .negotiate = &h3.engine } else .{ .prior_knowledge = &h3.engine },
            .handler = &site.handler,
            .client = options,
            .server = taking,
        }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const told = Site.of(world);
                try visit(io, client);
                told.calls = 0;
                var slow: Slow = .{};
                const request: core.client.Request = .{ .method = .post, .url = World.url ++ "/early", .early = true, .body = .{ .source = &slow.source } };
                var got: anyerror!Got = error.NotAsked;
                const before = Io.Clock.awake.now(io);
                {
                    var asking = try io.concurrent(sendInto, .{ &got, io, client, request });
                    defer asking.cancel(io);
                    try io.sleep(.fromMilliseconds(500), .awake);
                }
                try within(before.durationTo(Io.Clock.awake.now(io)).toMilliseconds(), 500, 510);
                if (got) |_| return error.TestUnexpectedResult else |err| try testing.expect(err == error.Canceled or err == error.BodyReadFailed);
                try io.sleep(.fromSeconds(2), .awake);
                try expect.equal(@as(u32, 0), told.calls);
                // One that is left alone is read first, and goes ahead then.
                const late = try send(io, client, request);
                try expect.equal(.ahead, late.early);
                try expect.equal(Counted.text.len, late.len);
                try within(late.ms, 1020, 1040);
            }
        }.ask);
    }
}

test "requests the server left no room for are not begun ahead of the handshake, and TCP is not kept waiting" {
    var site: Site = .{};
    var published: Published = .{};
    var options = forgetful;
    options.resolver = .{ .interface = &published.interface };
    // Room for three of the five bodies.
    var narrow = taking;
    narrow.http2_settings.connection_window = .fromRaw(65_535);
    const near: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(40) } };
    try World.play(.{ .link = near, .web = .{}, .http3 = .{ .negotiate = &h3.engine }, .handler = &site.handler, .client = options, .server = narrow }, struct {
        const body: [16 << 10]u8 = @splat('u');

        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try visit(io, client);
            const there = try askFive(io, client);
            var ahead: u32 = 0;
            for (there) |got| {
                try expect.equal(.h3, got.version);
                ahead += @intFromBool(got.early == .ahead);
            }
            // The room says how many are begun, and the path how much of those is there
            // before the handshake is done: QUIC sends some 12 KB before it hears anything.
            errdefer std.debug.print("ahead: {d}\n", .{ahead});
            try testing.expect(ahead >= 1 and ahead <= 3);
            try io.sleep(.fromSeconds(25), .awake);
            world.part();
            for (try askFive(io, client)) |got| {
                try expect.equal(.h2, got.version);
                try within(got.ms, 100, 200);
            }
        }

        fn askFive(io: Io, client: *Client) anyerror![5]Got {
            var results: [5]anyerror!Got = @splat(error.NotAsked);
            var asking: Io.Group = .init;
            defer asking.cancel(io);
            for (&results) |*result| try asking.concurrent(io, sendInto, .{ result, io, client, .{ .method = .post, .url = World.url ++ "/early", .early = true, .body = .{ .bytes = &body } } });
            try asking.await(io);
            var all: [5]Got = undefined;
            for (results, &all) |result, *got| {
                got.* = try result;
                try expect.equal(.ok, got.status);
                try expect.equal(body.len, got.len);
            }
            return all;
        }
    }.ask);
}

/// A server made by hand that takes its client, and takes it again when it is back.
const ByHand = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    /// Whether it turns the client away first, once that is back.
    turns_away: bool = false,
    /// How the client was there the last time: with something to prove its address,
    /// and with requests ahead of its handshake.
    is_proven: bool = false,
    is_early: bool = false,

    fn of(world: *const World) *ByHand {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    /// The origin's own over TCP, which nobody is to need.
    fn answer(_: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        response.status = .not_found;
        try response.send(io, "");
    }

    fn serve(by: *ByHand, world: *World, io: Io) anyerror!void {
        var raw: RawServer = undefined;
        try raw.listen(world, io);
        defer raw.endpoint.deinit(io);
        for ([_]bool{ false, by.turns_away }) |turns_away| {
            if (turns_away) try (try raw.endpoint.accept(io)).refuse(io, "no room");
            const incoming = try raw.endpoint.accept(io);
            by.is_proven = incoming.isProven();
            try raw.take(world, io, incoming, RawServer.plain);
            defer raw.leave(io);
            by.is_early = raw.connection.early(io) != .none;
            try raw.answer(io, &.{RawServer.ok});
            try raw.connection.closed(io);
        }
    }
};

/// A server made by hand that speaks both versions of QUIC, and version 2 alone when
/// its client is back.
const Moved = struct {
    fn serve(world: *World, io: Io) anyerror!void {
        for ([_]jumpgate.wire.VersionOrder{ .default, try .init(&.{.v2}) }) |versions| {
            var raw: RawServer = undefined;
            try raw.listenIn(world, io, versions);
            defer raw.endpoint.deinit(io);
            try raw.take(world, io, try raw.endpoint.accept(io), RawServer.plain);
            defer raw.leave(io);
            try expect.equal(versions.slice()[0], raw.connection.version(io));
            try raw.answer(io, &.{RawServer.ok});
            try raw.connection.closed(io);
        }
    }
};

test "a request that went ahead to a server that left its version of QUIC goes again in the one it speaks" {
    var by: ByHand = .{};
    try World.play(.{ .link = far, .handler = &by.handler, .client = forgetful, .server = taking, .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(Moved.serve, .{ world, server_io });
            // what it met is asked for below, or the client failed before
            defer serving.cancel(server_io) catch {};
            try askWith(io, client, 1);
            try io.sleep(.fromSeconds(25), .awake);
            // Once ahead of the handshake, and once after it.
            try askWith(io, client, 2);
            // The client keeps its connection, whose end the server waits for.
            try expect.failure(error.Canceled, serving.cancel(server_io));
        }
    }.ask);
}

/// Ask over HTTP/3 with a body, which is read `opened` times for it.
fn askWith(io: Io, client: *Client, opened: u32) anyerror!void {
    var counted: Counted = .{};
    var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .early = true, .body = .{ .source = &counted.source }, .retries = .none });
    defer response.deinit(io);
    try expect.equal(.ok, response.status);
    try expect.equal(.h3, response.version);
    try expect.equal(opened, counted.opened);
}

test "a client that is back proves its address with what the server gave it, but for one that resumes nothing" {
    for ([_]bool{ true, false }) |resumes| {
        errdefer std.debug.print("resumes: {}\n", .{resumes});
        var by: ByHand = .{};
        var options = forgetful;
        if (!resumes) options.tls.resumption = null;
        try World.play(.{ .link = far, .handler = &by.handler, .client = options, .server = taking, .serves = false }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = ByHand.of(world);
                const server_io = world.server_node.io();
                var serving = try server_io.concurrent(ByHand.serve, .{ at, world, server_io });
                // what it met shows in what the client did
                defer serving.cancel(server_io) catch {};
                try askWith(io, client, 1);
                try expect.equal(false, at.is_proven);
                try io.sleep(.fromSeconds(25), .awake);
                try askWith(io, client, 1);
                try expect.equal(client.shared.context.tls.resumption != null, at.is_proven);
                try expect.equal(client.shared.context.tls.resumption != null, at.is_early);
            }
        }.ask);
    }
}

/// The origin's HTTPS record, which leads to HTTP/3 at `alt.test`.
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

test "requests that find HTTP/3 beside TCP go ahead too, several on one connection, and TCP answers where that fails" {
    var site: Site = .{};
    var published: Published = .{};
    var options = forgetful;
    options.resolver = .{ .interface = &published.interface };
    // Nearer, as TCP is tried after 100 ms.
    const near: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(40) } };
    try World.play(.{ .link = near, .web = .{}, .http3 = .{ .negotiate = &h3.engine }, .handler = &site.handler, .client = options, .server = taking }, struct {
        const early: core.client.Request = .{ .url = World.url ++ "/early", .early = true };

        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            try expect.equal(wire.Version.h3, (try send(io, client, early)).version);
            try io.sleep(.fromSeconds(25), .awake);
            const accepted = world.server.stats(io).accepted;
            var results: [3]anyerror!Got = @splat(error.NotAsked);
            var asking: Io.Group = .init;
            defer asking.cancel(io);
            for (&results) |*result| try asking.concurrent(io, sendInto, .{ result, io, client, early });
            try asking.await(io);
            for (results) |result| try check(result);
            try expect.equal(accepted + 1, world.server.stats(io).accepted);
            try io.sleep(.fromSeconds(25), .awake);
            world.part();
            const over_tcp = try send(io, client, early);
            try expect.equal(wire.Version.h2, over_tcp.version);
            try expect.equal(.no, over_tcp.early);
            try within(over_tcp.ms, 100, 150);
        }

        fn check(result: anyerror!Got) anyerror!void {
            const got = try result;
            try expect.equal(wire.Version.h3, got.version);
            try expect.equal(.ahead, got.early);
            try within(got.ms, 80, 100);
        }
    }.ask);
}

test "a request that went ahead on a connection the server turned away goes on the next, and nothing counts against HTTP/3" {
    for ([_]bool{ false, true }) |finds| {
        errdefer std.debug.print("the client finds HTTP/3 itself: {}\n", .{finds});
        var by: ByHand = .{ .turns_away = true };
        var published: Published = .{};
        var options = forgetful;
        if (finds) options.resolver = .{ .interface = &published.interface };
        try World.play(.{
            .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } },
            .web = if (finds) .{} else null,
            .http3 = if (finds) .{ .negotiate = &h3.engine } else .{ .prior_knowledge = &h3.engine },
            .handler = &by.handler,
            .client = options,
            .server = taking,
            .serves = false,
        }, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                const at = ByHand.of(world);
                const server_io = world.server_node.io();
                var serving = try server_io.concurrent(ByHand.serve, .{ at, world, server_io });
                // what it met shows in what the client did
                defer serving.cancel(server_io) catch {};
                try askWith(io, client, 1);
                try io.sleep(.fromSeconds(25), .awake);
                // Once for each connection, and ahead on the first alone.
                try askWith(io, client, 2);
                try expect.equal(false, at.is_early);
                try expectWorks(io, client);
            }
        }.ask);
    }
}

/// Whether nothing is held against HTTP/3 to the origin.
fn expectWorks(io: Io, client: *Client) !void {
    const known = client.shared.ways.known.of(io, "server.test", 8443);
    try testing.expect(!known.rests and !known.is_doubted and !known.came_to_nothing);
}

test "requests that a server does not take ahead say nothing against HTTP/3" {
    var site: Site = .{};
    var published: Published = .{};
    var options = forgetful;
    options.resolver = .{ .interface = &published.interface };
    try World.play(.{
        .link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } },
        .web = .{},
        .http3 = .{ .negotiate = &h3.engine },
        .handler = &site.handler,
        .client = options,
        .server = taking,
    }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const early: core.client.Request = .{ .url = World.url ++ "/early", .early = true };
            // A server takes none for its first ten seconds.
            try expect.equal(.h3, (try send(io, client, early)).version);
            try io.sleep(.fromSeconds(6), .awake);
            const got = try send(io, client, early);
            try expect.equal(.h3, got.version);
            try expect.equal(.no, got.early);
            // As long as it takes with nothing sent ahead but the request.
            try within(got.ms, 40, 60);
            try expectWorks(io, client);
            try io.sleep(.fromSeconds(25), .awake);
            try expect.equal(.ahead, (try send(io, client, early)).early);
            try expect.equal(@as(u64, 0), world.web.stats(io).requests);
        }
    }.ask);
}
