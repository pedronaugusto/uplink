//! The reverse proxy where a side of it speaks HTTP/3: a front that is asked in it,
//! one that asks its upstream in it, and both, beside HTTP/2 and HTTP/1.1. Client,
//! proxy and upstream are machines of their own on the simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
const Chain = @import("testing/H3Chain.zig");
const ws = core.ws;
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

const ws_url = "wss" ++ Chain.url["https".len..];
/// More than the windows a stream has at first.
const large = 2 << 20;

/// What the proxy is asked in, and what it asks in.
const Way = struct {
    front: wire.Version,
    behind: wire.Version,

    /// HTTP/3 on one side at least.
    const all = [_]Way{
        .{ .front = .h3, .behind = .h3 },
        .{ .front = .h3, .behind = .h2 },
        .{ .front = .h3, .behind = .http1_1 },
        .{ .front = .h2, .behind = .h3 },
        .{ .front = .http1_1, .behind = .h3 },
    };
    /// Streams on both sides.
    const streams = [_]Way{ all[0], all[1], all[3] };

    /// `body` with `site` behind the proxy, and the rest as `setup` has it.
    fn play(way: Way, site: *Site, setup: struct { link: shakedown.Sim.Net.Link = .{}, dials: Client.Options = .{} }, comptime body: Chain.Body) !void {
        errdefer std.debug.print("{t} in front, {t} behind\n", .{ way.front, way.behind });
        site.* = .{};
        try Chain.play(.{ .front = way.front, .behind = way.behind, .handler = &site.handler, .link = setup.link, .dials = setup.dials }, body);
    }
};

/// The upstream: what it does is in the path.
const Site = struct {
    handler: Server.Handler = .{ .handleFn = handle, .takesEarlyFn = takesEarly },
    calls: u32 = 0,
    /// Of the last request.
    version: ?wire.Version = null,
    /// How the last exchange that failed did.
    failed: ?anyerror = null,
    /// The code of a WebSocket's close.
    closed: ?u16 = null,
    /// The shortest time between two pieces of a body that came.
    between: i64 = std.math.maxInt(i64),

    fn of(chain: *const Chain) *Site {
        return @alignCast(@fieldParentPtr("handler", chain.setup.handler));
    }

    fn takesEarly(_: *Server.Handler, _: *const Request) bool {
        return true;
    }

    fn handle(handler: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const site: *Site = @alignCast(@fieldParentPtr("handler", handler));
        site.calls += 1;
        site.version = request.version;
        site.answer(io, request, response) catch |err| {
            site.failed = err;
            return err;
        };
    }

    fn answer(site: *Site, io: Io, request: *Request, response: *Response) anyerror!void {
        const Does = enum { @"/echo", @"/trail", @"/pieces", @"/endless", @"/half", @"/late", @"/ws", @"/no", @"/raw", @"/early", @"/once" };
        switch (std.meta.stringToEnum(Does, request.path) orelse return error.NoSuchPath) {
            .@"/echo" => {
                try response.header("X-Seen", request.target);
                try response.header("X-Host", request.host);
                try response.header("X-Said", request.headers.get("x-said") orelse "nothing");
                try response.header("X-By", request.headers.get("forwarded") orelse "nobody");
                if (request.length()) |n| try response.setLength(n);
                _ = try request.reader(io).streamRemaining(try response.writer(io));
                try response.end(io);
            },
            .@"/trail" => {
                try response.interim(io, .early_hints, &.{.{ .name = "Link", .value = "</a.css>" }});
                const w = try response.writer(io);
                _ = try request.reader(io).streamRemaining(w);
                try response.flush(io);
                if (request.trailers()) |t| for (t.fields) |f| try response.trailer(f.name, f.value);
                try response.end(io);
            },
            .@"/pieces" => try site.pieces(io, request, response),
            .@"/endless" => {
                const w = try response.writer(io);
                while (true) {
                    try w.writeAll(&@as([4096]u8, @splat('e')));
                    try response.flush(io);
                }
            },
            .@"/half" => {
                try (try response.writer(io)).writeAll("half of it");
                try response.flush(io);
                // A stream's reset takes along what it finds on its way (RFC 9000 §3.2).
                try io.sleep(.fromSeconds(1), .awake);
                return error.AsAsked;
            },
            .@"/late" => {
                try io.sleep(.fromSeconds(60), .awake);
                try response.send(io, "late");
            },
            .@"/ws" => try site.converse(io, request, response),
            .@"/no" => {
                response.status = .forbidden;
                try response.send(io, "no");
            },
            .@"/raw" => {
                const taken = try response.hijack(io);
                var some: [4]u8 = undefined;
                while (true) {
                    taken.reader.readSliceAll(&some) catch |err| return if (err == error.EndOfStream) {} else err;
                    try taken.writer.writeAll(&some);
                    try taken.flush();
                }
            },
            .@"/early", .@"/once" => {
                if (request.early != .no and request.path[1] == 'o') response.status = .too_early;
                try response.header("X-Early", @tagName(request.early));
                try response.send(io, "");
            },
        }
    }

    /// Takes three pieces of four bytes, and gives them back a second apart.
    fn pieces(site: *Site, io: Io, request: *Request, response: *Response) anyerror!void {
        const from = request.reader(io);
        var all: [3][4]u8 = undefined;
        var before: ?Io.Timestamp = null;
        for (&all) |*piece| {
            try from.readSliceAll(piece);
            const now = Io.Clock.awake.now(io);
            if (before) |then| site.between = @min(site.between, then.durationTo(now).toMilliseconds());
            before = now;
        }
        const w = try response.writer(io);
        for (&all) |*piece| {
            try w.writeAll(piece);
            try response.flush(io);
            try io.sleep(.fromSeconds(1), .awake);
        }
        try response.end(io);
    }

    fn converse(site: *Site, io: Io, request: *Request, response: *Response) anyerror!void {
        var accepted: ws.Accepted = undefined;
        try ws.accept(&accepted, testing.allocator, io, request, response, .{ .protocols = &.{"echo"} });
        defer accepted.deinit();
        while (try accepted.conn.readMessage(testing.allocator, io, .limited(1 << 24))) |message| {
            defer testing.allocator.free(message.bytes);
            try accepted.conn.send(io, message.kind, message.bytes);
        }
        site.closed = accepted.conn.peer_close.?.code;
    }
};

fn filled(len: usize) ![]u8 {
    const bytes = try testing.allocator.alloc(u8, len);
    for (bytes, 0..) |*b, i| b.* = @truncate(i % 251);
    return bytes;
}

/// Whether a body broke off, and neither ended nor was given up here.
fn brokeOff(read: anyerror!usize) bool {
    return if (read) |_| false else |err| err != error.Canceled and err != error.OutOfMemory;
}

/// Whether the proxy and the upstream still answer.
fn expectWell(io: Io, client: *Client) anyerror!void {
    var response = try client.send(io, .{ .method = .post, .url = Chain.url ++ "/echo", .body = .{ .bytes = "well" } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    const body = try response.collect(testing.allocator, io, .limited(8));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("well", body);
}

test "a request and its answer pass whichever side speaks HTTP/3, large bodies whole over a bad network" {
    var site: Site = .{};
    for (Way.all) |way| try way.play(&site, .{ .link = .{ .loss_per_million = 10_000 } }, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const bytes = try filled(large);
            defer testing.allocator.free(bytes);
            for ([_]usize{ 0, 100 }) |len| {
                errdefer std.debug.print("{d} bytes\n", .{len});
                var response = try client.send(io, asking(.{ .bytes = bytes[0..len] }));
                defer response.deinit(io);
                try expectBack(chain, io, &response, bytes[0..len]);
            }
            // The upstream answers as it reads, and more than the windows on the way
            // back take: a client that sent all first would stand, and it with it.
            {
                errdefer std.debug.print("{d} bytes\n", .{large});
                var out = try client.begin(io, asking(.{ .streamed = .{ .length = large, .both_ways = true } }));
                defer out.deinit(io);
                var writing = try io.concurrent(writeAll, .{ io, &out, bytes });
                // Told by the answer.
                errdefer writing.cancel(io) catch {};
                var response = try out.receive(io);
                defer response.deinit(io);
                // The one that writes ends before the response is let go of.
                errdefer writing.cancel(io) catch {};
                try expectBack(chain, io, &response, bytes);
                try writing.await(io);
            }
            // Asked again on the connections there are, where one carries several.
            if (chain.setup.front == .h3) try expect.equal(@as(u64, 1), chain.front.stats(io).accepted);
            if (chain.setup.behind == .h3) try expect.equal(@as(u64, 1), chain.behind.stats(io).accepted);
        }

        fn asking(body: core.client.Request.Body) core.client.Request {
            return .{ .method = .post, .url = Chain.url ++ "/echo?a=1", .headers = &.{.{ .name = "X-Said", .value = "hello" }}, .body = body };
        }

        fn writeAll(io: Io, out: *core.client.Outgoing, bytes: []const u8) anyerror!void {
            try out.writer().writeAll(bytes);
            try out.end(io);
        }

        fn expectBack(chain: *Chain, io: Io, response: *core.client.Response, bytes: []const u8) anyerror!void {
            try expect.equal(std.http.Status.ok, response.status);
            try expect.equal(chain.setup.front, response.version);
            try expect.equal(chain.setup.behind, Site.of(chain).version.?);
            try testing.expectEqualStrings("/echo?a=1", response.headers.get("x-seen").?);
            try testing.expectEqualStrings("hello", response.headers.get("x-said").?);
            try testing.expectEqualStrings("behind.test:8443", response.headers.get("x-host").?);
            const by = response.headers.get("x-by").?;
            try testing.expect(std.mem.find(u8, by, "host=\"server.test:8443\";proto=https") != null);
            const body = try response.collect(testing.allocator, io, .limited(large + 1));
            defer testing.allocator.free(body);
            try expect.equalSlices(u8, bytes, body);
        }
    }.ask);
}

test "each piece of a body goes through the proxy before the next comes, both ways" {
    var site: Site = .{};
    for (Way.all) |way| try way.play(&site, .{}, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            var written = try client.begin(io, .{ .method = .post, .url = Chain.url ++ "/pieces", .body = .{ .streamed = .{} } });
            defer written.deinit(io);
            for ([_][]const u8{ "one,", "two,", "six." }, 0..) |piece, i| {
                if (i != 0) try io.sleep(.fromSeconds(1), .awake);
                try written.writer().writeAll(piece);
                try written.flush(io);
            }
            var response = try written.finish(io);
            defer response.deinit(io);
            try testing.expect(Site.of(chain).between >= 900);
            const from = response.reader(io);
            var got: [12]u8 = undefined;
            var before: ?Io.Timestamp = null;
            for (0..3) |i| {
                try from.readSliceAll(got[i * 4 ..][0..4]);
                const now = Io.Clock.awake.now(io);
                if (before) |then| try testing.expect(then.durationTo(now).toMilliseconds() >= 900);
                before = now;
            }
            try testing.expectEqualStrings("one,two,six.", &got);
            try expect.equal(@as(usize, 0), try from.discardRemaining());
        }
    }.ask);
}

/// The status and the `Link` of an answer before the answer.
const Heard = struct {
    interim: core.client.Request.Interim = .{ .headFn = head },
    count: u32 = 0,
    is_hint: bool = false,

    fn head(i: *core.client.Request.Interim, _: Io, status: std.http.Status, headers: *const wire.fields.Headers) void {
        const heard: *Heard = @alignCast(@fieldParentPtr("interim", i));
        heard.count += 1;
        heard.is_hint = status == .early_hints and std.mem.eql(u8, headers.get("link") orelse "", "</a.css>");
    }
};

test "a trailer goes upstream and one comes back, after an answer before the answer" {
    var site: Site = .{};
    for (Way.all) |way| try way.play(&site, .{}, struct {
        fn ask(_: *Chain, io: Io, client: *Client) anyerror!void {
            var heard: Heard = .{};
            var response = try client.send(io, .{
                .method = .post,
                .url = Chain.url ++ "/trail",
                .body = .{ .bytes = "the body" },
                .trailers = .{ .fields = &.{ .{ .name = "X-Sum", .value = "8" }, .{ .name = "Forwarded", .value = "for=10.0.0.1" } } },
                .interim = &heard.interim,
            });
            defer response.deinit(io);
            try expect.equal(std.http.Status.ok, response.status);
            try expect.equal(@as(u32, 1), heard.count);
            try testing.expect(heard.is_hint);
            const body = try response.collect(testing.allocator, io, .limited(64));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("the body", body);
            const back = response.trailers() orelse return error.TrailersMissing;
            try testing.expectEqualStrings("8", back.get("x-sum").?);
            // Who asked is not for a trailer to say.
            try expect.equal(@as(usize, 1), back.count());
        }
    }.ask);
}

test "a WebSocket goes through whichever version each side speaks, its close and its refusal too" {
    var site: Site = .{};
    for (Way.all) |way| try way.play(&site, .{}, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const at = Site.of(chain);
            const payload = try filled(300_000);
            defer testing.allocator.free(payload);
            {
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, ws_url ++ "/ws", .{ .protocols = &.{"echo"} });
                defer opened.deinit(io);
                try testing.expectEqualStrings("echo", opened.protocol.?);
                try expect.equal(chain.setup.behind, at.version.?);
                for ([_][]const u8{ "one", payload, "two" }) |bytes| {
                    try opened.conn.send(io, .binary, bytes);
                    const back = try opened.conn.readMessage(testing.allocator, io, .limited(1 << 20)) orelse return error.Closed;
                    defer testing.allocator.free(back.bytes);
                    try expect.equalSlices(u8, bytes, back.bytes);
                }
                // Another request goes beside it.
                try expectWell(io, client);
                try opened.conn.close(io, 4001, "done");
                try expect.equal(@as(u16, 4001), opened.conn.peer_close.?.code);
            }
            try expect.equal(@as(?u16, 4001), at.closed);
            var refused: ws.Opened = undefined;
            try expect.failure(error.HandshakeRefused, ws.connect(&refused, client, testing.allocator, io, ws_url ++ "/no", .{}));
            try expectWell(io, client);
        }
    }.ask);
}

test "a CONNECT for another protocol goes through from stream to stream, and a tunnel is not opened" {
    var site: Site = .{};
    for (Way.all[0..4]) |way| try way.play(&site, .{}, struct {
        const tunnel: core.client.Request = .{ .method = .connect, .protocol = "raw", .url = Chain.url ++ "/raw" };

        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            var response = try client.send(io, tunnel);
            defer response.deinit(io);
            if (chain.setup.behind == .http1_1) {
                // Only a WebSocket has a form in every version.
                try expect.equal(std.http.Status.bad_gateway, response.status);
                try expect.equal(@as(u32, 0), Site.of(chain).calls);
            } else {
                try expect.equal(std.http.Status.ok, response.status);
                var upgraded = try response.upgrade(io);
                defer upgraded.close(io);
                for ([_][]const u8{ "ping", "pong" }) |bytes| {
                    try upgraded.writer(io).writeAll(bytes);
                    try upgraded.flush(io);
                    var back: [4]u8 = undefined;
                    try upgraded.reader(io).readSliceAll(&back);
                    try testing.expectEqualStrings(bytes, &back);
                }
            }
            if (chain.setup.front == .h3) try refuseTunnel(chain, io, client);
        }

        /// A client's own `CONNECT` goes over TCP, so this one is made by hand.
        fn refuseTunnel(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const calls = Site.of(chain).calls;
            const context = &client.shared.context;
            var kept: core.transport.Engine.Kept = .init(null);
            defer h3.engine.end(&kept, context, io);
            const route: core.transport.Context.Route = try .init(true, "server.test", 8443, null);
            const connection = try h3.engine.connect(&kept, context, io, &route, .{});
            defer connection.close(io);
            const stream = try connection.open(io, &.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":authority", .value = "elsewhere.test:443" },
            }, .{});
            defer stream.finish(io);
            try stream.awaitHead(io, null);
            try expect.equal(@as(?u10, 501), stream.status);
            try expect.equal(calls, Site.of(chain).calls);
        }
    }.ask);
}

test "a client that goes away ends its request behind the proxy, and no other" {
    var site: Site = .{};
    for (Way.streams) |way| try way.play(&site, .{}, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const at = Site.of(chain);
            // From an answer, of which it read some.
            {
                var response = try client.send(io, .{ .url = Chain.url ++ "/endless" });
                defer response.deinit(io);
                try response.reader(io).discardAll(100_000);
                try expect.equal(@as(?anyerror, null), at.failed);
            }
            try expectEnded(at, io, client);
            // From its own body.
            {
                var written = try client.begin(io, .{ .method = .post, .url = Chain.url ++ "/pieces", .body = .{ .streamed = .{} } });
                defer written.deinit(io);
                try written.writer().writeAll("one,");
                try written.writer().flush();
                try io.sleep(.fromSeconds(1), .awake);
                try expect.equal(@as(?anyerror, null), at.failed);
            }
            try expectEnded(at, io, client);
            // From a WebSocket, with no word of closing.
            {
                var opened: ws.Opened = undefined;
                try ws.connect(&opened, client, testing.allocator, io, ws_url ++ "/ws", .{});
                defer opened.deinit(io);
                try expect.equal(@as(?anyerror, null), at.failed);
            }
            try expectEnded(at, io, client);
            try expect.equal(@as(u64, 1), chain.front.stats(io).accepted);
            try expect.equal(@as(u64, 1), chain.behind.stats(io).accepted);
            // And with its whole machine.
            var response = try client.send(io, .{ .url = Chain.url ++ "/endless" });
            defer response.deinit(io);
            try response.reader(io).discardAll(100_000);
            chain.loseClient();
            try io.sleep(.fromSeconds(90), .awake);
            try testing.expect(at.failed != null);
        }

        fn expectEnded(at: *Site, io: Io, client: *Client) anyerror!void {
            try io.sleep(.fromSeconds(5), .awake);
            try testing.expect(at.failed != null);
            at.failed = null;
            try expectWell(io, client);
        }
    }.ask);
}

test "a client that leaves while the upstream works ends the work, whichever version each side speaks" {
    var site: Site = .{};
    for (Way.all) |way| try way.play(&site, .{}, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const at = Site.of(chain);
            var got: anyerror!std.http.Status = error.Unasked;
            var sending = try io.concurrent(sendInto, .{ &got, io, client, .{ .url = Chain.url ++ "/late" } });
            defer sending.cancel(io);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u32, 1), at.calls);
            try expect.equal(@as(?anyerror, null), at.failed);
            sending.cancel(io);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(?anyerror, error.Canceled), at.failed);
            at.failed = null;
            try expectWell(io, client);
        }
    }.ask);
}

test "an upstream that dies is a 504 before its head and a body cut short after it, and is asked again once it is back" {
    var site: Site = .{};
    const patient: Client.Options = .{ .timeouts = .{ .connect = .fromSeconds(5), .activity = .fromSeconds(20) } };
    for (Way.streams) |way| try way.play(&site, .{ .dials = patient }, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            // Its handler alone.
            {
                var response = try client.send(io, .{ .url = Chain.url ++ "/half" });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expect(brokeOff(response.reader(io).discardRemaining()));
            }
            try expectWell(io, client);
            // The machine, in the middle of an answer.
            {
                var response = try client.send(io, .{ .url = Chain.url ++ "/endless" });
                defer response.deinit(io);
                try response.reader(io).discardAll(100_000);
                chain.loseBehind();
                const before = Io.Clock.awake.now(io);
                try testing.expect(brokeOff(response.reader(io).discardRemaining()));
                try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toSeconds() < 60);
            }
            // And while nobody answers there.
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = Chain.url ++ "/echo" });
                defer response.deinit(io);
                try expect.equal(std.http.Status.gateway_timeout, response.status);
            }
            chain.heal();
            try io.sleep(.fromSeconds(30), .awake);
            // One that may go twice finds out about connections that are no more.
            try expect.equal(std.http.Status.ok, try statusOf(io, client, Chain.url ++ "/echo"));
            try expectWell(io, client);
            // Before its head, with the request there.
            const calls = Site.of(chain).calls;
            var status: anyerror!std.http.Status = error.NotAsked;
            var asking: Io.Group = .init;
            defer asking.cancel(io);
            try asking.concurrent(io, askLate, .{ &status, io, client });
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(calls + 1, Site.of(chain).calls);
            chain.loseBehind();
            try asking.await(io);
            try expect.equal(std.http.Status.gateway_timeout, try status);
            // The client's own connection is none the worse.
            try expect.equal(@as(u64, 1), chain.front.stats(io).accepted);
        }

        fn askLate(status: *anyerror!std.http.Status, io: Io, client: *Client) void {
            status.* = statusOf(io, client, Chain.url ++ "/late");
        }

        fn statusOf(io: Io, client: *Client, url: []const u8) anyerror!std.http.Status {
            var response = try client.send(io, .{ .url = url });
            defer response.deinit(io);
            return response.status;
        }
    }.ask);
}

test "a request that came ahead of its client's handshake goes on as one, and what the upstream refuses comes again" {
    const Case = struct { behind: wire.Version, passes: bool = true, trusts: bool = false, is_routed: bool = false };
    const everybody: core.net.Networks = .{ .ranges = &.{ .of("0.0.0.0/0"), .of("::/0") } };
    for ([_]Case{
        .{ .behind = .h3 },
        .{ .behind = .h2 },
        .{ .behind = .http1_1 },
        // Kept at the proxy until the client is known: always, and where its
        // address counts.
        .{ .behind = .h3, .passes = false },
        .{ .behind = .h3, .trusts = true },
        // Whatever the route in front of it takes.
        .{ .behind = .h3, .is_routed = true },
        .{ .behind = .h3, .passes = false, .is_routed = true },
        .{ .behind = .h3, .trusts = true, .is_routed = true },
    }) |case| {
        errdefer std.debug.print("{t} behind, passes: {}, trusts: {}, routed: {}\n", .{ case.behind, case.passes, case.trusts, case.is_routed });
        var site: Site = .{};
        try Chain.play(.{
            .behind = case.behind,
            .handler = &site.handler,
            .proxy = .{ .upstream = Chain.behind_url, .early = case.passes, .trusted = if (case.trusts) everybody else .none },
            .is_routed = case.is_routed,
            .client = .{ .pool = .{ .idle_timeout = .fromSeconds(5) } },
            .front_server = .{ .http3_early = .{ .max_remembered = 64 } },
        }, struct {
            fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
                const at = Site.of(chain);
                const goes = chain.setup.proxy.early and !chain.setup.proxy.trusted.contains(.{ .ip4 = .loopback(0) });
                _ = try told(io, client, Chain.url ++ "/early", .ok);
                try io.sleep(.fromSeconds(25), .awake);
                try expect.equal(if (goes) Request.Early.passed_on else .no, try told(io, client, Chain.url ++ "/early", .ok));
                try io.sleep(.fromSeconds(25), .awake);
                at.calls = 0;
                try expect.equal(.no, try told(io, client, Chain.url ++ "/once", .ok));
                try expect.equal(@as(u32, if (goes) 2 else 1), at.calls);
                try expect.equal(@as(u64, 3), chain.front.stats(io).accepted);
            }

            /// How the request stood as the upstream was asked.
            fn told(io: Io, client: *Client, url: []const u8, status: std.http.Status) anyerror!Request.Early {
                var response = try client.send(io, .{ .url = url, .early = true });
                defer response.deinit(io);
                try expect.equal(status, response.status);
                return std.meta.stringToEnum(Request.Early, response.headers.get("x-early").?).?;
            }
        }.ask);
    }
}

fn sendInto(got: *anyerror!std.http.Status, io: Io, client: *Client, request: core.client.Request) void {
    var response = client.send(io, request) catch |err| {
        got.* = err;
        return;
    };
    defer response.deinit(io);
    got.* = response.status;
}

test "a request that names a trusted address waits for its handshake, whatever it says of itself" {
    const everybody: core.net.Networks = .{ .ranges = &.{ .of("0.0.0.0/0"), .of("::/0") } };
    for ([_]bool{ false, true }) |trusts| {
        errdefer std.debug.print("trusts: {}\n", .{trusts});
        var site: Site = .{};
        try Chain.play(.{
            .handler = &site.handler,
            .link = .{ .latency = .{ .fixed = .fromMilliseconds(50) } },
            .proxy = .{ .upstream = Chain.behind_url, .early = true, .trusted = if (trusts) everybody else .none },
            .client = .{ .pool = .{ .idle_timeout = .fromSeconds(5) } },
            .front_server = .{ .http3_early = .{ .max_remembered = 64 } },
        }, struct {
            const said: core.client.Request = .{
                .url = Chain.url ++ "/early",
                .early = true,
                .headers = &.{ .{ .name = "Early-Data", .value = "1" }, .{ .name = "X-Forwarded-For", .value = "203.0.113.9" } },
            };

            fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
                const at = Site.of(chain);
                const goes = chain.setup.proxy.trusted.ranges.len == 0;
                try visit(io, client);
                at.calls = 0;
                {
                    var got: anyerror!std.http.Status = error.NotAsked;
                    var asking: Io.Group = .init;
                    defer asking.cancel(io);
                    var request = said;
                    request.timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } };
                    try asking.concurrent(io, sendInto, .{ &got, io, client, request });
                    // Its first packets are there, and nothing else of it is to come.
                    try io.sleep(.fromMilliseconds(75), .awake);
                    // On a connection of its own.
                    try expect.equal(@as(u64, 2), chain.front.stats(io).accepted);
                    chain.muteClient();
                    try io.sleep(.fromSeconds(15), .awake);
                    // It hears still: what went on is answered, though the proxy never
                    // learns that anybody is there, and the other waits its time out.
                    if (goes) try expect.equal(.ok, try got) else try expect.failure(error.TimedOut, got);
                }
                try expect.equal(@as(u32, @intFromBool(goes)), at.calls);
                chain.heal();
                try io.sleep(.fromSeconds(15), .awake);
                try visit(io, client);
                // Of one that is there the proxy knows that another took it early.
                var response = try client.send(io, said);
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try testing.expectEqualStrings("passed_on", response.headers.get("x-early").?);
            }

            /// Be there once, and come back when the connection is gone.
            fn visit(io: Io, client: *Client) anyerror!void {
                {
                    // Held on to, it would keep its connection.
                    var response = try client.send(io, .{ .url = Chain.url ++ "/early", .early = true });
                    defer response.deinit(io);
                    try expect.equal(std.http.Status.ok, response.status);
                }
                try io.sleep(.fromSeconds(25), .awake);
            }
        }.ask);
    }
}
