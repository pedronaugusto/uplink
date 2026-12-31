//! The reverse proxy with a request's body and its answer on their way at the same
//! time, for every pair of versions: what the upstream says while the body still comes
//! is heard, and each side may end first. Client, proxy and upstream are machines of
//! their own on the simulated network.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const Chain = @import("testing/H3Chain.zig");
const Client = core.client.Client;
const Outgoing = core.client.Outgoing;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

const versions = [_]wire.Version{ .http1_1, .h2, .h3 };

/// More than every buffer and window between a client and the upstream.
const flood = 16 << 20;

const Setup = struct {
    dials: Client.Options = .{},
    client: Client.Options = .{},
    /// Without the pairs whose client speaks HTTP/1.1.
    needs_streams: bool = false,
};

/// `body` for each pair, with an upstream of its own.
fn forEach(setup: Setup, comptime body: Chain.Body) !void {
    for (versions) |front| for (versions) |behind| {
        if (setup.needs_streams and front == .http1_1) continue;
        errdefer std.debug.print("{t} in front, {t} behind\n", .{ front, behind });
        var site: Site = .{};
        try Chain.play(.{
            .front = front,
            .behind = behind,
            .handler = &site.handler,
            .client = setup.client,
            .dials = setup.dials,
            .front_server = .{ .observer = &site.proxied },
        }, body);
    };
}

/// The upstream: what it does is in the path. And what becomes of the proxy's own
/// exchanges.
const Site = struct {
    handler: Server.Handler = .{ .handleFn = handle },
    proxied: Server.Observer = .{ .eventFn = heard },
    /// The proxy's exchanges that failed.
    failed: u32 = 0,

    fn of(chain: *const Chain) *Site {
        return @alignCast(@fieldParentPtr("handler", chain.setup.handler));
    }

    fn heard(observer: *Server.Observer, event: Server.Observer.Event) void {
        const site: *Site = @alignCast(@fieldParentPtr("proxied", observer));
        if (event == .failed) site.failed += 1;
    }

    fn handle(_: *Server.Handler, io: Io, request: *Request, response: *Response) anyerror!void {
        const Does = enum { @"/echo", @"/some", @"/brief", @"/ticks", @"/count", @"/half", @"/stuck" };
        switch (std.meta.stringToEnum(Does, request.path) orelse return error.NoSuchPath) {
            .@"/echo" => {
                const w = try response.writer(io);
                try response.flush(io);
                const from = request.reader(io);
                while (from.peekGreedy(1)) |came| {
                    try w.writeAll(came);
                    try response.flush(io);
                    from.toss(came.len);
                } else |err| if (err != error.EndOfStream) return err;
                if (request.trailers()) |t| for (t.fields) |f| try response.trailer(f.name, f.value);
                try response.end(io);
            },
            // Refuses what it has read some of.
            .@"/some" => {
                try request.reader(io).discardAll(4);
                response.status = .payload_too_large;
                try response.send(io, "said");
            },
            .@"/brief" => try response.send(io, "said"),
            // Says something every 20 s, and has no look at the body.
            .@"/ticks" => {
                const w = try response.writer(io);
                for (0..5) |_| {
                    try response.flush(io);
                    try io.sleep(.fromSeconds(20), .awake);
                    try w.writeAll("tick");
                }
                try response.end(io);
            },
            .@"/count" => {
                const n = try request.reader(io).discardRemaining();
                try (try response.writer(io)).print("{d}", .{n});
                try response.end(io);
            },
            .@"/half" => {
                try request.reader(io).discardAll(4);
                try (try response.writer(io)).writeAll("half");
                try response.flush(io);
                // A stream's reset takes along what it finds on its way (RFC 9000 §3.2).
                try io.sleep(.fromSeconds(1), .awake);
                return error.AsAsked;
            },
            .@"/stuck" => {
                try io.sleep(.fromSeconds(60), .awake);
                return error.AsAsked;
            },
        }
    }
};

fn begin(io: Io, client: *Client, url: []const u8) !Outgoing {
    return client.begin(io, .{
        .method = .post,
        .url = url,
        .body = .{ .streamed = .{ .both_ways = true } },
        .trailers = .{ .fields = &.{.{ .name = "X-Sum", .value = "known" }} },
    });
}

fn write(io: Io, out: *Outgoing, piece: []const u8) !void {
    try out.writer().writeAll(piece);
    try out.flush(io);
}

fn expectBody(io: Io, response: *core.client.Response, body: []const u8) !void {
    const got = try response.collect(testing.allocator, io, .limited(64));
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(body, got);
}

/// Whether the proxy and the upstream still answer.
fn expectWell(io: Io, client: *Client) !void {
    var response = try client.send(io, .{ .method = .post, .url = Chain.url ++ "/count", .body = .{ .bytes = "well" } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    try expectBody(io, &response, "4");
}

fn expectWithin(io: Io, since: Io.Timestamp, most_ms: i64) !void {
    const took = millisecondsSince(io, since);
    errdefer std.debug.print("{d} ms, where {d} are the most\n", .{ took, most_ms });
    try testing.expect(took < most_ms);
}

fn millisecondsSince(io: Io, then: Io.Timestamp) i64 {
    return then.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
}

test "an answer that comes in the middle of a body goes to a client that is silent, a refusal and a success" {
    try forEach(.{}, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            for ([_]bool{ true, false }) |is_refused| {
                errdefer std.debug.print("a refusal: {}\n", .{is_refused});
                {
                    var out = try begin(io, client, if (is_refused) Chain.url ++ "/some" else Chain.url ++ "/brief");
                    defer out.deinit(io);
                    try write(io, &out, "some");
                    const before = Io.Clock.awake.now(io);
                    var response = try out.receive(io);
                    defer response.deinit(io);
                    try expectWithin(io, before, 1000);
                    try expect.equal(if (is_refused) std.http.Status.payload_too_large else .ok, response.status);
                    try expectBody(io, &response, "said");
                    try expectWithin(io, before, 1000);
                    // Nobody has a use for the rest.
                    out.leave(io);
                    try out.end(io);
                }
                try expectWell(io, client);
            }
            try expect.equal(@as(u32, 0), Site.of(chain).failed);
        }
    }.ask);
}

test "each piece of a body is answered through the proxy before the next is sent, and a trailer follows both" {
    try forEach(.{}, struct {
        fn ask(_: *Chain, io: Io, client: *Client) anyerror!void {
            {
                var out = try begin(io, client, Chain.url ++ "/echo");
                defer out.deinit(io);
                // Its head comes before anything of the body goes.
                try out.flush(io);
                var response = try out.receive(io);
                defer response.deinit(io);
                const from = response.reader(io);
                for ([_][]const u8{ "one,", "two,", "six." }) |piece| {
                    const before = Io.Clock.awake.now(io);
                    try write(io, &out, piece);
                    try testing.expectEqualStrings(piece, try from.take(4));
                    try expectWithin(io, before, 1000);
                }
                try out.end(io);
                try expect.equal(@as(usize, 0), try from.discardRemaining());
                const back = response.trailers() orelse return error.TrailersMissing;
                try testing.expectEqualStrings("known", back.get("x-sum").?);
            }
            try expectWell(io, client);
        }
    }.ask);
}

test "one way may be silent for longer than a wait may last, while the other is not" {
    const patient: Client.Options = .{ .timeouts = .{ .activity = .fromSeconds(30) } };
    try forEach(.{ .client = patient, .dials = patient }, struct {
        fn ask(_: *Chain, io: Io, client: *Client) anyerror!void {
            // The body, its end sent before the answer or not at all.
            for ([_]bool{ true, false }) |ends| {
                errdefer std.debug.print("the body ends: {}\n", .{ends});
                var out = try begin(io, client, Chain.url ++ "/ticks");
                defer out.deinit(io);
                try write(io, &out, "some");
                if (ends) try out.end(io);
                var response = try out.receive(io);
                defer response.deinit(io);
                try expectBody(io, &response, "tickticktickticktick");
                out.leave(io);
            }
            // The answer.
            var out = try begin(io, client, Chain.url ++ "/count");
            defer out.deinit(io);
            const Writing = struct {
                fn run(within: Io, to: *Outgoing) anyerror!void {
                    for (0..5) |_| {
                        try write(within, to, "tick");
                        try within.sleep(.fromSeconds(20), .awake);
                    }
                    try to.end(within);
                }
            };
            var writing = try io.concurrent(Writing.run, .{ io, &out });
            // Told by the answer that did not come.
            errdefer writing.cancel(io) catch {};
            var response = try out.receive(io);
            defer response.deinit(io);
            try writing.await(io);
            try expectBody(io, &response, "20");
        }
    }.ask);
}

test "a client that goes ends its exchange at the proxy at once, whatever the upstream does" {
    try forEach(.{ .needs_streams = true }, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            const site = Site.of(chain);
            // Its body ended, or is silent.
            for ([_]bool{ true, false }) |ends| {
                errdefer std.debug.print("the body ended: {}\n", .{ends});
                {
                    var out = try begin(io, client, Chain.url ++ "/stuck");
                    defer out.deinit(io);
                    try write(io, &out, "some");
                    // The proxy has begun to pass the body on: one that is whole before that goes one way at a time.
                    try io.sleep(.fromSeconds(1), .awake);
                    if (ends) try out.end(io);
                    try io.sleep(.fromSeconds(1), .awake);
                    try expect.equal(@as(u32, 0), site.failed);
                }
                try expectOver(io, site);
            }
            // Its body stands, as the upstream takes no more of it.
            const bytes = try testing.allocator.alloc(u8, flood);
            defer testing.allocator.free(bytes);
            @memset(bytes, 'b');
            {
                var out = try begin(io, client, Chain.url ++ "/stuck");
                defer out.deinit(io);
                var writing = try io.concurrent(write, .{ io, &out, bytes });
                try io.sleep(.fromSeconds(2), .awake);
                try expect.equal(@as(u32, 0), site.failed);
                try testing.expect(std.meta.isError(writing.cancel(io)));
            }
            try expectOver(io, site);
            try expectWell(io, client);
        }

        fn expectOver(io: Io, site: *Site) !void {
            try io.sleep(.fromSeconds(3), .awake);
            try expect.equal(@as(u32, 1), site.failed);
            site.failed = 0;
        }
    }.ask);
}

test "an upstream that goes in the middle ends both ways, a client that is silent hears of it" {
    try forEach(.{ .dials = .{ .timeouts = .{ .activity = .fromSeconds(10) } } }, struct {
        fn ask(chain: *Chain, io: Io, client: *Client) anyerror!void {
            {
                var out = try begin(io, client, Chain.url ++ "/half");
                defer out.deinit(io);
                try write(io, &out, "some");
                const before = Io.Clock.awake.now(io);
                var response = try out.receive(io);
                defer response.deinit(io);
                try testing.expectEqualStrings("half", try response.reader(io).take(4));
                try expect.failure(error.ReadFailed, response.reader(io).discardRemaining());
                try expectWithin(io, before, 3000);
                out.leave(io);
            }
            try expectWell(io, client);
            // Its whole machine, before its head.
            var out = try begin(io, client, Chain.url ++ "/stuck");
            defer out.deinit(io);
            try write(io, &out, "some");
            try io.sleep(.fromSeconds(1), .awake);
            chain.loseBehind();
            const before = Io.Clock.awake.now(io);
            var response = try out.receive(io);
            defer response.deinit(io);
            try expect.equal(std.http.Status.gateway_timeout, response.status);
            try expectWithin(io, before, 15_000);
            chain.heal();
        }
    }.ask);
}
