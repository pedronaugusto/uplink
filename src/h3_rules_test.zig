//! What RFC 9114 asks of an end that only a whole connection shows, on shakedown's
//! simulated network. docs/http3.md says which test holds each rule.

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
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;

const greeting = "hello";
/// A round trip is 20 milliseconds.
const steady: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(10) } };
const moment: Io.Duration = .fromMilliseconds(200);

/// Greets a second after it was asked, and counts the requests.
const Slow = struct {
    handler: Server.Handler = .{ .handleFn = answer },
    asked: u32 = 0,

    fn of(world: *const World) *Slow {
        return @alignCast(@fieldParentPtr("handler", world.setup.handler));
    }

    fn answer(handler: *Server.Handler, io: Io, _: *Request, response: *Response) anyerror!void {
        const at: *Slow = @alignCast(@fieldParentPtr("handler", handler));
        at.asked += 1;
        try io.sleep(.fromSeconds(1), .awake);
        try response.send(io, greeting);
    }
};

test "a request that comes once a server takes no more is rejected, and the one before it answered" {
    var slow: Slow = .{};
    try World.play(.{ .link = steady, .handler = &slow.handler }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            const first = try raw.ask(io, .{});
            defer first.deinit(io);
            try io.sleep(moment, .awake);
            var stopping = try world.stopServer();
            defer stopping.await(world.server_node.io());
            // The client is told in two steps, two round trips apart.
            try io.sleep(moment, .awake);
            const second = try raw.ask(io, .{});
            defer second.deinit(io);
            try io.sleep(moment, .awake);
            const rejected = @backingInt(wire.h3.ErrorCode.request_rejected);
            try expect.equal(jumpgate.Stream.Fate.Receiving{ .reset = rejected }, second.fate(io).receiving);
            var bytes: [64]u8 = undefined;
            try testing.expect(try first.read(io, &bytes) != 0);
            try expect.equal(@as(u32, 1), Slow.of(world).asked);
        }
    }.ask);
}

/// Greets, and leaves the request's body unread.
fn hello(io: Io, _: *Request, response: *Response) anyerror!void {
    try response.send(io, greeting);
}

test "an answer that is whole is the request's, though the server wanted no more of the body" {
    try World.play(.{ .link = steady, .handler = .of(hello) }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            // More than the server's window takes.
            const body = try testing.allocator.alloc(u8, 3 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var response = try client.send(io, .{ .method = .post, .url = World.url ++ "/", .body = .{ .bytes = body } });
            defer response.deinit(io);
            try expect.equal(std.http.Status.ok, response.status);
            try io.sleep(moment, .awake);
            const got = try response.collect(testing.allocator, io, .limited(64));
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(greeting, got);
        }
    }.ask);
}

test "a client that wants no more of a server's own streams ends the connection" {
    try World.play(.{ .link = steady, .handler = .of(hello) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            var theirs: [3]jumpgate.Stream = undefined;
            var count: usize = 0;
            defer for (theirs[0..count]) |stream| stream.deinit(io);
            for (&theirs) |*stream| {
                stream.* = try raw.connection.accept(io, .unidirectional);
                count += 1;
                try stream.stop(io, 0);
            }
            // The server says that this one's section was given up, and finds out.
            const request = try raw.ask(io, .{ .refers = true, .ends = false });
            defer request.deinit(io);
            try io.sleep(moment, .awake);
            try request.stop(io, @backingInt(wire.h3.ErrorCode.request_cancelled));
            try raw.connection.closed(io);
            const ending = raw.connection.ending(io) orelse return error.StillOpen;
            try testing.expect(ending == .peer and ending.peer == .application);
            try expect.equal(@as(u62, @backingInt(wire.h3.ErrorCode.closed_critical_stream)), ending.peer.application);
        }
    }.ask);
}
