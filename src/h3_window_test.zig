//! How much of a request's body is on its way before its handler reads it, over HTTP/3.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Request = core.server.Request;
const Response = core.server.Response;

/// A round trip of 100 ms.
const far: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(50) }, .buffer = 4 << 20 };

/// `/late` reads its request after ten seconds, and any other at once.
fn read(io: Io, request: *Request, response: *Response) anyerror!void {
    if (std.mem.eql(u8, request.path, "/late")) try io.sleep(.fromSeconds(10), .awake);
    _ = try request.reader(io).discardRemaining();
    try response.send(io, "read");
}

/// Send `body` to `path`, and return the milliseconds until it is answered.
fn upload(io: Io, client: *Client, path: []const u8, body: []const u8) anyerror!i64 {
    const before = Io.Clock.awake.now(io);
    var url: [64]u8 = undefined;
    var response = try client.send(io, .{
        .method = .post,
        .url = try std.mem.print(&url, "{s}{s}", .{ World.url, path }),
        .body = if (body.len == 0) .none else .{ .bytes = body },
    });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    return before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
}

test "a body of 200 KB takes one round trip on a connection that has carried some before" {
    try World.play(.{ .link = far, .handler = .of(read) }, struct {
        fn ask(_: *World, io: Io, client: *Client) anyerror!void {
            const body = try testing.allocator.alloc(u8, 2 << 20);
            defer testing.allocator.free(body);
            @memset(body, 7);
            _ = try upload(io, client, "/", body);
            const ms = try upload(io, client, "/", body[0..200_000]);
            errdefer std.debug.print("took {d} ms\n", .{ms});
            try testing.expect(ms >= 100 and ms < 150);
        }
    }.ask);
}

test "four bodies nobody reads leave a fifth on their connection at most 16 KiB a round trip, and hold up no request without one" {
    try World.play(.{ .link = far, .handler = .of(read) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const body = try testing.allocator.alloc(u8, 256 << 10);
            defer testing.allocator.free(body);
            @memset(body, 7);
            _ = try upload(io, client, "/", "");
            var late: [4]Io.Future(anyerror!i64) = undefined;
            var begun: usize = 0;
            defer for (late[0..begun]) |*one| {
                _ = one.cancel(io) catch {};
            };
            for (&late) |*one| {
                one.* = try io.concurrent(upload, .{ io, client, "/late", body });
                begun += 1;
            }
            try io.sleep(.fromSeconds(3), .awake);
            const without = try upload(io, client, "/", "");
            const fifth = try upload(io, client, "/", body[0..200_000]);
            errdefer std.debug.print("without a body {d} ms, the fifth {d} ms\n", .{ without, fifth });
            try testing.expect(without >= 100 and without < 150);
            // They have the whole window but what the server read of each with its head, 4
            // KiB at most: twelve round trips and more, for what takes one with the window
            // free, and an end before the four are read.
            try testing.expect(fifth > 1200 and fifth < 6000);
            for (&late) |*one| _ = try one.await(io);
            try expect.equal(@as(u64, 1), world.server.stats(world.server_seam.io()).accepted);
        }
    }.ask);
}
