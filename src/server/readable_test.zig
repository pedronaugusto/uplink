//! Waits for something to read on what an exchange was switched to, at both
//! ends of it: a connection after HTTP/1.1's 101, and an HTTP/2 stream after
//! an extended CONNECT.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Timed = @import("../net/Timed.zig");
const Client = @import("../client/Client.zig");
const Server = @import("Server.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");

/// How long the two waits that find nothing last.
const brief: Io.Duration = .fromMilliseconds(5);
/// How long each end is quiet before the byte the other waits for.
const quiet: Io.Duration = .fromMilliseconds(100);

/// What waits for `brief`, to a deadline `brief` from now, and with no end
/// found, in that order, and how long the first two took.
const Found = struct {
    span: Timed.Readiness,
    deadline: Timed.Readiness,
    endless: Timed.Readiness,
    took: Io.Duration,

    /// The waits of `end`, either end of a switched exchange.
    fn by(end: anytype, io: Io) !Found {
        const started = Io.Clock.awake.now(io);
        const span = try end.awaitReadable(io, .{ .duration = .{ .raw = brief, .clock = .awake } });
        const until = Io.Clock.awake.now(io).addDuration(brief);
        const deadline = try end.awaitReadable(io, .{ .deadline = .{ .raw = until, .clock = .awake } });
        const took = started.durationTo(Io.Clock.awake.now(io));
        return .{ .span = span, .deadline = deadline, .endless = try end.awaitReadable(io, .none), .took = took };
    }

    /// Nothing came within the waits that end, each of them waited out, and
    /// the one with no end was there when something did.
    fn check(found: Found) !void {
        try expect.equal(Timed.Readiness.timed_out, found.span);
        try expect.equal(Timed.Readiness.timed_out, found.deadline);
        try expect.equal(Timed.Readiness.ready, found.endless);
        try testing.expect(found.took.nanoseconds >= 2 * brief.nanoseconds);
        try testing.expect(found.took.nanoseconds < quiet.nanoseconds);
    }
};

/// What the server's end found, once its handler has read a byte.
var at_server: ?Found = null;
/// Whether, once it has read the first of two bytes that came together, the
/// second was there for it at once.
var second_at_server: ?Timed.Readiness = null;

/// Take the exchange over, wait for its first bytes, and send them back
/// after a time of quiet.
fn echoLate(io: Io, request: *Request, response: *Response) anyerror!void {
    if (request.version != .h2) {
        response.status = .switching_protocols;
        try response.header("Connection", "Upgrade");
        try response.header("Upgrade", "echo");
    }
    const taken = try response.hijack(io);
    at_server = try Found.by(taken, io);
    const first = try taken.reader.takeByte();
    second_at_server = try taken.awaitReadable(io, .{ .duration = .{ .raw = brief, .clock = .awake } });
    const second = try taken.reader.takeByte();
    try io.sleep(quiet, .awake);
    try taken.writer.writeAll(&.{ first, second });
    try taken.flush();
}

test "a wait for something to read ends after a span, at a deadline, or with none when something comes, what its reader holds included" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("HTTP/2: {}\n", .{http2});
                at_server = null;
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
                defer listener.deinit(io);
                var server: Server = .init(gpa, .of(echoLate), .{ .h2c = .alongside_http1 });
                defer server.deinit(io);
                var task = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
                defer {
                    server.shutdown(io);
                    // serve ends with the shutdown; its result is not what the test checks
                    task.await(io) catch {};
                }
                var client: Client = .init(gpa, .{ .http2 = if (http2) .prior_knowledge else .off });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const upgrade = [_]std.http.Header{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "echo" } };
                var response = try client.send(io, .{
                    .method = if (http2) .connect else .get,
                    .url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()}),
                    .headers = if (http2) &.{} else &upgrade,
                    .protocol = if (http2) "echo" else null,
                });
                defer response.deinit(io);
                var upgraded = try response.upgrade(io);
                defer upgraded.close(io);
                try expect.equal(http2, upgraded.carrier == .stream);
                // The server's waits that end do so before the byte goes.
                try io.sleep(quiet, .awake);
                try upgraded.writer(io).writeAll("xy");
                try upgraded.flush(io);
                const at_client = try Found.by(&upgraded, io);
                try expect.equal(@as(u8, 'x'), try upgraded.reader(io).takeByte());
                // The other came with it, and is in the reader's buffer.
                try expect.equal(Timed.Readiness.ready, try upgraded.awaitReadable(io, .{ .duration = .{ .raw = brief, .clock = .awake } }));
                try expect.equal(Timed.Readiness.ready, second_at_server.?);
                try expect.equal(@as(u8, 'y'), try upgraded.reader(io).takeByte());
                try at_client.check();
                try at_server.?.check();
            }
        }
    }.inSim, .{});
}
