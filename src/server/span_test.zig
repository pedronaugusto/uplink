//! The longest span there is, in every option of a server and its client
//! that takes one: no wait's deadline overflows the clock it is on.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Pki = @import("../testing/Pki.zig");
const Client = @import("../client/Client.zig");
const Server = @import("Server.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");

/// A wait without end, written as a span.
const forever: Io.Timeout = .{ .duration = .{ .raw = .max, .clock = .awake } };

/// Echoes a body, having waited beside it for the client to leave.
fn echo(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.collect(testing.allocator, io, .limited(1 << 10));
    defer testing.allocator.free(body);
    var leaving = try io.concurrent(Request.gone, .{ request, io, forever });
    // A handler that fails ends the wait too; what it found is not asked.
    defer _ = leaving.cancel(io) catch false;
    // The wait is under way before it is canceled.
    try io.sleep(.fromMilliseconds(1), .awake);
    try expect.failure(error.Canceled, leaving.cancel(io));
    try response.send(io, body);
}

test "a server with Duration.max for each timeout serves" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var pki: Pki = undefined;
            try pki.init();
            defer pki.deinit();
            for ([_]bool{ false, true }) |secure| for ([_]bool{ false, true }) |http2| {
                errdefer std.debug.print("TLS: {}, HTTP/2: {}\n", .{ secure, http2 });
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
                defer listener.deinit(io);
                var server: Server = .init(gpa, .of(echo), .{
                    .timeouts = .{ .head = .max, .idle = .max, .activity = .max, .handshake = .max, .shutdown = .max, .linger = .max },
                    .drain = .{ .time = .max },
                    .tls = if (secure) .{ .credentials = .{ .fixed = &pki.credentials } } else null,
                    .http2 = http2,
                    .h2c = if (http2 and !secure) .only else .off,
                });
                defer server.deinit(io);
                var task = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
                defer {
                    server.shutdown(io);
                    // serve ends with the shutdown; its result is not what the test checks
                    task.await(io) catch {};
                }
                var client: Client = .init(gpa, .{
                    .timeouts = .{ .connect = .max, .handshake = .max, .activity = .max, .low_speed = .{ .bytes_per_second = 1, .window = .max } },
                    .pool = .{ .idle_timeout = .max, .drain = .{ .time = .max } },
                    .dial = .{ .attempt_delay = .max },
                    .dns_cache = .{ .ttl = .max },
                    .expect_continue_timeout = .max,
                    .tls = .{ .trust = pki.trust },
                    .http2 = if (http2) .prior_knowledge else .off,
                });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}/", .{ if (secure) "https" else "http", listener.socket.address.getPort() });
                for ([_]bool{ true, false }) |expect_continue| {
                    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "any span" }, .expect_continue = expect_continue, .timeout = forever });
                    defer response.deinit(io);
                    try expect.equal(std.http.Status.ok, response.status);
                    const body = try response.collect(gpa, io, .limited(1 << 10));
                    defer gpa.free(body);
                    try testing.expectEqualStrings("any span", body);
                }
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
            };
        }
    }.inSim, .{});
}
