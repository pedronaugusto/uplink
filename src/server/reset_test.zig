//! How a body ends that only the connection's end marks, on the system's
//! sockets: a simulated network's have no reset to give.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const cloak = @import("cloak");
const expect = @import("shakedown").expect;
const repeat = @import("shakedown").corpus.repeat;
const test_io = @import("../testing/io.zig");
const Pki = @import("../testing/Pki.zig");
const tls = @import("../tls.zig");
const Server = @import("Server.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");

/// What the handler writes before it returns.
const sent = 20 << 10;

/// Writes a body of no declared length, then fails for `/cut`.
fn untilClose(io: Io, request: *Request, response: *Response) anyerror!void {
    const w = try response.writer(io);
    try w.splatByteAll('x', sent);
    if (std.mem.eql(u8, request.path, "/cut")) return error.Broken;
}

/// The answer to an HTTP/1.0 request for `path`, read until the connection
/// ends, with TLS when there is `trust` in the server; `cause` is why the
/// socket's read failed, null when it did not.
fn ask(port: u16, trust: ?cloak.Trust.Snapshot, path: []const u8, cause: *?Io.net.Stream.Reader.Error) ![]u8 {
    const gpa = testing.allocator;
    const io = test_io.io();
    const stream = try (try Io.net.IpAddress.parse("127.0.0.1", port)).connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var buffers: [4][tls.record_buffer_len]u8 = undefined;
    var in = stream.reader(io, &buffers[0]);
    defer cause.* = in.err;
    var out = stream.writer(io, &buffers[1]);
    const snapshot = trust orelse {
        try out.interface.print("GET {s} HTTP/1.0\r\n\r\n", .{path});
        try out.interface.flush();
        return in.interface.allocRemaining(gpa, .limited(1 << 20));
    };
    var session: cloak.tls.Session = undefined;
    try session.open(gpa, io, .fromStream(&in), .fromStream(&out), &buffers[2], &buffers[3], .{
        .identity = tls.reference("127.0.0.1"),
        .trust = .{ .snapshot = snapshot },
    });
    defer session.deinit();
    try session.writer().print("GET {s} HTTP/1.0\r\n\r\n", .{path});
    try session.writer().flush();
    try out.interface.flush();
    return session.reader().allocRemaining(gpa, .limited(1 << 20));
}

test "a handler failing after 20 KB over HTTP/1.0 is a reset to its client" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    for ([_]bool{ false, true }) |secure| {
        errdefer std.debug.print("TLS: {}\n", .{secure});
        var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer listener.deinit(io);
        var server: Server = .init(gpa, .of(untilClose), .{
            .http2 = false,
            .tls = if (secure) .{ .credentials = .{ .fixed = &pki.credentials } } else null,
        });
        defer server.deinit(io);
        var task = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
        defer {
            server.shutdown(io);
            // serve ends with the shutdown; its result is not what the test checks
            task.await(io) catch {};
        }
        const port = listener.socket.address.getPort();
        const trust = if (secure) pki.trust else null;
        var cause: ?Io.net.Stream.Reader.Error = null;

        // A whole body ends as the connection does, cleanly.
        const whole = try ask(port, trust, "/", &cause);
        defer gpa.free(whole);
        try testing.expect(std.mem.endsWith(u8, whole, "\r\n\r\n" ++ repeat("x", sent)));
        try expect.equal(null, cause);

        // A cut one never does: the client's socket reads the reset.
        try expect.failure(error.ReadFailed, ask(port, trust, "/cut", &cause));
        try expect.equal(@as(?Io.net.Stream.Reader.Error, error.ConnectionResetByPeer), cause);
    }
}
