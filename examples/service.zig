//! A handler tried without a socket, behind one that says whose pages may read
//! its answers; then served, and called by a client set up for that service.

const std = @import("std");
const Io = std.Io;
const uplink = @import("uplink");

/// Answers how many bytes came, and leaves a cookie.
fn count(io: Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
    const n = try request.reader(io).discardRemaining();
    try response.setCookie(.{ .name = "seen", .value = "1" });
    var buffer: [32]u8 = undefined;
    try response.send(io, try std.mem.print(&buffer, "{d} bytes", .{n}));
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    // --- README:trial ---
    // A handler around another: which other origins' pages may read its answers.
    var cors: uplink.server.Cors = try .init(.of(count), .{ .origins = .{ .list = &.{"https://app.example"} } });

    // What it answers, by the server's own code and without a socket.
    var trial: uplink.server.Trial = try .run(gpa, io, &cors.handling, .{
        .method = .post,
        .headers = &.{.{ .name = "Origin", .value = "https://app.example" }},
        .body = "hello",
    });
    defer trial.deinit();
    std.debug.assert(std.mem.eql(u8, trial.body, "5 bytes"));
    std.debug.assert(std.mem.eql(u8, trial.headers.get("access-control-allow-origin").?, "https://app.example"));
    // --- README:trial ---

    var server: uplink.Server = .init(gpa, &cors.handling, .{});
    defer server.deinit(io);
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    var serving = try io.concurrent(uplink.Server.serve, .{ &server, io, &listener });
    defer serving.await(io) catch |err| std.log.err("serve: {t}", .{err});
    defer server.shutdown(io);
    var origin_buffer: [64]u8 = undefined;
    const origin = try std.mem.print(&origin_buffer, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    const file = try Io.Dir.cwd().openFile(io, "README.md", .{});
    defer file.close(io);

    // --- README:service ---
    // A client for one service: `origin` is where it is, `https://api.example`.
    var hsts: uplink.Hsts = .init(gpa, .{});
    defer hsts.deinit(io);
    var client: uplink.Client = .init(gpa, .{
        // Sent there from the first request on, and nowhere else.
        .auth = .{ .origin = origin, .auth = .{ .bearer = "a-token" } },
        .headers = &.{.{ .name = "Accept", .value = "text/plain" }},
        // A host that asks for TLS alone is reached so from then on.
        .hsts = &hsts,
        // A server gone without a word is asked, not waited for.
        .http2_settings = .{ .ping = .{ .after = .fromSeconds(20), .timeout = .fromSeconds(5) } },
    });
    defer client.deinit(io);

    // A body that is read from its start again when it has to go again.
    var buffer: [4096]u8 = undefined;
    var body: uplink.FileBody = try .init(io, file, &buffer);
    var response = try client.send(io, .{ .method = .put, .url = origin, .body = .{ .source = &body.source } });
    defer response.deinit(io);
    std.debug.assert(response.status == .ok);
    // --- README:service ---
}
