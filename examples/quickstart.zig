//! A server with one route, and a client that asks it.
// --- README:quickstart ---
const std = @import("std");
const uplink = @import("uplink");

fn hello(_: void, io: std.Io, request: *uplink.server.Request, response: *uplink.server.Response) anyerror!void {
    const w = try response.writer(io);
    try w.print("hello {s}\n", .{request.param("name").?});
    try response.end(io);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var router: uplink.server.Router = .init(init.gpa);
    defer router.deinit();
    try router.addFor("GET /hello/{name}", {}, hello);
    var server: uplink.Server = .init(init.gpa, router.handler(), .{});
    defer server.deinit(io);
    var listener = try (try std.Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{});
    defer listener.deinit(io);
    var serving = try io.concurrent(uplink.Server.serve, .{ &server, io, &listener });
    defer serving.await(io) catch |err| std.log.err("serve: {t}", .{err});
    defer server.shutdown(io);

    var client: uplink.Client = .init(init.gpa, .{});
    defer client.deinit(io);
    var buffer: [64]u8 = undefined;
    const url = try std.mem.print(&buffer, "http://127.0.0.1:{d}/hello/zig", .{listener.socket.address.getPort()});
    var response = try client.send(io, .{ .url = url });
    defer response.deinit(io);
    const body = try response.collect(init.gpa, io, .limited(1024));
    defer init.gpa.free(body);
    try std.Io.File.stdout().writeStreamingAll(io, body);
}
// --- README:quickstart ---
