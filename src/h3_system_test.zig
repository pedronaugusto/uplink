//! HTTP/3 on the system's own sockets, over the loopback interface, and what
//! both ends ask of those: a simulated socket is asked nothing.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const expect = @import("shakedown").expect;
const core = @import("uplink.core");
const h3 = @import("h3.zig");
const Sockets = @import("h3/Sockets.zig");
const h3_server = @import("h3/server.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Server = core.server.Server;
const Request = core.server.Request;
const Response = core.server.Response;
const Resolver = core.net.Resolver;
const IpAddress = Io.net.IpAddress;
const Abilities = jumpgate.Endpoint.Abilities;

/// Sends the request's body back once it has all of it: a client sends no more of a
/// body that is answered.
fn giveBack(io: Io, request: *Request, response: *Response) anyerror!void {
    const body = try request.reader(io).allocRemaining(testing.allocator, .limited(large + 1));
    defer testing.allocator.free(body);
    try response.send(io, body);
}

/// More than either end's window, and packets enough for their size to be found.
const large = 3 << 20;

/// What an endpoint that is told to ask gets of this system.
fn whatTheSystemHas(io: Io, address: *const IpAddress) !Abilities {
    const endpoint: jumpgate.Endpoint = try .bind(testing.allocator, io, address, .{ .is_full_speed = true });
    defer endpoint.deinit(io);
    return endpoint.abilities();
}

/// What an endpoint's socket does, and whether the system was asked. What is asked for a
/// simulated handle is most often refused, or done to another file, and neither shows.
const Asked = struct {
    abilities: Abilities,
    is_asked: bool,

    fn of(endpoint: jumpgate.Endpoint) Asked {
        return .{ .abilities = endpoint.abilities(), .is_asked = endpoint.hub.is_full_speed };
    }
};

/// The socket of a client's connections to `peer`.
fn clients(io: Io, client: *Client, peer: *const IpAddress) !Asked {
    const kept = &client.shared.engine_kept;
    const socket = try Sockets.acquire(kept, &client.shared.context, io, peer);
    defer Sockets.release(kept, io, socket, .sound);
    return .of(socket.endpoint);
}

/// A socket that was bound to `address`, once a server has it.
fn servers(io: Io, server: *const Server, address: *const IpAddress) !Asked {
    const endpoint = try h3_server.adopt(&server.context, io, try address.bind(io, .{ .mode = .dgram }));
    defer endpoint.deinit(io);
    return .of(endpoint);
}

test "both ends have of the system's sockets all that they do, by IPv4 and IPv6" {
    const io = testing.io;
    for ([_][]const u8{ "127.0.0.1", "::1" }) |text| {
        errdefer std.debug.print("at {s}\n", .{text});
        const address: IpAddress = try .parse(text, 0);
        const has: Asked = .{ .abilities = try whatTheSystemHas(io, &address), .is_asked = true };
        try testing.expect(has.abilities.is_unfragmented);
        var client: Client = .init(testing.allocator, .{ .http3 = .{ .prior_knowledge = &h3.engine } });
        defer client.deinit(io);
        try expect.equal(has, try clients(io, &client, &address));
        var server: Server = .init(testing.allocator, .of(giveBack), .{});
        defer server.deinit(io);
        try expect.equal(has, try servers(io, &server, &address));
    }
}

test "a simulated socket is asked nothing" {
    try World.play(.{ .handler = .of(giveBack) }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const nothing: Asked = .{ .abilities = .{}, .is_asked = false };
            try expect.equal(nothing, try clients(io, client, &world.address));
            var elsewhere = world.address;
            elsewhere.setPort(8444);
            try expect.equal(nothing, try servers(world.server_seam.io(), world.server, &elsewhere));
        }
    }.ask);
}

test "a body is whole both ways over the system's own sockets" {
    const gpa = testing.allocator;
    const io = testing.io;
    var held: World.Held = undefined;
    try held.init("server.test");
    defer held.deinit();
    const trust = try World.trusting(&.{held.leaf});
    defer trust.deinit();
    var server: Server = .init(gpa, .of(giveBack), .{ .tls = .{ .credentials = .{ .fixed = &held.credentials } } });
    defer server.deinit(io);
    const any: IpAddress = try .parse("127.0.0.1", 0);
    const socket = try any.bind(io, .{ .mode = .dgram });
    const address = socket.address;
    var serving = io.concurrent(h3.serve, .{ &server, io, socket }) catch |err| {
        socket.close(io);
        return err;
    };
    const asked = expectBack(io, &address, trust);
    server.shutdown(io);
    const served = serving.await(io);
    try asked;
    try served;
}

fn expectBack(io: Io, address: *const IpAddress, trust: @FieldType(World, "trust")) !void {
    const gpa = testing.allocator;
    var named: Resolver.Static = .init(&.{.{ .host = "server.test", .addresses = &.{address.*} }}, .system);
    var client: Client = .init(gpa, .{
        .tls = .{ .trust = trust },
        .http3 = .{ .prior_knowledge = &h3.engine },
        .resolver = named.resolver(),
    });
    defer client.deinit(io);
    const sent = try gpa.alloc(u8, large);
    defer gpa.free(sent);
    var random: std.Random.DefaultPrng = .init(1);
    random.random().bytes(sent);
    var url_buffer: [64]u8 = undefined;
    const url = try std.mem.print(&url_buffer, "https://server.test:{d}/", .{address.getPort()});
    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = sent } });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    try testing.expect(response.version == .h3);
    const got = try response.collect(gpa, io, .limited(sent.len + 1));
    defer gpa.free(got);
    try testing.expect(std.mem.eql(u8, sent, got));
}
