//! Test-only: a client's machine and a server's on shakedown's simulated
//! network, speaking HTTP/3 to each other. The network loses, repeats and
//! reorders datagrams as `Setup.link` says, and repeats exactly for a seed.
//!
//! Beside `Pki.zig` and not over it: that one is a file of the core's, which a
//! test built over the core as a module cannot have twice.

const std = @import("std");
const Io = std.Io;
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const core = @import("uplink.core");
const h3 = @import("../h3.zig");
const testing = std.testing;
const Sim = shakedown.Sim;
const Client = core.client.Client;
const Server = core.server.Server;

const World = @This();

pub const url = "https://server.test:8443";

pub const Setup = struct {
    seed: u64 = 1,
    link: Sim.Net.Link = .{},
    handler: *Server.Handler,
    /// What they set beside TLS and HTTP/3.
    client: Client.Options = .{},
    server: Server.Options = .{},
    /// The keys the server takes a hidden name with.
    ech_keys: []const cloak.tls.ech.Key = &.{},
    /// Whether the server is there at all.
    serves: bool = true,
};

setup: Setup,
sim: *Sim,
client_node: *Sim.Node,
server_node: *Sim.Node,
address: Io.net.IpAddress,
key: cloak.PrivateKey,
leaf: []u8,
identity: cloak.Identity,
credentials: [1]cloak.tls.Credential,
trust: cloak.Trust.Snapshot,
/// The server, while `play`'s body runs.
server: *Server = undefined,

pub const Body = fn (world: *World, io: Io, client: *Client) anyerror!void;

/// Run `body` on the client's machine against the server, and end both.
pub fn play(setup: Setup, comptime body: Body) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    const Whole = struct {
        fn run(w: *World) anyerror!void {
            return w.run(body);
        }
    };
    switch (world.sim.run(Whole.run, .{&world})) {
        .finished => {},
        .failed => |err| return err,
        .deadlock => |reports| {
            for (reports) |report| std.debug.print("waits for ever: {f}", .{report});
            return error.Deadlock;
        },
        else => |outcome| {
            std.debug.print("{t}\n", .{outcome});
            return error.SimulationStopped;
        },
    }
}

fn init(world: *World, setup: Setup) !void {
    const gpa = testing.allocator;
    world.* = .{
        .setup = setup,
        .sim = undefined,
        .client_node = undefined,
        .server_node = undefined,
        .address = try .parse("10.8.0.2", 8443),
        .key = try cloak.PrivateKey.generate(gpa, testing.io, .p256),
        .leaf = undefined,
        .identity = undefined,
        .credentials = undefined,
        .trust = undefined,
    };
    errdefer world.key.deinit();
    world.leaf = try issue(world.key);
    errdefer gpa.free(world.leaf);
    world.identity = try cloak.Identity.init(gpa, &.{world.leaf}, world.key, .{});
    errdefer world.identity.deinit();
    world.credentials = .{.{ .identity = world.identity }};
    world.trust = try trusting(world.leaf);
    errdefer world.trust.deinit();
    // A handshake's key share needs more than a task's stack has.
    world.sim = try Sim.init(gpa, .{ .watchdog = null, .seed = setup.seed, .stack_size = .fromRaw(1024 * 1024) });
    errdefer world.sim.deinit();
    world.client_node = try world.sim.node("client", .{});
    world.server_node = try world.sim.node("server", .{ .addresses = &.{world.address} });
    try world.sim.net().dns("server.test", world.server_node);
    try world.sim.net().link(world.client_node, world.server_node, setup.link);
}

fn deinit(world: *World) void {
    world.sim.deinit();
    world.trust.deinit();
    world.identity.deinit();
    testing.allocator.free(world.leaf);
    world.key.deinit();
}

fn run(world: *World, comptime body: Body) anyerror!void {
    const io = world.client_node.io();
    const server_io = world.server_node.io();
    var server_options = world.setup.server;
    server_options.tls = .{ .credentials = .{ .fixed = &world.credentials }, .ech_keys = world.setup.ech_keys };
    var server: Server = .init(testing.allocator, world.setup.handler, server_options);
    defer server.deinit(server_io);
    world.server = &server;
    if (!world.setup.serves) return ask(io, world, body);
    const socket = try world.address.bind(server_io, .{ .mode = .dgram });
    var serving = server_io.concurrent(h3.serve, .{ &server, server_io, socket }) catch |err| {
        socket.close(server_io);
        return err;
    };
    const asked = ask(io, world, body);
    server.shutdown(server_io);
    const served = serving.await(server_io);
    try asked;
    try served;
}

fn ask(io: Io, world: *World, comptime body: Body) anyerror!void {
    var client: Client = .init(testing.allocator, world.clientOptions());
    defer client.deinit(io);
    return body(world, io, &client);
}

/// What the body's client was made with, for another like it.
pub fn clientOptions(world: *const World) Client.Options {
    var options = world.setup.client;
    options.tls.trust = world.trust;
    options.http3 = .{ .prior_knowledge = &h3.engine };
    return options;
}

/// Shut the server down, on its own machine, on a task whose end is the
/// shutdown's.
pub fn stopServer(world: *World) Io.ConcurrentError!Io.Future(void) {
    const io = world.server_node.io();
    return io.concurrent(Server.shutdown, .{ world.server, io });
}

/// Nothing gets from one machine to the other until `heal`.
pub fn part(world: *World) void {
    world.sim.net().partition(&.{world.client_node}, &.{world.server_node});
}

/// Nothing the client sends arrives until `heal`; what the server sends does.
pub fn mute(world: *World) void {
    world.sim.net().partitionOneWay(&.{world.client_node}, &.{world.server_node});
}

pub fn heal(world: *World) void {
    world.sim.net().heal();
}

fn issue(key: cloak.PrivateKey) ![]u8 {
    var spki: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
    return cloak.certificates.issue(testing.allocator, testing.io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = "server.test" }} },
        .not_before = .fromNanoseconds(@as(i96, 1_735_689_600) * std.time.ns_per_s),
        .not_after = .fromNanoseconds(@as(i96, 2_082_758_400) * std.time.ns_per_s),
        .names = &.{.{ .dns = "server.test" }},
        .key_usage = .{ .digital_signature = true },
        .purposes = &.{.server_auth},
    }, key.publicKeyInfo(&spki), .{ .key = key });
}

fn trusting(leaf: []const u8) !cloak.Trust.Snapshot {
    var builder: cloak.Trust = .init(testing.allocator);
    defer builder.deinit();
    try builder.addDer(leaf, .{});
    return builder.freeze();
}
