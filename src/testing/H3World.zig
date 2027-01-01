//! Test-only: a client's machine and a server's on shakedown's simulated
//! network, speaking HTTP/3 to each other. The network loses, repeats and
//! reorders datagrams as `Setup.link` says, and repeats exactly for a seed.
//! With `Setup.web` the origin is a machine of its own that speaks TCP alone,
//! and the one that speaks HTTP/3 is `alt.test`.
//!
//! Beside `Pki.zig` and not over it: that one is a file of the core's, which a
//! test built over the core as a module cannot have twice.

const std = @import("std");
const Io = std.Io;
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const reactor_testing = @import("reactor.testing");
const core = @import("uplink.core");
const h3 = @import("../h3.zig");
const testing = std.testing;
const Sim = shakedown.Sim;
const Client = core.client.Client;
const Server = core.server.Server;

const World = @This();

pub const url = "https://server.test:8443";

/// How a client comes to HTTP/3.
pub const Http3 = @FieldType(Client.Options, "http3");

pub const Setup = struct {
    seed: u64 = 1,
    link: Sim.Net.Link = .{},
    handler: *Server.Handler,
    /// What they set beside TLS and HTTP/3.
    client: Client.Options = .{},
    server: Server.Options = .{},
    /// Where they have their memory from.
    client_gpa: std.mem.Allocator = testing.allocator,
    server_gpa: std.mem.Allocator = testing.allocator,
    /// The keys the server takes a hidden name with.
    ech_keys: []const cloak.tls.ech.Key = &.{},
    /// Whose keys seal its tickets.
    tickets: core.tls.ServerOptions.Tickets = .{ .own = .{} },
    /// Whether the server is there at all.
    serves: bool = true,
    /// The link to the machine that is the origin over TCP, where there is one.
    web: ?Sim.Net.Link = null,
    web_ip: []const u8 = "10.8.0.3",
    http3: Http3 = .{ .prior_knowledge = &h3.engine },
    /// The server that speaks HTTP/3 has a certificate nobody trusts.
    is_stranger: bool = false,
    /// It is an origin of its own as well, `alt.test`.
    is_two: bool = false,
};

setup: Setup,
sim: *Sim,
client_node: *Sim.Node,
server_node: *Sim.Node,
web_node: *Sim.Node,
/// What reactor asks of their sockets, which are not the system's.
client_seam: reactor_testing.Seam,
server_seam: reactor_testing.Seam,
web_seam: reactor_testing.Seam,
address: Io.net.IpAddress,
web_address: Io.net.IpAddress,
own: Held,
stranger: Held,
trust: cloak.Trust.Snapshot,
/// The server, while `play`'s body runs.
server: *Server = undefined,
/// The origin's own over TCP, with `Setup.web`.
web: *Server = undefined,

/// A server's key and its certificate.
pub const Held = struct {
    key: cloak.PrivateKey,
    leaf: []u8,
    identity: cloak.Identity,
    credentials: [1]cloak.tls.Credential,

    pub fn init(held: *Held, name: []const u8) !void {
        return held.initFor(&.{name});
    }

    fn initFor(held: *Held, names: []const []const u8) !void {
        const gpa = testing.allocator;
        held.key = try cloak.PrivateKey.generate(gpa, testing.io, .p256);
        errdefer held.key.deinit();
        held.leaf = try issue(held.key, names);
        errdefer gpa.free(held.leaf);
        held.identity = try cloak.Identity.init(gpa, &.{held.leaf}, held.key, .{});
        held.credentials = .{.{ .identity = held.identity }};
    }

    pub fn deinit(held: *Held) void {
        held.identity.deinit();
        testing.allocator.free(held.leaf);
        held.key.deinit();
    }
};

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
    return over(world.sim.run(Whole.run, .{&world}));
}

/// What a simulation came to, as a test's result.
pub fn over(outcome: Sim.Outcome) !void {
    switch (outcome) {
        .finished => {},
        .failed => |err| return err,
        .deadlock => |reports| {
            for (reports) |report| std.debug.print("waits for ever: {f}", .{report});
            return error.Deadlock;
        },
        else => {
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
        .web_node = undefined,
        .client_seam = undefined,
        .server_seam = undefined,
        .web_seam = undefined,
        .address = try .parse("10.8.0.2", 8443),
        .web_address = try .parse(setup.web_ip, 8443),
        .own = undefined,
        .stranger = undefined,
        .trust = undefined,
    };
    try world.own.initFor(if (setup.is_two) &.{ "server.test", "alt.test" } else &.{"server.test"});
    errdefer world.own.deinit();
    try world.stranger.init("server.test");
    errdefer world.stranger.deinit();
    world.trust = try trusting(&.{world.own.leaf});
    errdefer world.trust.deinit();
    // A handshake's key share needs more than a task's stack has, and a Debug
    // build's decoder 1.5 MiB as it starts.
    world.sim = try Sim.init(gpa, .{ .watchdog = null, .seed = setup.seed, .stack_size = .fromRaw(4 << 20) });
    errdefer world.sim.deinit();
    world.client_node = try world.sim.node("client", .{});
    world.server_node = try world.sim.node("server", .{ .addresses = &.{world.address} });
    world.web_node = try world.sim.node("web", .{ .addresses = &.{world.web_address} });
    world.client_seam.init(world.client_node.io());
    world.server_seam.init(world.server_node.io());
    world.web_seam.init(world.web_node.io());
    const net = world.sim.net();
    try net.dns("server.test", if (setup.web == null) world.server_node else world.web_node);
    try net.dns("alt.test", world.server_node);
    try net.link(world.client_node, world.server_node, setup.link);
    if (setup.web) |link| try net.link(world.client_node, world.web_node, link);
}

fn deinit(world: *World) void {
    world.sim.deinit();
    world.trust.deinit();
    world.stranger.deinit();
    world.own.deinit();
}

fn run(world: *World, comptime body: Body) anyerror!void {
    if (world.setup.web == null) return world.runQuic(body);
    const io = world.web_seam.io();
    var options = world.setup.server;
    options.tls = .{ .credentials = .{ .fixed = &world.own.credentials } };
    var web: Server = .init(testing.allocator, world.setup.handler, options);
    defer web.deinit(io);
    world.web = &web;
    var listener = try world.web_address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var serving = try io.concurrent(Server.serve, .{ &web, io, &listener });
    const asked = world.runQuic(body);
    web.shutdown(io);
    const served = serving.await(io);
    try asked;
    try served;
}

fn runQuic(world: *World, comptime body: Body) anyerror!void {
    const io = world.client_seam.io();
    const server_io = world.server_seam.io();
    var server_options = world.setup.server;
    const held = if (world.setup.is_stranger) &world.stranger else &world.own;
    server_options.tls = .{ .credentials = .{ .fixed = &held.credentials }, .ech_keys = world.setup.ech_keys, .tickets = world.setup.tickets };
    var server: Server = .init(world.setup.server_gpa, world.setup.handler, server_options);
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
    var client: Client = .init(world.setup.client_gpa, world.clientOptions());
    defer client.deinit(io);
    return body(world, io, &client);
}

/// What the body's client was made with, for another like it.
pub fn clientOptions(world: *const World) Client.Options {
    var options = world.setup.client;
    options.tls.trust = world.trust;
    options.http3 = world.setup.http3;
    return options;
}

/// Shut the server down, on its own machine, on a task whose end is the
/// shutdown's.
pub fn stopServer(world: *World) Io.ConcurrentError!Io.Future(void) {
    const io = world.server_seam.io();
    return io.concurrent(Server.shutdown, .{ world.server, io });
}

/// Nothing gets from one machine to the other until `heal`.
pub fn part(world: *World) void {
    world.sim.net().partition(&.{world.client_node}, &.{world.server_node});
}

/// Nothing gets from the client to any other machine, or back, until `heal`.
pub fn partAll(world: *World) void {
    world.sim.net().partition(&.{world.client_node}, &.{ world.server_node, world.web_node });
}

/// Nothing the client sends arrives until `heal`; what the server sends does.
pub fn mute(world: *World) void {
    world.sim.net().partitionOneWay(&.{world.client_node}, &.{world.server_node});
}

/// Nothing the server sends arrives until `heal`; what the client sends does.
pub fn hush(world: *World) void {
    world.sim.net().partitionOneWay(&.{world.server_node}, &.{world.client_node});
}

pub fn heal(world: *World) void {
    world.sim.net().heal();
}

fn issue(key: cloak.PrivateKey, names: []const []const u8) ![]u8 {
    var spki: [cloak.PrivateKey.max_public_key_info]u8 = undefined;
    var every: [2]cloak.certificates.template.AltName = undefined;
    for (names, every[0..names.len]) |name, *one| one.* = .{ .dns = name };
    return cloak.certificates.issue(testing.allocator, testing.io, &.{
        .subject = .{ .attributes = &.{.{ .common_name = names[0] }} },
        .not_before = .fromNanoseconds(@as(i96, 1_735_689_600) * std.time.ns_per_s),
        .not_after = .fromNanoseconds(@as(i96, 2_082_758_400) * std.time.ns_per_s),
        .names = every[0..names.len],
        .key_usage = .{ .digital_signature = true },
        .purposes = &.{.server_auth},
    }, key.publicKeyInfo(&spki), .{ .key = key });
}

/// Trust in the certificates `leaves`, and no others.
pub fn trusting(leaves: []const []const u8) !cloak.Trust.Snapshot {
    var builder: cloak.Trust = .init(testing.allocator);
    defer builder.deinit();
    for (leaves) |leaf| try builder.addDer(leaf, .{});
    return builder.freeze();
}
