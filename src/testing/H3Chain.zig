//! Test-only: a client, a reverse proxy and the server behind it, each a machine of
//! its own on shakedown's simulated network. The proxy is spoken to and speaks in the
//! versions `Setup` says, HTTP/3 among them, always over TLS.

const std = @import("std");
const Io = std.Io;
const cloak = @import("cloak");
const shakedown = @import("shakedown");
const reactor_testing = @import("reactor.testing");
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const h3 = @import("../h3.zig");
const World = @import("H3World.zig");
const testing = std.testing;
const Sim = shakedown.Sim;
const Client = core.client.Client;
const Server = core.server.Server;
const ReverseProxy = core.ReverseProxy;

const Chain = @This();

/// The proxy, as the client asks for it.
pub const url = World.url;
/// The server behind, as the proxy does.
pub const behind_url = "https://behind.test:8443";

pub const Setup = struct {
    seed: u64 = 1,
    /// Between the client and the proxy, and between that and the server behind.
    link: Sim.Net.Link = .{},
    /// What the proxy is asked in, and what it asks in.
    front: wire.Version = .h3,
    behind: wire.Version = .h3,
    /// What the server behind answers with.
    handler: *Server.Handler,
    proxy: ReverseProxy.Options = .{ .upstream = behind_url },
    /// The proxy stands behind a route that takes early requests.
    is_routed: bool = false,
    /// What each sets beside TLS and its versions: the client, the proxy's own
    /// client, and the two servers.
    client: Client.Options = .{},
    dials: Client.Options = .{},
    front_server: Server.Options = .{},
    behind_server: Server.Options = .{},
};

const Place = enum { client, front, behind };

setup: Setup,
sim: *Sim,
nodes: std.EnumArray(Place, *Sim.Node),
seams: std.EnumArray(Place, reactor_testing.Seam),
front_key: World.Held,
behind_key: World.Held,
trust: cloak.Trust.Snapshot,
/// The two servers, while `play`'s body runs.
front: *Server = undefined,
behind: *Server = undefined,
/// Why the upstream last failed a request, which the proxy's 502 does not say.
upstream_failed: ?anyerror = null,

pub const Body = fn (chain: *Chain, io: Io, client: *Client) anyerror!void;

/// Answers for an upstream that failed as the proxy does by itself, and keeps why.
const Why = struct {
    hook: ReverseProxy.Failed = .{ .failedFn = failed },
    kept: *?anyerror,

    fn failed(hook: *const ReverseProxy.Failed, _: Io, _: *const core.server.Request, _: *core.server.Response, failure: ReverseProxy.Failure) anyerror!void {
        const why: *const Why = @alignCast(@fieldParentPtr("hook", hook));
        why.kept.* = failure.err;
    }
};

/// Run `body` on the client's machine, and end all three. Where it fails, what the
/// proxy last heard from its upstream is printed.
pub fn play(setup: Setup, comptime body: Body) !void {
    var chain: Chain = undefined;
    try chain.init(setup);
    defer chain.deinit();
    errdefer if (chain.upstream_failed) |err| std.debug.print("the proxy's last request upstream that failed did with {t}\n", .{err});
    const Whole = struct {
        fn run(c: *Chain) anyerror!void {
            return c.run(body);
        }
    };
    return World.over(chain.sim.run(Whole.run, .{&chain}));
}

fn init(chain: *Chain, setup: Setup) !void {
    chain.* = .{
        .setup = setup,
        .sim = undefined,
        .nodes = .initUndefined(),
        .seams = .initUndefined(),
        .front_key = undefined,
        .behind_key = undefined,
        .trust = undefined,
    };
    try chain.front_key.init("server.test");
    errdefer chain.front_key.deinit();
    try chain.behind_key.init("behind.test");
    errdefer chain.behind_key.deinit();
    chain.trust = try World.trusting(&.{ chain.front_key.leaf, chain.behind_key.leaf });
    errdefer chain.trust.deinit();
    // A handshake's key share needs more than a task's stack has.
    chain.sim = try Sim.init(testing.allocator, .{ .watchdog = null, .seed = setup.seed, .stack_size = .fromRaw(1024 * 1024) });
    errdefer chain.sim.deinit();
    chain.nodes.set(.client, try chain.sim.node("client", .{}));
    chain.nodes.set(.front, try chain.sim.node("front", .{ .addresses = &.{try addressOf(.front)} }));
    chain.nodes.set(.behind, try chain.sim.node("behind", .{ .addresses = &.{try addressOf(.behind)} }));
    for (std.enums.values(Place)) |place| chain.seams.getPtr(place).init(chain.nodes.get(place).io());
    const net = chain.sim.net();
    try net.dns("server.test", chain.nodes.get(.front));
    try net.dns("behind.test", chain.nodes.get(.behind));
    try net.link(chain.nodes.get(.client), chain.nodes.get(.front), setup.link);
    try net.link(chain.nodes.get(.front), chain.nodes.get(.behind), setup.link);
}

fn deinit(chain: *Chain) void {
    chain.sim.deinit();
    chain.trust.deinit();
    chain.behind_key.deinit();
    chain.front_key.deinit();
}

fn addressOf(place: Place) !Io.net.IpAddress {
    return Io.net.IpAddress.parse(switch (place) {
        .client => unreachable, // unreachable: nobody asks for the client, which has whatever address it gets
        .front => "10.9.0.2",
        .behind => "10.9.0.3",
    }, 8443);
}

fn ioOf(chain: *Chain, place: Place) Io {
    return chain.seams.getPtr(place).io();
}

fn run(chain: *Chain, comptime body: Body) anyerror!void {
    const io = chain.ioOf(.behind);
    var behind: Server = .init(testing.allocator, chain.setup.handler, serverOptions(chain.setup.behind_server, &chain.behind_key));
    defer behind.deinit(io);
    chain.behind = &behind;
    const Front = struct {
        fn run(c: *Chain) anyerror!void {
            return c.runFront(body);
        }
    };
    return chain.during(.behind, &behind, chain.setup.behind, Front.run);
}

fn runFront(chain: *Chain, comptime body: Body) anyerror!void {
    const io = chain.ioOf(.front);
    var dials: Client = .init(testing.allocator, chain.clientOptions(chain.setup.dials, chain.setup.behind));
    defer dials.deinit(io);
    const why: Why = .{ .kept = &chain.upstream_failed };
    var options = chain.setup.proxy;
    if (options.failed == null) options.failed = &why.hook;
    var proxy: ReverseProxy = try .init(testing.allocator, &dials, options);
    var router: core.server.Router = .init(testing.allocator);
    defer router.deinit();
    try router.add("/", &proxy.handler);
    try router.takeEarly("/");
    const handler = if (chain.setup.is_routed) router.handler() else &proxy.handler;
    var front: Server = .init(testing.allocator, handler, serverOptions(chain.setup.front_server, &chain.front_key));
    defer front.deinit(io);
    chain.front = &front;
    const Asking = struct {
        fn run(c: *Chain) anyerror!void {
            const own = c.ioOf(.client);
            var client: Client = .init(testing.allocator, c.clientOptions(c.setup.client, c.setup.front));
            defer client.deinit(own);
            return body(c, own, &client);
        }
    };
    return chain.during(.front, &front, chain.setup.front, Asking.run);
}

fn serverOptions(given: Server.Options, key: *const World.Held) Server.Options {
    var options = given;
    options.tls = .{ .credentials = .{ .fixed = &key.credentials } };
    return options;
}

/// `given`, for a client that speaks `version` to all.
fn clientOptions(chain: *const Chain, given: Client.Options, version: wire.Version) Client.Options {
    var options = given;
    options.tls.trust = chain.trust;
    options.http3 = if (version == .h3) .{ .prior_knowledge = &h3.engine } else .off;
    if (version == .http1_1) options.http2 = .off;
    return options;
}

/// Where a server is reached.
const Door = union(enum) {
    tcp: Io.net.Server,
    quic: Io.net.Socket,

    fn open(at: Io.net.IpAddress, version: wire.Version, io: Io) !Door {
        if (version == .h3) return .{ .quic = try at.bind(io, .{ .mode = .dgram }) };
        return .{ .tcp = try at.listen(io, .{ .reuse_address = true }) };
    }

    /// The socket is closed with it for HTTP/3.
    fn serve(door: *Door, server: *Server, io: Io) anyerror!void {
        switch (door.*) {
            .tcp => |*listener| try server.serve(io, listener),
            .quic => |socket| try h3.serve(server, io, socket),
        }
    }

    fn close(door: *Door, io: Io) void {
        switch (door.*) {
            .tcp => |*listener| listener.deinit(io),
            .quic => |socket| socket.close(io),
        }
    }
};

/// Run `next` while `server` serves on its machine.
fn during(chain: *Chain, place: Place, server: *Server, version: wire.Version, comptime next: fn (*Chain) anyerror!void) anyerror!void {
    const io = chain.ioOf(place);
    var door = try Door.open(try addressOf(place), version, io);
    var serving = io.concurrent(Door.serve, .{ &door, server, io }) catch |err| {
        door.close(io);
        return err;
    };
    const came = next(chain);
    server.shutdown(io);
    const served = serving.await(io);
    if (door == .tcp) door.close(io);
    try came;
    try served;
}

/// The client's machine is gone, until `heal`.
pub fn loseClient(chain: *Chain) void {
    chain.sim.net().partition(&.{chain.nodes.get(.client)}, &.{chain.nodes.get(.front)});
}

/// Nothing the client sends arrives until `heal`; what the proxy sends does.
pub fn muteClient(chain: *Chain) void {
    chain.sim.net().partitionOneWay(&.{chain.nodes.get(.client)}, &.{chain.nodes.get(.front)});
}

/// The machine behind the proxy is gone, until `heal`.
pub fn loseBehind(chain: *Chain) void {
    chain.sim.net().partition(&.{chain.nodes.get(.front)}, &.{chain.nodes.get(.behind)});
}

pub fn heal(chain: *Chain) void {
    chain.sim.net().heal();
}
