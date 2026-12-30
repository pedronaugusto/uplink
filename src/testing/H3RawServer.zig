//! Test-only: a server made by hand on jumpgate's own calls, as `H3Raw.zig` is a
//! client: it answers one connection with the bytes a test gives it.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const shake = @import("../h3/shake.zig");
const tuning = @import("../h3/tuning.zig");
const World = @import("H3World.zig");

const RawServer = @This();

endpoint: jumpgate.Endpoint,
shaking: shake.Server,
connection: jumpgate.Connection,
control: jumpgate.Stream,

/// The first bytes of a control stream whose SETTINGS frame has nothing in it, and
/// of one whose settings take an extended `CONNECT`.
pub const plain = "\x00\x04\x00";
pub const takes_connect = "\x00\x04\x02\x08\x01";

/// A HEADERS frame of `:status: 200` alone.
pub const ok = "\x01\x03\x00\x00\xd9";

/// Take the client that comes to the world's address first, on the server's
/// machine, whose own server does not serve. The control stream begins with
/// `control`.
pub fn open(raw: *RawServer, world: *World, io: Io, control: []const u8) anyerror!void {
    const context = &world.server.context;
    const socket = try world.address.bind(io, .{ .mode = .dgram });
    raw.endpoint = jumpgate.Endpoint.adopt(testing.allocator, io, socket, .{}, .{ .is_serving = true }) catch |err| {
        socket.close(io);
        return err;
    };
    errdefer raw.endpoint.deinit(io);
    const incoming = try raw.endpoint.accept(io);
    errdefer raw.shaking.deinit();
    const offered = try raw.shaking.options(context, io, &context.options.tls.?);
    raw.connection = try incoming.accept(io, .{
        .tls = offered,
        .tuning = tuning.server(&context.options.http2_settings, false),
        .handshake = .{ .timeout = .literal("10s"), .answerer = raw.shaking.answerer.calls() },
    });
    errdefer raw.connection.deinit(io);
    raw.control = try raw.connection.open(io, .{ .direction = .unidirectional });
    errdefer raw.control.deinit(io);
    try raw.control.write(io, control);
}

pub fn deinit(raw: *RawServer, io: Io) void {
    raw.control.deinit(io);
    raw.connection.deinit(io);
    raw.shaking.deinit();
    raw.endpoint.deinit(io);
}

/// Read the next request to its end, and answer it with `parts` and no more.
pub fn answer(raw: *RawServer, io: Io, parts: []const []const u8) anyerror!void {
    const stream = try raw.connection.accept(io, .bidirectional);
    defer stream.deinit(io);
    var some: [256]u8 = undefined;
    while (try stream.read(io, &some) != 0) {}
    for (parts) |part| try stream.write(io, part);
    try stream.finish(io);
}
