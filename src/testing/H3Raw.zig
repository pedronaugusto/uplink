//! Test-only: a client made by hand on jumpgate's own calls, for what the one of
//! this package never does: a request that is left where it is, a connection
//! closed under one, a word beside the requests.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const shake = @import("../h3/shake.zig");
const tuning = @import("../h3/tuning.zig");
const World = @import("H3World.zig");
const Client = core.client.Client;

const Raw = @This();

endpoint: jumpgate.Endpoint,
shaking: shake.Client,
connection: jumpgate.Connection,
control: jumpgate.Stream,

/// Connect to the world's server, with the trust and the windows of `client`.
pub fn open(raw: *Raw, world: *World, io: Io, client: *Client) anyerror!void {
    try raw.openIn(world, io, client, .default);
}

/// `open`, in `versions` of QUIC.
pub fn openIn(raw: *Raw, world: *World, io: Io, client: *Client, versions: jumpgate.wire.VersionOrder) anyerror!void {
    const context = &client.shared.context;
    raw.endpoint = try .bind(testing.allocator, io, &.{ .ip4 = .unspecified(0) }, .{});
    errdefer raw.endpoint.deinit(io);
    errdefer raw.shaking.deinit();
    const offered = try raw.shaking.options(context, io, "server.test", .unpublished);
    raw.connection = try raw.endpoint.connect(io, &world.address, .{
        .tls = offered,
        .versions = versions,
        .tuning = tuning.client(&context.http2, context.http3_datagrams),
        .handshake = .{ .timeout = .literal("10s"), .answerer = raw.shaking.answerer.calls() },
    });
    errdefer raw.connection.deinit(io);
    raw.control = try raw.connection.open(io, .{ .direction = .unidirectional });
    errdefer raw.control.deinit(io);
    // The control stream's type, and a SETTINGS frame with nothing in it, or that
    // datagrams are taken.
    try raw.control.write(io, if (context.http3_datagrams) "\x00\x04\x02\x33\x01" else "\x00\x04\x00");
}

pub fn deinit(raw: *Raw, io: Io) void {
    raw.control.deinit(io);
    raw.connection.deinit(io);
    raw.shaking.deinit();
    raw.endpoint.deinit(io);
}

/// Say `priority` of the answer on `stream`, beside its request
/// (PRIORITY_UPDATE, RFC 9218 §7.2).
pub fn prioritize(raw: *Raw, io: Io, stream: u62, priority: wire.Priority) anyerror!void {
    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try wire.h3.writePriorityUpdate(&w, stream, priority);
    try raw.control.write(io, w.buffered());
}

pub const Asks = struct {
    /// The request's `Priority` field.
    priority: ?[]const u8 = null,
    /// The protocol of an extended `CONNECT`, in place of a GET.
    protocol: ?[]const u8 = null,
    /// Whether the request is whole; otherwise a body is still to come.
    ends: bool = true,
    /// Whether its last field is the entry that `insert` brings.
    refers: bool = false,
};

/// A section of one field, the first entry of the table: the prefix says that one
/// is needed, and that the count goes from there.
pub const late_section = "\x02\x00\x80";

/// What the entry of `late_section` is.
pub const late: std.http.Header = .{ .name = "x-late", .value = "here" };

/// The bytes of an encoder's stream that bring it: the stream's type, a table of
/// 220 bytes, and the entry.
pub const late_entry = "\x02\x3f\xbd\x01\x46x-late\x04here";

/// Open the encoder's stream and insert the entry a section of `late_section` waits
/// for. The stream is kept as long as the connection, which ends with it.
pub fn insert(raw: *Raw, io: Io) anyerror!jumpgate.Stream {
    const encoder = try raw.connection.open(io, .{ .direction = .unidirectional });
    errdefer encoder.deinit(io);
    try encoder.write(io, late_entry);
    return encoder;
}

/// Ask for `/` on the next stream.
pub fn ask(raw: *Raw, io: Io, asks: Asks) anyerror!jumpgate.Stream {
    var buffer: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    // The prefix of a section that takes nothing from the table, or its first
    // entry; CONNECT or GET, https, the authority, and the path `/`.
    try w.writeAll(if (asks.refers) late_section[0..2] else "\x00\x00");
    try w.writeByte(if (asks.protocol == null) 0xd1 else 0xcf);
    try w.writeAll("\xd7\x50\x10server.test:8443\xc1");
    if (asks.protocol) |value| {
        try w.writeAll("\x27\x02:protocol");
        try w.writeByte(@intCast(value.len));
        try w.writeAll(value);
    }
    if (asks.priority) |value| {
        try w.writeAll("\x27\x01priority");
        try w.writeByte(@intCast(value.len));
        try w.writeAll(value);
    }
    if (asks.refers) try w.writeAll(late_section[2..]);
    const stream = try raw.connection.open(io, .{});
    errdefer stream.deinit(io);
    // A HEADERS frame, whose length is one byte below 64.
    try stream.write(io, &.{ 0x01, @intCast(w.end) });
    try stream.write(io, w.buffered());
    if (asks.ends) try stream.finish(io);
    return stream;
}
