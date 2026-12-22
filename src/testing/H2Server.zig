//! Test-only: an HTTP/2 server on 127.0.0.1 that a test scripts event by
//! event. Every connection runs as a task of its own, which keeps the
//! protocol's state and hands each event to the test's function with the
//! connection to answer on.

const std = @import("std");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;

const H2Server = @This();

io: Io,
gpa: Allocator,
listener: Io.net.Server,
port: u16,
script: Script,
task: Io.Future(void) = undefined,
group: Io.Group = .init,
/// Connections accepted.
accepted: sync.Counter = .init(.fromRaw(0)),

/// What the server does.
pub const Script = struct {
    /// What to do with an event; false ends the connection once what was
    /// written is sent.
    on: *const fn (c: *Conn, event: h2.Connection.Event) anyerror!bool,
};

/// One connection, for the script to answer on.
pub const Conn = struct {
    /// Its place among those the server accepted, from 0.
    number: u64,
    proto: h2.Connection,
    /// Where `proto` writes; flushed after each event.
    w: *Io.Writer,
    /// The script's own: body bytes that came, as it counts them.
    came: usize = 0,
    /// A response went whole.
    answered: bool = false,

    streams: [8]h2.Connection.Stream = @splat(.{}),
    block: [4096]u8 = undefined,
    field_bytes: [4096]u8 = undefined,
    fields: [32]hpack.Field = undefined,
    db: [hpack.Table.bytesFor(4096)]u8 = undefined,
    de: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,
    eb: [hpack.Table.bytesFor(4096)]u8 = undefined,
    ee: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,

    fn memory(c: *Conn) h2.Connection.Memory {
        return .{ .streams = &c.streams, .block = &c.block, .field_bytes = &c.field_bytes, .fields = &c.fields, .decoder_bytes = &c.db, .decoder_entries = &c.de, .encoder_bytes = &c.eb, .encoder_entries = &c.ee };
    }

    /// The response's head on `stream`: `status` and no other field.
    pub fn answer(c: *Conn, stream: u31, status: []const u8, end_stream: bool) h2.Connection.WriteError!void {
        var scratch: [256]u8 = undefined;
        try c.proto.writeHeaders(c.w, stream, &.{.{ .name = ":status", .value = status }}, end_stream, &scratch);
        if (end_stream) c.answered = true;
    }

    /// Whether the client acknowledged this end's settings: what it writes
    /// after its request, without being asked.
    pub fn settled(c: *const Conn) bool {
        return c.proto.local_pending == null;
    }
};

pub fn start(gpa: Allocator, io: Io, script: Script) !*H2Server {
    const s = try gpa.create(H2Server);
    errdefer gpa.destroy(s);
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    errdefer listener.deinit(io);
    s.* = .{ .io = io, .gpa = gpa, .listener = listener, .port = listener.socket.address.getPort(), .script = script };
    s.task = io.concurrent(serve, .{s}) catch return error.SkipZigTest;
    return s;
}

pub fn stop(s: *H2Server) void {
    s.task.cancel(s.io);
    s.group.cancel(s.io);
    s.listener.deinit(s.io);
    s.gpa.destroy(s);
}

/// `http://127.0.0.1:<port><path>`, in `buffer`.
pub fn url(s: *const H2Server, buffer: []u8, path: []const u8) []const u8 {
    return std.mem.print(buffer, "http://127.0.0.1:{d}{s}", .{ s.port, path }) catch unreachable; // unreachable: callers pass room for a URL
}

fn serve(s: *H2Server) void {
    while (true) {
        const stream = s.listener.accept(s.io) catch return;
        const number = s.accepted.fetchAddWrapping(.fromRaw(1), .monotonic).raw();
        s.group.concurrent(s.io, handle, .{ s, stream, number }) catch stream.close(s.io);
    }
}

fn handle(s: *H2Server, stream: Io.net.Stream, number: u64) void {
    defer stream.close(s.io);
    const c = s.gpa.create(Conn) catch return;
    defer s.gpa.destroy(c);
    // a connection its client closed, or that the test's end canceled, ends here as any other does
    converse(s, c, stream, number) catch {};
}

fn converse(s: *H2Server, c: *Conn, stream: Io.net.Stream, number: u64) anyerror!void {
    var read_buffer: [64 << 10]u8 = undefined;
    var write_buffer: [4096]u8 = undefined;
    var reader = stream.reader(s.io, &read_buffer);
    var writer = stream.writer(s.io, &write_buffer);
    const r = &reader.interface;
    const w = &writer.interface;
    c.* = .{ .number = number, .proto = undefined, .w = w };
    c.proto = .init(.server, .{}, .{}, c.memory());
    try c.proto.start(w);
    try w.flush();
    if (!c.proto.checkPreface(try r.peek(h2.preface.len))) return error.BadPreface;
    r.toss(h2.preface.len);
    while (true) {
        const head = h2.Head.parse((try r.peek(h2.head_len))[0..h2.head_len]);
        const whole = h2.head_len + @as(usize, head.len);
        const event = try c.proto.receive(w, head, (try r.peek(whole))[h2.head_len..]);
        const goes_on = if (event) |e| try s.script.on(c, e) else true;
        r.toss(whole);
        try w.flush();
        if (!goes_on) return;
    }
}
