//! One HTTP/2 connection's protocol state, sans I/O (RFC 9113): the
//! settings both ways, the streams and their states, flow control both
//! ways, the HPACK tables, header blocks across CONTINUATION frames, and
//! the limits that keep a peer from spending this end's memory and time.
//!
//! The driver reads whole frames and hands each to `receive`, which
//! answers what the protocol answers by itself (a SETTINGS or PING
//! acknowledgement, a WINDOW_UPDATE, a RST_STREAM or GOAWAY for an error)
//! onto the writer it is given, and returns what the application must
//! know: a header block, data, a reset, a GOAWAY, a window that opened.
//! The driver writes its own frames through `writeHeaders`, `writeData`,
//! `reset` and `goaway`, which keep the state and the windows.
//!
//! A peer that breaks the protocol gets a GOAWAY with the error's code and
//! `receive` fails with `error.ConnectionError`; one that breaks a stream
//! gets that stream reset and an event saying so. The limits (RFC 9113
//! §10.5 and the attacks since): the streams open at once, a header block's
//! bytes across its CONTINUATION frames (VU#421644), the decoded header
//! list (the HPACK bomb), resets per window, the peer's and those its errors
//! draw (Rapid Reset, CVE-2023-44487), and SETTINGS, PING and empty frames
//! per window.
//!
//! All memory is the caller's, given at `init`.

const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");
const Io = std.Io;
const h2 = @import("frame.zig");
const hpack = @import("../hpack.zig");
const Head = h2.Head;
const Flags = h2.Flags;
const ErrorCode = h2.ErrorCode;

const Connection = @This();

pub const Role = enum { client, server };

role: Role,
/// The settings this end sent, and which the peer has acknowledged.
local: h2.Settings,
/// The settings this end sent and the peer has not acknowledged yet.
local_pending: ?h2.Settings = null,
remote: h2.Settings = .{},
/// The peer's first SETTINGS came: `remote` says what it said, not only
/// the protocol's defaults. A client waits for it before an extended
/// `CONNECT` (RFC 8441 §3).
remote_known: bool = false,
limits: Limits,
decoder: hpack.Decoder,
encoder: hpack.Encoder,
/// Private: the streams this end knows of.
streams: []Stream,
/// Private: how many of them are open, the peer's and this end's (`move`).
open_peers: u32 = 0,
open_own: u32 = 0,
/// Private: a header block gathered across CONTINUATION frames.
block: []u8,
block_len: usize = 0,
/// Private: the stream whose header block is being gathered.
continuing: ?u31 = null,
continuing_end_stream: bool = false,
/// Private: where decoded fields go, valid until the next `receive`.
field_bytes: []u8,
fields: []hpack.Field,
/// Flow control of the connection as a whole.
send_window: i64 = 65535,
recv_window: i64 = 65535,
/// Bytes received that count against the window no more (`boundsUnread`), and that no
/// WINDOW_UPDATE has given back.
recv_unacked: u64 = 0,
/// The highest stream the peer opened, and the next this end opens.
last_peer_stream: u31 = 0,
next_stream: u31,
/// This end opened the last stream there is a number for.
ids_spent: bool = false,
/// After a GOAWAY: the last stream the peer will process, and the last
/// this end will.
goaway_received: ?u31 = null,
goaway_sent: ?u31 = null,
/// The server has seen the client's preface (always true for a client).
preface_seen: bool,
/// Private: the counts of the abuse limits, per window of `limits.window`
/// frames.
frames: u32 = 0,
resets: u32 = 0,
settings_seen: u32 = 0,
pings: u32 = 0,
empty: u32 = 0,
/// Private: the streams this end reset last, each new one over the oldest:
/// what the peer sent them before it heard is taken and dropped. The first
/// `reset_count` are ids, held whole so that one look compares several.
reset_ids: [remembered_resets]u32 = @splat(0),
reset_at: usize = 0,
reset_count: usize = 0,
/// The code a `ConnectionError` sent.
closed_with: ErrorCode = .no_error,

/// How many of the streams it reset a connection remembers: past the
/// drivers' streams at once, all of which one moment may reset.
const remembered_resets = 256;

/// What a peer may spend.
pub const Limits = struct {
    /// Streams the peer may have open at once; one more is refused.
    max_concurrent_streams: u32 = 100,
    /// A header block's bytes, across its frames.
    max_header_block: Bytes = .literal("64KiB"),
    /// The decoded header list's bytes (RFC 9113's SETTINGS_MAX_HEADER_LIST_SIZE).
    max_header_list: Bytes = .literal("64KiB"),
    /// The frames over which the counts below are kept.
    window: u32 = 1000,
    /// Streams reset per window: by the peer, those already closed left out,
    /// and by this end for the peer's errors. A stream refused for this end's
    /// own limits is not one.
    max_resets: u32 = 200,
    /// SETTINGS and PING frames per window.
    max_settings: u32 = 100,
    max_pings: u32 = 100,
    /// Frames that carry nothing (empty DATA without END_STREAM, empty
    /// CONTINUATION) per window.
    max_empty: u32 = 100,
    /// The connection's receive window, raised to at `start`, at most
    /// 2^31-1 bytes (RFC 9113 §6.9.1): how much may be on its way at once, and at a
    /// server how much may wait to be read (`giveBack`). A stream's is the local
    /// SETTINGS' `initial_window_size`, and bounds what waits to be read of it.
    connection_window: Bytes = .literal("16MiB"),

    pub const Bytes = aegis.units.Bytes(u32);
    /// The largest flow-control window.
    pub const max_window: Bytes = .fromRaw(std.math.maxInt(u31));
};

/// A stream's states (RFC 9113 §5.1; no push, so no reserved ones).
pub const StreamState = enum { idle, open, half_closed_local, half_closed_remote, closed };
/// What moves a stream: its head going either way, its end sent or
/// received, a reset either way.
pub const StreamEvent = enum { opened, end_local, end_remote, reset };
/// The edges a stream's state takes, checked whole when analyzed: a stream
/// receives where its end can still come, and sends where its own can.
pub const Lifecycle = aegis.state.Machine(StreamState, StreamEvent, .{
    .initial = .idle,
    .terminal = &.{.closed},
    .edges = &.{
        .{ .from = .idle, .on = .opened, .to = .open },
        .{ .from = .open, .on = .end_local, .to = .half_closed_local },
        .{ .from = .open, .on = .end_remote, .to = .half_closed_remote },
        .{ .from = .open, .on = .reset, .to = .closed },
        .{ .from = .half_closed_local, .on = .end_remote, .to = .closed },
        .{ .from = .half_closed_local, .on = .reset, .to = .closed },
        .{ .from = .half_closed_remote, .on = .end_local, .to = .closed },
        .{ .from = .half_closed_remote, .on = .reset, .to = .closed },
    },
});

/// Whether a stream in `state` may still receive frames of its own.
fn receives(state: StreamState) bool {
    return Lifecycle.next(state, .end_remote) != null;
}

/// Whether a stream in `state` may still send.
fn sends(state: StreamState) bool {
    return Lifecycle.next(state, .end_local) != null;
}

/// Whether a stream in `state` counts against a limit of streams at once.
fn counts(state: StreamState) bool {
    return state != .idle and state != .closed;
}

/// Move `s`, one of `c`'s, along `event`'s edge, which its caller found there.
fn move(c: *Connection, s: *Stream, event: StreamEvent) void {
    const before = counts(s.state);
    s.state = Lifecycle.next(s.state, event) orelse aegis.assert.never("a stream moves only along an edge its state has");
    c.count(s.id, before, counts(s.state));
}

/// A stream `id` went from open or not to open or not.
fn count(c: *Connection, id: u31, before: bool, after: bool) void {
    if (before == after) return;
    const n = if (c.peers(id)) &c.open_peers else &c.open_own;
    if (after) n.* += 1 else n.* -= 1;
}

/// Test builds only: the stream slots and the remembered resets looked at on
/// this thread.
const testing_only = if (builtin.is_test) struct {
    threadlocal var looked: usize = 0;
} else struct {};

fn look(n: usize) void {
    if (builtin.is_test) testing_only.looked += n;
}

pub const Stream = struct {
    id: u31 = 0,
    state: StreamState = .idle,
    send_window: i64 = 0,
    recv_window: i64 = 0,
    /// Received bytes handed over and not yet given back.
    recv_unacked: u64 = 0,
    /// The request's or response's head has been received.
    headers_received: bool = false,
    /// A `content-length` the peer declared, and the data counted against it.
    content_length: ?u64 = null,
    data_received: u64 = 0,
    /// The driver's own, for what it keeps per stream.
    user: usize = 0,
};

/// What `receive` tells the driver.
pub const Event = union(enum) {
    /// A header block: a request or response head, an interim one, or
    /// trailers. The fields are valid until the next `receive`.
    headers: struct { stream: u31, fields: []const hpack.Field, end_stream: bool },
    /// A request's header block past what this end keeps
    /// (`Limits.max_header_list`, `Memory.fields`): nothing of its fields is
    /// there. The stream is open as with `headers`, for a server to answer
    /// (431, RFC 9113 §10.5.1) or reset.
    headers_too_large: struct { stream: u31, end_stream: bool },
    /// Data for a stream; the bytes are the frame's, valid while it is.
    data: struct { stream: u31, bytes: []const u8, end_stream: bool },
    /// The peer reset a stream.
    reset: struct { stream: u31, code: ErrorCode },
    /// This end reset a stream for the peer's error.
    reset_sent: struct { stream: u31, code: ErrorCode },
    /// The peer is going away.
    goaway: struct { last_stream: u31, code: ErrorCode },
    /// A send window opened: a stream's, or the connection's (0).
    window: u31,
    /// The peer's settings changed.
    settings,
    /// The peer acknowledged a ping.
    ping_ack: [8]u8,
    /// The peer acknowledged this end's settings.
    settings_ack,
};

/// Why `receive` failed.
pub const Error = error{
    /// The peer broke the connection: a GOAWAY went with the code in
    /// `closed_with`. Close it once the writer is flushed.
    ConnectionError,
    /// The writer failed.
    WriteFailed,
};

/// The memory a connection takes: streams, header block, decoded fields,
/// and both HPACK tables.
pub const Memory = struct {
    streams: []Stream,
    block: []u8,
    field_bytes: []u8,
    fields: []hpack.Field,
    decoder_bytes: []u8,
    decoder_entries: []hpack.Table.Entry,
    encoder_bytes: []u8,
    encoder_entries: []hpack.Table.Entry,
};

/// A connection as `role`, advertising `local` (whose header table size
/// sizes the decoder's table), within `limits`.
pub fn init(role: Role, local: h2.Settings, limits: Limits, memory: Memory) Connection {
    aegis.assert.invariant(limits.connection_window.compare(Limits.max_window) != .gt, "a window is at most 2^31-1 bytes");
    return .{
        .role = role,
        .local = .{},
        .local_pending = local,
        .limits = limits,
        .decoder = .init(.init(memory.decoder_bytes, memory.decoder_entries, local.header_table_size)),
        .encoder = .init(.init(memory.encoder_bytes, memory.encoder_entries, 4096)),
        .streams = memory.streams,
        .block = memory.block,
        .field_bytes = memory.field_bytes,
        .fields = memory.fields,
        .next_stream = if (role == .client) 1 else 2,
        .preface_seen = role == .client,
    };
}

/// Start the connection: a client's preface, then this end's SETTINGS and
/// the connection window raised to the limit.
pub fn start(c: *Connection, w: *Io.Writer) Io.Writer.Error!void {
    if (c.role == .client) try w.writeAll(h2.preface);
    var buf: [64]u8 = undefined;
    var sw: Io.Writer = .fixed(&buf);
    c.local_pending.?.write(&sw) catch aegis.assert.never("the settings are under 64 bytes");
    try h2.writeFrame(w, .{ .len = @intCast(sw.end), .type = .settings, .flags = 0, .stream = 0 }, &.{sw.buffered()});
    const raise = @as(i64, c.limits.connection_window.raw()) - c.recv_window;
    if (raise > 0) {
        try windowUpdate(w, 0, @intCast(raise));
        c.recv_window += raise;
    }
}

/// A client's connection that an HTTP/1.1 request upgraded (`Upgrade: h2c`,
/// RFC 7540 §3.2): stream 1 is that request, ended on this side, whose
/// response comes on it; the next stream is 3.
pub fn upgradeClient(c: *Connection) void {
    aegis.assert.invariant(c.role == .client and c.next_stream == 1, "a client's connection upgrades before any stream");
    c.next_stream = 3;
    c.openUpgraded(.end_local);
}

/// A server's connection that answered an HTTP/1.1 request's upgrade:
/// `client_settings` are the settings the request's `HTTP2-Settings`
/// carried, taken as the client's as if a SETTINGS frame had brought them,
/// and stream 1 is the request, ended on the client's side.
pub fn upgradeServer(c: *Connection, client_settings: []const u8) h2.Settings.Error!void {
    aegis.assert.invariant(c.role == .server and c.last_peer_stream == 0, "a server's connection upgrades before any stream");
    try c.applyRemote(client_settings);
    c.last_peer_stream = 1;
    c.openUpgraded(.end_remote);
    c.stream(1).?.headers_received = true;
}

/// Take a payload of the peer's settings. The encoder hears every table size
/// in it, not the last alone: a smaller one before it has emptied the
/// peer's table.
fn applyRemote(c: *Connection, payload: []const u8) h2.Settings.Error!void {
    try c.remote.apply(payload, c.role == .client);
    var at: usize = 0;
    while (at < payload.len) : (at += 6) {
        if (std.mem.readInt(u16, payload[at..][0..2], .big) != @backingInt(h2.Setting.header_table_size)) continue;
        c.encoder.setLimit(std.mem.readInt(u32, payload[at + 2 ..][0..4], .big));
    }
}

fn openUpgraded(c: *Connection, end: StreamEvent) void {
    const s = c.freeSlot() orelse aegis.assert.never("a new connection has a free stream slot");
    s.* = .{ .id = 1, .state = .idle, .send_window = c.remote.initial_window_size, .recv_window = c.localSettings().initial_window_size };
    c.move(s, .opened);
    c.move(s, end);
}

/// The server's check of the client's preface, the first bytes of the
/// connection.
pub fn checkPreface(c: *Connection, bytes: []const u8) bool {
    c.preface_seen = std.mem.eql(u8, bytes, h2.preface);
    return c.preface_seen;
}

fn windowUpdate(w: *Io.Writer, id: u31, increment: u31) Io.Writer.Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, increment, .big);
    try h2.writeFrame(w, .{ .len = 4, .type = .window_update, .flags = 0, .stream = id }, &.{&b});
}

/// The stream `id`, or null when this end keeps no state for it.
pub fn stream(c: *Connection, id: u31) ?*Stream {
    // One no one has opened is in no slot.
    if (c.idle(id)) return null;
    for (c.streams) |*s| {
        look(1);
        if (s.id == id and s.state != .idle) return s;
    }
    return null;
}

fn freeSlot(c: *Connection) ?*Stream {
    for (c.streams) |*s| {
        look(1);
        if (!counts(s.state)) return s;
    }
    return null;
}

/// Whether `id` is one the peer opens.
fn peers(c: *const Connection, id: u31) bool {
    return (id % 2 == 1) == (c.role == .server);
}

/// End the connection for the peer's error: GOAWAY with `code`.
fn connectionError(c: *Connection, w: *Io.Writer, code: ErrorCode) Error {
    c.closed_with = code;
    c.goawayWrite(w, code, "") catch return error.WriteFailed;
    return error.ConnectionError;
}

/// Reset stream `id` for the peer's error with `code`, as an event, or pass
/// over the frame where the peer had not heard yet that it goes nowhere
/// (`passedOver`): a stream is reset once. Each reset counts against
/// `Limits.max_resets`, past which the connection ends.
fn streamError(c: *Connection, w: *Io.Writer, id: u31, code: ErrorCode) Error!?Event {
    if (c.passedOver(id)) return null;
    if (code != .refused_stream) {
        c.resets += 1;
        if (c.resets > c.limits.max_resets) return c.connectionError(w, .enhance_your_calm);
    }
    try c.rstWrite(w, id, code);
    if (c.stream(id)) |s| if (s.state != .closed) c.move(s, .reset);
    return .{ .reset_sent = .{ .stream = id, .code = code } };
}

fn rstWrite(c: *Connection, w: *Io.Writer, id: u31, code: ErrorCode) Error!void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, @backingInt(code), .big);
    h2.writeFrame(w, .{ .len = 4, .type = .rst_stream, .flags = 0, .stream = id }, &.{&b}) catch return error.WriteFailed;
    // A stream no one has opened may still be.
    if (c.idle(id) or c.resetHere(id)) return;
    c.reset_ids[c.reset_at] = id;
    c.reset_at = (c.reset_at + 1) % c.reset_ids.len;
    c.reset_count = @min(c.reset_count + 1, c.reset_ids.len);
}

/// Whether frames on stream `id` are read for what they do to the
/// connection and answered by nothing: this end reset the stream, or it is
/// past the last this end's GOAWAY said it takes. The peer may have sent
/// them before it heard, which is no error of its own (RFC 9113 §5.1, §6.8).
fn passedOver(c: *const Connection, id: u31) bool {
    if (c.goaway_sent) |last| if (c.peers(id) and id > last) return true;
    return c.resetHere(id);
}

/// Whether this end reset stream `id`, as far back as it remembers.
fn resetHere(c: *const Connection, id: u31) bool {
    // One no one has opened is never remembered (`rstWrite`).
    if (c.reset_count == 0 or c.idle(id)) return false;
    look(c.reset_count);
    return std.mem.findScalar(u32, c.reset_ids[0..c.reset_count], id) != null;
}

fn goawayWrite(c: *Connection, w: *Io.Writer, code: ErrorCode, debug: []const u8) Io.Writer.Error!void {
    // One GOAWAY after another never names a later stream (RFC 9113 §6.8).
    const last = c.goaway_sent orelse c.last_peer_stream;
    var b: [8]u8 = undefined;
    std.mem.writeInt(u32, b[0..4], last, .big);
    std.mem.writeInt(u32, b[4..8], @backingInt(code), .big);
    try h2.writeFrame(w, .{ .len = @intCast(8 + debug.len), .type = .goaway, .flags = 0, .stream = 0 }, &.{ &b, debug });
    c.goaway_sent = last;
}

/// Count a frame against the abuse limits' window.
fn tick(c: *Connection) void {
    c.frames += 1;
    if (c.frames < c.limits.window) return;
    c.frames = 0;
    c.resets = 0;
    c.settings_seen = 0;
    c.pings = 0;
    c.empty = 0;
}

/// Handle one whole frame from the peer. Answers the protocol owes go to
/// `w`; what the driver must know comes back.
pub fn receive(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    c.tick();
    if (h.len > c.local.max_frame_size and (c.local_pending == null or h.len > c.local_pending.?.max_frame_size)) return c.connectionError(w, .frame_size_error);
    // A header block is gathered whole: nothing may come between its frames.
    if (c.continuing) |id| {
        if (h.type != .continuation or h.stream != id) return c.connectionError(w, .protocol_error);
        return c.continuation(w, h, payload);
    }
    return switch (h.type) {
        .data => c.data(w, h, payload),
        .headers => c.headers(w, h, payload),
        .priority => c.priority(w, h, payload),
        .rst_stream => c.rstStream(w, h, payload),
        .settings => c.settings(w, h, payload),
        .push_promise => c.connectionError(w, .protocol_error),
        .ping => c.pinged(w, h, payload),
        .goaway => c.goawayFrame(w, h, payload),
        .window_update => c.windowUpdateFrame(w, h, payload),
        .continuation => c.connectionError(w, .protocol_error),
        .priority_update => c.priorityUpdate(w, h, payload),
        // An unknown frame type is ignored (RFC 9113 §4.1).
        _ => null,
    };
}

fn settings(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream != 0) return c.connectionError(w, .protocol_error);
    if (h.has(Flags.ack)) {
        if (payload.len != 0) return c.connectionError(w, .frame_size_error);
        if (c.local_pending) |pending| {
            c.local = pending;
            c.local_pending = null;
        }
        return .settings_ack;
    }
    c.settings_seen += 1;
    if (c.settings_seen > c.limits.max_settings) return c.connectionError(w, .enhance_your_calm);
    const old_window = c.remote.initial_window_size;
    c.applyRemote(payload) catch |err| return c.connectionError(w, switch (err) {
        error.ProtocolError => .protocol_error,
        error.FlowControlError => .flow_control_error,
        error.FrameSizeError => .frame_size_error,
    });
    // A changed initial window moves every stream's send window by the
    // difference (RFC 9113 §6.9.2).
    const delta = @as(i64, c.remote.initial_window_size) - old_window;
    if (delta != 0) for (c.streams) |*s| {
        if (s.state == .idle or s.state == .closed) continue;
        s.send_window += delta;
        if (s.send_window > std.math.maxInt(u31)) return c.connectionError(w, .flow_control_error);
    };
    c.remote_known = true;
    h2.writeFrame(w, .{ .len = 0, .type = .settings, .flags = Flags.ack, .stream = 0 }, &.{}) catch return error.WriteFailed;
    return .settings;
}

fn pinged(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream != 0) return c.connectionError(w, .protocol_error);
    if (payload.len != 8) return c.connectionError(w, .frame_size_error);
    if (h.has(Flags.ack)) return .{ .ping_ack = payload[0..8].* };
    c.pings += 1;
    if (c.pings > c.limits.max_pings) return c.connectionError(w, .enhance_your_calm);
    h2.writeFrame(w, .{ .len = 8, .type = .ping, .flags = Flags.ack, .stream = 0 }, &.{payload}) catch return error.WriteFailed;
    return null;
}

fn goawayFrame(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream != 0) return c.connectionError(w, .protocol_error);
    const g = h2.Goaway.parse(payload) catch return c.connectionError(w, .frame_size_error);
    c.goaway_received = g.last_stream;
    return .{ .goaway = .{ .last_stream = g.last_stream, .code = g.code } };
}

fn windowUpdateFrame(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    const inc = h2.windowIncrement(payload) catch return c.connectionError(w, .frame_size_error);
    if (h.stream == 0) {
        if (inc == 0) return c.connectionError(w, .protocol_error);
        c.send_window += inc;
        if (c.send_window > std.math.maxInt(u31)) return c.connectionError(w, .flow_control_error);
        return .{ .window = 0 };
    }
    if (c.idle(h.stream)) return c.connectionError(w, .protocol_error);
    const s = c.stream(h.stream) orelse return null;
    if (s.state == .closed) return null;
    if (inc == 0) return c.streamError(w, h.stream, .protocol_error);
    s.send_window += inc;
    if (s.send_window > std.math.maxInt(u31)) return c.streamError(w, h.stream, .flow_control_error);
    return .{ .window = h.stream };
}

/// Whether `id` is a stream no one has opened yet.
fn idle(c: *const Connection, id: u31) bool {
    if (c.peers(id)) return id > c.last_peer_stream;
    return id >= c.next_stream and !c.ids_spent;
}

fn rstStream(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream == 0) return c.connectionError(w, .protocol_error);
    const code = h2.rstCode(payload) catch return c.connectionError(w, .frame_size_error);
    if (c.idle(h.stream)) return c.connectionError(w, .protocol_error);
    const s = c.stream(h.stream) orelse return null;
    if (s.state == .closed) return null;
    c.resets += 1;
    if (c.resets > c.limits.max_resets) return c.connectionError(w, .enhance_your_calm);
    c.move(s, .reset);
    return .{ .reset = .{ .stream = h.stream, .code = code } };
}

fn priority(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream == 0) return c.connectionError(w, .protocol_error);
    if (payload.len != 5) return c.streamError(w, h.stream, .frame_size_error);
    const p = h2.Priority.parse(payload[0..5]);
    if (p.dependency == h.stream) return c.streamError(w, h.stream, .protocol_error);
    // RFC 7540 priorities are deprecated (RFC 9113 §5.3.2): taken, not used.
    return null;
}

/// A client's word on the priority of an answer (RFC 9218 §7.1), taken and not
/// used: answers take turns over HTTP/2. How many it names that have not begun
/// is not counted, as nothing is kept for any.
fn priorityUpdate(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream != 0 or c.role == .client) return c.connectionError(w, .protocol_error);
    if (payload.len < 4) return c.connectionError(w, .frame_size_error);
    const id: u31 = @truncate(std.mem.readInt(u32, payload[0..4], .big));
    // An even one is a push, and a server here makes none.
    if (id % 2 == 0) return c.connectionError(w, .protocol_error);
    return null;
}

fn data(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream == 0) return c.connectionError(w, .protocol_error);
    if (c.idle(h.stream)) return c.connectionError(w, .protocol_error);
    // Flow control counts the whole payload, padding included.
    c.recv_window -= @intCast(payload.len); // safe: a frame is under 2^24 bytes
    if (c.recv_window < 0) return c.connectionError(w, .flow_control_error);
    const body = h2.unpad(h, payload) catch |err| return c.connectionError(w, switch (err) {
        error.ProtocolError => .protocol_error,
        error.FrameSizeError => .frame_size_error,
    });
    const s = c.stream(h.stream) orelse return c.drop(w, h, payload, .stream_closed);
    if (!receives(s.state)) return c.drop(w, h, payload, .stream_closed);
    if (!s.headers_received) return c.drop(w, h, payload, .protocol_error);
    s.recv_window -= @intCast(payload.len); // safe: a frame is under 2^24 bytes
    if (s.recv_window < 0) return c.drop(w, h, payload, .flow_control_error);
    // The padding is given back at once.
    s.recv_unacked += payload.len - body.len;
    if (body.len == 0 and !h.has(Flags.end_stream)) {
        c.empty += 1;
        if (c.empty > c.limits.max_empty) return c.connectionError(w, .enhance_your_calm);
    }
    s.data_received += body.len;
    const end = h.has(Flags.end_stream);
    if (s.content_length) |n| if (s.data_received > n or (end and s.data_received != n)) return c.drop(w, h, payload, .protocol_error);
    if (end) c.endRemote(s);
    try c.giveBackAll(w, if (c.boundsUnread()) payload.len - body.len else payload.len);
    return .{ .data = .{ .stream = h.stream, .bytes = body, .end_stream = end } };
}

/// Data no stream takes: it goes back to the connection's window at once, and the
/// stream is reset with `code`.
fn drop(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8, code: ErrorCode) Error!?Event {
    try c.giveBackAll(w, payload.len);
    return c.streamError(w, h.stream, code);
}

/// Whether data takes from the connection's window until it is read, and not only
/// until it came.
///
/// A server's does: its client says how much is sent, on as many streams as it may
/// open, and what the server keeps of it has one bound. The handlers it then waits for
/// read their streams or end them. A client's does not: each response was asked for by
/// the program that leaves it unread, which may be waiting for another on the same
/// connection. Data no one reads stops its stream there, and no other.
fn boundsUnread(c: *const Connection) bool {
    return c.role == .server;
}

/// `n` bytes of data count no more: given back to the connection's window,
/// whatever stream they came on. A WINDOW_UPDATE is sent once as much is owed as
/// the peer has left. With nothing unread that is half the window. The more is
/// unread, the sooner it is, and a peer that has nothing left hears of every byte.
fn giveBackAll(c: *Connection, w: *Io.Writer, n: usize) Error!void {
    c.recv_unacked += n;
    if (c.recv_unacked == 0 or c.recv_unacked < c.recv_window) return;
    windowUpdate(w, 0, @intCast(c.recv_unacked)) catch return error.WriteFailed;
    c.recv_window += @intCast(c.recv_unacked);
    c.recv_unacked = 0;
}

fn endRemote(c: *Connection, s: *Stream) void {
    c.move(s, .end_remote);
}

fn headers(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (h.stream == 0) return c.connectionError(w, .protocol_error);
    const prio, const fragment = h2.headersPayload(h, payload) catch |err| return c.connectionError(w, switch (err) {
        error.ProtocolError => .protocol_error,
        error.FrameSizeError => .frame_size_error,
    });
    if (prio) |p| if (p.dependency == h.stream) return c.connectionError(w, .protocol_error);
    if (fragment.len > c.block.len or past(fragment.len, c.limits.max_header_block)) return c.connectionError(w, .enhance_your_calm);
    c.continuing_end_stream = h.has(Flags.end_stream);
    // Whole in its frame, as nearly every one is: decoded where it is.
    if (h.has(Flags.end_headers)) return c.headerBlock(w, h.stream, fragment);
    @memcpy(c.block[0..fragment.len], fragment);
    c.block_len = fragment.len;
    c.continuing = h.stream;
    return null;
}

fn continuation(c: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    if (payload.len == 0 and !h.has(Flags.end_headers)) {
        c.empty += 1;
        if (c.empty > c.limits.max_empty) return c.connectionError(w, .enhance_your_calm);
    }
    if (c.block_len + payload.len > c.block.len or past(c.block_len + payload.len, c.limits.max_header_block)) return c.connectionError(w, .enhance_your_calm);
    @memcpy(c.block[c.block_len..][0..payload.len], payload);
    c.block_len += payload.len;
    if (!h.has(Flags.end_headers)) return null;
    c.continuing = null;
    return c.headerBlock(w, h.stream, c.block[0..c.block_len]);
}

/// Whether `n` bytes are past `limit`.
fn past(n: usize, limit: Limits.Bytes) bool {
    return aegis.units.Bytes(usize).fromRaw(n).compare(limit.convert(usize)) == .gt;
}

/// `block`, a whole header block for stream `id`: decoded, and the stream
/// opened or moved on.
fn headerBlock(c: *Connection, w: *Io.Writer, id: u31, block: []const u8) Error!?Event {
    const end_stream = c.continuing_end_stream;
    const list_limit = @min(c.field_bytes.len, c.limits.max_header_list.raw());
    // The block is decoded whatever becomes of the stream: the decoder's
    // table must see every block (RFC 9113 §4.3).
    const decoded = c.decoder.decode(block, c.field_bytes[0..list_limit], c.fields);
    const fields = decoded catch |err| switch (err) {
        error.Compression => return c.connectionError(w, .compression_error),
        // Too large to keep: a new stream's request is there to be answered
        // without them, one under way ends, and the connection is kept.
        error.HeaderListTooLarge, error.TooManyFields => null,
    };
    if (c.passedOver(id)) {
        if (c.peers(id)) c.last_peer_stream = @max(c.last_peer_stream, id);
        return null;
    }
    if (c.stream(id)) |s| {
        // Trailers, or a response after its interim ones.
        if (!receives(s.state)) return if (s.state == .closed) c.streamError(w, id, .stream_closed) else c.connectionError(w, .stream_closed);
        if (s.headers_received and c.role == .server and !end_stream) return c.streamError(w, id, .protocol_error);
        // Never `refused_stream`, which says nothing of the stream was
        // processed: some of it was (RFC 9113 §8.7).
        const f = fields orelse return c.streamError(w, id, .enhance_your_calm);
        s.headers_received = true;
        // An end that comes in a header block ends the data as one in a
        // DATA frame does: at the length declared (RFC 9113 §8.1.1).
        if (end_stream) if (s.content_length) |n| if (s.data_received != n) return c.streamError(w, id, .protocol_error);
        if (end_stream) c.endRemote(s);
        return .{ .headers = .{ .stream = id, .fields = f, .end_stream = end_stream } };
    }
    if (!c.peers(id)) {
        // A response on a stream this end never opened, or one it forgot.
        if (c.idle(id)) return c.connectionError(w, .protocol_error);
        return c.streamError(w, id, .stream_closed);
    }
    if (id <= c.last_peer_stream) return c.connectionError(w, .stream_closed);
    c.last_peer_stream = id;
    if (c.open_peers >= c.limits.max_concurrent_streams) return c.streamError(w, id, .refused_stream);
    const s = c.freeSlot() orelse return c.streamError(w, id, .refused_stream);
    s.* = .{
        .id = id,
        .send_window = c.remote.initial_window_size,
        .recv_window = c.localSettings().initial_window_size,
        .headers_received = true,
    };
    c.move(s, .opened);
    if (end_stream) c.endRemote(s);
    const f = fields orelse return .{ .headers_too_large = .{ .stream = id, .end_stream = end_stream } };
    return .{ .headers = .{ .stream = id, .fields = f, .end_stream = end_stream } };
}

/// The settings in force for what the peer sends: the pending ones once
/// sent, since a peer may act on them before it acknowledges.
fn localSettings(c: *const Connection) h2.Settings {
    return c.local_pending orelse c.local;
}

/// `n` bytes of the data that came on `id` are held no more, read or dropped: given
/// back to the stream's window, a WINDOW_UPDATE sent once half of it is owed, and at
/// a server to the connection's. A client gave it back to that as it came.
///
/// A server gives back every byte of an `Event.data` once, also where its stream was
/// reset or is forgotten (`release`): the connection's window counts them all until
/// then, so that what is unread never passes it, and one that is not given back is
/// lost to the connection for good.
pub fn giveBack(c: *Connection, w: *Io.Writer, id: u31, n: usize) Error!void {
    if (c.boundsUnread()) try c.giveBackAll(w, n);
    const s = c.stream(id) orelse return;
    s.recv_unacked += n;
    // An increment of 0 is a protocol error (RFC 9113 §6.9), and what half a
    // window of 0 or 1 comes to.
    if (s.recv_unacked == 0 or !receives(s.state)) return;
    if (s.recv_unacked >= c.localSettings().initial_window_size / 2) {
        windowUpdate(w, s.id, @intCast(s.recv_unacked)) catch return error.WriteFailed;
        s.recv_window += @intCast(s.recv_unacked);
        s.recv_unacked = 0;
    }
}

/// Why a write was refused.
pub const WriteError = error{
    /// The stream is not one this end may write on now.
    StreamClosed,
    /// No stream slot is free, or the peer allows no more.
    TooManyStreams,
    /// The peer is going away, or no number is left for another stream (RFC
    /// 9113 §5.1.1): no new stream.
    GoingAway,
    WriteFailed,
};

/// Whether the connection may open streams still, as many at once as the
/// peer allows: not after its GOAWAY, nor past the last number a stream has.
pub fn opens(c: *const Connection) bool {
    return c.goaway_received == null and !c.ids_spent;
}

/// Open a stream for a request (a client's); its id.
pub fn open(c: *Connection) WriteError!u31 {
    if (!c.opens()) return error.GoingAway;
    if (c.remote.max_concurrent_streams) |max| if (c.open_own >= max) return error.TooManyStreams;
    const s = c.freeSlot() orelse return error.TooManyStreams;
    const id = c.next_stream;
    if (std.math.add(u31, id, 2)) |next| c.next_stream = next else |_| c.ids_spent = true;
    s.* = .{ .id = id, .state = .idle, .send_window = c.remote.initial_window_size, .recv_window = c.localSettings().initial_window_size };
    // Open before its headers go, so `stream` finds it.
    c.move(s, .opened);
    return id;
}

/// Write a header block on `id`, split into HEADERS and CONTINUATION frames
/// as the peer's frame size allows. `scratch` holds the encoded block: a
/// block it may be too small for is `error.WriteFailed` with nothing written
/// and the connection as it was (`hpack.Encoder.fitsIn` says so beforehand);
/// any other failure is `w`'s, and leaves the connection of no more use.
pub fn writeHeaders(c: *Connection, w: *Io.Writer, id: u31, fields: []const hpack.Field, end_stream: bool, scratch: []u8) WriteError!void {
    const s = c.stream(id) orelse return error.StreamClosed;
    if (!sends(s.state)) return error.StreamClosed;
    if (!c.encoder.fitsIn(fields, scratch.len)) return error.WriteFailed;
    var bw: Io.Writer = .fixed(scratch);
    c.encoder.encode(&bw, fields) catch return error.WriteFailed;
    const block = bw.buffered();
    const max: usize = c.remote.max_frame_size;
    var at: usize = 0;
    var first = true;
    while (true) {
        const n = @min(block.len - at, max);
        const last = at + n == block.len;
        var flags: u8 = if (last) Flags.end_headers else 0;
        if (first and end_stream) flags |= Flags.end_stream;
        h2.writeFrame(w, .{ .len = @intCast(n), .type = if (first) .headers else .continuation, .flags = flags, .stream = id }, &.{block[at..][0..n]}) catch return error.WriteFailed;
        at += n;
        first = false;
        if (last) break;
    }
    if (end_stream) c.endLocal(s);
}

fn endLocal(c: *Connection, s: *Stream) void {
    c.move(s, .end_local);
}

/// How much `id` may send now: the smaller of its window and the
/// connection's, and at most one frame.
pub fn sendable(c: *Connection, id: u31) usize {
    return c.sendableOn(c.stream(id) orelse return 0);
}

fn sendableOn(c: *const Connection, s: *const Stream) usize {
    const window = @min(s.send_window, c.send_window);
    if (window <= 0) return 0;
    return @min(@as(usize, @intCast(window)), c.remote.max_frame_size);
}

/// Write data on `id`: as much of `bytes` as the windows allow now, in
/// one frame; the bytes written. With `end_stream`, the stream ends once
/// all of `bytes` has gone. Nothing to say writes no frame: a peer counts
/// empty frames against its flood limit (`Limits.max_empty`).
pub fn writeData(c: *Connection, w: *Io.Writer, id: u31, bytes: []const u8, end_stream: bool) WriteError!usize {
    const s = c.stream(id) orelse return error.StreamClosed;
    if (!sends(s.state)) return error.StreamClosed;
    if (bytes.len == 0 and !end_stream) return 0;
    const n = @min(bytes.len, c.sendableOn(s));
    if (n == 0 and bytes.len != 0) return 0;
    const last = end_stream and n == bytes.len;
    h2.writeFrame(w, .{ .len = @intCast(n), .type = .data, .flags = if (last) Flags.end_stream else 0, .stream = id }, &.{bytes[0..n]}) catch return error.WriteFailed;
    s.send_window -= @intCast(n);
    c.send_window -= @intCast(n);
    if (last) c.endLocal(s);
    return n;
}

/// Reset `id` with `code`.
pub fn reset(c: *Connection, w: *Io.Writer, id: u31, code: ErrorCode) WriteError!void {
    c.rstWrite(w, id, code) catch return error.WriteFailed;
    if (c.stream(id)) |s| if (s.state != .closed) c.move(s, .reset);
}

/// Ask the peer whether it is there (RFC 9113 §6.7): its answer brings
/// `mark` back, as `Event.ping_ack`.
pub fn ping(c: *Connection, w: *Io.Writer, mark: [8]u8) Io.Writer.Error!void {
    aegis.assert.invariant(c.preface_seen, "a server asks once the client's preface came");
    return h2.writeFrame(w, .{ .len = 8, .type = .ping, .flags = 0, .stream = 0 }, &.{&mark});
}

/// Tell the peer this end is going away: no stream past the last it
/// opened will be processed.
pub fn goaway(c: *Connection, w: *Io.Writer, code: ErrorCode) WriteError!void {
    c.goawayWrite(w, code, "") catch return error.WriteFailed;
}

/// Forget `id` once its exchange is done both ways, freeing its slot. What of its data
/// a server did not give back still is to be.
pub fn release(c: *Connection, id: u31) void {
    const s = c.stream(id) orelse return;
    c.count(id, counts(s.state), false);
    s.* = .{};
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "no bytes and no end write no frame, and an empty end still does" {
    var memory: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, memory.memory());
    var bytes: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&bytes);
    try client.start(&w);
    const id = try client.open();
    var scratch: [256]u8 = undefined;
    try client.writeHeaders(&w, id, &.{.{ .name = ":method", .value = "GET" }}, false, &scratch);
    const before = w.end;
    try expect.equal(@as(usize, 0), try client.writeData(&w, id, "", false));
    try expect.equal(before, w.end);
    try expect.equal(@as(usize, 0), try client.writeData(&w, id, "", true));
    try expect.equal(before + h2.head_len, w.end);
}

test "an upgraded connection's stream 1 is the request, ended on the client's side" {
    var cm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    client.upgradeClient();
    try expect.equal(StreamState.half_closed_local, client.stream(1).?.state);
    try expect.equal(@as(u31, 3), try client.open());

    var sm: TestMemory = .{};
    var server: Connection = .init(.server, .{}, .{}, sm.memory());
    // INITIAL_WINDOW_SIZE of 1000, as the request's `HTTP2-Settings` said.
    try server.upgradeServer(&.{ 0, 4, 0, 0, 0x03, 0xe8 });
    const one = server.stream(1).?;
    try expect.equal(StreamState.half_closed_remote, one.state);
    try expect.equal(@as(i64, 1000), one.send_window);
    try expect.equal(@as(u31, 1), server.last_peer_stream);

    var bad: TestMemory = .{};
    var refused: Connection = .init(.server, .{}, .{}, bad.memory());
    try expect.failure(error.FrameSizeError, refused.upgradeServer(&.{ 0, 4, 0, 0, 0 }));
    // A client that keeps no table is sent nothing out of one.
    var nm: TestMemory = .{};
    var none: Connection = .init(.server, .{}, .{}, nm.memory());
    try none.upgradeServer(&.{ 0, 1, 0, 0, 0, 0 });
    var scratch: [256]u8 = undefined;
    var sent: [256]u8 = undefined;
    var sw: Io.Writer = .fixed(&sent);
    try none.writeHeaders(&sw, 1, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "x-a", .value = "1" }, .{ .name = "x-a", .value = "1" } }, true, &scratch);
    var table_bytes: [hpack.Table.bytesFor(0)]u8 = undefined;
    var table_entries: [hpack.Table.entriesFor(0)]hpack.Table.Entry = undefined;
    var decoder: hpack.Decoder = .init(.init(&table_bytes, &table_entries, 0));
    var out: [64]u8 = undefined;
    var fields: [4]hpack.Field = undefined;
    const read = try decoder.decode(sw.buffered()[h2.head_len..], &out, &fields);
    try testing.expectEqualStrings("1", read[2].value);
}

const TestMemory = struct {
    streams: [8]Stream = @splat(.{}),
    block: [1024]u8 = undefined,
    field_bytes: [1024]u8 = undefined,
    fields: [32]hpack.Field = undefined,
    db: [8192]u8 = undefined,
    de: [129]hpack.Table.Entry = undefined,
    eb: [8192]u8 = undefined,
    ee: [129]hpack.Table.Entry = undefined,

    fn memory(m: *TestMemory) Memory {
        return .{ .streams = &m.streams, .block = &m.block, .field_bytes = &m.field_bytes, .fields = &m.fields, .decoder_bytes = &m.db, .decoder_entries = &m.de, .encoder_bytes = &m.eb, .encoder_entries = &m.ee };
    }
};

/// The frames in `bytes`, each fed to `to`.
fn feed(to: *Connection, w: *Io.Writer, bytes: []const u8, events: []?Event) !usize {
    var at: usize = 0;
    var n: usize = 0;
    while (at + h2.head_len <= bytes.len) {
        const h = Head.parse(bytes[at..][0..h2.head_len]);
        const payload = bytes[at + h2.head_len ..][0..h.len];
        events[n] = try to.receive(w, h, payload);
        n += 1;
        at += h2.head_len + h.len;
    }
    return n;
}

test "a request and its response pass between a client and a server, settings and windows exchanged" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{ .enable_push = false }, .{}, cm.memory());
    var server: Connection = .init(.server, .{ .max_concurrent_streams = 100 }, .{}, sm.memory());
    var to_server_buf: [4096]u8 = undefined;
    var to_client_buf: [4096]u8 = undefined;
    var to_server: Io.Writer = .fixed(&to_server_buf);
    var to_client: Io.Writer = .fixed(&to_client_buf);
    try client.start(&to_server);
    try server.start(&to_client);
    try testing.expect(server.checkPreface(to_server.buffered()[0..h2.preface.len]));
    var events: [16]?Event = undefined;
    _ = try feed(&server, &to_client, to_server.buffered()[h2.preface.len..], &events);
    to_server.end = 0;
    const id = try client.open();
    var scratch: [512]u8 = undefined;
    try client.writeHeaders(&to_server, id, &.{ .{ .name = ":method", .value = "POST" }, .{ .name = ":path", .value = "/x" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a" } }, false, &scratch);
    _ = try client.writeData(&to_server, id, "body", true);
    var n = try feed(&server, &to_client, to_server.buffered(), &events);
    try expect.equal(@as(usize, 2), n);
    try testing.expectEqualStrings("/x", events[0].?.headers.fields[1].value);
    try testing.expectEqualStrings("body", events[1].?.data.bytes);
    try testing.expect(events[1].?.data.end_stream);
    try server.writeHeaders(&to_client, id, &.{.{ .name = ":status", .value = "200" }}, true, &scratch);
    n = try feed(&client, &to_server, to_client.buffered(), &events);
    var saw_response = false;
    for (events[0..n]) |e| if (e) |ev| switch (ev) {
        .headers => |hd| {
            try testing.expectEqualStrings("200", hd.fields[0].value);
            try testing.expect(hd.end_stream);
            saw_response = true;
        },
        else => {},
    };
    try testing.expect(saw_response);
    try expect.equal(StreamState.closed, client.stream(id).?.state);
}

test "a frame on stream 0 that belongs to a stream, a lone CONTINUATION, and a flood each end the connection" {
    var sm: TestMemory = .{};
    var server: Connection = .init(.server, .{}, .{ .max_pings = 2 }, sm.memory());
    var out_buf: [1024]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    try expect.failure(error.ConnectionError, server.receive(&out, .{ .len = 0, .type = .data, .flags = 0, .stream = 0 }, ""));
    try expect.equal(ErrorCode.protocol_error, server.closed_with);
    var sm2: TestMemory = .{};
    var s2: Connection = .init(.server, .{}, .{ .max_pings = 2 }, sm2.memory());
    try expect.failure(error.ConnectionError, s2.receive(&out, .{ .len = 0, .type = .continuation, .flags = Flags.end_headers, .stream = 1 }, ""));
    var sm3: TestMemory = .{};
    var s3: Connection = .init(.server, .{}, .{ .max_pings = 2 }, sm3.memory());
    const p: [8]u8 = @splat(0);
    _ = try s3.receive(&out, .{ .len = 8, .type = .ping, .flags = 0, .stream = 0 }, &p);
    _ = try s3.receive(&out, .{ .len = 8, .type = .ping, .flags = 0, .stream = 0 }, &p);
    try expect.failure(error.ConnectionError, s3.receive(&out, .{ .len = 8, .type = .ping, .flags = 0, .stream = 0 }, &p));
    try expect.equal(ErrorCode.enhance_your_calm, s3.closed_with);
}

test "a ping comes back with its mark" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    var server: Connection = .init(.server, .{}, .{}, sm.memory());
    var asked_buf: [64]u8 = undefined;
    var asked: Io.Writer = .fixed(&asked_buf);
    var said_buf: [64]u8 = undefined;
    var said: Io.Writer = .fixed(&said_buf);
    try client.ping(&asked, "are you?".*);
    const question = asked.buffered();
    try testing.expectEqualStrings("\x00\x00\x08\x06\x00\x00\x00\x00\x00are you?", question);
    try expect.equal(null, try server.receive(&said, Head.parse(question[0..h2.head_len]), question[h2.head_len..]));
    const answer = said.buffered();
    const event = (try client.receive(&asked, Head.parse(answer[0..h2.head_len]), answer[h2.head_len..])).?;
    try testing.expectEqualStrings("are you?", &event.ping_ack);
}

/// Hand `to` one frame of `payload`.
fn feedOne(to: *Connection, w: *Io.Writer, h: Head, payload: []const u8) Error!?Event {
    var whole = h;
    whole.len = @intCast(payload.len);
    return to.receive(w, whole, payload);
}

test "data no stream takes is given back to the connection's window, its padding once" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    var server: Connection = .init(.server, .{ .initial_window_size = 8 }, .{}, sm.memory());
    var out_buf: [1024]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var sent_buf: [1024]u8 = undefined;
    var sent: Io.Writer = .fixed(&sent_buf);
    var scratch: [512]u8 = undefined;
    var events: [4]?Event = undefined;
    const post = [_]hpack.Field{.{ .name = ":method", .value = "POST" }};
    for (0..3) |i| try client.writeHeaders(&sent, try client.open(), &post, i == 0, &scratch);
    try expect.equal(@as(usize, 3), try feed(&server, &out, sent.buffered(), &events));
    server.stream(5).?.content_length = 2;
    const total = server.recv_window;
    // A pad length of 3, "body", three of padding: on a stream that has
    // ended, and last on one this end has forgotten.
    const padded = "\x03body\x00\x00\x00";
    const Case = struct { stream: u31, flags: u8 = 0, payload: []const u8, code: ErrorCode };
    for ([_]Case{
        .{ .stream = 1, .flags = Flags.padded, .payload = padded, .code = .stream_closed },
        // More than the stream's window, and more than its declared length.
        .{ .stream = 3, .payload = "nine byte", .code = .flow_control_error },
        .{ .stream = 5, .payload = "four", .code = .protocol_error },
    }) |case| {
        const event = (try feedOne(&server, &out, .{ .len = 0, .type = .data, .flags = case.flags, .stream = case.stream }, case.payload)).?;
        try expect.equal(case.code, event.reset_sent.code);
        try expect.equal(total, server.recv_window + @as(i64, @intCast(server.recv_unacked)));
    }
    server.release(1);
    _ = try feedOne(&server, &out, .{ .len = 0, .type = .data, .flags = Flags.padded, .stream = 1 }, padded);
    try expect.equal(total, server.recv_window + @as(i64, @intCast(server.recv_unacked)));
}

test "at a server data that waits to be read takes from its stream's window and the connection's, until it is given back" {
    var p: Pair = undefined;
    p.init(.{ .connection_window = .fromRaw(4096) });
    const id = try p.request();
    const data_bytes: [3000]u8 = @splat('x');
    _ = try p.client.writeData(&p.sent, id, &data_bytes, false);
    const total = p.server.recv_window;
    const stream_total = p.server.localSettings().initial_window_size;
    _ = try p.serve();
    try expect.equal(total - data_bytes.len, p.server.recv_window);
    try expect.equal(@as(u64, 0), p.server.recv_unacked);
    try expect.equal(@as(i64, stream_total) - data_bytes.len, p.server.stream(id).?.recv_window);
    // Read, it goes back to both.
    try p.server.giveBack(&p.out, id, data_bytes.len);
    try expect.equal(total, p.server.recv_window + @as(i64, @intCast(p.server.recv_unacked)));
    try expect.equal(@as(u64, data_bytes.len), p.server.stream(id).?.recv_unacked);
}

/// Send `n` bytes on `id` from `p`'s client, as far as its windows let them go, and
/// have the server take them: how many went.
fn sendUnread(p: *Pair, id: u31, n: usize) !usize {
    const bytes: [1000]u8 = @splat('x');
    var sent: usize = 0;
    while (sent < n) {
        const went = try p.client.writeData(&p.sent, id, bytes[0..@min(bytes.len, n - sent)], false);
        _ = try p.serve();
        if (went == 0) break;
        sent += went;
    }
    return sent;
}

test "unread data stops at the connection's window, and what is given back of any stream lets it go on" {
    // Read, or dropped with a stream that was reset, or forgotten.
    for ([_]enum { read, reset, forgotten }{ .read, .reset, .forgotten }) |how| {
        var p: Pair = undefined;
        p.init(.{});
        const window: usize = @intCast(p.server.recv_window);
        const first = try p.request();
        const second = try p.request();
        try expect.equal(@as(usize, 30_000), try sendUnread(&p, first, 30_000));
        try expect.equal(window - 30_000, try sendUnread(&p, second, window));
        // Every byte of the window is unread, and no more of it was given.
        try expect.equal(@as(i64, 0), p.server.recv_window);
        try expect.equal(@as(u64, 0), p.server.recv_unacked);
        try expect.equal(@as(usize, 0), try sendUnread(&p, try p.request(), 1));
        if (how != .read) try p.server.reset(&p.out, first, .no_error);
        if (how == .forgotten) p.server.release(first);
        const before = p.out.end;
        try p.server.giveBack(&p.out, first, 30_000);
        const update = h2.Head.parse(p.out.buffered()[before..][0..h2.head_len]);
        try expect.equal(h2.FrameType.window_update, update.type);
        try expect.equal(@as(u31, 0), update.stream);
        try expect.equal(@as(i64, 30_000), p.server.recv_window);
    }
}

test "at a client data that waits to be read takes from its stream's window, and nothing from the connection's" {
    var p: Pair = undefined;
    p.init(.{});
    const window = p.client.recv_window;
    const frame: [1000]u8 = @splat('x');
    // Three windows of the connection's, none of it read.
    for (0..3) |_| {
        const id = try p.request();
        _ = try p.serve();
        try p.server.writeHeaders(&p.out, id, &.{.{ .name = ":status", .value = "200" }}, false, &p.scratch);
        for (0..60) |_| {
            try expect.equal(frame.len, try p.server.writeData(&p.out, id, &frame, false));
            try p.hear();
            _ = try p.serve();
        }
        try expect.equal(window, p.client.recv_window + @as(i64, @intCast(p.client.recv_unacked)));
        try expect.equal(@as(i64, 65_535 - 60_000), p.client.stream(id).?.recv_window);
        // Read, it goes back to the stream, and not to the connection again.
        if (id == 1) try p.client.giveBack(&p.sent, id, 30_000);
        try expect.equal(window, p.client.recv_window + @as(i64, @intCast(p.client.recv_unacked)));
    }
}

test "a connection whose window is partly unread carries any amount that is read" {
    var p: Pair = undefined;
    p.init(.{});
    const window = p.server.recv_window;
    const left = try p.request();
    const unread: usize = @intCast(window - 100);
    try expect.equal(unread, try sendUnread(&p, left, unread));
    // A hundred bytes of the window are left to all the others.
    const id = try p.request();
    var read: usize = 0;
    while (read < 20_000) {
        p.out.end = 0;
        const n = try sendUnread(&p, id, 60);
        try testing.expect(n != 0);
        try p.server.giveBack(&p.out, id, n);
        read += n;
        try p.hear();
        try expect.equal(window - @as(i64, @intCast(unread)), p.server.recv_window + @as(i64, @intCast(p.server.recv_unacked)));
    }
}

test "nothing read gives nothing back, however small the window" {
    for ([_]u31{ 0, 1 }) |window| {
        var cm: TestMemory = .{};
        var sm: TestMemory = .{};
        var client: Connection = .init(.client, .{}, .{}, cm.memory());
        var server: Connection = .init(.server, .{ .initial_window_size = window }, .{}, sm.memory());
        var out_buf: [256]u8 = undefined;
        var out: Io.Writer = .fixed(&out_buf);
        var sent_buf: [256]u8 = undefined;
        var sent: Io.Writer = .fixed(&sent_buf);
        var scratch: [128]u8 = undefined;
        var events: [2]?Event = undefined;
        const id = try client.open();
        try client.writeHeaders(&sent, id, &.{.{ .name = ":method", .value = "POST" }}, false, &scratch);
        _ = try feed(&server, &out, sent.buffered(), &events);
        const said = out.end;
        try server.giveBack(&out, id, 0);
        try expect.equal(said, out.end);
        try server.giveBack(&out, id, 1);
        try testing.expect(out.end > said);
    }
}

test "a PRIORITY_UPDATE names a request, from a client and beside every stream, or ends the connection" {
    const Case = struct { Role, u31, []const u8, ?ErrorCode };
    const cases = [_]Case{
        .{ .server, 0, "\x00\x00\x00\x01u=1", null },
        .{ .server, 0, "\x00\x00\x00\x07", null },
        .{ .server, 1, "\x00\x00\x00\x01u=1", .protocol_error },
        .{ .server, 0, "\x00\x00\x00\x00u=1", .protocol_error },
        // A push there is none of.
        .{ .server, 0, "\x00\x00\x00\x02u=1", .protocol_error },
        .{ .server, 0, "\x00\x00\x01", .frame_size_error },
        .{ .client, 0, "\x00\x00\x00\x01u=1", .protocol_error },
    };
    for (cases) |case| {
        const role, const on, const payload, const want = case;
        var m: TestMemory = .{};
        var c: Connection = .init(role, .{}, .{}, m.memory());
        var out_buf: [256]u8 = undefined;
        var out: Io.Writer = .fixed(&out_buf);
        const got = feedOne(&c, &out, .{ .len = 0, .type = .priority_update, .flags = 0, .stream = on }, payload);
        if (want) |code| {
            try expect.failure(error.ConnectionError, got);
            // The GOAWAY's code is behind its head and its last stream.
            const said = out.buffered()[out.end - 4 ..];
            try expect.equal(@backingInt(code), std.mem.readInt(u32, said[0..4], .big));
        } else {
            try expect.equal(null, try got);
            try expect.equal(0, out.end);
        }
    }
}

test "resets drawn by the peer's errors count against its limit, on streams open or not" {
    var out_buf: [8 << 10]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    // A PRIORITY of the wrong length, on a stream no one has opened.
    var sm: TestMemory = .{};
    var server: Connection = .init(.server, .{}, .{ .max_resets = 20 }, sm.memory());
    var drawn: usize = 0;
    while (drawn < 100) : (drawn += 1) _ = feedOne(&server, &out, .{ .len = 0, .type = .priority, .flags = 0, .stream = 1 }, "four") catch |err| {
        try expect.equal(error.ConnectionError, err);
        break;
    };
    try expect.equal(@as(usize, 20), drawn);
    try expect.equal(ErrorCode.enhance_your_calm, server.closed_with);
    // A window opened by nothing, on a stream just opened, each time.
    var sm2: TestMemory = .{};
    var s2: Connection = .init(.server, .{}, .{ .max_resets = 20 }, sm2.memory());
    drawn = 0;
    while (drawn < 100) : (drawn += 1) {
        const id: u31 = @intCast(2 * drawn + 1);
        _ = try feedOne(&s2, &out, .{ .len = 0, .type = .headers, .flags = Flags.end_headers, .stream = id }, "\x82");
        _ = feedOne(&s2, &out, .{ .len = 0, .type = .window_update, .flags = 0, .stream = id }, &.{ 0, 0, 0, 0 }) catch |err| {
            try expect.equal(error.ConnectionError, err);
            break;
        };
    }
    try expect.equal(@as(usize, 20), drawn);
    try expect.equal(ErrorCode.enhance_your_calm, s2.closed_with);
}

test "frames under way to a stream this end reset are dropped, their data given back and their fields decoded" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    var server: Connection = .init(.server, .{}, .{}, sm.memory());
    var out_buf: [512]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var sent_buf: [8 << 10]u8 = undefined;
    var sent: Io.Writer = .fixed(&sent_buf);
    var scratch: [128]u8 = undefined;
    var events: [512]?Event = undefined;
    const id = try client.open();
    try client.writeHeaders(&sent, id, &.{.{ .name = ":method", .value = "POST" }}, false, &scratch);
    _ = try feed(&server, &out, sent.buffered(), &events);
    try server.reset(&out, id, .no_error);
    out.end = 0;
    sent.end = 0;
    const total = server.recv_window;
    // More frames than the peer may reset streams, then a trailer section
    // whose field the next request's names again.
    for (0..300) |_| _ = try client.writeData(&sent, id, "body", false);
    const again = [_]hpack.Field{.{ .name = "x-sum", .value = "1" }};
    try client.writeHeaders(&sent, id, &again, true, &scratch);
    const dropped = try feed(&server, &out, sent.buffered(), &events);
    for (events[0..dropped]) |event| try testing.expect(event == null);
    try expect.equal(@as(usize, 0), out.end);
    try expect.equal(total, server.recv_window + @as(i64, @intCast(server.recv_unacked)));
    sent.end = 0;
    try client.writeHeaders(&sent, try client.open(), &again, true, &scratch);
    _ = try feed(&server, &out, sent.buffered(), &events);
    try testing.expectEqualStrings("x-sum", events[0].?.headers.fields[0].name);
}

test "a connection opens no stream once its identifiers are spent" {
    var cm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    client.next_stream = std.math.maxInt(u31) - 2;
    for ([_]u31{ std.math.maxInt(u31) - 2, std.math.maxInt(u31) }) |id| {
        try testing.expect(client.opens());
        try expect.equal(id, try client.open());
    }
    try testing.expect(!client.opens());
    try expect.failure(error.GoingAway, client.open());
}

test "a stream's data is as long as its head declared when a trailer section ends it" {
    for ([_]struct { sent: []const u8, whole: bool }{ .{ .sent = "body", .whole = true }, .{ .sent = "bod", .whole = false }, .{ .sent = "", .whole = false } }) |case| {
        var cm: TestMemory = .{};
        var sm: TestMemory = .{};
        var client: Connection = .init(.client, .{}, .{}, cm.memory());
        var server: Connection = .init(.server, .{}, .{}, sm.memory());
        var out_buf: [256]u8 = undefined;
        var out: Io.Writer = .fixed(&out_buf);
        var sent_buf: [256]u8 = undefined;
        var sent: Io.Writer = .fixed(&sent_buf);
        var scratch: [128]u8 = undefined;
        var events: [4]?Event = undefined;
        const id = try client.open();
        try client.writeHeaders(&sent, id, &.{.{ .name = ":method", .value = "POST" }}, false, &scratch);
        _ = try feed(&server, &out, sent.buffered(), &events);
        server.stream(id).?.content_length = 4;
        sent.end = 0;
        _ = try client.writeData(&sent, id, case.sent, false);
        try client.writeHeaders(&sent, id, &.{.{ .name = "x-sum", .value = "1" }}, true, &scratch);
        const n = try feed(&server, &out, sent.buffered(), &events);
        const last = events[n - 1].?;
        if (case.whole) {
            try testing.expect(last.headers.end_stream);
        } else {
            try expect.equal(ErrorCode.protocol_error, last.reset_sent.code);
        }
    }
}

test "a header list past the limit opens its stream to be answered, and the next one's fields are as they were sent" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    var server: Connection = .init(.server, .{}, .{}, sm.memory());
    var out_buf: [1024]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var sent_buf: [1024]u8 = undefined;
    var sent: Io.Writer = .fixed(&sent_buf);
    var scratch: [512]u8 = undefined;
    var events: [4]?Event = undefined;
    // One field more than the server has room for, the last one indexed.
    var many: [33]hpack.Field = @splat(.{ .name = "x-a", .value = "1" });
    many[32] = .{ .name = "x-last", .value = "v" };
    const large = try client.open();
    try client.writeHeaders(&sent, large, &many, true, &scratch);
    try client.writeHeaders(&sent, try client.open(), many[32..], true, &scratch);
    try expect.equal(@as(usize, 2), try feed(&server, &out, sent.buffered(), &events));
    try expect.equal(large, events[0].?.headers_too_large.stream);
    try testing.expect(events[0].?.headers_too_large.end_stream);
    try server.writeHeaders(&out, large, &.{.{ .name = ":status", .value = "431" }}, true, &scratch);
    try expect.equal(StreamState.closed, server.stream(large).?.state);
    const got = events[1].?.headers.fields;
    try expect.equal(@as(usize, 1), got.len);
    try testing.expectEqualStrings("x-last", got[0].name);
    try testing.expectEqualStrings("v", got[0].value);
}

test "a header list past the limit on a stream under way ends it without saying it was not processed" {
    var p: Pair = undefined;
    p.init(.{});
    const many: [33]hpack.Field = @splat(.{ .name = "x-a", .value = "1" });
    // A trailer section, and a response.
    const id = try p.request();
    try p.client.writeHeaders(&p.sent, id, &many, true, &p.scratch);
    const events = try p.serve();
    try expect.equal(ErrorCode.enhance_your_calm, events[1].?.reset_sent.code);
    p.out.end = 0;
    const answered = try p.request();
    _ = try p.serve();
    try p.server.writeHeaders(&p.out, answered, &many, true, &p.scratch);
    var back: [64]u8 = undefined;
    var ignored: Io.Writer = .fixed(&back);
    var got: [4]?Event = undefined;
    try expect.equal(@as(usize, 1), try feed(&p.client, &ignored, p.out.buffered(), &got));
    try expect.equal(ErrorCode.enhance_your_calm, got[0].?.reset_sent.code);
}

test "a head its scratch has no room for is refused with the connection as it was" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var client: Connection = .init(.client, .{}, .{}, cm.memory());
    var server: Connection = .init(.server, .{}, .{}, sm.memory());
    var out_buf: [1024]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var sent_buf: [1024]u8 = undefined;
    var sent: Io.Writer = .fixed(&sent_buf);
    var scratch: [128]u8 = undefined;
    var events: [4]?Event = undefined;
    const long: [200]u8 = @splat('`');
    const id = try client.open();
    // The first field would be in the table by the time the second fails.
    try expect.failure(error.WriteFailed, client.writeHeaders(&sent, id, &.{ .{ .name = "x-a", .value = "1" }, .{ .name = "x-long", .value = &long } }, true, &scratch));
    try expect.equal(@as(usize, 0), sent.end);
    try client.writeHeaders(&sent, id, &.{.{ .name = "x-a", .value = "1" }}, true, &scratch);
    try expect.equal(@as(usize, 1), try feed(&server, &out, sent.buffered(), &events));
    const got = events[0].?.headers.fields;
    try expect.equal(@as(usize, 1), got.len);
    try testing.expectEqualStrings("x-a", got[0].name);
    try testing.expectEqualStrings("1", got[0].value);
}

/// Two connections, the client's frames in `sent` for the server and the
/// server's in `out`.
const Pair = struct {
    client_memory: TestMemory = .{},
    server_memory: TestMemory = .{},
    client: Connection = undefined,
    server: Connection = undefined,
    sent_buffer: [4096]u8 = undefined,
    out_buffer: [4096]u8 = undefined,
    sent: Io.Writer = undefined,
    out: Io.Writer = undefined,
    scratch: [512]u8 = undefined,
    events: [32]?Event = undefined,

    fn init(p: *Pair, limits: Limits) void {
        p.* = .{};
        p.client = .init(.client, .{}, .{}, p.client_memory.memory());
        p.server = .init(.server, .{}, limits, p.server_memory.memory());
        p.sent = .fixed(&p.sent_buffer);
        p.out = .fixed(&p.out_buffer);
    }

    /// A request's head on a stream of its own, its data to come.
    fn request(p: *Pair) !u31 {
        const id = try p.client.open();
        try p.client.writeHeaders(&p.sent, id, &.{.{ .name = ":method", .value = "POST" }}, false, &p.scratch);
        return id;
    }

    /// Have the client take what the server said.
    fn hear(p: *Pair) !void {
        _ = try feed(&p.client, &p.sent, p.out.buffered(), &p.events);
        p.out.end = 0;
    }

    /// What the server makes of what the client sent.
    fn serve(p: *Pair) ![]?Event {
        const n = try feed(&p.server, &p.out, p.sent.buffered(), &p.events);
        p.sent.end = 0;
        return p.events[0..n];
    }
};

/// How many streams are open on the peer's count or this end's, by a look at
/// each.
fn openByLook(c: *const Connection, peer: bool) u32 {
    var n: u32 = 0;
    for (c.streams) |s| {
        if (counts(s.state) and c.peers(s.id) == peer) n += 1;
    }
    return n;
}

test "the streams counted open are the streams open, whatever ends them" {
    var p: Pair = undefined;
    p.init(.{ .max_concurrent_streams = 6, .max_resets = 10_000 });
    var random: std.Random.DefaultPrng = .init(9113);
    const r = random.random();
    var ids: [6]u31 = undefined;
    var open_ids: std.ArrayList(u31) = .initBuffer(&ids);
    for (0..2000) |_| {
        if (open_ids.items.len < ids.len and r.boolean()) {
            open_ids.appendAssumeCapacity(try p.request());
            _ = try p.serve();
        } else if (open_ids.items.len != 0) {
            const id = open_ids.swapRemove(r.uintLessThan(usize, open_ids.items.len));
            switch (r.uintLessThan(u8, 4)) {
                // Ended both ways, and forgotten at both ends.
                0 => {
                    _ = try p.client.writeData(&p.sent, id, "", true);
                    _ = try p.serve();
                    try p.server.writeHeaders(&p.out, id, &.{.{ .name = ":status", .value = "200" }}, true, &p.scratch);
                },
                1 => try p.server.reset(&p.out, id, .internal_error),
                2 => {
                    try p.client.reset(&p.sent, id, .cancel);
                    _ = try p.serve();
                },
                // Forgotten while open.
                else => {},
            }
            p.server.release(id);
            p.client.release(id);
        }
        p.out.end = 0;
        for ([_]*const Connection{ &p.client, &p.server }) |c| {
            try expect.equal(openByLook(c, true), c.open_peers);
            try expect.equal(openByLook(c, false), c.open_own);
        }
    }
}

test "a new stream is opened without a look at every slot and every reset" {
    var p: Pair = undefined;
    p.init(.{});
    testing_only.looked = 0;
    const id = try p.request();
    _ = try p.serve();
    // At each end the slot it takes, and the client's own on it.
    try testing.expect(testing_only.looked <= 4);
    testing_only.looked = 0;
    try expect.equal(@as(usize, 1), try p.client.writeData(&p.sent, id, "x", false));
    try expect.equal(@as(usize, 1), testing_only.looked);
    // One reset is one to look at, for a stream there was.
    try p.server.reset(&p.out, id, .no_error);
    testing_only.looked = 0;
    _ = try p.request();
    p.sent.end = 0;
    try testing.expect(testing_only.looked <= 4);
}

test "a header block whole in its frame is decoded there, and one in two is gathered" {
    var p: Pair = undefined;
    p.init(.{});
    @memset(p.server.block, 0xaa);
    _ = try p.request();
    const events = try p.serve();
    try testing.expectEqualStrings("POST", events[0].?.headers.fields[0].value);
    try testing.expect(std.mem.allEqual(u8, p.server.block, 0xaa));
}

test "a stream this end reset is reset once, whatever was still on its way" {
    // Forgotten with its reset, or still kept.
    for ([_]bool{ true, false }) |released| {
        var p: Pair = undefined;
        p.init(.{});
        const id = try p.request();
        _ = try p.serve();
        try p.server.reset(&p.out, id, .no_error);
        if (released) p.server.release(id);
        const written = p.out.end;
        const total = p.server.recv_window + @as(i64, @intCast(p.server.recv_unacked));
        for (0..10) |_| _ = try p.client.writeData(&p.sent, id, "late", false);
        for (try p.serve()) |event| try testing.expect(event == null);
        try expect.equal(written, p.out.end);
        try expect.equal(total, p.server.recv_window + @as(i64, @intCast(p.server.recv_unacked)));
    }
    // A stream its peer ended is reset for what comes after, once too.
    var p: Pair = undefined;
    p.init(.{});
    const id = try p.request();
    _ = try p.client.writeData(&p.sent, id, "all", true);
    for (0..3) |_| try h2.writeFrame(&p.sent, .{ .len = 4, .type = .data, .flags = 0, .stream = id }, &.{"more"});
    const events = try p.serve();
    try expect.equal(ErrorCode.stream_closed, events[2].?.reset_sent.code);
    try testing.expect(events[3] == null and events[4] == null);
}

test "trailers on a stream this end did not take, or reset, end nothing, and its table reads them" {
    const trailers = [_]hpack.Field{.{ .name = "x-sum", .value = "sixteen" }};
    // Reset and forgotten; refused as one too many; past a GOAWAY.
    for ([_]enum { reset, refused, going }{ .reset, .refused, .going }) |how| {
        var p: Pair = undefined;
        p.init(.{ .max_concurrent_streams = if (how == .refused) 1 else 100 });
        const first = try p.request();
        _ = try p.serve();
        if (how == .going) try p.server.goaway(&p.out, .no_error);
        const id = if (how == .reset) first else try p.request();
        _ = try p.serve();
        if (how == .reset) {
            try p.server.reset(&p.out, id, .no_error);
            p.server.release(id);
        }
        const written = p.out.end;
        _ = try p.client.writeData(&p.sent, id, "late", false);
        try p.client.writeHeaders(&p.sent, id, &trailers, true, &p.scratch);
        for (try p.serve()) |event| try testing.expect(event == null);
        try expect.equal(written, p.out.end);
        try expect.equal(@as(i64, 65535), p.server.recv_window + @as(i64, @intCast(p.server.recv_unacked)));
        // The same field on a stream that lives, from the table.
        const living = if (how == .reset) try p.request() else first;
        try p.client.writeHeaders(&p.sent, living, &trailers, true, &p.scratch);
        const events = try p.serve();
        try testing.expectEqualStrings("sixteen", events[events.len - 1].?.headers.fields[0].value);
    }
}

test "a GOAWAY after another names the same last stream, whatever the peer opened between" {
    var p: Pair = undefined;
    p.init(.{});
    const last = try p.request();
    _ = try p.serve();
    try p.server.goaway(&p.out, .no_error);
    _ = try p.request();
    _ = try p.serve();
    p.out.end = 0;
    try p.server.goaway(&p.out, .protocol_error);
    try expect.equal(last, (try h2.Goaway.parse(p.out.buffered()[h2.head_len..])).last_stream);
}

test "a stream its peer ended takes no more header blocks" {
    var p: Pair = undefined;
    p.init(.{});
    const id = try p.client.open();
    const get = [_]hpack.Field{.{ .name = ":method", .value = "GET" }};
    try p.client.writeHeaders(&p.sent, id, &get, true, &p.scratch);
    // Its head again, as the frame that carried it.
    const again = p.sent.end;
    @memcpy(p.sent_buffer[again..][0..again], p.sent_buffer[0..again]);
    p.sent.end = 2 * again;
    try expect.failure(error.ConnectionError, p.serve());
    try expect.equal(ErrorCode.stream_closed, p.server.closed_with);
}

test "the last stream number is used, and no stream is opened after it" {
    var p: Pair = undefined;
    p.init(.{});
    p.client.next_stream = std.math.maxInt(u31);
    const id = try p.request();
    try expect.equal(@as(u31, std.math.maxInt(u31)), id);
    try testing.expect(!p.client.opens());
    try expect.failure(error.GoingAway, p.client.open());
    // The stream is one it opened: its response is read.
    _ = try p.serve();
    try p.server.writeHeaders(&p.out, id, &.{.{ .name = ":status", .value = "200" }}, true, &p.scratch);
    const n = try feed(&p.client, &p.sent, p.out.buffered(), &p.events);
    try testing.expect(p.events[n - 1].?.headers.end_stream);
}

test "a peer's resets count against its limit when they close a stream" {
    var p: Pair = undefined;
    p.init(.{ .max_resets = 2 });
    const id = try p.request();
    _ = try p.serve();
    // The first closes the stream; the rest find it closed, or forgotten.
    for (0..3) |_| try p.client.reset(&p.sent, id, .cancel);
    _ = try p.serve();
    p.server.release(id);
    for (0..3) |_| try p.client.reset(&p.sent, id, .cancel);
    _ = try p.serve();
    try p.client.reset(&p.sent, try p.request(), .cancel);
    _ = try p.serve();
    try p.client.reset(&p.sent, try p.request(), .cancel);
    try expect.failure(error.ConnectionError, p.serve());
    try expect.equal(ErrorCode.enhance_your_calm, p.server.closed_with);
}

test "fuzz: any frames after the preface are taken or end the connection, and nothing more" {
    const shakedown = @import("shakedown");
    const inputs = @import("../../testing/inputs.zig");
    const seeds = [_][]const u8{
        "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x64",
        "\x00\x00\x05\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x80",
        "\x00\x00\x04\x00\x01\x00\x00\x00\x01body\x00\x00\x08\x06\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08",
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x04\x03\x00\x00\x00\x01\x00\x00\x00\x08",
    };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [512]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 96);
            var m: TestMemory = .{};
            var server: Connection = .init(.server, .{ .max_concurrent_streams = 4 }, .{ .max_concurrent_streams = 4 }, m.memory());
            var out_buf: [16 << 10]u8 = undefined;
            var out: Io.Writer = .fixed(&out_buf);
            var at: usize = 0;
            while (at + h2.head_len <= bytes.len) {
                const h = Head.parse(bytes[at..][0..h2.head_len]);
                const end = @min(bytes.len, at + h2.head_len + h.len);
                const payload = bytes[at + h2.head_len .. end];
                at = end;
                out.end = 0;
                const event = server.receive(&out, h, payload) catch break;
                // What a stream's reader would take, given back.
                if (event) |e| switch (e) {
                    .data => |d| server.giveBack(&out, d.stream, d.bytes.len) catch break,
                    else => {},
                };
                // Every byte that came is given back once, whoever it was for.
                try expect.equal(@as(i64, 65535), server.recv_window + @as(i64, @intCast(server.recv_unacked)));
            }
        }
    }.one, .{});
}

test "a stream receives until its peer ends it, and sends until it ends it itself" {
    const Case = struct { state: StreamState, receives: bool, sends: bool };
    for ([_]Case{
        .{ .state = .idle, .receives = false, .sends = false },
        .{ .state = .open, .receives = true, .sends = true },
        .{ .state = .half_closed_local, .receives = true, .sends = false },
        .{ .state = .half_closed_remote, .receives = false, .sends = true },
        .{ .state = .closed, .receives = false, .sends = false },
    }) |case| {
        try expect.equal(case.receives, receives(case.state));
        try expect.equal(case.sends, sends(case.state));
    }
    // Both ends, in either order, close it; a reset closes it from any open state.
    try expect.equal(StreamState.closed, Lifecycle.next(Lifecycle.next(.open, .end_local).?, .end_remote).?);
    try expect.equal(StreamState.closed, Lifecycle.next(Lifecycle.next(.open, .end_remote).?, .end_local).?);
    try expect.equal(null, Lifecycle.next(.closed, .reset));
}
