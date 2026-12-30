//! A WebSocket connection (RFC 6455) over the stream an HTTP upgrade left:
//! messages read as streams of their own, across fragments and with control
//! frames between them answered, and written whole or in pieces.
//!
//! One task reads and one writes at a time; the two may be different tasks.
//! A ping is answered with a pong and a close with a close, on the reading
//! task, the turn to write shared with the writer's frames. Text is checked as
//! UTF-8 as it arrives, failing at the frame that breaks it (1007). A frame
//! or message past its limit is refused with 1009, and anything RFC 6455
//! forbids (a reserved bit or opcode, an unmasked frame from a client, a
//! masked one from a server, a long or fragmented control frame, a lone
//! continuation) with 1002. With permessage-deflate negotiated (RFC 7692),
//! messages are compressed and decompressed by warp, with or without
//! context takeover as agreed.
//!
//! No task watches the connection: with `ping_interval` set, a reader that
//! waits that long for a frame sends a ping, and closes after twice that.
//! Within a frame, where no pong can come, it closes after twice that alone.
//! A peer that takes nothing of what is written for twice the interval ends
//! the connection too, whichever task is writing.
//! An interval the `Io` cannot keep (no bounded wait for a frame) is
//! refused with `ConcurrencyUnavailable` when the connection is made, and
//! never left to a reader that just reads.
//!
//! A connection must not move once it is used.

const std = @import("std");
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const warp = @import("warp");
const Compressor = @import("Compressor.zig");
const Writing = @import("Writing.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const ws = wire.ws;
const span = @import("../span.zig");
const Timed = @import("../net/Timed.zig");

const Conn = @This();

gpa: Allocator,
role: Role,
transport: Transport,
options: Options,
/// The permessage-deflate parameters agreed, if any.
deflate: ?ws.Deflate,
/// Private: what the reading task keeps.
reading: Reading = .{},
/// Private: where a message's compressor comes from when each message starts
/// with a fresh history: the server's own, for a connection it accepted. Null
/// makes one for each message.
compressors: ?*Compressor.Pool = null,
/// Private: the turn to write a frame, one task's at a time. Taken by
/// `takeTurn`, and held while the stream is written.
turn: Io.Semaphore = .{ .permits = 1 },
/// Private: what writers share, whoever has the turn.
writing: Writing = .{},
/// Private: a close frame was sent.
close_sent: sync.Latch = .init(.clear),
/// Private: a message's first frames went and its rest cannot: only
/// control frames may follow them (RFC 6455 §5.4).
cut: sync.Latch = .init(.clear),
/// The close the peer sent, once it has: its code (1005 when it gave
/// none) and reason.
peer_close: ?PeerClose = null,
/// Why the connection failed, once it has: the close code sent for it.
failure: ?u16 = null,
/// The message being read, whose reader `next` handed out.
message: Message = undefined,
/// Private: the message reader's buffer for what the connection reads itself (`readMessage`,
/// the close's drain, a skipped message's rest), so it never keeps a caller's.
read_buffer: [4096]u8 = undefined,
/// Private: the `Io` of the reading task, for the message reader, which
/// cannot take one per call.
read_io: Io = undefined,
/// Private: when the stream was last told its reads end (`bound`).
read_by: ?Io.Timestamp = null,
/// Private: while `close` waits for the peer's, when it gives up.
close_by: ?Io.Timestamp = null,

/// Which end of the connection this is: a client masks what it sends,
/// and a server refuses what is not masked.
pub const Role = enum { client, server };

/// What a message holds.
pub const Kind = enum { text, binary };

pub const PeerClose = struct {
    code: u16,
    reason_buffer: [123]u8 = undefined,
    reason_len: u8 = 0,

    pub fn reason(p: *const PeerClose) []const u8 {
        return p.reason_buffer[0..p.reason_len];
    }
};

/// How a connection reads and limits.
pub const Options = struct {
    /// The largest message, decompressed: past it, the connection closes
    /// with 1009.
    max_message: aegis.units.Bytes(u64) = .literal("16MiB"),
    /// The largest frame on the wire.
    max_frame: aegis.units.Bytes(u64) = .literal("16MiB"),
    /// How long `close` takes: for its own close to go, behind a frame
    /// another task is writing, and for the peer's to come. A close sent for
    /// the peer's, or for what the peer broke, is given up after it too.
    close_timeout: Io.Duration = .fromSeconds(5),
    /// Ping after this much silence, and close after twice it; null never
    /// pings. A peer silent within a frame is not pinged, since it could not
    /// answer, and is closed after twice it too. A write the peer takes
    /// nothing of for twice it fails with `TimedOut`, and the connection
    /// with it.
    ping_interval: ?Io.Duration = null,
    /// The level messages are compressed at, 1-9, when compression is
    /// agreed.
    deflate_level: u4 = 6,
};

/// The stream under the connection and what it can do. It is the
/// connection's own field: a function finds the connection, and what holds
/// the connection, by `@fieldParentPtr`.
pub const Transport = struct {
    reader: *Io.Reader,
    writer: *Io.Writer,
    /// Push what was written to the peer.
    flushFn: *const fn (t: *Transport, io: Io) Io.Writer.Error!void,
    /// Wait up to `timeout`, or with `.none` for as long as it takes, for
    /// something to read, without ending the stream when nothing comes.
    readableFn: *const fn (t: *Transport, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness,
    /// Whether the read that the reader just reported failed did for a
    /// cancelation; the reading task asks.
    readCanceledFn: *const fn (t: *Transport) bool,
    /// The same of a write or a flush; the writing task asks.
    writeCanceledFn: *const fn (t: *Transport) bool,
    /// End every read from here on at `until`, on the awake clock, or at
    /// none; a stream a read ran out on is read no more. Null for a stream
    /// that cannot: `ping_interval` and `close_timeout` then bound the wait
    /// for a frame, and not a wait within one.
    readByFn: ?*const fn (t: *Transport, until: ?Io.Timestamp) void = null,
    /// End every write from here on that waits `silence` with the peer
    /// taking nothing, or past `until` on the awake clock, or none; a stream
    /// a write ran out on is written no more. Null for a stream that cannot:
    /// `ping_interval` and `close_timeout` then bound no write.
    boundWritesFn: ?*const fn (t: *Transport, silence: ?Io.Duration, until: ?Io.Timestamp) void = null,
    /// Whether the write that just failed ran out of the time
    /// `boundWritesFn` gave it; null for a stream that cannot say.
    timedOutFn: ?*const fn (t: *Transport) bool = null,
};

/// Why a read failed.
pub const ReadError = error{
    /// The peer broke the protocol, or a limit; `failure` holds the close
    /// code sent.
    ProtocolError,
    /// The stream failed or ended without a close.
    ConnectionFailed,
    /// Nothing came within twice `ping_interval`.
    TimedOut,
    /// The `Io` cannot wait a bounded time for a frame, which
    /// `ping_interval` needs.
    ConcurrencyUnavailable,
    Canceled,
    OutOfMemory,
};

/// Why a write failed.
pub const WriteError = Writing.WriteError;

pub const Reading = struct {
    /// The frame being read.
    header: ws.Header = .{ .opcode = .continuation, .len = 0 },
    /// Its payload bytes still to come, and how many have.
    remaining: u64 = 0,
    offset: u64 = 0,
    /// A message is open: its frames are being read.
    open: bool = false,
    kind: Kind = .binary,
    compressed: bool = false,
    total: u64 = 0,
    utf8: ws.Utf8 = .{},
    /// How much of the sync-flush tail a compressed message's end feeds
    /// the decoder has gone through it.
    tail_fed: u8 = 0,
    /// Where the decoder of a compressed message stopped last: `done` after a
    /// final block, which leaves none open for the tail to end.
    decoded: warp.Inflate.Status = .need_input,
    /// Payload bytes at the front of the stream's buffer already unmasked.
    clear: usize = 0,
    /// Why a read of the message failed; every later one fails with it.
    failed: ?ReadError = null,
    /// What the peer sent was refused (`fail`): nothing after it is read.
    refused: bool = false,
    inflate: ?*Inflater = null,
};

/// A compressed message's decoder (permessage-deflate, RFC 7692) and its
/// 32 KiB window, kept across the message's frames.
pub const Inflater = struct {
    state: warp.Inflate,
    window: [32 << 10]u8,
};

/// A connection over `transport`, as `role`, with `deflate` the
/// parameters agreed, if any.
pub fn init(gpa: Allocator, role: Role, transport: Transport, options: Options, deflate: ?ws.Deflate) Conn {
    return .{ .gpa = gpa, .role = role, .transport = transport, .options = options, .deflate = deflate };
}

/// `ConcurrencyUnavailable` when `ping_interval` is set and the `Io`
/// cannot wait a bounded time for a frame, which the interval needs: asked
/// once, as the connection is made, so it is refused there and never left
/// to a reader that just reads.
pub fn keepsPingInterval(c: *Conn, io: Io) error{ ConcurrencyUnavailable, Canceled }!void {
    if (c.options.ping_interval == null) return;
    if (try c.transport.readableFn(&c.transport, io, span.within(.zero)) == .unbounded) return error.ConcurrencyUnavailable;
}

/// Free what the connection holds. The stream under it is its owner's to
/// close.
pub fn deinit(c: *Conn) void {
    if (c.reading.inflate) |i| c.gpa.destroy(i);
    const w = &c.writing;
    if (w.deflate) |d| d.destroy();
    w.scratch.deinit(c.gpa);
    w.compressed.deinit(c.gpa);
    w.gathered.deinit(c.gpa);
    c.* = undefined;
}

/// A message being read: its kind, and its payload through `reader`.
pub const Message = struct {
    kind: Kind,
    conn: *Conn,
    interface: Io.Reader,

    /// The payload, decompressed and, for text, checked as UTF-8 as it
    /// comes. A read that fails says why in the connection's `failure`.
    pub fn reader(m: *Message) *Io.Reader {
        return &m.interface;
    }
};

/// The next message, answering the control frames before it; null once
/// the peer closed, its close answered. The previous message's unread
/// payload is skipped. `buffer` is the message reader's own. After what the
/// peer sent was refused, `error.ProtocolError` every time: what follows is
/// not read.
pub fn next(c: *Conn, io: Io, buffer: []u8) ReadError!?*Message {
    c.read_io = io;
    if (c.reading.refused) return error.ProtocolError;
    if (c.reading.open) {
        // What the previous message's reader holds is dropped unread: its buffer was its
        // caller's, which may be gone. The rest is drained through the connection's own.
        c.message.interface.buffer = &c.read_buffer;
        c.message.interface.seek = 0;
        c.message.interface.end = 0;
        // A message whose decoder there was no memory for is skipped once
        // there is, through the decoder all the same: the messages after it
        // may reach back into it.
        if (c.reading.compressed and c.reading.inflate == null) try c.startInflate();
        var discard: [512]u8 = undefined;
        var r = &c.message.interface;
        while (true) {
            _ = r.readSliceShort(&discard) catch return c.readError();
            if (!c.reading.open) break;
        }
    }
    while (true) {
        if (c.peer_close != null) return null;
        const h = try c.readHeader(io);
        switch (h.opcode) {
            .ping, .pong, .close => {
                if (try c.control(io, h)) |_| return null;
            },
            .text, .binary => {
                c.reading.open = true;
                c.reading.kind = if (h.opcode == .text) .text else .binary;
                c.reading.compressed = h.rsv1;
                c.reading.total = 0;
                c.reading.utf8 = .{};
                c.reading.tail_fed = 0;
                c.reading.decoded = .need_input;
                c.reading.clear = 0;
                c.reading.failed = null;
                // Set before anything here can fail: a message left open is
                // skipped through it.
                c.message = .{
                    .kind = c.reading.kind,
                    .conn = c,
                    .interface = .{ .vtable = &.{ .stream = streamMessage }, .buffer = buffer, .seek = 0, .end = 0 },
                };
                if (h.rsv1) try c.startInflate();
                return &c.message;
            },
            .continuation => return c.fail(io, ws.Close.protocol_error),
            _ => unreachable, // unreachable: `readHeader` refuses unknown opcodes
        }
    }
}

/// A message read whole.
pub const WholeMessage = struct {
    kind: Kind,
    /// Its payload, decompressed: the caller's to free.
    bytes: []u8,
};

/// Why `readMessage` failed.
pub const ReadMessageError = ReadError || error{
    /// The message is longer than the limit given. The connection goes on:
    /// what is left of it is skipped by the next read.
    StreamTooLong,
};

/// The next message whole, at most `limit` bytes, its bytes in `gpa`; null
/// once the peer closed.
pub fn readMessage(c: *Conn, gpa: Allocator, io: Io, limit: Io.Limit) ReadMessageError!?WholeMessage {
    const m = try c.next(io, &c.read_buffer) orelse return null;
    const bytes = m.reader().allocRemaining(gpa, limit) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.StreamTooLong => error.StreamTooLong,
        error.ReadFailed => c.readError(),
    };
    return .{ .kind = m.kind, .bytes = bytes };
}

/// Why the message's reader failed, which says `error.ReadFailed` alone.
fn readError(c: *const Conn) ReadError {
    return c.reading.failed orelse aegis.assert.never("the message's reader keeps why it failed");
}

/// A control frame's write failing under a read.
fn answerFailed(err: WriteError) ReadError {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.TimedOut => error.TimedOut,
        error.OutOfMemory => error.OutOfMemory,
        error.ConnectionFailed, error.Closed, error.PayloadTooLarge => error.ConnectionFailed,
    };
}

/// Read a frame head, waiting with pings when `ping_interval` asks, and
/// check it against the protocol and the limits.
fn readHeader(c: *Conn, io: Io) ReadError!ws.Header {
    const in = c.transport.reader;
    if (in.bufferedLen() == 0) try c.waitForFrame(io);
    while (true) {
        const parsed = ws.parseHeader(in.buffered()) catch return c.fail(io, ws.Close.protocol_error);
        if (parsed) |p| {
            const h, const size = p;
            in.toss(size);
            try c.check(io, h);
            c.reading.header = h;
            c.reading.remaining = h.len;
            c.reading.offset = 0;
            c.reading.clear = 0;
            return h;
        }
        try c.more(io);
    }
}

/// Read more of the stream into its reader's buffer.
fn more(c: *Conn, io: Io) ReadError!void {
    c.bound(io);
    c.transport.reader.fillMore() catch |err| return c.lost(io, err);
}

/// Bound the stream's next read: by the time `close` gives up, or by twice
/// `ping_interval` from now.
fn bound(c: *Conn, io: Io) void {
    const readBy = c.transport.readByFn orelse return;
    c.read_by = c.close_by orelse if (c.options.ping_interval) |interval|
        span.after(span.after(Io.Clock.awake.now(io), interval), interval)
    else
        null;
    readBy(&c.transport, c.read_by);
}

/// Wait for the next frame: with `ping_interval`, a ping after one interval
/// of silence and a close after the second; while closing, for what `close`
/// has left.
fn waitForFrame(c: *Conn, io: Io) ReadError!void {
    if (c.close_by) |until| {
        if (!span.before(Io.Clock.awake.now(io), until)) return error.TimedOut;
        return switch (try c.transport.readableFn(&c.transport, io, .{ .deadline = .{ .raw = until, .clock = .awake } })) {
            .ready => {},
            .timed_out => error.TimedOut,
            // Never left to read unbounded.
            .unbounded => error.ConcurrencyUnavailable,
        };
    }
    const interval = c.options.ping_interval orelse return;
    // An `Io` that cannot wait a bounded time is refused, never left to
    // just read (`keepsPingInterval` refused it at the start where it could
    // tell).
    switch (try c.transport.readableFn(&c.transport, io, span.within(interval))) {
        .ready => return,
        .unbounded => return error.ConcurrencyUnavailable,
        .timed_out => {},
    }
    c.sendControl(io, .ping, "", .{ .silence = interval }) catch |err| return switch (err) {
        // The peer takes nothing either.
        error.TimedOut => c.silent(io),
        else => |e| answerFailed(e),
    };
    switch (try c.transport.readableFn(&c.transport, io, span.within(interval))) {
        .ready => return,
        .unbounded => return error.ConcurrencyUnavailable,
        .timed_out => {},
    }
    return c.silent(io);
}

/// How long a close to a peer that fell silent may take to go.
const last_word = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();

/// The peer was silent for longer than the connection waits.
fn silent(c: *Conn, io: Io) ReadError {
    // Its close did not come in time, and this end's went already.
    if (c.close_by != null) return error.TimedOut;
    if (c.failure == null) c.failure = ws.Close.going_away;
    // The peer is gone or silent, and the close a courtesy, which waits for
    // no one; a cancel that stops it is the read's answer.
    c.sendClose(io, ws.Close.going_away, "", last_word) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.ConnectionFailed, error.TimedOut, error.Closed, error.PayloadTooLarge, error.OutOfMemory => {},
    };
    return error.TimedOut;
}

/// A read of the stream ended without bytes: at the stream's end, or failed,
/// by the time it was given (`bound`) among others.
fn lost(c: *Conn, io: Io, err: Io.Reader.Error) ReadError {
    return switch (err) {
        error.EndOfStream => {
            if (c.failure == null) c.failure = ws.Close.abnormal;
            return error.ConnectionFailed;
        },
        error.ReadFailed => {
            const is_canceled = c.transport.readCanceledFn(&c.transport);
            if (!is_canceled) if (c.read_by) |until| {
                if (!span.before(Io.Clock.awake.now(io), until)) return c.silent(io);
            };
            if (c.failure == null) c.failure = ws.Close.abnormal;
            return if (is_canceled) error.Canceled else error.ConnectionFailed;
        },
    };
}

/// RFC 6455's rules for a frame head, and the limits.
fn check(c: *Conn, io: Io, h: ws.Header) ReadError!void {
    if (h.rsv2 or h.rsv3) return c.fail(io, ws.Close.protocol_error);
    if (!h.opcode.known()) return c.fail(io, ws.Close.protocol_error);
    const masked = h.mask != null;
    if (masked != (c.role == .server)) return c.fail(io, ws.Close.protocol_error);
    if (h.opcode.control()) {
        if (!h.fin or h.len > 125 or h.rsv1) return c.fail(io, ws.Close.protocol_error);
        return;
    }
    if (h.rsv1 and (c.deflate == null or h.opcode == .continuation)) return c.fail(io, ws.Close.protocol_error);
    if (aegis.units.Bytes(u64).fromRaw(h.len).compare(c.options.max_frame) == .gt) return c.fail(io, ws.Close.too_big);
}

/// A control frame: a ping answered, a pong taken, a close answered. The
/// close's code, when the frame was one.
fn control(c: *Conn, io: Io, h: ws.Header) ReadError!?u16 {
    var payload: [125]u8 = undefined;
    const n: usize = @intCast(h.len); // safe: a control frame is at most 125 bytes, checked
    try c.readPayload(io, payload[0..n]);
    switch (h.opcode) {
        .ping => {
            c.pong(io, payload[0..n]) catch |err| switch (err) {
                // A close already went: the pong is moot.
                error.Closed => {},
                else => return answerFailed(err),
            };
            return null;
        },
        .pong => return null,
        .close => {
            var peer: PeerClose = .{ .code = ws.Close.no_status };
            if (n == 1) return c.fail(io, ws.Close.protocol_error);
            if (n >= 2) {
                peer.code = std.mem.readInt(u16, payload[0..2], .big);
                if (!ws.Close.sendable(peer.code)) return c.fail(io, ws.Close.protocol_error);
                const reason = payload[2..n];
                if (!std.unicode.utf8ValidateSlice(reason)) return c.fail(io, ws.Close.invalid_payload);
                @memcpy(peer.reason_buffer[0..reason.len], reason);
                peer.reason_len = @intCast(reason.len);
            }
            c.peer_close = peer;
            // Answer with the same code, unless one went already.
            const answer = if (peer.code == ws.Close.no_status) ws.Close.normal else peer.code;
            c.sendClose(io, answer, "", c.options.close_timeout) catch |err| switch (err) {
                error.Closed => {},
                else => return answerFailed(err),
            };
            return peer.code;
        },
        else => unreachable, // unreachable: called for control frames
    }
}

/// Read the current frame's whole payload into `out`, unmasked.
fn readPayload(c: *Conn, io: Io, out: []u8) ReadError!void {
    aegis.assert.invariant(out.len == c.reading.remaining, "out.len == c.reading.remaining");
    if (c.transport.reader.bufferedLen() < out.len) c.bound(io);
    c.transport.reader.readSliceAll(out) catch |err| return c.lost(io, switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.ReadFailed => error.ReadFailed,
    });
    if (c.reading.header.mask) |key| ws.mask(key, c.reading.offset, out);
    c.reading.offset += out.len;
    c.reading.remaining = 0;
}

/// Fail the connection: send a close with `code` and report the error.
fn fail(c: *Conn, io: Io, code: u16) ReadError {
    if (c.failure == null) c.failure = code;
    c.reading.open = false;
    c.reading.refused = true;
    // The connection has failed; the close tells the peer why if it can
    // still hear. A cancel that stops it is the read's answer, `failure`
    // keeping the code.
    c.sendClose(io, code, "", c.options.close_timeout) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.ConnectionFailed, error.TimedOut, error.Closed, error.PayloadTooLarge, error.OutOfMemory => {},
    };
    return error.ProtocolError;
}

fn startInflate(c: *Conn) ReadError!void {
    const params = c.deflate.?;
    // What the peer compresses with: its window, and whether it keeps it.
    const bits: u4 = (if (c.role == .server) params.client_max_window_bits else params.server_max_window_bits) orelse 15;
    const fresh = if (c.role == .server) params.client_no_context_takeover else params.server_no_context_takeover;
    if (c.reading.inflate) |i| {
        if (fresh) i.state.reset(.nothing);
        return;
    }
    const i = try c.gpa.create(Inflater);
    // The window kept is 32 KiB whatever the peer's, which reaches no
    // farther than it says; a decoder needs at least the peer's.
    _ = bits;
    i.state = warp.Inflate.init(&i.window, .{ .accept = .raw, .window_bits = 15 }) catch aegis.assert.never("the inflater's window is the 32 KiB a 15-bit window needs");
    c.reading.inflate = i;
}

/// The message reader: frame payloads, the next frames fetched as they
/// end, control frames between them answered.
fn streamMessage(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const m: *Message = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Message's interface
    const c = m.conn;
    return c.streamPayload(w, limit) catch |err| switch (err) {
        error.WriteFailed => error.WriteFailed,
        error.EndOfStream => error.EndOfStream,
        else => |e| {
            c.reading.failed = e;
            return error.ReadFailed;
        },
    };
}

const StreamError = ReadError || error{ WriteFailed, EndOfStream };

fn streamPayload(c: *Conn, w: *Io.Writer, limit: Io.Limit) StreamError!usize {
    const io = c.read_io;
    const rd = &c.reading;
    if (rd.failed) |err| return err;
    if (!rd.open) return error.EndOfStream;
    if (limit == .nothing) return 0;
    const in = c.transport.reader;
    while (true) {
        if (rd.remaining == 0) {
            if (rd.header.fin) {
                if (rd.compressed and rd.decoded != .done) {
                    if (rd.tail_fed < sync_tail.len or rd.decoded == .output_full) {
                        const n = try c.inflateInto(w, limit, sync_tail[rd.tail_fed..], .tail);
                        if (n != 0) return n;
                        continue;
                    }
                    // The tail ends a whole message's last block, and nothing else.
                    if (rd.decoded != .block_end) return c.fail(io, ws.Close.invalid_payload);
                }
                if (rd.kind == .text and !rd.utf8.feed(&.{}, true)) return c.fail(io, ws.Close.invalid_payload);
                rd.open = false;
                return error.EndOfStream;
            }
            const h = try c.readHeader(io);
            switch (h.opcode) {
                .continuation => continue,
                .ping, .pong, .close => {
                    if (try c.control(io, h)) |_| {
                        // A close inside a message: the message is cut.
                        rd.open = false;
                        return error.ConnectionFailed;
                    }
                    // A control frame between fragments: the message's
                    // frame was the one before it, which did not end it.
                    rd.header.fin = false;
                    rd.remaining = 0;
                    continue;
                },
                else => return c.fail(io, ws.Close.protocol_error),
            }
        }
        if (in.bufferedLen() == 0) try c.more(io);
        const avail = in.buffered();
        const take: usize = @intCast(@min(avail.len, rd.remaining));
        // Unmask what has not been, in place.
        if (rd.header.mask) |key| if (rd.clear < take) {
            ws.mask(key, rd.offset + rd.clear, avail[rd.clear..take]);
            rd.clear = take;
        };
        const payload = avail[0..take];
        if (rd.compressed) {
            const n = try c.inflateInto(w, limit, payload, .payload);
            if (n != 0) return n;
            continue;
        }
        const n = @min(payload.len, limit.toInt() orelse payload.len);
        const total = rd.total;
        const utf8 = rd.utf8;
        try c.deliver(io, payload[0..n]);
        w.writeAll(payload[0..n]) catch {
            // The bytes stay where they are, to be read again or skipped:
            // they are counted and checked then.
            rd.total = total;
            rd.utf8 = utf8;
            return error.WriteFailed;
        };
        c.consume(n);
        return n;
    }
}

/// The tail a compressed message's sender strips (RFC 7692 §7.2.1), fed
/// back to the decoder at the message's end.
const sync_tail = [4]u8{ 0x00, 0x00, 0xff, 0xff };

/// `n` bytes of the current frame's payload taken from the stream.
fn consume(c: *Conn, n: usize) void {
    const rd = &c.reading;
    c.transport.reader.toss(n);
    rd.remaining -= n;
    rd.offset += n;
    rd.clear -|= n;
}

/// Count and check bytes of the message as the caller gets them.
fn deliver(c: *Conn, io: Io, bytes: []const u8) ReadError!void {
    const rd = &c.reading;
    rd.total += bytes.len;
    if (aegis.units.Bytes(u64).fromRaw(rd.total).compare(c.options.max_message) == .gt) return c.fail(io, ws.Close.too_big);
    if (rd.kind == .text and !rd.utf8.feed(bytes, false)) return c.fail(io, ws.Close.invalid_payload);
}

/// Decompress `input`, payload bytes or the sync tail, into `w`; the bytes
/// written, which may be none when the decoder took input only.
fn inflateInto(c: *Conn, w: *Io.Writer, limit: Io.Limit, input: []const u8, what: enum { payload, tail }) StreamError!usize {
    const io = c.read_io;
    const rd = &c.reading;
    const dest = limit.slice(w.writableSliceGreedy(1) catch return error.WriteFailed);
    const step = rd.inflate.?.state.decode(input, dest) catch return c.fail(io, ws.Close.invalid_payload);
    switch (what) {
        .payload => c.consume(step.in_len),
        .tail => rd.tail_fed += @intCast(step.in_len),
    }
    // A final block ends a DEFLATE stream, and not the message or its
    // history: what follows it is read as the next stream (RFC 7692 §7.2.1).
    rd.decoded = step.status;
    if (step.status == .done) {
        // One that ends inside the tail was cut before its end.
        if (rd.tail_fed != 0) return c.fail(io, ws.Close.invalid_payload);
        rd.inflate.?.state.reset(.history);
    }
    if (step.out_len != 0) {
        try c.deliver(io, dest[0..step.out_len]);
        w.advance(step.out_len);
    }
    return step.out_len;
}

/// Send a message whole, compressed when compression was agreed.
pub fn send(c: *Conn, io: Io, kind: Kind, payload: []const u8) WriteError!void {
    const w = try c.takeTurn(io, c.patience());
    defer c.turn.post(io);
    if (c.close_sent.load(.acquire) == .set) return error.Closed;
    if (w.broken) |why| return goneFor(why);
    if (c.cut.load(.acquire) == .set) return error.ConnectionFailed;
    defer w.settle(c.gpa);
    errdefer c.unsent(io, w);
    const opcode: ws.Opcode = if (kind == .text) .text else .binary;
    if (c.deflate != null) {
        const coded = try c.compress(io, w, &.{payload}, .last);
        try c.frame(io, w, .{ .opcode = opcode, .rsv1 = true, .len = coded.len }, coded);
    } else {
        try c.frame(io, w, .{ .opcode = opcode, .len = payload.len }, payload);
    }
    c.transport.flushFn(&c.transport, io) catch return c.cutOff(w);
}

/// How long a write waits for a peer that takes nothing: twice
/// `ping_interval`, as a read does for one that sends nothing.
fn patience(c: *const Conn) span.Patience {
    const interval = c.options.ping_interval orelse return .{};
    return .{ .silence = span.sum(interval, interval) };
}

/// Take the turn to write a frame, given back by `turn.post`: waited for
/// until `limit.until`, whoever has it being bounded itself. `limit` bounds
/// each write of the stream made in it.
fn takeTurn(c: *Conn, io: Io, limit: span.Patience) error{ TimedOut, Canceled }!*Writing {
    const until: Io.Timeout = if (limit.until) |at| .{ .deadline = .{ .raw = at, .clock = .awake } } else .none;
    c.turn.waitTimeout(io, until) catch |err| return switch (err) {
        error.Timeout => error.TimedOut,
        error.Canceled => error.Canceled,
    };
    if (c.transport.boundWritesFn) |boundWrites| boundWrites(&c.transport, limit.silence, limit.until);
    return &c.writing;
}

/// A write of the stream failed: nothing more goes on it.
fn cutOff(c: *Conn, w: *Writing) WriteError {
    const stalled = if (c.transport.timedOutFn) |timedOut| timedOut(&c.transport) else false;
    const why: WriteError = if (stalled) error.TimedOut else if (c.transport.writeCanceledFn(&c.transport)) error.Canceled else error.ConnectionFailed;
    w.broken = why;
    return why;
}

/// A frame refused on a stream whose write failed before for `why`: a cancel
/// was that write's.
fn goneFor(why: WriteError) WriteError {
    return if (why == error.TimedOut) error.TimedOut else error.ConnectionFailed;
}

/// What the compressor took did not go: the next message does not reach
/// into a history the peer lacks.
fn unsent(c: *Conn, io: Io, w: *Writing) void {
    if (c.startsFresh()) return c.dropCompressor(io, w);
    if (w.deflate) |d| d.deflate.reset(.nothing);
}

/// Whether each message this end sends starts with a fresh history, so no
/// compressor is kept between them.
fn startsFresh(c: *const Conn) bool {
    const params = c.deflate orelse return false;
    return if (c.role == .server) params.server_no_context_takeover else params.client_no_context_takeover;
}

/// The compressor of the message being written, taken at its start or kept
/// from the last.
fn takeCompressor(c: *Conn, io: Io, w: *Writing) Allocator.Error!*warp.Deflate {
    if (w.deflate) |d| return &d.deflate;
    const params = c.deflate.?;
    const bits: u4 = (if (c.role == .server) params.server_max_window_bits else params.client_max_window_bits) orelse 15;
    const shape: Compressor.Shape = .{ .level = c.options.deflate_level, .window_bits = @max(bits, 9) };
    const taken = if (c.startsFresh() and c.compressors != null) try c.compressors.?.take(io, shape) else try Compressor.create(c.gpa, shape);
    w.deflate = taken;
    return &taken.deflate;
}

fn dropCompressor(c: *Conn, io: Io, w: *Writing) void {
    const d = w.deflate orelse return;
    w.deflate = null;
    if (c.compressors) |p| p.give(io, d) else d.destroy();
}

/// What goes with a piece of a message.
const Piece = enum {
    /// More of the message, whenever the stream and the compressor have
    /// enough to be worth sending.
    more,
    /// Every byte of the message so far, to the peer now.
    flushed,
    /// The message's end, to the peer now.
    last,
};

/// `parts` compressed onto the message's stream into `w.compressed`; every
/// byte taken so far with it for a `piece` that goes now, the sync tail
/// stripped at the message's end alone (RFC 7692 §7.2.1).
fn compress(c: *Conn, io: Io, w: *Writing, parts: []const []const u8, piece: Piece) WriteError![]const u8 {
    const d = try c.takeCompressor(io, w);
    w.compressed.clearRetainingCapacity();
    for (parts) |input| {
        var at: usize = 0;
        while (at < input.len) {
            try w.compressed.ensureUnusedCapacity(c.gpa, 4096);
            const out = w.compressed.unusedCapacitySlice();
            const step = d.write(input[at..], out);
            w.compressed.items.len += step.out_len;
            at += step.in_len;
        }
    }
    if (piece != .more) {
        while (true) {
            try w.compressed.ensureUnusedCapacity(c.gpa, 4096);
            const drained = d.flush(.sync, w.compressed.unusedCapacitySlice());
            w.compressed.items.len += drained.out_len;
            if (drained.done) break;
        }
        aegis.assert.invariant(std.mem.endsWith(u8, w.compressed.items, &sync_tail), "std.mem.endsWith(u8, w.compressed.items, &sync_tail)");
    }
    if (piece == .last) {
        w.compressed.items.len -= sync_tail.len;
        // An empty message compresses to one empty stored block's byte.
        if (w.compressed.items.len == 0) try w.compressed.append(c.gpa, 0x00);
        if (c.startsFresh()) c.dropCompressor(io, w);
    }
    return w.compressed.items;
}

/// A message written in pieces: each drain of its buffer is a frame, and
/// `end` sends the last. A flush of `interface` has the peer read all that was
/// written so far, compressed or not, before the message ends; with nothing
/// written since the last one it adds no frame. Control frames may go between
/// a message's frames. A
/// message that fails after its first frame went ends the sending: the
/// connection is only to be closed.
pub const MessageWriter = struct {
    conn: *Conn,
    io: Io,
    opcode: ws.Opcode,
    interface: Io.Writer,
    /// Private: why a frame the writer drained failed; its writes say
    /// `error.WriteFailed` alone.
    failed: ?WriteError = null,
    /// Private: the compressor may keep bytes of the message that no frame has
    /// yet.
    kept: bool = false,

    /// Send what is buffered as the message's last frame. After a write
    /// failed, why it did.
    pub fn end(mw: *MessageWriter) WriteError!void {
        if (mw.failed) |err| return err;
        try mw.conn.fragment(mw.io, mw, &.{mw.interface.buffered()}, 1, .last);
        mw.interface.end = 0;
    }

    fn flush(io_w: *Io.Writer) Io.Writer.Error!void {
        const mw: *MessageWriter = @alignCast(@fieldParentPtr("interface", io_w)); // safe: this vtable is installed only on a MessageWriter's interface
        mw.conn.fragment(mw.io, mw, &.{io_w.buffered()}, 1, .flushed) catch |err| {
            mw.failed = err;
            return error.WriteFailed;
        };
        io_w.end = 0;
    }

    fn drain(io_w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const mw: *MessageWriter = @alignCast(@fieldParentPtr("interface", io_w)); // safe: this vtable is installed only on a MessageWriter's interface
        // The buffer's bytes and the data go as one frame.
        var parts: [9][]const u8 = undefined;
        parts[0] = io_w.buffered();
        const n = @min(data.len, parts.len - 1);
        @memcpy(parts[1..][0..n], data[0..n]);
        const last_splat = if (n == data.len) splat else 1;
        mw.conn.fragment(mw.io, mw, parts[0 .. n + 1], last_splat, .more) catch |err| {
            mw.failed = err;
            return error.WriteFailed;
        };
        var consumed: usize = 0;
        for (data[0..n], 0..) |d, i| consumed += if (i == n - 1) d.len * last_splat else d.len;
        io_w.end = 0;
        return consumed;
    }
};

/// A writer for one message of `kind`, buffered through `buffer`.
pub fn writer(c: *Conn, io: Io, kind: Kind, buffer: []u8) MessageWriter {
    return .{ .conn = c, .io = io, .opcode = if (kind == .text) .text else .binary, .interface = .{ .vtable = &.{ .drain = MessageWriter.drain, .flush = MessageWriter.flush }, .buffer = buffer } };
}

/// One frame of a message written in pieces: `parts`, the last repeated
/// `splat` times. A flush sends none where all that was written has gone in
/// one, and has the stream send what it holds in the same turn.
fn fragment(c: *Conn, io: Io, mw: *MessageWriter, parts: []const []const u8, splat: usize, piece: Piece) WriteError!void {
    const first = mw.opcode != .continuation;
    const last = piece == .last;
    errdefer if (!first) c.cut.store(.set, .release);
    const w = try c.takeTurn(io, c.patience());
    defer c.turn.post(io);
    if (c.close_sent.load(.acquire) == .set) return error.Closed;
    if (w.broken) |why| return goneFor(why);
    if (c.cut.load(.acquire) == .set) return error.ConnectionFailed;
    defer w.settle(c.gpa);
    errdefer c.unsent(io, w);
    if (piece == .flushed and !mw.kept and lengthOf(parts, splat) == 0) {
        c.transport.flushFn(&c.transport, io) catch return c.cutOff(w);
        return;
    }
    if (c.deflate != null) {
        // A repeated piece is mostly a byte or two, too little for a call.
        const coded = if (splat == 1) try c.compress(io, w, parts, piece) else try c.compress(io, w, &.{try c.gather(w, parts, splat)}, piece);
        try c.frame(io, w, .{ .fin = last, .rsv1 = first, .opcode = mw.opcode, .len = coded.len }, coded);
        mw.kept = piece == .more;
    } else if (single(parts, splat)) |payload| {
        try c.frame(io, w, .{ .fin = last, .opcode = mw.opcode, .len = payload.len }, payload);
    } else {
        const head: ws.Header = .{ .fin = last, .opcode = mw.opcode, .len = lengthOf(parts, splat) };
        if (c.role == .server) {
            const out = c.transport.writer;
            var head_buf: [ws.Header.max_len]u8 = undefined;
            out.writeAll(ws.writeHeader(&head_buf, head)) catch return c.cutOff(w);
            for (parts, 0..) |part, i| {
                if (part.len == 0) continue;
                out.splatBytesAll(part, if (i == parts.len - 1) splat else 1) catch return c.cutOff(w);
            }
        } else {
            // A client masks one payload.
            try c.frame(io, w, head, try c.gather(w, parts, splat));
        }
    }
    mw.opcode = .continuation;
    if (piece != .more) c.transport.flushFn(&c.transport, io) catch return c.cutOff(w);
}

/// The bytes of `parts`, the last repeated `splat` times.
fn lengthOf(parts: []const []const u8, splat: usize) usize {
    var len: usize = 0;
    for (parts, 0..) |part, i| len += if (i == parts.len - 1) part.len * splat else part.len;
    return len;
}

/// `parts`, the last repeated `splat` times, as one piece in `w.gathered`.
fn gather(c: *Conn, w: *Writing, parts: []const []const u8, splat: usize) Allocator.Error![]const u8 {
    w.gathered.clearRetainingCapacity();
    try w.gathered.ensureTotalCapacity(c.gpa, lengthOf(parts, splat));
    for (parts, 0..) |part, i| {
        for (0..if (i == parts.len - 1) splat else 1) |_| w.gathered.appendSliceAssumeCapacity(part);
    }
    return w.gathered.items;
}

/// The one piece of `parts`, the last repeated `splat` times, that holds
/// anything; empty when none does, and null when several do.
fn single(parts: []const []const u8, splat: usize) ?[]const u8 {
    var only: []const u8 = "";
    for (parts, 0..) |part, i| {
        const times = if (i == parts.len - 1) splat else 1;
        if (part.len == 0 or times == 0) continue;
        if (only.len != 0 or times != 1) return null;
        only = part;
    }
    return only;
}

/// Close: send a close with `code` and `reason`, UTF-8 text cut at the
/// last whole character of its first 123 bytes, then wait for the peer's,
/// skipping what comes before it, all within `close_timeout`. Call it while
/// no other task reads; one that writes a frame meanwhile is waited for, and
/// where the time ends first is its caller's to stop. A stream that fails ends the close; a cancel
/// ends it as `error.Canceled`. A code no close carries (`wire.ws.Close`'s
/// `sendable`), as the one a peer that gave none is reported with, goes as
/// a close with no code or reason.
pub fn close(c: *Conn, io: Io, code: u16, reason: []const u8) Io.Cancelable!void {
    const until = span.after(Io.Clock.awake.now(io), c.options.close_timeout);
    c.sendClose(io, code, reason, c.options.close_timeout) catch |err| switch (err) {
        // A close already sent waits for the peer's.
        error.Closed => {},
        error.Canceled => return error.Canceled,
        // The stream is gone, or the time is: there is nothing to wait for.
        error.ConnectionFailed, error.TimedOut, error.PayloadTooLarge, error.OutOfMemory => return,
    };
    c.close_by = until;
    defer c.close_by = null;
    while (c.peer_close == null and c.failure == null) {
        if (span.spent(Io.Clock.awake.now(io).durationTo(until))) return;
        // A close that cannot read the peer's, or cannot wait a bounded
        // time for it, ends without it.
        _ = c.next(io, &c.read_buffer) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ProtocolError, error.ConnectionFailed, error.TimedOut, error.ConcurrencyUnavailable, error.OutOfMemory => return,
        };
    }
}

/// Send a ping.
pub fn ping(c: *Conn, io: Io, payload: []const u8) WriteError!void {
    return c.sendControl(io, .ping, payload, c.patience());
}

/// Send a pong.
pub fn pong(c: *Conn, io: Io, payload: []const u8) WriteError!void {
    return c.sendControl(io, .pong, payload, c.patience());
}

fn sendControl(c: *Conn, io: Io, opcode: ws.Opcode, payload: []const u8, limit: span.Patience) WriteError!void {
    if (payload.len > 125) return error.PayloadTooLarge;
    const w = try c.takeTurn(io, limit);
    defer c.turn.post(io);
    if (c.close_sent.load(.acquire) == .set) return error.Closed;
    if (w.broken) |why| return goneFor(why);
    try c.frame(io, w, .{ .opcode = opcode, .len = payload.len }, payload);
    c.transport.flushFn(&c.transport, io) catch return c.cutOff(w);
}

/// Send a close, unless it takes longer than `time`.
fn sendClose(c: *Conn, io: Io, code: u16, reason: []const u8, time: Io.Duration) WriteError!void {
    const limit: span.Patience = .{ .until = span.after(Io.Clock.awake.now(io), time) };
    var payload: [125]u8 = undefined;
    var len: usize = 0;
    if (ws.Close.sendable(code)) {
        std.mem.writeInt(u16, payload[0..2], code, .big);
        const said = reason[0..wholeWithin(reason, payload.len - 2)];
        @memcpy(payload[2..][0..said.len], said);
        len = 2 + said.len;
    }
    const w = try c.takeTurn(io, limit);
    defer c.turn.post(io);
    if (c.close_sent.swap(.set, .acq_rel) == .set) return error.Closed;
    if (w.broken) |why| return goneFor(why);
    try c.frame(io, w, .{ .opcode = .close, .len = len }, payload[0..len]);
    c.transport.flushFn(&c.transport, io) catch return c.cutOff(w);
}

/// How many bytes of `text`, UTF-8, are whole characters within `max`.
fn wholeWithin(text: []const u8, max: usize) usize {
    if (text.len <= max) return text.len;
    var n = max;
    while (n != 0 and text[n] & 0xc0 == 0x80) n -= 1;
    return n;
}

/// Write one frame, masked when this end is a client. Out of memory, none
/// of it goes; a control frame takes none.
fn frame(c: *Conn, io: Io, w: *Writing, head: ws.Header, payload: []const u8) WriteError!void {
    const out = c.transport.writer;
    var head_buf: [ws.Header.max_len]u8 = undefined;
    if (c.role == .server) {
        out.writeAll(ws.writeHeader(&head_buf, head)) catch return c.cutOff(w);
        out.writeAll(payload) catch return c.cutOff(w);
        return;
    }
    // The caller's bytes stay as they were: a masked copy goes, made in the
    // stream's own buffer when the frame fits it.
    var h = head;
    var key: [4]u8 = undefined;
    io.random(&key);
    h.mask = key;
    const start = ws.writeHeader(&head_buf, h);
    if (start.len + payload.len <= out.buffer.len) {
        const room = out.writableSlice(start.len + payload.len) catch return c.cutOff(w);
        @memcpy(room[0..start.len], start);
        @memcpy(room[start.len..], payload);
        ws.mask(key, 0, room[start.len..]);
        return;
    }
    var small: [125]u8 = undefined;
    const piece = if (payload.len <= small.len) small[0..payload.len] else piece: {
        const len = @min(payload.len, Writing.kept_len);
        w.scratch.clearRetainingCapacity();
        // It is kept, so it takes what it needs and no more: a list that
        // grows by itself takes half as much again.
        try w.scratch.ensureTotalCapacityPrecise(c.gpa, len);
        break :piece w.scratch.addManyAsSliceAssumeCapacity(len);
    };
    out.writeAll(start) catch return c.cutOff(w);
    var at: usize = 0;
    while (at < payload.len) {
        const masked = piece[0..@min(piece.len, payload.len - at)];
        @memcpy(masked, payload[at..][0..masked.len]);
        ws.mask(key, at, masked);
        out.writeAll(masked) catch return c.cutOff(w);
        at += masked.len;
    }
}
