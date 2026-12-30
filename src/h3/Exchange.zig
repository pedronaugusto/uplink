//! One request's stream, both ways, at either end: the frames of the message
//! that comes read off it (`look`, `give`), and the one that goes framed onto
//! it (`frameHead`, `frameData`, `push`, `end`). What a head says and what
//! becomes of it is the client's or the server's to know; so is how long a wait
//! lasts.
//!
//! What came stays in QUIC's hands until its reader asks for it, so its window
//! holds back a peer whose message nobody reads. Kept here is the front of it
//! alone: `BufferPool.Class.small` for a body, whose rest is read straight to
//! where it goes, and at most a whole section with its frame's head.
//!
//! One task reads at a time and one writes, which may be the same: `out` is the
//! writer's, all else the reader's.

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const Session = @import("Session.zig");
const BufferPool = core.transport.BufferPool;
const span = core.span;
const hpack = wire.hpack;
const Incoming = wire.h3.Incoming;
const Protocol = wire.h3.Connection;
const ErrorCode = wire.h3.ErrorCode;
const Quic = jumpgate.endpoint.Connection;
const QuicStream = jumpgate.endpoint.Stream;

const Exchange = @This();

session: *Session,
quic: QuicStream,
/// The message that comes. Whoever takes a section says to it what that was.
in: Incoming,
/// Private: what came and was not used, `start` to `end`; its first `body`
/// bytes are of the message's body, and counted.
buffer: BufferPool.Buffer = &.{},
start: usize = 0,
end_at: usize = 0,
body: usize = 0,
/// Private: a section found, until its fields were taken.
section: ?[]const u8 = null,
waiting: Session.Waiting,
/// Private: how the peer ended its side, once that came.
over: ?Over = null,
/// Private: the session's news the reader knows, and the writer
/// (`Session.wait`).
heard_in: u32,
heard_out: u32,
/// How far the message that goes is.
out: Out = .open,

const Over = union(enum) { end, reset: u62 };

const Out = enum {
    open,
    /// Part of a frame went, and the rest did not: nothing can follow, and the
    /// stream is reset in the end.
    cut,
    /// The end went.
    ended,
};

/// The front of a message, on `quic`, whose heads are held to `limits`.
pub fn init(session: *Session, quic: QuicStream, kind: Incoming.Kind, limits: wire.h1.Limits) Exchange {
    const news = session.heardNow();
    return .{
        .session = session,
        .quic = quic,
        .in = .init(kind, limits),
        .waiting = .{ .stream = quic.id.int() },
        .heard_in = news,
        .heard_out = news,
    };
}

/// The stream is done with: a side that is not over is ended with `code`, and
/// all that is held of it goes back.
pub fn deinit(ex: *Exchange, io: Io, code: ErrorCode) void {
    // The end behind the last of the body may be here, and nobody asked for it.
    if (ex.section == null and ex.body == 0 and (ex.in.state == .body or ex.in.state == .trailed)) {
        _ = ex.look(io) catch |err| switch (err) {
            // The fault of a message that is done with.
            else => Found.nothing,
        };
    }
    if (ex.out != .ended) ex.reset(io, code);
    if (ex.in.state != .ended) {
        if (ex.over == null) ex.stop(io, code);
        ex.session.cancel(io, &ex.waiting);
    }
    if (ex.buffer.len != 0) ex.session.buffers.release(io, ex.buffer);
    ex.quic.deinit(io);
    ex.* = undefined;
}

/// Give up what this end sends.
pub fn reset(ex: *Exchange, io: Io, code: ErrorCode) void {
    if (ex.out == .ended) return;
    ex.out = .ended;
    ex.quic.reset(io, @backingInt(code)) catch |err| switch (err) {
        // It is over already.
        error.ConnectionClosed, error.Stopped, error.StreamEnded => {},
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
    };
}

/// Refuse what the peer still sends.
pub fn stop(ex: *Exchange, io: Io, code: ErrorCode) void {
    if (ex.over != null) return;
    ex.over = .{ .reset = @backingInt(code) };
    ex.quic.stop(io, @backingInt(code)) catch |err| switch (err) {
        error.ConnectionClosed => {},
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
    };
}

// What comes.

/// What is at the front of the message.
pub const Found = union(enum) {
    /// Nothing now: the caller waits.
    nothing,
    /// Some of the body, which `give` gives.
    body,
    /// A section, to be taken with `Session.decode` and told to `in`, and then
    /// to `took`.
    section: []const u8,
    /// A section said to be longer than the limits take: nothing after it can
    /// be read.
    section_too_large,
    /// The message ended as it should.
    end,
    /// The peer gave the stream up, with this code; or this end did.
    reset: u62,
};

pub const Error = Incoming.Error || Session.Error;

/// Find out what is next, from what has come. It waits for nothing, and says
/// the same until that was taken.
pub fn look(ex: *Exchange, io: Io) Error!Found {
    while (true) {
        if (ex.body != 0) return .body;
        if (ex.section) |section| return .{ .section = section };
        if (ex.in.state == .ended) return .end;
        const step = try ex.in.next(ex.buffer[ex.start..ex.end_at]);
        ex.start += step.used;
        switch (step.what) {
            .more => {},
            .data => |piece| {
                ex.start -= piece.len;
                ex.body = piece.len;
                continue;
            },
            .section => |section| {
                ex.section = section;
                continue;
            },
            .section_too_large => return .section_too_large,
        }
        if (ex.over) |over| switch (over) {
            .end => {
                try ex.in.end(ex.end_at - ex.start);
                return .end;
            },
            .reset => |code| return .{ .reset = code },
        };
        if (!try ex.fill(io)) return .nothing;
    }
}

/// Read what came behind what is held: whether that was anything, the peer's
/// end and its reset too.
fn fill(ex: *Exchange, io: Io) Session.Error!bool {
    const n = try ex.read(io, try ex.room(io));
    ex.end_at += n;
    return n != 0 or ex.over != null;
}

/// Read into `into`: how much, 0 where nothing is there. The peer's end, or its
/// reset, is in `over` then.
fn read(ex: *Exchange, io: Io, into: []u8) error{ConnectionClosed}!usize {
    const taken = ex.quic.tryRead(io, into) catch |err| switch (err) {
        error.ConnectionClosed => |e| return e,
        error.WrongDirection, error.StreamEnded => aegis.assert.never("a request's stream goes both ways, and is not read once it is over"),
    };
    switch (taken) {
        .data => |n| return n,
        .empty => {},
        .end => ex.over = .end,
        .reset => |code| ex.over = .{ .reset = code },
    }
    return 0;
}

/// Room behind what is held, which moves to the front of the buffer for it, or
/// to a larger one: a section is given whole.
fn room(ex: *Exchange, io: Io) error{OutOfMemory}![]u8 {
    const buffers = ex.session.buffers;
    const held = ex.buffer[ex.start..ex.end_at];
    if (ex.buffer.len == 0) {
        ex.buffer = try buffers.acquire(io, .small);
    } else if (held.len == ex.buffer.len) {
        const larger = try buffers.atLeast(io, @max(ex.in.max_section + wire.h3.Head.max_len, ex.buffer.len + 1));
        @memcpy(larger[0..held.len], held);
        buffers.release(io, ex.buffer);
        ex.buffer = larger;
    } else if (ex.start != 0) @memmove(ex.buffer[0..held.len], held);
    ex.start = 0;
    ex.end_at = held.len;
    return ex.buffer[ex.end_at..];
}

/// What a fault in what came is: the code its stream ends with. One that is
/// the connection's ends that.
pub fn blame(ex: *Exchange, io: Io, err: Error) ErrorCode {
    switch (err) {
        error.OutOfMemory => return .internal_error,
        // There is nobody to tell.
        error.ConnectionClosed => return .no_error,
        inline else => |fault| {
            if (wire.h3.endsConnection(fault)) ex.session.broken(io, fault);
            return .of(fault);
        },
    }
}

/// The section that was found is taken.
pub fn took(ex: *Exchange) void {
    ex.section = null;
}

/// Give `w` what is here of the body, up to `limit`: how much, or what is next
/// where that is something else.
pub fn give(ex: *Exchange, io: Io, w: *Io.Writer, limit: Io.Limit) (Error || Io.Writer.Error)!union(enum) { bytes: usize, found: Found } {
    if (limit == .nothing) return .{ .bytes = 0 };
    while (true) {
        // The rest of a frame whose front is done with is read to where it goes.
        if (ex.start == ex.end_at and ex.in.left != 0 and !ex.in.passing and ex.over == null) {
            const into = limit.slice(try w.writableSliceGreedy(1));
            const most = into[0..@intCast(@min(into.len, ex.in.left))]; // safe: no more than `into` has
            const n = try ex.read(io, most);
            if (n == 0) {
                if (ex.over == null) return .{ .found = .nothing };
                continue;
            }
            const step = try ex.in.next(most[0..n]);
            aegis.assert.invariant(step.used == n, "what a frame has left is read as its data");
            w.advance(n);
            return .{ .bytes = n };
        }
        const found = try ex.look(io);
        if (found != .body) return .{ .found = found };
        const bytes = limit.slice(ex.buffer[ex.start..][0..ex.body]);
        try w.writeAll(bytes);
        ex.start += bytes.len;
        ex.body -= bytes.len;
        return .{ .bytes = bytes.len };
    }
}

/// A wait bounded as its task says: worked out when the first wait of a call
/// begins, so one that finds what it wants reads no clock.
pub const Bound = struct {
    patience: span.Patience,
    timeout: ?Io.Timeout = null,

    pub fn at(b: *Bound, io: Io) Io.Timeout {
        if (b.timeout == null) b.timeout = core.serving.Stream.awake(b.patience.end(io));
        return b.timeout.?;
    }

    /// Something moved: the wait that comes is another.
    pub fn moved(b: *Bound) void {
        b.timeout = null;
    }
};

pub const On = enum { readable, writable, either };

/// Wait for something to read, once `look` found nothing, or for room to write;
/// or for news of the connection. The caller looks again. `tends` as
/// `Session.Beside` has it.
pub fn wait(ex: *Exchange, io: Io, on: On, tends: bool, timeout: Io.Timeout) Quic.WaitError!void {
    // A section found and not taken waits for the peer's encoder: that it may
    // be given again is told as news.
    const reads = on != .writable;
    const blocked = reads and ex.section != null;
    var own: [Session.max_own]Quic.Wanted = undefined;
    var n: usize = 0;
    if (reads and !blocked and ex.over == null) {
        own[n] = .{ .readable = ex.quic.id };
        n += 1;
    }
    if (on != .readable) {
        own[n] = .{ .writable = ex.quic.id };
        n += 1;
    }
    return ex.session.wait(io, own[0..n], if (reads) &ex.heard_in else &ex.heard_out, .{ .tends = tends, .blocked = blocked }, timeout);
}

// What goes.

pub const SendError = error{
    ConnectionClosed,
    /// The peer asked this end to stop, or this end gave the stream up.
    Stopped,
    OutOfMemory,
};

/// Give QUIC what it takes now of `bytes`: how much.
pub fn push(ex: *Exchange, io: Io, bytes: []const u8) SendError!usize {
    if (ex.out != .open) return error.Stopped;
    return ex.quic.tryWrite(io, bytes) catch |err| switch (err) {
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
        error.StreamEnded => error.Stopped,
        else => |e| e,
    };
}

/// A HEADERS frame of `fields`, in a pooled buffer the caller gives back, and
/// behind it, where `data` is given, a DATA frame of it all with as much of
/// it as the buffer has room for: `rest` is what is left.
pub fn frameHead(ex: *Exchange, io: Io, fields: []const hpack.Field, data: []const u8) (Session.Error || error{HeadTooLarge})!Framed {
    const buffers = ex.session.buffers;
    const most = Protocol.mostBytes(fields);
    const buffer = try buffers.atLeast(io, most + wire.h3.Head.max_len);
    errdefer buffers.release(io, buffer);
    const head = try ex.session.encode(io, ex.waiting.stream, fields, buffer[0..most]);
    if (data.len == 0) return .{ .buffer = buffer, .bytes = head, .rest = "" };
    const front = frameData(buffer[head.len..], data);
    return .{ .buffer = buffer, .bytes = buffer[0 .. head.len + front.len], .rest = front.rest };
}

pub const Framed = struct { buffer: BufferPool.Buffer, bytes: []const u8, rest: []const u8 };

/// Write a DATA frame's head for all of `data` to the front of `out`, which has
/// `Head.max_len` at least, and as much of `data` as fits behind it.
pub fn frameData(out: []u8, data: []const u8) struct { len: usize, rest: []const u8 } {
    var w: Io.Writer = .fixed(out);
    (wire.h3.Head{ .kind = .data, .len = @intCast(data.len) }).write(&w) catch aegis.assert.never("the caller gives room for a frame's head"); // safe: a slice is shorter than 2^62
    const n = @min(data.len, out.len - w.end);
    @memcpy(out[w.end..][0..n], data[0..n]);
    return .{ .len = w.end + n, .rest = data[n..] };
}

/// How much of a body goes in one piece with its frame's head: a small message
/// is one write.
pub const together = 1024;

/// Part of a frame went, and the rest will not.
pub fn cut(ex: *Exchange) void {
    if (ex.out == .open) ex.out = .cut;
}

/// End what this end sends.
pub fn end(ex: *Exchange, io: Io) SendError!void {
    if (ex.out != .open) return error.Stopped;
    ex.quic.finish(io) catch |err| return switch (err) {
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
        error.StreamEnded => error.Stopped,
        else => |e| e,
    };
    ex.out = .ended;
}
