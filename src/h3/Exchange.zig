//! One request's stream, both ways, at either end: the frames of the message
//! that comes read off it (`look`, `give`), and the one that goes framed onto
//! it (`frameHead`, `dataHead`, `push`). What a head says and what
//! becomes of it is the client's or the server's to know; so is how long a wait
//! lasts.
//!
//! What came stays in QUIC's hands until its reader asks for it, so its window
//! holds back a peer whose message nobody reads. Kept here is the front of it
//! alone: `BufferPool.Class.small` for a body, whose rest is read straight to
//! where it goes, and at most a whole section with its frame's head.
//!
//! One task reads at a time and one writes, which may be the same: what is kept of
//! a side its own task alone writes, and the other gives that side up through QUIC,
//! where its task hears of it. `out` is the writer's, all else the reader's.

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const Datagrams = @import("Datagrams.zig");
const Session = @import("Session.zig");
const tuning = @import("tuning.zig");
const BufferPool = core.transport.BufferPool;
const Duplex = core.transport.Duplex;
const span = core.span;
const hpack = wire.hpack;
const Incoming = wire.h3.Incoming;
const Protocol = wire.h3.Connection;
const ErrorCode = wire.h3.ErrorCode;
const Quic = jumpgate.Connection;
const QuicStream = jumpgate.Stream;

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
/// Private: a section was none of the message (`refuse`).
is_refused: bool = false,
waiting: Session.Waiting,
/// Private: how the peer ended its side, once that came.
over: ?Over = null,
/// Private: the session's news the reader knows, and the writer
/// (`Session.wait`).
heard_in: u32,
heard_out: u32,
/// How far the message that goes is, which the reader asks before it gives that up.
out: aegis.Atomic(Out) = .init(.open),
/// Private: the datagrams beside the request, the calls on them, and whether who
/// waits for one tends the connection (`listen`).
datagrams: Datagrams,
/// Set where one task reads and another writes, each until both are silent; the
/// stream's own.
duplex: ?*Duplex = null,
beside: core.transport.Datagrams = .{ .vtable = &datagram_calls },
tends: bool = false,

const Over = union(enum) { end, reset: u62 };

const Out = enum(u8) {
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
        .waiting = .{ .stream = quic.id.int(), .is_early = quic.early },
        .heard_in = news,
        .heard_out = news,
        .datagrams = .{ .stream = quic.id.int() },
    };
}

/// The stream is done with: a side that is not over is given up with `code`,
/// and all that is held of it goes back.
pub fn deinit(ex: *Exchange, io: Io, code: ErrorCode) void {
    ex.session.unlisten(io, &ex.datagrams);
    // The end behind the last of the body may be here, and nobody asked for it.
    if (ex.section == null and ex.body == 0 and (ex.in.state == .body or ex.in.state == .trailed)) {
        _ = ex.look(io) catch |err| switch (err) {
            // The fault of a message that is done with.
            else => Found.nothing,
        };
    }
    if (ex.in.state != .ended) ex.session.cancel(io, &ex.waiting);
    if (ex.buffer.len != 0) ex.session.buffers.release(io, ex.buffer);
    ex.quic.deinitWith(io, @backingInt(code));
    ex.* = undefined;
}

/// Give up what this end sends, but for a message whose end went. From either task.
pub fn reset(ex: *Exchange, io: Io, code: ErrorCode) void {
    if (ex.out.load(.monotonic) != .ended) ex.abandon(io, code);
}

/// Give up what this end sent, its end among it, as far as the peer does not
/// have it: nobody has a use for the exchange any more.
pub fn abandon(ex: *Exchange, io: Io, code: ErrorCode) void {
    ex.quic.reset(io, @backingInt(code)) catch |err| switch (err) {
        // It is over already, or never was.
        error.ConnectionClosed, error.Stopped, error.StreamEnded, error.EarlyRejected => {},
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
    };
}

/// Refuse what the peer still sends. From either task.
pub fn stop(ex: *Exchange, io: Io, code: ErrorCode) void {
    ex.quic.stop(io, @backingInt(code)) catch |err| switch (err) {
        error.ConnectionClosed, error.EarlyRejected => {},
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
    /// to `took`; or to `refuse` alone.
    section: []const u8,
    /// A section said to be longer than the limits take: nothing after it can
    /// be read.
    section_too_large,
    /// The message ended as it should.
    end,
    /// The peer gave the stream up, with this code; or this end did.
    reset: u62,
};

pub const Error = Incoming.Error || Session.Error || error{
    /// The stream went ahead of the handshake, and the server took nothing of it.
    EarlyRejected,
};

/// Find out what is next, from what has come. It waits for nothing, and says
/// the same until that was taken.
pub fn look(ex: *Exchange, io: Io) Error!Found {
    if (ex.is_refused) return error.MessageError;
    while (true) {
        if (ex.body != 0) return .body;
        if (ex.section) |section| {
            // One that waited is not waited for any more (`giveOver`).
            if (ex.over) |over| if (over == .reset) return .{ .reset = over.reset };
            return .{ .section = section };
        }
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
fn fill(ex: *Exchange, io: Io) (Session.Error || error{EarlyRejected})!bool {
    const n = try ex.read(io, try ex.room(io));
    ex.end_at += n;
    return n != 0 or ex.over != null;
}

/// Read into `into`: how much, 0 where nothing is there. The peer's end, or its
/// reset, is in `over` then.
fn read(ex: *Exchange, io: Io, into: []u8) error{ ConnectionClosed, EarlyRejected }!usize {
    const taken = ex.quic.tryRead(io, into) catch |err| switch (err) {
        error.ConnectionClosed, error.EarlyRejected => |e| return e,
        // This end refused the rest (`stop`).
        error.StreamEnded => {
            ex.over = .{ .reset = @backingInt(ErrorCode.request_cancelled) };
            return 0;
        },
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
    };
    switch (taken) {
        .data => |n| {
            if (ex.duplex) |both| both.mark(io);
            return n;
        },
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
        // There is nobody to tell, or nothing the server knows of.
        error.ConnectionClosed, error.EarlyRejected => return .no_error,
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

/// The section that was found is not taken: it is malformed, or there is no
/// memory for it. The message ends with it, and nothing behind it is read.
pub fn refuse(ex: *Exchange) void {
    ex.section = null;
    ex.is_refused = true;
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
    /// Private: how much of what was sent the peer lacked when the silence
    /// began.
    lacked: ?u64 = null,

    pub fn at(b: *Bound, io: Io) Io.Timeout {
        if (b.timeout == null) b.timeout = core.serving.Stream.awake(b.patience.end(io));
        return b.timeout.?;
    }

    /// Something moved: the wait that comes is another.
    pub fn moved(b: *Bound) void {
        b.timeout = null;
        b.lacked = null;
    }
};

/// Whether the time `patience` has is over: one with no end reads no clock.
pub fn isLate(patience: span.Patience, io: Io) bool {
    const until = patience.until orelse return false;
    return !span.before(Io.Clock.awake.now(io), until);
}

pub const On = enum {
    readable,
    writable,
    either,
    /// Something to read, or a datagram.
    any_came,
};

/// Wait for something to read, once `look` found nothing, or for room to write;
/// or for news of the connection. The caller looks again. `tends` as
/// `Session.Beside` has it.
///
/// A silence is one of the stream both ways. QUIC keeps what was written until
/// the peer has it, up to a whole window, which may take a slow network longer
/// than the silence allows, with nothing to read and no room to write
/// meanwhile, and longer still where answers wanted sooner go before it. So a
/// silence that ends while the peer took some of it, or lacks some, goes on for
/// as long from when the peer was last heard. A peer that reads nothing takes no more than its window, lacks
/// nothing from then on, and is found out before a second one is over.
pub fn wait(ex: *Exchange, io: Io, on: On, tends: bool, bound: *Bound) Quic.WaitError!void {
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
    if (blocked) {
        const seen = ex.quic.fate(io);
        if (ex.giveOver(&seen)) return;
        own[n] = ex.quic.changedSince(seen);
        n += 1;
    }
    switch (on) {
        .readable => {},
        .writable, .either => {
            own[n] = .{ .writable = ex.quic.id };
            n += 1;
        },
        .any_came => {
            own[n] = .datagrams;
            n += 1;
        },
    }
    if (bound.patience.silence != null and bound.lacked == null) bound.lacked = ex.quic.held(io);
    while (true) {
        const asks_at = if (reads) null else if (ex.duplex) |both| both.asksAt(io) else null;
        const until = bound.at(io);
        const timeout = if (asks_at) |at| core.serving.Stream.awake(span.nearer(span.ending(io, until), at)) else until;
        return ex.session.wait(io, own[0..n], if (reads) &ex.heard_in else &ex.heard_out, .{ .tends = tends, .asks = tends, .blocked = blocked }, timeout) catch |err| {
            if (err != error.Timeout) return err;
            if (asks_at != null) {
                // The caller finds it left.
                if (ex.duplex.?.isOver(io)) return;
                if (!isPast(io, until)) continue;
            }
            if (!ex.goesOn(io, bound) and !ex.outlasts(io, bound)) return err;
            continue;
        };
    }
}

fn isPast(io: Io, until: Io.Timeout) bool {
    const end = span.ending(io, until) orelse return false;
    return !span.before(Io.Clock.awake.now(io), end);
}

/// Whether the silence that ended was that of one way alone, and the other goes on in
/// another task's hands: the wait goes on to where both would be silent for as long.
fn outlasts(ex: *const Exchange, io: Io, bound: *Bound) bool {
    const both = ex.duplex orelse return false;
    if (isLate(bound.patience, io)) return false;
    const end = both.goesOnUntil(io, bound.patience.silence) orelse return false;
    bound.timeout = core.serving.Stream.awake(span.nearer(end, bound.patience.until));
    return true;
}

/// Whether the message whose section waits for the peer's encoder was given up, as
/// the stream stands, which `over` says then. What is behind the section is not read
/// meanwhile, so QUIC is asked; and at a server the answer's side tells of it too.
fn giveOver(ex: *Exchange, stands: *const QuicStream.Fate) bool {
    const code: u62 = switch (stands.receiving) {
        .reset => |code| code,
        .given_up => @backingInt(ErrorCode.request_cancelled),
        .none, .open, .whole => code: {
            // A server may want no more of a request that it answers.
            if (ex.in.kind == .response) return false;
            switch (stands.sending) {
                .stopped, .given_up => break :code @backingInt(ErrorCode.request_cancelled),
                .none, .open, .ended, .delivered => return false,
            }
        },
    };
    ex.over = .{ .reset = code };
    return true;
}

/// Whether what was sent is on its way still: the peer took some since the
/// silence began, or some waits in this end's hands and the peer is there. The
/// silence then began when the peer was last heard, what it takes being told by a
/// packet of its own, and the wait goes on to where that is over.
fn goesOn(ex: *const Exchange, io: Io, bound: *Bound) bool {
    const before = bound.lacked orelse return false;
    const silence = bound.patience.silence orelse return false;
    if (isLate(bound.patience, io)) return false;
    const lacks = ex.quic.held(io);
    if (before == 0 and lacks == 0) return false;
    const end = ex.session.quic.heardAt(io).saturatingAdd(tuning.spanOf(silence)).toTimestamp();
    if (!span.before(Io.Clock.awake.now(io), end)) return false;
    bound.timeout = core.serving.Stream.awake(span.nearer(end, bound.patience.until));
    bound.lacked = lacks;
    return true;
}

// Datagrams.

/// The request's head is known, `protocol` being an extended `CONNECT`'s. Whoever
/// speaks one knows whether it has datagrams, but for a WebSocket, which has none
/// (RFC 9220), as no other request has: one that comes for it gives it up
/// (`Session.refuse`).
pub fn heedProtocol(ex: *Exchange, io: Io, protocol: ?[]const u8) error{OutOfMemory}!void {
    if (protocol) |name| if (!std.ascii.eqlIgnoreCase(name, "websocket")) return;
    return ex.session.refuse(io, &ex.datagrams, ex.quic);
}

/// Take the request's datagrams from here on, on a stream that carries bytes both
/// ways; null where this end takes none. `tends` as `Session.Beside` has it.
pub fn listen(ex: *Exchange, io: Io, tends: bool) error{OutOfMemory}!?*core.transport.Datagrams {
    if (!try ex.session.listen(io, &ex.datagrams)) return null;
    ex.tends = tends;
    return &ex.beside;
}

const datagram_calls: core.transport.Datagrams.VTable = .{
    .send = sendDatagram,
    .most = mostDatagram,
    .take = takeDatagram,
    .wait = awaitAny,
    .dropped = droppedDatagrams,
    .overflowed = overflowedDatagrams,
    .displaced = displacedDatagrams,
};

fn ofBeside(beside: *core.transport.Datagrams) *Exchange {
    return @alignCast(@fieldParentPtr("beside", beside)); // safe: these calls are installed only on an Exchange's `beside`
}

/// Whether the peer takes datagrams beside the streams, as far as it said.
fn isAgreed(ex: *Exchange, io: Io) bool {
    if (!ex.datagrams.is_agreed) ex.datagrams.is_agreed = ex.session.sendsDatagrams(io);
    return ex.datagrams.is_agreed;
}

fn sendDatagram(beside: *core.transport.Datagrams, io: Io, payload: []const u8, lasts: ?Io.Duration) core.transport.Datagrams.SendError!core.transport.Datagrams.Way {
    const ex = ofBeside(beside);
    // None goes for a side that is over, whoever ended it (RFC 9297 §2.1).
    if (ex.out.load(.monotonic) != .open or ex.session.quic.which(io, ex.quic.id) == .over) return error.StreamClosed;
    if (!ex.isAgreed(io)) return .by_stream;
    // What goes before the payload, which is copied once, to where it waits.
    var buffer: [8]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    (wire.h3.Datagram{ .stream = ex.datagrams.stream, .payload = "" }).write(&w) catch aegis.assert.never("a number takes 8 bytes at most");
    ex.session.quic.sendDatagramParts(io, &.{ w.buffered(), payload }, .{
        .expires = if (lasts) |time| tuning.spanOf(time) else null,
        // Before what any stream carries: it is of use now, or not at all.
        .urgency = .highest,
    }) catch |err| return switch (err) {
        error.TooLarge, error.OutOfMemory => |e| e,
        error.ConnectionClosed => error.StreamClosed,
        error.TooManyReports => aegis.assert.never("no report is asked for"),
    };
    return .beside;
}

fn mostDatagram(beside: *core.transport.Datagrams, io: Io) ?usize {
    const ex = ofBeside(beside);
    // Not `isAgreed`, whose answer is the writer's to keep.
    if (!ex.session.sendsDatagrams(io)) return null;
    return ex.session.quic.maxDatagram(io) -| wire.h3.Datagram.headLen(ex.datagrams.stream);
}

fn takeDatagram(beside: *core.transport.Datagrams, io: Io) ?[]const u8 {
    const ex = ofBeside(beside);
    return ex.session.takeDatagram(io, &ex.datagrams);
}

fn awaitAny(beside: *core.transport.Datagrams, io: Io) Io.Cancelable!core.transport.Datagrams.Found {
    const ex = ofBeside(beside);
    // The next read says what a fault is.
    if ((ex.look(io) catch return .stream) != .nothing) return .stream;
    if (ex.session.hasDatagram(io, &ex.datagrams)) return .again;
    var bound: Bound = .{ .patience = .{} };
    ex.wait(io, .any_came, ex.tends, &bound) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.ConnectionClosed => .stream,
        error.Timeout => aegis.assert.never("the wait has no end"),
    };
    return .again;
}

fn droppedDatagrams(beside: *core.transport.Datagrams, io: Io) u64 {
    const ex = ofBeside(beside);
    return ex.session.droppedOf(io, &ex.datagrams);
}

fn overflowedDatagrams(beside: *core.transport.Datagrams, io: Io) u64 {
    return ofBeside(beside).session.quic.overflowed(io);
}

fn displacedDatagrams(beside: *core.transport.Datagrams, io: Io) u64 {
    return ofBeside(beside).session.quic.crowdedOut(io);
}

// What goes.

pub const SendError = error{
    ConnectionClosed,
    /// The peer asked this end to stop, or this end gave the stream up; or the
    /// server refused it as sent ahead of the handshake, which a read says.
    Stopped,
    OutOfMemory,
};

/// What is to go: a head, a DATA frame's head and its data at most, and the
/// message's end behind them.
pub const Outgoing = struct {
    /// What is left of each, in order.
    parts: [3][]const u8 = @splat(""),
    end: enum { none, due, gone } = .none,

    pub fn isDone(o: *const Outgoing) bool {
        return o.left() == 0 and o.end != .due;
    }

    pub fn left(o: *const Outgoing) usize {
        var n: usize = 0;
        for (o.parts) |part| n += part.len;
        return n;
    }

    /// The first `n` bytes went.
    fn drop(o: *Outgoing, n: usize) void {
        var gone = n;
        for (&o.parts) |*part| {
            const some = @min(part.len, gone);
            part.* = part.*[some..];
            gone -= some;
        }
    }
};

/// Give QUIC what it takes now of `o`, which goes in one packet where it fits:
/// how many bytes. The end goes with the last of them.
pub fn push(ex: *Exchange, io: Io, o: *Outgoing) SendError!usize {
    if (ex.out.load(.monotonic) != .open) return error.Stopped;
    const n = ex.quic.tryWriteParts(io, &o.parts, if (o.end == .due) .end else .more) catch |err| return switch (err) {
        error.WrongDirection => aegis.assert.never("a request's stream goes both ways"),
        error.StreamEnded, error.EarlyRejected => error.Stopped,
        else => |e| e,
    };
    o.drop(n);
    if (n != 0) if (ex.duplex) |both| both.mark(io);
    if (o.end == .due and o.left() == 0) {
        o.end = .gone;
        ex.out.store(.ended, .monotonic);
    }
    return n;
}

/// A HEADERS frame of `fields`, in a pooled buffer the caller gives back.
pub fn frameHead(ex: *Exchange, io: Io, fields: []const hpack.Field) (Session.Error || error{HeadTooLarge})!Framed {
    const buffers = ex.session.buffers;
    const most = Protocol.mostBytes(fields);
    const buffer = try buffers.atLeast(io, most + wire.h3.Head.max_len);
    errdefer buffers.release(io, buffer);
    return .{ .buffer = buffer, .bytes = try ex.session.encode(io, ex.waiting.stream, fields, buffer[0..most]) };
}

pub const Framed = struct { buffer: BufferPool.Buffer, bytes: []const u8 };

/// Write the head of a DATA frame of all of `data` to `out`; none where there
/// is no data.
pub fn dataHead(out: *[wire.h3.Head.max_len]u8, data: []const u8) []const u8 {
    if (data.len == 0) return "";
    var w: Io.Writer = .fixed(out);
    (wire.h3.Head{ .kind = .data, .len = @intCast(data.len) }).write(&w) catch aegis.assert.never("the room is for a frame's head"); // safe: a slice is shorter than 2^62
    return w.buffered();
}

/// Part of a frame went, and the rest will not.
pub fn cut(ex: *Exchange) void {
    if (ex.out.load(.monotonic) == .open) ex.out.store(.cut, .monotonic);
}
