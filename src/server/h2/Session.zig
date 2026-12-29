//! One HTTP/2 connection a server serves: the protocol state shared by the
//! task that reads the connection, the tasks that answer its streams and
//! the task that writes it.
//!
//! Only the reading task reads. Every frame, its own answers and the
//! streams' writes alike, is encoded into the outbox under one lock, which
//! the protocol state sits behind, and the sending task writes the outbox
//! to the socket with the lock released: the reading task never waits
//! behind a write the client is not taking yet, so the client's frames are
//! read however long the server's writes wait (`Outbox`). On an `Io` with
//! no task to spare the one task answers a stream at a time and writes as
//! it goes, and what a stream waits for it reads itself (`pump`). Elsewhere
//! a stream that waits for its send window, for room in the outbox or for
//! its request's data waits to be woken: on a condition of its own for what
//! comes for it alone, on one of the session's for the connection's window or
//! the outbox's room, and on every one when the connection ends (`hangUp`). So a
//! frame wakes the stream it is for, and the sending task when there is
//! something to send. A stream's received data waits in a buffer of its
//! own, never more than the window the server gave it, and its window is
//! given back as the handler reads it.

const std = @import("std");
const place = @import("../../place.zig");
const BufferPool = @import("../../transport/BufferPool.zig");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;
const Field = wire.fields.Field;
const Context = @import("../Context.zig");
const Socket = @import("../Socket.zig");
const span = @import("../../span.zig");
const Timed = @import("../../net/Timed.zig");
const Outbox = @import("../../transport/Outbox.zig");
const Ring = @import("../../transport/Ring.zig");
const Head = @import("../../transport/Head.zig");

const Session = @This();

socket: *Socket,
context: *Context,
/// The most streams answered at once, which the client is told.
max_streams: u32,
/// Private: the protocol state and the streams, behind the write lock.
shared: aegis.BlockingGuarded(Shared),
/// Private: the sending task waits here, for frames, the connection's end or a
/// time to end it by.
to_send: aegis.Condition = .init(),
/// Private: streams wait here for room in the outbox.
room: aegis.Condition = .init(),
/// Private: streams wait here for the connection's send window.
opened: aegis.Condition = .init(),
/// Private: what `init` allocated.
memory: []align(64) u8,
/// Private: a task of its own writes the outbox (`startSending`); else
/// whoever adds frames writes them at once.
sender: bool = false,
/// Private: a header block has begun and not ended, for the reading task.
in_block: bool = false,
/// Private: a request was answered with a 431 (`refuseHead`), which the
/// observer has yet to hear of from the reading task.
refused_head: bool = false,
/// Private: what asks a silent client whether it is there, for the reading
/// task's waits.
pulse: Socket.Pulse = .{ .askFn = askClient },
/// There is no task to spare: the reading task answers the streams, one at
/// a time, and reads the connection where one of them waits.
alone: bool,
/// Private: the bytes the sending task is writing, outside the lock.
sending: std.ArrayList(u8) = .empty,

pub const Shared = struct {
    conn: h2.Connection,
    /// The frames for the socket.
    outbox: Outbox,
    /// The streams being answered.
    streams: std.ArrayList(*Stream) = .empty,
    /// Streams that are done, for the next ones to take.
    spare: std.ArrayList(*Stream) = .empty,
    /// Where a header block is encoded before it goes.
    scratch: []u8,
    /// The connection serves streams: its preface came, and the request it
    /// was upgraded with, if any, has its stream.
    serving: bool = false,
    /// The connection is marked idle on the server's live list.
    resting: bool = false,
    /// The server is stopping, and every stream is answered and written:
    /// when the connection ends if its client has not ended it.
    leave_by: ?Io.Timestamp = null,
    /// The connection ended: nothing more is read or written.
    closed: bool = false,
};

/// The memory a session takes, besides its streams' buffers.
const Layout = struct {
    /// Streams the client has open past those answered: one it is refused,
    /// and those answered whose own end is still to come.
    const spare_streams = 28;
    const block = 64 << 10;
    const field_bytes = 64 << 10;
    const fields = 256;
    const table = 4096;
    const scratch = 64 << 10;
};

fn bytesOf(comptime T: type, n: usize) usize {
    return std.mem.alignForward(usize, n * @sizeOf(T), 64);
}

/// A session on `socket`, its memory from `context`'s allocator. With
/// `alone` its streams are answered one at a time, on the reading task.
pub fn init(context: *Context, socket: *Socket, alone: bool) Allocator.Error!Session {
    const given = context.options.http2_settings;
    const max: u32 = if (alone) 1 else given.streams;
    const slots = max + Layout.spare_streams;
    const sizes = [_]usize{
        bytesOf(h2.Connection.Stream, slots),
        bytesOf(u8, Layout.block),
        bytesOf(u8, Layout.field_bytes),
        bytesOf(hpack.Field, Layout.fields),
        bytesOf(u8, hpack.Table.bytesFor(Layout.table)),
        bytesOf(hpack.Table.Entry, hpack.Table.entriesFor(Layout.table)),
        bytesOf(u8, hpack.Table.bytesFor(Layout.table)),
        bytesOf(hpack.Table.Entry, hpack.Table.entriesFor(Layout.table)),
        bytesOf(u8, Layout.scratch),
    };
    var total: usize = 0;
    for (sizes) |s| total += s;
    const memory = try context.gpa.alignedAlloc(u8, .@"64", total);
    var at: usize = 0;
    const take = struct {
        fn slice(comptime T: type, m: []align(64) u8, offset: *usize, size: usize, n: usize) []T {
            const p = place.many(T, m, offset.*, n);
            offset.* += size;
            return p;
        }
    }.slice;
    const streams = take(h2.Connection.Stream, memory, &at, sizes[0], slots);
    @memset(streams, .{});
    const block = take(u8, memory, &at, sizes[1], Layout.block);
    const field_bytes = take(u8, memory, &at, sizes[2], Layout.field_bytes);
    const fields = take(hpack.Field, memory, &at, sizes[3], Layout.fields);
    const db = take(u8, memory, &at, sizes[4], hpack.Table.bytesFor(Layout.table));
    const de = take(hpack.Table.Entry, memory, &at, sizes[5], hpack.Table.entriesFor(Layout.table));
    const eb = take(u8, memory, &at, sizes[6], hpack.Table.bytesFor(Layout.table));
    const ee = take(hpack.Table.Entry, memory, &at, sizes[7], hpack.Table.entriesFor(Layout.table));
    const scratch = take(u8, memory, &at, sizes[8], Layout.scratch);
    const conn: h2.Connection = .init(.server, .{
        .max_concurrent_streams = max,
        .initial_window_size = aegis.int.cast(u31, given.window.raw()) catch aegis.assert.never("`check` holds a window under 2^31"),
        .max_header_list_size = Layout.field_bytes,
        .enable_connect_protocol = true,
    }, .{
        .max_concurrent_streams = max,
        .connection_window = given.connection_window,
        .max_header_block = .fromRaw(Layout.block),
        .max_header_list = .fromRaw(Layout.field_bytes),
    }, .{
        .streams = streams,
        .block = block,
        .field_bytes = field_bytes,
        .fields = fields,
        .decoder_bytes = db,
        .decoder_entries = de,
        .encoder_bytes = eb,
        .encoder_entries = ee,
    });
    return .{
        .socket = socket,
        .context = context,
        .max_streams = max,
        .alone = alone,
        .shared = .init(.{ .conn = conn, .outbox = .init(context.gpa), .scratch = scratch }),
        .memory = memory,
    };
}

/// Free what the session holds; every stream must be done.
pub fn deinit(s: *Session) void {
    const shared = s.shared.teardown();
    for (shared.spare.items) |st| s.context.gpa.destroy(st);
    shared.spare.deinit(s.context.gpa);
    shared.streams.deinit(s.context.gpa);
    shared.outbox.deinit();
    s.sending.deinit(s.context.gpa);
    s.context.gpa.free(s.memory);
    s.* = undefined;
}

/// The stream `id` being answered, under the lock.
pub fn find(shared: *Shared, id: u31) ?*Stream {
    for (shared.streams.items) |st| if (st.id == id) return st;
    return null;
}

/// Whether another request may be answered, under the lock: a stream counts
/// from its head until its answer ends or its handler returns, whatever
/// became of it with the client. Alone, the one task is the handler's until
/// it returns.
fn hasRoom(s: *const Session, shared: *const Shared) bool {
    if (s.alone) return shared.streams.items.len == 0;
    var answering: usize = 0;
    for (shared.streams.items) |st| if (!st.ended) {
        answering += 1;
    };
    return answering < s.max_streams;
}

/// Where frames are encoded, under the lock.
pub fn out(shared: *Shared) *Io.Writer {
    return shared.outbox.writer();
}

/// What was encoded goes: the sending task is woken for it unless it is at
/// it, or with no such task it is written now, under the lock. A write that
/// fails ends the connection.
pub fn post(s: *Session, shared: *Shared) void {
    if (s.sender) {
        if (shared.outbox.ready()) s.to_send.signal(s.socket.io);
        return;
    }
    s.socket.write_patience = s.answersBy(shared);
    defer s.socket.write_patience = .{};
    if (!shared.outbox.sendAlone(SocketSink{ .socket = s.socket })) s.hangUp(shared);
}

/// What bounds the writes of a session with one task, which answers one stream
/// at a time: the time that stream has, under the lock. What goes once that is
/// over, its reset for one, has the socket's last word.
fn answersBy(s: *const Session, shared: *const Shared) span.Patience {
    if (!s.alone or shared.streams.items.len == 0) return .{};
    const st = shared.streams.items[0];
    var time: span.Patience = if (st.unbound) st.write_patience else .{ .until = st.answer_by };
    const until = time.until orelse return time;
    const now = Io.Clock.awake.now(s.socket.io);
    if (!span.before(now, until)) time.until = span.after(now, Socket.last_word);
    return time;
}

/// The connection ends, under the lock: every task that waits on it is told.
pub fn hangUp(s: *Session, shared: *Shared) void {
    if (shared.closed) return;
    shared.closed = true;
    const io = s.socket.io;
    s.to_send.signal(io);
    s.room.broadcast(io);
    s.opened.broadcast(io);
    for (shared.streams.items) |st| st.changed.broadcast(io);
}

/// `st` was reset with `code`, by either end, under the lock: whatever its
/// tasks wait for will not come.
fn noteReset(s: *Session, st: *Stream, code: h2.ErrorCode) void {
    const io = s.socket.io;
    st.reset_code = code;
    st.changed.broadcast(io);
    s.room.broadcast(io);
    s.opened.broadcast(io);
}

/// Write the outbox to the socket until the connection ends, as its one
/// sender: the sending task's work. A cancel ends the task with its
/// connection.
pub fn sendFrames(s: *Session) Io.Cancelable!void {
    const io = s.socket.io;
    var held = s.shared.acquireUncancelable(io);
    defer held.deinit(io);
    while (true) {
        if (held.value().outbox.ready()) {
            if (!Outbox.send(io, &s.shared, &held, &s.sending, SocketSink{ .socket = s.socket })) s.hangUp(held.value());
            s.room.broadcast(io);
            continue;
        }
        if (held.value().closed) return;
        s.settle(held.value());
        // A GOAWAY, when the server is stopping.
        if (held.value().outbox.ready()) continue;
        const until: Io.Timeout = if (held.value().leave_by) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else .none;
        held.wait(&s.to_send, io, until) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            // A sender that cannot wait sends nothing more: the connection
            // ends, and those waiting on it are told.
            error.WaiterLimit => {
                s.hangUp(held.value());
                return;
            },
            // The client had its time to end the connection, as a linger
            // gives it: this ends the read that waits for it.
            error.Timeout => {
                s.hangUp(held.value());
                s.socket.cut();
                return;
            },
        };
    }
}

/// Write the outbox from a task of its own in `group` from here on; before
/// any stream's task. With no task to spare, whoever adds frames writes
/// them.
pub fn startSending(s: *Session, group: *Io.Group) void {
    s.sender = if (group.concurrent(s.socket.io, sendFrames, .{s})) true else |err| switch (err) {
        error.ConcurrencyUnavailable => false,
    };
}

/// Wait on `on`, under the lock, until what a stream waits for may have
/// come, no longer than `until`. Alone, no other task changes anything:
/// this one reads a frame, the lock let go.
fn awaitChange(s: *Session, on: *aegis.Condition, io: Io, held: anytype, until: Io.Timeout) (Io.Cancelable || error{ TimedOut, WaiterLimit })!void {
    if (s.alone) {
        held.deinit(io);
        defer held.* = s.shared.acquireUncancelable(io);
        return s.pump(until);
    }
    held.wait(on, io, until) catch |err| return switch (err) {
        error.Timeout => error.TimedOut,
        error.Canceled => error.Canceled,
        error.WaiterLimit => error.WaiterLimit,
    };
}

/// A wait until `at` on the awake clock, or with no end.
fn awake(at: ?Io.Timestamp) Io.Timeout {
    return .{ .deadline = .{ .raw = at orelse return .none, .clock = .awake } };
}

/// Wait, under the lock, until the outbox has room for a stream's frames,
/// the stream is reset or the connection ends. The wait has no limit but the
/// request's own, or one a stream taken over was given: the outbox is every stream's, and the
/// write that holds it up keeps the activity timeout, which ends the
/// connection. What the stream encoded before goes first.
fn awaitRoom(s: *Session, st: *Stream, io: Io, held: anytype) WriteError!void {
    if (held.value().outbox.backlog() < Outbox.high_water) return;
    const until: Io.Timeout = if (st.unbound) st.writeEnd(io) else awake(st.answer_by);
    while (held.value().outbox.backlog() >= Outbox.high_water and st.reset_code == null and !held.value().closed) {
        s.post(held.value());
        if (held.value().outbox.backlog() < Outbox.high_water) break;
        s.awaitChange(&s.room, io, held, until) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.WaiterLimit => error.WriteFailed,
            error.TimedOut => st.expire(held.value()),
        };
    }
}

/// With no stream open and everything written the connection is idle, under
/// the lock: its idle timeout runs from now, whatever the reading task waits
/// for, and `shutdown` may end it. Under a server already stopping it says
/// so, and has the linger's time to end (`sendFrames`); with no sending task
/// to keep that time, the time `shutdown` has.
pub fn settle(s: *Session, shared: *Shared) void {
    if (!shared.serving or shared.streams.items.len != 0) return;
    // One that has failed is read no longer than the timeout either.
    if (!shared.closed and !shared.outbox.drained()) return;
    // The bytes the sending task writes are its own only while it writes.
    if (shared.outbox.drained()) shared.outbox.rest(&s.sending);
    s.socket.startQuiet();
    if (shared.closed or shared.resting) return;
    const io = s.socket.io;
    if (s.context.setIdle(io, &s.socket.entry, true)) {
        shared.resting = true;
    } else if (shared.conn.goaway_sent == null) {
        s.leave(shared);
    } else if (shared.leave_by == null) {
        const time = s.context.options.timeouts.linger orelse Io.Duration.zero;
        shared.leave_by = span.after(Io.Clock.awake.now(io), time);
        s.to_send.signal(io);
    }
}

/// The connection is idle no more, under the lock.
pub fn stir(s: *Session, shared: *Shared) void {
    s.socket.endQuiet();
    if (!shared.resting) return;
    shared.resting = false;
    // A server that began to stop meanwhile has ended the socket, or the
    // reading task finds it stopping before its next frame.
    _ = s.context.setIdle(s.socket.io, &s.socket.entry, false);
}

/// Tell the client, under the lock, that no stream past those it has opened
/// is answered: the server is stopping. A GOAWAY the outbox cannot take for
/// want of memory ends the connection at once.
pub fn leave(s: *Session, shared: *Shared) void {
    if (shared.conn.goaway_sent != null) return;
    shared.conn.goaway(out(shared), .no_error) catch s.hangUp(shared);
    s.post(shared);
}

/// Read a frame while the stream being answered waits, no longer than
/// `until`; what came of a frame by then is kept for the next read. The
/// connection's end is told as to any stream, by `Shared.closed`.
fn pump(s: *Session, until: Io.Timeout) (Io.Cancelable || error{TimedOut})!void {
    const socket = s.socket;
    const io = socket.io;
    socket.patience = if (until.toDurationFromNow(io)) |left| Io.Clock.awake.now(io).addDuration(left.raw) else null;
    defer socket.patience = null;
    const read = s.readFrame();
    if (read.gave_up) return error.TimedOut;
    aegis.assert.invariant(read.began == null, "read.began == null");
    if (!read.ended) return;
    if (socket.failed() == .canceled) return error.Canceled;
    var held = s.shared.acquireUncancelable(io);
    defer held.deinit(io);
    s.hangUp(held.value());
}

/// The client has said nothing for a while: ask it whether it is there.
/// False when no request of its is open, or nothing more is said to it.
fn askClient(pulse: *Socket.Pulse) bool {
    const s: *Session = @alignCast(@fieldParentPtr("pulse", pulse)); // safe: this function is a Session's pulse's alone
    const io = s.socket.io;
    var held = s.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (shared.closed or shared.streams.items.len == 0) return false;
    shared.conn.ping(out(shared), @splat(0)) catch {
        s.hangUp(shared);
        return false;
    };
    s.post(shared);
    return true;
}

/// What reading a frame came to.
pub const Read = struct {
    /// The stream of a request the frame began, to be answered.
    began: ?*Stream = null,
    /// The connection ended, or is to end.
    ended: bool = false,
    /// The reader's patience ran out (`Socket.patience`), the connection as
    /// it was.
    gave_up: bool = false,
};

/// Read a frame and hand it to the protocol state: the reading task's work.
///
/// Between frames, and through a DATA frame, the wait is as long as the
/// streams take, each of which bounds its own (`Stream.take`), and the idle
/// timeout once none is open. Any other frame that has begun, and a header
/// block to the end of its last CONTINUATION, comes within the head timeout,
/// as a request's head does.
pub fn readFrame(s: *Session) Read {
    const socket = s.socket;
    const io = socket.io;
    const in = socket.reader();
    if (!s.in_block) socket.startH2() else if (socket.phase.current() != .head) socket.startHead(io);
    const head_bytes = in.peek(h2.head_len) catch |err| return s.unread(err, false);
    const head = h2.Head.parse(head_bytes[0..h2.head_len]);
    // A frame past the read buffer is past any size this end allows; the
    // protocol state answers it from its head.
    const whole = h2.head_len + @as(usize, head.len);
    if (head.type != .data and in.bufferedLen() < whole and socket.phase.current() != .head) socket.startHead(io);
    const payload: []const u8 = if (whole <= in.buffer.len) (in.peek(whole) catch |err| return s.unread(err, true))[h2.head_len..] else &.{};
    var began: ?*Stream = null;
    const handled = blk: {
        var held = s.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        defer s.in_block = shared.conn.continuing != null;
        const event = shared.conn.receive(out(shared), head, payload) catch {
            s.hangUp(shared);
            s.post(shared);
            break :blk false;
        };
        if (event) |e| began = s.handle(shared, e) catch {
            s.hangUp(shared);
            s.post(shared);
            break :blk false;
        };
        // A client that does not read what it asks for gets no more:
        // nothing the server could still say would reach it.
        if (shared.outbox.over()) {
            s.hangUp(shared);
            socket.cut();
            break :blk false;
        }
        s.post(shared);
        break :blk !shared.closed;
    };
    // Told outside the lock, as the observer is of every other thing.
    if (s.refused_head) {
        s.refused_head = false;
        if (s.context.options.observer) |o| o.emit(.{ .refused = .{ .status = @backingInt(std.http.Status.request_header_fields_too_large), .reason = "head too large" } });
    }
    const consumed = handled and if (whole <= in.buffer.len) consumed: {
        in.toss(whole);
        break :consumed true;
    } else if (in.discardAll(whole)) |_| true else |_| false;
    return .{ .began = began, .ended = !consumed };
}

/// A read that brought no whole frame, `within` one or between two: the
/// connection ended or failed, or ran out of time. A connection that ends
/// between frames ended as it should; any other end marks the socket broken,
/// unless it said why. A reader out of patience goes on another time.
fn unread(s: *Session, err: Io.Reader.Error, within: bool) Read {
    const socket = s.socket;
    if (err == error.ReadFailed and socket.gaveUp()) return .{ .gave_up = true };
    if (err == error.ReadFailed and socket.failed() == .timed_out and !socket.timed.fired())
        socket.noteTimeout(if (socket.unanswered) .activity else if (socket.phase.current() == .head) .head else .idle);
    if (within or err == error.ReadFailed) socket.noteBroken();
    // A write to a client that is gone would wait for good.
    if (socket.unanswered) socket.cut();
    return .{ .ended = true };
}

/// What the reading task does with an event, under the lock, waking who waits
/// for it; a new request's stream to answer.
fn handle(s: *Session, shared: *Shared, event: h2.Connection.Event) error{OutOfMemory}!?*Stream {
    switch (event) {
        .headers => |hd| {
            if (find(shared, hd.stream)) |st| {
                // Trailers: kept for the request, which ends with them.
                st.trailer_buffer = try s.context.buffers.acquire(s.socket.io, BufferPool.Class.fitting(h2.message.copySize(hd.fields)) orelse .large);
                const kept = place.fields(st.trailer_buffer, hd.fields);
                if (kept == null or !h2.message.checkTrailers(kept.?)) {
                    // A malformed trailer section is the stream's error (RFC 9113 §8.1.1):
                    // the reset is the answer, and one the outbox cannot take ends the connection.
                    shared.conn.reset(out(shared), st.id, .protocol_error) catch s.hangUp(shared);
                    s.noteReset(st, .protocol_error);
                    return null;
                }
                st.trailers = kept;
                st.recv_end = true;
                st.changed.broadcast(s.socket.io);
                return null;
            }
            return s.startStream(shared, hd.stream, hd.fields, hd.end_stream);
        },
        .headers_too_large => |hd| s.refuseHead(shared, hd.stream, hd.end_stream),
        .data => |d| {
            const st = find(shared, d.stream) orelse {
                // A stream already answered: its data is given back.
                shared.conn.giveBack(out(shared), d.stream, d.bytes.len) catch s.hangUp(shared);
                return null;
            };
            try st.deliver(d.bytes, d.end_stream);
            st.changed.broadcast(s.socket.io);
        },
        .reset => |rs| if (find(shared, rs.stream)) |st| s.noteReset(st, rs.code),
        .reset_sent => |rs| if (find(shared, rs.stream)) |st| s.noteReset(st, rs.code),
        .window => |id| if (id == 0) s.opened.broadcast(s.socket.io) else if (find(shared, id)) |st| st.changed.broadcast(s.socket.io),
        // The window streams start with moves every stream's.
        .settings => for (shared.streams.items) |st| st.changed.broadcast(s.socket.io),
        .goaway, .settings_ack, .ping_ack => {},
    }
    return null;
}

/// A new request's stream: its fields kept, its state made.
pub fn startStream(s: *Session, shared: *Shared, id: u31, fields: []const hpack.Field, end_stream: bool) error{OutOfMemory}!?*Stream {
    const gpa = s.context.gpa;
    const pool = &s.context.buffers;
    const io = s.socket.io;
    // A stream past those answered at once is refused, which its client may
    // ask again, and a head too large to keep is answered; the connection goes
    // on.
    if (!s.hasRoom(shared)) {
        // A refusal the outbox cannot take ends the connection.
        shared.conn.reset(out(shared), id, .refused_stream) catch s.hangUp(shared);
        return null;
    }
    const class = BufferPool.Class.fitting(h2.message.copySize(fields) + Head.min_body_buffer) orelse {
        s.refuseHead(shared, id, end_stream);
        return null;
    };
    const buffer = try pool.acquire(io, class);
    errdefer pool.release(io, buffer);
    const kept = place.requestFields(buffer, fields) orelse aegis.assert.never("the class fits the fields");
    // A malformed request is a stream error at once (RFC 9113 §8.1.1), one
    // that declares data and ends without any among them; a declared length
    // is checked against the data as it comes.
    const checked = h2.message.checkRequest(kept);
    const head = if (checked != null and !(end_stream and (checked.?.content_length orelse 0) != 0)) checked.? else {
        pool.release(io, buffer);
        // The reset is the answer; one the outbox cannot take ends the connection.
        shared.conn.reset(out(shared), id, .protocol_error) catch s.hangUp(shared);
        return null;
    };
    if (shared.conn.stream(id)) |slot| slot.content_length = head.content_length;
    const st = shared.spare.pop() orelse try gpa.create(Stream);
    errdefer gpa.destroy(st);
    st.* = .{ .session = s, .id = id, .head_buffer = buffer, .fields = kept, .recv_end = end_stream, .bodiless = end_stream, .content_length = head.content_length, .interface = undefined };
    // The body reader has what the head left of its buffer, as an HTTP/1.1
    // request's has: a kilobyte or more, by the class asked for, and no
    // more than a taken-over stream's own buffer (`Response.hijack`).
    const used = h2.message.Layout.of(fields).len(fields.len);
    st.initReader();
    st.interface.buffer = buffer[used..][0..@min(buffer.len - used, BufferPool.Class.record.len())];
    try shared.streams.append(gpa, st);
    s.stir(shared);
    return st;
}

/// Answer the request on stream `id`, whose head is too large to keep, with a
/// 431, as HTTP/1.1's is, under the lock, and forget the stream: a client told
/// to stop sending what `end_stream` says is still to come.
fn refuseHead(s: *Session, shared: *Shared, id: u31, end_stream: bool) void {
    var fields: [3]hpack.Field = undefined;
    fields[0..2].* = .{ .{ .name = ":status", .value = "431" }, .{ .name = "content-length", .value = "0" } };
    var n: usize = 2;
    var date_buf: [span.http_date_len]u8 = undefined;
    if (span.httpDateOf(span.calendar(s.socket.io), &date_buf)) |date| {
        fields[n] = .{ .name = "date", .value = date };
        n += 1;
    }
    s.refused_head = true;
    // What is cut short in the outbox leaves nothing after it to be read.
    shared.conn.writeHeaders(out(shared), id, fields[0..n], true, shared.scratch) catch {
        s.hangUp(shared);
        return s.socket.cut();
    };
    if (!end_stream) shared.conn.reset(out(shared), id, .no_error) catch s.hangUp(shared);
    shared.conn.release(id);
}

/// A stream that is off the list and done with, under the lock: its buffers go
/// back, and it is kept for a request to come.
pub fn retire(s: *Session, shared: *Shared, st: *Stream) void {
    const io = s.socket.io;
    const pool = &s.context.buffers;
    pool.release(io, st.head_buffer);
    if (st.trailer_buffer.len != 0) pool.release(io, st.trailer_buffer);
    st.recv.deinit(pool, io);
    st.* = undefined;
    // One there is no room to keep is freed.
    if (shared.spare.items.len < s.max_streams + Layout.spare_streams) {
        // glint-ignore: Z026 -- without memory for the list it is freed, as one there is no room for is
        if (shared.spare.append(s.context.gpa, st)) |_| return else |_| {}
    }
    s.context.gpa.destroy(st);
}

/// A frame of a stream's was cut short in the outbox for want of memory:
/// nothing after it could be read as a frame, so the connection ends, under
/// the lock.
fn cutShort(s: *Session, shared: *Shared) error{WriteFailed} {
    s.hangUp(shared);
    s.socket.cut();
    return error.WriteFailed;
}

/// The socket, as the outbox writes to it.
pub const SocketSink = struct {
    socket: *Socket,

    pub fn transmit(sink: SocketSink, bytes: []const u8) bool {
        sink.socket.writer().writeAll(bytes) catch return false;
        sink.socket.flush() catch return false;
        return true;
    }
};

/// Why a stream's write failed.
pub const WriteError = error{
    /// The peer reset the stream, or the connection ended.
    StreamClosed,
    WriteFailed,
    /// The client opened no window within the activity timeout, which resets
    /// the stream, or within the time whoever took it over gave its writes
    /// (`Stream.write_patience`).
    TimedOut,
    Canceled,
};

/// Why a stream's read failed.
pub const ReadError = error{
    /// The peer reset the stream, or the connection ended under it.
    StreamClosed,
    /// The data passed the most the stream may bring.
    BodyTooLarge,
    /// No data came within the activity timeout, which resets the stream, or
    /// by the time its handler gave the reads (`Stream.read_until`).
    TimedOut,
    Canceled,
};

/// One stream being answered: its request's head, the data that came for
/// it, and the writes of its response.
pub const Stream = struct {
    session: *Session,
    id: u31,
    /// Private: the stream's tasks wait here for its data, its window, its
    /// reset or the connection's end.
    changed: aegis.Condition = .init(),
    /// The request's fields, in a buffer of the server's pool, and past them
    /// the body reader's own.
    head_buffer: BufferPool.Buffer,
    fields: []Field,
    /// Received data, no more of it than the stream's window.
    recv: Ring = .{},
    recv_end: bool = false,
    /// The request's head ended its stream: it has no body.
    bodiless: bool = false,
    /// The length the request's head declared, which the connection holds
    /// its data to.
    content_length: ?u64 = null,
    /// What the stream's data may still bring a reader, `Options.max_body`
    /// less what was read; null is no limit.
    allowance: ?u64 = null,
    /// The peer's reset, or the connection's end.
    reset_code: ?h2.ErrorCode = null,
    /// The request's trailer fields, in their own pooled buffer.
    trailer_buffer: BufferPool.Buffer = &.{},
    trailers: ?[]Field = null,
    /// The response's headers have gone, an interim one's aside.
    responded: bool = false,
    /// The response ended.
    ended: bool = false,
    /// No activity timeout bounds the stream's waits: a handler took it
    /// over, and its protocol keeps its own time.
    unbound: bool = false,
    /// When the request ends, on the awake clock; null for no end. The
    /// answering task's own, and cleared when the stream is taken over.
    answer_by: ?Io.Timestamp = null,
    /// The reader of the request's data.
    interface: Io.Reader,
    read_io: Io = undefined,
    read_failure: ?ReadError = null,
    /// When the reads of a stream taken over end, on the awake clock; null
    /// for none.
    read_until: ?Io.Timestamp = null,
    /// What bounds each wait of the writes of a stream taken over. The
    /// writing task's own.
    write_patience: span.Patience = .{},

    /// The request's data, as it comes.
    pub fn reader(st: *Stream, io: Io) *Io.Reader {
        st.read_io = io;
        return &st.interface;
    }

    fn streamRead(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const st: *Stream = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Stream's interface
        return st.take(w, limit) catch |err| switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.WriteFailed => error.WriteFailed,
            error.StreamClosed, error.BodyTooLarge, error.TimedOut, error.Canceled => |e| {
                st.read_failure = e;
                return error.ReadFailed;
            },
        };
    }

    fn take(st: *Stream, w: *Io.Writer, limit: Io.Limit) (ReadError || error{ EndOfStream, WriteFailed })!usize {
        // A read that failed stays failed.
        if (st.read_failure) |err| return err;
        const s = st.session;
        const io = st.read_io;
        var held = s.shared.acquire(io) catch return error.Canceled;
        defer held.deinit(io);
        const until: Io.Timeout = if (!st.unbound) st.activity(io) else awake(st.read_until);
        if (st.overdue(io)) return st.expire(held.value());
        while (st.recv.len == 0) {
            if (st.recv_end) return error.EndOfStream;
            if (st.reset_code != null or held.value().closed) return error.StreamClosed;
            s.awaitChange(&st.changed, io, &held, until) catch |err| return switch (err) {
                error.TimedOut => st.expire(held.value()),
                error.Canceled, error.WaiterLimit => error.Canceled,
            };
        }
        if (st.allowance == 0) return error.BodyTooLarge;
        const allowed = if (st.allowance) |left| std.math.lossyCast(usize, left) else std.math.maxInt(usize);
        // The writer may wait for a socket of its own, or be this stream's
        // response: the lock is let go while it takes the bytes.
        const bytes = st.recv.lend(@min(allowed, limit.toInt() orelse allowed));
        held.deinit(io);
        const written = w.writeAll(bytes);
        held = s.shared.acquireUncancelable(io);
        const n = if (written) |_| bytes.len else |_| 0;
        st.recv.take(&s.context.buffers, io, n);
        try written;
        if (st.allowance) |*left| left.* -= n;
        const shared = held.value();
        shared.conn.giveBack(out(shared), st.id, n) catch s.hangUp(shared);
        s.post(shared);
        return n;
    }

    /// Data for the stream from the reading task, under the lock: copied
    /// into its ring, which the window bounds.
    pub fn deliver(st: *Stream, bytes: []const u8, end: bool) Allocator.Error!void {
        const s = st.session;
        try st.recv.append(&s.context.buffers, s.socket.io, bytes, st.content_length orelse 0, s.context.options.http2_settings.window.raw());
        if (end) st.recv_end = true;
    }

    /// Write an interim response's headers, or a response's trailers.
    pub fn writeHeaders(st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool) WriteError!void {
        const s = st.session;
        var held = s.shared.acquire(io) catch return error.Canceled;
        defer held.deinit(io);
        try st.putHeaders(io, &held, fields, end_stream);
        s.post(held.value());
    }

    /// Write the response's headers and, when its body is known whole and is
    /// not empty, `body` after them, which ends the stream: what the windows
    /// and the outbox have room for goes in one write with the headers.
    /// `responded` says whether the headers went, also when this fails.
    pub fn respond(st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool, body: []const u8) WriteError!void {
        const s = st.session;
        var held = s.shared.acquire(io) catch return error.Canceled;
        defer held.deinit(io);
        try st.putHeaders(io, &held, fields, end_stream);
        st.responded = true;
        if (!end_stream and body.len != 0) return st.sendData(io, &held, body, true);
        s.post(held.value());
    }

    /// Encode headers, under the lock, once the outbox has room.
    fn putHeaders(st: *Stream, io: Io, held: anytype, fields: []const hpack.Field, end_stream: bool) WriteError!void {
        const s = st.session;
        try s.awaitRoom(st, io, held);
        const shared = held.value();
        if (st.reset_code != null or shared.closed) return error.StreamClosed;
        // A head past what one block may take fails its stream alone; one the
        // outbox cannot take for want of memory is cut short in it, and ends
        // the connection.
        if (!shared.conn.encoder.fitsIn(fields, shared.scratch.len)) return error.WriteFailed;
        shared.conn.writeHeaders(out(shared), st.id, fields, end_stream, shared.scratch) catch |err| return switch (err) {
            error.WriteFailed => s.cutShort(shared),
            else => error.StreamClosed,
        };
        if (end_stream) st.ended = true;
    }

    /// When a wait of the stream's starting now ends for want of anything
    /// from the client: after the activity timeout, or with the request.
    fn activity(st: *const Stream, io: Io) Io.Timeout {
        if (st.unbound) return .none;
        const patience: span.Patience = .{ .until = st.answer_by, .silence = st.session.context.options.timeouts.activity };
        return awake(patience.end(io));
    }

    /// Whether the request's time has run out.
    fn overdue(st: *const Stream, io: Io) bool {
        const at = st.answer_by orelse return false;
        return !span.before(Io.Clock.awake.now(io), at);
    }

    /// A wait of the stream's ran out: the stream is reset, under the lock,
    /// but for one taken over, which whoever took it ends.
    fn expire(st: *Stream, shared: *Shared) error{TimedOut} {
        if (!st.unbound) st.resetHeld(shared, .cancel);
        return error.TimedOut;
    }

    /// When a wait of the stream's writes starting now ends: after the
    /// activity timeout, or as whoever took the stream over said.
    fn writeEnd(st: *const Stream, io: Io) Io.Timeout {
        if (!st.unbound) return st.activity(io);
        return awake(st.write_patience.end(io));
    }

    /// Write `bytes` as DATA, waiting for the windows as they allow, and
    /// end the stream after them when `end_stream`.
    pub fn writeData(st: *Stream, io: Io, bytes: []const u8, end_stream: bool) WriteError!void {
        var held = st.session.shared.acquire(io) catch return error.Canceled;
        defer held.deinit(io);
        return st.sendData(io, &held, bytes, end_stream);
    }

    /// `writeData`, under the lock, which it lets go while it waits.
    fn sendData(st: *Stream, io: Io, held: anytype, bytes: []const u8, end_stream: bool) WriteError!void {
        const s = st.session;
        var until: ?Io.Timeout = null;
        var rest = bytes;
        while (true) {
            try s.awaitRoom(st, io, held);
            const shared = held.value();
            if (st.reset_code != null) return error.StreamClosed;
            // With one task the time that ran out may have ended the socket's
            // write, and the connection.
            if (shared.closed) return if (s.alone and st.overdue(io)) error.TimedOut else error.StreamClosed;
            // A client that takes all it is sent makes no wait to end.
            if (st.overdue(io)) return st.expire(shared);
            // A frame no larger than the room a stream waits for, whatever
            // size the client takes.
            const piece = rest[0..@min(rest.len, Outbox.high_water)];
            const n = shared.conn.writeData(out(shared), st.id, piece, end_stream and piece.len == rest.len) catch |err| return switch (err) {
                error.WriteFailed => s.cutShort(shared),
                else => error.StreamClosed,
            };
            rest = rest[n..];
            if (rest.len == 0 and (n != 0 or !end_stream or bytes.len == 0)) {
                if (end_stream) st.ended = true;
                s.post(shared);
                return;
            }
            if (n == 0) {
                // The window is shut, the connection's or else the stream's:
                // what went goes out, and the reading task wakes this when a
                // WINDOW_UPDATE opens it.
                s.post(shared);
                if (until == null) until = st.writeEnd(io);
                const shut = if (shared.conn.send_window <= 0) &s.opened else &st.changed;
                s.awaitChange(shut, io, held, until.?) catch |err| return switch (err) {
                    error.TimedOut => st.expire(held.value()),
                    error.Canceled, error.WaiterLimit => error.Canceled,
                };
            } else {
                // The frame goes before the next is encoded.
                s.post(shared);
                until = null;
            }
        }
    }

    /// Wait up to `timeout` for data, the stream's end or its reset; the
    /// wait ends nothing when nothing comes, and data the reader holds
    /// already is not waited for.
    pub fn awaitReadable(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
        if (st.interface.bufferedLen() != 0) return .ready;
        const s = st.session;
        var held = try s.shared.acquire(io);
        defer held.deinit(io);
        const until = aegis.units.clampTimeout(timeout).toDeadline(io);
        while (st.recv.len == 0 and !st.recv_end and st.reset_code == null and !held.value().closed) {
            s.awaitChange(&st.changed, io, &held, until) catch |err| switch (err) {
                error.TimedOut => return .timed_out,
                error.Canceled => return error.Canceled,
                error.WaiterLimit => return .unbounded,
            };
        }
        return .ready;
    }

    /// Wait up to `timeout` for the peer to reset the stream or for the
    /// connection to end: whether one did. False too when the condition
    /// takes no more waiters.
    pub fn awaitGone(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
        const s = st.session;
        var held = try s.shared.acquire(io);
        defer held.deinit(io);
        const deadline = aegis.units.clampTimeout(timeout).toDeadline(io);
        while (st.reset_code == null and !held.value().closed) {
            s.awaitChange(&st.changed, io, &held, deadline) catch |err| return switch (err) {
                error.TimedOut, error.WaiterLimit => false,
                error.Canceled => error.Canceled,
            };
        }
        return true;
    }

    /// Whether the request's data has ended, all of it delivered (some
    /// perhaps not yet read).
    pub fn dataEnded(st: *Stream) bool {
        const io = st.session.socket.io;
        var held = st.session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        return st.recv_end;
    }

    /// Whether the request's data has ended and been read to its end, by the
    /// task that reads it.
    pub fn drained(st: *Stream) bool {
        const io = st.session.socket.io;
        var held = st.session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        return st.recv_end and st.recv.len == 0 and st.interface.bufferedLen() == 0;
    }

    /// The request's trailer fields, once they came.
    pub fn trailerFields(st: *Stream) ?[]Field {
        const io = st.session.socket.io;
        var held = st.session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        return st.trailers;
    }

    /// Reset the stream with `code`.
    pub fn reset(st: *Stream, io: Io, code: h2.ErrorCode) void {
        st.resetIf(io, code, false);
    }

    /// The response ended with the request's data still coming: tell the
    /// client to stop sending it (`NO_ERROR`, RFC 9113 §8.1).
    pub fn refuseRest(st: *Stream, io: Io) void {
        st.resetIf(io, .no_error, true);
    }

    fn resetIf(st: *Stream, io: Io, code: h2.ErrorCode, only_unended: bool) void {
        const s = st.session;
        var held = s.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        if (shared.closed or st.reset_code != null) return;
        if (only_unended and st.recv_end) return;
        st.resetHeld(shared, code);
    }

    /// Reset the stream with `code`, under the lock.
    fn resetHeld(st: *Stream, shared: *Shared, code: h2.ErrorCode) void {
        // A reset that cannot be written: the connection has failed, which ends the stream too.
        shared.conn.reset(out(shared), st.id, code) catch st.session.hangUp(shared);
        st.session.noteReset(st, code);
        st.session.post(shared);
    }

    pub fn initReader(st: *Stream) void {
        st.interface = .{ .vtable = &.{ .stream = streamRead }, .buffer = &.{}, .seek = 0, .end = 0 };
    }
};
