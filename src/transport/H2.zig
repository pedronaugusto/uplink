//! One HTTP/2 connection a client multiplexes its requests over (RFC 9113):
//! the socket and its layers (a `Connection`), the protocol state, and the
//! streams of the requests using it.
//!
//! No task reads the connection on its own. A request that waits for its
//! response's head or data takes the reading token when no one holds it,
//! reads one frame, hands it to the protocol state, delivers what it
//! carries to whichever stream it is for, waking who waits for that stream,
//! and goes on until its own wait is over; one that finds the token taken
//! waits to be woken. The token goes from task to task: whoever lets the lock
//! go with the token free sees that one waiting task is awake to take it
//! (`handOn`). No reader's
//! deadline ends the socket the other streams share: one whose time passes
//! gives up its turn, and what came of a frame waits for the next. Frames are encoded into the outbox under one lock, the
//! protocol state behind it, and written by whichever task finds no other
//! writing, with the lock released (`Outbox`): a reader never waits behind
//! a write the server is not taking yet.
//!
//! The task that writes does so within its own time (`Wait.writes`). A write
//! that time ends may have sent part of a frame, and ends the connection, as
//! one its cancel ends does: that task hears of its own time, and the others of
//! a connection that failed. So a task writes in rounds, each all that waits
//! by then, and one whose time is over begins none: what is left goes with the
//! next task that waits or writes (`post`).

const std = @import("std");
const place = @import("../place.zig");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;
const Connection = @import("Connection.zig");
const Context = @import("Context.zig");
const Base = @import("Stream.zig");
const Multiplexed = @import("Multiplexed.zig");
const span = @import("../span.zig");
const Outbox = @import("Outbox.zig");
const Ring = @import("Ring.zig");
const Timed = @import("../net/Timed.zig");

const H2 = @This();

/// What the pool and an exchange know of the connection.
base: Multiplexed,
conn: *Connection,
ctx: *Context,
/// Private: the protocol state and the streams, behind the write lock.
shared: aegis.BlockingGuarded(Shared),
/// Private: when the server was last asked whether it is there
/// (`Context.http2.ping`). The reading token's.
asked_at: ?Io.Timestamp = null,
/// Private: what `create` allocated besides this value.
memory: []align(64) u8,
/// Private: the bytes the task holding the send role is writing, outside
/// the lock.
sending: std.ArrayList(u8) = .empty,

const connection_calls: Multiplexed.VTable = .{
    .canOpen = canOpen,
    .usable = usable,
    .alive = alive,
    .open = open,
    .takesConnect = takesConnect,
    .close = close,
};

/// The connection `m` is, one of HTTP/2.
pub fn of(m: *Multiplexed) *H2 {
    return @alignCast(@fieldParentPtr("base", m)); // safe: these calls are installed only on an H2's base
}

const Shared = struct {
    proto: h2.Connection,
    /// The frames for the socket.
    outbox: Outbox,
    streams: std.ArrayList(*Stream) = .empty,
    /// Streams that are done, for the next ones to take.
    spare: std.ArrayList(*Stream) = .empty,
    scratch: []u8,
    /// A task holds the reading token.
    reading: bool = false,
    /// The tasks waiting for what a frame brings, the longest waiting first.
    waiting: std.DoublyLinkedList = .{},
    /// Those that were waiting there, were woken and do not hold the lock
    /// again yet: while there is one, the token has someone to take it.
    woken: usize = 0,
    /// The tasks waiting for room in the outbox.
    blocked: std.DoublyLinkedList = .{},
    /// Why the connection can carry nothing more.
    failure: ?Failure = null,
    /// A write failed, which may have sent part of a frame: nothing more is
    /// sent, and what the server said before is read (`hear`) until `failure`
    /// says why.
    mute: bool = false,

    /// Whether nothing more may be sent.
    fn over(shared: *const Shared) bool {
        return shared.mute or shared.failure != null;
    }

    fn listOf(shared: *Shared, waiter: *const Waiter) *std.DoublyLinkedList {
        return if (waiter.on == .room) &shared.blocked else &shared.waiting;
    }

    fn list(shared: *Shared, waiter: *Waiter) void {
        shared.listOf(waiter).append(&waiter.node);
        if (waiter.stream) |st| st.waiters += 1;
    }

    fn unlist(shared: *Shared, waiter: *Waiter) void {
        shared.listOf(waiter).remove(&waiter.node);
        if (waiter.stream) |st| st.waiters -= 1;
    }
};

/// What a task waits for: a frame that moves its stream, a window that lets
/// it send, or room in the outbox.
const Awaited = enum { frame, window, room };

/// A task that waits, on its own stack, listed under the lock until it is
/// woken or gives up.
const Waiter = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// The stream it waits for; null where the connection is what it waits
    /// for.
    stream: ?*Stream,
    on: Awaited,
    woken: bool = false,
    wake: aegis.Condition = .init(),

    fn of(node: *std.DoublyLinkedList.Node) *Waiter {
        return @alignCast(@fieldParentPtr("node", node)); // safe: only a Waiter's node is listed
    }
};

pub const Failure = union(enum) {
    /// The peer broke the protocol, or this end did and said so.
    protocol,
    /// The socket or its TLS failed, as the connection names it.
    io: Connection.IoError,
    /// The peer went away with an error.
    going_away,
    /// This end had no memory for a frame: one for the peer, which may be cut
    /// short in the outbox, so that nothing after it could be read, or what
    /// one brought a stream, which the protocol state has taken.
    out_of_memory,
};

/// How long a reader without a deadline waits for a frame at a time.
const idle_wait = aegis.units.Duration(.second, u32).literal("1h").toIoDuration();

/// The settings a client sends.
fn settings(ctx: *const Context) h2.Settings {
    return .{
        .enable_push = false,
        .initial_window_size = aegis.int.cast(u31, ctx.http2.window.raw()) catch aegis.assert.never("`check` holds a window under 2^31"),
        .max_header_list_size = ctx.limits.max_head.raw(),
    };
}

/// The value of `HTTP2-Settings` on a request that asks to upgrade: the
/// settings the connection then sends, base64url-encoded without padding
/// (RFC 7540 §3.2.1).
pub fn upgradeSettings(ctx: *const Context, out: *[upgrade_settings_len]u8) []const u8 {
    var buf: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    settings(ctx).write(&w) catch aegis.assert.never("the settings are under 64 bytes");
    return std.base64.url_safe_no_pad.Encoder.encode(out, w.buffered());
}

/// The longest `upgradeSettings`.
pub const upgrade_settings_len = std.base64.url_safe_no_pad.Encoder.calcSize(64);

const Layout = struct {
    const block = 64 << 10;
    const field_bytes = 64 << 10;
    const table = 4096;
    const scratch = 64 << 10;
};

fn partSize(comptime T: type, n: usize) usize {
    return std.mem.alignForward(usize, n * @sizeOf(T), 64);
}

/// Speak HTTP/2 on `conn`, whose TLS agreed `h2` by ALPN or which goes by
/// prior knowledge: the preface and settings go out now, within the time of the
/// exchange that opened it.
pub fn create(ctx: *Context, io: Io, conn: *Connection) Connection.IoError!*Multiplexed {
    const h = try allocate(ctx, conn);
    errdefer h.abandon();
    try h.begin(io);
    return &h.base;
}

/// What `upgraded` gives: the connection, and the stream the upgraded
/// request's response comes on.
pub const Upgraded = struct { h2: *H2, stream: *Base };

/// Speak HTTP/2 on `conn`, whose server answered its HTTP/1.1 request's
/// `Upgrade: h2c` with a 101 (RFC 7540 §3.2): the preface and settings go
/// out now, within `conn`'s deadline, and that request, sent whole, is stream
/// 1, whose response comes on it; `head` for a `HEAD`.
pub fn upgraded(ctx: *Context, io: Io, conn: *Connection, head: bool) Connection.IoError!Upgraded {
    const h = try allocate(ctx, conn);
    errdefer h.abandon();
    const st = try ctx.gpa.create(Stream);
    st.* = .init(h, 1, .{ .end_stream = true, .head = head, .deadline = conn.deadline });
    {
        var held = h.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        shared.proto.upgradeClient();
        // From here `abandon` destroys it with the others.
        shared.streams.append(ctx.gpa, st) catch |err| {
            ctx.gpa.destroy(st);
            return err;
        };
    }
    try h.begin(io);
    return .{ .h2 = h, .stream = &st.base };
}

/// The connection's memory and state, nothing sent yet.
fn allocate(ctx: *Context, conn: *Connection) Allocator.Error!*H2 {
    const most = ctx.http2.streams;
    // A head's `:status` stands beside its fields.
    const most_fields = @as(usize, ctx.limits.max_fields) + 1;
    const sizes = [_]usize{
        partSize(h2.Connection.Stream, most),
        partSize(u8, Layout.block),
        partSize(u8, Layout.field_bytes),
        partSize(hpack.Field, most_fields),
        partSize(u8, hpack.Table.bytesFor(Layout.table)),
        partSize(hpack.Table.Entry, hpack.Table.entriesFor(Layout.table)),
        partSize(u8, hpack.Table.bytesFor(Layout.table)),
        partSize(hpack.Table.Entry, hpack.Table.entriesFor(Layout.table)),
        partSize(u8, Layout.scratch),
    };
    var total: usize = 0;
    for (sizes) |s| total += s;
    const memory = try ctx.gpa.alignedAlloc(u8, .@"64", total);
    errdefer ctx.gpa.free(memory);
    var at: usize = 0;
    const take = struct {
        fn slice(comptime T: type, m: []align(64) u8, offset: *usize, size: usize, n: usize) []T {
            const p = place.many(T, m, offset.*, n);
            offset.* += size;
            return p;
        }
    }.slice;
    const streams = take(h2.Connection.Stream, memory, &at, sizes[0], most);
    @memset(streams, .{});
    const mem: h2.Connection.Memory = .{
        .streams = streams,
        .block = take(u8, memory, &at, sizes[1], Layout.block),
        .field_bytes = take(u8, memory, &at, sizes[2], Layout.field_bytes),
        .fields = take(hpack.Field, memory, &at, sizes[3], most_fields),
        .decoder_bytes = take(u8, memory, &at, sizes[4], hpack.Table.bytesFor(Layout.table)),
        .decoder_entries = take(hpack.Table.Entry, memory, &at, sizes[5], hpack.Table.entriesFor(Layout.table)),
        .encoder_bytes = take(u8, memory, &at, sizes[6], hpack.Table.bytesFor(Layout.table)),
        .encoder_entries = take(hpack.Table.Entry, memory, &at, sizes[7], hpack.Table.entriesFor(Layout.table)),
    };
    const scratch = take(u8, memory, &at, sizes[8], Layout.scratch);
    const h = try ctx.gpa.create(H2);
    errdefer ctx.gpa.destroy(h);
    h.* = .{
        .base = .{
            .vtable = &connection_calls,
            .version = .h2,
            .route = &conn.route,
            .opened = conn.opened,
            .peer = conn.peer,
            .from = conn.ownAddress(),
            .tls = conn.tlsInfo(),
        },
        .conn = conn,
        .ctx = ctx,
        .memory = memory,
        .shared = .init(.{
            .proto = .init(.client, settings(ctx), .{
                .max_concurrent_streams = most,
                .connection_window = ctx.http2.connection_window,
                .max_header_block = .fromRaw(Layout.block),
                .max_header_list = ctx.limits.max_head,
            }, mem),
            .outbox = .init(ctx.gpa),
            .scratch = scratch,
        }),
    };
    return h;
}

/// Send the preface and settings, then share the connection.
fn begin(h: *H2, io: Io) Connection.IoError!void {
    h.conn.io = io;
    {
        var held = h.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        shared.proto.start(shared.outbox.writer()) catch return error.OutOfMemory;
        // The connection is still the exchange's that opened it, whose
        // deadline this write has, and who is told why it failed.
        if (!shared.outbox.sendAlone(ConnSink{ .conn = h.conn })) return h.conn.writeError();
    }
    // From here no exchange's deadline is the connection's, and its `Io`
    // stays this one.
    h.conn.share();
    if (h.ctx.http2.ping != null) h.conn.last_byte = Io.Clock.awake.now(io);
}

/// Free what `allocate` took, the connection left to the caller: for one
/// that failed to start, or that `upgraded` made and nothing shared.
pub fn abandon(h: *H2) void {
    const shared = h.shared.teardown();
    for (shared.streams.items) |st| h.ctx.gpa.destroy(st);
    h.freeStreams(shared);
    shared.outbox.deinit();
    h.ctx.gpa.free(h.memory);
    h.ctx.gpa.destroy(h);
}

/// Free the lists of streams and those kept for reuse.
fn freeStreams(h: *H2, shared: *Shared) void {
    for (shared.spare.items) |st| h.ctx.gpa.destroy(st);
    shared.spare.deinit(h.ctx.gpa);
    shared.streams.deinit(h.ctx.gpa);
}

fn close(m: *Multiplexed, io: Io) void {
    const h = of(m);
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    const shared = h.shared.teardown();
    // For the GOAWAY, and TLS's close_notify after it.
    h.conn.write_patience = .{ .until = span.after(Io.Clock.awake.now(io), Connection.last_word) };
    if (shared.failure == null) {
        h.conn.io = io;
        // The GOAWAY is a courtesy, and the socket closes whether or not it
        // went: one the outbox cannot take fails the connection, and is not
        // sent.
        shared.proto.goaway(shared.outbox.writer(), .no_error) catch {
            shared.failure = .out_of_memory;
        };
        if (shared.failure == null) _ = shared.outbox.sendAlone(ConnSink{ .conn = h.conn });
    }
    h.freeStreams(shared);
    shared.outbox.deinit();
    m.free(io, free);
}

fn free(m: *Multiplexed, io: Io) void {
    const h = of(m);
    h.sending.deinit(h.ctx.gpa);
    h.conn.close(io);
    h.ctx.gpa.free(h.memory);
    h.ctx.gpa.destroy(h);
}

fn canOpen(m: *Multiplexed, io: Io) bool {
    const h = of(m);
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return h.holds(held.value(), @as(usize, h.base.users.load(.acquire).raw()) + 1);
}

/// Whether the connection can carry `exchanges` at once, as the server
/// allows them.
fn holds(h: *const H2, shared: *const Shared, exchanges: usize) bool {
    if (shared.over() or !shared.proto.opens()) return false;
    const most = h.ctx.http2.streams;
    return exchanges <= @min(shared.proto.remote.max_concurrent_streams orelse most, most);
}

/// The whole frames waiting are taken, a GOAWAY among them. Over TLS the
/// session takes in the records that came, its own among them, so a close
/// behind one is found too.
fn alive(m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!bool {
    const h = of(m);
    var held = try h.shared.acquire(io);
    defer letGo(io, &held);
    if (!held.value().reading) {
        held.value().reading = true;
        // A tunnel beneath may have to write, or wait for its proxy, to look.
        h.conn.patience.until = deadline;
        defer {
            h.conn.patience = .{};
            held.value().reading = false;
            h.postLast(io, &held, .{ .until = deadline });
        }
        var frames: usize = 0;
        while (frames < look_frames and held.value().failure == null) : (frames += 1) {
            held.deinit(io);
            const found = h.waitingFrame(io);
            held = h.shared.acquireUncancelable(io);
            switch (try found) {
                .none => break,
                .frame => |frame| {
                    const taken = if (h.handleFrame(io, held.value(), frame)) |_| true else |err| switch (err) {
                        // The connection's end, and `failure` says which.
                        error.ConnectionFailed, error.OutOfMemory => false,
                    };
                    if (!taken) break;
                },
                .ended => {
                    const shared = held.value();
                    if (shared.failure == null) shared.failure = .{ .io = error.ConnectionFailed };
                },
            }
        }
    }
    while (!held.value().reading and !held.value().over() and h.silent(io)) h.pump(io, &held, .frame, null, .by(deadline)) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        // The exchange finds its own time over; any other end is `failure`'s.
        else => break,
    };
    return h.holds(held.value(), h.base.users.load(.acquire).raw());
}

/// Whether the server has said nothing since it was asked if it is there.
/// With the reading token, or under the lock with the token free, as the two
/// after it.
fn unanswered(h: *const H2) bool {
    return span.before(h.conn.last_byte orelse return false, h.asked_at orelse return false);
}

/// When a server that goes on saying nothing is asked whether it is there, or
/// having been asked is taken for gone; null where it is not asked.
fn silentAt(h: *const H2) ?Io.Timestamp {
    const ping = h.ctx.http2.ping orelse return null;
    return if (h.unanswered()) span.after(h.asked_at.?, ping.timeout) else span.after(h.conn.last_byte.?, ping.after);
}

/// Whether the server has been silent for long enough to be asked, or was
/// asked and has not answered.
fn silent(h: *const H2, io: Io) bool {
    return h.unanswered() or h.outOf(io);
}

/// Whether `silentAt` has come.
fn outOf(h: *const H2, io: Io) bool {
    return !span.before(Io.Clock.awake.now(io), h.silentAt() orelse return false);
}

/// The server has been silent until `silentAt`: it is asked whether it is
/// there, or was asked, and the connection is over. Under the lock, by the
/// reading task.
fn ask(h: *H2, io: Io, shared: *Shared) void {
    if (shared.over()) return;
    if (h.unanswered()) {
        shared.failure = .{ .io = error.ConnectionFailed };
        h.conn.sever(io);
        return;
    }
    shared.proto.ping(shared.outbox.writer(), @splat(0)) catch {
        shared.failure = .out_of_memory;
        return;
    };
    h.asked_at = Io.Clock.awake.now(io);
}

/// The most frames a look takes: a server that never stops sending holds
/// no request back.
const look_frames = 64;

/// The next whole frame that came, left in the reader's buffer, without
/// waiting for one: `none` for less than one, and with part of one there
/// what came behind it is not looked at; `ended` when the connection is
/// over and nothing is left to read. With the reading token.
fn waitingFrame(h: *H2, io: Io) Io.Cancelable!union(enum) { none, frame: struct { h2.Head, []const u8 }, ended } {
    const conn = h.conn;
    const r = conn.reader();
    if (r.bufferedLen() == 0) switch (try conn.takeArrived(io)) {
        .idle => return .none,
        .ended => return .ended,
        .waiting => {},
    };
    const bytes = r.buffered();
    if (bytes.len < h2.head_len) return .none;
    const head = h2.Head.parse(bytes[0..h2.head_len]);
    const whole = h2.head_len + @as(usize, head.len);
    // Past any frame this end allows: the protocol state refuses it from
    // its head.
    if (whole > r.buffer.len) return .{ .frame = .{ head, &.{} } };
    if (whole > bytes.len) return .none;
    return .{ .frame = .{ head, bytes[h2.head_len..whole] } };
}

fn usable(m: *Multiplexed, io: Io) bool {
    const h = of(m);
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    return !shared.over() and shared.proto.opens();
}

const Error = Base.Error;

/// One exchange's stream: what every version knows of one, and what HTTP/2
/// does.
const Stream = struct {
    base: Base,
    h2: *H2,
    id: u31,
    /// Received data, no more of it than the window.
    recv: Ring = .{},
    reset_code: ?h2.ErrorCode = null,
    refused: bool = false,
    /// The reader's time ended a write it made after a read that gave it data:
    /// the next read with nothing to give says so.
    overran: bool = false,
    /// The tasks listed as waiting for this stream: its reader, and the
    /// writer of its request's body.
    waiters: u8 = 0,
    /// Another task than the reader is in a call that writes, and what tells of its
    /// end (`leave`).
    is_writing: bool = false,
    wrote: aegis.Condition = .init(),

    const stream_calls: Base.VTable = .{
        .write = write,
        .sendTrailers = sendTrailers,
        .awaitHead = awaitHead,
        .awaitInterim = awaitInterim,
        .takeInterim = takeInterim,
        .heard = heard,
        .unheard = unheard,
        .arrived = arrived,
        .waits = waits,
        .awaitReadable = awaitReadable,
        .goBothWays = goBothWays,
        .leave = leave,
        .giveUp = giveUp,
        .endAndFinish = endAndFinish,
        .finish = finish,
    };

    fn init(h: *H2, id: u31, opens: Base.Opens) Stream {
        return .{ .base = .init(&stream_calls, &.{ .stream = streamRead }, opens), .h2 = h, .id = id };
    }

    fn of(base: *Base) *Stream {
        return @alignCast(@fieldParentPtr("base", base)); // safe: these calls are installed only on a Stream's base
    }

    /// Under the lock, as `endWrite`.
    fn beginWrite(st: *Stream) void {
        st.is_writing = st.base.duplex.on;
    }

    fn endWrite(st: *Stream, io: Io) void {
        if (!st.is_writing) return;
        st.is_writing = false;
        st.wrote.signal(io);
    }

    fn streamRead(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const base: *Base = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Stream's interface
        return Stream.of(base).take(w, limit) catch |err| switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.WriteFailed => error.WriteFailed,
            else => |e| {
                base.read_failure = e;
                return error.ReadFailed;
            },
        };
    }

    fn take(st: *Stream, w: *Io.Writer, limit: Io.Limit) (Error || error{ EndOfStream, WriteFailed })!usize {
        const h = st.h2;
        const io = st.base.read_io;
        var held = h.shared.acquire(io) catch return error.Canceled;
        defer letGo(io, &held);
        var until: Wait = if (st.base.unbound) .by(st.base.read_deadline) else h.waitUntil(io, st.base.read_deadline);
        while (st.recv.len == 0) {
            if (st.base.recv_end) return error.EndOfStream;
            if (st.overran) return error.TimedOut;
            try h.failed(st, held.value());
            h.pump(io, &held, .frame, st, until) catch |err| try h.outlast(io, st, err, &until, st.base.read_deadline);
        }
        // The writer may wait for a socket of its own, or use this connection:
        // the lock is let go while it takes the bytes.
        const bytes = st.recv.lend(limit.toInt() orelse std.math.maxInt(usize));
        letGo(io, &held);
        const written = w.writeAll(bytes);
        held = h.shared.acquireUncancelable(io);
        const n = if (written) |_| bytes.len else |_| 0;
        st.recv.take(&h.ctx.buffers, io, n);
        try written;
        st.base.duplex.mark(io);
        const shared = held.value();
        shared.proto.giveBack(shared.outbox.writer(), st.id, n) catch {
            shared.failure = .out_of_memory;
        };
        // The bytes are the reader's already: the next read is canceled, or
        // out of time.
        h.post(io, &held, until.writes) catch |err| switch (err) {
            error.Canceled => io.recancel(),
            error.TimedOut => st.overran = true,
        };
        return n;
    }

    fn arrived(base: *Base, io: Io) Io.Cancelable!bool {
        const st = Stream.of(base);
        var held = try st.h2.shared.acquire(io);
        defer held.deinit(io);
        if (st.holds()) return true;
        st.h2.failed(st, held.value()) catch return true;
        return false;
    }

    /// Whether the next read is given something without a frame read for
    /// it: data, in its reader's buffer or still in the stream's, or the
    /// data's end. Under the connection's lock, by the reading task.
    fn holds(st: *const Stream) bool {
        return st.base.interface.bufferedLen() != 0 or st.recv.len != 0 or st.base.recv_end;
    }

    fn waits(base: *Base, io: Io) bool {
        const st = Stream.of(base);
        var held = st.h2.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        return st.holds();
    }

    fn awaitReadable(base: *Base, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
        const st = Stream.of(base);
        const h = st.h2;
        var held = h.shared.acquire(io) catch return error.Canceled;
        defer letGo(io, &held);
        var until: Wait = .by(span.ending(io, timeout));
        until.writes = .{ .until = st.base.read_deadline };
        while (!st.holds()) {
            h.failed(st, held.value()) catch return .ready;
            h.pump(io, &held, .frame, st, until) catch |err| switch (err) {
                error.TimedOut => return .timed_out,
                error.Canceled => return error.Canceled,
                else => return .ready,
            };
        }
        return .ready;
    }
};

/// What was encoded goes: this task writes it, with the lock released while
/// it does, unless another task is writing already, whose next round takes
/// it. Called and returns with the lock held. A write that fails fails the
/// connection, once what the server said before is read (`hear`). `Canceled` is
/// this task's own cancel, which ended its write, and `TimedOut` its own time,
/// `writes`: the others hear that the connection failed.
///
/// A task whose time is over writes nothing that may cut the connection off
/// under another: with a stream on it, what waits is left to that one's task,
/// which writes it before it waits (`pump`), and is woken for it (`letGo`).
/// With none there is only this one, which has `Connection.last_word`.
fn post(h: *H2, io: Io, held: anytype, writes: span.Patience) Connection.GaveUp!void {
    if (!held.value().outbox.ready()) return;
    if (held.value().mute) return h.hear(io, held);
    // The write may take its time: another task reads meanwhile.
    handOn(io, held.value());
    // Room in the outbox for the streams that wait for it.
    defer {
        const shared = held.value();
        while (shared.blocked.first) |node| wake(io, shared, Waiter.of(node));
    }
    while (held.value().outbox.ready()) {
        // The send role is free, and this task about to take it.
        h.conn.write_patience = writes;
        if (late(io, writes)) {
            if (held.value().streams.items.len != 0) return;
            h.conn.write_patience = .{ .until = span.after(Io.Clock.awake.now(io), Connection.last_word) };
        }
        if (Outbox.send(io, &h.shared, held, &h.sending, ConnSink{ .conn = h.conn })) continue;
        held.value().mute = true;
        const why = h.conn.writeCut() orelse return h.hear(io, held);
        if (held.value().failure == null) held.value().failure = .{ .io = error.ConnectionFailed };
        return why;
    }
}

/// `post` for a task with no error to return: a cancel stays asked for at its
/// next cancelation point, and a time that ran out has ended the connection,
/// which every stream on it hears of.
fn postLast(h: *H2, io: Io, held: anytype, writes: span.Patience) void {
    h.post(io, held, writes) catch |err| switch (err) {
        error.Canceled => io.recancel(),
        error.TimedOut => {},
    };
}

/// Whether the time of a task that writes for as long as `writes` is over.
fn late(io: Io, writes: span.Patience) bool {
    const until = writes.until orelse return false;
    return !span.before(Io.Clock.awake.now(io), until);
}

/// Let the lock go, leaving no one asleep that should not be.
fn letGo(io: Io, held: anytype) void {
    const shared = held.value();
    handOn(io, shared);
    // Left by a task whose time was over (`post`).
    if (shared.outbox.ready()) rouse(io, shared);
    held.deinit(io);
}

/// Before the lock is let go: a connection that failed wakes every task that
/// waits on it, and with the reading token free one that waits for a frame is
/// awake to take it.
fn handOn(io: Io, shared: *Shared) void {
    if (shared.failure != null) return wakeAll(io, shared);
    if (!shared.reading) rouse(io, shared);
}

/// Wake the task that waits longest, unless one is awake already, under the
/// lock.
fn rouse(io: Io, shared: *Shared) void {
    if (shared.woken != 0) return;
    if (shared.waiting.first) |node| wake(io, shared, Waiter.of(node));
}

/// Wake `waiter` under the lock. It is off its list from here on, and it is
/// there to be signaled until the lock is let go.
fn wake(io: Io, shared: *Shared, waiter: *Waiter) void {
    shared.unlist(waiter);
    waiter.woken = true;
    if (waiter.on != .room) shared.woken += 1;
    waiter.wake.signal(io);
}

/// Wake every task that waits on the connection, under the lock.
fn wakeAll(io: Io, shared: *Shared) void {
    while (shared.waiting.first) |node| wake(io, shared, Waiter.of(node));
    while (shared.blocked.first) |node| wake(io, shared, Waiter.of(node));
}

/// Wake the tasks that wait for a window, under the lock: the connection's
/// opened.
fn wakeSenders(io: Io, shared: *Shared) void {
    var node = shared.waiting.first;
    while (node) |n| {
        node = n.next;
        const waiter = Waiter.of(n);
        if (waiter.on == .window) wake(io, shared, waiter);
    }
}

/// Wake the tasks that wait for `st`, under the lock: a frame moved it. One
/// that waits for room is among them, since an answer or a reset may end what
/// it has to send.
fn wakeStream(io: Io, shared: *Shared, st: *Stream) void {
    for ([_]*std.DoublyLinkedList{ &shared.waiting, &shared.blocked }) |list| {
        var node = list.first;
        while (node) |n| {
            if (st.waiters == 0) return;
            node = n.next;
            const waiter = Waiter.of(n);
            if (waiter.stream == st) wake(io, shared, waiter);
        }
    }
}

/// A write failed: the frames the server sent before it broke the connection
/// are taken, so that each stream has the answer that came for it (RFC 9113
/// §8.1), and an alert that refused the client's certificate is read. They come
/// until the connection's end, or for `Connection.last_word`, and are taken by
/// this task or by the one that is reading. Then the connection has failed.
/// Called and returns with the lock held.
fn hear(h: *H2, io: Io, held: anytype) Io.Cancelable!void {
    const until: Wait = .by(span.after(Io.Clock.awake.now(io), Connection.last_word));
    // A time that ran out has ended the socket, a write never made says
    // nothing of the server, and a tunnel with no memory brings nothing more.
    const ended = switch (h.conn.failed()) {
        .none, .broken => false,
        .timed_out, .canceled, .unbounded, .out_of_memory => true,
    };
    var canceled = false;
    while (!ended and held.value().failure == null) {
        const turn = if (held.value().reading) awaitChange(io, held, .frame, null, until.end) else h.takeFrame(io, held, until);
        turn catch |err| {
            canceled = err == error.Canceled;
            break;
        };
    }
    if (held.value().failure == null) held.value().failure = .{ .io = h.conn.writeErrorUnread() };
    if (canceled) return error.Canceled;
}

/// The connection, as the outbox writes to it.
pub const ConnSink = struct {
    conn: *Connection,

    pub fn transmit(sink: ConnSink, bytes: []const u8) bool {
        sink.conn.writer().writeAll(bytes) catch return false;
        sink.conn.flush() catch return false;
        return true;
    }
};

/// The error a stream that cannot go on reports, or none.
fn failed(h: *H2, st: *const Stream, shared: *const Shared) Error!void {
    _ = h;
    if (st.refused) return error.Refused;
    if (st.reset_code) |code| return if (code == .refused_stream or st.base.falls_back) error.Refused else error.ConnectionFailed;
    if (shared.failure) |f| return switch (f) {
        // What its GOAWAY did not count as unprocessed (`refused`) it may
        // have acted on (RFC 9113 §6.8): such a stream does not go again.
        .going_away, .protocol => error.ConnectionFailed,
        .out_of_memory => error.OutOfMemory,
        .io => |err| err,
    };
}

/// Reading frames for every stream until the server's first SETTINGS came.
fn takesConnect(m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Error!bool {
    const h = of(m);
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    const until = h.waitUntil(io, deadline);
    while (!held.value().proto.remote_known) {
        const shared = held.value();
        if (shared.failure) |f| return switch (f) {
            .going_away => error.Refused,
            .protocol => error.ConnectionFailed,
            .out_of_memory => error.OutOfMemory,
            .io => |err| err,
        };
        try h.pump(io, &held, .frame, null, until);
    }
    return held.value().proto.remote.enable_connect_protocol;
}

/// Why a connection that is over opens no stream: with none of the request sent
/// it may go on another connection, unless TLS would end that as it did this.
fn overBefore(shared: *const Shared) Error {
    const failure = shared.failure orelse return error.Refused;
    return switch (failure) {
        .io => |err| switch (err) {
            error.TlsFailed, error.ClientCertificateRejected => |e| e,
            else => error.Refused,
        },
        .going_away, .protocol, .out_of_memory => error.Refused,
    };
}

fn open(m: *Multiplexed, io: Io, fields: []const hpack.Field, opens: Base.Opens) (Error || error{HeadTooLarge})!*Base {
    const h = of(m);
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    const shared = held.value();
    if (shared.over()) return overBefore(shared);
    const writes: span.Patience = .{ .until = opens.deadline };
    if (late(io, writes)) return error.TimedOut;
    if (!shared.proto.encoder.fitsIn(fields, shared.scratch.len)) return error.HeadTooLarge;
    const id = shared.proto.open() catch return error.Refused;
    errdefer shared.proto.release(id);
    const st = shared.spare.pop() orelse try h.ctx.gpa.create(Stream);
    st.* = .init(h, id, opens);
    // The task that reads may hand it frames while the head is written.
    errdefer h.retire(io, shared, st);
    try shared.streams.append(h.ctx.gpa, st);
    errdefer forget(shared, st);
    shared.proto.writeHeaders(shared.outbox.writer(), id, fields, opens.end_stream, shared.scratch) catch {
        shared.failure = .out_of_memory;
        return error.OutOfMemory;
    };
    try h.post(io, &held, writes);
    return &st.base;
}

fn sendTrailers(base: *Base, io: Io, fields: []const hpack.Field) (Error || error{HeadTooLarge})!void {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    if (st.base.answered() or st.base.duplex.isLeft()) return;
    st.beginWrite();
    defer st.endWrite(io);
    const shared = held.value();
    try h.failed(st, shared);
    if (late(io, st.base.write_patience)) return error.TimedOut;
    if (!shared.proto.encoder.fitsIn(fields, shared.scratch.len)) return error.HeadTooLarge;
    shared.proto.writeHeaders(shared.outbox.writer(), st.id, fields, true, shared.scratch) catch |err| {
        if (err != error.WriteFailed) return error.ConnectionFailed;
        shared.failure = .out_of_memory;
        return error.OutOfMemory;
    };
    st.base.sent_end = true;
    try h.post(io, &held, st.base.write_patience);
}

fn write(base: *Base, io: Io, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp, carries: Base.Carries) Error!Base.Sent {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    if (carries == .body) st.beginWrite();
    defer st.endWrite(io);
    const writes = st.base.writesBy(deadline);
    var until = h.writeWait(io, st, writes);
    var rest = bytes;
    while (true) {
        if (carries == .body and (st.base.answered() or st.base.duplex.isLeft())) return .answered;
        h.failed(st, held.value()) catch |err| return cutShort(st, carries, err);
        if (late(io, writes)) return error.TimedOut;
        if (held.value().outbox.backlog() >= Outbox.high_water) {
            // Room comes as the task writing takes what waits, or as this
            // one does when no one is writing.
            const sends = held.value().outbox.ready();
            try h.post(io, &held, writes);
            if (sends) until = h.writeWait(io, st, writes);
            if (held.value().outbox.backlog() >= Outbox.high_water) try h.awaitMore(io, &held, .room, st, &until);
            continue;
        }
        // As many frames as the windows and the room allow go in one write.
        const shared = held.value();
        const before = rest.len;
        const shut = while (shared.outbox.backlog() < Outbox.high_water) {
            // A frame no larger than the room a stream waits for, whatever
            // size the server takes.
            const piece = rest[0..@min(rest.len, Outbox.high_water)];
            const n = shared.proto.writeData(shared.outbox.writer(), st.id, piece, end_stream and piece.len == rest.len) catch |err| {
                if (err != error.WriteFailed) return error.ConnectionFailed;
                shared.failure = .out_of_memory;
                return error.OutOfMemory;
            };
            rest = rest[n..];
            if (n != 0) st.base.duplex.mark(io);
            if (rest.len == 0 and (n != 0 or !end_stream or bytes.len == 0)) {
                if (end_stream) st.base.sent_end = true;
                try h.post(io, &held, writes);
                return .whole;
            }
            if (n == 0) break true;
        } else false;
        const moved = rest.len != before;
        if (shared.outbox.ready()) {
            // The lock is let go for the write, and a window that opens
            // meanwhile wakes no one: looked at again before any wait.
            try h.post(io, &held, writes);
            // A write may take longer than any wait, and is none.
            if (moved) until = h.writeWait(io, st, writes);
            continue;
        }
        if (moved) until = h.writeWait(io, st, writes);
        // The window opens when a WINDOW_UPDATE is read: by this task if no
        // one else is reading.
        if (shut) h.awaitMore(io, &held, .window, st, &until) catch |err| return cutShort(st, carries, err);
    }
}

/// Wait for what lets a write on `st` go on, no longer than `until`; where a task reads
/// beside it, for as long as something moves either way, and no longer than the body has
/// a use (`Duplex.heed`). The caller looks again. Called and returns with the lock held.
fn awaitMore(h: *H2, io: Io, held: anytype, on: Awaited, st: *Stream, until: *Wait) Error!void {
    const duplex = &st.base.duplex;
    var wait = until.*;
    const asks_at = duplex.asksAt(io);
    wait.end = span.nearer(until.end, asks_at);
    const turn = if (on == .room) awaitChange(io, held, .room, st, wait.end) else h.pump(io, held, on, st, wait);
    turn catch |err| {
        if (err != error.TimedOut) return err;
        const is_over = if (until.end) |end| !span.before(Io.Clock.awake.now(io), end) else false;
        if (is_over) try h.outlast(io, st, err, until, until.writes.until) else if (asks_at == null) return err;
        letGo(io, held);
        // The next turn finds it left.
        _ = duplex.isOver(io);
        held.* = h.shared.acquireUncancelable(io);
    };
}

/// A wait on `st` ended with `err`: where that was the silence of its way alone, and
/// the other way goes on, `until` is when both would be silent for as long, and no later
/// than `deadline`. Any other end is returned.
fn outlast(h: *const H2, io: Io, st: *const Stream, err: Error, until: *Wait, deadline: ?Io.Timestamp) Error!void {
    if (err != error.TimedOut or st.base.unbound) return err;
    if (deadline) |at| if (!span.before(Io.Clock.awake.now(io), at)) return err;
    until.end = span.nearer(st.base.duplex.goesOnUntil(io, h.ctx.timeouts.activity) orelse return err, deadline);
}

/// Before a second task has the stream.
fn goBothWays(base: *Base) void {
    base.duplex = .{ .on = true };
}

fn leave(base: *Base, io: Io) void {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquireUncancelable(io);
    defer letGo(io, &held);
    _ = base.duplex.leave();
    wakeStream(io, held.value(), st);
    // A write on its way to the socket is let through: cut short, it would end the
    // connection for every stream.
    const by: Io.Timeout = .{ .deadline = .{ .raw = span.after(Io.Clock.awake.now(io), Connection.last_word), .clock = .awake } };
    while (st.is_writing) held.wait(&st.wrote, io, by) catch |err| {
        if (err == error.Canceled) io.recancel();
        return;
    };
}

/// The reset is a CANCEL.
fn giveUp(base: *Base, io: Io) void {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquireUncancelable(io);
    defer letGo(io, &held);
    _ = base.duplex.leave();
    const shared = held.value();
    if (shared.over() or st.reset_code != null or (base.recv_end and base.sent_end)) return;
    shared.proto.reset(shared.outbox.writer(), st.id, .cancel) catch {
        shared.failure = .out_of_memory;
    };
    st.reset_code = .cancel;
    wakeStream(io, shared, st);
    h.postLast(io, &held, base.write_patience);
}

/// What a write on `st` that nothing more goes on came to: the answer where a
/// final head came, as for a body sent whole, else the failure. A time that ran
/// out, or a cancel, is the writer's own.
fn cutShort(st: *const Stream, carries: Base.Carries, err: Error) Error!Base.Sent {
    if (carries == .tunnel or st.base.status == null) return err;
    return switch (err) {
        error.TimedOut, error.Canceled => err,
        else => .answered,
    };
}

fn takeInterim(base: *Base, io: Io) ?Base.Interim {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return if (st.base.interims.items.len == 0) null else st.base.interims.orderedRemove(0);
}

/// Reading frames for every stream when this task holds the token.
fn awaitHead(base: *Base, io: Io, deadline: ?Io.Timestamp) Error!void {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    var until = h.waitUntil(io, deadline);
    while (st.base.status == null and st.base.interims.items.len == 0) {
        try h.failed(st, held.value());
        h.pump(io, &held, .frame, st, until) catch |err| try h.outlast(io, st, err, &until, deadline);
    }
}

fn heard(base: *Base, io: Io) bool {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return st.base.began;
}

/// TCP keeps its acknowledgments to itself.
fn unheard(_: *Base, _: Io) bool {
    return false;
}

fn awaitInterim(base: *Base, io: Io, until: Io.Timestamp) Error!void {
    const st = Stream.of(base);
    const h = st.h2;
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    var wait: Wait = .by(span.nearer(until, st.base.write_patience.until));
    wait.writes = st.base.write_patience;
    while (st.base.status == null and !st.base.go_ahead) {
        try h.failed(st, held.value());
        h.pump(io, &held, .frame, st, wait) catch |err| switch (err) {
            error.TimedOut => return,
            else => |e| return e,
        };
    }
}

/// How long an exchange waits for what the frames may bring it.
const Wait = struct {
    /// When it ends if nothing comes meanwhile.
    end: ?Io.Timestamp,
    /// What bounds the read of a frame that has begun by then.
    patience: span.Patience,
    /// What bounds the task's writes, which end the connection when they run
    /// out of it: the exchange's own time, never one that only the wait has.
    /// The activity timeout is the connection's, and comes besides.
    writes: span.Patience,

    /// A wait that ends at `t`, a frame under way or not.
    fn by(t: ?Io.Timestamp) Wait {
        return .{ .end = t, .patience = .{ .until = t }, .writes = .{ .until = t } };
    }
};

/// A wait to the earlier of `deadline` and the activity timeout from now; a
/// frame that has begun has the deadline, and the timeout for each read.
fn waitUntil(h: *const H2, io: Io, deadline: ?Io.Timestamp) Wait {
    var wait: Wait = .by(deadline);
    const activity = h.ctx.timeouts.activity orelse return wait;
    wait.patience.silence = activity;
    const quiet = span.after(Io.Clock.awake.now(io), activity);
    if (deadline == null or span.before(quiet, deadline.?)) wait.end = quiet;
    return wait;
}

/// The wait of a write on `st` that starts now: as `writes` says, and but for
/// an unbound stream to the activity timeout.
fn writeWait(h: *const H2, io: Io, st: *const Stream, writes: span.Patience) Wait {
    if (!st.base.unbound) return h.waitUntil(io, writes.until);
    var wait: Wait = .by(writes.end(io));
    wait.writes = writes;
    return wait;
}

/// Wait to be woken, no longer than `deadline`: for what `on` says of `st`,
/// or of the connection without one, or to take the reading token. Called
/// and returns with the lock held.
fn awaitChange(io: Io, held: anytype, on: Awaited, st: ?*Stream, deadline: ?Io.Timestamp) Error!void {
    const timeout: Io.Timeout = if (deadline) |d| .{ .deadline = .{ .raw = d, .clock = .awake } } else .none;
    const shared = held.value();
    handOn(io, shared);
    var waiter: Waiter = .{ .stream = st, .on = on };
    shared.list(&waiter);
    // However the wait ends the lock is held again. A task that was woken as
    // it gave up still has the token to see to, which `letGo` does.
    defer if (!waiter.woken) shared.unlist(&waiter) else if (on != .room) {
        shared.woken -= 1;
    };
    held.wait(&waiter.wake, io, timeout) catch |err| return switch (err) {
        error.Timeout => if (deadline != null and !span.before(Io.Clock.awake.now(io), deadline.?)) error.TimedOut else {},
        error.Canceled => error.Canceled,
        error.WaiterLimit => error.ConnectionFailed,
    };
}

/// Take a turn for `st`, or for the connection: read one frame if no one is
/// reading, else wait for whoever is to bring what `on` says. Called and
/// returns with the lock held, which its caller lets go by `letGo`. What a task
/// out of its time left to be written goes first, and is the turn.
fn pump(h: *H2, io: Io, held: anytype, on: Awaited, st: ?*Stream, wait: Wait) Error!void {
    if (held.value().outbox.ready() and !late(io, wait.writes)) return h.post(io, held, wait.writes);
    if (held.value().reading) return awaitChange(io, held, on, st, wait.end);
    // The task that writes beside this one cannot wake it from the socket (`giveUp`).
    const looks_at = if (st) |s| if (on == .frame) s.base.duplex.looksAt(io) else null else null;
    var turn = wait;
    turn.end = span.nearer(wait.end, looks_at);
    h.takeFrame(io, held, turn) catch |err| {
        // A canceled task begins no write: another's does, or its stream's end.
        if (err != error.Canceled) try h.post(io, held, wait.writes);
        if (err == error.TimedOut and looks_at != null) {
            const now = Io.Clock.awake.now(io);
            const is_over = if (wait.end) |end| !span.before(now, end) else false;
            if (!is_over and !span.before(now, looks_at.?)) return;
        }
        return err;
    };
    // What the frame asked to be written goes after the token is back. With
    // nothing to write the lock stays held, and a caller with more to wait for
    // takes the token again.
    return h.post(io, held, wait.writes);
}

/// Take the reading token, which is free, and one frame with it. The token
/// goes back once the frame is handled and taken off the stream, so the next
/// reader starts at the next frame. Called and returns with the lock held.
fn takeFrame(h: *H2, io: Io, held: anytype, wait: Wait) Error!void {
    held.value().reading = true;
    // Nothing more is said to a server a write to has failed.
    const asks = !held.value().over();
    held.deinit(io);
    const read = h.readFrame(io, wait, asks);
    held.* = h.shared.acquireUncancelable(io);
    defer held.value().reading = false;
    const frame = read catch |err| switch (err) {
        error.Silent => return h.ask(io, held.value()),
        else => |e| return e,
    };
    return h.handleFrame(io, held.value(), frame);
}

/// Hand a frame read to the protocol state and its event to the streams,
/// then take it off the reader; under the lock, with the reading token. One
/// that ends the connection is kept in `failure`, where every stream reads it.
fn handleFrame(h: *H2, io: Io, shared: *Shared, read: struct { h2.Head, []const u8 }) error{ ConnectionFailed, OutOfMemory }!void {
    const head, const payload = read;
    defer h.conn.reader().toss(h2.head_len + payload.len);
    switch (head.type) {
        .headers, .continuation, .data => if (find(shared, head.stream)) |st| {
            st.base.began = true;
        },
        else => {},
    }
    const event = shared.proto.receive(shared.outbox.writer(), head, payload) catch |err| switch (err) {
        error.ConnectionError => {
            shared.failure = .protocol;
            return error.ConnectionFailed;
        },
        error.WriteFailed => {
            shared.failure = .out_of_memory;
            return error.OutOfMemory;
        },
    };
    // A stream cannot be given what the protocol state took: the connection
    // ends.
    if (event) |e| h.dispatch(io, shared, e) catch {
        shared.failure = .out_of_memory;
    };
    // A server that does not read what it asks for: nothing more goes to it.
    if (shared.outbox.over() and shared.failure == null) shared.failure = .protocol;
}

/// Read one whole frame, no longer than `wait`, and leave it in the
/// reader's buffer. What came of one by the wait's end stays there for the
/// next reader. `Silent` is a server that said nothing until `silentAt`, for a
/// reader that `asks`.
fn readFrame(h: *H2, io: Io, wait: Wait, asks: bool) (Error || error{Silent})!struct { h2.Head, []const u8 } {
    const conn = h.conn;
    const r = conn.reader();
    conn.patience = wait.patience;
    if (asks) if (h.ctx.http2.ping) |ping| {
        const quiet = if (h.unanswered()) ping.timeout else ping.after;
        if (conn.patience.silence == null or span.shorter(quiet, conn.patience.silence.?)) conn.patience.silence = quiet;
    };
    defer conn.patience = .{};
    // Wait for the frame to start without a read that ends the socket on
    // cancelation or time: either leaves the connection whole for the
    // other streams.
    while (r.bufferedLen() < h2.head_len) {
        if (wait.end) |t| if (!span.before(Io.Clock.awake.now(io), t)) return error.TimedOut;
        if (asks and h.outOf(io)) return error.Silent;
        const ends = span.nearer(wait.end, if (asks) h.silentAt() else null);
        const quiet: Io.Timeout = if (ends) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else span.within(idle_wait);
        switch (conn.awaitReadable(io, quiet) catch return error.Canceled) {
            .ready, .unbounded => break,
            // Which of the two it was the next round says.
            .timed_out => {},
        }
    }
    const head_bytes = r.peek(h2.head_len) catch {
        return h.readFailed(io, asks);
    };
    const head = h2.Head.parse(head_bytes[0..h2.head_len]);
    const whole = h2.head_len + @as(usize, head.len);
    if (whole > r.buffer.len) {
        // Past any frame this end allows: the protocol state refuses it
        // from its head.
        return .{ head, &.{} };
    }
    const bytes = r.peek(whole) catch {
        return h.readFailed(io, asks);
    };
    return .{ head, bytes[h2.head_len..] };
}

/// A read of the connection failed: it fails for every stream, as the
/// connection names the failure; one the reader gave up, only for the
/// reader.
fn readFailed(h: *H2, io: Io, asks: bool) (Error || error{Silent}) {
    if (h.conn.gaveUp()) |why| return if (asks and why == error.TimedOut and h.outOf(io)) error.Silent else why;
    const err = h.conn.readError();
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (shared.failure == null) shared.failure = .{ .io = if (err == error.Canceled) error.ConnectionFailed else err };
    return err;
}

/// What a frame's event means for the streams, and who it wakes, under the
/// lock.
fn dispatch(h: *H2, io: Io, shared: *Shared, event: h2.Connection.Event) Allocator.Error!void {
    switch (event) {
        .headers => |hd| {
            const st = find(shared, hd.stream) orelse return;
            defer wakeStream(io, shared, st);
            switch (try st.base.takeHead(io, h.ctx, hd.fields, hd.end_stream)) {
                .malformed => return malformed(shared, st),
                .final => if (shared.proto.stream(st.id)) |s| {
                    s.content_length = st.base.content_length;
                },
                .interim, .trailers => {},
            }
        },
        // A server opens no stream here: this one is of no request's.
        .headers_too_large => |hd| {
            shared.proto.reset(shared.outbox.writer(), hd.stream, .refused_stream) catch {
                shared.failure = .out_of_memory;
            };
            shared.proto.release(hd.stream);
        },
        .data => |d| {
            const st = find(shared, d.stream) orelse {
                // No one is left to read it: given back.
                shared.proto.giveBack(shared.outbox.writer(), d.stream, d.bytes.len) catch {
                    shared.failure = .out_of_memory;
                };
                return;
            };
            try st.recv.append(&h.ctx.buffers, io, d.bytes, st.base.content_length orelse 0, h.ctx.http2.window.raw());
            if (d.end_stream) st.base.recv_end = true;
            wakeStream(io, shared, st);
        },
        .reset => |rs| if (find(shared, rs.stream)) |st| {
            st.reset_code = rs.code;
            st.base.falls_back = rs.code == .http_1_1_required;
            wakeStream(io, shared, st);
        },
        .reset_sent => |rs| if (find(shared, rs.stream)) |st| {
            st.reset_code = rs.code;
            wakeStream(io, shared, st);
        },
        .goaway => |g| {
            // Streams past the last the server processed may go again on
            // another connection.
            for (shared.streams.items) |st| if (st.id > g.last_stream) {
                st.refused = true;
                wakeStream(io, shared, st);
            };
            if (g.code != .no_error) shared.failure = .going_away;
        },
        .window => |id| if (id == 0) wakeSenders(io, shared) else if (find(shared, id)) |st| wakeStream(io, shared, st),
        // A changed window is every stream's, and a task may wait for the
        // settings themselves.
        .settings => wakeAll(io, shared),
        // An exchange may wait for it before it goes on the connection.
        .ping_ack => wakeAll(io, shared),
        .settings_ack => {},
    }
}

/// A response the client cannot take: its stream is reset (RFC 9113
/// §8.1.1) and its exchange fails.
fn malformed(shared: *Shared, st: *Stream) void {
    // A reset that cannot be written: the connection has failed, which ends the stream too.
    shared.proto.reset(shared.outbox.writer(), st.id, .protocol_error) catch {
        shared.failure = .out_of_memory;
    };
    st.reset_code = .protocol_error;
}

fn find(shared: *Shared, id: u31) ?*Stream {
    for (shared.streams.items) |st| if (st.id == id) return st;
    return null;
}

/// Take `st` off the streams frames are handed to.
fn forget(shared: *Shared, st: *const Stream) void {
    for (shared.streams.items, 0..) |s, i| if (s == st) {
        _ = shared.streams.swapRemove(i);
        return;
    };
}

/// The end goes in an empty DATA frame, which no window holds back. A stream
/// this end may no longer write on is left to `finish`, which resets it; an end
/// the outbox cannot take fails the connection, as any frame does.
fn endAndFinish(base: *Base, io: Io) void {
    const st = Stream.of(base);
    const h = st.h2;
    {
        var held = h.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        const shared = held.value();
        if (!shared.over() and st.reset_code == null and !st.base.sent_end) {
            if (shared.proto.writeData(shared.outbox.writer(), st.id, "", true)) |_| {
                st.base.sent_end = true;
            } else |err| switch (err) {
                error.StreamClosed => {},
                error.WriteFailed => shared.failure = .out_of_memory,
                error.TooManyStreams, error.GoingAway => unreachable, // unreachable: only opening a stream is refused these
            }
            h.postLast(io, &held, st.base.write_patience);
        }
    }
    finish(base, io);
}

/// The reset is a CANCEL.
fn finish(base: *Base, io: Io) void {
    const st = Stream.of(base);
    const h = st.h2;
    {
        const writes = st.base.write_patience;
        var held = h.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        const shared = held.value();
        if (!shared.over() and st.reset_code == null and !(st.base.recv_end and st.base.sent_end)) {
            // A reset the outbox cannot take fails the connection, which ends
            // the stream too.
            shared.proto.reset(shared.outbox.writer(), st.id, .cancel) catch {
                shared.failure = .out_of_memory;
            };
        }
        shared.proto.release(st.id);
        forget(shared, st);
        h.retire(io, shared, st);
        h.postLast(io, &held, writes);
        const now = held.value();
        if (now.streams.items.len == 0 and now.outbox.drained()) now.outbox.rest(&h.sending);
    }
}

/// `st` is done with, no frame handed to it any more, under the lock: its
/// buffers go back, and it is kept for the next stream; one there is no room
/// to keep is freed.
fn retire(h: *H2, io: Io, shared: *Shared, st: *Stream) void {
    st.base.release(io, h.ctx);
    st.recv.deinit(&h.ctx.buffers, io);
    st.* = undefined;
    shared.spare.append(h.ctx.gpa, st) catch h.ctx.gpa.destroy(st);
}
