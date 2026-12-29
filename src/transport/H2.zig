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
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;
const Field = wire.fields.Field;
const Connection = @import("Connection.zig");
const Context = @import("Context.zig");
const BufferPool = @import("BufferPool.zig");
const span = @import("../span.zig");
const TlsInfo = @import("../tls.zig").Info;
const Outbox = @import("Outbox.zig");
const Ring = @import("Ring.zig");
const Timed = @import("../net/Timed.zig");

const H2 = @This();

conn: *Connection,
ctx: *Context,
/// What TLS agreed on the connection, for its responses; null without it.
tls: ?TlsInfo,
/// Private: the protocol state and the streams, behind the write lock.
shared: aegis.BlockingGuarded(Shared),
/// Private: when the server was last asked whether it is there
/// (`Context.http2.ping`). The reading token's.
asked_at: ?Io.Timestamp = null,
/// The exchanges using the connection now.
users: sync.Gauge = .init(.fromRaw(0)),
/// Private: what `create` allocated besides this value.
memory: []align(64) u8,
/// Private: the bytes the task holding the send role is writing, outside
/// the lock.
sending: std.ArrayList(u8) = .empty,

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
pub fn create(ctx: *Context, io: Io, conn: *Connection) Connection.IoError!*H2 {
    const h = try allocate(ctx, conn);
    errdefer h.abandon();
    try h.begin(io);
    return h;
}

/// What `upgraded` gives: the connection, and the stream the upgraded
/// request's response comes on.
pub const Upgraded = struct { h2: *H2, stream: *Stream };

/// Speak HTTP/2 on `conn`, whose server answered its HTTP/1.1 request's
/// `Upgrade: h2c` with a 101 (RFC 7540 §3.2): the preface and settings go
/// out now, within `conn`'s deadline, and that request, sent whole, is stream
/// 1, whose response comes on it; `head` for a `HEAD`.
pub fn upgraded(ctx: *Context, io: Io, conn: *Connection, head: bool) Connection.IoError!Upgraded {
    const h = try allocate(ctx, conn);
    errdefer h.abandon();
    const st = try ctx.gpa.create(Stream);
    st.* = .{ .h2 = h, .id = 1, .sent_end = true, .expects_body = !head, .write_patience = .{ .until = conn.deadline }, .interface = .{ .vtable = &.{ .stream = Stream.streamRead }, .buffer = &.{}, .seek = 0, .end = 0 } };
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
    return .{ .h2 = h, .stream = st };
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
        .conn = conn,
        .ctx = ctx,
        .tls = conn.tlsInfo(),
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

/// Close the connection, telling the peer when it can still hear, within
/// `Connection.last_word`, and free what it held. No exchange may be using it.
/// A cancel waits until all is closed, as in `Connection.close`.
pub fn close(h: *H2, io: Io) void {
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
    h.sending.deinit(h.ctx.gpa);
    h.conn.close(io);
    h.ctx.gpa.free(h.memory);
    h.ctx.gpa.destroy(h);
}

/// Whether a new exchange can go on the connection now: every one using it
/// has a stream or is about to open one, so its users are what is counted
/// against the streams the server allows.
pub fn canOpen(h: *H2, io: Io) bool {
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return h.holds(held.value(), @as(usize, h.users.load(.acquire).raw()) + 1);
}

/// Whether the connection can carry `exchanges` at once, as the server
/// allows them.
fn holds(h: *const H2, shared: *const Shared, exchanges: usize) bool {
    if (shared.over() or !shared.proto.opens()) return false;
    const most = h.ctx.http2.streams;
    return exchanges <= @min(shared.proto.remote.max_concurrent_streams orelse most, most);
}

/// Whether the exchange just given the connection, one of its users already,
/// can go on it, after a look at what came while no task read it: the whole
/// frames waiting are taken, a GOAWAY among them, and the connection's end
/// is found. It leaves the look to a task that is reading, and waits for
/// nothing more, but where a silent server is asked after: one silent for that
/// long answers first, no longer than `deadline`. Over TLS the session takes in
/// the records that came, its own among them, so a close behind one is found
/// too.
pub fn alive(h: *H2, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!bool {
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
    return h.holds(held.value(), h.users.load(.acquire).raw());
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

/// Whether the connection can carry exchanges still.
pub fn usable(h: *H2, io: Io) bool {
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    return !shared.over() and shared.proto.opens();
}

/// Why an exchange's stream failed.
pub const Error = error{
    /// The connection failed, or the peer reset the stream.
    ConnectionFailed,
    TlsFailed,
    ClientCertificateRejected,
    /// The peer went away before it processed the stream: it may go again.
    Refused,
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep an operation's
    /// deadline: it did not run.
    ConcurrencyUnavailable,
    Canceled,
    OutOfMemory,
};

/// A head before the response's, its fields in a pooled buffer.
pub const Interim = struct { status: u10, buffer: BufferPool.Buffer, fields: []const Field };

/// The most interim heads kept for a request that does not take them; those
/// past it are dropped, as a client may drop any.
const max_interims = 16;

/// One exchange's stream.
pub const Stream = struct {
    h2: *H2,
    id: u31,
    /// The response's head, its fields in a pooled buffer, once it came.
    status: ?u10 = null,
    head_buffer: BufferPool.Buffer = &.{},
    fields: []const Field = &.{},
    /// A 100 came: the server waits for the body.
    go_ahead: bool = false,
    /// Whether the other interim heads are kept for the request, and those
    /// that came and it has not taken, oldest first.
    hears: bool = false,
    interims: std.ArrayList(Interim) = .empty,
    /// A frame of the response came, taken or refused.
    heard: bool = false,
    /// Received data, no more of it than the window.
    recv: Ring = .{},
    recv_end: bool = false,
    /// The length the response's head declared.
    content_length: ?u64 = null,
    reset_code: ?h2.ErrorCode = null,
    refused: bool = false,
    trailer_buffer: BufferPool.Buffer = &.{},
    trailers: ?[]Field = null,
    /// The request's end went.
    sent_end: bool = false,
    /// A response with a body may come: not to a `HEAD`.
    expects_body: bool = true,
    /// The reader of the response's data.
    interface: Io.Reader,
    read_io: Io = undefined,
    read_deadline: ?Io.Timestamp = null,
    read_failure: ?Error = null,
    /// The reader's time ended a write it made after a read that gave it data:
    /// the next read with nothing to give says so.
    overran: bool = false,
    /// No activity timeout bounds the reads and writes: a tunnel's protocol
    /// keeps its own time.
    unbound: bool = false,
    /// What bounds this end's writes, its end or its reset among them: the
    /// exchange's deadline, or on an unbound stream what its protocol gave. The
    /// writing task's own.
    write_patience: span.Patience = .{},
    /// The tasks listed as waiting for this stream: its reader, and the
    /// writer of its request's body.
    waiters: u8 = 0,

    /// `write_patience`, and no longer than `deadline`.
    fn writesBy(st: *const Stream, deadline: ?Io.Timestamp) span.Patience {
        return .{ .until = span.nearer(st.write_patience.until, deadline), .silence = st.write_patience.silence };
    }

    /// Whether the server answered and has no use for the rest of the
    /// request's body: its whole response came, or a head that is no
    /// success. A success still coming may be made of the body as it goes.
    fn answered(st: *const Stream) bool {
        const status = st.status orelse return false;
        return st.recv_end or status >= 300;
    }

    /// Whether `interim` is kept, with its buffer, for the request to hear of:
    /// one past `max_interims`, or that there is no memory for, is not, as a
    /// client may drop any.
    fn keep(st: *Stream, gpa: Allocator, interim: Interim) bool {
        if (st.interims.items.len == max_interims) return false;
        st.interims.append(gpa, interim) catch return false;
        return true;
    }

    /// The response's data, as it comes.
    pub fn reader(st: *Stream, io: Io) *Io.Reader {
        st.read_io = io;
        return &st.interface;
    }

    fn streamRead(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const st: *Stream = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Stream's interface
        return st.take(w, limit) catch |err| switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.WriteFailed => error.WriteFailed,
            else => |e| {
                st.read_failure = e;
                return error.ReadFailed;
            },
        };
    }

    fn take(st: *Stream, w: *Io.Writer, limit: Io.Limit) (Error || error{ EndOfStream, WriteFailed })!usize {
        const h = st.h2;
        const io = st.read_io;
        var held = h.shared.acquire(io) catch return error.Canceled;
        defer letGo(io, &held);
        const until: Wait = if (st.unbound) .by(st.read_deadline) else h.waitUntil(io, st.read_deadline);
        while (st.recv.len == 0) {
            if (st.recv_end) return error.EndOfStream;
            if (st.overran) return error.TimedOut;
            try h.failed(st, held.value());
            try h.pump(io, &held, .frame, st, until);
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

    /// Whether the next read has something to find: data, the stream's end
    /// or its failure.
    pub fn arrived(st: *Stream, io: Io) Io.Cancelable!bool {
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
        return st.interface.bufferedLen() != 0 or st.recv.len != 0 or st.recv_end;
    }

    /// Whether data waits to be read, or the data's end; no frame is read for
    /// it.
    pub fn waits(st: *Stream, io: Io) bool {
        var held = st.h2.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        return st.holds();
    }

    /// Wait up to `timeout` for data, the stream's end or its failure,
    /// which the next read finds; a wait that times out leaves the stream
    /// and the connection as they were. So `timeout` is not the time of what
    /// the frames that come ask to be written: that is the reads'.
    pub fn awaitReadable(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
        const h = st.h2;
        var held = h.shared.acquire(io) catch return error.Canceled;
        defer letGo(io, &held);
        var until: Wait = .by(span.ending(io, timeout));
        until.writes = .{ .until = st.read_deadline };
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
    if (st.reset_code) |code| return if (code == .refused_stream) error.Refused else error.ConnectionFailed;
    if (shared.failure) |f| return switch (f) {
        // What its GOAWAY did not count as unprocessed (`refused`) it may
        // have acted on (RFC 9113 §6.8): such a stream does not go again.
        .going_away, .protocol => error.ConnectionFailed,
        .out_of_memory => error.OutOfMemory,
        .io => |err| err,
    };
}

/// The server's settings, once its first SETTINGS frame came, reading
/// frames for every stream meanwhile, no longer than `deadline` or the
/// activity timeout.
pub fn awaitSettings(h: *H2, io: Io, deadline: ?Io.Timestamp) Error!h2.Settings {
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
    return held.value().proto.remote;
}

/// What a stream opens with.
pub const Opens = struct {
    /// No body follows the head.
    end_stream: bool = false,
    /// A `HEAD`, whose response has no body.
    head: bool = false,
    /// The request takes the interim heads that come (`takeInterim`).
    hears: bool = false,
    /// When the exchange ends, on the awake clock: what bounds this end's
    /// writes for it, its reset among them (`Stream.write_patience`).
    deadline: ?Io.Timestamp = null,
};

/// Open a stream with the request's head `fields`. One that
/// cannot open leaves nothing on the connection, and the other streams as
/// they were unless the connection failed, as it does when `opens.deadline`
/// comes in the middle of the write; `HeadTooLarge` is a head past
/// what one block may take.
pub fn open(h: *H2, io: Io, fields: []const hpack.Field, opens: Opens) (Error || error{HeadTooLarge})!*Stream {
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    const shared = held.value();
    if (shared.over()) return error.ConnectionFailed;
    const writes: span.Patience = .{ .until = opens.deadline };
    if (late(io, writes)) return error.TimedOut;
    if (!shared.proto.encoder.fitsIn(fields, shared.scratch.len)) return error.HeadTooLarge;
    const id = shared.proto.open() catch return error.Refused;
    errdefer shared.proto.release(id);
    const st = shared.spare.pop() orelse try h.ctx.gpa.create(Stream);
    st.* = .{ .h2 = h, .id = id, .sent_end = opens.end_stream, .expects_body = !opens.head, .hears = opens.hears, .write_patience = writes, .interface = .{ .vtable = &.{ .stream = Stream.streamRead }, .buffer = &.{}, .seek = 0, .end = 0 } };
    // The task that reads may hand it frames while the head is written.
    errdefer h.retire(io, shared, st);
    try shared.streams.append(h.ctx.gpa, st);
    errdefer forget(shared, st);
    shared.proto.writeHeaders(shared.outbox.writer(), id, fields, opens.end_stream, shared.scratch) catch {
        shared.failure = .out_of_memory;
        return error.OutOfMemory;
    };
    try h.post(io, &held, writes);
    return st;
}

/// The data every server takes in one frame (RFC 9113 §4.2). A body gathered
/// in a buffer goes in pieces of it, so that no frame is a small rest.
pub const frame_data = 16 << 10;

/// What became of the bytes `sendBody` was given.
pub const Sent = enum {
    /// All of them went.
    whole,
    /// The server answered without them: the body stops here, its end not
    /// sent, and the response is there to read.
    answered,
};

/// Send `bytes` of a request's body, waiting for the windows; the body ends
/// after them when `end_stream`. It stops once the server answered and
/// wants no more of it. A `deadline` that comes in the middle of a write ends
/// the connection; one that comes between two leaves that whole.
pub fn sendBody(h: *H2, io: Io, st: *Stream, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp) Error!Sent {
    return h.write(io, st, bytes, end_stream, deadline, .body);
}

/// Send `bytes` on a stream that carries bytes both ways, waiting for the
/// windows, whatever the peer sent; this side ends after them when
/// `end_stream`.
pub fn send(h: *H2, io: Io, st: *Stream, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp) Error!void {
    _ = try h.write(io, st, bytes, end_stream, deadline, .tunnel);
}

/// Send the trailer `fields` of a request, which end its body; nothing once
/// the server answered without the rest. `HeadTooLarge` and the exchange's
/// deadline as for `open`.
pub fn sendTrailers(h: *H2, io: Io, st: *Stream, fields: []const hpack.Field) (Error || error{HeadTooLarge})!void {
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    if (st.answered()) return;
    const shared = held.value();
    try h.failed(st, shared);
    if (late(io, st.write_patience)) return error.TimedOut;
    if (!shared.proto.encoder.fitsIn(fields, shared.scratch.len)) return error.HeadTooLarge;
    shared.proto.writeHeaders(shared.outbox.writer(), st.id, fields, true, shared.scratch) catch |err| {
        if (err != error.WriteFailed) return error.ConnectionFailed;
        shared.failure = .out_of_memory;
        return error.OutOfMemory;
    };
    st.sent_end = true;
    try h.post(io, &held, st.write_patience);
}

/// What the bytes of a write are: a request's body, which an answer ends, or
/// those of a stream that carries bytes both ways.
const Carries = enum { body, tunnel };

fn write(h: *H2, io: Io, st: *Stream, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp, carries: Carries) Error!Sent {
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    const writes = st.writesBy(deadline);
    var until = h.writeWait(io, st, writes);
    var rest = bytes;
    while (true) {
        if (carries == .body and st.answered()) return .answered;
        h.failed(st, held.value()) catch |err| return cutShort(st, carries, err);
        if (late(io, writes)) return error.TimedOut;
        if (held.value().outbox.backlog() >= Outbox.high_water) {
            // Room comes as the task writing takes what waits, or as this
            // one does when no one is writing.
            const sends = held.value().outbox.ready();
            try h.post(io, &held, writes);
            if (sends) until = h.writeWait(io, st, writes);
            if (held.value().outbox.backlog() >= Outbox.high_water) try awaitChange(io, &held, .room, st, until.end);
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
            if (rest.len == 0 and (n != 0 or !end_stream or bytes.len == 0)) {
                if (end_stream) st.sent_end = true;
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
        if (shut) h.pump(io, &held, .window, st, until) catch |err| return cutShort(st, carries, err);
    }
}

/// What a write on `st` that nothing more goes on came to: the answer where a
/// final head came, as for a body sent whole, else the failure. A time that ran
/// out, or a cancel, is the writer's own.
fn cutShort(st: *const Stream, carries: Carries, err: Error) Error!Sent {
    if (carries == .tunnel or st.status == null) return err;
    return switch (err) {
        error.TimedOut, error.Canceled => err,
        else => .answered,
    };
}

/// The oldest interim head `st` has kept, its buffer the caller's to give
/// back; null with none.
pub fn takeInterim(h: *H2, io: Io, st: *Stream) ?Interim {
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return if (st.interims.items.len == 0) null else st.interims.orderedRemove(0);
}

/// Wait for the response's head on `st`, or for an interim one it keeps,
/// reading frames for every stream when this task holds the token, no longer
/// than `deadline` or the activity timeout.
pub fn awaitHead(h: *H2, io: Io, st: *Stream, deadline: ?Io.Timestamp) Error!void {
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    const until = h.waitUntil(io, deadline);
    while (st.status == null and st.interims.items.len == 0) {
        try h.failed(st, held.value());
        try h.pump(io, &held, .frame, st, until);
    }
}

/// Whether any of the response to `st` came, one the client refused
/// included: the server has then acted on the request.
pub fn heard(h: *H2, io: Io, st: *const Stream) bool {
    var held = h.shared.acquireUncancelable(io);
    defer held.deinit(io);
    return st.heard;
}

/// Wait until `until`, or the exchange's deadline, for a word on a request
/// that asked `Expect: 100-continue`: a 100, or the final head, which then is
/// the answer. Nothing coming in time, or no more than another interim head,
/// is no error.
pub fn awaitInterim(h: *H2, io: Io, st: *Stream, until: Io.Timestamp) Error!void {
    var held = h.shared.acquire(io) catch return error.Canceled;
    defer letGo(io, &held);
    var wait: Wait = .by(span.nearer(until, st.write_patience.until));
    wait.writes = st.write_patience;
    while (st.status == null and !st.go_ahead) {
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
    if (!st.unbound) return h.waitUntil(io, writes.until);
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
    h.takeFrame(io, held, wait) catch |err| {
        // A canceled task begins no write: another's does, or its stream's end.
        if (err != error.Canceled) try h.post(io, held, wait.writes);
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
            st.heard = true;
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
            const class = BufferPool.Class.fitting(h2.message.copySize(hd.fields)) orelse return malformed(shared, st);
            const buffer = h.ctx.buffers.acquire(io, class) catch return error.OutOfMemory;
            const kept = place.fields(buffer, hd.fields) orelse aegis.assert.never("the class fits the fields");
            if (st.status == null) {
                const head = h2.message.checkResponse(kept) orelse {
                    h.ctx.buffers.release(io, buffer);
                    return malformed(shared, st);
                };
                // No upgrade over HTTP/2 (RFC 9113 §8.6).
                if (head.status == 101) {
                    h.ctx.buffers.release(io, buffer);
                    return malformed(shared, st);
                }
                if (head.status / 100 == 1) {
                    if (hd.end_stream) {
                        h.ctx.buffers.release(io, buffer);
                        return malformed(shared, st);
                    }
                    st.go_ahead = st.go_ahead or head.status == 100;
                    const for_request = st.hears and head.status != 100 and st.keep(h.ctx.gpa, .{ .status = head.status, .buffer = buffer, .fields = head.fields });
                    if (!for_request) h.ctx.buffers.release(io, buffer);
                    return;
                }
                const has_body = st.expects_body and head.status != 204 and head.status != 304;
                // A length declared for a body that has already ended (RFC 9113 §8.1.1).
                if (has_body and hd.end_stream and (head.content_length orelse 0) != 0) {
                    h.ctx.buffers.release(io, buffer);
                    return malformed(shared, st);
                }
                st.head_buffer = buffer;
                st.fields = head.fields;
                st.status = head.status;
                if (has_body) {
                    st.content_length = head.content_length;
                    if (shared.proto.stream(st.id)) |s| s.content_length = head.content_length;
                }
            } else {
                if (!hd.end_stream or !h2.message.checkTrailers(kept)) {
                    h.ctx.buffers.release(io, buffer);
                    return malformed(shared, st);
                }
                st.trailer_buffer = buffer;
                st.trailers = kept;
            }
            if (hd.end_stream) st.recv_end = true;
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
            try st.recv.append(&h.ctx.buffers, io, d.bytes, st.content_length orelse 0, h.ctx.http2.window.raw());
            if (d.end_stream) st.recv_end = true;
            wakeStream(io, shared, st);
        },
        .reset => |rs| if (find(shared, rs.stream)) |st| {
            st.reset_code = rs.code;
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

/// End this end's side of `st` when it has not, with an empty DATA frame,
/// which no window holds back; then `finish` it. A stream this end may no
/// longer write on is left to `finish`, which resets it; an end the outbox
/// cannot take fails the connection, as any frame does.
pub fn endAndFinish(h: *H2, io: Io, st: *Stream) void {
    {
        var held = h.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        const shared = held.value();
        if (!shared.over() and st.reset_code == null and !st.sent_end) {
            if (shared.proto.writeData(shared.outbox.writer(), st.id, "", true)) |_| {
                st.sent_end = true;
            } else |err| switch (err) {
                error.StreamClosed => {},
                error.WriteFailed => shared.failure = .out_of_memory,
                error.TooManyStreams, error.GoingAway => unreachable, // unreachable: only opening a stream is refused these
            }
            h.postLast(io, &held, st.write_patience);
        }
    }
    h.finish(io, st);
}

/// The exchange on `st` is done: a stream still open is reset (CANCEL),
/// within the time its writes have, and the stream's memory goes back, the
/// data no one read with it.
pub fn finish(h: *H2, io: Io, st: *Stream) void {
    {
        const writes = st.write_patience;
        var held = h.shared.acquireUncancelable(io);
        defer letGo(io, &held);
        const shared = held.value();
        if (!shared.over() and st.reset_code == null and !(st.recv_end and st.sent_end)) {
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
    const buffers = &h.ctx.buffers;
    if (st.head_buffer.len != 0) buffers.release(io, st.head_buffer);
    if (st.trailer_buffer.len != 0) buffers.release(io, st.trailer_buffer);
    for (st.interims.items) |kept| buffers.release(io, kept.buffer);
    st.interims.deinit(h.ctx.gpa);
    st.recv.deinit(buffers, io);
    st.* = undefined;
    shared.spare.append(h.ctx.gpa, st) catch h.ctx.gpa.destroy(st);
}
