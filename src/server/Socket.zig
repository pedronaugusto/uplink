//! One connection's I/O on a server: the socket and its TLS session, and
//! the deadline each wait is kept to. Every read and write goes through one
//! place, which keeps the deadline of the wait at hand: the TLS handshake,
//! the time between requests, the whole of a request's head, or, while a
//! request is answered, the activity timeout of each operation. A plain
//! connection keeps a 4 KiB read buffer between requests and nothing
//! else; its write buffer is borrowed while it answers.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const cloak = @import("cloak");
const wire = @import("uplink.wire");
const tls = @import("../tls.zig");
const place = @import("../place.zig");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const Timed = @import("../net/Timed.zig");
const watching = @import("../net/watching.zig");
const Duplex = @import("../transport/Duplex.zig");
const Networks = @import("../net/Networks.zig");
const stream_owner = @import("../net/stream.zig");
const reactor = @import("reactor");
const Context = @import("Context.zig");
const Peer = @import("Peer.zig");
const Tasks = @import("Tasks.zig");
const BufferPool = @import("../transport/BufferPool.zig");

const Socket = @This();

/// Private: what the server's connections share.
context: *Context,
/// Private: the `Io` the connection's task runs on, for the adapters.
/// Moved only by the task that has the connection to itself (`adopt`).
io: Io,
/// Private: the socket, and its one owner.
stream: stream_owner.Owned,
/// Private: the connection's place on the server's live list.
entry: Context.Entry,
/// Private: the socket's operations, each ended at its deadline.
timed: Timed,
/// When the request being answered ends, on the awake clock; null for no end.
answer_by: ?Io.Timestamp = null,
/// Private: there is no socket, and this takes every byte sent.
offline: ?*Io.Writer = null,
input: SocketReader,
output: SocketWriter,
/// Private: TLS, when the server speaks it.
session: cloak.tls.Session = undefined,
secure: bool = false,
/// Who the client is, as its requests say.
peer: Peer,
session_buffers: [2]BufferPool.Buffer = .{ &.{}, &.{} },
/// Private: the certificates the session began with, where they may change:
/// it points into them until it ends.
certificates: ?tls.Certificates.Set = null,
/// Which wait the next operation is part of; on a multiplexed connection,
/// the next read.
phase: Phases.Runtime(void) = .init({}),
/// The end of the handshake, the idle wait or the head, on the awake
/// clock; or of a hijacked connection's reads, when its handler set one.
until: ?Io.Timestamp = null,
/// What bounds each write of a hijacked connection, when its handler says
/// so, and of an HTTP/2 one written by the task that answers its stream; one
/// that runs out ends the connection. The writing task's own.
write_patience: span.Patience = .{},
/// Why the first operation that failed did; `failed` reads it.
failure: aegis.Atomic(Failure) = .init(.none),
/// HTTP/2: one task reads while another writes, each write within the
/// activity timeout and `write_patience`, whatever the reading task waits for.
multiplexed: bool = false,
/// HTTP/2: since when no stream has been open, for the reading task's wait.
quiet: aegis.Atomic(Quiet) = .init(.busy),
/// HTTP/2: when the reading task gives up the read at hand though the
/// connection may wait on (`readMultiplexed`); null for no such time.
patience: ?Io.Timestamp = null,
/// HTTP/2: the last read failed for `patience` alone (`gaveUp`).
impatient: bool = false,
/// HTTP/2: what asks a client that says nothing whether it is there, as
/// `Options.http2_settings` has it; null asks nothing.
pulse: ?*Pulse = null,
/// HTTP/2: the client was asked and said nothing.
unanswered: bool = false,
/// The handler took the connection over.
hijacked: bool = false,
/// Private: HTTP/1.1's handler at work, whose client is asked after meanwhile.
turn: Turn = .{},
/// The final head of the request being answered went out, on HTTP/1.1.
responded: bool = false,
/// HTTP/1.1: a request's body and its response go at the same time, each a task's
/// (`goBothWays`), until the handler returns.
duplex: Duplex = .{},
/// Private: what the response has written since.
sent_beside: usize = 0,
/// Private: the task that read the body was canceled, and it alone.
read_canceled: bool = false,
/// Private: `close` ends the connection with a reset (`resetOnClose`).
reset_on_close: bool = false,

/// A handler's turn to answer on an HTTP/1.1 connection, which is canceled when its
/// client leaves. The task that answers begins and ends it, and another one asks.
pub const Turn = struct {
    /// The connection's own task, where somebody may cancel it.
    task: ?Tasks.Handle = null,
    stands: aegis.Atomic(Stands) = .init(.off),
    /// The request's body was read: what comes after it is the client's next request, or
    /// its end.
    whole: sync.Latch = .init(.clear),

    const Stands = enum(u8) {
        /// No handler works, or one that is not canceled when its client leaves.
        off,
        /// One began since the last look.
        fresh,
        /// One was at work at the last look.
        worked,
        /// A look reads from the connection.
        looking,
        /// The handler asks for itself (`awaitGone`).
        asking,
        /// The client is gone, and the connection's task canceled for it: it serves no
        /// other request.
        gone,
    };
};

/// What asks an HTTP/2 client whether it is there: the session's, called by
/// the task that reads.
pub const Pulse = struct {
    /// False when there is no reason to ask now.
    askFn: *const fn (p: *Pulse) bool,
};

pub const Phase = enum {
    handshake,
    idle,
    head,
    answer,
    /// Reading what a request left of its body, by the drain's time.
    drain,
    /// The handler took the connection over: it keeps its own time.
    hijacked,
    /// HTTP/2 between frames: a read waits as long as the streams take, and
    /// for the idle timeout from when none is open.
    h2,
};

/// Since when an HTTP/2 connection has had no stream open, in the awake
/// clock's nanoseconds; `busy` while it has one.
const Quiet = enum(u64) {
    busy = std.math.maxInt(u64),
    _,

    const Moment = aegis.units.Instant(.awake, .nanosecond, u64);

    fn at(t: Io.Timestamp) Quiet {
        // The awake clock counts up from its zero, and 584 years on from it.
        return @fromBackingInt(Moment.fromTimestampClamped(t, .exact).raw());
    }

    fn since(q: Quiet) ?Io.Timestamp {
        return if (q == .busy) null else Moment.fromRaw(@backingInt(q)).toTimestamp();
    }
};

/// What starts a phase: the next wait the connection does, or the handler
/// taking it over.
pub const Start = enum { handshake, idle, head, answer, drain, h2, hijack };

/// Which wait an operation belongs to. TLS's handshake comes first and only
/// first; a handler that takes the connection over ends it; any other wait
/// may follow any other.
const Phases = aegis.state.Machine(Phase, Start, .{ .initial = .head, .terminal = &.{.hijacked}, .edges = &phase_edges });
const phase_edges = edges: {
    const Edge = aegis.state.Edge(Phase, Start);
    const waits = [_]Phase{ .idle, .head, .answer, .drain, .h2 };
    var list: [4 + waits.len * (waits.len + 1)]Edge = undefined;
    var n: usize = 0;
    list[n] = .{ .from = .head, .on = .handshake, .to = .handshake };
    n += 1;
    for ([_]Phase{ .idle, .head, .h2 }) |to| {
        list[n] = .{ .from = .handshake, .on = @field(Start, @tagName(to)), .to = to };
        n += 1;
    }
    for (waits) |from| {
        for (waits) |to| {
            list[n] = .{ .from = from, .on = @field(Start, @tagName(to)), .to = to };
            n += 1;
        }
        list[n] = .{ .from = from, .on = .hijack, .to = .hijacked };
        n += 1;
    }
    const all = list;
    break :edges all;
};

/// Begin the phase `start` starts.
pub fn enter(c: *Socket, start: Start) void {
    _ = c.phase.step(start) catch aegis.assert.never("the handshake starts first, and nothing follows a takeover");
}

/// Why an operation failed.
pub const Failure = enum(u8) {
    none,
    timed_out,
    canceled,
    broken,
    /// No task and no bound of the `Io`'s own could keep the operation's
    /// deadline: it did not run.
    unbounded,
};

/// Why a read failed.
pub const ReadError = error{
    /// The connection failed.
    ConnectionFailed,
    /// A wait ran past its timeout.
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// the read did not run.
    ConcurrencyUnavailable,
    Canceled,
};

/// A socket over `endpoint`, with nothing on it yet.
pub fn init(context: *Context, io: Io, endpoint: stream_owner.Endpoint) Socket {
    return .{
        .context = context,
        .io = io,
        .stream = .init(endpoint),
        .entry = .{ .ends = .{ .endpoint = endpoint }, .look = askAfter },
        .timed = .init(endpoint),
        .peer = .{ .remote = addressOf(endpoint) },
        .input = .init(&.{}),
        .output = .init(&.{}),
    };
}

/// The address at the other end of `endpoint`, over IP: none for a Unix socket
/// or a named pipe.
fn addressOf(endpoint: stream_owner.Endpoint) ?Io.net.IpAddress {
    const stream = endpoint.socketStream() orelse return null;
    const address = stream.socket.address;
    return if (address == .ip4 or address == .ip6) address else null;
}

/// A connection that has no socket: `peer` has sent `request`, which is in
/// memory, and `sink` takes every byte the connection sends. Nothing on it
/// waits, so no timeout runs on it. The caller keeps `sink` and `request` until
/// `closeOffline`, which it calls in place of `close`.
pub fn initOffline(context: *Context, io: Io, sink: *Io.Writer, peer: Peer, request: []u8) Socket {
    var c: Socket = .init(context, io, .ofSocket(.{ .socket = .{ .handle = place.noSocket(), .address = .{ .ip4 = .loopback(0) } } }));
    c.offline = sink;
    c.peer = peer;
    c.input.interface = .fixed(request);
    c.output.interface.vtable = &.{ .drain = SocketWriter.drainOffline };
    return c;
}

/// Give back what a connection without a socket borrowed.
pub fn closeOffline(c: *Socket) void {
    const buffer = c.output.reclaim();
    if (buffer.len != 0) c.context.buffers.release(c.io, buffer);
}

/// Start the wait for a head: until the head timeout from now.
pub fn startHead(c: *Socket, io: Io) void {
    c.enter(.head);
    c.until = if (c.context.options.timeouts.head) |d| span.after(Io.Clock.awake.now(io), d) else null;
}

/// Start the wait between requests: until the idle timeout from now.
pub fn startIdle(c: *Socket, io: Io) void {
    c.enter(.idle);
    c.until = if (c.context.options.timeouts.idle) |d| span.after(Io.Clock.awake.now(io), d) else null;
}

/// Read through a buffer of a whole record, more than 16 KiB, from here on. TLS
/// has one from the start; a plain connection starts with 4 KiB, enough for a
/// head. What came and was not read stays.
pub fn holdRecord(c: *Socket) error{OutOfMemory}!void {
    if (c.secure or c.offline != null or c.input.pooled.len >= BufferPool.Class.record.len()) return;
    const pool = &c.context.buffers;
    const larger = try pool.acquire(c.io, .record);
    const r = &c.input.interface;
    const held = r.buffered();
    @memcpy(larger[0..held.len], held);
    pool.release(c.io, c.input.reclaim());
    c.input.give(larger);
    r.end = held.len;
}

/// From here on the connection is HTTP/2: one task reads and others write.
/// Called before any other task has the socket.
pub fn multiplex(c: *Socket) void {
    c.multiplexed = true;
}

/// Run the connection's adapters on `io` from here on: the handler's while
/// it answers, the server's own again once it has returned. For HTTP/1.1
/// alone: the tasks of a multiplexed connection share the `Io` it started on, and
/// so do the two of a request that goes both ways.
pub fn adopt(c: *Socket, io: Io) void {
    if (!c.duplex.on) c.io = io;
}

/// From here on one task reads the request's body while another writes the response.
/// The time either has is the silence of both, and a cancel of the one that reads ends
/// its reads alone. Called before the second task has the request.
pub fn goBothWays(c: *Socket) void {
    c.duplex = .{ .on = true };
    c.sent_beside = 0;
}

/// The handler returned, and one task has the connection again.
pub fn goOneWay(c: *Socket) void {
    c.duplex = .{};
}

/// Wait for the next HTTP/2 frame: as long as the streams take, and for the
/// idle timeout once none is open (`startQuiet`).
pub fn startH2(c: *Socket) void {
    c.enter(.h2);
    c.until = null;
}

/// No HTTP/2 stream is open from now on: the idle timeout runs. From any
/// task, under the lock the streams are kept behind.
pub fn startQuiet(c: *Socket) void {
    c.quiet.store(.at(Io.Clock.awake.now(c.io)), .release);
}

/// An HTTP/2 stream is open: reads wait as long as it takes. As
/// `startQuiet`.
pub fn endQuiet(c: *Socket) void {
    c.quiet.store(.busy, .release);
}

/// Whether the read that just failed only ran past `patience`: the
/// connection is as it was, and what came of a frame waits for the next
/// read. Asked once for a read.
pub fn gaveUp(c: *Socket) bool {
    defer c.impatient = false;
    return c.impatient;
}

/// The protocol ALPN agreed, empty without TLS or without one.
pub fn alpn(c: *const Socket) []const u8 {
    return if (c.peer.tls) |i| i.protocol else "";
}

/// Read what a request left of its body: until `time` from now.
pub fn startDrain(c: *Socket, io: Io, time: Io.Duration) void {
    c.enter(.drain);
    c.until = span.after(Io.Clock.awake.now(io), time);
}

/// Answer a request: each operation ends at the activity timeout, or with
/// the request's own time (`answer_by`).
pub fn startAnswer(c: *Socket) void {
    c.enter(.answer);
    c.until = null;
    c.responded = false;
}

/// Wait up to `timeout` for the peer to send something; the wait ends
/// nothing when nothing comes.
pub fn awaitReadable(c: *Socket, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    c.adopt(io);
    // Without a socket everything there is has come: the end is for the reader.
    if (c.reader().bufferedLen() != 0 or c.offline != null) return .ready;
    return Timed.awaitReadable(io, c.stream.borrow().*, &c.input.interface, timeout);
}

/// A handler begins to answer a request, whose body came whole with its head or is none
/// where `whole`; what reads the rest of it says when it was read, by `Turn.whole`.
pub fn beginTurn(c: *Socket, whole: bool) void {
    if (c.turn.task == null) return;
    c.turn.whole.store(if (whole) .set else .clear, .monotonic);
    c.turn.stands.store(.fresh, .seq_cst);
    c.context.works(c.io);
}

/// The client is asked after no more until the next request: whether it was, or is gone
/// already.
pub fn letGo(c: *Socket, io: Io) LookedFor {
    return c.noLook(io, .off);
}

const LookedFor = enum { off, on, gone };

/// Nobody looks for the client from here on, which stands as `to` says.
fn noLook(c: *Socket, io: Io, to: Turn.Stands) LookedFor {
    var was = c.turn.stands.load(.acquire);
    while (true) switch (was) {
        .off => return .off,
        .gone => return .gone,
        .fresh, .worked, .looking, .asking => was = c.turn.stands.cmpxchgWeak(was, to, .acq_rel, .acquire) orelse {
            // Once it is done, the connection's buffer is the caller's again.
            if (was == .looking) c.context.awaitLook(io);
            return .on;
        },
    };
}

/// Ask whether the client is still there once its handler has worked for a while, and
/// cancel it if not (`Context.Entry.look`).
fn askAfter(entry: *Context.Entry, io: Io) bool {
    const c: *Socket = @alignCast(@fieldParentPtr("entry", entry)); // safe: this function is installed only on a Socket's entry
    const stands = &c.turn.stands;
    switch (stands.load(.seq_cst)) {
        .off, .gone => return false,
        .fresh => {
            _ = stands.cmpxchgStrong(.fresh, .worked, .acq_rel, .acquire);
            return true;
        },
        .asking => return true,
        .worked => {},
        .looking => aegis.assert.never("one look at a time, under the list's lock"),
    }
    if (c.turn.whole.load(.acquire) == .clear) return true;
    if (stands.cmpxchgStrong(.worked, .looking, .acq_rel, .acquire) != null) return true;
    const is_gone = c.awaitEnd(io, span.within(.zero)) catch canceled: {
        io.recancel();
        break :canceled false;
    };
    // The handler may have returned meanwhile, whose task then waits for the lock.
    if (stands.cmpxchgStrong(.looking, if (is_gone) .gone else .worked, .acq_rel, .acquire) != null) return true;
    if (!is_gone) return true;
    if (c.turn.task.?.cancel(io)) return false;
    // No task to spare for it: asked again at the next look.
    _ = stands.cmpxchgStrong(.gone, .worked, .acq_rel, .acquire);
    return true;
}

/// `awaitEnd` for a handler, or what answers for it, which nobody asks beside.
pub fn awaitGone(c: *Socket, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
    switch (c.noLook(io, .asking)) {
        .gone => return true,
        .off => return c.awaitEnd(io, timeout),
        .on => {},
    }
    var is_gone = false;
    defer {
        // Who waited and is told is not canceled for it. Unless the answer went out whole meanwhile.
        _ = c.turn.stands.cmpxchgStrong(.asking, if (is_gone) .off else .fresh, .seq_cst, .acquire);
        c.context.works(io);
    }
    is_gone = try c.awaitEnd(io, timeout);
    return is_gone;
}

/// Wait up to `timeout` for the client to end the connection while a
/// request is answered, its body read: whether it did (its FIN or a reset),
/// or the connection failed. What the client sends meanwhile (its next
/// request, TLS records) is read into the input buffer and kept for the
/// reader; once that buffer is full the wait can only run out. False too
/// when the `Io` cannot wait for a bounded time. One wait at a time, from
/// any task, while the handler runs.
fn awaitEnd(c: *Socket, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
    if (c.failed() != .none) return true;
    const until = aegis.units.clampTimeout(timeout).toDeadline(io);
    if (c.offline != null) return waitOut(io, until);
    const r = &c.input.interface;
    const stream = c.stream.borrow().socketStream() orelse return c.awaitPipeEnd(io, until);
    while (true) {
        if (r.seek == r.end) {
            r.seek = 0;
            r.end = 0;
        }
        if (r.end == r.buffer.len) return waitOut(io, until);
        // A look that neither waits nor takes answers at once where the
        // system has one: what a query with no time to wait needs.
        if (reactor.net.peek(io, stream.socket.handle)) |seen| switch (seen) {
            .closed => return true,
            .readable => {},
            .idle => if (expired(io, until)) return false,
        };
        if (c.stream.borrow().* == .unix) {
            const n = reactor.net.readUnix(io, stream, r.buffer[r.end..], until) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout, error.ConcurrencyUnavailable => false,
                else => true,
            };
            if (n == 0) return true;
            r.end += n;
            continue;
        }
        var data: [1][]u8 = .{r.buffer[r.end..]};
        const read: Io.Operation = .{ .net_read = .{ .socket_handle = stream.socket.handle, .data = &data } };
        const result = io.operateTimeout(read, until) catch |err| switch (err) {
            error.Timeout => return false,
            error.Canceled => return error.Canceled,
            // This `Io` cannot bound a read of a socket (std's `Io.Threaded`
            // on Windows): reactor waits, within the time, for the socket to
            // have something to read (its end or a reset among them), and the
            // read then finds it.
            error.ConcurrencyUnavailable => blk: {
                reactor.wait(io, .{ .readable = stream.socket.handle }, until) catch |waited| switch (waited) {
                    error.Timeout => return false,
                    error.Canceled => return error.Canceled,
                    // A socket the system cannot watch has failed.
                    error.Unsupported, error.Unexpected => return true,
                };
                break :blk try io.operate(read);
            },
        };
        const n = (result.net_read catch return true).data_len;
        if (n == 0) return true;
        r.end += n;
    }
}

/// `awaitEnd` on a named pipe: reads within the time where the `Io` can
/// bound them (a runtime's), and says false where it cannot.
fn awaitPipeEnd(c: *Socket, io: Io, until: Io.Timeout) Io.Cancelable!bool {
    const r = &c.input.interface;
    while (true) {
        if (r.seek == r.end) {
            r.seek = 0;
            r.end = 0;
        }
        if (r.end == r.buffer.len) return waitOut(io, until);
        // Out of time it takes what is there, the end among it, and waits for nothing.
        const found = reactor.net.pipe.readPipe(io, c.stream.borrow().pipe.get(), r.buffer[r.end..], until) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => return true,
        };
        switch (found) {
            .ready => |n| {
                if (n == 0) return true;
                r.end += n;
            },
            .timed_out, .unbounded => return false,
        }
    }
}

fn expired(io: Io, until: Io.Timeout) bool {
    const left = until.toDurationFromNow(io) orelse return false;
    return span.spent(left.raw);
}

/// Wait out `until`, which nothing ends sooner but a cancelation.
fn waitOut(io: Io, until: Io.Timeout) Io.Cancelable!bool {
    try until.sleep(io);
    return false;
}

/// The task serving the connection was canceled: no operation follows.
pub fn noteCanceled(c: *Socket) void {
    c.note(.canceled);
}

/// Tell the observer a wait ran out.
pub fn noteTimeout(c: *Socket, phase: Context.Timeout) void {
    if (c.context.options.observer) |o| o.emit(.{ .timed_out = .{ .phase = phase } });
}

/// How long the close_notify of a connection a handler took over may take
/// where nothing is waited for at the end (`Timeouts.linger`).
pub const last_word = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();

/// Close the connection: TLS's close_notify first unless an operation
/// failed, then the socket, with a reset where `resetOnClose` asked for
/// one, and every buffer back to the pool. The close_notify goes within the
/// time of the wait at hand, or of the linger on a connection a handler took
/// over, which has none.
pub fn close(c: *Socket) void {
    const io = c.io;
    const pool = &c.context.buffers;
    if (c.secure) {
        // The handler that took the connection over has returned, and the times
        // it gave its writes with it.
        if (c.hijacked) c.write_patience = .{ .until = span.after(Io.Clock.awake.now(io), c.context.options.timeouts.linger orelse last_word) };
        if (c.failed() == .none and !c.timed.fired()) {
            // The close_notify is a courtesy: one that cannot be sent marks the
            // socket broken, which closes without lingering for the peer.
            c.session.finish() catch c.noteBroken();
            c.output.interface.flush() catch c.noteBroken();
        }
        c.session.deinit();
        c.letGoCertificates();
        for (c.session_buffers) |b| pool.release(io, b);
        c.secure = false;
    }
    c.linger();
    c.context.closing(io, &c.entry);
    if (c.reset_on_close) stream_owner.reset(&c.stream, io) else c.stream.deinit(io);
    for ([_]BufferPool.Buffer{ c.input.reclaim(), c.output.reclaim() }) |b| if (b.len != 0) pool.release(io, b);
}

/// The last body was cut short, and only the connection's end marks where a
/// body ends: `close` then says no close_notify, does not linger, and ends
/// the connection with a reset where it has one (`net/stream.zig`'s `reset`),
/// so the client's read fails and the body is not taken for a whole one. The
/// socket itself is untouched until then.
pub fn resetOnClose(c: *Socket) void {
    c.noteBroken();
    c.reset_on_close = true;
}

/// Break an HTTP/2 connection off, from any of its tasks: every read and
/// write waiting on it ends, and `close` then neither says TLS's
/// close_notify nor lingers. The client sees what was cut short by its
/// frames, whether the end is a reset (on Windows) or a FIN (elsewhere).
pub fn cut(c: *Socket) void {
    c.noteBroken();
    switch (c.stream.borrow().*) {
        .socket, .unix => |stream| reactor.net.abort(c.io, stream.get().socket.handle),
        .pipe => |file| reactor.net.pipe.disconnect(c.io, file.get()),
    }
}

/// End the sending side, then read and drop what the client still sends
/// until it ends its side too, or for `Timeouts.linger` (RFC 9112 §9.6):
/// a socket closed with bytes unread is reset, and the reset can reach the
/// client before it has read the server's last bytes. A socket that failed
/// has nothing left to deliver.
fn linger(c: *Socket) void {
    const io = c.io;
    const time = c.context.options.timeouts.linger orelse return;
    if (c.failed() != .none or c.timed.fired()) return;
    // A pipe has no half close; what was written stays for the client to
    // read after the close.
    const endpoint = c.stream.borrow().*;
    const stream = endpoint.socketStream() orelse return;
    // A socket that cannot half close has nothing left to linger for.
    stream.shutdown(io, .send) catch return c.noteBroken();
    const until = span.after(Io.Clock.awake.now(io), time);
    var buf: [4096]u8 = undefined;
    // the kernel writes what each read takes into `buf`, which the drain never reads
    var data: [1][]u8 = .{&buf};
    while (true) {
        // A deadline that ends the wait aborts the socket, which is closing anyway.
        const n = c.timed.read(io, endpoint, &data, until) catch |err| return c.note(switch (err) {
            error.TimedOut => .timed_out,
            error.Canceled => .canceled,
            error.ConcurrencyUnavailable => .unbounded,
            // A read that fails ends the linger: the client is gone.
            error.Failed => .broken,
        });
        if (n == 0) return;
    }
}

/// Read the PROXY protocol's header, before anything else on the connection:
/// whether it came, from one of `from`. One that did not is the observer's to
/// hear (`proxy_refused`).
pub fn takeProxyHeader(c: *Socket, from: Networks) bool {
    c.startHead(c.io);
    const balancer = c.peer.remote;
    const source = c.proxySource(balancer, from) catch |err| {
        if (c.context.options.observer) |o| o.emit(.{ .proxy_refused = .{ .remote = balancer, .error_name = @errorName(err) } });
        if (c.failed() == .timed_out) c.noteTimeout(.head);
        return false;
    };
    // None when the connection is the balancer's own.
    if (source) |client| c.peer.remote = client;
    return true;
}

fn proxySource(c: *Socket, balancer: ?Io.net.IpAddress, from: Networks) (ReadError || error{ NotTrusted, InvalidProxyHeader, EndOfStream })!?Io.net.IpAddress {
    if (!from.contains(balancer)) return error.NotTrusted;
    const r = &c.input.interface;
    const header = while (true) {
        if (try wire.proxy.parse(r.buffered())) |whole| break whole;
        aegis.assert.invariant(r.bufferedLen() < wire.proxy.max_needed, "r.bufferedLen() < wire.proxy.max_needed");
        r.fillMore() catch |err| return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.ReadFailed => c.readError(),
        };
    };
    r.discardAll(header.len) catch |err| return switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.ReadFailed => c.readError(),
    };
    return header.source;
}

/// Speak TLS's handshake as the server: whether it finished. One that did
/// not is the observer's to hear (`handshake_failed`), or the server's
/// count of connections dropped for want of memory.
pub fn handshake(c: *Socket, options: tls.ServerOptions) bool {
    const s = c.context;
    const io = c.io;
    const pool = &s.buffers;
    c.output.give(pool.acquire(io, .record) catch return dropped(s));
    const read_buffer = pool.acquire(io, .record) catch return dropped(s);
    const write_buffer = pool.acquire(io, .record) catch {
        pool.release(io, read_buffer);
        return dropped(s);
    };
    c.enter(.handshake);
    c.until = if (s.options.timeouts.handshake) |t| span.after(Io.Clock.awake.now(io), t) else null;
    const tickets = s.ticketKeys(io) catch |err| {
        if (err == error.Canceled) c.note(.canceled);
        pool.release(io, read_buffer);
        pool.release(io, write_buffer);
        if (s.options.observer) |o| o.emit(.{ .handshake_failed = .{ .error_name = @errorName(err) } });
        return false;
    };
    const credentials = switch (options.credentials) {
        .fixed => |list| list,
        .changing => |certificates| changing: {
            c.certificates = certificates.acquire(io) catch |err| {
                c.note(.canceled);
                pool.release(io, read_buffer);
                pool.release(io, write_buffer);
                if (s.options.observer) |o| o.emit(.{ .handshake_failed = .{ .error_name = @errorName(err) } });
                return false;
            };
            break :changing c.certificates.?.get().credentials;
        },
    };
    var report: cloak.tls.Session.Diagnostics = .{};
    c.session.accept(s.gpa, io, .init(&c.input.interface, c, recordedCause), .init(&c.output.interface, c, recordedCause), read_buffer, write_buffer, .{
        .credentials = credentials,
        .signer = options.signer,
        .min_version = options.min_version,
        .suites = options.suites,
        .groups = options.groups,
        .alpn = if (s.options.http2) tls.server_protocols else tls.server_protocols_h1,
        .client_auth = options.client_certificate,
        // Kept only where a client is asked for one: `Request.peer_certificate`.
        .keep_peer_leaf = options.client_certificate != .none,
        .client_trust = if (options.client_trust) |t| .{ .snapshot = t } else .none,
        .key_log = if (s.key_log) |*sink| &sink.key_log else null,
        .tickets = tickets,
        .tls12_tickets = options.tls12_tickets,
        .ech_keys = options.ech_keys,
        // HTTP says where a message ends: a bare end of the transport is
        // the end of the connection, not an attack on a body.
        .eof = .allow,
        .diagnostics = &report,
    }) catch |err| {
        // A cancel the session met on a call of its own (an entropy draw, a
        // signature, a key-log line), as one on a socket operation: the
        // close that follows lingers on nothing.
        if (err == error.Canceled) c.note(.canceled);
        c.letGoCertificates();
        pool.release(io, read_buffer);
        pool.release(io, write_buffer);
        if (s.options.observer) |o| o.emit(.{ .handshake_failed = .{ .error_name = @errorName(err) } });
        if (c.failed() == .timed_out) c.noteTimeout(.handshake);
        return false;
    };
    c.session_buffers = .{ read_buffer, write_buffer };
    c.secure = true;
    c.peer.secure = true;
    c.peer.tls = .of(&c.session);
    c.peer.certificate = c.session.peerLeaf();
    return true;
}

fn letGoCertificates(c: *Socket) void {
    if (c.certificates) |*set| set.release();
    c.certificates = null;
}

/// A connection closed for want of memory, counted: false, the handshake
/// not made.
fn dropped(s: *Context) bool {
    sync.bump(&s.counters.dropped);
    return false;
}

/// Between requests a plain connection gives its write buffer back.
pub fn park(c: *Socket) void {
    if (c.secure) return;
    const w = &c.output.interface;
    if (w.buffer.len != 0 and w.end == 0) c.context.buffers.release(c.io, c.output.reclaim());
}

/// Send `100 Continue` to a client waiting for it before its body.
pub fn sendContinue(c: *Socket) void {
    const w = c.writer();
    // A client that cannot hear it sends the body after its own wait, or
    // the read that follows fails and says why: the socket is broken.
    w.writeAll("HTTP/1.1 100 Continue\r\n\r\n") catch return c.noteBroken();
    c.flush() catch return c.noteBroken();
}

/// Write the `Date` field of an HTTP/1.1 head going out now, which an
/// origin with a clock sends in each answer (RFC 9110 §6.6.1).
pub fn writeDate(c: *Socket) Io.Writer.Error!void {
    var buf: [span.http_date_len]u8 = undefined;
    if (span.httpDateOf(span.calendar(c.io), &buf)) |date| try c.writer().print("Date: {s}\r\n", .{date});
}

/// The reader of the top layer.
pub fn reader(c: *Socket) *Io.Reader {
    return if (c.secure) c.session.reader() else &c.input.interface;
}

/// The writer of the top layer.
pub fn writer(c: *Socket) *Io.Writer {
    return if (c.secure) c.session.writer() else &c.output.interface;
}

/// Push everything written through every layer to the socket.
pub fn flush(c: *Socket) Io.Writer.Error!void {
    if (c.secure) try c.session.writer().flush();
    try c.output.interface.flush();
}

/// Why a read failed, by name.
pub fn readError(c: *const Socket) ReadError {
    if (c.read_canceled) return error.Canceled;
    return switch (c.failed()) {
        .timed_out => error.TimedOut,
        .canceled => error.Canceled,
        .unbounded => error.ConcurrencyUnavailable,
        .none, .broken => error.ConnectionFailed,
    };
}

/// Why the first operation that failed did.
/// Why the socket's last read or write failed, as it recorded it, for the session's ends: a
/// cancel or a timeout; null for a failure it names no cause for.
fn recordedCause(context: *const anyopaque) ?anyerror {
    const c: *const Socket = @ptrCast(@alignCast(context));
    return switch (c.failed()) {
        .canceled => error.Canceled,
        .timed_out => error.TimedOut,
        .unbounded => error.ConcurrencyUnavailable,
        .none, .broken => null,
    };
}

pub fn failed(c: *const Socket) Failure {
    return c.failure.load(.monotonic);
}

/// The deadline of an operation starting now. The phase belongs to the
/// reading task: a multiplexed connection's writes keep the activity timeout,
/// and what bounds the task that writes.
fn deadline(c: *Socket, op: Io.Operation) ?Io.Timestamp {
    if (c.multiplexed and !stream_owner.Endpoint.isRead(op)) return span.nearer(c.activityDeadline(), c.write_patience.end(c.io));
    return switch (c.phase.current()) {
        .handshake, .idle, .head, .drain => c.until,
        // The handler's own times: its writes, which another task may be
        // making, have theirs apart.
        .hijacked => if (stream_owner.Endpoint.isRead(op)) c.until else c.write_patience.end(c.io),
        .h2 => null,
        .answer => c.activityDeadline(),
    };
}

fn activityDeadline(c: *Socket) ?Io.Timestamp {
    const patience: span.Patience = .{ .until = c.answer_by, .silence = c.context.options.timeouts.activity };
    return patience.end(c.io);
}

/// One socket operation within the deadline of the wait at hand. None
/// after a cancelation: the task was asked to stop, and a second
/// cancelation point would not say so again.
fn perform(c: *Socket, op: Io.Operation) error{Failed}!Io.Operation.Result {
    return c.performBy(op, c.deadline(op));
}

/// `perform`, ended at `limit`.
fn performBy(c: *Socket, op: Io.Operation, limit: ?Io.Timestamp) error{Failed}!Io.Operation.Result {
    if (c.failed() == .canceled) return error.Failed;
    return c.timed.perform(c.io, op, limit) catch |err| c.unfinished(err);
}

/// Note why an operation did not complete.
fn unfinished(c: *Socket, why: Timed.Error) error{Failed} {
    c.note(switch (why) {
        error.TimedOut => .timed_out,
        error.Canceled => .canceled,
        error.ConcurrencyUnavailable => .unbounded,
    });
    return error.Failed;
}

/// Read into `data` once: how many bytes came, 0 at the stream's end.
fn readSome(c: *Socket, data: [][]u8) error{Failed}!usize {
    if (c.multiplexed) return c.readMultiplexed(data);
    if (c.duplex.on and c.phase.current() == .answer) return c.readBeside(data);
    return c.readOnce(data, c.deadline(c.stream.borrow().readOp(data)));
}

/// One read of the socket, which `limit` ends with the socket.
fn readOnce(c: *Socket, data: [][]u8, limit: ?Io.Timestamp) error{Failed}!usize {
    if (c.failed() == .canceled) return error.Failed;
    return c.timed.read(c.io, c.stream.borrow().*, data, limit) catch |err| switch (err) {
        error.Failed => {
            c.note(.broken);
            return error.Failed;
        },
        else => |e| c.unfinished(e),
    };
}

/// The most of a response that is written beside a task that reads with nothing
/// watched: about what the system's buffers take of one, as a client's
/// `Connection` has it of a request.
fn unwatched(c: *Socket) usize {
    return switch (c.stream.borrow().*) {
        .socket => 64 << 10,
        .unix, .pipe => 4 << 10,
    };
}

/// A write beside the task that reads the request's body, whose time does not end
/// before the silence of both is over. A deadline under way cannot be moved, so past
/// the first of the response it is made in a task of its own.
fn performBeside(c: *Socket, op: Io.Operation, all: usize) error{Failed}!Io.Operation.Result {
    if (c.sent_beside +| all <= c.unwatched()) return c.perform(op);
    if (c.failed() == .canceled) return error.Failed;
    const io = c.io;
    var result: Timed.Error!Io.Operation.Result = undefined;
    const over = watching.call(io, Timed.perform, .{ &c.timed, io, op, c.answer_by }, &result, Beside{ .socket = c, .since = Io.Clock.awake.now(io) }) catch |err| switch (err) {
        // With no task to spare the write has a time of its own.
        error.ConcurrencyUnavailable => return c.perform(op),
        else => |e| return c.unfinished(e),
    };
    // The reader's failure is the connection's.
    if (over) return error.Failed;
    return result catch |err| c.unfinished(err);
}

/// What ends a write beside the task that reads.
const Beside = struct {
    socket: *Socket,
    since: Io.Timestamp,

    pub fn isOver(b: Beside, io: Io) error{TimedOut}!bool {
        const c = b.socket;
        if (c.failed() != .none) return true;
        const silence = c.context.options.timeouts.activity orelse return false;
        if (!span.before(Io.Clock.awake.now(io), c.duplex.endsAt(b.since, silence))) return error.TimedOut;
        return false;
    }
};

/// A read beside the task that writes the response, whose time ends nothing before
/// the silence of both is over.
fn readBeside(c: *Socket, data: [][]u8) error{Failed}!usize {
    const io = c.io;
    const since = Io.Clock.awake.now(io);
    while (true) {
        if (c.failed() == .canceled or c.read_canceled) return error.Failed;
        const until = span.nearer(c.answer_by, if (c.context.options.timeouts.activity) |silence| c.duplex.endsAt(since, silence) else null);
        if (until) |at| if (!span.before(Io.Clock.awake.now(io), at)) {
            c.note(.timed_out);
            return error.Failed;
        };
        const got = Timed.readWithin(io, c.stream.borrow().*, data, until) catch |err| switch (err) {
            error.Canceled => {
                c.read_canceled = true;
                return error.Failed;
            },
        };
        switch (got) {
            .read => |n| {
                c.duplex.mark(io);
                return n;
            },
            .failed => {
                c.note(.broken);
                return error.Failed;
            },
            .timed_out => {},
            // Bounded by a deadline that ends the socket, or by none.
            .unbounded => return c.readOnce(data, until),
        }
    }
}

/// A read on a multiplexed connection, by the one task that reads it: until
/// the deadline of the wait at hand, which between frames moves as streams
/// open and end while it waits, or until `patience`. Neither ends the
/// socket: what the streams have written may still go. A client that says
/// nothing meanwhile is asked whether it is there, where the server asks.
fn readMultiplexed(c: *Socket, data: [][]u8) error{Failed}!usize {
    const io = c.io;
    const fixed = c.deadline(c.stream.borrow().readOp(data));
    const ping = if (c.pulse != null) c.context.options.http2_settings.ping else null;
    // When it is asked, or having been asked is taken for gone.
    var silent_at: ?Io.Timestamp = if (ping) |p| span.after(Io.Clock.awake.now(io), p.after) else null;
    var asked = false;
    while (true) {
        if (c.failed() == .canceled) return error.Failed;
        const limit = fixed orelse c.quietEnd();
        // The last stream may end while this waits: it looks again after an
        // idle timeout, the soonest that one begun meanwhile runs out.
        const idle = c.context.options.timeouts.idle;
        const look = if (limit == null and idle != null) span.after(Io.Clock.awake.now(io), idle.?) else null;
        const got = Timed.readWithin(io, c.stream.borrow().*, data, earliest(.{ limit, look, c.patience, silent_at })) catch |err| switch (err) {
            error.Canceled => {
                c.note(.canceled);
                return error.Failed;
            },
        };
        switch (got) {
            .read => |n| return n,
            .failed => {
                c.note(.broken);
                return error.Failed;
            },
            .timed_out => {},
            // Bounded by a deadline that ends the socket, or by none.
            .unbounded => return c.readOnce(data, limit),
        }
        const now = Io.Clock.awake.now(io);
        if (c.patience) |t| if (!span.before(now, t)) {
            c.impatient = true;
            return error.Failed;
        };
        if (fixed orelse c.quietEnd()) |t| if (!span.before(now, t)) {
            c.note(.timed_out);
            return error.Failed;
        };
        if (silent_at) |t| if (!span.before(now, t)) {
            if (asked) {
                c.unanswered = true;
                c.note(.timed_out);
                return error.Failed;
            }
            asked = c.pulse.?.askFn(c.pulse.?);
            silent_at = span.after(Io.Clock.awake.now(io), if (asked) ping.?.timeout else ping.?.after);
        };
    }
}

/// When a connection with no stream open has been idle too long; null while
/// one is open, or with no idle timeout.
fn quietEnd(c: *const Socket) ?Io.Timestamp {
    const idle = c.context.options.timeouts.idle orelse return null;
    const since = c.quiet.load(.acquire).since() orelse return null;
    return span.after(since, idle);
}

fn earliest(times: [4]?Io.Timestamp) ?Io.Timestamp {
    var first: ?Io.Timestamp = null;
    for (times) |time| if (time) |t| {
        if (first == null or span.before(t, first.?)) first = t;
    };
    return first;
}

fn note(c: *Socket, failure: Failure) void {
    _ = c.failure.cmpxchgStrong(.none, failure, .monotonic, .monotonic);
}

/// A write that failed above the socket, in TLS or a flush of it: the
/// connection is broken, unless an earlier failure already says why.
pub fn noteBroken(c: *Socket) void {
    c.note(.broken);
}

const SocketReader = struct {
    interface: Io.Reader,
    /// The pool buffer the interface reads into, as the pool gave it.
    pooled: BufferPool.Buffer,

    fn init(buffer: BufferPool.Buffer) SocketReader {
        return .{ .interface = .{ .vtable = &.{ .stream = streamImpl, .readVec = readVec }, .buffer = buffer, .seek = 0, .end = 0 }, .pooled = buffer };
    }

    /// Read into `buffer` from now on, the reader having none.
    pub fn give(sr: *SocketReader, buffer: BufferPool.Buffer) void {
        aegis.assert.invariant(sr.pooled.len == 0, "sr.pooled.len == 0");
        sr.pooled = buffer;
        sr.interface.buffer = buffer;
    }

    /// The reader's buffer, for the pool: the reader is left with none,
    /// and what it held unread is dropped.
    pub fn reclaim(sr: *SocketReader) BufferPool.Buffer {
        const buffer = sr.pooled;
        sr.pooled = &.{};
        sr.interface.buffer = &.{};
        sr.interface.seek = 0;
        sr.interface.end = 0;
        return buffer;
    }

    fn socket(r: *Io.Reader) *Socket {
        const sr: *SocketReader = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a SocketReader's interface
        return @alignCast(@fieldParentPtr("input", sr)); // safe: a SocketReader lives only in a Socket's `input`
    }

    fn streamImpl(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(r, &data);
        w.advance(n);
        return n;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const c = socket(r);
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try r.writableVector(&iovecs, data);
        const n = c.readSome(iovecs[0..dest_n]) catch return error.ReadFailed;
        if (n == 0) return error.EndOfStream;
        if (n > data_size) {
            r.end += n - data_size;
            return data_size;
        }
        return n;
    }
};

const SocketWriter = struct {
    interface: Io.Writer,
    /// The pool buffer the interface writes through, as the pool gave it.
    pooled: BufferPool.Buffer,

    fn init(buffer: BufferPool.Buffer) SocketWriter {
        return .{ .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer }, .pooled = buffer };
    }

    /// Write through `buffer` from now on, the writer having none.
    pub fn give(sw: *SocketWriter, buffer: BufferPool.Buffer) void {
        aegis.assert.invariant(sw.pooled.len == 0, "sw.pooled.len == 0");
        sw.pooled = buffer;
        sw.interface.buffer = buffer;
    }

    /// The writer's buffer, for the pool: the writer is left with none,
    /// and what it held unsent is dropped.
    pub fn reclaim(sw: *SocketWriter) BufferPool.Buffer {
        const buffer = sw.pooled;
        sw.pooled = &.{};
        sw.interface.buffer = &.{};
        sw.interface.end = 0;
        return buffer;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const sw: *SocketWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a SocketWriter's interface
        const c: *Socket = @alignCast(@fieldParentPtr("output", sw)); // safe: a SocketWriter lives only in a Socket's `output`
        const op = c.stream.borrow().writeOp(w.buffered(), data, splat);
        const performed = if (c.duplex.on) c.performBeside(op, w.end + Io.Writer.countSplat(data, splat)) else c.perform(op);
        const result = performed catch return error.WriteFailed;
        const n = stream_owner.Endpoint.writeCount(result) catch {
            c.note(.broken);
            return error.WriteFailed;
        };
        if (c.duplex.on) {
            c.sent_beside +|= n;
            c.duplex.mark(c.io);
        }
        return w.consume(n);
    }

    fn drainOffline(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const sw: *SocketWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a SocketWriter's interface
        const c: *Socket = @alignCast(@fieldParentPtr("output", sw)); // safe: a SocketWriter lives only in a Socket's `output`
        const n = c.offline.?.writeSplatHeader(w.buffered(), data, splat) catch |err| {
            c.note(.broken);
            return err;
        };
        return w.consume(n);
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

test "HTTP/2's reads wait as long as its streams take over a pipe too, and its writes keep the activity timeout" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var context: Context = .init(testing.allocator, .{});
            defer context.deinit(io);
            // Nothing is read or written: any file stands for a pipe's end.
            const file = try Io.Dir.cwd().createFile(io, "end", .{});
            var c: Socket = .init(&context, io, .ofPipe(file));
            defer c.stream.deinit(io);
            c.multiplex();
            c.startH2();
            var byte: [1]u8 = undefined;
            var data: [1][]u8 = .{&byte};
            try expect.equal(null, c.deadline(c.stream.borrow().readOp(&data)));
            try testing.expect(c.deadline(c.stream.borrow().writeOp("", &.{"x"}, 1)) != null);
        }
    }.inSim, .{});
}
