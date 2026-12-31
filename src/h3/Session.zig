//! One HTTP/3 connection beside its requests, at either end (RFC 9114): the
//! protocol state (`wire.h3.Connection`), the streams that go beside the
//! requests, and what ties the requests' tasks to both.
//!
//! No task is the connection's alone. Whoever waits, waits for the peer's
//! streams too, and takes what came on them before it goes on (`wait`, `tend`):
//! at a client the tasks of its requests, at a server the one that takes the
//! connection's requests. What one task learns that others may wait for is
//! told to all of them (`raise`). A request's own stream is its task's alone,
//! so one that is not read holds up nothing but itself.
//!
//! What a peer can have this end keep is bounded: a table of `table` bytes
//! each way, `max_blocked` requests that wait for one, `max_theirs` streams
//! beside the requests with a frame of each, `max_told` priorities of answers
//! whose requests are to come, what `Exchange` says of a request, and where this
//! end takes datagrams, `Datagrams.max_waiting` in QUIC's hands, a buffer of the
//! pool of them for requests nobody listens for yet, and one for each that is
//! listened for.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const aegis = @import("aegis");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const Datagrams = @import("Datagrams.zig");
const span = core.span;
const BufferPool = core.transport.BufferPool;
const place = core.place;
const hpack = wire.hpack;
const qpack = wire.qpack;
const Span = jumpgate.connection.Span;
const Instant = jumpgate.connection.Instant;
const Quic = jumpgate.Connection;
const QuicStream = jumpgate.Stream;
const Protocol = wire.h3.Connection;
const Own = Protocol.Own;
const ErrorCode = wire.h3.ErrorCode;

const Session = @This();

quic: Quic,
gpa: Allocator,
buffers: *BufferPool,
/// What a message's head may take.
max_head: usize,
/// Whether this end takes datagrams beside the streams (RFC 9297), as its
/// settings say.
has_datagrams: bool,
/// How long a peer that is asked after may say nothing (`tuning.silence`).
silence: Span,
/// Private: the protocol state and the streams beside the requests.
guarded: Guarded,
/// Private: how often there was news for every task (`raise`).
news: core.sync.Gauge = .init(.fromRaw(0)),
/// Private: what `init` allocated.
memory: []align(64) u8,

const Guarded = aegis.BlockingGuarded(Shared);

/// The table each end lets the other keep fields in.
const table = 4096;
/// The requests that may wait for an entry of the peer's.
const max_blocked = 16;
/// The heads sent whose fields the table keeps until the peer has read them.
const max_sections = 64;
/// The streams beside the requests a peer may have open: its three, and some
/// of a kind not known here.
pub const max_theirs = 8;
/// The priorities kept for requests whose head was not read yet.
const max_told = 16;
/// A head's pseudo-fields stand beside its fields: a request's five at most.
const max_pseudo = 5;
/// How often one of the peer's streams is read before the task goes on: a peer
/// that writes without end does not keep it.
const max_reads = 64;

const Shared = struct {
    protocol: Protocol,
    own: std.EnumArray(Own, ?QuicStream) = .initFill(null),
    theirs: [max_theirs]?Theirs = @splat(null),
    /// The fields of the section read last.
    fields: []hpack.Field,
    /// The requests whose section waits for the peer's encoder (`Waiting`).
    waiting: std.DoublyLinkedList = .{},
    /// At a server: what the client said beside a request of how soon its answer
    /// goes, where that may have come before the request's head.
    told: [max_told]?Told = @splat(null),
    /// The datagrams of the requests that are listened for, and of those that have no
    /// use for any (`Datagrams`).
    listening: std.DoublyLinkedList = .{},
    /// The datagrams of requests nobody listens for, as they came: the first may
    /// overtake the head, or the answer, that has someone listen.
    early: Datagrams.Queue = .{},
    /// When the peer will have said nothing for too long, by the word of its that
    /// was the last when somebody looked: it is no sooner than this.
    silent_at: Instant = .epoch,
    /// The connection was ended for it.
    is_silent: bool = false,
    /// This end's streams are open (`begin`). Until then what the peer says beside
    /// the requests is left where it is.
    is_begun: bool = false,
    /// To a client: the server refused what was sent ahead of the handshake.
    refused_early: bool = false,
    /// The peer broke a rule, and the connection was closed for it: nothing
    /// more is asked of the protocol state.
    failed: bool = false,

    /// Keep `said`, the latest of its request. Where there is no more room, the
    /// request that came first goes without: its head was most likely read, and
    /// if not, its answer goes as the head says.
    fn tell(shared: *Shared, said: Told) void {
        for (&shared.told) |*slot| if (slot.*) |*kept| if (kept.stream == said.stream) {
            kept.priority = said.priority;
            return;
        };
        var first: ?*Told = null;
        for (&shared.told) |*slot| {
            const kept = if (slot.*) |*kept| kept else {
                slot.* = said;
                return;
            };
            if (first == null or kept.stream < first.?.stream) first = kept;
        }
        if (first) |oldest| if (oldest.stream < said.stream) {
            oldest.* = said;
        };
    }

    /// What was said beside the request on `stream`, which is kept no longer.
    fn takeTold(shared: *Shared, stream: u62) ?wire.Priority {
        for (&shared.told) |*slot| if (slot.*) |kept| if (kept.stream == stream) {
            slot.* = null;
            return kept.priority;
        };
        return null;
    }
};

/// A priority the client gave beside the request on `stream` (RFC 9218 §7.2).
const Told = struct { stream: u62, priority: wire.Priority };

/// A stream beside the requests that the peer opened.
const Theirs = struct {
    quic: QuicStream,
    uni: Protocol.Uni = .{},
};

/// A request whose section may have to wait for entries of the peer's table,
/// as its exchange keeps it. Under the session's lock.
pub const Waiting = struct {
    node: std.DoublyLinkedList.Node = .{},
    stream: u62,
    /// The request went ahead of its connection's handshake. Where the server
    /// refused it, its id is another's.
    is_early: bool = false,
    state: enum { no, waiting, ready } = .no,
};

pub const Error = error{ ConnectionClosed, OutOfMemory };

/// What an end says of itself.
pub fn settingsOf(role: wire.h3.Role, limits: wire.h1.Limits, datagrams: bool) wire.h3.Settings {
    return .{
        .qpack_table = table,
        .max_field_section = @as(u62, limits.max_head.raw()) + 32 * (@as(u62, limits.max_fields) + max_pseudo),
        .blocked_streams = max_blocked,
        // Of a client's settings it says nothing (RFC 9220 §3).
        .connect_protocol = role == .server,
        .datagrams = datagrams,
    };
}

/// The session of a connection, which `begin` begins: at a client once its
/// handshake is done. Requests may go before that, ahead of the handshake, by
/// the settings of a server that has said nothing: with nothing in a table, no
/// extended `CONNECT` and no datagram (RFC 9114 §7.2.4.2).
/// `quic` is its own from here, and made to take `datagrams` or not, and to ask
/// after a peer within `silence`.
pub fn init(gpa: Allocator, buffers: *BufferPool, role: wire.h3.Role, quic: Quic, limits: wire.h1.Limits, datagrams: bool, silence: Span) Allocator.Error!Session {
    const max_fields = @as(usize, limits.max_fields) + max_pseudo;
    const local = settingsOf(role, limits, datagrams);
    const sizes = [_]usize{
        partSize(u8, qpack.Table.bytesFor(table)),
        partSize(qpack.Table.Entry, qpack.Table.entriesFor(table)),
        partSize(u8, qpack.Table.bytesFor(table)),
        partSize(qpack.Table.Entry, qpack.Table.entriesFor(table)),
        partSize(qpack.Decoder.Blocked, max_blocked),
        partSize(qpack.Encoder.Section, max_sections),
        partSize(u8, Protocol.bytesFor(table)),
        partSize(hpack.Field, max_fields),
    };
    var at: [sizes.len]usize = undefined;
    var total: usize = 0;
    for (sizes, &at) |size, *start| {
        start.* = total;
        total += size;
    }
    const memory = try gpa.alignedAlloc(u8, .@"64", total);
    return .{
        .quic = quic,
        .gpa = gpa,
        .buffers = buffers,
        .max_head = limits.max_head.raw(),
        .has_datagrams = datagrams,
        .silence = silence,
        .memory = memory,
        .guarded = .init(.{
            .protocol = .init(role, local, .{}, .{
                .decoder_bytes = place.many(u8, memory, at[0], qpack.Table.bytesFor(table)),
                .decoder_entries = place.many(qpack.Table.Entry, memory, at[1], qpack.Table.entriesFor(table)),
                .encoder_table = table,
                .encoder_bytes = place.many(u8, memory, at[2], qpack.Table.bytesFor(table)),
                .encoder_entries = place.many(qpack.Table.Entry, memory, at[3], qpack.Table.entriesFor(table)),
                .blocked = place.many(qpack.Decoder.Blocked, memory, at[4], max_blocked),
                .sections = place.many(qpack.Encoder.Section, memory, at[5], max_sections),
                .bytes = place.many(u8, memory, at[6], Protocol.bytesFor(table)),
            }),
            .fields = place.many(hpack.Field, memory, at[7], max_fields),
        }),
    };
}

fn partSize(comptime T: type, n: usize) usize {
    return std.mem.alignForward(usize, n * @sizeOf(T), 64);
}

/// Let go of the connection, closed with `no_error` where it is not over. No
/// exchange is on it any more.
pub fn deinit(s: *Session, io: Io) void {
    s.close(io, .no_error);
    const shared = s.guarded.teardown();
    for (&shared.own.values) |own| if (own) |stream| stream.deinit(io);
    for (&shared.theirs) |*slot| if (slot.*) |theirs| theirs.quic.deinit(io);
    aegis.assert.invariant(shared.listening.first == null, "no exchange is left");
    if (shared.early.buffer.len != 0) s.buffers.release(io, shared.early.buffer);
    s.quic.deinit(io);
    s.gpa.free(s.memory);
    s.* = undefined;
}

/// End the connection now, with `code`.
pub fn close(s: *Session, io: Io, code: ErrorCode) void {
    s.quic.close(io, @backingInt(code), "");
}

/// Open this end's three streams and send the settings.
pub fn begin(s: *Session, io: Io) Error!void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    shared.silent_at = s.quic.heardAt(io).saturatingAdd(s.silence);
    // A client's own: QUIC says at a server too that it refused some, of which nothing
    // came here.
    const early = if (shared.protocol.role == .client) s.quic.early(io) else .none;
    if (early == .refused) {
        shared.protocol.refusedEarly();
        shared.refused_early = true;
    }
    shared.is_begun = true;
    // Requests that went ahead look after what the server says from here on.
    defer if (early != .none) s.raise(io);
    for (std.enums.values(Own)) |own| {
        // With the word also a server that has taken a request early opens them now:
        // what they say is no secret, whoever the client is. A client's handshake is
        // done, so no refusal of what it sent early is of these.
        const stream = try s.quic.tryOpen(io, .{ .direction = .unidirectional, .early = true }) orelse {
            // A peer allows three at least (§6.2).
            s.close(io, .general_protocol_error);
            return error.ConnectionClosed;
        };
        shared.own.set(own, stream);
    }
    s.flush(io, shared);
}

/// Take what came beside the requests, and send what this end has to say
/// there. It waits for nothing.
pub fn tend(s: *Session, io: Io) void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    s.tendHeld(io, held.value());
}

fn tendHeld(s: *Session, io: Io, shared: *Shared) void {
    if (shared.failed or !shared.is_begun) return;
    s.takeTheirs(io, shared) catch |err| return s.fail(io, shared, err);
    s.flush(io, shared);
}

/// The peer broke a rule the whole connection rests on.
fn fail(s: *Session, io: Io, shared: *Shared, err: wire.h3.Error) void {
    shared.failed = true;
    s.quic.close(io, @backingInt(ErrorCode.of(err)), @errorName(err));
}

/// `fail`, for what a request's stream told.
pub fn broken(s: *Session, io: Io, err: wire.h3.Error) void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    if (!held.value().failed) s.fail(io, held.value(), err);
}

fn takeTheirs(s: *Session, io: Io, shared: *Shared) Protocol.Error!void {
    while (s.quic.tryAccept(io, .unidirectional) catch |err| switch (err) {
        // Its tasks hear of it where they wait.
        error.ConnectionClosed => null,
    }) |stream| {
        const free = for (&shared.theirs) |*slot| {
            if (slot.* == null) break slot;
        } else {
            stream.deinitWith(io, @backingInt(ErrorCode.excessive_load));
            return error.ExcessiveLoad;
        };
        free.* = .{ .quic = stream };
    }
    for (&shared.theirs) |*slot| {
        const theirs = if (slot.*) |*theirs| theirs else continue;
        if (try s.takeFrom(io, shared, theirs) == .open) continue;
        // One that has not ended is of a kind not known here. A task that waits
        // for it wakes, and looks again.
        theirs.quic.deinitWith(io, @backingInt(ErrorCode.stream_creation_error));
        slot.* = null;
    }
}

/// Take what came on `theirs`: whether more of it is read.
fn takeFrom(s: *Session, io: Io, shared: *Shared, theirs: *Theirs) Protocol.Error!enum { open, over } {
    for (0..max_reads) |_| {
        const taken = theirs.quic.tryRead(io, shared.protocol.room(&theirs.uni)) catch |err| switch (err) {
            error.ConnectionClosed => return .open,
            error.WrongDirection, error.StreamEnded, error.EarlyRejected => aegis.assert.never("the peer sends on it, none of what a client reads is early, and it is let go of under the lock this holds"),
        };
        switch (taken) {
            .empty => return .open,
            .end, .reset => {
                try shared.protocol.ended(&theirs.uni);
                return .over;
            },
            .data => |n| {
                shared.protocol.came(&theirs.uni, n);
                while (try shared.protocol.next(&theirs.uni)) |event| {
                    if (event == .unknown) return .over;
                    try s.heed(io, shared, event);
                }
            },
        }
    }
    return .open;
}

fn heed(s: *Session, io: Io, shared: *Shared, event: Protocol.Event) Protocol.Error!void {
    switch (event) {
        .settings, .goaway => s.raise(io),
        .priority => |said| {
            const which = s.quic.prioritize(io, .fromInt(said.stream), @fromBackingInt(said.priority.urgency), said.priority.incremental) catch |err| switch (err) {
                // Every answer is over with it.
                error.ConnectionClosed => Quic.Which.over,
            };
            switch (which) {
                // Its head may be still to read, and says another perhaps.
                .there, .to_come => shared.tell(.{ .stream = said.stream, .priority = said.priority }),
                .over => {},
                .not_allowed => return error.IdError,
            }
        },
        .unblocked => |id| {
            var next = shared.waiting.first;
            while (next) |node| {
                next = node.next;
                const waiting: *Waiting = @fieldParentPtr("node", node);
                if (waiting.stream != id) continue;
                shared.waiting.remove(node);
                waiting.state = .ready;
                s.raise(io);
            }
        },
        .unknown => aegis.assert.never("the stream is let go of instead"),
    }
}

/// Send what this end's three streams have to say, as far as the peer takes it
/// now: the rest goes the next time.
fn flush(s: *Session, io: Io, shared: *Shared) void {
    for (std.enums.values(Own)) |own| {
        const stream = shared.own.get(own) orelse continue;
        while (!shared.failed) {
            const bytes = shared.protocol.pending(own);
            if (bytes.len == 0) break;
            const n = stream.tryWrite(io, bytes) catch |err| switch (err) {
                error.ConnectionClosed => return,
                // The peer asks this end to stop one it may not do without (§6.2.1).
                error.Stopped => return s.fail(io, shared, error.ClosedCriticalStream),
                error.OutOfMemory => {
                    shared.failed = true;
                    return s.close(io, .internal_error);
                },
                error.WrongDirection, error.StreamEnded, error.EarlyRejected => aegis.assert.never("this end sends on it, never ends it, and opened it once early data was decided"),
            };
            if (n == 0) break;
            shared.protocol.sent(own, n);
        }
    }
}

/// Tell every task that waits on the connection that there may be news for it.
pub fn raise(s: *Session, io: Io) void {
    _ = s.news.fetchAddWrapping(.fromRaw(1), .release);
    s.quic.say(io);
}

/// The news so far, for a task that has yet to look.
pub fn heardNow(s: *const Session) u32 {
    return s.news.load(.acquire).raw();
}

/// What a task waits for beside its own.
pub const Beside = struct {
    /// The peer's streams beside the requests, which it then tends.
    tends: bool,
    /// QUIC asks after the peer meanwhile (`tuning`): one that is silent all the
    /// same is gone, and the task that tends ends the connection.
    asks: bool = false,
    /// Its section waits for the peer's encoder.
    blocked: bool = false,
};

/// The most a task waits for of its own.
pub const max_own = 2;

/// Whether the connection was over when a cancel reached the caller. Then that is
/// what it tells of, and the cancel is asked for again: its next wait that is none
/// of the connection's meets it. At a server's end both come at once, the
/// connection's end first, and which of them a task saw was a matter of who ran
/// first.
fn isOverAtCancel(s: *Session, io: Io) bool {
    if (s.quic.ending(io) == null) return false;
    io.recancel();
    return true;
}

/// Whether the caller is canceled, but for one whose connection is over, which
/// goes on and hears of that.
pub fn checkCancel(s: *Session, io: Io) Io.Cancelable!void {
    io.checkCancel() catch |err| if (!s.isOverAtCancel(io)) return err;
}

/// Wait for one of `own`, no longer than `timeout`; or for news, or for what
/// came beside the requests, which is taken. The caller looks again after it,
/// whatever it was. `heard` is the news the caller knew when it looked last.
/// `Canceled` says that the connection goes on.
pub fn wait(s: *Session, io: Io, own: []const Quic.Wanted, heard: *u32, beside: Beside, timeout: Io.Timeout) Quic.WaitError!void {
    return s.waitForAny(io, own, heard, beside, timeout) catch |err| return if (err == error.Canceled and s.isOverAtCancel(io)) error.ConnectionClosed else err;
}

fn waitForAny(s: *Session, io: Io, own: []const Quic.Wanted, heard: *u32, beside: Beside, timeout: Io.Timeout) Quic.WaitError!void {
    const seen = s.quic.word(io);
    const now = s.heardNow();
    if (now != heard.*) {
        heard.* = now;
        return;
    }
    var wanted: [max_own + 2 + max_theirs]Quic.Wanted = undefined;
    @memcpy(wanted[0..own.len], own);
    wanted[own.len] = .{ .said = seen };
    const alone = own.len + 1;
    if (!beside.tends) {
        _ = try s.quic.wait(io, wanted[0..alone], timeout);
        return;
    }
    const until = span.ending(io, timeout);
    while (true) {
        const watched = s.watch(io, beside.blocked, wanted[alone..]);
        const first = s.quic.wait(io, wanted[0 .. alone + watched.count], awake(if (beside.asks) span.nearer(until, watched.silent_at.toTimestamp()) else until)) catch |err| {
            if (err != error.Timeout) return err;
            if (until) |own_end| if (!span.before(Io.Clock.awake.now(io), own_end)) return error.Timeout;
            if (s.endsSilent(io)) return error.ConnectionClosed;
            continue;
        };
        if (first >= alone) s.tend(io);
        return;
    }
}

const awake = core.serving.Stream.awake;

/// Whether the peer has said nothing for too long. Under the session's lock.
fn isSilent(s: *Session, io: Io, shared: *Shared) bool {
    const now = jumpgate.Endpoint.now(io);
    if (shared.silent_at.compare(now) == .gt) return false;
    shared.silent_at = s.quic.heardAt(io).saturatingAdd(s.silence);
    return shared.silent_at.compare(now) != .gt;
}

/// End the connection whose peer has said nothing for too long: whether it is
/// over.
fn endsSilent(s: *Session, io: Io) bool {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (s.quic.ending(io) != null) return true;
    if (!s.isSilent(io, shared)) return false;
    shared.is_silent = true;
    s.close(io, .no_error);
    return true;
}

/// Whether the connection ended as the peer said nothing for too long: by
/// `silence`, or by QUIC's idle time where nobody waited.
pub fn fellSilent(s: *Session, io: Io) bool {
    const ending = s.quic.ending(io) orelse return false;
    if (ending == .idle) return true;
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().is_silent;
}

/// What a task that tends waits for beside its own.
const Watched = struct {
    count: usize,
    /// When the peer is to be looked after (`Shared.silent_at`).
    silent_at: Instant,
};

/// Put what a task that tends waits for into `out`: a stream the peer opens,
/// those that have not said what they are, its control stream, and its
/// encoder's: at a server always, as the requests whose sections wait for an
/// entry do not tend, and at a client for a task whose own does. What the peer
/// says on the others is read when something else is.
fn watch(s: *Session, io: Io, blocked: bool, out: []Quic.Wanted) Watched {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    // Nothing is read there after a fault, so what came would hold for good: the
    // wait is for the connection's end. And before the handshake's end nothing is.
    if (shared.failed or !shared.is_begun) return .{ .count = 0, .silent_at = shared.silent_at };
    out[0] = .{ .opened = .unidirectional };
    var count: usize = 1;
    for (&shared.theirs) |*slot| {
        const theirs = if (slot.*) |*theirs| theirs else continue;
        const wants = if (theirs.uni.kind) |kind| switch (kind) {
            .control => true,
            .encoder => blocked or shared.protocol.role == .server,
            .decoder, .unknown => false,
        } else true;
        if (!wants) continue;
        out[count] = .{ .readable = theirs.quic.id };
        count += 1;
    }
    return .{ .count = count, .silent_at = shared.silent_at };
}

/// What became of a section.
pub const Decoded = union(enum) {
    /// Its fields, lent until `deinit`, which lets the session's lock go.
    fields: Fields,
    /// It waits for the peer's encoder: it is kept, and given again after a
    /// `wait` that says `blocked`.
    blocked,
    /// More than the limits take.
    too_large,
};

pub const Fields = struct {
    session: *Session,
    held: Guarded.Guard,
    text: BufferPool.Buffer,
    items: []const hpack.Field,

    /// At a server: these were a request's head, and `asked` what it says of
    /// how soon its answer goes (RFC 9218 §5). What the client said beside the
    /// request goes before it (§7). An answer of which neither says anything takes
    /// turns with the others, as over HTTP/2.
    pub fn arrange(f: *Fields, io: Io, answer: QuicStream, asked: ?wire.Priority) void {
        const priority = f.held.value().takeTold(answer.id.int()) orelse asked orelse return;
        answer.prioritize(io, @fromBackingInt(priority.urgency), priority.incremental) catch |err| switch (err) {
            // Its task hears of it where it waits.
            error.ConnectionClosed => {},
            error.WrongDirection, error.EarlyRejected => aegis.assert.never("a request's stream goes both ways, and a server refuses none it reads"),
        };
    }

    pub fn deinit(f: *Fields, io: Io) void {
        // That the section was read is to be said.
        f.session.flush(io, f.held.value());
        f.held.deinit(io);
        f.session.buffers.release(io, f.text);
        f.* = undefined;
    }
};

/// Decode `section`, all of one, of the request `waiting` is of.
pub fn decode(s: *Session, io: Io, waiting: *Waiting, section: []const u8) Error!Decoded {
    const text = try s.buffers.atLeast(io, s.max_head);
    errdefer s.buffers.release(io, text);
    var held = s.guarded.acquireUncancelable(io);
    errdefer held.deinit(io);
    const shared = held.value();
    while (true) {
        if (shared.failed) return error.ConnectionClosed;
        if (waiting.state != .waiting) {
            waiting.state = .no;
            const decoded = shared.protocol.section(waiting.stream, section, text[0..s.max_head], shared.fields) catch |err| switch (err) {
                error.HeaderListTooLarge, error.TooManyFields => {
                    s.flush(io, shared);
                    held.deinit(io);
                    s.buffers.release(io, text);
                    return .too_large;
                },
                error.ExcessiveLoad, error.DecompressionFailed => |e| {
                    s.fail(io, shared, e);
                    return error.ConnectionClosed;
                },
            };
            switch (decoded) {
                .fields => |fields| return .{ .fields = .{ .session = s, .held = held, .text = text, .items = fields } },
                .blocked => {
                    waiting.state = .waiting;
                    shared.waiting.append(&waiting.node);
                },
            }
        }
        // The entries may be here, and unread.
        s.tendHeld(io, shared);
        if (waiting.state == .waiting) break;
    }
    held.deinit(io);
    s.buffers.release(io, text);
    return .blocked;
}

/// Write `fields` as a HEADERS frame of the request `stream` to the front of
/// `out`, which has `Protocol.mostBytes` of them. The frame is then sent, or
/// the stream reset. `HeadTooLarge` is one larger than the peer takes.
pub fn encode(s: *Session, io: Io, stream: u62, fields: []const hpack.Field, out: []u8) error{ ConnectionClosed, HeadTooLarge }![]const u8 {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    // The settings, and what the peer has read, which makes room in the table.
    s.tendHeld(io, shared);
    if (shared.failed) return error.ConnectionClosed;
    // Ahead of the handshake there is none, and so nothing for the table.
    const credit = if (shared.own.get(.encoder)) |encoder| encoder.credit(io) catch |err| switch (err) {
        error.ConnectionClosed => |e| return e,
        error.WrongDirection, error.EarlyRejected => aegis.assert.never("this end sends on it, and opened it once early data was decided"),
    } else 0;
    const frame = shared.protocol.head(stream, credit, fields, out) catch |err| switch (err) {
        error.HeadTooLarge => |e| return e,
        error.NoSpaceLeft => aegis.assert.never("the caller gives room for the fields"),
    };
    // The entries go before what refers to them.
    s.flush(io, shared);
    return frame;
}

/// A request begins on `stream`; false where this end, or its peer, takes no
/// more (`Protocol.begin`).
pub fn takes(s: *Session, io: Io, stream: u62) bool {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().protocol.begin(stream) == .taken;
}

/// Nothing more is read of the request `waiting` is of, which was not read to
/// its end.
pub fn cancel(s: *Session, io: Io, waiting: *Waiting) void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (waiting.state == .waiting) shared.waiting.remove(&waiting.node);
    waiting.state = .no;
    if (shared.failed or (waiting.is_early and shared.refused_early)) return;
    shared.protocol.cancel(waiting.stream) catch |err| return s.fail(io, shared, err);
    s.flush(io, shared);
}

/// At a server: a client gave a request up before its answer was whole.
pub fn gaveUp(s: *Session, io: Io) void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (!shared.failed) shared.protocol.gaveUp() catch |err| s.fail(io, shared, err);
}

/// At a client: whether requests may still begin: neither end closes, the
/// connection is not over, as far as is known here, and its server was heard in
/// time, whether or not anybody waited meanwhile.
pub fn opens(s: *Session, io: Io) bool {
    if (s.quic.ending(io) != null) return false;
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    return !shared.failed and shared.protocol.opens() and !s.isSilent(io, shared);
}

/// At a client: whether the server's settings take an extended `CONNECT` (RFC
/// 9220 §3); null until they are here.
pub fn takesConnect(s: *Session, io: Io) ?bool {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const settings = held.value().protocol.control.settings orelse return null;
    return settings.connect_protocol;
}

// Datagrams.

/// Take the datagrams `mine` is for from here on, those among them that came
/// before. False where this end takes none, or the request has no use for them.
pub fn listen(s: *Session, io: Io, mine: *Datagrams) error{OutOfMemory}!bool {
    if (!s.has_datagrams or mine.refuses != null) return false;
    aegis.assert.invariant(mine.landing.len == 0, "a request is listened for once");
    mine.landing = try s.buffers.acquire(io, .small);
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    shared.listening.append(&mine.node);
    s.takeEarly(io, shared, mine, mine.landing);
    return true;
}

/// The request `mine` is of has no use for datagrams: one that comes for it gives up
/// `stream`, which is the request's, both ways, and so does one that came before
/// (RFC 9297 §2).
pub fn refuse(s: *Session, io: Io, mine: *Datagrams, stream: QuicStream) error{OutOfMemory}!void {
    if (!s.has_datagrams) return;
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    mine.refuses = stream;
    shared.listening.append(&mine.node);
    if (shared.early.count == 0) return;
    const landing = try s.buffers.acquire(io, .small);
    defer s.buffers.release(io, landing);
    s.takeEarly(io, shared, mine, landing);
}

/// Give `mine` its own of those that were kept, each by way of `landing`.
fn takeEarly(s: *Session, io: Io, shared: *Shared, mine: *Datagrams, landing: []u8) void {
    const early = &shared.early;
    for (0..early.count) |_| {
        const data = early.pop(landing) orelse break;
        const datagram = wire.h3.Datagram.read(data) catch aegis.assert.never("it was read before it was kept");
        if (datagram.stream == mine.stream) _ = s.give(io, mine, datagram.payload) else _ = early.push(data);
    }
    if (early.count == 0 and early.buffer.len != 0) {
        s.buffers.release(io, early.buffer);
        early.* = .{};
    }
}

/// `mine` is done with, and gives back what it holds; nothing where nobody
/// listened, or refused them.
pub fn unlisten(s: *Session, io: Io, mine: *Datagrams) void {
    if (mine.landing.len == 0 and mine.refuses == null) return;
    {
        var held = s.guarded.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().listening.remove(&mine.node);
    }
    if (mine.landing.len != 0) s.buffers.release(io, mine.landing);
    if (mine.queue.buffer.len != 0) s.buffers.release(io, mine.queue.buffer);
}

/// The payload of the oldest datagram of `mine` that is here, lent until the next
/// call. What came for others before it goes to them.
pub fn takeDatagram(s: *Session, io: Io, mine: *Datagrams) ?[]const u8 {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (mine.queue.pop(mine.landing)) |payload| return payload;
    if (shared.failed) return null;
    var is_handed = false;
    // Once for all of them, as it wakes every task that waits.
    defer if (is_handed) s.raise(io);
    for (0..max_reads) |_| {
        var one: [1]Quic.Received = undefined;
        const came = s.quic.takeDatagrams(io, &one, mine.landing);
        if (came.len == 0) return null;
        const datagram = wire.h3.Datagram.read(came[0].bytes) catch |err| {
            s.fail(io, shared, err);
            return null;
        };
        if (datagram.stream == mine.stream) return datagram.payload;
        const is_heard = s.handOn(io, shared, came[0].bytes, &datagram) catch |err| {
            s.fail(io, shared, err);
            return null;
        };
        if (is_heard) is_handed = true;
    }
    return null;
}

/// Give `data`, which is `datagram`, to whoever listens for it, or keep it for
/// who will: whether someone listens, who is then to be told. One of a request that
/// is over is dropped, one of a request that has no use for it ends that (`refuse`),
/// and one of a request the peer may not ask is a fault (§2.1).
fn handOn(s: *Session, io: Io, shared: *Shared, data: []const u8, datagram: *const wire.h3.Datagram) error{IdError}!bool {
    var next = shared.listening.first;
    while (next) |node| : (next = node.next) {
        const other: *Datagrams = @fieldParentPtr("node", node);
        if (other.stream != datagram.stream) continue;
        return s.give(io, other, datagram.payload);
    }
    switch (s.quic.which(io, .fromInt(datagram.stream))) {
        .there, .to_come => {},
        .over => return false,
        .not_allowed => return error.IdError,
    }
    if (shared.early.buffer.len == 0) shared.early.buffer = (s.buffers.acquire(io, .record) catch null) orelse return false; // it is lost, as any may be
    _ = shared.early.push(data);
    return false;
}

/// Keep `payload` for whoever listens to `other`, or give up the request that has no
/// use for it: whether it is kept.
fn give(s: *Session, io: Io, other: *Datagrams, payload: []const u8) bool {
    const stream = other.refuses orelse {
        s.keep(io, other, payload);
        return true;
    };
    const code = @backingInt(ErrorCode.datagram_error);
    stream.reset(io, code) catch |err| switch (err) {
        // What this end sends is over already.
        error.ConnectionClosed, error.Stopped, error.StreamEnded => {},
        error.WrongDirection, error.EarlyRejected => aegis.assert.never("a request's stream goes both ways"),
    };
    stream.stop(io, code) catch |err| switch (err) {
        // Nothing comes any more.
        error.ConnectionClosed => {},
        error.WrongDirection, error.EarlyRejected => aegis.assert.never("a request's stream goes both ways"),
    };
    return false;
}

fn keep(s: *Session, io: Io, other: *Datagrams, payload: []const u8) void {
    if (other.queue.buffer.len == 0) other.queue.buffer = s.buffers.acquire(io, .large) catch {
        other.dropped += 1;
        return;
    };
    other.dropped += other.queue.push(payload);
}

/// Whether another's task has handed `mine` a datagram.
pub fn hasDatagram(s: *Session, io: Io, mine: *const Datagrams) bool {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    return mine.queue.count != 0;
}

/// How many datagrams of `mine` gave way before they were read.
pub fn droppedOf(s: *Session, io: Io, mine: *const Datagrams) u64 {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    return mine.dropped;
}

/// Whether datagrams may go beside the streams: both ends' settings say so
/// (§2.1.1), and the peer's QUIC takes them. Once true it stays so.
pub fn sendsDatagrams(s: *Session, io: Io) bool {
    if (!s.has_datagrams) return false;
    {
        var held = s.guarded.acquireUncancelable(io);
        defer held.deinit(io);
        const settings = held.value().protocol.control.settings orelse return false;
        if (!settings.datagrams) return false;
    }
    return s.quic.maxDatagram(io) != 0;
}

/// How much the peer lacks of what the requests' streams carried, those that
/// are done with among them. While it gets less the peer is there, and takes it.
pub fn lacks(s: *Session, io: Io) u64 {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    var beside: u64 = 0;
    for (&held.value().own.values) |own| if (own) |stream| {
        beside += stream.held(io);
    };
    return s.quic.held(io) -| beside;
}

/// At a client: whether the server said that it did nothing with the request
/// `stream`.
pub fn unprocessed(s: *Session, io: Io, stream: u62) bool {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().protocol.unprocessed(stream);
}

/// At a server: say that it closes, or `now` that it takes no request but those
/// that have begun (§5.2).
pub fn leave(s: *Session, io: Io, how: Protocol.Leave) void {
    var held = s.guarded.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    if (shared.failed) return;
    shared.protocol.leave(how);
    s.flush(io, shared);
}
