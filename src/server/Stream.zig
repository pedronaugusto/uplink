//! A request's stream on a connection that carries several at once, at the
//! server: what every version of HTTP that has them knows of one, and the calls
//! a request is read and answered by. The version's own struct holds this one
//! beside what it alone knows, and gives the calls, as what is behind an
//! `Io.Reader` does.
//!
//! What comes for the stream is written under the connection's lock, by the
//! task that reads it (`trailers`, `recv_end`); the rest is the answering
//! task's.

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const place = @import("../place.zig");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const Timed = @import("../net/Timed.zig");
const BufferPool = @import("../transport/BufferPool.zig");
const Datagrams = @import("../transport/Datagrams.zig");
const Duplex = @import("../transport/Duplex.zig");
const Head = @import("../transport/Head.zig");
const Context = @import("Context.zig");
const Peer = @import("Peer.zig");
const wire = @import("uplink.wire");
const hpack = wire.hpack;
const message = wire.message;
const Field = wire.fields.Field;

const Stream = @This();

vtable: *const VTable,
/// What the server's connections share.
context: *Context,
/// The `Io` the connection's own tasks run on.
io: Io,
/// The request's fields, in a buffer of the server's pool, and past them
/// the body reader's own.
head_buffer: BufferPool.Buffer,
fields: []Field,
/// The request ended: all of its data came, and its trailers.
recv_end: bool = false,
/// The request's head ended its stream: it has no body.
bodiless: bool = false,
/// The length the request's head declared, which the connection holds
/// its data to.
content_length: ?u64 = null,
/// What the stream's data may still bring a reader, `Options.max_body`
/// less what was read; null is no limit.
allowance: ?u64 = null,
/// The request's trailer fields, in their own pooled buffer.
trailer_buffer: BufferPool.Buffer = &.{},
trailers: ?[]Field = null,
/// The request came ahead of its client's handshake (`Request.Early.ahead`).
early: bool = false,
/// The response's headers have gone, an interim one's aside.
responded: bool = false,
/// The response ended.
ended: bool = false,
/// No activity timeout bounds the stream's waits: a handler took it
/// over, and its protocol keeps its own time.
unbound: bool = false,
/// The handler is not canceled for a client that leaves (`Options.cancel_gone`): it has
/// answered, took the stream over, or was told where it waited (`awaitGone`).
let_go: sync.Latch = .init(.clear),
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
/// The request's body and its response go at the same time, each a task's
/// (`goBothWays`).
duplex: Duplex = .{},

/// What a version gives, each the function of its name below.
pub const VTable = struct {
    writeHeaders: *const fn (st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool) WriteError!void,
    respond: *const fn (st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool, body: []const u8) WriteError!void,
    writeData: *const fn (st: *Stream, io: Io, bytes: []const u8, end_stream: bool) WriteError!void,
    awaitReadable: *const fn (st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness,
    awaitGone: *const fn (st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!bool,
    goBothWays: *const fn (st: *Stream) error{ConcurrencyUnavailable}!void,
    /// What has come for the stream, seen at once.
    seen: *const fn (st: *Stream) Seen,
    reset: *const fn (st: *Stream, io: Io, why: Why) void,
    canceled: *const fn (st: *const Stream) bool,
    noteCanceled: *const fn (st: *Stream, io: Io) void,
    /// Null for a version whose requests all come after the handshake.
    confirm: ?*const fn (st: *Stream, io: Io) ConfirmError!Peer = null,
    /// Null for a version whose streams have none.
    datagrams: ?*const fn (st: *Stream, io: Io) error{OutOfMemory}!?*Datagrams = null,
};

/// What has come of a request.
pub const Seen = struct {
    /// All of it: its data, and its trailers.
    ended: bool,
    /// Data its reader has not taken yet.
    waits: bool,
    trailers: ?[]Field,
};

/// Why a stream is reset by this end.
pub const Why = enum {
    /// The request is none a server can take.
    malformed,
    /// Its answer failed.
    failed,
    /// Its answer was canceled.
    canceled,
    /// It has its answer, and the rest of its body has no use; one that came
    /// whole is not reset.
    answered,
};

/// Why a stream's write failed.
pub const WriteError = error{
    /// The peer reset the stream, or the connection ended.
    StreamClosed,
    WriteFailed,
    /// The client opened no window within the activity timeout, which resets
    /// the stream, or within the time whoever took it over gave its writes
    /// (`write_patience`).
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
    /// by the time its handler gave the reads (`read_until`).
    TimedOut,
    Canceled,
};

/// Why the handshake a request came ahead of did not come to its end.
pub const ConfirmError = error{
    /// The connection ended.
    ConnectionFailed,
    /// The request's own time ran out (`answer_by`).
    TimedOut,
    Canceled,
};

/// Wait until the client's handshake is done, for a stream that came `early`: who
/// it is then.
pub fn confirm(st: *Stream, io: Io) ConfirmError!Peer {
    const wait = st.vtable.confirm orelse aegis.assert.never("only a version that has early streams makes one");
    return wait(st, io);
}

/// The request's data, as it comes.
pub fn reader(st: *Stream, io: Io) *Io.Reader {
    st.read_io = io;
    return &st.interface;
}

/// Write an interim response's headers, or a response's trailers.
pub fn writeHeaders(st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool) WriteError!void {
    return st.vtable.writeHeaders(st, io, fields, end_stream);
}

/// Write the response's headers and, when its body is known whole and is
/// not empty, `body` after them, which ends the stream: what the windows
/// and the outbox have room for goes in one write with the headers.
/// `responded` says whether the headers went, also when this fails.
pub fn respond(st: *Stream, io: Io, fields: []const hpack.Field, end_stream: bool, body: []const u8) WriteError!void {
    return st.vtable.respond(st, io, fields, end_stream, body);
}

/// Write `bytes` as the response's data, waiting for the windows as they
/// allow, and end the stream after them when `end_stream`.
pub fn writeData(st: *Stream, io: Io, bytes: []const u8, end_stream: bool) WriteError!void {
    return st.vtable.writeData(st, io, bytes, end_stream);
}

/// Wait up to `timeout` for data, the stream's end or its reset; the
/// wait ends nothing when nothing comes, and data the reader holds
/// already is not waited for.
pub fn awaitReadable(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    return st.vtable.awaitReadable(st, io, timeout);
}

/// Wait up to `timeout` for the peer to reset the stream or for the
/// connection to end: whether one did. False too when the condition
/// takes no more waiters. Who waits here as the client leaves is not canceled for it.
pub fn awaitGone(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
    return st.vtable.awaitGone(st, io, timeout);
}

/// From here on one task reads the request's data while another writes the response:
/// the time either has is the silence of both. Called before the second task has the
/// stream. `ConcurrencyUnavailable`: the connection has one task for all it does.
pub fn goBothWays(st: *Stream) error{ConcurrencyUnavailable}!void {
    return st.vtable.goBothWays(st);
}

/// For a wait that ran out at `until`: whether that was the silence of its way alone,
/// and the other goes on; `until` is then when both would be silent for as long.
pub fn goesOn(st: *const Stream, io: Io, until: *Io.Timeout) bool {
    if (st.unbound or st.overdue(io)) return false;
    const end = st.duplex.goesOnUntil(io, st.context.options.timeouts.activity) orelse return false;
    until.* = awake(span.nearer(end, st.answer_by));
    return true;
}

/// The datagrams beside a stream that was taken over, which from here on are to be
/// taken; null where the version, or the server, has none. They are there until
/// the handler returns.
pub fn datagrams(st: *Stream, io: Io) error{OutOfMemory}!?*Datagrams {
    const listen = st.vtable.datagrams orelse return null;
    return listen(st, io);
}

/// Whether the request's data has ended, all of it delivered (some
/// perhaps not yet read).
pub fn dataEnded(st: *Stream) bool {
    return st.vtable.seen(st).ended;
}

/// Whether the request's data has ended and been read to its end, by the
/// task that reads it.
pub fn drained(st: *Stream) bool {
    const came = st.vtable.seen(st);
    return came.ended and !came.waits and st.interface.bufferedLen() == 0;
}

/// The request's trailer fields, once they came.
pub fn trailerFields(st: *Stream) ?[]Field {
    return st.vtable.seen(st).trailers;
}

/// Reset the stream, which is over with it, unless it is already.
pub fn reset(st: *Stream, io: Io, why: Why) void {
    st.vtable.reset(st, io, why);
}

/// A request's head, kept.
pub const Kept = struct {
    buffer: BufferPool.Buffer,
    fields: []Field,
    /// What the fields left of the buffer, for the body reader.
    rest: []u8,
    /// What they say.
    head: message.Request,
};

/// For the version that has the stream: the fields `received`, all of the
/// request where `end`, copied once into a pooled buffer and checked.
pub fn keepHead(context: *Context, io: Io, received: []const hpack.Field, end: bool) error{OutOfMemory}!union(enum) { kept: Kept, too_large, malformed } {
    const class = BufferPool.Class.fitting(message.copySize(received) + Head.min_body_buffer) orelse return .too_large;
    const buffer = try context.buffers.acquire(io, class);
    const fields = place.requestFields(buffer, received) orelse aegis.assert.never("the class fits the fields");
    // One that declares data and ends without any is malformed too (RFC 9113
    // §8.1.1); a declared length is checked against the data as it comes.
    const checked = message.checkRequest(fields);
    if (checked == null or (end and (checked.?.content_length orelse 0) != 0)) {
        context.buffers.release(io, buffer);
        return .malformed;
    }
    const head = checked.?;
    // The body reader has what the head left of its buffer, as an HTTP/1.1
    // request's has: a kilobyte or more, by the class asked for, and no
    // more than a taken-over stream's own buffer (`Response.hijack`).
    const used = message.Layout.of(received).len(received.len);
    const rest = buffer[used..][0..@min(buffer.len - used, BufferPool.Class.record.len())];
    return .{ .kept = .{ .buffer = buffer, .fields = fields, .rest = rest, .head = head } };
}

/// For the version that has the stream: the answer to a request whose head is
/// too large to keep, a 431 as HTTP/1.1's is. `date` holds its date.
pub fn tooLarge(io: Io, date: *[span.http_date_len]u8, out: *[3]hpack.Field) []const hpack.Field {
    out[0..2].* = .{ .{ .name = ":status", .value = "431" }, .{ .name = "content-length", .value = "0" } };
    out[2] = .{ .name = "date", .value = span.httpDateOf(span.calendar(io), date) orelse return out[0..2] };
    return out;
}

/// What the observer is told of it.
pub const too_large: Context.Observer.Event = .{ .refused = .{ .status = @backingInt(std.http.Status.request_header_fields_too_large), .reason = "head too large" } };

/// For the version that has the stream: a stream of the request `kept`, all of
/// it where `end`, read through `read_vtable`.
pub fn init(vtable: *const VTable, read_vtable: *const Io.Reader.VTable, context: *Context, io: Io, kept: Kept, end: bool) Stream {
    return .{
        .vtable = vtable,
        .context = context,
        .io = io,
        .head_buffer = kept.buffer,
        .fields = kept.fields,
        .recv_end = end,
        .bodiless = end,
        .content_length = kept.head.content_length,
        .interface = .{ .vtable = read_vtable, .buffer = kept.rest, .seek = 0, .end = 0 },
    };
}

/// For the version that has the stream, under the connection's lock: the
/// trailer fields `received`, kept for the request, which ends with them. False
/// for a malformed trailer section, for which the stream is to be reset.
pub fn takeTrailers(st: *Stream, received: []const hpack.Field) error{OutOfMemory}!bool {
    st.trailer_buffer = try st.context.buffers.acquire(st.io, BufferPool.Class.fitting(message.copySize(received)) orelse .large);
    const kept = place.fields(st.trailer_buffer, received) orelse return false;
    if (!message.checkTrailers(kept)) return false;
    st.trailers = kept;
    st.recv_end = true;
    return true;
}

/// For the version that has the stream: give back what it holds of the
/// request.
pub fn release(st: *Stream) void {
    const buffers = &st.context.buffers;
    buffers.release(st.io, st.head_buffer);
    if (st.trailer_buffer.len != 0) buffers.release(st.io, st.trailer_buffer);
}

/// Whether a cancel of the connection's own task ended its reads or writes.
pub fn canceled(st: *const Stream) bool {
    return st.vtable.canceled(st);
}

/// The handler of `st` ended with a cancel. It may have been another task's,
/// one the handler waited for, so nothing is asked of this one again. A
/// stream's own task ends here anyway; the connection's task, where it answers
/// the streams itself, ends the connection, as HTTP/1.1's does: the cancel may
/// have been its own.
pub fn noteCanceled(st: *Stream, io: Io) void {
    st.vtable.noteCanceled(st, io);
}

/// A wait until `at` on the awake clock, or with no end.
pub fn awake(at: ?Io.Timestamp) Io.Timeout {
    return .{ .deadline = .{ .raw = at orelse return .none, .clock = .awake } };
}

/// Whether the request's time has run out.
pub fn overdue(st: *const Stream, io: Io) bool {
    const at = st.answer_by orelse return false;
    return !span.before(Io.Clock.awake.now(io), at);
}

/// When a wait of the reads starting now ends: for want of anything from the
/// client after the activity timeout, or with the request; or as whoever took
/// the stream over said.
pub fn readEnd(st: *const Stream, io: Io) Io.Timeout {
    return if (st.unbound) awake(st.read_until) else st.activity(io);
}

/// When a wait of the writes starting now ends, as `readEnd`.
pub fn writeEnd(st: *const Stream, io: Io) Io.Timeout {
    return if (st.unbound) awake(st.write_patience.end(io)) else st.activity(io);
}

fn activity(st: *const Stream, io: Io) Io.Timeout {
    const patience: span.Patience = .{ .until = st.answer_by, .silence = st.context.options.timeouts.activity };
    return awake(patience.end(io));
}
