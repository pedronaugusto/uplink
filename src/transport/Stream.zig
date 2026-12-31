//! A request's stream on a connection that carries several at once: what every
//! version of HTTP that has them knows of one, and the calls of the exchange
//! on it. The version's own struct holds this one beside what it alone knows,
//! and gives the calls, as what is behind an `Io.Reader` does.
//!
//! What came for the stream is written under the connection's lock, by the
//! task that reads it, and is the exchange's to look at once a call here has
//! said that it is there. What the exchange sets (`read_deadline`, `unbound`,
//! `write_patience`) is its own.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const place = @import("../place.zig");
const span = @import("../span.zig");
const Timed = @import("../net/Timed.zig");
const BufferPool = @import("BufferPool.zig");
const Context = @import("Context.zig");
const Datagrams = @import("Datagrams.zig");
const Duplex = @import("Duplex.zig");
const wire = @import("uplink.wire");
const hpack = wire.hpack;
const message = wire.message;
const Field = wire.fields.Field;

const Stream = @This();

vtable: *const VTable,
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
/// Some of the response came, taken or refused.
began: bool = false,
/// The server refused the request over this version of HTTP, and wants it over an
/// earlier one: HTTP/1.1 where this is HTTP/2 (`HTTP_1_1_REQUIRED`, RFC 9113 §7),
/// and TCP's where this is HTTP/3 (`H3_VERSION_FALLBACK`, RFC 9114 §8.1).
falls_back: bool = false,
/// The server's side ended: all of the response came.
recv_end: bool = false,
/// The length the response's head declared.
content_length: ?u64 = null,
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
/// No activity timeout bounds the reads and writes: a tunnel's protocol
/// keeps its own time.
unbound: bool = false,
/// What bounds this end's writes, its end or its reset among them: the
/// exchange's deadline, or on an unbound stream what its protocol gave. The
/// writing task's own.
write_patience: span.Patience = .{},
/// The request's body and its response go at the same time, each a task's
/// (`goBothWays`).
duplex: Duplex = .{},

/// What a version gives, each the function of its name below.
pub const VTable = struct {
    write: *const fn (st: *Stream, io: Io, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp, carries: Carries) Error!Sent,
    sendTrailers: *const fn (st: *Stream, io: Io, fields: []const hpack.Field) (Error || error{HeadTooLarge})!void,
    awaitHead: *const fn (st: *Stream, io: Io, deadline: ?Io.Timestamp) Error!void,
    awaitInterim: *const fn (st: *Stream, io: Io, until: Io.Timestamp) Error!void,
    takeInterim: *const fn (st: *Stream, io: Io) ?Interim,
    heard: *const fn (st: *Stream, io: Io) bool,
    unheard: *const fn (st: *Stream, io: Io) bool,
    arrived: *const fn (st: *Stream, io: Io) Io.Cancelable!bool,
    waits: *const fn (st: *Stream, io: Io) bool,
    awaitReadable: *const fn (st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness,
    goBothWays: *const fn (st: *Stream) void,
    leave: *const fn (st: *Stream, io: Io) void,
    giveUp: *const fn (st: *Stream, io: Io) void,
    endAndFinish: *const fn (st: *Stream, io: Io) void,
    finish: *const fn (st: *Stream, io: Io) void,
    /// Null for a version whose streams have none.
    datagrams: ?*const fn (st: *Stream, io: Io) error{OutOfMemory}!?*Datagrams = null,
};

/// Why an exchange's stream failed.
pub const Error = error{
    /// The connection failed, or the peer reset the stream.
    ConnectionFailed,
    TlsFailed,
    ClientCertificateRejected,
    /// The peer did not process the stream, as it went away before or wants it
    /// over an earlier version (`falls_back`): it may go again.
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

/// What a stream opens with.
pub const Opens = struct {
    /// Nothing follows what is sent now.
    end_stream: bool = false,
    /// A `HEAD`, whose response has no body.
    head: bool = false,
    /// The request goes ahead of its connection's handshake (`Engine.Early`), whole and
    /// with this as its body, or is refused where it cannot at once: before the
    /// handshake is done the server gives no more room, so there is none to wait for.
    early: ?[]const u8 = null,
    /// The request takes the interim heads that come (`takeInterim`).
    hears: bool = false,
    /// When the exchange ends, on the awake clock: what bounds this end's
    /// writes for it, its reset among them (`write_patience`).
    deadline: ?Io.Timestamp = null,
};

/// The data one write puts in one frame, which every server takes (RFC 9113
/// §4.2). A body gathered in a buffer goes in pieces of it, so that no frame is
/// a small rest.
pub const frame_data = 16 << 10;

/// What became of the bytes `sendBody` was given.
pub const Sent = enum {
    /// All of them went.
    whole,
    /// The server answered without them: the body stops here, its end not
    /// sent, and the response is there to read.
    answered,
};

/// What the bytes of a write are: a request's body, which an answer ends, or
/// those of a stream that carries bytes both ways.
pub const Carries = enum { body, tunnel };

/// Send `bytes` of a request's body, waiting for the windows; the body ends
/// after them when `end_stream`. It stops once the server answered and
/// wants no more of it. A `deadline` that comes in the middle of a write ends
/// the connection; one that comes between two leaves that whole.
pub fn sendBody(st: *Stream, io: Io, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp) Error!Sent {
    return st.vtable.write(st, io, bytes, end_stream, deadline, .body);
}

/// Send `bytes` on a stream that carries bytes both ways, waiting for the
/// windows, whatever the peer sent; this side ends after them when
/// `end_stream`. Bytes the peer takes no more of are a failure.
pub fn send(st: *Stream, io: Io, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp) Error!void {
    return switch (try st.vtable.write(st, io, bytes, end_stream, deadline, .tunnel)) {
        .whole => {},
        .answered => error.ConnectionFailed,
    };
}

/// Send the trailer `fields` of a request, which end its body; nothing once
/// the server answered without the rest. `HeadTooLarge` is a trailer past what
/// one block may take, and the exchange's deadline bounds the write.
pub fn sendTrailers(st: *Stream, io: Io, fields: []const hpack.Field) (Error || error{HeadTooLarge})!void {
    return st.vtable.sendTrailers(st, io, fields);
}

/// Wait for the response's head, or for an interim one that is kept, no longer
/// than `deadline` or the activity timeout.
pub fn awaitHead(st: *Stream, io: Io, deadline: ?Io.Timestamp) Error!void {
    return st.vtable.awaitHead(st, io, deadline);
}

/// Wait until `until`, or the exchange's deadline, for a word on a request
/// that asked `Expect: 100-continue`: a 100, or the final head, which then is
/// the answer. Nothing coming in time, or no more than another interim head,
/// is no error.
pub fn awaitInterim(st: *Stream, io: Io, until: Io.Timestamp) Error!void {
    return st.vtable.awaitInterim(st, io, until);
}

/// The oldest interim head kept, its buffer the caller's to give back; null
/// with none.
pub fn takeInterim(st: *Stream, io: Io) ?Interim {
    return st.vtable.takeInterim(st, io);
}

/// Whether any of the response came, one the client refused included: the
/// server has then acted on the request.
pub fn heard(st: *Stream, io: Io) bool {
    return st.vtable.heard(st, io);
}

/// Whether the server is gone, as far as the request can tell: nothing came of it
/// since, on any stream, and the connection ended for that or the activity timeout
/// is over. A version that does not say when the other end was last heard says no.
pub fn unheard(st: *Stream, io: Io) bool {
    return st.vtable.unheard(st, io);
}

/// The response's data, as it comes.
pub fn reader(st: *Stream, io: Io) *Io.Reader {
    st.read_io = io;
    return &st.interface;
}

/// Whether the next read has something to find: data, the stream's end
/// or its failure.
pub fn arrived(st: *Stream, io: Io) Io.Cancelable!bool {
    return st.vtable.arrived(st, io);
}

/// Whether data waits to be read, or the data's end; no frame is read for
/// it.
pub fn waits(st: *Stream, io: Io) bool {
    return st.vtable.waits(st, io);
}

/// Wait up to `timeout` for data, the stream's end or its failure,
/// which the next read finds; a wait that times out leaves the stream
/// and the connection as they were. So `timeout` is not the time of what
/// the frames that come ask to be written: that is the reads'.
pub fn awaitReadable(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    return st.vtable.awaitReadable(st, io, timeout);
}

/// From here on one task writes the request's body (`sendBody`, `sendTrailers`) while
/// another reads the response. The time either has is the silence of both. Called before
/// the second task has the stream.
pub fn goBothWays(st: *Stream) void {
    st.vtable.goBothWays(st);
}

/// By the task that reads: the rest of the request's body is not wanted. A write of it
/// that waits ends as `answered`, as every one after it does. Returns once none is on
/// its way to the connection, or after `Connection.last_word`: the other task may be
/// canceled then with the connection as it was for the others.
pub fn leave(st: *Stream, io: Io) void {
    st.vtable.leave(st, io);
}

/// By the task that writes: the request's body will not come to its end, and the
/// exchange fails for the task that reads. Nothing is written after it.
pub fn giveUp(st: *Stream, io: Io) void {
    st.vtable.giveUp(st, io);
}

/// The datagrams beside a stream that carries bytes both ways, which from here on
/// are to be taken; null where the version, or the client, has none. They are
/// there until `finish`.
pub fn datagrams(st: *Stream, io: Io) error{OutOfMemory}!?*Datagrams {
    const listen = st.vtable.datagrams orelse return null;
    return listen(st, io);
}

/// End this end's side when it has not ended; then `finish`.
pub fn endAndFinish(st: *Stream, io: Io) void {
    st.vtable.endAndFinish(st, io);
}

/// The exchange is done: a stream still open is reset, within the time its
/// writes have, and its memory goes back, the data no one read with it. The
/// stream is the connection's again, and `st` is not to be used.
pub fn finish(st: *Stream, io: Io) void {
    st.vtable.finish(st, io);
}

/// For the version that has the stream: a stream that opens with `opens`, read
/// through `read_vtable`.
pub fn init(vtable: *const VTable, read_vtable: *const Io.Reader.VTable, opens: Opens) Stream {
    return .{
        .vtable = vtable,
        .sent_end = opens.end_stream,
        .expects_body = !opens.head,
        .hears = opens.hears,
        .write_patience = .{ .until = opens.deadline },
        .interface = .{ .vtable = read_vtable, .buffer = &.{}, .seek = 0, .end = 0 },
    };
}

/// For the version that has the stream: give back what it holds of the
/// response. Nothing more comes for it.
pub fn release(st: *Stream, io: Io, ctx: *Context) void {
    const buffers = &ctx.buffers;
    if (st.head_buffer.len != 0) buffers.release(io, st.head_buffer);
    if (st.trailer_buffer.len != 0) buffers.release(io, st.trailer_buffer);
    for (st.interims.items) |kept| buffers.release(io, kept.buffer);
    st.interims.deinit(ctx.gpa);
}

/// `write_patience`, and no longer than `deadline`.
pub fn writesBy(st: *const Stream, deadline: ?Io.Timestamp) span.Patience {
    return .{ .until = span.nearer(st.write_patience.until, deadline), .silence = st.write_patience.silence };
}

/// Whether the server answered and has no use for the rest of the
/// request's body: its whole response came, or a head that is no
/// success. A success still coming may be made of the body as it goes.
pub fn answered(st: *const Stream) bool {
    const status = st.status orelse return false;
    return st.recv_end or status >= 300;
}

/// What a head that came was.
pub const Head = enum {
    /// One before the response's: kept, or dropped.
    interim,
    /// The response's.
    final,
    trailers,
    /// None a client can take there: the stream is to be reset (RFC 9113
    /// §8.1.1).
    malformed,
};

/// For the version that has the stream, under the connection's lock: the
/// fields `received`, the last of the response where `end`, copied once into a
/// pooled buffer and put where they belong.
pub fn takeHead(st: *Stream, io: Io, ctx: *Context, received: []const hpack.Field, end: bool) Allocator.Error!Head {
    const class = BufferPool.Class.fitting(message.copySize(received)) orelse return .malformed;
    const buffer = try ctx.buffers.acquire(io, class);
    const kept = place.fields(buffer, received) orelse aegis.assert.never("the class fits the fields");
    const put = if (st.status == null) st.putResponse(ctx.gpa, buffer, kept, end) else st.putTrailers(buffer, kept, end);
    if (!put.keeps) ctx.buffers.release(io, buffer);
    if (put.is != .malformed and end) st.recv_end = true;
    return put.is;
}

/// What a head was, and whether the stream keeps its buffer.
const Put = struct { is: Head, keeps: bool };

fn putResponse(st: *Stream, gpa: Allocator, buffer: BufferPool.Buffer, kept: []Field, end: bool) Put {
    const refused: Put = .{ .is = .malformed, .keeps = false };
    const head = message.checkResponse(kept) orelse return refused;
    // No upgrade over HTTP/2 (RFC 9113 §8.6).
    if (head.status == 101) return refused;
    if (head.status / 100 == 1) {
        if (end) return refused;
        st.go_ahead = st.go_ahead or head.status == 100;
        const for_request = st.hears and head.status != 100 and st.keep(gpa, .{ .status = head.status, .buffer = buffer, .fields = head.fields });
        return .{ .is = .interim, .keeps = for_request };
    }
    const has_body = st.expects_body and head.status != 204 and head.status != 304;
    // A length declared for a body that has already ended (RFC 9113 §8.1.1).
    if (has_body and end and (head.content_length orelse 0) != 0) return refused;
    st.head_buffer = buffer;
    st.fields = head.fields;
    st.status = head.status;
    if (has_body) st.content_length = head.content_length;
    return .{ .is = .final, .keeps = true };
}

fn putTrailers(st: *Stream, buffer: BufferPool.Buffer, kept: []Field, end: bool) Put {
    if (!end or !message.checkTrailers(kept)) return .{ .is = .malformed, .keeps = false };
    st.trailer_buffer = buffer;
    st.trailers = kept;
    return .{ .is = .trailers, .keeps = true };
}

/// Whether `interim` is kept, with its buffer, for the request to hear of:
/// one past `max_interims`, or that there is no memory for, is not, as a
/// client may drop any.
fn keep(st: *Stream, gpa: Allocator, interim: Interim) bool {
    if (st.interims.items.len == max_interims) return false;
    st.interims.append(gpa, interim) catch return false;
    return true;
}
