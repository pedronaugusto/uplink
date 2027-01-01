//! The answer to one request: a status, fields, and a body written through
//! `writer` or given whole to `send`.
//!
//! Nothing goes out until the head must: the first time the body's buffer
//! fills, or at `end`. So a handler sets the status and fields in any
//! order before writing, and a body that fits the buffer goes out with its
//! `Content-Length`, counted for it; a longer one is chunked, or, to an
//! HTTP/1.0 client, ends with the connection. A length declared with
//! `setLength` is held to: a body that passes it fails, and one that falls
//! short closes the connection. A body with a trailer is chunked, or HTTP/2's
//! DATA with the trailer after it, however short. A `HEAD` is answered with
//! the head a `GET` would have, its body not sent, and a 304 with the tag and
//! `Vary` of the 200 it stands for.
//!
//! With compression on, a body of a type worth compressing, long enough,
//! to a client that accepts a coding the server offers, goes out under that
//! coding, through warp: whole with its compressed length when that fits a
//! buffer (and only if compressing made it smaller), chunked as it is
//! compressed otherwise, with `Vary: Accept-Encoding` either way. `flush`
//! makes what was compressed so far readable to the client. A strong
//! `ETag` names the bytes as they are, so a coded body's goes out weak. The
//! head of a `HEAD` names the coding and no length, since a coded body's is
//! known only once it is made.
//!
//! A response must not move once `writer` has been called.

const std = @import("std");
const aegis = @import("aegis");
const span = @import("../span.zig");
const Io = std.Io;
const Status = std.http.Status;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const fields = wire.fields;
const BufferPool = @import("../transport/BufferPool.zig");
const Encoder = @import("../coding/Encoder.zig");
const Timed = @import("../net/Timed.zig");
const Datagrams = @import("../transport/Datagrams.zig");
const Outbox = @import("../transport/Outbox.zig");
const Request = @import("Request.zig");
const Stream = @import("Stream.zig");
const hpack = wire.hpack;

const Response = @This();

/// The status the head will carry; 200 unless set before the head goes.
status: Status = .ok,
/// The names of fields, of the head or the trailer, whose values are secret: over
/// HTTP/2 and HTTP/3 they are in no table, here or at anyone who passes them on
/// (RFC 7541 §7.1, RFC 9204 §7.1). They must live until the response has ended.
never_index: []const []const u8 = &.{},

/// Private: what the response goes out on: what its request came on.
carrier: Request.Carrier,
/// Private: the request answered, on HTTP/1.1, whose body `hijack` reads to
/// its end.
request: ?*Request = null,
/// Private: the request is a `HEAD`: the body is counted, not sent.
head_only: bool,
/// Private: the client speaks HTTP/1.0, which knows no chunks.
http1_0: bool,
/// Private: the request's `Accept-Encoding`.
accept_encoding: ?[]const u8,
/// Private: the fields as they will be written, each line whole.
fields_buffer: BufferPool.Buffer = &.{},
fields_len: usize = 0,
/// Private: the body's buffer, from the pool once `writer` is asked for.
body_buffer: BufferPool.Buffer = &.{},
/// Private: where the response stands.
state: Stages.Runtime(void) = .init({}),
/// Private: the length the handler declared, of the body as written.
declared: ?u64 = null,
/// Private: the length of the 200 a 304 stands for (`standFor`).
stood_for: ?u64 = null,
/// Private: the framing the head chose.
framing: Framing = .none,
/// Private: body bytes still owed under a declared length.
remaining: u64 = 0,
/// Private: the connection closes after this response.
closing: bool = false,
/// Private: what the handler set that the server reads.
has_date: bool = false,
has_content_encoding: bool = false,
/// Private: a `Vary` that names `Accept-Encoding` already.
has_vary: bool = false,
/// Private: the `Content-Type` is one compression covers.
compressible: bool = false,
/// Private: a `Cache-Control` that says `no-transform`.
kept_as_is: bool = false,
/// Private: a write failed; the connection is closed after.
broken: bool = false,
/// Private: why a write on the stream failed: part of it may have
/// gone, and nothing more does.
cut: ?Stream.WriteError = null,
/// Private: the trailer's fields, for a chunked body.
trailer_buffer: BufferPool.Buffer = &.{},
trailer_len: usize = 0,
/// Private: the encoder below took body bytes since the last `flush`, and may
/// hold some back.
unflushed: bool = false,
/// Private: the encoder of a body sent under a coding, and the writer
/// that frames what it writes.
encoder: ?*Encoder = null,
framed: Io.Writer = .{ .vtable = &.{ .drain = drainFramed }, .buffer = &.{} },
framed_buffer: BufferPool.Buffer = &.{},
/// Private: a taken-over stream's writer: its bytes as DATA.
tunnel: Io.Writer = .{ .vtable = &.{ .drain = drainTunnel }, .buffer = &.{} },
/// Private: the buffer a taken-over stream is read through.
tunnel_in: BufferPool.Buffer = &.{},
/// Private: the body writer.
interface: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

const State = enum {
    /// Nothing sent: the status and fields may change.
    open,
    /// The head went out; the body is being written.
    streaming,
    /// Done.
    ended,
    /// The connection was handed to the handler.
    hijacked,
};

const Event = enum {
    /// The head went out.
    head,
    /// The response is done.
    finish,
    /// The handler takes the connection over.
    hijack,
};

/// A response's life: its head, then its body, ended or taken over.
const Stages = aegis.state.Machine(State, Event, .{ .initial = .open, .terminal = &.{ .ended, .hijacked }, .edges = &.{
    .{ .from = .open, .on = .head, .to = .streaming },
    .{ .from = .open, .on = .finish, .to = .ended },
    .{ .from = .open, .on = .hijack, .to = .hijacked },
    .{ .from = .streaming, .on = .finish, .to = .ended },
    .{ .from = .streaming, .on = .hijack, .to = .hijacked },
} });

/// Take `event`'s edge; every caller is at a state it leaves from.
fn advance(r: *Response, event: Event) void {
    _ = r.state.step(event) catch aegis.assert.never("each caller is open or streaming, as its event needs");
    if (event != .head) r.carrier.letGo();
}

pub const Framing = enum {
    none,
    length,
    chunked,
    close,
    /// HTTP/2's DATA frames, the length not said.
    frames,
};

/// Why a field or a write was refused.
pub const Error = error{
    /// A field name that is not a token, or a value that would end its
    /// line; or a field the server writes itself: `Content-Length` (see
    /// `setLength`) and `Transfer-Encoding`.
    InvalidHeader,
    /// The head has gone out already.
    HeadSent,
    /// The fields do not fit the largest buffer there is.
    HeadTooLarge,
    /// A body for a status that has none (1xx, 204, 304), or more than
    /// the declared length.
    BodyNotAllowed,
    /// Less body than the declared length at `end`.
    BodyIncomplete,
    /// The connection failed, or a write waited past the activity timeout.
    WriteFailed,
    /// The task writing was canceled, or the connection's: nothing more
    /// goes out.
    Canceled,
    OutOfMemory,
};

/// Add a field to the head. A name and value are checked whole before
/// anything is kept, so nothing a caller passes can add a line. A
/// `Connection` field that names `close` closes the connection after the
/// response.
pub fn header(r: *Response, name: []const u8, value: []const u8) Error!void {
    if (r.state.current() != .open) return error.HeadSent;
    h1.checkHeader(.{ .name = name, .value = value }) catch return error.InvalidHeader;
    if (std.ascii.eqlIgnoreCase(name, "content-length") or std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return error.InvalidHeader;
    if (std.ascii.eqlIgnoreCase(name, "date")) r.has_date = true;
    if (std.ascii.eqlIgnoreCase(name, "content-encoding")) r.has_content_encoding = true;
    if (std.ascii.eqlIgnoreCase(name, "vary") and fields.ListIterator.contains(value, "accept-encoding")) r.has_vary = true;
    if (std.ascii.eqlIgnoreCase(name, "content-type")) r.compressible = r.covers(value);
    if (std.ascii.eqlIgnoreCase(name, "cache-control") and fields.ListIterator.contains(value, "no-transform")) r.kept_as_is = true;
    if (std.ascii.eqlIgnoreCase(name, "connection") and fields.ListIterator.contains(value, "close")) r.closing = true;
    try r.appendField(&r.fields_buffer, &r.fields_len, name, value);
}

/// Set a cookie on the client, a `Set-Cookie` field of its own beside any
/// other: `InvalidHeader` for one that is not a cookie a server may set, or
/// that a browser would not keep (`wire.cookie.New.check`).
pub fn setCookie(r: *Response, cookie: wire.cookie.New) Error!void {
    var buf: [wire.cookie.New.max_len]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    cookie.write(&w) catch |err| switch (err) {
        error.InvalidCookie => return error.InvalidHeader,
        error.WriteFailed => aegis.assert.never("a cookie that was checked has room in max_len"),
    };
    return r.header("Set-Cookie", w.buffered());
}

/// Send an answer that comes before this one, with a 1xx status and `headers`
/// of its own: `.early_hints`, with a `Link` to what the client may fetch
/// while the answer is made, or `.processing`. As often as wanted until the
/// head goes. `InvalidHeader` also for a status that is no 1xx, or that has
/// its own call: `100`, sent when the body is first read, and `101`
/// (`hijack`). An HTTP/1.0 client knows none, and is sent none.
pub fn interim(r: *Response, io: Io, status: std.http.Status, headers: []const std.http.Header) Error!void {
    r.carrier.adopt(io);
    if (r.state.current() != .open) return error.HeadSent;
    const code = @backingInt(status);
    if (code < 102 or code > 199) return error.InvalidHeader;
    var room: usize = 0;
    for (headers) |h| {
        h1.checkHeader(h) catch return error.InvalidHeader;
        if (std.ascii.eqlIgnoreCase(h.name, "content-length") or std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) return error.InvalidHeader;
        room += h.name.len + h.value.len + ": \r\n".len;
    }
    if (r.http1_0) return;
    const st = r.carrier.asStream() orelse {
        const w = r.out();
        h1.writeStatusLine(w, status) catch return r.fail();
        for (headers) |h| h1.writeField(w, h) catch return r.fail();
        w.writeAll("\r\n") catch return r.fail();
        return r.flushOut() catch return r.fail();
    };
    const buffers = &r.carrier.context().buffers;
    const buffer = try buffers.acquire(io, BufferPool.Class.fitting(room) orelse return error.HeadTooLarge);
    defer buffers.release(io, buffer);
    var lines: Io.Writer = .fixed(buffer);
    for (headers) |h| h1.writeField(&lines, h) catch aegis.assert.never("the buffer was taken for these lines");
    var list: [max_fields]hpack.Field = undefined;
    var digits: [3]u8 = undefined;
    list[0] = .{ .name = ":status", .value = digits[0..std.fmt.printInt(&digits, code, 10, .lower, .{})] };
    const n = wire.message.appendLines(&list, 1, lines.buffered()) catch return error.HeadTooLarge;
    wire.message.neverIndex(list[0..n], r.never_index);
    st.writeHeaders(io, list[0..n], false) catch |err| return r.failStream(err);
}

/// Private: this 304 stands for a 200 of `content_type`, `length` bytes long,
/// neither of which it says: whether that one goes under a coding decides its
/// tag and `Vary`, which the 304 must have as they are there (RFC 9110
/// §15.4.5).
pub fn standFor(r: *Response, content_type: []const u8, length: u64) void {
    r.compressible = r.covers(content_type);
    r.stood_for = length;
}

/// Whether compression is on for a body of `content_type`.
fn covers(r: *const Response, content_type: []const u8) bool {
    const c = r.carrier.context().options.compression orelse return false;
    return c.covers(content_type);
}

fn appendField(r: *Response, buffer: *BufferPool.Buffer, len: *usize, name: []const u8, value: []const u8) Error!void {
    const need = name.len + 2 + value.len + 2;
    try r.reserve(buffer, len.*, need);
    var w: Io.Writer = .fixed(buffer.*[len.*..]);
    h1.writeField(&w, .{ .name = name, .value = value }) catch aegis.assert.never("room was reserved for the line");
    len.* += need;
}

/// Room for `need` more bytes after `len` in `buffer`, taken from the pool
/// or moved to a larger buffer.
fn reserve(r: *Response, buffer: *BufferPool.Buffer, len: usize, need: usize) Error!void {
    const pool = &r.carrier.context().buffers;
    const io = r.carrier.ownIo();
    if (buffer.len - len >= need) return;
    const class = BufferPool.Class.fitting(len + need) orelse return error.HeadTooLarge;
    const larger = try pool.acquire(io, class);
    @memcpy(larger[0..len], buffer.*[0..len]);
    if (buffer.len != 0) pool.release(io, buffer.*);
    buffer.* = larger;
}

/// Declare the body's length, sent as `Content-Length`: the body written
/// must be exactly this long. A body sent compressed, or on HTTP/1.1 with a
/// trailer, is chunked instead, and still held to the length declared. The
/// head of a `HEAD`'s answer or a 304 says it with no body written, ended by
/// `end`.
pub fn setLength(r: *Response, length: u64) Error!void {
    if (r.state.current() != .open) return error.HeadSent;
    r.declared = length;
}

/// Close the connection after this response, saying so in its head.
pub fn closeAfter(r: *Response) void {
    r.closing = true;
}

/// The body's writer. Its buffer is the server's, a few KiB, more when a
/// longer length was declared (`setLength`): a body that fits goes out with its
/// length counted.
pub fn writer(r: *Response, io: Io) Error!*Io.Writer {
    r.carrier.adopt(io);
    if (r.state.current() == .hijacked or r.state.current() == .ended) return error.HeadSent;
    if (r.body_buffer.len == 0) {
        // A long body moves in steps of its buffer, each a read of its source
        // and a write.
        const wanted = if (r.head_only) 0 else std.math.lossyCast(usize, r.declared orelse 0);
        r.body_buffer = try r.carrier.context().buffers.acquire(io, BufferPool.Class.fitting(wanted) orelse .large);
        r.interface.buffer = r.body_buffer;
    }
    return &r.interface;
}

/// Send `body` whole, and end the response.
pub fn send(r: *Response, io: Io, body: []const u8) Error!void {
    r.carrier.adopt(io);
    if (r.state.current() != .open) return error.HeadSent;
    if (r.declared) |n| if (n != body.len) return error.BodyNotAllowed;
    return r.sendWhole(body);
}

/// Push what was written so far to the client: the head, when it has not
/// gone, and the body's buffered bytes, framed. A response that streams as
/// it is made (an event stream, a long poll) flushes after each piece. A
/// body under a coding has its compressor end a block, so that the client
/// can decode all that was written, and go on with the window it has: each
/// flush costs a few bytes of coding, and one with nothing new to push
/// sends nothing. Flushed before its head went, a body of no declared length
/// is coded as any other of unknown length is, and one of a declared length,
/// or to an HTTP/1.0 client, goes as it is. So does one that the server has no
/// compressor for (`Compression.max_open`).
pub fn flush(r: *Response, io: Io) Error!void {
    r.carrier.adopt(io);
    switch (r.state.current()) {
        .open => {
            // Sent as they are: what has its length said, what ends with
            // the connection, and what has no body. A 304 keeps the tag and
            // `Vary` of its 200.
            const plain = r.http1_0 or r.declared != null or (bodiless(r.status) and r.status != .not_modified);
            if (plain) r.compressible = false;
            try r.sendHead(.chunked, null);
        },
        .streaming => {},
        .ended, .hijacked => return error.HeadSent,
    }
    r.interface.flush() catch return r.failure();
    if (r.encoder) |e| if (r.unflushed) {
        e.writer().flush() catch return r.fail();
        r.framed.flush() catch return r.fail();
        r.unflushed = false;
    };
    r.flushOut() catch return r.fail();
}

/// Add a field to the trailer, sent after the body at `end`. `InvalidHeader`
/// also for a field that is needed before the body, as `Content-Length`,
/// `Content-Type` and `Set-Cookie` are (`wire.fields.mayTrail`). `HeadSent` once
/// the head has gone out in a form that leaves no place for one: on HTTP/1.1
/// with a declared length, on either version with no body. A `HEAD`'s answer
/// carries none, nor does an HTTP/1.0 client's, whose protocol has none.
pub fn trailer(r: *Response, name: []const u8, value: []const u8) Error!void {
    if (r.state.current() == .ended or r.state.current() == .hijacked) return error.HeadSent;
    if (r.state.current() == .streaming and !r.head_only and !r.http1_0) {
        const open = if (r.carrier.asStream()) |st| !st.ended else r.framing == .chunked;
        if (!open) return error.HeadSent;
    }
    h1.checkHeader(.{ .name = name, .value = value }) catch return error.InvalidHeader;
    if (!fields.mayTrail(name)) return error.InvalidHeader;
    try r.appendField(&r.trailer_buffer, &r.trailer_len, name, value);
}

/// Finish the response: the head if it has not gone, what the body's
/// buffer holds, a chunked body's last chunk and trailer, and everything
/// pushed to the client.
pub fn end(r: *Response, io: Io) Error!void {
    r.carrier.adopt(io);
    switch (r.state.current()) {
        .ended => return,
        .hijacked => {
            // A taken-over stream ends with the handler, as a connection
            // taken over closes.
            if (r.carrier.asStream()) |st| if (!st.ended) {
                if (r.cut != null) return r.failure();
                // The handler is done: what is left to say keeps the
                // server's time again.
                st.unbound = false;
                r.tunnel.flush() catch return r.fail();
                st.writeData(io, "", true) catch |err| return r.failStream(err);
            };
            return;
        },
        .open => {
            const buffered = r.interface.buffered();
            r.interface.end = 0;
            // A head with no body after it (a `HEAD`'s, a 304's) says the
            // length declared without a body written: the one a `GET`
            // would have.
            const head_alone = buffered.len == 0 and (r.head_only or bodiless(r.status));
            if (r.declared) |n| if (n != buffered.len and !head_alone) {
                // Declared and short: the head promised more than came.
                try r.sendHead(.length, null);
                try r.bodyBytes(&.{buffered}, 1);
                return r.finishShort();
            };
            return r.sendWhole(buffered);
        },
        .streaming => {
            r.interface.flush() catch return r.fail();
        },
    }
    return r.endBody();
}

/// End a body written through its framing: what its encoder still holds, the
/// trailer, and the end.
fn endBody(r: *Response) Error!void {
    if (r.cut != null) return r.failure();
    if (r.encoder) |e| {
        e.finish() catch return r.fail();
        r.framed.flush() catch return r.fail();
    }
    // A head that went out alone, a `HEAD`'s or a 304's, owes none of the
    // length it says.
    const head_alone = (r.head_only or bodiless(r.status)) and r.remaining == r.declared;
    if (r.declared != null and r.remaining != 0 and !head_alone) return r.finishShort();
    return r.endFraming();
}

/// The end of a body whose bytes have all gone through its framing: the
/// trailer, and what says that it is whole.
fn endFraming(r: *Response) Error!void {
    if (r.carrier.asStream()) |st| {
        if (!st.ended) try r.endStream(st);
        r.advance(.finish);
        return;
    }
    // A `HEAD`'s answer has no body, so no end of one either.
    if (r.framing == .chunked and !r.head_only) {
        const w = r.out();
        w.writeAll("0\r\n") catch return r.fail();
        w.writeAll(r.trailer_buffer[0..r.trailer_len]) catch return r.fail();
        w.writeAll("\r\n") catch return r.fail();
    }
    r.advance(.finish);
    r.flushOut() catch return r.fail();
}

/// End a response on a stream: its trailers, or an empty DATA, with
/// END_STREAM.
fn endStream(r: *Response, st: *Stream) Error!void {
    if (r.trailer_len != 0) {
        var list: [max_fields]hpack.Field = undefined;
        const n = wire.message.appendLines(&list, 0, r.trailer_buffer[0..r.trailer_len]) catch return error.HeadTooLarge;
        wire.message.neverIndex(list[0..n], r.never_index);
        st.writeHeaders(st.io, list[0..n], true) catch |err| return r.failStream(err);
        return;
    }
    st.writeData(st.io, "", true) catch |err| return r.failStream(err);
}

/// The client counts on a longer body: the connection ends short instead,
/// so it sees a truncation, never a short success.
fn finishShort(r: *Response) Error {
    r.broken = true;
    r.advance(.finish);
    if (r.carrier.asStream()) |st| {
        st.reset(st.io, .failed);
        return error.BodyIncomplete;
    }
    // The connection closes next; what went out goes out cut, and a flush
    // that fails marks it broken.
    const socket = r.carrier.socket;
    socket.flush() catch socket.noteBroken();
    return error.BodyIncomplete;
}

/// Send `body` under `c`: whole, with its coded length, when that fits the
/// framed writer's buffer, and chunked from where it does not
/// (`drainFramed`), so what is coded is coded once. False, with nothing sent,
/// where the body goes as it is: coded it is no shorter, it would end an
/// HTTP/1.0 client's connection, or there is no encoder for it.
fn sendCoded(r: *Response, c: Encoder.Coding, body: []const u8) Error!bool {
    const io = r.carrier.ownIo();
    r.declared = body.len;
    if (!r.startEncoder(c, .large)) return false;
    const e = r.encoder.?;
    const written: Io.Writer.Error!void = if (e.writer().writeAll(body)) |_| e.finish() else |err| err;
    if (r.state.current() == .streaming) {
        written catch return r.fail();
        r.framed.flush() catch return r.fail();
        r.remaining = 0;
        try r.endFraming();
        return true;
    }
    // A head that failed on its way out is no body's to follow.
    if (r.broken) return r.failure();
    const coded = r.framed.buffered();
    const shorter = if (written) |_| coded.len < body.len else |_| false;
    r.dropEncoder(io);
    defer r.dropFramed(io);
    if (!shorter) return false;
    r.declared = coded.len;
    try r.sendHeadWith(.length, c, coded);
    r.remaining = 0;
    r.advance(.finish);
    if (r.carrier == .stream) return true;
    r.out().writeAll(coded) catch return r.fail();
    r.flushOut() catch return r.fail();
    return true;
}

/// A body known whole: its own length, or compressed and the length of
/// that, when compressing makes it smaller; one with a trailer goes as a
/// streamed body does, which leaves the trailer its place.
fn sendWhole(r: *Response, body: []const u8) Error!void {
    if (r.trailer_len != 0 and !r.head_only and !r.http1_0 and !bodiless(r.status)) {
        r.declared = body.len;
        try r.sendHead(.chunked, null);
        try r.bodyBytes(&.{body}, 1);
        return r.endBody();
    }
    if (r.coding(body.len)) |c| if (try r.sendCoded(c, body)) return;
    if (bodiless(r.status)) {
        if (body.len != 0) return error.BodyNotAllowed;
    } else if (!(r.head_only and body.len == 0 and r.declared != null)) r.declared = body.len;
    try r.sendHeadWith(.length, null, body);
    if (r.carrier.asStream()) |st| {
        // The head took the body along, and ended the stream.
        r.remaining = 0;
        if (!st.ended) try r.endStream(st);
        return r.advance(.finish);
    }
    try r.bodyBytes(&.{body}, 1);
    r.advance(.finish);
    r.flushOut() catch return r.fail();
}

/// A connection taken over by the handler, after a `101` or a `2xx` to a
/// `CONNECT`: the head goes out as set, and the handler speaks the new
/// protocol on the reader and writer until it returns, when the server
/// closes the connection. No server timeout bounds it: the protocol keeps
/// its own.
pub const Hijacked = struct {
    reader: *Io.Reader,
    writer: *Io.Writer,
    /// The connection, or the stream, taken over.
    carrier: Request.Carrier,
    /// Private: the response taken over, whose writes the stream's are.
    response: *const Response,

    /// Push what was written to the peer.
    pub fn flush(h: Hijacked) Io.Writer.Error!void {
        return switch (h.carrier) {
            .socket => |socket| socket.flush(),
            .stream => h.writer.flush(),
        };
    }

    /// Wait up to `timeout`, or with `.none` for as long as it takes, for
    /// the peer to send something; the wait ends nothing when nothing comes.
    pub fn awaitReadable(h: Hijacked, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
        return switch (h.carrier) {
            inline else => |on| on.awaitReadable(io, timeout),
        };
    }

    /// Private: the datagrams beside the stream, which `capsules` takes from
    /// here on; null where the connection has none.
    pub fn datagrams(h: Hijacked, io: Io) error{OutOfMemory}!?*Datagrams {
        const st = h.carrier.asStream() orelse return null;
        return st.datagrams(io);
    }

    /// End every read from here on at `until`, on the awake clock; null, as
    /// at first, ends none. A read that runs out fails, and the stream is
    /// read no more. For the reading task.
    pub fn readBy(h: Hijacked, until: ?Io.Timestamp) void {
        switch (h.carrier) {
            .socket => |socket| socket.until = until,
            .stream => |st| st.read_until = until,
        }
    }

    /// End every write from here on that waits `silence` with the peer taking
    /// nothing, or past `until` on the awake clock; with neither, as at
    /// first, none. A write that runs out fails, and nothing more goes. For
    /// the writing task.
    pub fn boundWrites(h: Hijacked, silence: ?Io.Duration, until: ?Io.Timestamp) void {
        const patience: span.Patience = .{ .silence = silence, .until = until };
        switch (h.carrier) {
            inline else => |on| on.write_patience = patience,
        }
    }

    /// Whether the write that just failed ran out of its time.
    pub fn timedOut(h: Hijacked) bool {
        return switch (h.carrier) {
            .socket => |socket| socket.failed() == .timed_out,
            .stream => if (h.response.cut) |err| err == error.TimedOut else false,
        };
    }

    /// Whether the read that just failed did for a cancelation: its task's, or
    /// the connection's. HTTP/1.1's connection is ended by the cancel of either
    /// way, and says so of both. For the reading task.
    pub fn readCanceled(h: Hijacked) bool {
        if (h.carrier.canceled()) return true;
        const st = h.carrier.asStream() orelse return false;
        const failed = st.read_failure orelse return false;
        return failed == error.Canceled;
    }

    /// `readCanceled`, of a write. For the writing task.
    pub fn writeCanceled(h: Hijacked) bool {
        return h.response.failure() == error.Canceled;
    }
};

/// Why a connection was not handed over.
pub const HijackError = Error || error{
    /// The request's body did not end within `Server.Options.drain`: nothing
    /// was sent, and the connection closes after this request.
    BodyUnread,
};

/// Send the head as it stands, with no body framing, and hand the
/// connection to the caller. On HTTP/1.1 the client speaks the new protocol
/// once it has sent its whole request, so what the handler left of the
/// request's body is read first and dropped, a client that waits for
/// `100 Continue` told to send it: a body that does not end within
/// `Server.Options.drain` fails this with `BodyUnread`, nothing sent. On
/// HTTP/2 and HTTP/3, after a 2xx to an extended `CONNECT` (RFC 8441, RFC
/// 9220), the stream is what is taken over: its data both ways, until either
/// end ends it.
pub fn hijack(r: *Response, io: Io) HijackError!Hijacked {
    r.carrier.adopt(io);
    if (r.state.current() != .open) return error.HeadSent;
    if (r.carrier.asStream()) |st| {
        if (@backingInt(r.status) / 100 != 2) return error.HeadSent;
        // The stream carries another protocol's bytes: never coded.
        r.compressible = false;
        try r.sendHead(.chunked, null);
        r.body_buffer = try r.carrier.context().buffers.acquire(io, .small);
        r.tunnel.buffer = r.body_buffer;
        // What the stream carries is read as a connection would be,
        // through a buffer of its own, beginning with what the body's
        // reader held, which has no more room than it.
        r.tunnel_in = try r.carrier.context().buffers.acquire(io, .record);
        const in = st.reader(io);
        const held = in.buffered();
        @memcpy(r.tunnel_in[0..held.len], held);
        in.buffer = r.tunnel_in;
        in.seek = 0;
        in.end = held.len;
        // It is no body any more, to be held to a body's limit and an
        // answer's time.
        st.allowance = null;
        st.unbound = true;
        st.answer_by = null;
        r.advance(.hijack);
        return .{ .reader = in, .writer = &r.tunnel, .carrier = r.carrier, .response = r };
    }
    if (r.request) |request| if (!try passBody(request)) return error.BodyUnread;
    try r.sendHead(.none, null);
    r.flushOut() catch return r.fail();
    r.advance(.hijack);
    const socket = r.carrier.socket;
    socket.hijacked = true;
    socket.answer_by = null;
    socket.enter(.hijack);
    return .{ .reader = socket.reader(), .writer = socket.writer(), .carrier = r.carrier, .response = r };
}

/// Read an HTTP/1.1 request's body to its end, asking for one its client
/// holds back (RFC 9110 §7.8: a 100 comes before the 101); whether it ended.
/// The connection is back at its answer after.
fn passBody(request: *Request) Io.Cancelable!bool {
    if (request.body.complete()) return true;
    const socket = request.carrier.socket;
    if (request.expects_continue and !request.continued) {
        request.continued = true;
        socket.sendContinue();
    }
    defer socket.startAnswer();
    return request.finishBody();
}

/// Whether the head has gone out.
pub fn headSent(r: *const Response) bool {
    return r.state.current() != .open;
}

/// Whether the connection can carry another exchange after this response.
pub fn keepsConnection(r: *const Response) bool {
    if (r.carrier == .stream) return r.state.current() == .ended and !r.broken;
    return r.state.current() == .ended and !r.closing and !r.broken and r.framing != .close;
}

/// Private: whether a body that ends with the connection was cut short:
/// nothing the client has read says so, so the connection's end must
/// (`Socket.resetOnClose`).
pub fn cutShort(r: *const Response) bool {
    return r.framing == .close and !r.head_only and (r.broken or r.state.current() == .streaming);
}

/// Private: give back the response's buffers and its encoder.
pub fn release(r: *Response, io: Io) void {
    const pool = &r.carrier.context().buffers;
    r.dropEncoder(io);
    r.dropFramed(io);
    for ([_]BufferPool.Buffer{ r.fields_buffer, r.body_buffer, r.trailer_buffer, r.tunnel_in }) |b| if (b.len != 0) pool.release(io, b);
    r.tunnel_in = &.{};
    r.fields_buffer = &.{};
    r.body_buffer = &.{};
    r.trailer_buffer = &.{};
}

/// Private: forget everything set, for an answer the server writes in its
/// place (a 500 after a handler failed before its head went out).
pub fn reset(r: *Response, io: Io) void {
    r.resetTo(io, .{});
}

/// Private: how far a response's fields had come (`mark`), and what the
/// server read in them.
pub const Mark = struct {
    fields_len: usize = 0,
    has_date: bool = false,
    has_content_encoding: bool = false,
    has_vary: bool = false,
    compressible: bool = false,
    kept_as_is: bool = false,
    never_index: []const []const u8 = &.{},
};

/// Private: where `resetTo` comes back to.
pub fn mark(r: *const Response) Mark {
    return .{
        .fields_len = r.fields_len,
        .has_date = r.has_date,
        .has_content_encoding = r.has_content_encoding,
        .has_vary = r.has_vary,
        .compressible = r.compressible,
        .kept_as_is = r.kept_as_is,
        .never_index = r.never_index,
    };
}

/// Private: forget everything set since `to` was marked, the status and the
/// body's beginning too: a handler's fields stay when one inside it fails.
pub fn resetTo(r: *Response, io: Io, to: Mark) void {
    aegis.assert.invariant(r.state.current() == .open, "r.state.current() == .open");
    // Fields are only ever added after those before them.
    const fields_buffer = r.fields_buffer;
    r.fields_buffer = &.{};
    r.release(io);
    const kept = r.*;
    r.* = .{
        .fields_buffer = fields_buffer,
        .fields_len = to.fields_len,
        .has_date = to.has_date,
        .has_content_encoding = to.has_content_encoding,
        .has_vary = to.has_vary,
        .compressible = to.compressible,
        .kept_as_is = to.kept_as_is,
        .never_index = to.never_index,
        .carrier = kept.carrier,
        .request = kept.request,
        .head_only = kept.head_only,
        .http1_0 = kept.http1_0,
        .accept_encoding = kept.accept_encoding,
        .closing = kept.closing,
    };
}

fn out(r: *Response) *Io.Writer {
    return r.carrier.socket.writer();
}

/// Push what was written: the socket's buffer on HTTP/1.1; a stream's
/// frames go as they are written.
fn flushOut(r: *Response) Io.Writer.Error!void {
    return switch (r.carrier) {
        .socket => |socket| socket.flush(),
        .stream => {},
    };
}

fn fail(r: *Response) Error {
    r.broken = true;
    return r.failure();
}

/// A stream's write failed.
fn failStream(r: *Response, err: Stream.WriteError) Error {
    r.noteStream(err);
    return r.failure();
}

/// A taken-over stream's write failed, for its writer.
fn tunnelFailed(r: *Response, err: Stream.WriteError) error{WriteFailed} {
    r.noteStream(err);
    return error.WriteFailed;
}

fn noteStream(r: *Response, err: Stream.WriteError) void {
    r.broken = true;
    if (r.cut == null) r.cut = err;
}

/// Why the last write failed, the body writer's included (it says
/// `error.WriteFailed` alone): `error.Canceled` when the writing task was
/// canceled, or the connection's task.
pub fn failure(r: *const Response) error{ WriteFailed, Canceled } {
    return if (r.writeCanceled() or r.carrier.canceled()) error.Canceled else error.WriteFailed;
}

fn writeCanceled(r: *const Response) bool {
    const err = r.cut orelse return false;
    return err == error.Canceled;
}

/// Whether the status carries a body at all.
fn bodiless(status: Status) bool {
    const code = @backingInt(status);
    return code / 100 == 1 or code == 204 or code == 304;
}

/// The coding to send the body under, for a body `length` long when that
/// is known; none where there is no body to send.
fn coding(r: *const Response, length: ?u64) ?Encoder.Coding {
    return if (r.head_only or bodiless(r.status)) null else r.codingOf(length);
}

/// The coding of the body this head speaks of and does not send: the one a
/// `GET` is answered with where this is a `HEAD`, or the 200's a 304 stands
/// for. A length nobody told is taken for one worth compressing.
fn unsentCoding(r: *const Response) ?Encoder.Coding {
    if (r.status == .not_modified) return r.codingOf(r.stood_for orelse r.declared);
    return if (r.head_only and !bodiless(r.status)) r.codingOf(r.declared) else null;
}

/// Whether what the handler set lets a body go under a coding: its type is
/// covered, nothing else coded it, and it is not to stay as it is
/// (`no-transform`, which whoever passes a response on has to heed: RFC 9110
/// §7.7). The answer then varies by what the client accepts.
fn mayCode(r: *const Response) bool {
    return r.compressible and !r.has_content_encoding and !r.kept_as_is;
}

/// The coding a body `length` long goes under: none unless compression is
/// on, the body may go under one and is long enough, and the client accepts
/// one offered.
fn codingOf(r: *const Response, length: ?u64) ?Encoder.Coding {
    const c = r.carrier.context().options.compression orelse return null;
    if (!r.mayCode() or r.status == .partial_content) return null;
    if (length) |n| if (aegis.units.Bytes(u64).fromRaw(n).compare(c.min_size.convert(u64)) == .lt) return null;
    var offered: [std.enums.values(Encoder.Coding).len]wire.coding.ContentCoding = undefined;
    const codings = c.codecs.offered;
    for (codings, 0..) |each, i| offered[i] = each.content();
    const chosen = wire.coding.negotiate(r.accept_encoding, offered[0..codings.len]) orelse return null;
    for (codings) |each| if (each.content() == chosen) return each;
    return null;
}

/// How the body goes, for the framing the caller has: none for a status
/// that has none or a head alone, its length where it is known and neither
/// a coding streams it nor, on HTTP/1.1, a trailer follows it, else HTTP/2's
/// frames, HTTP/1.0's close or chunks.
fn framingFor(r: *const Response, want: Framing, streamed: ?Encoder.Coding) Framing {
    if (bodiless(r.status) or want == .none) return .none;
    if (want == .length) return .length;
    const trailed = r.trailer_len != 0 and r.carrier == .socket and !r.http1_0;
    if (r.declared != null and streamed == null and !trailed) return .length;
    if (r.carrier == .stream) return .frames;
    return if (r.http1_0) .close else .chunked;
}

/// The length the head says: the body's where it is framed by it, or what a
/// 304 names of its 200. None for a body that is not sent and would go under a
/// coding, `unsent`.
fn saidLength(r: *const Response, want: Framing, unsent: ?Encoder.Coding) ?u64 {
    const says = r.framing == .length or (r.status == .not_modified and want != .none);
    return if (says and unsent == null) r.declared else null;
}

/// Write the head. `want` is the framing the caller has: `length` when the
/// length is known (`declared`), `chunked` while streaming, `none` for a
/// head alone. `coded` is the coding a whole body was put under.
fn sendHead(r: *Response, want: Framing, coded: ?Encoder.Coding) Error!void {
    return r.sendHeadWith(want, coded, "");
}

/// `sendHead`, on a stream with `whole` after it in the same write: a body
/// known whole, which ends the stream. HTTP/1.1's is the caller's to write.
fn sendHeadWith(r: *Response, want: Framing, coded: ?Encoder.Coding, whole: []const u8) Error!void {
    aegis.assert.invariant(r.state.current() == .open, "r.state.current() == .open");
    // A body streamed under a coding is chunked, whatever its length. Its
    // encoder is had before the head names the coding.
    const was_coding = r.encoder != null;
    const streamed = if (want == .chunked) r.startCoding() else null;
    // With nothing sent the caller may change the head and ask again.
    errdefer if (!was_coding and r.state.current() == .open) {
        const io = r.carrier.ownIo();
        r.dropEncoder(io);
        r.dropFramed(io);
    };
    const unsent = r.unsentCoding();
    r.framing = r.framingFor(want, streamed orelse unsent);
    const under = coded orelse streamed orelse unsent;
    if (under != null) try r.weakenTag();
    // A 304 has its 200's tag and `Vary`, and says no more of it.
    const named = if (r.status == .not_modified) null else under;
    const length = r.saidLength(want, unsent);
    if (r.carrier.asStream()) |st| return r.sendStreamHead(st, named, length, whole);
    const code = @backingInt(r.status);
    if (r.framing == .close) r.closing = true;
    const socket = r.carrier.socket;
    if (socket.context.isStopping()) r.closing = true;
    const w = r.out();
    h1.writeStatusLine(w, r.status) catch return r.fail();
    if (!r.has_date) socket.writeDate() catch return r.fail();
    if (length) |n| w.print("Content-Length: {d}\r\n", .{n}) catch return r.fail();
    if (r.framing == .chunked) w.writeAll("Transfer-Encoding: chunked\r\n") catch return r.fail();
    if (r.declared) |n| r.remaining = n;
    if (named) |c| w.print("Content-Encoding: {s}\r\n", .{c.name()}) catch return r.fail();
    if (r.mayCode() and !r.has_vary) w.writeAll("Vary: Accept-Encoding\r\n") catch return r.fail();
    // An HTTP/1.0 client that asked for its connection to be kept reads to
    // the end unless it is told that it was (RFC 9112 §C.2.2).
    if (r.closing and code != 101) {
        w.writeAll("Connection: close\r\n") catch return r.fail();
    } else if (r.http1_0) w.writeAll("Connection: keep-alive\r\n") catch return r.fail();
    w.writeAll(r.fields_buffer[0..r.fields_len]) catch return r.fail();
    w.writeAll("\r\n") catch return r.fail();
    socket.responded = true;
    r.advance(.head);
}

/// Make a strong `ETag` weak: it names other bytes than a coded body's
/// (RFC 9110 §8.8.3), so a range asked for with it is not to be joined to
/// them.
fn weakenTag(r: *Response) Error!void {
    const name = "etag: ";
    var at: usize = 0;
    while (at < r.fields_len) {
        const line = r.fields_buffer[at..r.fields_len];
        if (std.ascii.startsWithIgnoreCase(line, name ++ "\"")) {
            const value = at + name.len;
            const weak = "W/";
            try r.reserve(&r.fields_buffer, r.fields_len, weak.len);
            const b = r.fields_buffer;
            @memmove(b[value + weak.len .. r.fields_len + weak.len], b[value..r.fields_len]);
            @memcpy(b[value..][0..weak.len], weak);
            r.fields_len += weak.len;
        }
        // Each line is whole, and no value holds its end.
        at = std.mem.findScalarPos(u8, r.fields_buffer[0..r.fields_len], at, '\n').? + 1;
    }
}

/// The head on a stream: the status and the fields with lower-case
/// names, those of a connection's own left out; the stream ends with them
/// when neither a body nor a trailer follows. `named` is the coding the head
/// says, `length` the length it says.
fn sendStreamHead(r: *Response, st: *Stream, named: ?Encoder.Coding, length: ?u64, whole: []const u8) Error!void {
    const code = @backingInt(r.status);
    var list: [max_fields]hpack.Field = undefined;
    var n: usize = 0;
    var status_buf: [4]u8 = undefined;
    list[n] = .{ .name = ":status", .value = status_buf[0..std.fmt.printInt(&status_buf, code, 10, .lower, .{})] };
    n += 1;
    var date_buf: [span.http_date_len]u8 = undefined;
    if (!r.has_date) if (span.httpDateOf(span.calendar(st.io), &date_buf)) |date| {
        list[n] = .{ .name = "date", .value = date };
        n += 1;
    };
    var length_buf: [20]u8 = undefined;
    if (length) |l| {
        list[n] = .{ .name = "content-length", .value = length_buf[0..std.fmt.printInt(&length_buf, l, 10, .lower, .{})] };
        n += 1;
    }
    if (r.declared) |d| r.remaining = d;
    if (named) |c| {
        list[n] = .{ .name = "content-encoding", .value = c.name() };
        n += 1;
    }
    if (r.mayCode() and !r.has_vary) {
        list[n] = .{ .name = "vary", .value = "accept-encoding" };
        n += 1;
    }
    n = wire.message.appendLines(&list, n, r.fields_buffer[0..r.fields_len]) catch return error.HeadTooLarge;
    wire.message.neverIndex(list[0..n], r.never_index);
    const end_stream = r.framing == .none or r.head_only or (r.framing == .length and r.declared.? == 0 and r.trailer_len == 0);
    const written = st.respond(st.io, list[0..n], end_stream, whole);
    // The head may have gone where the body after it failed.
    if (st.responded) r.advance(.head);
    written catch |err| return r.failStream(err);
}

/// The most fields a head on a stream carries.
const max_fields = 128;

/// The coding the body is streamed under from here, its encoder started: none
/// where it goes as it is.
fn startCoding(r: *Response) ?Encoder.Coding {
    const c = r.coding(r.declared) orelse return null;
    return if (r.startEncoder(c, .small)) c else null;
}

/// Start the encoder of a body, its output framed through a buffer of
/// `class`. A body given whole has its own at work when its head goes out.
/// False, with nothing taken, where the server has as many at work as it may or
/// no memory for one more: coding is optional, and the body goes as it is.
fn startEncoder(r: *Response, c: Encoder.Coding, class: BufferPool.Class) bool {
    if (r.encoder != null) return true;
    const io = r.carrier.ownIo();
    const context = r.carrier.context();
    r.framed_buffer = context.buffers.acquire(io, class) catch return false;
    r.framed.buffer = r.framed_buffer;
    r.encoder = context.encoders.?.acquire(io, c, &r.framed) catch {
        r.dropFramed(io);
        return false;
    };
    return true;
}

fn dropEncoder(r: *Response, io: Io) void {
    if (r.encoder) |e| r.carrier.context().encoders.?.release(io, e);
    r.encoder = null;
}

/// Give back the framed writer's buffer, and what is in it.
fn dropFramed(r: *Response, io: Io) void {
    if (r.framed_buffer.len != 0) r.carrier.context().buffers.release(io, r.framed_buffer);
    r.framed_buffer = &.{};
    r.framed.buffer = &.{};
    r.framed.end = 0;
}

/// Write body bytes as written by the handler: held to a declared length,
/// counted and not sent for a `HEAD`, encoded when the body has a coding.
fn bodyBytes(r: *Response, data: []const []const u8, splat: usize) Error!void {
    var total: u64 = 0;
    for (data[0 .. data.len - 1]) |d| total += d.len;
    total += @as(u64, data[data.len - 1].len) * splat;
    if (total == 0) return;
    if (r.framing == .none) return error.BodyNotAllowed;
    if (r.declared != null) {
        if (total > r.remaining) {
            r.broken = true;
            return error.BodyNotAllowed;
        }
        r.remaining -= total;
    }
    if (r.head_only) return;
    if (r.encoder) |e| {
        r.unflushed = true;
        const w = e.writer();
        for (data[0 .. data.len - 1]) |d| w.writeAll(d) catch return r.fail();
        w.splatBytesAll(data[data.len - 1], splat) catch return r.fail();
        return;
    }
    return r.frame(data, splat, total);
}

/// Bytes onto the connection as the framing says.
fn frame(r: *Response, data: []const []const u8, splat: usize, total: u64) Error!void {
    if (r.carrier.asStream()) |st| {
        if (r.cut != null) return r.failure();
        var room: [1024]u8 = undefined;
        var pieces: Outbox.Pieces = .init(data, splat, &room);
        while (pieces.next()) |piece| st.writeData(st.io, piece, false) catch |err| return r.failStream(err);
        return;
    }
    const w = r.out();
    if (r.framing == .chunked) w.print("{x}\r\n", .{total}) catch return r.fail();
    for (data[0 .. data.len - 1]) |d| w.writeAll(d) catch return r.fail();
    w.splatBytesAll(data[data.len - 1], splat) catch return r.fail();
    if (r.framing == .chunked) w.writeAll("\r\n") catch return r.fail();
}

fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const r: *Response = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a Response's interface
    switch (r.state.current()) {
        .open => r.sendHead(.chunked, null) catch return error.WriteFailed,
        .streaming => {},
        .ended, .hijacked => return error.WriteFailed,
    }
    const buffered = w.buffered();
    r.bodyBytes(&.{buffered}, 1) catch return error.WriteFailed;
    var n: usize = buffered.len;
    for (data[0 .. data.len - 1]) |d| n += d.len;
    n += data[data.len - 1].len * splat;
    r.bodyBytes(data, splat) catch return error.WriteFailed;
    return w.consume(n);
}

/// A taken-over stream's bytes, as DATA.
fn drainTunnel(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const r: *Response = @alignCast(@fieldParentPtr("tunnel", w)); // safe: this vtable is installed only on a Response's `tunnel`
    const st = r.carrier.stream;
    const io = st.io;
    if (r.cut != null) return error.WriteFailed;
    st.writeData(io, w.buffered(), false) catch |err| return r.tunnelFailed(err);
    w.end = 0;
    var pieces: Outbox.Pieces = .init(data, splat, w.buffer);
    while (pieces.next()) |piece| st.writeData(io, piece, false) catch |err| return r.tunnelFailed(err);
    return Io.Writer.countSplat(data, splat);
}

/// The head of a body given whole, `coded` bytes of whose coded form do not
/// fit the buffer: it goes on as a streamed one does. Refused, with nothing
/// sent, where the body is to go as it is.
fn spill(r: *Response, coded: usize) Io.Writer.Error!void {
    if (r.http1_0 or coded >= r.declared.?) return error.WriteFailed;
    r.sendHead(.chunked, null) catch return error.WriteFailed;
}

/// What the encoder writes, framed onto the connection.
fn drainFramed(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const r: *Response = @alignCast(@fieldParentPtr("framed", w)); // safe: this vtable is installed only on a Response's `framed`
    const buffered = w.buffered();
    var n: usize = 0;
    for (data[0 .. data.len - 1]) |d| n += d.len;
    n += data[data.len - 1].len * splat;
    if (r.state.current() == .open) try r.spill(buffered.len + n);
    if (buffered.len != 0) r.frame(&.{buffered}, 1, buffered.len) catch return error.WriteFailed;
    if (n != 0) r.frame(data, splat, n) catch return error.WriteFailed;
    return w.consume(buffered.len + n);
}
