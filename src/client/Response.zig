//! A response: its head, and its body, read through `reader`.
//!
//! The head is copied out of the connection's buffer into one borrowed from
//! the client's pool, with the head's fields beside it and the body
//! reader's buffer after them, so a response costs no allocation once the
//! client is warm. `deinit` gives everything back, and the connection to
//! the pool when the body was read to its end, reading what is left of it
//! first when that is little.
//!
//! A response must not move once `reader` has been called: the reader
//! points into it.

const std = @import("std");
const aegis = @import("aegis");
const place = @import("../place.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const fields = wire.fields;
const Version = wire.Version;
const BufferPool = @import("../transport/BufferPool.zig");
const Connection = @import("../transport/Connection.zig");
const Stream = @import("../transport/Stream.zig");
const Context = @import("../transport/Context.zig");
const Observer = @import("../transport/Observer.zig");
const Pool = @import("../pool/Pool.zig");
const Body = @import("../transport/Body.zig");
const collecting = @import("../transport/collect.zig");
const span = @import("../span.zig");
const TlsInfo = @import("../tls.zig").Info;
const Decoder = @import("../coding/Decoder.zig");
const Upgraded = @import("Upgraded.zig");
const Cache = @import("Cache.zig");
const receiving = @import("receiving.zig");

const Response = @This();

status: std.http.Status,
version: Version,
/// The reason phrase, as the server wrote it.
reason: []const u8,
headers: fields.Headers,
/// The URL the response came from: the request's, or where its redirects
/// led, or by `https` where `Client.Options.hsts` had it so. Valid until
/// `deinit`; the request's own text when neither changed it.
url: []const u8 = "",
/// The address it came from, the server's or its proxy's: null for one from
/// the cache, or over a Unix socket or a named pipe.
peer: ?Io.net.IpAddress = null,
/// What TLS agreed with the server: null without it, and for one from the
/// cache. Its text is valid until `deinit`.
tls: ?TlsInfo = null,

/// Private: what the response came over, and holds: null for one from the
/// cache, or once `upgrade` gave it.
ctx: *Context,
pool: *Pool,
carrier: ?Upgraded.Carrier = null,
/// Private: the head, its fields and the body reader's buffer.
head_buffer: BufferPool.Buffer,
body_buffer: []u8,
/// Private: the final URL's bytes, when a redirect was followed.
url_buffer: BufferPool.Buffer = &.{},
/// Private: the trailer's fields, once parsed.
trailer_fields: ?fields.Headers = null,
keep_alive: bool,
/// Private: the response to a `CONNECT`.
tunnel: bool = false,
body: Body,
/// Private: the body's codings undone, when the client decodes them; its
/// state lives in the buffers it holds, so the response stays small to
/// pass around.
decoder: ?Decoder = null,
/// Private: the decoded body's reader, once started.
decoded: ?*Io.Reader = null,
started: bool = false,
/// Where the response came from, when the client has a cache: `none`
/// when it has none.
cache: CacheStatus = .none,
/// Private: the stored variant a response from the cache reads, held
/// until `deinit`.
stored: ?Stored = null,
/// Private: the store a response from the network is written to as it is
/// read, kept only when its body ends whole.
tee: ?Tee = null,

/// Where a response came from (RFC 9211's `Cache-Status`, in short).
pub const CacheStatus = enum {
    /// The client has no cache, or the request was not one it keeps.
    none,
    /// The network's, the cache having nothing usable.
    miss,
    /// The cache's, fresh.
    hit,
    /// The cache's, stale, as the request's `max-stale` or the response's
    /// `stale-if-error` allows.
    stale,
    /// The cache's, after the origin said it was still good (304).
    revalidated,
    /// Made by the cache: a 504 for `only-if-cached` with nothing stored
    /// (RFC 9111 §5.2.1.7).
    synthesized,
};

/// A stored variant being read.
pub const Stored = struct {
    cache: *Cache,
    entry: Cache.Entry,
    bytes: Io.Reader = undefined,
    file: Io.File.Reader = undefined,
};

/// A response from the network on its way into the store: the body's
/// bytes as they came (still content-coded), handed to the store as the
/// reader passes them on.
pub const Tee = struct {
    cache: *Cache,
    writing: Cache.Writing,
    /// Told of a store that fails at `deinit`, as of every other.
    observer: ?*Observer,
    source: *Io.Reader = undefined,
    io: Io = undefined,
    /// The body's bytes so far.
    size: u64 = 0,
    /// The body passed the cache's `max_entry`, or the store took no more or
    /// failed: the write was aborted there.
    dropped: bool = false,
    interface: Io.Reader = .{ .vtable = &.{ .stream = teeStream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn keep(t: *Tee, bytes: []const u8) void {
        t.size += bytes.len;
        if (aegis.units.Bytes(u64).fromRaw(t.size).compare(t.cache.options.max_entry) == .gt) return t.drop(t.io);
        const took = t.cache.store.append(t.io, t.writing, bytes) catch |err| {
            t.drop(t.io);
            // The body's next read tells it.
            if (err == error.Canceled) t.io.recancel();
            return;
        };
        if (!took) t.drop(t.io);
    }

    /// End the write with nothing kept, unless it ended so already.
    fn drop(t: *Tee, io: Io) void {
        if (t.dropped) return;
        t.dropped = true;
        t.cache.store.abort(io, t.writing);
    }
};

fn teeStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const t: *Tee = @fieldParentPtr("interface", r);
    const dest = limit.slice(try w.writableSliceGreedy(1));
    // One read, passed on as it comes: filling `dest` would wait for what a
    // body that streams has not sent yet.
    var into = [_][]u8{dest};
    const n = try t.source.readVec(&into);
    if (!t.dropped) t.keep(dest[0..n]);
    w.advance(n);
    return n;
}

/// Errors from reading the body, by name.
pub const ReadError = error{
    ConnectionFailed,
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// the read did not run.
    ConcurrencyUnavailable,
    TlsFailed,
    ClientCertificateRejected,
    Canceled,
    /// Chunk framing that does not parse.
    HttpProtocolError,
    /// A coded body that does not decode: not a stream of its coding, a
    /// checksum that is not the data's, a zstd or Brotli window past the client's
    /// cap, or a stream cut short. `decodingFailure` says which.
    BadContentEncoding,
    /// The connection ended before the body did.
    BodyIncomplete,
    /// No memory for a frame of the HTTP/2 connection the body comes on, which
    /// ended with it.
    OutOfMemory,
};

/// Errors from `collect`.
pub const CollectError = error{
    ConnectionFailed,
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// the read did not run.
    ConcurrencyUnavailable,
    TlsFailed,
    ClientCertificateRejected,
    Canceled,
    HttpProtocolError,
    BadContentEncoding,
    BodyIncomplete,
    OutOfMemory,
    /// The body is longer than the limit given.
    StreamTooLong,
};

/// The body, decoded per `Content-Encoding` and any coding before
/// `chunked` when the client offered its codings (`Options.decompress`, and
/// the request named no `Accept-Encoding` of its own) and every one is
/// gzip, deflate, zstd or Brotli, their checksums verified; a body under any other coding is
/// handed over as it came, for the caller to decode. Reads keep the client's timeouts. `io`
/// is the one the reads run on until the response is released.
pub fn reader(r: *Response, io: Io) *Io.Reader {
    return r.open(io, null);
}

/// `reader`, buffered through `buffer` in place of the room the response's
/// head leaves, which is at least 1 KiB: for a caller that peeks or takes
/// more of the body at once, as a protocol of long framed lines does. A
/// body the client decodes is buffered in its decoder's window, 32 KiB or
/// more, and leaves `buffer` unused. It takes effect when called in place of the
/// first `reader`, and `buffer` must outlive the reads; `deinit` leaves it
/// alone.
pub fn readerBuffered(r: *Response, io: Io, buffer: []u8) *Io.Reader {
    return r.open(io, buffer);
}

fn open(r: *Response, io: Io, buffer: ?[]u8) *Io.Reader {
    if (r.carrier) |on| switch (on) {
        .conn => |c| c.adopt(io),
        .stream => |s| s.stream.read_io = io,
    };
    r.body.trailer_io = io;
    if (r.tee) |*t| t.io = io;
    if (!r.started) {
        r.started = true;
        r.body.in = if (r.carrier) |on| switch (on) {
            .conn => |c| c.reader(),
            .stream => |s| s.stream.reader(io),
        } else if (r.stored) |*st| storedReader(st, io) else Io.Reader.ending;
        if (r.carrier) |on| if (on == .conn) {
            r.body.tls = on.conn.topSession();
        };
        r.body.trailer_pool = &r.ctx.buffers;
        // A body on its way into the store reads through the tee, which
        // then holds the reader's buffer.
        const source: *Io.Reader = if (r.tee) |*t| tee: {
            t.source = &r.body.interface;
            t.interface.buffer = r.body.interface.buffer;
            r.body.interface.buffer = &.{};
            break :tee &t.interface;
        } else &r.body.interface;
        if (r.decoder) |*d| {
            r.decoded = d.start(source, &r.ctx.windows);
        } else if (buffer) |b| {
            source.buffer = b;
        }
        if (r.decoder == null) return source;
    }
    return r.decoded orelse if (r.tee) |*t| &t.interface else &r.body.interface;
}

/// Private: whether the next read of the body has something to give, bytes or
/// the end, without waiting for the server. False where it cannot be told, as
/// of a body the client decodes. `reader` was called.
pub fn ready(r: *Response, io: Io) bool {
    if (r.decoder != null) return false;
    if (r.stored != null) return true;
    if (r.tee) |*t| if (t.interface.bufferedLen() != 0) return true;
    if (r.body.ready()) return true;
    return switch (r.carrier orelse return false) {
        .conn => false,
        .stream => |s| s.stream.waits(io),
    };
}

fn storedReader(st: *Stored, io: Io) *Io.Reader {
    switch (st.entry.body) {
        .bytes => |bytes| {
            st.bytes = .fixed(bytes);
            return &st.bytes;
        },
        .file => |f| {
            // The body's length frames the read; a seek the file refuses
            // ends it at once, short, which the framing reports.
            st.file = f.file.get().reader(io, &.{});
            st.file.seekTo(f.offset) catch return Io.Reader.ending;
            return &st.file.interface;
        },
    }
}

/// Why a coded body did not decode, after a read failed with
/// `BadContentEncoding`.
pub fn decodingFailure(r: *const Response) ?Decoder.Error {
    const d = &(r.decoder orelse return null);
    return d.failure(&r.ctx.windows);
}

/// After the body's end: the fields of a chunked body's trailer section,
/// or null when it had none or the body is not read to its end.
pub fn trailers(r: *Response) ?fields.Headers {
    if (r.trailer_fields) |t| return t;
    if (r.carrier) |on| if (on == .stream) {
        if (!r.body.complete()) return null;
        r.trailer_fields = .init(on.stream.stream.trailers orelse return null);
        return r.trailer_fields;
    };
    const bytes = r.body.trailerBytes() orelse return null;
    // `bytes` starts the pool buffer, which is aligned past a Field's need.
    const end = std.mem.alignForward(usize, bytes.len, @alignOf(fields.Field));
    const parsed = h1.parseTrailer(bytes, place.many(fields.Field, r.body.trailer, end, Body.trailer_fields)) catch return null;
    r.trailer_fields = parsed;
    return parsed;
}

/// Errors from `upgrade`.
pub const UpgradeError = error{
    /// Not a 101, nor a 2xx to `CONNECT`, or the body was read.
    NotUpgraded,
    /// No buffer for a stream's writes.
    OutOfMemory,
};

/// After a `101 Switching Protocols`, or a 2xx to a `CONNECT` the caller
/// sent: the connection, or after an extended `CONNECT` over HTTP/2 its
/// stream, for the caller to speak its new protocol on. The
/// response is spent: only `deinit` is owed, which then releases its
/// buffers alone.
pub fn upgrade(r: *Response, io: Io) UpgradeError!Upgraded {
    const code = @backingInt(r.status);
    if (r.started) return error.NotUpgraded;
    const carrier = r.carrier orelse return error.NotUpgraded;
    if (carrier == .stream) {
        const st = carrier.stream.stream;
        // An extended `CONNECT`'s stream: its data both ways from here.
        if (!(r.tunnel and code / 100 == 2)) return error.NotUpgraded;
        const out = try r.ctx.buffers.acquire(io, .small);
        errdefer r.ctx.buffers.release(io, out);
        // What the stream carries is read as a connection would be,
        // through a buffer of its own.
        const in = try r.ctx.buffers.acquire(io, .record);
        st.read_deadline = null;
        st.write_patience = .{};
        st.interface.buffer = in;
        r.carrier = null;
        var u: Upgraded = .{ .ctx = r.ctx, .pool = r.pool, .carrier = carrier, .tunnel_buffer = out, .tunnel_in = in };
        u.tunnel.buffer = out;
        return u;
    }
    const conn = carrier.conn;
    if (code != 101 and !(r.tunnel and code / 100 == 2)) return error.NotUpgraded;
    conn.io = io;
    conn.deadline = null;
    conn.diagnostics = null;
    r.carrier = null;
    return .{ .ctx = r.ctx, .pool = r.pool, .carrier = carrier };
}

/// The whole body, at most `limit` bytes, in `gpa`: one allocation where the
/// head declared its length and nothing coded it, 1 MiB of it before the body
/// has come.
pub fn collect(r: *Response, gpa: Allocator, io: Io, limit: Io.Limit) CollectError![]u8 {
    const said = if (r.started or r.decoder != null) null else r.unread();
    return collecting.collect(r.reader(io), gpa, limit, said) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.StreamTooLong => error.StreamTooLong,
        error.ReadFailed => r.failure(),
    };
}

/// The length of a body none of which was read; null where the head did not
/// say.
fn unread(r: *const Response) ?u64 {
    if (r.carrier) |on| if (on == .stream) return on.stream.stream.content_length;
    return switch (r.body.framing) {
        .length => |n| n,
        .none, .chunked, .until_close => null,
    };
}

/// The body's reader as an end that says why a read failed (`failure`), for a reader that takes
/// ends (`wire.sse.Reader`).
pub fn readEnd(r: *Response, io: Io) aegis.io.ReadEnd {
    return .init(r.reader(io), r, bodyCause);
}

fn bodyCause(context: *const anyopaque) ?anyerror {
    const r: *const Response = @ptrCast(@alignCast(context));
    if (r.body.state.current() != .read_failed) return null;
    return r.failure();
}

/// Why the last read of the body failed.
pub fn failure(r: *const Response) ReadError {
    return switch (r.body.state.current()) {
        .incomplete => error.BodyIncomplete,
        .malformed => error.HttpProtocolError,
        .too_large => unreachable, // unreachable: the client caps no body
        .read_failed => switch (r.carrier orelse return error.ConnectionFailed) {
            .conn => |c| c.readError(),
            .stream => |s| streamError(s.stream),
        },
        // The body read fine: the decoder refused it.
        .reading, .done => error.BadContentEncoding,
    };
}

fn streamError(st: *const Stream) ReadError {
    return switch (st.read_failure orelse return error.ConnectionFailed) {
        error.TimedOut => error.TimedOut,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.Canceled => error.Canceled,
        error.TlsFailed => error.TlsFailed,
        error.ClientCertificateRejected => error.ClientCertificateRejected,
        error.OutOfMemory => error.OutOfMemory,
        error.ConnectionFailed, error.Refused => error.ConnectionFailed,
    };
}

/// Release the response. Its connection is kept for the next exchange when
/// the body was read to its end, or what was left of it ended within the
/// pool's `drain` (its bytes, by its time), and nothing said to close it.
///
/// A server may answer before all of the request has arrived, and what is still
/// on its way then goes as its version has it, however little of the answer was
/// read. Over HTTP/3 it arrives whole: the server is told that the rest of the
/// answer is wanted no more, and that alone. Over HTTP/2 a stream ends both ways
/// at once, so where the answer's end has not come, the server may drop what it
/// has not read of the request. Over HTTP/1.1 it arrives where the connection is
/// kept; one that is closed with more of the answer to come may take it along.
pub fn deinit(r: *Response, io: Io) void {
    if (r.tee) |*t| {
        if (!t.dropped) r.readFramingEnd(io, t);
        // Kept only when the body ended whole, every byte of it through the
        // tee, and the store took all of it; before a drain reads the rest
        // past it.
        if (t.dropped) {
            // Aborted where it was dropped.
        } else if (r.body.state.current() == .done) {
            // A store that fails costs the cache, never the response: the
            // observer hears of it. A cancel met in it stays asked for.
            t.cache.store.commit(io, t.writing) catch |err| {
                if (err == error.Canceled) io.recancel() else if (t.observer) |o| o.emit(.{ .cache_failed = .{ .error_name = @errorName(err) } });
            };
        } else t.drop(io);
    }
    // The drain below reads through the response's own buffer, whichever
    // the caller read through or the tee held, and what was left in that one
    // is dropped with the rest.
    if (r.started) {
        r.body.interface.buffer = r.body_buffer;
        r.body.interface.seek = 0;
        r.body.interface.end = 0;
    }
    if (r.carrier) |on| switch (on) {
        .conn => |c| {
            c.io = io;
            if (r.keep_alive and !r.body.complete() and c.reusable()) r.drain(io, c);
            const reusable = r.keep_alive and r.body.complete() and c.reusable() and c.reader().bufferedLen() == 0;
            receiving.release(io, r.ctx, r.pool, c, reusable);
        },
        .stream => |s| {
            s.stream.finish(io);
            receiving.releaseShared(io, r.ctx, r.pool, s.shared);
        },
    };
    if (r.decoder) |*d| d.deinit(io, r.ctx.gpa, &r.ctx.buffers, &r.ctx.windows);
    if (r.stored) |*st| st.cache.store.release(io, &st.entry);
    if (r.body.trailer.len != 0) r.ctx.buffers.release(io, r.body.trailer);
    if (r.url_buffer.len != 0) r.ctx.buffers.release(io, r.url_buffer);
    r.ctx.buffers.release(io, r.head_buffer);
    r.* = undefined;
}

/// Private: read a body no one will read, on its way into the store, to its
/// end within the pool's `drain`, so that the store keeps it: a redirect's
/// that the client follows. Called in place of `reader`, before `deinit`.
pub fn readForStore(r: *Response, io: Io) void {
    const t = if (r.tee) |*tee| tee else return;
    if (r.body.state.current() != .reading) return;
    const budget = r.pool.options.drain;
    var left: usize = budget.bytes.raw();
    // As in `drain`: a known length past the budget is not worth reading.
    if (r.body.framing == .length and r.body.remaining > left) return;
    // It is stored as it came.
    if (r.decoder) |*d| d.deinit(io, r.ctx.gpa, &r.ctx.buffers, &r.ctx.windows);
    r.decoder = null;
    r.readUntil(span.after(Io.Clock.awake.now(io), budget.time));
    const in = r.reader(io);
    const before = r.canceled();
    while (left != 0 and !t.dropped) {
        const more = if (in.fillMore()) |_| true else |err| switch (err) {
            // A failure leaves the body unended, and `deinit` drops what was
            // stored; a cancel is asked for again below.
            error.EndOfStream, error.ReadFailed => false,
        };
        if (!more) break;
        left -|= in.bufferedLen();
        in.tossBuffered();
    }
    if (!before and r.canceled()) io.recancel();
}

/// Private: keep the response out of the store, however its body ends: one
/// the run asks again in place of. Called before `deinit`.
pub fn leaveUnstored(r: *Response, io: Io) void {
    if (r.tee) |*t| t.drop(io);
}

/// End every read of the body from here on at `until`, where the exchange's
/// own deadline does not come first.
fn readUntil(r: *Response, until: Io.Timestamp) void {
    switch (r.carrier orelse return) {
        .conn => |c| c.drainBy(until),
        .stream => |s| if (s.stream.read_deadline == null or span.before(until, s.stream.read_deadline.?)) {
            s.stream.read_deadline = until;
        },
    }
}

/// A coding may end before the framing that carries it does, and its
/// decoder then reads no further: read on through the tee to the body's
/// end, within the drain's time, once the decoder is at its own.
fn readFramingEnd(r: *Response, io: Io, t: *Tee) void {
    const decoded = r.decoded orelse return;
    if (r.body.state.current() != .reading) return;
    // A known length ends with its last byte: there is more of this one.
    if (r.body.framing == .length) return;
    r.readUntil(span.after(Io.Clock.awake.now(io), r.pool.options.drain.time));
    const before = r.canceled();
    // A byte from the decoder, or one after its stream, and the body was
    // read in part; a read that fails leaves it unended too. Either way the
    // body is not done, and its variant not kept.
    var byte: [1]u8 = undefined;
    const more = decoded.readSliceShort(&byte) catch 1;
    if (more == 0) _ = t.interface.readSliceShort(&byte) catch 0;
    // As in `drain`: a cancel met here stays asked for.
    if (!before and r.canceled()) io.recancel();
}

/// Whether a read of the body met a cancel.
fn canceled(r: *const Response) bool {
    return switch (r.carrier orelse return false) {
        .conn => |c| c.failed() == .canceled,
        .stream => |s| if (s.stream.read_failure) |e| e == error.Canceled else false,
    };
}

/// Read what is left of the body on `conn`, as it came, within the pool's `drain`,
/// so the connection can be kept; one that does not end within it is left,
/// and the connection with it.
fn drain(r: *Response, io: Io, conn: *Connection) void {
    const budget = r.pool.options.drain;
    if (!r.started) {
        r.started = true;
        r.body.in = conn.reader();
    }
    r.body.trailer_io = io;
    conn.drainBy(span.after(Io.Clock.awake.now(io), budget.time));
    const before = conn.failed();
    _ = r.body.drain(budget.bytes);
    // A cancel the drain met stays asked for at the task's next cancelation
    // point: `deinit` has no error to return it by.
    if (before != .canceled and conn.failed() == .canceled) io.recancel();
}
