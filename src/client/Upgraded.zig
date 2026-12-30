//! A connection a response handed over: after a `101 Switching Protocols`,
//! or a 2xx to a `CONNECT` the caller sent, what follows on it is no longer
//! HTTP. This is the raw two-way stream, TLS and proxy tunnel included,
//! which the caller now owns: a connection of its own, or, after an
//! extended `CONNECT` over HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220), one stream
//! of a shared connection, its bytes the stream's data. The client's activity timeout
//! still bounds each read and write; the request's own deadline no longer
//! applies.
//!
//! One task may read while another writes. An `Upgraded` must not move
//! once `reader` or `writer` has been called.

const std = @import("std");
const Io = std.Io;
const BufferPool = @import("../transport/BufferPool.zig");
const Connection = @import("../transport/Connection.zig");
const Context = @import("../transport/Context.zig");
const Datagrams = @import("../transport/Datagrams.zig");
const Multiplexed = @import("../transport/Multiplexed.zig");
const Stream = @import("../transport/Stream.zig");
const Outbox = @import("../transport/Outbox.zig");
const Pool = @import("../pool/Pool.zig");
const Timed = @import("../net/Timed.zig");
const span = @import("../span.zig");

const Upgraded = @This();

/// Private: the connection, and what counts it.
ctx: *Context,
pool: *Pool,
/// Private: what carries the new protocol.
carrier: Carrier,
/// Private: a stream's writer, its bytes sent as DATA, through a buffer
/// of the client's pool.
tunnel: Io.Writer = .{ .vtable = &.{ .drain = drainTunnel }, .buffer = &.{} },
tunnel_buffer: BufferPool.Buffer = &.{},
/// Private: the buffer a stream is read through, as a connection's
/// reader has one.
tunnel_in: BufferPool.Buffer = &.{},
/// Private: the task writing, and why a write failed: part of it may have
/// gone, and nothing more does.
write_io: Io = undefined,
write_failure: ?Stream.Error = null,

/// What an exchange goes on, and what it was switched to with it.
pub const Carrier = union(enum) {
    /// A connection of its own.
    conn: *Connection,
    /// One stream of a connection shared with others.
    stream: struct { shared: *Multiplexed, stream: *Stream },
};

/// What the peer sends, starting with any bytes that came with the
/// response's head.
pub fn reader(u: *Upgraded, io: Io) *Io.Reader {
    switch (u.carrier) {
        .conn => |conn| {
            conn.io = io;
            return conn.reader();
        },
        .stream => |s| return s.stream.reader(io),
    }
}

/// What goes to the peer, once `flush` pushes it out.
pub fn writer(u: *Upgraded, io: Io) *Io.Writer {
    switch (u.carrier) {
        .conn => |conn| {
            conn.io = io;
            return conn.writer();
        },
        .stream => {
            u.write_io = io;
            return &u.tunnel;
        },
    }
}

/// Errors from a read or write, by name, after `reader` or `writer`
/// reported a failure.
pub const Error = Connection.IoError;

/// Push what was written through every layer to the peer.
pub fn flush(u: *Upgraded, io: Io) Error!void {
    switch (u.carrier) {
        .conn => |conn| {
            conn.io = io;
            conn.flush() catch return conn.writeError();
        },
        .stream => {
            u.write_io = io;
            if (u.write_failure) |err| return ioError(err);
            u.tunnel.flush() catch return ioError(u.write_failure orelse error.ConnectionFailed);
        },
    }
}

/// Why the last read failed.
pub fn readFailure(u: *Upgraded) Error {
    return switch (u.carrier) {
        .conn => |conn| conn.readError(),
        .stream => |s| ioError(s.stream.read_failure orelse error.ConnectionFailed),
    };
}

/// Whether the read that just failed did for a cancelation of its task. A
/// connection of its own is ended by the cancel of either way, and says so of
/// both. For the reading task.
pub fn readCanceled(u: *const Upgraded) bool {
    return switch (u.carrier) {
        .conn => |conn| conn.failed() == .canceled,
        .stream => |s| isCancel(s.stream.read_failure),
    };
}

/// `readCanceled`, of a write. For the writing task.
pub fn writeCanceled(u: *const Upgraded) bool {
    return switch (u.carrier) {
        .conn => |conn| conn.failed() == .canceled,
        .stream => isCancel(u.write_failure),
    };
}

fn isCancel(failure: ?Stream.Error) bool {
    const err = failure orelse return false;
    return err == error.Canceled;
}

/// Wait up to `timeout`, or with `.none` for as long as it takes, for the
/// peer to send something; the wait ends nothing when nothing comes.
pub fn awaitReadable(u: *Upgraded, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    return switch (u.carrier) {
        .conn => |conn| conn.awaitReadable(io, timeout),
        .stream => |s| s.stream.awaitReadable(io, timeout),
    };
}

/// Private: the datagrams beside the stream, which `capsules` takes from here on;
/// null where the connection has none.
pub fn datagrams(u: *Upgraded, io: Io) error{OutOfMemory}!?*Datagrams {
    return switch (u.carrier) {
        .conn => null,
        .stream => |s| s.stream.datagrams(io),
    };
}

/// Private: bound no read or write by the client's timeouts from here on:
/// the protocol the stream carries keeps its own, as WebSocket does.
pub fn unbind(u: *Upgraded) void {
    switch (u.carrier) {
        .conn => |conn| conn.unbind(),
        .stream => |s| s.stream.unbound = true,
    }
}

/// End every read of an unbound stream from here on at `until`, on the
/// awake clock; null, as at first, ends none. A read that runs out fails
/// with `TimedOut`, and the stream is read no more. For the reading task.
pub fn readBy(u: *Upgraded, until: ?Io.Timestamp) void {
    switch (u.carrier) {
        .conn => |conn| conn.read_until = until,
        .stream => |s| s.stream.read_deadline = until,
    }
}

/// End every write of an unbound stream from here on that waits `silence`
/// with the peer taking nothing, or past `until` on the awake clock; with
/// neither, as at first, none. A write that runs out fails with `TimedOut`,
/// and nothing more goes: on a stream of an HTTP/2 connection one that runs
/// out in the middle of a frame ends that connection, for the others on it
/// too. For the writing task.
pub fn boundWrites(u: *Upgraded, silence: ?Io.Duration, until: ?Io.Timestamp) void {
    const patience: span.Patience = .{ .silence = silence, .until = until };
    switch (u.carrier) {
        .conn => |conn| conn.write_patience = patience,
        .stream => |s| s.stream.write_patience = patience,
    }
}

/// Whether the write that just failed ran out of its time.
pub fn timedOut(u: *const Upgraded) bool {
    return switch (u.carrier) {
        .conn => |conn| conn.failed() == .timed_out,
        .stream => if (u.write_failure) |err| err == error.TimedOut else false,
    };
}

/// Close the stream; TLS close_notify is sent as a courtesy. A stream of
/// an HTTP/2 connection is ended, or reset when a write of it failed or its
/// peer has not ended its side, and the connection goes on for the others.
pub fn close(u: *Upgraded, io: Io) void {
    _ = u.ctx.counters.in_use.fetchSubWrapping(.fromRaw(1), .monotonic);
    switch (u.carrier) {
        .conn => |conn| u.pool.close(io, .{ .h1 = conn }),
        .stream => |s| {
            if (u.write_failure == null) s.stream.endAndFinish(io) else s.stream.finish(io);
            u.pool.unshare(io, s.shared);
            for ([_]BufferPool.Buffer{ u.tunnel_buffer, u.tunnel_in }) |b| if (b.len != 0) u.ctx.buffers.release(io, b);
        },
    }
    u.* = undefined;
}

/// A stream's failure, as a connection's would read.
fn ioError(err: Stream.Error) Error {
    return switch (err) {
        error.TimedOut => error.TimedOut,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TlsFailed => error.TlsFailed,
        error.ClientCertificateRejected => error.ClientCertificateRejected,
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.ConnectionFailed, error.Refused => error.ConnectionFailed,
    };
}

fn drainTunnel(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const u: *Upgraded = @alignCast(@fieldParentPtr("tunnel", w)); // safe: this vtable is installed only on an Upgraded's `tunnel`
    const s = u.carrier.stream;
    const io = u.write_io;
    if (u.write_failure != null) return error.WriteFailed;
    if (w.end != 0) {
        s.stream.send(io, w.buffered(), false, null) catch |err| return u.tunnelFailed(err);
        w.end = 0;
        // What has room in the buffer now waits there for more or a flush.
        if (Io.Writer.countSplat(data, splat) <= w.buffer.len) return 0;
    }
    // The buffer holds nothing now.
    var pieces: Outbox.Pieces = .init(data, splat, w.buffer);
    while (pieces.next()) |piece| s.stream.send(io, piece, false, null) catch |err| return u.tunnelFailed(err);
    return Io.Writer.countSplat(data, splat);
}

fn tunnelFailed(u: *Upgraded, err: Stream.Error) error{WriteFailed} {
    u.write_failure = err;
    return error.WriteFailed;
}
