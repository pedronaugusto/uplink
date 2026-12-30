//! A request whose body the caller writes: through `writer`, then `finish`
//! for the response. A body of a declared length must be written exactly;
//! otherwise it goes in chunks.
//!
//! `finish` follows the client's policy from the first response on, as
//! `send` does, except that a body the caller streamed is never sent
//! again: a 307 or 308 fails with `BodyNotReplayable`, a 401 or 407 and a
//! status the retries cover are handed back.
//!
//! `finish` leaves the value valid whatever happens: `deinit` is still owed,
//! closes the connection when the exchange did not complete, and does
//! nothing more after a successful `finish`. An `Outgoing` must not move
//! once `writer` has been called.

const std = @import("std");
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const BufferPool = @import("../transport/BufferPool.zig");
const Connection = @import("../transport/Connection.zig");
const Outbox = @import("../transport/Outbox.zig");
const Resolver = @import("../net/Resolver.zig");
const Multiplexed = @import("../transport/Multiplexed.zig");
const Stream = @import("../transport/Stream.zig");
const Response = @import("Response.zig");
const Upgraded = @import("Upgraded.zig");
const Run = @import("Run.zig");
const receiving = @import("receiving.zig");

const Outgoing = @This();

/// Private: the request's run, and what it is written on, and holds: null
/// for one answered before its body, or once its response has it.
run: Run,
carrier: ?Upgraded.Carrier = null,
/// Private: the body writer's buffer, from the pool.
buffer: BufferPool.Buffer,
body: Writer,
/// Private: the server's answer before the body, which it refused.
early: ?Response = null,

pub const Writer = union(enum) {
    length: h1.LengthWriter,
    chunked: h1.ChunkedWriter,
    /// The server answered before the body: it goes nowhere.
    dropped: Io.Writer.Discarding,
    /// Data on a stream of a shared connection.
    data: DataWriter,
};

/// A body written as a stream's data, held to a declared length.
pub const DataWriter = struct {
    stream: *Stream,
    io: Io,
    deadline: ?Io.Timestamp,
    remaining: ?u64,
    overflowed: bool = false,
    /// The server answered without the rest of the body: it goes nowhere.
    answered: bool = false,
    failure: ?Stream.Error = null,
    /// Given the buffer the frames are written from.
    interface: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const dw: *DataWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a DataWriter's interface
        if (w.end != 0) {
            try dw.put(w.buffered());
            w.end = 0;
            // What has room in the buffer now waits there for more, and is no
            // small frame of its own.
            if (Io.Writer.countSplat(data, splat) <= w.buffer.len) return 0;
        }
        // The buffer holds nothing now.
        var pieces: Outbox.Pieces = .init(data, splat, w.buffer);
        while (pieces.next()) |piece| try dw.put(piece);
        return Io.Writer.countSplat(data, splat);
    }

    fn put(dw: *DataWriter, bytes: []const u8) Io.Writer.Error!void {
        if (bytes.len == 0) return;
        // Part of the write that failed may have gone.
        if (dw.failure != null) return error.WriteFailed;
        if (dw.remaining) |*left| {
            if (bytes.len > left.*) {
                dw.overflowed = true;
                return error.WriteFailed;
            }
            left.* -= bytes.len;
        }
        if (dw.answered) return;
        const sent = dw.stream.sendBody(dw.io, bytes, false, dw.deadline) catch |err| {
            dw.failure = err;
            return error.WriteFailed;
        };
        dw.answered = sent == .answered;
    }
};

/// Errors from `finish`.
pub const FinishError = Resolver.LookupError || error{
    InvalidUrl,
    UnsupportedScheme,
    InvalidHeader,
    /// A Unix socket's or a named pipe's path names no file.
    FileNotFound,
    ConnectionFailed,
    /// A socket option `Dial.socket` asked for is one the system has none
    /// of, or refuses.
    OptionUnsupported,
    /// Every address was refused to this process.
    AccessDenied,
    /// The name has no address of `Dial.local_address`'s family.
    AddressFamilyMismatch,
    /// `Dial.named_pipe` on a system with no named pipes: Windows' alone.
    NamedPipeUnsupported,
    TimedOut,
    TlsFailed,
    ClientCertificateRejected,
    ClientCertificateSchemeUnsupported,
    CertificateBundleUnreadable,
    InvalidProxy,
    ProxyRefused,
    ProxyAuthenticationRequired,
    ProxyAuthMethodUnsupported,
    ProxyAddressUnsupported,
    ProxyHostUnreachable,
    ProxyProtocolError,
    HttpProtocolError,
    /// Fewer bytes were written than the declared length.
    BodyIncomplete,
    InvalidBody,
    BodyReadFailed,
    BodyNotReplayable,
    /// An extended `CONNECT` on a connection in HTTP/1.1, or to a server
    /// whose settings do not allow one.
    ExtendedConnectUnsupported,
    TooManyRedirects,
    InsecureRedirect,
    InvalidRedirect,
    CredentialsUnavailable,
    PrepareFailed,
    ConcurrencyUnavailable,
    OutOfMemory,
    Canceled,
    /// More bytes were written than the declared length.
    BodyTooLong,
    /// `finish` was already called, or the connection is gone.
    ExchangeOver,
};

/// Where the body is written. Writing past a declared length fails, and
/// `finish` then says `BodyTooLong`.
pub fn writer(o: *Outgoing) *Io.Writer {
    return switch (o.body) {
        .length => |*w| &w.interface,
        .chunked => |*w| &w.interface,
        .dropped => |*d| &d.writer,
        .data => |*d| &d.interface,
    };
}

/// Whether the server answered without the rest of the body. What is
/// written from here on goes nowhere, so a caller for whom the rest is work
/// may stop, short of a declared length too, and call `finish` for the
/// answer. The writer holds what its buffer has room for: an answer is seen
/// by the writes that go past it.
pub fn answered(o: *const Outgoing) bool {
    return switch (o.body) {
        .length, .chunked => if (o.carrier) |on| on.conn.answeredEarly() else false,
        .dropped => true,
        .data => |*d| d.answered,
    };
}

/// End the body, read the response, and follow the policy. On success the
/// connection belongs to the response.
pub fn finish(o: *Outgoing, io: Io) FinishError!Response {
    if (o.early) |answer| {
        o.early = null;
        return o.run.complete(io, answer);
    }
    const conn = switch (o.carrier orelse return error.ExchangeOver) {
        .conn => |c| c,
        .stream => |s| return o.finishStream(io, s.shared, s.stream),
    };
    conn.io = io;
    if (o.run.request.diagnostics) |d| d.stage = .write;
    switch (o.body) {
        .length => |*lw| {
            if (lw.overflowed) return error.BodyTooLong;
            lw.interface.flush() catch return o.writeFailed(conn);
            // A write that failed left the body short: why it failed is the
            // answer, a cancel among the reasons.
            if (lw.failed) return conn.writeError();
            if (lw.remaining != 0 and !conn.answeredEarly()) return error.BodyIncomplete;
        },
        .chunked => |*cw| try o.run.endChunked(io, conn, cw),
        .dropped => unreachable, // unreachable: a dropped body has its answer in `early`, taken above
        .data => unreachable, // unreachable: a stream's body ends in `finishStream`
    }
    conn.flush() catch return conn.writeError();
    conn.bodyOver();
    var first = try o.run.receive(io, conn, false);
    // The response holds the connection now, and the run the response.
    o.carrier = null;
    if (Run.switches(conn.route, &first)) {
        var lease: Run.Lease = .{ .kind = .{ .h1 = conn }, .reused = false };
        first = o.run.switchToH2(io, &first, &lease) catch |err| {
            o.run.releaseFailed(io, lease);
            return Run.noRefusal(err);
        };
    }
    return o.run.complete(io, first);
}

/// `finish` on a stream: the data ended, or the server answered without the
/// rest of it, and the response's head read.
fn finishStream(o: *Outgoing, io: Io, h: *Multiplexed, st: *Stream) FinishError!Response {
    errdefer o.run.heedSilence(io, h, st);
    const dw = &o.body.data;
    dw.io = io;
    if (dw.overflowed) return error.BodyTooLong;
    dw.interface.flush() catch return if (dw.overflowed) error.BodyTooLong else Run.noRefusal(o.run.streamFailure(io, dw.failure.?));
    // A send that failed left the body short: why it failed is the answer.
    if (dw.failure) |failure| return Run.noRefusal(o.run.streamFailure(io, failure));
    if (!dw.answered) {
        if (dw.remaining) |n| if (n != 0) return error.BodyIncomplete;
        if (!st.sent_end) o.run.endData(io, st) catch |err| return Run.noRefusal(err);
    }
    const first = o.run.receiveStream(io, h, st) catch |err| return Run.noRefusal(err);
    // The response holds the stream now, and the run the response.
    o.carrier = null;
    return o.run.complete(io, first);
}

fn writeFailed(o: *Outgoing, conn: *Connection) FinishError {
    if (o.body == .length and o.body.length.overflowed) return error.BodyTooLong;
    return conn.writeError();
}

/// Close the connection unless `finish` handed it on, and give back what
/// the request borrowed.
pub fn deinit(o: *Outgoing, io: Io) void {
    const c = o.run.shared;
    if (o.carrier) |on| switch (on) {
        .conn => |conn| receiving.release(io, &c.context, &c.pool, conn, false),
        .stream => |s| {
            s.stream.finish(io);
            o.run.heedEnd(io, s.shared);
            receiving.releaseShared(io, &c.context, &c.pool, s.shared);
        },
    };
    if (o.early) |*answer| answer.deinit(io);
    c.context.buffers.release(io, o.buffer);
    o.run.deinit(io);
    o.* = undefined;
}
