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
//!
//! With `Request.Body.streamed.both_ways` the request and its response go at the same
//! time: one task has `writer`, `flush`, `end` and `giveUp`, another `receive`, the
//! response and `leave`, both on the `Io` of `begin`. The one that writes ends before
//! the response is let go of. A cancel of either is the exchange's, unless the body was
//! left before it. Over HTTP/1.1 a server may read no more once it answers, or answer
//! nothing before it has read all: the first is heard here, the second is its own.

const std = @import("std");
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const BufferPool = @import("../transport/BufferPool.zig");
const Connection = @import("../transport/Connection.zig");
const Duplex = @import("../transport/Duplex.zig");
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
/// Private: the response `receive` returned has the carrier.
is_handed: bool = false,

/// What tells the task that writes, while a write waits, that the body will not come to
/// its end.
pub const Heed = Duplex.Heed;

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

/// Errors from `receive`.
pub const ReceiveError = Run.Error || error{
    /// `receive` was called before.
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
/// answer. The writer holds what its buffer has room for: an answer is seen by the
/// writes that go past it. Where the body goes `both_ways`, whether it was left
/// (`leave`).
pub fn answered(o: *const Outgoing) bool {
    return switch (o.body) {
        .length, .chunked => if (o.carrier) |on| on.conn.answeredEarly() else false,
        .dropped => true,
        .data => |*d| d.answered or d.stream.duplex.isLeft(),
    };
}

/// Send on what was written so far, before the caller waits for more of it: the head
/// too, where nothing has been written.
pub fn flush(o: *Outgoing, io: Io) FinishError!void {
    switch (o.carrier orelse return) {
        .conn => |conn| {
            conn.adopt(io);
            o.writer().flush() catch return o.writeFailed(conn);
            conn.flush() catch return conn.writeError();
        },
        .stream => {
            const dw = &o.body.data;
            dw.io = io;
            dw.interface.flush() catch return o.dataFailed(io);
        },
    }
}

/// End the body, its trailers after it: `finish` does so too. One that the server
/// answered without is over already.
pub fn end(o: *Outgoing, io: Io) FinishError!void {
    switch (o.carrier orelse return) {
        .conn => |conn| {
            conn.adopt(io);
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
                .dropped => unreachable, // unreachable: a dropped body has no carrier but its answer's
                .data => unreachable, // unreachable: a stream's body
            }
            conn.flush() catch return conn.writeError();
            conn.bodyOver();
            conn.duplex.bodyOver();
        },
        .stream => |s| {
            const dw = &o.body.data;
            dw.io = io;
            if (dw.overflowed) return error.BodyTooLong;
            dw.interface.flush() catch return o.dataFailed(io);
            // A send that failed left the body short: why it failed is the answer.
            if (dw.failure != null) return o.dataFailed(io);
            if (o.answered()) return;
            if (dw.remaining) |n| if (n != 0) return error.BodyIncomplete;
            if (!s.stream.sent_end) o.run.endData(io, s.stream) catch |err| return Run.noRefusal(err);
            s.stream.duplex.bodyOver();
        },
    }
}

/// End the body, read the response, and follow the policy. On success the
/// connection belongs to the response.
pub fn finish(o: *Outgoing, io: Io) FinishError!Response {
    if (o.early) |answer| {
        o.early = null;
        return o.run.complete(io, answer);
    }
    const first = switch (o.carrier orelse return error.ExchangeOver) {
        .conn => |conn| try o.finishOn(io, conn),
        .stream => |s| o.finishStream(io, s.shared, s.stream) catch |err| {
            o.run.heedFailure(io, s.shared, s.stream);
            return err;
        },
    };
    // The response holds the connection now, and the run the response.
    o.carrier = null;
    return o.run.complete(io, first);
}

fn finishOn(o: *Outgoing, io: Io, conn: *Connection) FinishError!Response {
    if (o.run.request.diagnostics) |d| d.stage = .write;
    try o.end(io);
    var first = try o.run.receive(io, conn, false);
    if (!Run.switches(conn.route, &first)) return first;
    // The connection is the stream's now.
    o.carrier = null;
    var lease: Run.Lease = .{ .kind = .{ .h1 = conn }, .reused = false };
    return o.run.switchToH2(io, &first, &lease) catch |err| {
        o.run.releaseFailed(io, lease);
        return Run.noRefusal(err);
    };
}

/// The data ended, or the server answered without the rest of it, and the
/// response's head read.
fn finishStream(o: *Outgoing, io: Io, h: *Multiplexed, st: *Stream) FinishError!Response {
    try o.end(io);
    return o.run.receiveStream(io, h, st) catch |err| return Run.noRefusal(err);
}

/// Read the response of a request that goes `both_ways`, as soon as its head is there,
/// the body written or not: once. No policy follows it; a redirect, a challenge and a
/// status that retries cover are the caller's. An answer of 300 or above has no use for
/// the rest of the body, which is left with it.
pub fn receive(o: *Outgoing, io: Io) ReceiveError!Response {
    if (o.early == null) {
        if (o.is_handed) return error.ExchangeOver;
        const first = switch (o.carrier orelse return error.ExchangeOver) {
            .conn => |conn| try o.run.receive(io, conn, false),
            .stream => |s| o.run.receiveStream(io, s.shared, s.stream) catch |err| {
                o.run.heedFailure(io, s.shared, s.stream);
                return Run.noRefusal(err);
            },
        };
        o.is_handed = true;
        // Kept here until it is the caller's: the task that writes has the connection.
        o.early = first;
        if (@backingInt(first.status) >= 300) o.leave(io);
    }
    const response = try o.run.settle(io, &o.early.?);
    o.early = null;
    return response;
}

/// By the task that receives: the rest of the body is not wanted. What is written of it
/// from here on goes nowhere, a write that waits ends, and `answered` says so to the
/// task that writes, which may be canceled then with nothing else cut short. Nothing
/// where the body has ended.
pub fn leave(o: *Outgoing, io: Io) void {
    switch (o.carrier orelse return) {
        .conn => |conn| _ = conn.duplex.leave(),
        .stream => |s| s.stream.leave(io),
    }
}

/// Whether the body was left before its end. For either task.
pub fn isLeft(o: *const Outgoing) bool {
    return switch (o.carrier orelse return true) {
        .conn => |conn| conn.duplex.isLeft(),
        .stream => |s| s.stream.duplex.isLeft(),
    };
}

/// By the task that writes: the body will not come to its end. The server is told so
/// where the version can, and does not take what went for the whole; the task that
/// receives has its exchange fail.
pub fn giveUp(o: *Outgoing, io: Io) void {
    switch (o.carrier orelse return) {
        .conn => |conn| conn.giveUpBeside(io),
        .stream => |s| s.stream.giveUp(io),
    }
}

/// Have `heed` asked, now and then while a write of a body that goes `both_ways` waits,
/// whether the body will still come to its end; one that will not is left. Called before
/// the second task has the request.
pub fn heedEnd(o: *Outgoing, heed: *Heed) void {
    switch (o.carrier orelse return) {
        .conn => |conn| conn.duplex.heed = heed,
        .stream => |s| s.stream.duplex.heed = heed,
    }
}

/// Why a write through `writer` failed, by name: once, by the task that writes.
pub fn failure(o: *Outgoing, io: Io) FinishError {
    return switch (o.carrier orelse return error.ExchangeOver) {
        .conn => |conn| o.writeFailed(conn),
        .stream => o.dataFailed(io),
    };
}

fn writeFailed(o: *Outgoing, conn: *Connection) FinishError {
    if (o.body == .length and o.body.length.overflowed) return error.BodyTooLong;
    return conn.writeError();
}

fn dataFailed(o: *Outgoing, io: Io) FinishError {
    const dw = &o.body.data;
    if (dw.overflowed) return error.BodyTooLong;
    return Run.noRefusal(o.run.sendFailure(io, dw.failure.?));
}

/// Close the connection unless `finish` or `receive` handed it on, and give back what
/// the request borrowed.
pub fn deinit(o: *Outgoing, io: Io) void {
    const c = o.run.shared;
    if (o.carrier) |on| if (!o.is_handed) switch (on) {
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
