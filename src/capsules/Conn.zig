//! Datagrams and capsules (RFC 9297) over the stream an HTTP upgrade left.
//!
//! A datagram arrives whole or not at all. Over HTTP/3, where both ends take them
//! so (`http3_datagrams` of the client's and the server's options), it goes in
//! QUIC's own: it waits for no lost packet, nor for a capsule before it. Elsewhere it
//! goes in a capsule on the stream, in order and never lost. Both ways are read
//! wherever they come. A capsule of any other kind goes on the stream.
//!
//! One task receives and one sends at a time; the two may be different tasks. No
//! timeout bounds either: how long the other end may say nothing is the
//! protocol's to know.

const std = @import("std");
const Io = std.Io;
const wire = @import("uplink.wire");
const capsule = wire.capsule;
const Datagrams = @import("../transport/Datagrams.zig");
const Upgraded = @import("../client/Upgraded.zig");
const Response = @import("../server/Response.zig");

const Conn = @This();

/// Private: what it goes over.
carrier: Carrier,
/// Private: the datagrams beside the stream, where its connection has them.
beside: ?*Datagrams,
/// Private: the receiving task's: the capsule that is read, how many datagrams
/// were passed over, and how many were given since the stream had its turn.
capsules: capsule.Reader,
passed: u64 = 0,
given: u32 = 0,
/// Private: the receiving task's: the other end ended the stream, and what comes
/// beside it after that is dropped (RFC 9297 §2.1).
is_ended: bool = false,
/// Private: the sending task's: how many datagrams `send` pushed out.
pushed_out: u64 = 0,

/// The stream taken over, at either end.
pub const Carrier = union(enum) {
    opened: *Upgraded,
    accepted: Response.Hijacked,
};

/// How many datagrams are given one after another before the stream is looked at,
/// so that no flood of them holds back a capsule for good.
const max_given = 64;

/// A connection over `carrier`, which stays where it is meanwhile. It holds
/// nothing of its own.
pub fn init(io: Io, carrier: Carrier) error{OutOfMemory}!Conn {
    var conn: Conn = .{ .carrier = carrier, .beside = null, .capsules = undefined };
    conn.capsules = .{ .max_value = conn.reader(io).buffer.len - capsule.max_head_len };
    conn.beside = switch (carrier) {
        .opened => |stream| try stream.datagrams(io),
        .accepted => |stream| try stream.datagrams(io),
    };
    return conn;
}

/// What came.
pub const Message = struct {
    /// `.datagram`, or a kind of the protocol's own. One it does not know it
    /// passes over (RFC 9297 §3.2).
    kind: capsule.Type,
    /// Lent until the next `receive`.
    value: []const u8,
};

pub const ReceiveError = error{
    /// The stream failed: the other end gave it up, or the connection ended.
    ReadFailed,
    /// The stream ended within a capsule.
    Truncated,
    /// A capsule, no datagram, is larger than this end reads whole, 16 KiB. It is
    /// passed over, and the next `receive` goes on behind it.
    CapsuleTooLarge,
    Canceled,
};

/// Wait for the next datagram or capsule; null once the other end has ended the
/// stream. Datagrams that came beside the stream go before what is on it.
pub fn receive(c: *Conn, io: Io) ReceiveError!?Message {
    if (c.is_ended) return null;
    const r = c.reader(io);
    while (true) {
        if (c.beside) |datagrams| if (c.given < max_given) if (datagrams.take(io)) |payload| {
            c.given += 1;
            return .{ .kind = .datagram, .value = payload };
        };
        c.given = 0;
        if (try c.nextCapsule(r)) |message| return message;
        // Whichever comes first, also in the middle of a capsule.
        if (c.beside) |datagrams| if (try datagrams.wait(io) == .again) continue;
        r.fillMore() catch |err| switch (err) {
            error.EndOfStream => {
                c.is_ended = true;
                try c.capsules.end(r.bufferedLen());
                return null;
            },
            error.ReadFailed => return if (c.canceled()) error.Canceled else error.ReadFailed,
        };
        // It is the stream's turn, and what came on it goes before the datagrams that
        // are here.
        if (try c.nextCapsule(r)) |message| return message;
    }
}

/// The next capsule that is here whole; null with none.
fn nextCapsule(c: *Conn, r: *Io.Reader) error{CapsuleTooLarge}!?Message {
    while (true) {
        const step = c.capsules.next(r.buffered());
        r.toss(step.used);
        switch (step.what) {
            .capsule => |one| return .{ .kind = one.kind, .value = one.value },
            .too_large => |kind| {
                if (kind != .datagram) return error.CapsuleTooLarge;
                c.passed += 1;
            },
            .more => return null,
        }
    }
}

/// How a datagram goes.
pub const SendOptions = struct {
    /// Drop it when it did not go within this time, as the network may not take
    /// it at once. Null: it waits until it goes, or a newer one takes its place
    /// where 128 wait. On the stream it has no effect.
    lasts: ?Io.Duration = null,
};

pub const WriteError = error{ WriteFailed, Canceled };

pub const SendError = WriteError || error{
    /// It is larger than `maxDatagram` says; nothing was sent.
    TooLarge,
    OutOfMemory,
};

/// Send a datagram. Beside the stream it never waits, and that it was sent does
/// not say that it arrives; on the stream it waits for room, as `sendCapsule`
/// does.
pub fn send(c: *Conn, io: Io, payload: []const u8, options: SendOptions) SendError!void {
    if (c.beside) |datagrams| {
        try io.checkCancel();
        const way = datagrams.send(io, payload, options.lasts) catch |err| return switch (err) {
            error.StreamClosed => error.WriteFailed,
            error.TooLarge, error.OutOfMemory => |e| e,
        };
        switch (way) {
            .beside => return,
            .in_place => {
                c.pushed_out += 1;
                return;
            },
            .by_stream => {},
        }
    }
    return c.sendCapsule(io, .datagram, payload);
}

/// Send a capsule on the stream, whatever its kind, once the other end has room
/// for it.
pub fn sendCapsule(c: *Conn, io: Io, kind: capsule.Type, value: []const u8) WriteError!void {
    c.write(io, kind, value) catch return if (c.canceled()) error.Canceled else error.WriteFailed;
}

fn write(c: *Conn, io: Io, kind: capsule.Type, value: []const u8) Io.Writer.Error!void {
    switch (c.carrier) {
        .opened => |stream| {
            try capsule.write(stream.writer(io), kind, value);
            stream.flush(io) catch return error.WriteFailed; // `canceled` says whether it was that
        },
        .accepted => |stream| {
            try capsule.write(stream.writer, kind, value);
            try stream.flush();
        },
    }
}

/// The largest datagram `send` takes now; null where they go on the stream, which
/// has no such bound. It may change: over HTTP/3 none goes beside the stream until
/// the other end's settings are here, and then it is what one packet carries,
/// about 1150 bytes on every network and 1400 on most, where the other end takes
/// as much.
pub fn maxDatagram(c: *Conn, io: Io) ?usize {
    const datagrams = c.beside orelse return null;
    return datagrams.most(io);
}

/// How often `send` found so many waiting to go that the oldest gave way unsent,
/// this stream's or another's of the same connection: more is sent than the network
/// takes. For the sending task.
pub fn displaced(c: *const Conn) u64 {
    return c.pushed_out;
}

/// How many datagrams came and were not given, as newer ones took their place
/// once they were this stream's, or as they were larger than this end reads. Those
/// `overflowed` counts are not among them, nor those lost on their way. For the
/// receiving task.
pub fn dropped(c: *const Conn, io: Io) u64 {
    const datagrams = c.beside orelse return c.passed;
    return c.passed + datagrams.dropped(io);
}

/// How many datagrams that came gave way to newer ones before anyone saw whose they
/// were, on the whole connection, which other streams may share: nobody received
/// for a while.
pub fn overflowed(c: *const Conn, io: Io) u64 {
    const datagrams = c.beside orelse return 0;
    return datagrams.overflowed(io);
}

fn reader(c: *const Conn, io: Io) *Io.Reader {
    return switch (c.carrier) {
        .opened => |stream| stream.reader(io),
        .accepted => |stream| stream.reader,
    };
}

fn canceled(c: *const Conn) bool {
    return switch (c.carrier) {
        inline else => |stream| stream.canceled(),
    };
}
