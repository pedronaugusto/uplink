//! Datagrams beside a stream that carries bytes both ways (RFC 9297), where the
//! stream's connection has them: each arrives whole, or not at all, and waits
//! for none that was lost, nor for the stream. The version's own struct holds
//! this one and gives the calls, as what is behind an `Io.Reader` does.
//!
//! One task sends at a time and one takes, which may be two.

const Io = @import("std").Io;

const Datagrams = @This();

vtable: *const VTable,

/// What a version gives, each the function of its name below.
pub const VTable = struct {
    send: *const fn (d: *Datagrams, io: Io, payload: []const u8, lasts: ?Io.Duration) SendError!Way,
    most: *const fn (d: *Datagrams, io: Io) ?usize,
    take: *const fn (d: *Datagrams, io: Io) ?[]const u8,
    wait: *const fn (d: *Datagrams, io: Io) Io.Cancelable!Found,
    dropped: *const fn (d: *Datagrams, io: Io) u64,
    overflowed: *const fn (d: *Datagrams, io: Io) u64,
    displaced: *const fn (d: *Datagrams, io: Io) u64,
};

/// Why a datagram was not sent.
pub const SendError = error{
    /// It is larger than `most` says.
    TooLarge,
    /// This end's side of the stream is over, or the connection is.
    StreamClosed,
    OutOfMemory,
};

/// How a datagram goes.
pub const Way = enum {
    /// Beside the stream: it is on its way, or waits for the network.
    beside,
    /// Nothing was sent: the peer takes none beside the stream, or has not said
    /// yet that it does.
    by_stream,
};

/// What a wait found.
pub const Found = enum {
    /// Something on the stream past what its reader holds: data, its end, or
    /// why it failed. A read finds it, and does not wait.
    stream,
    /// Perhaps a datagram: the caller looks again.
    again,
};

/// Send `payload`, and drop it where it did not go within `lasts`. It never
/// waits: where too many wait to go, the oldest gives way.
pub fn send(d: *Datagrams, io: Io, payload: []const u8, lasts: ?Io.Duration) SendError!Way {
    return d.vtable.send(d, io, payload, lasts);
}

/// The largest payload that goes beside the stream now; null where none does.
pub fn most(d: *Datagrams, io: Io) ?usize {
    return d.vtable.most(d, io);
}

/// The payload of the oldest datagram that is here, lent until the next call;
/// null with none.
pub fn take(d: *Datagrams, io: Io) ?[]const u8 {
    return d.vtable.take(d, io);
}

/// Wait for a datagram, or for something on the stream.
pub fn wait(d: *Datagrams, io: Io) Io.Cancelable!Found {
    return d.vtable.wait(d, io);
}

/// How many that came for this stream gave way to newer ones before they were
/// taken.
pub fn dropped(d: *Datagrams, io: Io) u64 {
    return d.vtable.dropped(d, io);
}

/// How many that came on the whole connection gave way before anyone saw whose
/// they were.
pub fn overflowed(d: *Datagrams, io: Io) u64 {
    return d.vtable.overflowed(d, io);
}

/// How many of the whole connection's never went, as too many waited.
pub fn displaced(d: *Datagrams, io: Io) u64 {
    return d.vtable.displaced(d, io);
}
