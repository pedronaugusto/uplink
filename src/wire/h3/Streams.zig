//! The unidirectional streams a peer opens (RFC 9114 §6.2, RFC 9204 §4.2):
//! each says first what it is, the control stream and the two of QPACK are
//! there once, and none of those three may ever end.

const std = @import("std");
const varint = @import("../varint.zig");
const frame = @import("frame.zig");

const Streams = @This();

/// Which end this is, the one the streams come to.
role: frame.Role,
control: bool = false,
encoder: bool = false,
decoder: bool = false,

/// What one of the peer's streams carries.
pub const Kind = enum {
    /// Frames, for `h3.Control`.
    control,
    /// The peer's `qpack.Encoder`'s instructions, for this end's decoder.
    encoder,
    /// The peer's `qpack.Decoder`'s, for this end's encoder.
    decoder,
    /// Nothing known here. It is not read on: the caller asks the peer to stop
    /// sending with `ErrorCode.stream_creation_error`, or reads it and throws
    /// the bytes away.
    unknown,
};

/// A stream's type read: how many bytes it took, and what the rest is.
pub const Opened = struct { used: usize, kind: Kind };

/// Read the type at the front of a unidirectional stream the peer opened, of
/// which `bytes` came so far; null while the type is not all there. A stream
/// that ends before its type is whole is let go: it is no error (§6.2).
pub fn open(s: *Streams, bytes: []const u8) error{ StreamCreationError, IdError }!?Opened {
    var pos: usize = 0;
    const number = varint.read(bytes, &pos) catch |err| switch (err) {
        error.Truncated => return null,
    };
    const kind: Kind = switch (@as(frame.StreamType, @fromBackingInt(number))) {
        .control => try first(&s.control, .control),
        .qpack_encoder => try first(&s.encoder, .encoder),
        .qpack_decoder => try first(&s.decoder, .decoder),
        // Only a server pushes, and only with an id its client allowed, which
        // is none here (§4.6).
        .push => return if (s.role == .server) error.StreamCreationError else error.IdError,
        _ => .unknown,
    };
    return .{ .used = pos, .kind = kind };
}

fn first(open_already: *bool, kind: Kind) error{StreamCreationError}!Kind {
    if (open_already.*) return error.StreamCreationError;
    open_already.* = true;
    return kind;
}

/// One of the peer's streams of `kind` ended, or was reset.
pub fn ended(kind: Kind) error{ClosedCriticalStream}!void {
    if (kind != .unknown) return error.ClosedCriticalStream;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "each of the three streams comes once, and an unknown one any number of times" {
    var s: Streams = .{ .role = .server };
    try testing.expect(try s.open(&.{}) == null);
    try testing.expect(try s.open(&.{0x40}) == null);
    const cases = [_]struct { []const u8, usize, Kind }{ .{ &.{ 0x00, 0x04 }, 1, .control }, .{ &.{0x02}, 1, .encoder }, .{ &.{ 0x40, 0x03 }, 2, .decoder } };
    for (cases) |case| {
        const bytes, const used, const kind = case;
        const opened = (try s.open(bytes)).?;
        try expect.equal(kind, opened.kind);
        try expect.equal(used, opened.used);
        try expect.failure(error.StreamCreationError, s.open(bytes));
        try expect.failure(error.ClosedCriticalStream, ended(kind));
    }
    for (0..3) |_| try expect.equal(.unknown, (try s.open(&.{0x21})).?.kind);
    try ended(.unknown);
}

test "a push stream is refused by either end, for its own reason" {
    var server: Streams = .{ .role = .server };
    try expect.failure(error.StreamCreationError, server.open(&.{ 0x01, 0x00 }));
    var client: Streams = .{ .role = .client };
    try expect.failure(error.IdError, client.open(&.{ 0x01, 0x00 }));
}
