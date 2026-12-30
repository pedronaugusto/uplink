//! HTTP datagrams in QUIC's (RFC 9297 §2.1): which request one belongs to, and
//! its payload. They go once both ends' settings say `datagrams` and QUIC
//! itself takes them; where it does not, a capsule carries the same payload
//! (`wire.capsule`).

const std = @import("std");
const varint = @import("../varint.zig");
const Io = std.Io;

const Datagram = @This();

/// The request stream it belongs to, one a client opened.
stream: u62,
payload: []const u8,

/// Read a QUIC datagram's data. One for a stream that is closed, or not open
/// yet, is dropped by the caller, or kept a short while (§2.1); an id past
/// those the client may open is an `IdError`, which the caller knows.
pub fn read(data: []const u8) error{DatagramError}!Datagram {
    var pos: usize = 0;
    const quarter = varint.read(data, &pos) catch |err| switch (err) {
        error.Truncated => return error.DatagramError,
    };
    // No stream has four times this for its id.
    if (quarter > std.math.maxInt(u60)) return error.DatagramError;
    return .{ .stream = quarter * 4, .payload = data[pos..] };
}

/// The bytes before the payload of a datagram on `stream`.
pub fn headLen(stream: u62) usize {
    return varint.encodedLen(stream / 4);
}

/// Write a QUIC datagram's data.
pub fn write(d: Datagram, w: *Io.Writer) Io.Writer.Error!void {
    try varint.write(w, d.stream / 4);
    try w.writeAll(d.payload);
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a datagram names its request by a quarter of its id" {
    var buffer: [16]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try (Datagram{ .stream = 400, .payload = "abc" }).write(&w);
    try expect.equalSlices(u8, &.{ 0x40, 0x64, 'a', 'b', 'c' }, w.buffered());
    try expect.equal(2, headLen(400));
    const d = try read(w.buffered());
    try expect.equal(400, d.stream);
    try testing.expectEqualStrings("abc", d.payload);
    try expect.equal(0, (try read(&.{0x00})).payload.len);
}

test "a datagram without an id, or with one no stream has, is refused" {
    try expect.failure(error.DatagramError, read(&.{}));
    try expect.failure(error.DatagramError, read(&.{0x40}));
    // 2^60, and the last there is.
    try expect.failure(error.DatagramError, read(&.{ 0xd0, 0, 0, 0, 0, 0, 0, 0 }));
    const last = try read(&.{ 0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff });
    try expect.equal(std.math.maxInt(u62) - 3, last.stream);
}
