//! Variable-length integers (RFC 9000 §16), which HTTP/3's frames, its
//! settings and its stream types, and the capsules of any version, are
//! written with: a number up to 2^62-1 in 1, 2, 4 or 8 bytes, the top two
//! bits of the first saying how many. The numbers are `u62`, so one that has
//! no encoding cannot be asked for.

const std = @import("std");
const Io = std.Io;

/// The most bytes a number takes.
pub const max_len = 8;

/// The bytes `write` takes for `value`.
pub fn encodedLen(value: u62) usize {
    if (value <= std.math.maxInt(u6)) return 1;
    if (value <= std.math.maxInt(u14)) return 2;
    if (value <= std.math.maxInt(u30)) return 4;
    return 8;
}

/// Read the number at `pos.*`. One in more bytes than it needs is read as
/// any other. Where the bytes end within it, `pos` stays.
pub fn read(bytes: []const u8, pos: *usize) error{Truncated}!u62 {
    const rest = bytes[pos.*..];
    if (rest.len == 0) return error.Truncated;
    const len = @as(usize, 1) << @as(u2, @truncate(rest[0] >> 6)); // safe: the two bits that are left
    if (rest.len < len) return error.Truncated;
    var value: u62 = @as(u6, @truncate(rest[0])); // safe: the length's two bits go, and nothing else
    for (rest[1..len]) |b| value = (value << 8) | b;
    pos.* += len;
    return value;
}

/// Write `value` in the fewest bytes.
pub fn write(w: *Io.Writer, value: u62) Io.Writer.Error!void {
    const len = encodedLen(value);
    var bytes: [max_len]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .big);
    const out = bytes[max_len - len ..];
    // The bits the length takes are zero: the number fits below them.
    out[0] |= @as(u8, std.math.log2_int(usize, len)) << 6;
    try w.writeAll(out);
}

const expect = @import("shakedown").expect;

test "RFC 9000 A.1's numbers are read, and written in the fewest bytes" {
    const cases = [_]struct { u62, []const u8 }{
        .{ 151_288_809_941_952_652, &.{ 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c } },
        .{ 494_878_333, &.{ 0x9d, 0x7f, 0x3e, 0x7d } },
        .{ 15_293, &.{ 0x7b, 0xbd } },
        .{ 37, &.{0x25} },
    };
    for (cases) |case| {
        const value, const bytes = case;
        var pos: usize = 0;
        try expect.equal(value, try read(bytes, &pos));
        try expect.equal(bytes.len, pos);
        var buffer: [max_len]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try write(&w, value);
        try expect.equalSlices(u8, bytes, w.buffered());
        pos = 0;
        try expect.failure(error.Truncated, read(bytes[0 .. bytes.len - 1], &pos));
        try expect.equal(0, pos);
    }
    // 37 in two bytes.
    var pos: usize = 0;
    try expect.equal(37, try read(&.{ 0x40, 0x25 }, &pos));
}

test "a number at each length's edge is written and read back" {
    const edges = [_]u62{ 0, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, std.math.maxInt(u62) };
    const lens = [_]usize{ 1, 1, 2, 2, 4, 4, 8, 8 };
    for (edges, lens) |value, len| {
        var buffer: [max_len]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try write(&w, value);
        try expect.equal(len, w.end);
        try expect.equal(len, encodedLen(value));
        var pos: usize = 0;
        try expect.equal(value, try read(w.buffered(), &pos));
    }
}
