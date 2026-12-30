//! The integers and strings of HPACK and QPACK: an integer that starts in
//! the low bits of a byte (RFC 7541 §5.1), and a string of bytes behind its
//! length, in the Huffman code or as it is (§5.2; RFC 9204 §4.1.2 lets one
//! start within a byte too).

const std = @import("std");
const huffman = @import("huffman.zig");
const Io = std.Io;

/// Why bytes are not read.
pub const Error = error{
    /// They end within the integer or the string.
    Truncated,
    /// An integer past 63 bits, or a broken Huffman code.
    Malformed,
};

/// The most bytes `writeInt` writes for a number of 62 bits.
pub const max_int_len = 10;

/// Read an integer of an `n`-bit prefix from `bytes` at `pos.*`.
pub fn readInt(bytes: []const u8, pos: *usize, comptime n: u4) Error!u64 {
    if (pos.* >= bytes.len) return error.Truncated;
    const mask: u8 = (1 << n) - 1;
    var value: u64 = bytes[pos.*] & mask;
    pos.* += 1;
    if (value < mask) return value;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= bytes.len) return error.Truncated;
        const b = bytes[pos.*];
        pos.* += 1;
        if (shift > 56) return error.Malformed;
        value += @as(u64, b & 0x7f) << shift;
        if (b & 0x80 == 0) return value;
        shift += 7;
    }
}

/// Write `value` with an `n`-bit prefix, `flags` in the bits above it.
pub fn writeInt(w: *Io.Writer, flags: u8, comptime n: u4, value: u64) Io.Writer.Error!void {
    const mask: u8 = (1 << n) - 1;
    if (value < mask) return w.writeByte(flags | @as(u8, @intCast(value))); // safe: under the mask, a byte
    try w.writeByte(flags | mask);
    var rest = value - mask;
    while (rest >= 0x80) : (rest >>= 7) try w.writeByte(@as(u8, @truncate(rest)) | 0x80);
    try w.writeByte(@intCast(rest)); // safe: under 0x80
}

/// The bytes `writeInt` writes.
pub fn intLen(comptime n: u4, value: u64) usize {
    const mask: u8 = (1 << n) - 1;
    if (value < mask) return 1;
    var len: usize = 2;
    var rest = value - mask;
    while (rest >= 0x80) : (rest >>= 7) len += 1;
    return len;
}

/// A string as its block holds it.
pub const Literal = struct {
    bytes: []const u8,
    huffman: bool = false,

    /// The string at `pos.*`, its length in an `n`-bit prefix and the bit
    /// above it saying whether it is Huffman-coded.
    pub fn read(block: []const u8, pos: *usize, comptime n: u4) Error!Literal {
        if (pos.* >= block.len) return error.Truncated;
        const coded = block[pos.*] & (1 << n) != 0;
        const len = try readInt(block, pos, n);
        if (len > block.len - pos.*) return error.Truncated;
        const bytes = block[pos.*..][0..@intCast(len)]; // safe: within the block
        pos.* += bytes.len;
        return .{ .bytes = bytes, .huffman = coded };
    }

    /// The bytes it decodes to.
    pub fn decodedLen(l: Literal) error{Malformed}!usize {
        if (!l.huffman) return l.bytes.len;
        return huffman.decodedLen(l.bytes) catch |err| return switch (err) {
            error.InvalidCode => error.Malformed,
        };
    }

    /// Decode into the front of `out`; the text there.
    pub fn decode(l: Literal, out: []u8) error{ Malformed, NoSpaceLeft }![]u8 {
        if (l.huffman) {
            const n = huffman.decode(l.bytes, out) catch |err| return switch (err) {
                error.InvalidCode => error.Malformed,
                error.NoSpaceLeft => error.NoSpaceLeft,
            };
            return out[0..n];
        }
        if (l.bytes.len > out.len) return error.NoSpaceLeft;
        @memmove(out[0..l.bytes.len], l.bytes);
        return out[0..l.bytes.len];
    }
};

/// The bytes a string of `len` takes, its length in an `n`-bit prefix with
/// it.
pub fn stringLen(comptime n: u4, len: usize) usize {
    return intLen(n, len) + len;
}

/// The bytes `writeString` writes for `text`.
pub fn textLen(comptime n: u4, text: []const u8) usize {
    return stringLen(n, @min(text.len, huffman.encodedLen(text)));
}

/// Write `text`, its length in an `n`-bit prefix, `flags` in the bits above
/// the one that says it is Huffman-coded, which it is when that is shorter.
pub fn writeString(w: *Io.Writer, flags: u8, comptime n: u4, text: []const u8) Io.Writer.Error!void {
    const coded = huffman.encodedLen(text);
    if (coded < text.len) {
        try writeInt(w, flags | (1 << n), n, coded);
        try huffman.encode(w, text);
    } else {
        try writeInt(w, flags, n, text.len);
        try w.writeAll(text);
    }
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "RFC 7541 C.1's integers are written and read" {
    const cases = [_]struct { u64, []const u8 }{
        .{ 10, &.{0x0a} },
        .{ 1337, &.{ 0x1f, 0x9a, 0x0a } },
        .{ 31, &.{ 0x1f, 0x00 } },
    };
    for (cases) |case| {
        const value, const want = case;
        var buffer: [16]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try writeInt(&w, 0, 5, value);
        try expect.equalSlices(u8, want, w.buffered());
        try expect.equal(want.len, intLen(5, value));
        var pos: usize = 0;
        try expect.equal(value, try readInt(want, &pos, 5));
        try expect.equal(want.len, pos);
    }
}

test "every integer of 62 bits is written and read, whatever its prefix" {
    inline for (.{ 3, 4, 5, 6, 7 }) |n| for ([_]u64{ 0, (1 << 32) + 1, (1 << 62) - 1 }) |value| {
        var buffer: [max_int_len]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try writeInt(&w, 0, n, value);
        var pos: usize = 0;
        try expect.equal(value, try readInt(w.buffered(), &pos, n));
        try expect.equal(w.end, pos);
    };
}

test "an integer cut short is told from one that is too large" {
    var pos: usize = 0;
    try expect.failure(error.Truncated, readInt(&.{}, &pos, 5));
    try expect.failure(error.Truncated, readInt(&.{ 0x1f, 0x9a }, &pos, 5));
    pos = 0;
    const large: [11]u8 = @splat(0xff);
    try expect.failure(error.Malformed, readInt(&large, &pos, 7));
}

test "a string starts within a byte, coded when that is shorter" {
    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    // 'e' is five bits of the code, '`' fifteen.
    try writeString(&w, 0x20, 3, "eeeeeeee");
    try expect.equal(textLen(3, "eeeeeeee"), w.end);
    try expect.equal(0x2d, buffer[0]);
    try writeString(&w, 0x20, 3, "``");
    try expect.equalSlices(u8, &.{ 0x22, '`', '`' }, w.buffered()[6..]);
    var pos: usize = 0;
    var out: [8]u8 = undefined;
    const coded: Literal = try .read(w.buffered(), &pos, 3);
    try testing.expectEqualStrings("eeeeeeee", try coded.decode(&out));
    try expect.equal(8, try coded.decodedLen());
    try expect.failure(error.NoSpaceLeft, coded.decode(out[0..7]));
    const plain: Literal = try .read(w.buffered(), &pos, 3);
    try testing.expectEqualStrings("``", try plain.decode(&out));
    try expect.failure(error.NoSpaceLeft, plain.decode(out[0..1]));
    pos = 0;
    try expect.failure(error.Truncated, Literal.read(w.buffered()[0..5], &pos, 3));
}
