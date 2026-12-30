//! The Huffman code of RFC 7541 Appendix B, which HPACK and QPACK write
//! their strings in. Text is decoded four bits at a time, by a state machine
//! made at compile time from the code table.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const codes = @import("huffman/codes.zig").codes;

/// Why a string is not read.
pub const Error = error{
    /// Not the code: EOS within the string, or an end that is not up to
    /// seven one bits.
    InvalidCode,
    /// It decodes to more than the buffer holds.
    NoSpaceLeft,
};

/// The four-bit Huffman decoder: for each state (an inner node of the code
/// tree) and nibble, the state after it, the symbol it ends if one, and
/// whether a string may end there (only on padding of all-ones bits,
/// fewer than eight).
const Step = packed struct(u32) {
    next: u8,
    symbol: u8,
    emits: bool,
    accept: bool,
    fail: bool,
    _: u13 = 0,
};

const decode_table: [256][16]Step = blk: {
    @setEvalBranchQuota(2_000_000);
    // The tree: node 0 the root; children[node][bit], a leaf as 256 + symbol.
    var children: [256][2]u16 = @splat(.{ 0xffff, 0xffff });
    var nodes: usize = 1;
    for (codes, 0..) |entry, symbol| {
        const code, const len = entry;
        var node: usize = 0;
        var bit: usize = len;
        while (bit > 0) {
            bit -= 1;
            const b = (code >> @intCast(bit)) & 1;
            if (bit == 0) {
                children[node][b] = 256 + symbol;
            } else {
                if (children[node][b] == 0xffff) {
                    children[node][b] = nodes;
                    nodes += 1;
                }
                node = children[node][b];
            }
        }
    }
    // Which nodes are on the all-ones path from the root, and how deep.
    var ones_depth: [256]u8 = @splat(0xff);
    var n: usize = 0;
    var depth: u8 = 0;
    while (true) {
        ones_depth[n] = depth;
        const next = children[n][1];
        if (next >= 256) break;
        n = next;
        depth += 1;
    }
    var table: [256][16]Step = undefined;
    for (0..256) |state| for (0..16) |nibble| {
        var node: usize = state;
        var step: Step = .{ .next = 0, .symbol = 0, .emits = false, .accept = false, .fail = false };
        for (0..4) |i| {
            const b = (nibble >> @intCast(3 - i)) & 1;
            const child = children[node][b];
            if (child == 0xffff) {
                step.fail = true;
                break;
            }
            if (child >= 256) {
                if (child == 256 + 256) {
                    // EOS in a string is an error.
                    step.fail = true;
                    break;
                }
                step.symbol = @intCast(child - 256);
                step.emits = true;
                node = 0;
            } else node = child;
        }
        step.next = @intCast(node);
        step.accept = ones_depth[node] < 8;
        table[state][nibble] = step;
    };
    break :blk table;
};

/// Decode `in` to the front of `out`; the bytes written.
pub fn decode(in: []const u8, out: []u8) Error!usize {
    return read(in, .keep, out);
}

/// The bytes `in` decodes to.
pub fn decodedLen(in: []const u8) error{InvalidCode}!usize {
    return read(in, .count, &.{}) catch |err| return switch (err) {
        error.InvalidCode => error.InvalidCode,
        error.NoSpaceLeft => aegis.assert.never("counting writes nothing"),
    };
}

/// Decode `in` into `out`, or, for `.count`, only count the bytes it decodes
/// to.
fn read(in: []const u8, comptime what: enum { keep, count }, out: []u8) Error!usize {
    var state: u8 = 0;
    var accept = true;
    var n: usize = 0;
    for (in) |byte| {
        for ([_]u4{ @intCast(byte >> 4), @intCast(byte & 0xf) }) |nibble| {
            const step = decode_table[state][nibble];
            if (step.fail) return error.InvalidCode;
            if (step.emits) {
                if (what == .keep) {
                    if (n == out.len) return error.NoSpaceLeft;
                    out[n] = step.symbol;
                }
                n += 1;
            }
            state = step.next;
            accept = step.accept;
        }
    }
    if (!accept) return error.InvalidCode;
    return n;
}

/// The bytes `text` takes in the code.
pub fn encodedLen(text: []const u8) usize {
    var bits: usize = 0;
    for (text) |c| bits += codes[c][1];
    return (bits + 7) / 8;
}

/// Write `text` in the code, padded with ones.
pub fn encode(w: *Io.Writer, text: []const u8) Io.Writer.Error!void {
    var acc: u64 = 0;
    var bits: u7 = 0;
    for (text) |c| {
        const code, const len = codes[c];
        acc = (acc << len) | code;
        bits += len;
        while (bits >= 8) {
            bits -= 8;
            try w.writeByte(@truncate(acc >> @intCast(bits)));
        }
    }
    if (bits > 0) try w.writeByte(@truncate((acc << @intCast(8 - bits)) | (@as(u64, 0xff) >> @intCast(bits))));
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a string is written as RFC 7541 C.4.1 has it, and read back" {
    const coded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try encode(&w, "www.example.com");
    try expect.equalSlices(u8, &coded, w.buffered());
    try expect.equal(coded.len, encodedLen("www.example.com"));
    var out: [15]u8 = undefined;
    try testing.expectEqualStrings("www.example.com", out[0..try decode(&coded, &out)]);
    try expect.equal(out.len, try decodedLen(&coded));
    try expect.failure(error.NoSpaceLeft, decode(&coded, out[0..14]));
}

test "padding that is not ones, padding of a whole byte and EOS are refused" {
    var out: [16]u8 = undefined;
    // '0' is 00000, then three bits of padding: ones, then zeros.
    try expect.equal(1, try decode(&.{0x07}, &out));
    const refused = [_][]const u8{ &.{0x00}, &.{ 0x07, 0xff }, &.{ 0xff, 0xff, 0xff, 0xff } };
    for (refused) |in| {
        try expect.failure(error.InvalidCode, decode(in, &out));
        try expect.failure(error.InvalidCode, decodedLen(in));
    }
}

test "every byte is written and read back" {
    var text: [256]u8 = undefined;
    for (&text, 0..) |*b, i| b.* = @intCast(i); // safe: 256 bytes
    var buffer: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try encode(&w, &text);
    var out: [256]u8 = undefined;
    try expect.equal(text.len, try decode(w.buffered(), &out));
    try expect.equalSlices(u8, &text, &out);
}
