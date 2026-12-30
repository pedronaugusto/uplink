//! Capsules (RFC 9297 §3): what a stream carries after an `Upgrade` or an
//! extended `CONNECT` to a protocol that uses them, over any version of
//! HTTP: a type, a length and a value, one after another. HTTP datagrams go
//! in them where the connection has none of its own.

const std = @import("std");
const varint = @import("varint.zig");
const fields = @import("fields.zig");
const structured = @import("structured.zig");
const Io = std.Io;

/// A capsule's type. A protocol has its own; one that an end does not know
/// it passes over without a word (§3.2).
pub const Type = enum(u62) {
    /// An HTTP datagram (§3.5).
    datagram = 0x00,
    _,
};

/// The most bytes a capsule's type and length take.
pub const max_head_len = 2 * varint.max_len;

/// Write the type and the length of a capsule whose value, `len` bytes, is
/// written after.
pub fn writeHead(w: *Io.Writer, kind: Type, len: u62) Io.Writer.Error!void {
    try varint.write(w, @backingInt(kind));
    try varint.write(w, len);
}

/// Write a capsule whole.
pub fn write(w: *Io.Writer, kind: Type, value: []const u8) Io.Writer.Error!void {
    try writeHead(w, kind, @intCast(value.len)); // safe: a slice is shorter than 2^62
    try w.writeAll(value);
}

/// Reads capsules from a stream's bytes as they come, each value whole. One
/// larger than the reader takes is passed over, however large it says it is.
pub const Reader = struct {
    /// The largest value given whole. The caller keeps the bytes a capsule
    /// has so far, so its buffer holds this and `max_head_len` more.
    max_value: usize,
    /// Private: what is still to come of a value passed over.
    passing: u62 = 0,

    /// What the front of the bytes is.
    pub const Step = struct {
        /// How many bytes are done with, once `what` is.
        used: usize,
        what: union(enum) {
            /// Nothing yet: more bytes are needed after the `used` ones.
            more,
            capsule: struct { kind: Type, value: []const u8 },
            /// One of this type is larger than `max_value`; its value is
            /// passed over.
            too_large: Type,
        },
    };

    /// Read the front of `bytes`, which are all that came and were not used.
    pub fn next(r: *Reader, bytes: []const u8) Step {
        const over: u62 = @min(r.passing, bytes.len);
        r.passing -= over;
        const passed: usize = @intCast(over); // safe: at most the bytes there are
        if (r.passing != 0) return .{ .used = passed, .what = .more };
        var at = passed;
        const kind = varint.read(bytes, &at) catch |err| switch (err) {
            error.Truncated => return .{ .used = passed, .what = .more },
        };
        const len = varint.read(bytes, &at) catch |err| switch (err) {
            error.Truncated => return .{ .used = passed, .what = .more },
        };
        if (len > r.max_value) {
            r.passing = len;
            return .{ .used = at, .what = .{ .too_large = @fromBackingInt(kind) } };
        }
        if (bytes.len - at < len) return .{ .used = passed, .what = .more };
        const value = bytes[at..][0..@intCast(len)]; // safe: within the bytes
        return .{ .used = at + value.len, .what = .{ .capsule = .{ .kind = @fromBackingInt(kind), .value = value } } };
    }

    /// The stream ended, with `left` bytes not used: within a capsule the
    /// message is malformed (§3.3).
    pub fn end(r: *const Reader, left: usize) error{Truncated}!void {
        if (r.passing != 0 or left != 0) return error.Truncated;
    }
};

/// Whether a message's head says, by `Capsule-Protocol: ?1`, that its stream
/// carries capsules (§3.4). Any other value, and one of another type, says
/// nothing; so does the field on more than one line.
pub fn isDeclared(headers: *const fields.Headers) bool {
    var declared = false;
    var seen = false;
    var it = headers.iterator();
    while (it.next()) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "capsule-protocol")) continue;
        if (seen) return false;
        seen = true;
        const value = structured.item(f.value) catch |err| switch (err) {
            error.Malformed => return false,
        };
        declared = switch (value) {
            .boolean => |b| b,
            .integer, .other => false,
        };
    }
    return declared;
}

test {
    _ = varint;
    _ = structured;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a capsule is written, and read once it is whole" {
    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try write(&w, .datagram, "abc");
    try expect.equalSlices(u8, &.{ 0x00, 0x03, 'a', 'b', 'c' }, w.buffered());
    var r: Reader = .{ .max_value = 8 };
    for (0..w.end) |n| {
        const step = r.next(w.buffered()[0..n]);
        try expect.equal(0, step.used);
        try testing.expect(step.what == .more);
        if (n != 0) try expect.failure(error.Truncated, r.end(n));
    }
    const step = r.next(w.buffered());
    try expect.equal(5, step.used);
    try expect.equal(.datagram, step.what.capsule.kind);
    try testing.expectEqualStrings("abc", step.what.capsule.value);
    try r.end(0);
}

test "a value larger than the reader takes is passed over as it comes" {
    var buffer: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try write(&w, @fromBackingInt(0x29), "0123456789");
    try write(&w, .datagram, "x");
    const all = w.buffered();
    var r: Reader = .{ .max_value = 4 };
    var step = r.next(all[0..4]);
    try expect.equal(2, step.used);
    try expect.equal(@as(Type, @fromBackingInt(0x29)), step.what.too_large);
    step = r.next(all[2..4]);
    try expect.equal(2, step.used);
    try testing.expect(step.what == .more);
    try expect.failure(error.Truncated, r.end(0));
    step = r.next(all[4..]);
    try testing.expectEqualStrings("x", step.what.capsule.value);
    try expect.equal(all.len - 4, step.used);
}

test "Capsule-Protocol counts as a boolean that is true, and as nothing else" {
    const cases = [_]struct { []const u8, bool }{
        .{ "?1", true }, .{ "?1;a=2", true }, .{ "?0", false }, .{ "1", false }, .{ "true", false }, .{ "?1, ?1", false }, .{ "", false },
    };
    for (cases) |case| {
        const headers: fields.Headers = .init(&.{.{ .name = "capsule-protocol", .value = case[0] }});
        try expect.equal(case[1], isDeclared(&headers));
    }
    const twice: fields.Headers = .init(&.{ .{ .name = "capsule-protocol", .value = "?1" }, .{ .name = "Capsule-Protocol", .value = "?1" } });
    try testing.expect(!isDeclared(&twice));
    const absent: fields.Headers = .init(&.{});
    try testing.expect(!isDeclared(&absent));
}

test "fuzz: capsules read the same however their bytes are cut" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ &.{ 0x00, 0x03, 'a', 'b', 'c', 0x29, 0x0a, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x00, 0x00 }, &.{ 0x40, 0x00, 0x40, 0x01, 'x' } };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var buf: [128]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 32);
            var whole: Reader = .{ .max_value = 8 };
            var cut: Reader = .{ .max_value = 8 };
            var at: usize = 0;
            var cut_at: usize = 0;
            while (true) {
                const step = whole.next(bytes[at..]);
                at += step.used;
                // The same step, from bytes that come a few at a time.
                var came = cut_at;
                const same: Reader.Step = while (true) {
                    const got = cut.next(bytes[cut_at..came]);
                    cut_at += got.used;
                    if (got.what != .more or came == bytes.len) break got;
                    came = @min(bytes.len, came + gen.intRange(s, usize, 1, 5));
                };
                try expect.equal(at, cut_at);
                try expect.equal(std.meta.activeTag(step.what), std.meta.activeTag(same.what));
                switch (step.what) {
                    .more => return,
                    .capsule => |c| {
                        try expect.equal(c.kind, same.what.capsule.kind);
                        try expect.equalSlices(u8, c.value, same.what.capsule.value);
                    },
                    .too_large => |kind| try expect.equal(kind, same.what.too_large),
                }
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}
