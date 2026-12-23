//! The data that came for one HTTP/2 stream and waits for its reader, both
//! ends'. It starts in a buffer of the pool's and grows, up to the window the
//! peer was given, only when what no one has read yet does not fit: a small
//! body costs a pooled buffer however large the window is.
//!
//! Everything here is called under the connection's lock. A reader takes
//! bytes in two steps, so that it can write them elsewhere with the lock let
//! go: `lend` gives the bytes at the front, which stay where they are until
//! `take`, data that comes meanwhile and the ring's growth included.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const BufferPool = @import("BufferPool.zig");

const Ring = @This();

/// The bytes held.
len: usize = 0,
/// Private: where they are, and where they start.
buffer: BufferPool.Buffer = &.{},
start: usize = 0,
/// Private: the buffer a reader has bytes of, which the ring may have grown
/// out of since.
lent: ?BufferPool.Buffer = null,

/// The bytes at the front that lie in one piece, at most `most`, for the ring's
/// one reader. `take` is owed, whatever becomes of them.
pub fn lend(r: *Ring, most: usize) []const u8 {
    aegis.assert.invariant(r.lent == null and r.len != 0, "r.lent == null and r.len != 0");
    r.lent = r.buffer;
    return r.buffer[r.start..][0..@min(r.len, r.buffer.len - r.start, most)];
}

/// The reader is done with what `lend` gave it, and took `n` bytes of it.
pub fn take(r: *Ring, pool: *BufferPool, io: Io, n: usize) void {
    const lent = r.lent.?;
    r.lent = null;
    if (lent.ptr != r.buffer.ptr) pool.release(io, lent);
    r.len -= n;
    r.start = if (r.len == 0) 0 else (r.start + n) % r.buffer.len;
}

/// Add `bytes`, growing to `window` at most, which the peer keeps what is
/// unread within. `expected` is how much the stream may bring in all, as far
/// as it is known: a hint for the first buffer.
pub fn append(r: *Ring, pool: *BufferPool, io: Io, bytes: []const u8, expected: u64, window: usize) Allocator.Error!void {
    if (bytes.len == 0) return;
    const needed = r.len + bytes.len;
    aegis.assert.invariant(needed <= window, "needed <= window");
    if (needed > r.buffer.len) try r.grow(pool, io, needed, expected, window);
    const at = (r.start + r.len) % r.buffer.len;
    const first = @min(bytes.len, r.buffer.len - at);
    @memcpy(r.buffer[at..][0..first], bytes[0..first]);
    @memcpy(r.buffer[0 .. bytes.len - first], bytes[first..]);
    r.len = needed;
}

fn grow(r: *Ring, pool: *BufferPool, io: Io, needed: usize, expected: u64, window: usize) Allocator.Error!void {
    // Doubled, so that a body no one reads is copied a bounded number of
    // times; the peer's word alone claims no more than a pooled buffer.
    const hint: usize = @intCast(@min(expected, BufferPool.Class.large.len()));
    const room = @min(window, @max(needed, 2 * r.buffer.len, hint));
    const larger = try pool.atLeast(io, room);
    if (r.len != 0) {
        const first = @min(r.len, r.buffer.len - r.start);
        @memcpy(larger[0..first], r.buffer[r.start..][0..first]);
        @memcpy(larger[first..r.len], r.buffer[0 .. r.len - first]);
    }
    const old = r.buffer;
    r.buffer = larger;
    r.start = 0;
    // One a reader has bytes of goes back when it is done with them.
    if (old.len != 0 and (r.lent == null or r.lent.?.ptr != old.ptr)) pool.release(io, old);
}

/// Give the buffer back; no reader may have bytes of it.
pub fn deinit(r: *Ring, pool: *BufferPool, io: Io) void {
    aegis.assert.invariant(r.lent == null, "r.lent == null");
    if (r.buffer.len != 0) pool.release(io, r.buffer);
    r.* = undefined;
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

test "a ring starts in a pooled buffer, grows with what is unread, and gives its bytes in order" {
    const io = test_io.io();
    var pool: BufferPool = .init(testing.allocator, 4);
    defer pool.deinit(io);
    var ring: Ring = .{};
    defer ring.deinit(&pool, io);
    const window = 1 << 20;
    try ring.append(&pool, io, "small", 5, window);
    try expect.equal(BufferPool.Class.small.len(), ring.buffer.len);

    // Frames of an odd size in, reads of another out, less of them than come.
    var piece: [5000]u8 = undefined;
    var written: usize = 0;
    var read: usize = 0;
    try testing.expectEqualStrings("small", ring.lend(100));
    ring.take(&pool, io, 5);
    while (written + piece.len <= 600_000) {
        for (&piece, written..) |*b, i| b.* = @truncate((i *% 7) >> 3);
        try ring.append(&pool, io, &piece, std.math.maxInt(u64), window);
        written += piece.len;
        for (0..2) |_| {
            const got = ring.lend(1100);
            for (got, read..) |b, i| try expect.equal(@as(u8, @truncate((i *% 7) >> 3)), b);
            read += got.len;
            ring.take(&pool, io, got.len);
        }
    }
    try expect.equal(written - read, ring.len);
    while (ring.len != 0) {
        const got = ring.lend(std.math.maxInt(usize));
        for (got, read..) |b, i| try expect.equal(@as(u8, @truncate((i *% 7) >> 3)), b);
        read += got.len;
        ring.take(&pool, io, got.len);
    }
    try expect.equal(written, read);
}

test "bytes a reader has stay as they are while the ring grows out of their buffer, more than once" {
    const io = test_io.io();
    var pool: BufferPool = .init(testing.allocator, 4);
    defer pool.deinit(io);
    var ring: Ring = .{};
    defer ring.deinit(&pool, io);
    const window = 1 << 20;
    const more: [16 << 10]u8 = @splat('m');
    try ring.append(&pool, io, "the reader's", 0, window);
    const lent = ring.lend(std.math.maxInt(usize));
    for (0..20) |_| try ring.append(&pool, io, &more, 0, window);
    try testing.expectEqualStrings("the reader's", lent);
    // A write that failed takes nothing.
    ring.take(&pool, io, 0);
    try testing.expectEqualStrings("the reader's", ring.lend(12));
    ring.take(&pool, io, 12);
    try expect.equal(20 * more.len, ring.len);
    const rest = ring.lend(std.math.maxInt(usize));
    try testing.expect(std.mem.allEqual(u8, rest, 'm'));
    ring.take(&pool, io, rest.len);
}
