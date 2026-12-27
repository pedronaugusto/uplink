//! Buffers of the server's pool, each larger than the one before it and so
//! one of a size at most, all kept until `release`.
const std = @import("std");
const Io = std.Io;
const BufferPool = @import("../transport/BufferPool.zig");

const Borrowed = @This();

buffers: [std.enums.values(BufferPool.Class).len]BufferPool.Buffer = @splat(&.{}),
count: usize = 0,

pub fn last(b: *const Borrowed) BufferPool.Buffer {
    return if (b.count == 0) &.{} else b.buffers[b.count - 1];
}

/// The last buffer when it holds `len` bytes, else a larger one.
pub fn holding(b: *Borrowed, pool: *BufferPool, io: Io, len: usize) error{OutOfMemory}!BufferPool.Buffer {
    const current = b.last();
    if (current.len >= len) return current;
    const class = BufferPool.Class.fitting(len) orelse return error.OutOfMemory;
    const larger = try pool.acquire(io, class);
    b.buffers[b.count] = larger;
    b.count += 1;
    return larger;
}

pub fn release(b: *Borrowed, pool: *BufferPool, io: Io) void {
    for (b.buffers[0..b.count]) |buffer| pool.release(io, buffer);
    b.* = .{};
}
