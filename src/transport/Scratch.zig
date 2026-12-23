//! Memory for what handling one request makes and drops at its end: an arena
//! over a pooled buffer, and over the allocator past it, so that a request
//! of ordinary size allocates nothing.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const BufferPool = @import("BufferPool.zig");

const Scratch = @This();

pool: *BufferPool,
buffer: BufferPool.Buffer,
first: std.heap.BufferFirstAllocator,
arena: std.heap.ArenaAllocator,

/// Made in place, and not to be moved: its arena points at it.
pub fn init(s: *Scratch, io: Io, pool: *BufferPool, class: BufferPool.Class, gpa: Allocator) Allocator.Error!void {
    s.pool = pool;
    s.buffer = try pool.acquire(io, class);
    s.first = .init(s.buffer, gpa);
    s.arena = .init(s.first.allocator());
}

pub fn deinit(s: *Scratch, io: Io) void {
    s.arena.deinit();
    s.pool.release(io, s.buffer);
    s.* = undefined;
}

pub fn allocator(s: *Scratch) Allocator {
    return s.arena.allocator();
}

test "what a scratch cannot hold in its buffer comes from the allocator, and all of it goes back" {
    const testing = std.testing;
    const io = @import("../testing/io.zig").io();
    var pool: BufferPool = .init(testing.allocator, 1);
    defer pool.deinit(io);
    var scratch: Scratch = undefined;
    try scratch.init(io, &pool, .small, testing.allocator);
    defer scratch.deinit(io);
    for ([_]usize{ 100, 1000, 100_000, 100 }, 0..) |n, i| {
        const bytes = try scratch.allocator().alloc(u8, n);
        @memset(bytes, @intCast(i));
    }
}
