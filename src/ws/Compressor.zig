//! A message's compressor (permessage-deflate, RFC 7692), whose window and
//! tables take over 200 KiB. A connection whose messages each start with a
//! fresh history holds one only while it writes a message: a server's
//! connections take theirs from the few its pool keeps, so many idle ones
//! hold none.

const std = @import("std");
const aegis = @import("aegis");
const warp = @import("warp");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const Compressor = @This();

gpa: Allocator,
shape: Shape,
deflate: warp.Deflate,
/// Private: the next free one, while a pool keeps it.
next: ?*Compressor = null,

/// What a compressor is made for, and may be used again for.
pub const Shape = struct {
    level: u4,
    window_bits: u4,

    fn eql(a: Shape, b: Shape) bool {
        return a.level == b.level and a.window_bits == b.window_bits;
    }
};

pub fn create(gpa: Allocator, shape: Shape) Allocator.Error!*Compressor {
    const c = try gpa.create(Compressor);
    errdefer gpa.destroy(c);
    c.* = .{
        .gpa = gpa,
        .shape = shape,
        .deflate = warp.Deflate.init(gpa, .{ .level = shape.level, .max_level = shape.level, .container = .raw, .window_bits = shape.window_bits }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidOptions => aegis.assert.never("the window is at least 9 bits and the hash bits are warp's own"),
        },
    };
    return c;
}

pub fn destroy(c: *Compressor) void {
    c.deflate.deinit();
    c.gpa.destroy(c);
}

/// Compressors kept for the next message, whichever connection's it is.
pub const Pool = struct {
    gpa: Allocator,
    /// The most kept.
    max_free: u32,
    /// Private: those kept, reached only through the lock beside them.
    free: aegis.BlockingGuarded(Free),

    const Free = struct { first: ?*Compressor = null, count: u32 = 0 };

    pub fn init(gpa: Allocator, max_free: u32) Pool {
        return .{ .gpa = gpa, .max_free = max_free, .free = .init(.{}) };
    }

    /// Free those kept. One still out is freed by its connection.
    pub fn deinit(p: *Pool, io: Io) void {
        var held = p.free.acquireUncancelable(io);
        var at = held.value().first;
        while (at) |c| {
            at = c.next;
            c.destroy();
        }
        held.deinit(io);
        p.* = undefined;
    }

    /// One of `shape` with no history.
    pub fn take(p: *Pool, io: Io, shape: Shape) Allocator.Error!*Compressor {
        {
            var held = p.free.acquireUncancelable(io);
            defer held.deinit(io);
            const free = held.value();
            var at = &free.first;
            while (at.*) |c| : (at = &c.next) {
                if (!c.shape.eql(shape)) continue;
                at.* = c.next;
                free.count -= 1;
                return c;
            }
        }
        return create(p.gpa, shape);
    }

    /// Give `c` back, whatever it holds: kept when there is room, freed
    /// otherwise.
    pub fn give(p: *Pool, io: Io, c: *Compressor) void {
        c.deflate.reset(.nothing);
        {
            var held = p.free.acquireUncancelable(io);
            defer held.deinit(io);
            const free = held.value();
            if (free.count < p.max_free) {
                c.next = free.first;
                free.first = c;
                free.count += 1;
                return;
            }
        }
        c.destroy();
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

test "a pool hands back a compressor of the shape asked for, and keeps no more than it may" {
    const io = test_io.io();
    var pool: Pool = .init(testing.allocator, 2);
    defer pool.deinit(io);
    const large: Shape = .{ .level = 6, .window_bits = 15 };
    const small: Shape = .{ .level = 1, .window_bits = 9 };
    const a = try pool.take(io, large);
    const b = try pool.take(io, small);
    const c = try pool.take(io, large);
    pool.give(io, a);
    pool.give(io, b);
    // Past the two kept: freed, as the testing allocator checks.
    pool.give(io, c);
    try expect.equal(a, try pool.take(io, large));
    try expect.equal(b, try pool.take(io, small));
    pool.give(io, a);
    pool.give(io, b);
}
