//! The reader and the writer a connection keeps over its socket, each on a buffer of the pool that
//! the connection gives it and takes back between messages.
const std = @import("std");
const aegis = @import("aegis");
const BufferPool = @import("BufferPool.zig");

const Io = std.Io;

/// The reader of `Owner`, kept in its field `input`. `fill` reads some bytes into the buffers, at
/// least one.
pub fn Reader(comptime Owner: type, comptime fill: fn (*Owner, [][]u8) Io.Reader.Error!usize) type {
    return struct {
        interface: Io.Reader,
        /// The pool buffer the interface reads into, as the pool gave it.
        pooled: BufferPool.Buffer,

        const Self = @This();

        pub fn init(buffer: BufferPool.Buffer) Self {
            return .{ .interface = .{ .vtable = &.{ .stream = stream, .readVec = readVec }, .buffer = buffer, .seek = 0, .end = 0 }, .pooled = buffer };
        }

        /// Read into `buffer` from now on, the reader having none.
        pub fn give(self: *Self, buffer: BufferPool.Buffer) void {
            aegis.assert.invariant(self.pooled.len == 0, "self.pooled.len == 0");
            self.pooled = buffer;
            self.interface.buffer = buffer;
        }

        /// The reader's buffer, for the pool: the reader is left with none,
        /// and what it held unread is dropped.
        pub fn reclaim(self: *Self) BufferPool.Buffer {
            const buffer = self.pooled;
            self.pooled = &.{};
            self.interface.buffer = &.{};
            self.interface.seek = 0;
            self.interface.end = 0;
            return buffer;
        }

        fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            const dest = limit.slice(try w.writableSliceGreedy(1));
            var data: [1][]u8 = .{dest};
            const n = try readVec(r, &data);
            w.advance(n);
            return n;
        }

        fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const self: *Self = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on such a reader's interface
            const owner: *Owner = @alignCast(@fieldParentPtr("input", self)); // safe: such a reader lives only in an Owner's `input`
            var iovecs: [8][]u8 = undefined;
            const dest_n, const data_size = try r.writableVector(&iovecs, data);
            const n = try fill(owner, iovecs[0..dest_n]);
            if (n > data_size) {
                r.end += n - data_size;
                return data_size;
            }
            return n;
        }
    };
}

/// The writer of `Owner`, kept in its field `output`. `drain` is its vtable's.
pub fn Writer(comptime Owner: type, comptime drain: fn (*Io.Writer, []const []const u8, usize) Io.Writer.Error!usize) type {
    return struct {
        interface: Io.Writer,
        /// The pool buffer the interface writes through, as the pool gave it.
        pooled: BufferPool.Buffer,

        const Self = @This();

        pub fn init(buffer: BufferPool.Buffer) Self {
            return .{ .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer }, .pooled = buffer };
        }

        /// Write through `buffer` from now on, the writer having none.
        pub fn give(self: *Self, buffer: BufferPool.Buffer) void {
            aegis.assert.invariant(self.pooled.len == 0, "self.pooled.len == 0");
            self.pooled = buffer;
            self.interface.buffer = buffer;
        }

        /// The writer's buffer, for the pool: the writer is left with none,
        /// and what it held unsent is dropped.
        pub fn reclaim(self: *Self) BufferPool.Buffer {
            const buffer = self.pooled;
            self.pooled = &.{};
            self.interface.buffer = &.{};
            self.interface.end = 0;
            return buffer;
        }

        /// The connection whose writer `w` is the interface of.
        pub fn ownerOf(w: *Io.Writer) *Owner {
            const self: *Self = @alignCast(@fieldParentPtr("interface", w)); // safe: a drain is installed only on such a writer's interface
            return @alignCast(@fieldParentPtr("output", self)); // safe: such a writer lives only in an Owner's `output`
        }
    };
}
