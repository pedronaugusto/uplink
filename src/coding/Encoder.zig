//! A body put under one coding as it is written, through warp's streaming
//! encoders: gzip and deflate (zlib) by warp's DEFLATE, zstd by warp's
//! Zstandard with a checksum in every frame, Brotli by warp's Brotli.
//!
//! An encoder and everything it writes through lives in one block of
//! memory, taken from a `Pool` that keeps blocks for the next body: the
//! codec's tables and window, the input it stages, and the output it
//! hands on in pieces. Brotli's encoder grows its own buffers, which its
//! block keeps and its next body reuses. So a server compressing its
//! responses allocates nothing once it is warm.
//!
//! A program compiles the codecs it names and no others: a pool works through
//! `Codecs`, made by `offer` from the codings at compile time. warp's encoders are
//! most of a program's code where they are compiled (zstd's matchers alone are 39
//! specializations), and a server that offered every coding at run time carried all
//! four into every program that linked it, compressing or not: 9% of what LLVM was
//! handed for relic's test binary, which compresses nothing (consolidate-4, 2026-12-15).

const std = @import("std");
const place = @import("../place.zig");
const aegis = @import("aegis");
const warp = @import("warp");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const ContentCoding = @import("uplink.wire").coding.ContentCoding;

const Encoder = @This();

coding: Coding,
/// Private: the codec work, of the codings the pool offers.
codecs: *const Codecs,
/// Private: the codec's state, in the block before this value.
state: State,
/// Private: the codec's writer, staging input.
writer_: Writer,
/// Private: the block this encoder lives in.
block: []align(64) u8,

/// The codings an encoder writes.
pub const Coding = enum {
    gzip,
    deflate,
    zstd,
    br,

    /// The coding's name in `Content-Encoding`.
    pub fn name(c: Coding) []const u8 {
        return @tagName(c);
    }

    /// The content coding it is.
    pub fn content(c: Coding) ContentCoding {
        return switch (c) {
            .gzip => .gzip,
            .deflate => .deflate,
            .zstd => .zstd,
            .br => .br,
        };
    }
};

const State = union { flate: warp.Deflate, zstd: warp.zstd.Compress, brotli: warp.brotli.Compress };
const Writer = union { flate: warp.Deflate.Writer, zstd: warp.zstd.Compress.Writer, brotli: warp.brotli.Compress.Writer };

/// How hard each coding works.
pub const Settings = struct {
    /// 1-9, zlib's scale.
    deflate_level: u4 = 5,
    zstd_level: i32 = 3,
    /// The window a zstd frame names, 2^this: a decoder keeps that much,
    /// and browsers take at most 8 MiB (RFC 9659).
    zstd_window_log: u5 = 20,
    /// 0-11, Brotli's scale: 11, its default, is for bodies compressed once
    /// and kept, far too slow for a response written as it is asked for.
    brotli_quality: u4 = 5,
    /// The window a Brotli stream names, 2^this: a decoder keeps that much.
    brotli_window_bits: u5 = 20,
};

/// The input staged before it is encoded.
const stage_len = 4096;

fn deflateOptions(s: Settings, container: warp.Container) warp.Deflate.Options {
    return .{ .level = s.deflate_level, .max_level = s.deflate_level, .container = container };
}

fn zstdOptions(s: Settings) warp.zstd.Compress.Options {
    return .{ .level = s.zstd_level, .tuning = .{ .window_log = s.zstd_window_log }, .frame = .{ .checksum = true, .content_size = false } };
}

fn brotliOptions(s: Settings) warp.brotli.Compress.Options {
    return .{ .quality = s.brotli_quality, .window_bits = s.brotli_window_bits };
}

/// The codec's part of a block for `coding`: none for Brotli, whose encoder
/// holds its own.
fn codecLenOf(comptime coding: Coding, s: Settings) usize {
    const n = switch (coding) {
        .gzip => warp.Deflate.memory(deflateOptions(s, .gzip)),
        .deflate => warp.Deflate.memory(deflateOptions(s, .zlib)),
        .zstd => warp.zstd.Compress.memory(zstdOptions(s)),
        .br => 0,
    };
    return std.mem.alignForward(usize, n, 64);
}

fn blockLen(codecs: *const Codecs, s: Settings, coding: Coding) usize {
    return std.mem.alignForward(usize, codecs.codec_len(s, coding) + stage_len, @alignOf(Encoder)) + @sizeOf(Encoder);
}

/// Start `e` as a `coding` encoder in its block, onto `output`. `kept`: the block was
/// given back before, and a Brotli encoder in it starts over on the buffers it grew.
fn startOf(comptime coding: Coding, p: *Pool, e: *Encoder, memory: []align(64) u8, stage: *[stage_len]u8, output: *Io.Writer, kept: bool) Allocator.Error!void {
    switch (coding) {
        .gzip, .deflate => {
            e.state = .{ .flate = warp.Deflate.initBuffer(memory, deflateOptions(p.settings, if (coding == .gzip) .gzip else .zlib)) catch aegis.assert.never("the codec memory is what Deflate.memory asks for these options") };
            e.writer_ = .{ .flate = warp.Deflate.Writer.init(&e.state.flate, output, stage) catch aegis.assert.never("the stage is stage_len, the 4 KiB a Deflate writer needs") };
        },
        .zstd => {
            e.state = .{ .zstd = warp.zstd.Compress.initBuffer(memory, zstdOptions(p.settings)) catch aegis.assert.never("the codec memory is what zstd.Compress.memory asks for these options") };
            e.writer_ = .{ .zstd = .init(&e.state.zstd, output, stage) };
        },
        .br => {
            if (kept) {
                e.state.brotli.reset(brotliOptions(p.settings)) catch |err| {
                    p.free(e.block, coding);
                    return err;
                };
            } else {
                e.state = .{ .brotli = warp.brotli.Compress.init(p.gpa, brotliOptions(p.settings)) catch |err| {
                    p.gpa.free(e.block);
                    return err;
                } };
            }
            e.writer_ = .{ .brotli = .init(&e.state.brotli, output, stage) };
        },
    }
}

fn finishOf(comptime coding: Coding, e: *Encoder) Io.Writer.Error!void {
    return switch (coding) {
        .gzip, .deflate => e.writer_.flate.finish(),
        .zstd => e.writer_.zstd.finish(),
        .br => e.writer_.brotli.finish(),
    };
}

/// What an encoder of `coding` holds outside its block: Brotli's grown buffers.
fn dropOf(comptime coding: Coding, e: *Encoder) void {
    if (coding == .br) e.state.brotli.deinit();
}

/// The codec work of the codings a pool offers, compiled for those alone (`offer`).
pub const Codecs = struct {
    /// The codings offered, the server's preference first.
    offered: []const Coding,
    /// Private: the codec's part of a block.
    codec_len: *const fn (s: Settings, coding: Coding) usize,
    /// Private: start an encoder in its block.
    start: *const fn (p: *Pool, e: *Encoder, memory: []align(64) u8, stage: *[stage_len]u8, output: *Io.Writer, kept: bool) Allocator.Error!void,
    /// Private: end an encoder's stream.
    finish: *const fn (e: *Encoder) Io.Writer.Error!void,
    /// Private: free what an encoder holds outside its block.
    drop: *const fn (e: *Encoder) void,
};

/// The codec work of `codings`, each named once, the preferred first: a program
/// compiles these codecs and no others.
pub fn offer(comptime codings: []const Coding) *const Codecs {
    comptime {
        if (codings.len == 0) @compileError("offer at least one coding");
        for (codings, 0..) |a, i| for (codings[i + 1 ..]) |b| if (a == b) @compileError("each coding is offered once: " ++ @tagName(a));
    }
    const Offered = struct {
        const list = codings[0..codings.len].*;
        fn offers(comptime c: Coding) bool {
            return std.mem.findScalar(Coding, codings, c) != null;
        }
        fn codecLenOffered(s: Settings, coding: Coding) usize {
            return switch (coding) {
                inline else => |c| if (comptime offers(c)) codecLenOf(c, s) else notOffered(),
            };
        }
        fn startOffered(p: *Pool, e: *Encoder, memory: []align(64) u8, stage: *[stage_len]u8, output: *Io.Writer, kept: bool) Allocator.Error!void {
            return switch (e.coding) {
                inline else => |c| if (comptime offers(c)) startOf(c, p, e, memory, stage, output, kept) else notOffered(),
            };
        }
        fn finishOffered(e: *Encoder) Io.Writer.Error!void {
            return switch (e.coding) {
                inline else => |c| if (comptime offers(c)) finishOf(c, e) else notOffered(),
            };
        }
        fn dropOffered(e: *Encoder) void {
            switch (e.coding) {
                inline else => |c| if (comptime offers(c)) dropOf(c, e) else notOffered(),
            }
        }
        fn notOffered() noreturn {
            aegis.assert.never("a pool makes encoders of the codings it offers alone");
        }
        const codecs: Codecs = .{ .offered = &list, .codec_len = codecLenOffered, .start = startOffered, .finish = finishOffered, .drop = dropOffered };
    };
    return &Offered.codecs;
}

/// The encoder's writer: what is written to it is encoded onto the
/// output it was started with.
pub fn writer(e: *Encoder) *Io.Writer {
    return switch (e.coding) {
        .gzip, .deflate => &e.writer_.flate.interface,
        .zstd => &e.writer_.zstd.interface,
        .br => &e.writer_.brotli.interface,
    };
}

/// Encode everything written and end the stream, its trailer and
/// checksum written to the output.
pub fn finish(e: *Encoder) Io.Writer.Error!void {
    return e.codecs.finish(e);
}

/// The encoders at work, a bounded number of them, and the blocks kept for the
/// next bodies.
pub const Pool = struct {
    gpa: Allocator,
    /// The codings it makes encoders of, and their code.
    codecs: *const Codecs,
    settings: Settings,
    /// Private: the free blocks, reached only through the lock beside them.
    lists: aegis.BlockingGuarded(Lists),
    /// The most free blocks kept of each coding.
    max_free: u32,
    /// The most encoders at work at once, whatever their codings.
    max_out: u32,

    const Lists = struct {
        out: u32 = 0,
        free: [codings]?*Node = @splat(null),
        counts: [codings]u32 = @splat(0),
    };
    const codings = std.enums.values(Coding).len;
    /// A free block's first bytes: the next free one, and the block itself.
    const Node = struct { next: ?*Node, block: []align(64) u8 };

    pub fn init(gpa: Allocator, codecs: *const Codecs, settings: Settings, max_free: u32, max_out: u32) Pool {
        return .{ .gpa = gpa, .codecs = codecs, .settings = settings, .lists = .init(.{}), .max_free = max_free, .max_out = max_out };
    }

    /// Free every kept block. Encoders still out must not be given back.
    pub fn deinit(p: *Pool, io: Io) void {
        var held = p.lists.acquireUncancelable(io);
        const lists = held.value();
        for (&lists.free, 0..) |*head, i| {
            // Only an offered coding has blocks, and only its length is known.
            while (head.*) |node| {
                head.* = node.next;
                aegis.assert.invariant(node.block.len == blockLen(p.codecs, p.settings, @fromBackingInt(@intCast(i))), "node.block.len == len");
                p.free(node.block, @fromBackingInt(@intCast(i)));
            }
        }
        held.deinit(io);
        p.* = undefined;
    }

    /// Free a block that is kept or given back, what its encoder holds with it.
    fn free(p: *Pool, block: []align(64) u8, coding: Coding) void {
        const e = place.one(Encoder, block, block.len - @sizeOf(Encoder));
        aegis.assert.invariant(e.coding == coding, "a block's encoder is of the coding it is kept under");
        p.codecs.drop(e);
        p.gpa.free(block);
    }

    /// An encoder for `coding`, one the pool offers, writing onto `output`, in a
    /// kept block when there is one. `AllAtWork` past `max_out`.
    pub fn acquire(p: *Pool, io: Io, coding: Coding, output: *Io.Writer) (Allocator.Error || error{AllAtWork})!*Encoder {
        aegis.assert.invariant(std.mem.findScalar(Coding, p.codecs.offered, coding) != null, "the pool offers the coding asked for");
        const len = blockLen(p.codecs, p.settings, coding);
        const kept: ?[]align(64) u8 = taken: {
            var held = p.lists.acquireUncancelable(io);
            defer held.deinit(io);
            const lists = held.value();
            if (lists.out >= p.max_out) return error.AllAtWork;
            lists.out += 1;
            const i = @backingInt(coding);
            if (lists.free[i]) |node| {
                lists.free[i] = node.next;
                lists.counts[i] -= 1;
                aegis.assert.invariant(node.block.len == len, "node.block.len == len");
                break :taken node.block;
            }
            break :taken null;
        };
        errdefer p.left(io);
        const block: []align(64) u8 = kept orelse try p.gpa.alignedAlloc(u8, .@"64", len);
        const codec = p.codecs.codec_len(p.settings, coding);
        const e = place.one(Encoder, block, len - @sizeOf(Encoder));
        e.coding = coding;
        e.codecs = p.codecs;
        e.block = block;
        try p.codecs.start(p, e, block[0..codec], block[codec..][0..stage_len], output, kept != null);
        return e;
    }

    /// One encoder fewer is at work: it could not be made.
    fn left(p: *Pool, io: Io) void {
        var held = p.lists.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().out -= 1;
    }

    /// Give `e`'s block back: kept when there is room, freed otherwise.
    pub fn release(p: *Pool, io: Io, e: *Encoder) void {
        const block = e.block;
        const i = @backingInt(e.coding);
        {
            var held = p.lists.acquireUncancelable(io);
            defer held.deinit(io);
            const lists = held.value();
            lists.out -= 1;
            if (lists.counts[i] < p.max_free) {
                const node = place.one(Node, block, 0);
                node.* = .{ .next = lists.free[i], .block = block };
                lists.free[i] = node;
                lists.counts[i] += 1;
                return;
            }
        }
        p.free(block, e.coding);
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

test "Brotli encoders past what the pool keeps are freed with what they grew" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var pool: Pool = .init(gpa, offer(&.{.br}), .{}, 1, 2);
    defer pool.deinit(io);
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const a = try pool.acquire(io, .br, &out.writer);
    const b = try pool.acquire(io, .br, &out.writer);
    try a.writer().writeAll("first");
    try b.writer().writeAll("second");
    pool.release(io, a);
    pool.release(io, b);
}

test "a pool has so many encoders at work and no more, one that could not be made not counted" {
    const io = test_io.io();
    var memory: testing.FailingAllocator = .init(testing.allocator, .{});
    var pool: Pool = .init(memory.allocator(), offer(&.{ .gzip, .br }), .{}, 1, 2);
    defer pool.deinit(io);
    var out: Io.Writer.Discarding = .init(&.{});
    for ([_]Coding{ .gzip, .br }) |coding| for (0..3) |_| {
        memory.fail_index = memory.alloc_index;
        try expect.failure(error.OutOfMemory, pool.acquire(io, coding, &out.writer));
    };
    memory.fail_index = std.math.maxInt(usize);
    for (0..2) |_| {
        const a = try pool.acquire(io, .gzip, &out.writer);
        const b = try pool.acquire(io, .br, &out.writer);
        for ([_]Coding{ .gzip, .br }) |coding| try expect.failure(error.AllAtWork, pool.acquire(io, coding, &out.writer));
        pool.release(io, a);
        const c = try pool.acquire(io, .br, &out.writer);
        try expect.failure(error.AllAtWork, pool.acquire(io, .gzip, &out.writer));
        pool.release(io, b);
        pool.release(io, c);
    }
}

/// The testing allocator, and the most that was ever out of it at once.
const Peak = struct {
    now: usize = 0,
    most: usize = 0,

    fn allocator(p: *Peak) Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn changed(p: *Peak, from: usize, to: usize) void {
        p.now = p.now - from + to;
        p.most = @max(p.most, p.now);
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        const got = testing.allocator.rawAlloc(len, alignment, ret) orelse return null;
        p.changed(0, len);
        return got;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        if (!testing.allocator.rawResize(memory, alignment, len, ret)) return false;
        p.changed(memory.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        const got = testing.allocator.rawRemap(memory, alignment, len, ret) orelse return null;
        p.changed(memory.len, len);
        return got;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const p: *Peak = @ptrCast(@alignCast(ctx));
        testing.allocator.rawFree(memory, alignment, ret);
        p.changed(memory.len, 0);
    }
};

/// What the bodies of the next test are made of.
const Made = enum { noise, text, runs, lines };

fn make(random: *std.Random.DefaultPrng, of: Made, bytes: []u8) void {
    random.fill(bytes);
    switch (of) {
        .noise => {},
        .text => for (bytes) |*b| {
            b.* = "abcdefghijklmnop qrstuvwxyz,.123"[b.* % 32];
        },
        .runs => @memset(bytes, bytes[0]),
        .lines => for (bytes, 0..) |*b, i| {
            if (i % 64 < 48) b.* = "{\"name\": \"a line much like the one before it\", "[i % 48];
        },
    }
}

test "an encoder at work holds what `Compression.max_open` says of its coding" {
    const io = test_io.io();
    const said = [_]struct { Coding, usize }{ .{ .gzip, 310 << 10 }, .{ .deflate, 310 << 10 }, .{ .zstd, 3482 << 10 }, .{ .br, 9 << 20 } };
    for (said) |case| {
        var most: usize = 0;
        for (std.enums.values(Made)) |made| for ([_]bool{ false, true }) |flushes| {
            var memory: Peak = .{};
            var pool: Pool = .init(memory.allocator(), offer(&.{ .gzip, .deflate, .zstd, .br }), .{}, 1, 1);
            defer pool.deinit(io);
            var room: [4096]u8 = undefined;
            var out: Io.Writer.Discarding = .init(&room);
            const e = try pool.acquire(io, case[0], &out.writer);
            defer pool.release(io, e);
            var random: std.Random.DefaultPrng = .init(1);
            var bytes: [4096]u8 = undefined;
            // Twice any window.
            for (0..512) |i| {
                make(&random, made, &bytes);
                try e.writer().writeAll(&bytes);
                if (flushes and i % 7 == 0) try e.writer().flush();
            }
            most = @max(most, memory.most);
        };
        errdefer std.debug.print("{t}: {d}\n", .{ case[0], most });
        try testing.expect(most <= case[1]);
        try testing.expect(most > case[1] / 10 * 8);
    }
}

test "each coding encodes a body that its decoder reads back, checksums included" {
    const gpa = testing.allocator;
    const io = test_io.io();
    var pool: Pool = .init(gpa, offer(&.{ .gzip, .deflate, .zstd, .br }), .{}, 1, 1);
    defer pool.deinit(io);
    const text = "a response body worth compressing, repeated, repeated, repeated, repeated";
    for ([_]Coding{ .gzip, .deflate, .zstd, .br }) |coding| {
        for (0..2) |_| {
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            const e = try pool.acquire(io, coding, &out.writer);
            try e.writer().writeAll(text);
            try e.writer().writeAll(text);
            try e.finish();
            pool.release(io, e);
            const coded = out.written();
            var plain: [256]u8 = undefined;
            const n = switch (coding) {
                .zstd => blk: {
                    var d: warp.zstd.Decompressor = .init;
                    break :blk (try d.decompress(coded, &plain, .{})).out_len;
                },
                .br => blk: {
                    const d = try gpa.create(warp.brotli.Decompressor);
                    defer gpa.destroy(d);
                    d.* = .init;
                    break :blk (try d.decompress(coded, &plain, .{})).out_len;
                },
                else => blk: {
                    var d: warp.Decompressor = .init;
                    break :blk (try d.inflate(coded, &plain, .{ .accept = if (coding == .gzip) .gzip else .zlib })).out_len;
                },
            };
            try testing.expectEqualStrings(text ++ text, plain[0..n]);
        }
    }
}

test "a pool offers the codings it was made with, the preferred first, and encodes each" {
    const gpa = testing.allocator;
    const io = test_io.io();
    const codecs = offer(&.{ .zstd, .gzip });
    try expect.equalSlices(Coding, &.{ .zstd, .gzip }, codecs.offered);
    try testing.expect(offer(&.{ .zstd, .gzip }) == codecs);
    var pool: Pool = .init(gpa, codecs, .{}, 1, 1);
    defer pool.deinit(io);
    for (codecs.offered) |coding| {
        var out: Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        const e = try pool.acquire(io, coding, &out.writer);
        try e.writer().writeAll("offered");
        try e.finish();
        pool.release(io, e);
        try testing.expect(out.written().len > 0);
    }
}
