//! A message head, gathered from a connection into a buffer of the pool
//! with room beside it for its fields and for its body reader's buffer, so
//! that what the head's fields point at stays put while the body is read
//! from the same connection, whose buffer moves its bytes as it refills.
//!
//! The common head is found in the connection's buffer and copied once; one
//! longer than that buffer is gathered piece by piece, taking from the
//! connection only the head's bytes, never what follows it. The client
//! parses a response in it, and the server a request.

const std = @import("std");
const aegis = @import("aegis");
const layout = @import("../place.zig");
const Io = std.Io;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const Field = wire.fields.Field;
const BufferPool = @import("BufferPool.zig");

const Head = @This();

/// The pooled buffer: the head's bytes first.
buffer: BufferPool.Buffer,
/// The head's length, its blank line included.
len: usize,
/// The most fields the buffer has room for.
max_fields: u16,
/// Bytes kept free after the head, for values of fields added to it.
spare: usize = 0,

/// The smallest body reader buffer a head buffer leaves.
pub const min_body_buffer = 1024;

/// The most fields a head is gathered with (`Limits.max_fields`): a head
/// longer than the connection's buffer is gathered into a large buffer,
/// which must hold their room and the body's beside it.
pub const field_limit: u16 = 256;

comptime {
    aegis.assert.invariant(fieldsBytes(field_limit) + min_body_buffer + @alignOf(Field) < BufferPool.Class.large.len(), "fieldsBytes(field_limit) + min_body_buffer + @alignOf(Field) < BufferPool.Class.large.len()");
}

/// Why no head was gathered.
pub const Error = error{
    /// No blank line within `Limits.max_head`, the start line ended.
    HeadTooLarge,
    /// The start line alone is past `Limits.max_head`: a target too long,
    /// after its method.
    StartLineTooLong,
    /// Past `Limits.max_head` with no space in it: no start line at all.
    NoStartLine,
    /// The connection ended before the head did; `progress` says whether
    /// any of it came.
    EndOfStream,
    /// The connection failed: its owner says why.
    ReadFailed,
    OutOfMemory,
};

fn fieldsBytes(max_fields: u16) usize {
    return @as(usize, max_fields) * @sizeOf(Field);
}

/// Gather one head from `r`, taking exactly its bytes. `progress` is set
/// once a byte of it has arrived.
pub fn gather(io: Io, pool: *BufferPool, r: *Io.Reader, limits: h1.Limits, progress: *bool) Error!Head {
    var scan: usize = 0;
    while (true) {
        const buffered = r.buffered();
        if (buffered.len != 0) progress.* = true;
        const window = buffered[0..@min(buffered.len, limits.max_head.raw())];
        if (h1.findHeadEnd(window, scan)) |end| {
            const head = try place(io, pool, buffered[0..end], "", .{ .max_fields = limits.max_fields });
            r.toss(end);
            return head;
        }
        if (limits.headFull(buffered.len)) return oversize(window);
        if (buffered.len == r.buffer.len) return gatherLong(io, pool, r, limits);
        scan = buffered.len -| 3;
        r.fillMore() catch |err| return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.ReadFailed => error.ReadFailed,
        };
    }
}

/// Which part of a head that passed its limit, `start` its start, was too
/// long.
fn oversize(start: []const u8) Error {
    if (std.mem.findScalar(u8, start, '\n') != null) return error.HeadTooLarge;
    if (std.mem.findScalar(u8, start, ' ') != null) return error.StartLineTooLong;
    return error.NoStartLine;
}

/// A head longer than the connection's buffer: gathered piece by piece into
/// a large pooled buffer.
fn gatherLong(io: Io, pool: *BufferPool, r: *Io.Reader, limits: h1.Limits) Error!Head {
    aegis.assert.invariant(limits.max_fields <= field_limit, "a head is gathered with at most `field_limit` fields");
    const buffer = try pool.acquire(io, .large);
    errdefer pool.release(io, buffer);
    const cap = @min(limits.max_head.raw(), buffer.len - fieldsBytes(limits.max_fields) - min_body_buffer - @alignOf(Field));
    var len: usize = 0;
    while (true) {
        const chunk = r.buffered();
        const take = @min(chunk.len, cap - len);
        @memcpy(buffer[len..][0..take], chunk[0..take]);
        if (h1.findHeadEnd(buffer[0 .. len + take], len -| 3)) |end| {
            r.toss(end - len);
            return .{ .buffer = buffer, .len = end, .max_fields = limits.max_fields };
        }
        r.toss(take);
        len += take;
        if (len == cap) return oversize(buffer[0..len]);
        r.fillMore() catch |err| return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.ReadFailed => error.ReadFailed,
        };
    }
}

/// Fields `restore` leaves room for past those a head may have, and the
/// bytes for their values: two numbers.
pub const restored_fields = 2;
const restored_spare = 40;

/// What ends a head that is kept without its blank line.
const blank_line = "\r\n";

/// A copy of `text`, a head kept with no blank line after it, its blank line
/// added: a response made of it may have `restored_fields` more fields, their
/// values in `spareBytes`.
pub fn restore(io: Io, pool: *BufferPool, text: []const u8, limits: h1.Limits) Error!Head {
    return place(io, pool, text, blank_line, .restored(limits));
}

/// Whether a head kept with no blank line after it, `len` bytes of no more
/// fields than `limits` has, is within `limits` and `restore` has a buffer for
/// it.
pub fn restores(len: usize, limits: h1.Limits) bool {
    const whole = len + blank_line.len;
    if (aegis.units.Bytes(usize).fromRaw(whole).compare(limits.max_head.convert(usize)) == .gt) return false;
    return Room.restored(limits).with(whole) <= BufferPool.Class.large.len();
}

/// What a head's buffer has room for past the head.
const Room = struct {
    max_fields: u16,
    spare: usize = 0,

    fn restored(limits: h1.Limits) Room {
        return .{ .max_fields = limits.max_fields + restored_fields, .spare = restored_spare };
    }

    /// The bytes it takes with a head of `len` bytes and a body reader buffer.
    fn with(room: Room, len: usize) usize {
        return std.mem.alignForward(usize, len + room.spare, @alignOf(Field)) + fieldsBytes(room.max_fields) + min_body_buffer;
    }
};

/// Copy a whole head, `start` and `end`, into a pooled buffer that fits it,
/// what `room` asks for and a body reader buffer.
fn place(io: Io, pool: *BufferPool, start: []const u8, end: []const u8, room: Room) Error!Head {
    const len = start.len + end.len;
    const class = BufferPool.Class.fitting(@max(room.with(len), BufferPool.Class.record.len())) orelse return error.HeadTooLarge;
    const buffer = try pool.acquire(io, class);
    @memcpy(buffer[0..start.len], start);
    @memcpy(buffer[start.len..len], end);
    return .{ .buffer = buffer, .len = len, .max_fields = room.max_fields, .spare = room.spare };
}

/// The head's bytes, to parse in place.
pub fn bytes(h: *const Head) []u8 {
    return h.buffer[0..h.len];
}

/// Where values of fields added to the head go.
pub fn spareBytes(h: *const Head) []u8 {
    return h.buffer[h.len..][0..h.spare];
}

/// Where the head's fields go.
pub fn fields(h: *const Head) []Field {
    const at = std.mem.alignForward(usize, h.len + h.spare, @alignOf(Field));
    return layout.many(Field, h.buffer, at, h.max_fields);
}

/// What the buffer leaves for the body reader.
pub fn bodyBuffer(h: *const Head) []u8 {
    const at = std.mem.alignForward(usize, h.len + h.spare, @alignOf(Field)) + fieldsBytes(h.max_fields);
    return h.buffer[at..];
}

/// Give the buffer back.
pub fn release(h: *Head, io: Io, pool: *BufferPool) void {
    pool.release(io, h.buffer);
    h.* = undefined;
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const repeat = @import("shakedown").corpus.repeat;

test "a head within the limits is restored, or known to have no buffer that fits it with its fields" {
    const io = test_io.io();
    var pool: BufferPool = .init(testing.allocator, 2);
    defer pool.deinit(io);
    const text = repeat("a", 64 << 10);
    const usual: h1.Limits = .{};
    const crowded: h1.Limits = .{ .max_fields = field_limit };
    try testing.expect(restores(text.len - blank_line.len, usual));
    try testing.expect(!restores(text.len - blank_line.len + 1, usual));
    try testing.expect(restores(60 << 10, crowded));
    try testing.expect(!restores(text.len - blank_line.len, crowded));
    var whole = try restore(io, &pool, text[0 .. text.len - blank_line.len], usual);
    whole.release(io, &pool);
    var most = try restore(io, &pool, text[0 .. 60 << 10], crowded);
    most.release(io, &pool);
    try expect.failure(error.HeadTooLarge, restore(io, &pool, text[0 .. text.len - blank_line.len], crowded));
}

test "a head is taken exactly from what follows it, short or longer than the reader's buffer" {
    const io = test_io.io();
    var pool: BufferPool = .init(testing.allocator, 2);
    defer pool.deinit(io);
    var progress = false;
    var short: Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: a\r\n\r\nNEXT");
    var head = try gather(io, &pool, &short, .{}, &progress);
    try testing.expect(progress);
    try testing.expectEqualStrings("GET / HTTP/1.1\r\nHost: a\r\n\r\n", head.bytes());
    try testing.expectEqualStrings("NEXT", short.buffered());
    try testing.expect(head.bodyBuffer().len >= min_body_buffer);
    try expect.equal(@as(usize, 100), head.fields().len);
    head.release(io, &pool);

    // Through a reader whose buffer holds 8 bytes at a time.
    const text = "GET /long HTTP/1.1\r\nX-Pad: " ++ repeat("p", 40) ++ "\r\n\r\nNEXT";
    var source: Io.Reader = .fixed(text);
    var small: [8]u8 = undefined;
    var limited = source.limited(.unlimited, &small);
    var long = try gather(io, &pool, &limited.interface, .{}, &progress);
    try testing.expectEqualStrings(text[0 .. text.len - 4], long.bytes());
    long.release(io, &pool);

    var cut: Io.Reader = .fixed("GET / HTTP/1.1\r\nHo");
    try expect.failure(error.EndOfStream, gather(io, &pool, &cut, .{}, &progress));
    var huge: Io.Reader = .fixed("GET / HTTP/1.1\r\nX: " ++ repeat("a", 100));
    try expect.failure(error.HeadTooLarge, gather(io, &pool, &huge, .{ .max_head = .fromRaw(64) }, &progress));
}

test "a head longer than the reader's buffer has room for the most fields a head takes" {
    const io = test_io.io();
    var pool: BufferPool = .init(testing.allocator, 2);
    defer pool.deinit(io);
    var progress = false;
    const text = "GET /long HTTP/1.1\r\nX-Pad: " ++ repeat("p", 40) ++ "\r\n\r\n";
    var source: Io.Reader = .fixed(text);
    var small: [8]u8 = undefined;
    var limited = source.limited(.unlimited, &small);
    var long = try gather(io, &pool, &limited.interface, .{ .max_fields = field_limit }, &progress);
    defer long.release(io, &pool);
    try expect.equal(@as(usize, field_limit), long.fields().len);
    try testing.expect(long.bodyBuffer().len >= min_body_buffer);
}
