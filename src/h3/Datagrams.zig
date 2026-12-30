//! The datagrams of one request (RFC 9297 §2.1), as its exchange keeps them. A
//! connection's come in one row, whosever they are: the task that waits for one
//! of its own takes what is there, and hands on what is another's
//! (`Session.takeDatagram`).
//!
//! What is handed on waits in a queue with a bound, where the oldest gives way
//! to the newest.

const std = @import("std");
const aegis = @import("aegis");
const core = @import("uplink.core");
const jumpgate = @import("jumpgate");
const BufferPool = core.transport.BufferPool;

/// Private: where the session finds it, once it listens.
node: std.DoublyLinkedList.Node = .{},
/// The request's stream.
stream: u62,
/// Private: where the one its reader has lies; of no length until it listens.
/// The reader's alone.
landing: BufferPool.Buffer = &.{},
/// Private: what another's task took. Under the session's lock, and so is
/// `dropped`.
queue: Queue = .{},
/// Private: the stream of a request that has no use for any, which is given up as
/// one comes for it (`Session.refuse`).
refuses: ?jumpgate.Stream = null,
/// How many gave way before they were read.
dropped: u64 = 0,
/// Private: the peer takes them too. The writer's own.
is_agreed: bool = false,

/// The largest QUIC datagram this end takes, which is more than a packet has room
/// for on most networks.
pub const max_len = 4 << 10;

/// How many QUIC keeps of a connection's, each way: those that wait to go, and
/// those nobody has taken yet.
pub const max_waiting = 128;

comptime {
    if (BufferPool.Class.small.len() < max_len) @compileError("a datagram lands in the pool's smallest buffer");
}

/// Datagrams in the order they came, whole, one after another in one buffer.
pub const Queue = struct {
    /// Whoever has the queue gives it one before the first `push`, and takes it
    /// back.
    buffer: BufferPool.Buffer = &.{},
    count: usize = 0,
    /// Private: where the oldest begins, and where the newest ends.
    start: usize = 0,
    end: usize = 0,
    /// Private: where the row ends at the back of the buffer, while it goes on
    /// at the front.
    turn: ?usize = null,

    const Len = u16;

    /// Add `data`, and drop as many of the oldest as it needs the room of:
    /// returns how many.
    pub fn push(q: *Queue, data: []const u8) usize {
        const need = @sizeOf(Len) + data.len;
        aegis.assert.invariant(data.len <= max_len and need <= q.buffer.len, "a datagram fits the empty queue");
        var gone: usize = 0;
        const at = while (true) : (gone += 1) break q.place(need) orelse {
            q.drop();
            continue;
        };
        std.mem.writeInt(Len, q.buffer[at..][0..@sizeOf(Len)], @intCast(data.len), .little); // safe: `max_len` at most
        @memcpy(q.buffer[at + @sizeOf(Len) ..][0..data.len], data);
        q.count += 1;
        return gone;
    }

    /// Room for `need` bytes in one piece behind the newest, if there is any.
    fn place(q: *Queue, need: usize) ?usize {
        if (q.turn != null) {
            if (q.start - q.end < need) return null;
        } else if (q.buffer.len - q.end < need) {
            if (q.start < need) return null;
            q.turn = q.end;
            q.end = 0;
        }
        defer q.end += need;
        return q.end;
    }

    /// Move the oldest to `into`; null with none.
    pub fn pop(q: *Queue, into: []u8) ?[]const u8 {
        if (q.count == 0) return null;
        const data = q.first();
        const taken = into[0..data.len];
        @memcpy(taken, data);
        q.drop();
        return taken;
    }

    fn first(q: *const Queue) []const u8 {
        const len = std.mem.readInt(Len, q.buffer[q.start..][0..@sizeOf(Len)], .little);
        return q.buffer[q.start + @sizeOf(Len) ..][0..len];
    }

    fn drop(q: *Queue) void {
        q.start += @sizeOf(Len) + q.first().len;
        q.count -= 1;
        if (q.count == 0) {
            q.start = 0;
            q.end = 0;
            q.turn = null;
        } else if (q.turn == q.start) {
            q.start = 0;
            q.turn = null;
        }
    }
};

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;

test "a full queue of datagrams drops the oldest, and gives the others whole and in order" {
    var buffer: [64]u8 align(BufferPool.alignment.toByteUnits()) = undefined;
    var q: Queue = .{ .buffer = &buffer };
    var into: [max_len]u8 = undefined;
    try testing.expect(q.pop(&into) == null);
    // Three of 20 bytes with their lengths fit, and a fourth does not.
    for ("abc") |c| try expect.equal(@as(usize, 0), q.push(&filled(c)));
    try expect.equal(@as(usize, 1), q.push(&filled('d')));
    try testing.expectEqualStrings(&filled('b'), q.pop(&into).?);
    try expect.equal(@as(usize, 0), q.push(""));
    try testing.expectEqualStrings(&filled('c'), q.pop(&into).?);
    try testing.expectEqualStrings(&filled('d'), q.pop(&into).?);
    try testing.expectEqualStrings("", q.pop(&into).?);
    try testing.expect(q.pop(&into) == null);
    // One as large as the queue has it alone.
    _ = q.push("x");
    const whole: [62]u8 = @splat('y');
    try expect.equal(@as(usize, 1), q.push(&whole));
    try testing.expectEqualStrings(&whole, q.pop(&into).?);
}

fn filled(c: u8) [18]u8 {
    return @splat(c);
}

test "whatever is put into a queue of datagrams, the newest come out as they went in" {
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buffer: [96]u8 align(BufferPool.alignment.toByteUnits()) = undefined;
            var q: Queue = .{ .buffer = &buffer };
            var into: [max_len]u8 = undefined;
            // Each is as long as its number says, and filled with it.
            var next: u8 = 0;
            var oldest: u8 = 0;
            for (0..60) |_| {
                if (shakedown.gen.intRange(case.source, u8, 0, 2) != 0) {
                    const data: [94]u8 = @splat(next);
                    const gone = q.push(data[0..lenOf(next)]);
                    next += 1;
                    oldest += @intCast(gone);
                } else if (q.pop(&into)) |data| {
                    try expect.equal(lenOf(oldest), data.len);
                    for (data) |b| try expect.equal(oldest, b);
                    oldest += 1;
                }
                try expect.equal(@as(usize, next - oldest), q.count);
            }
        }

        fn lenOf(number: u8) usize {
            return (@as(usize, number) * 37) % 95;
        }
    }.one, .{});
}
