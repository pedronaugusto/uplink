//! The frames an HTTP/2 connection has for its socket, both ends'.
//!
//! Every frame is encoded here, in memory, under the connection's lock, by
//! whichever task makes it: the reading task's answers (acknowledgements,
//! WINDOW_UPDATEs, resets, a GOAWAY) and the streams' own. The socket is
//! written by one task at a time, the one holding the send role, with the
//! lock released, so no task that needs the lock (the reading task above
//! all) waits behind a write the peer is not taking yet. Two ends that each
//! stop reading while one of their writes waits would stop each other as
//! soon as the socket buffers between them fill: a few streams' windows
//! fill Windows' loopback buffers.
//!
//! Frames a task adds while another holds the role go out with that
//! task's next round, or with whoever takes the role after it. Streams wait
//! for room past `high_water`; the
//! reading task never waits, and a peer that keeps asking for answers it
//! does not take is ended once what waits for it is past `most`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const Outbox = @This();

/// Private: frames encoded and not yet taken by a sender.
pending: Io.Writer.Allocating,
/// Private: a task holds the send role.
busy: bool = false,

/// Past this many bytes not yet taken by a sender, a stream waits before
/// it adds data: four frames of the default size.
pub const high_water = 64 << 10;

/// The most bytes that may wait for a peer: far past what a peer that reads
/// is ever owed, since a stream adds a frame of at most `high_water` bytes,
/// or a head, only once there is room.
pub const most = 1 << 20;

pub fn init(gpa: Allocator) Outbox {
    return .{ .pending = .init(gpa) };
}

pub fn deinit(o: *Outbox) void {
    o.pending.deinit();
    o.* = undefined;
}

/// Where frames are encoded, under the connection's lock.
pub fn writer(o: *Outbox) *Io.Writer {
    return &o.pending.writer;
}

/// The bytes encoded and not yet taken by a sender.
pub fn backlog(o: *const Outbox) usize {
    return o.pending.writer.end;
}

/// Whether more waits than a peer may leave unread: the connection is to
/// end.
pub fn over(o: *const Outbox) bool {
    return o.backlog() > most;
}

/// Whether frames wait and no task is sending them: the caller may send.
pub fn ready(o: *const Outbox) bool {
    return !o.busy and o.backlog() != 0;
}

/// Whether everything encoded has been written.
pub fn drained(o: *const Outbox) bool {
    return !o.busy and o.backlog() == 0;
}

/// What each of the two buffers keeps at rest.
pub const kept = 16 << 10;

/// Free the buffers a large answer grew, `sending` the sender's: for a
/// connection at rest with everything written, under its lock.
pub fn rest(o: *Outbox, sending: *std.ArrayList(u8)) void {
    aegis.assert.invariant(o.drained(), "o.drained()");
    const gpa = o.pending.allocator;
    if (sending.capacity > kept) sending.clearAndFree(gpa);
    if (o.pending.writer.buffer.len <= kept) return;
    o.pending.deinit();
    o.pending = .init(gpa);
}

/// Hand what is pending to the sender, as `sending`; the sender's last
/// buffer, emptied, takes new frames from here on.
fn take(o: *Outbox, sending: *std.ArrayList(u8)) void {
    sending.clearRetainingCapacity();
    const full = o.pending.toArrayList();
    o.pending = .fromArrayList(o.pending.allocator, sending);
    sending.* = full;
}

/// Write what is pending to `sink`, one round of it, as the task holding
/// the send role, which the caller must be able to take (`ready`), and which
/// is free again after it: frames added meanwhile leave the outbox `ready`.
/// Called with `held`, the guard of `lock`, whose value has the outbox as
/// `outbox`; the guard is released while the write is under way and held
/// again before this returns. `sending` is the sender's buffer, kept
/// between rounds outside the lock; `sink.transmit(bytes)` writes and
/// flushes, false when that failed. False when the write failed: what was
/// pending is dropped, and the connection is to end.
pub fn send(io: Io, lock: anytype, held: anytype, sending: *std.ArrayList(u8), sink: anytype) bool {
    var o = &held.value().outbox;
    aegis.assert.invariant(!o.busy, "!o.busy");
    o.busy = true;
    o.take(sending);
    held.deinit(io);
    const sent = sink.transmit(sending.items);
    held.* = lock.acquireUncancelable(io);
    o = &held.value().outbox;
    if (!sent) o.pending.writer.end = 0;
    o.busy = false;
    return sent;
}

/// Write what is pending to `sink` with nothing else under way on the
/// connection: before it is shared, or once it is torn down. False when
/// the write failed; what was pending is dropped either way.
pub fn sendAlone(o: *Outbox, sink: anytype) bool {
    aegis.assert.invariant(!o.busy, "!o.busy");
    const sent = o.backlog() == 0 or sink.transmit(o.pending.written());
    o.pending.writer.end = 0;
    return sent;
}

/// What a writer's drain is given, as the pieces to send: each slice whole,
/// and the last one's repetitions gathered in `room` as many as fit, so that
/// a byte repeated is not a frame for each time.
pub const Pieces = struct {
    data: []const []const u8,
    /// The repetitions of the last slice still to go.
    splat: usize,
    room: []u8,
    /// Private: the slices handed out, and the repetitions in `room`.
    index: usize = 0,
    gathered: usize = 0,

    /// `room` is written over; it holds none of `data`.
    pub fn init(data: []const []const u8, splat: usize, room: []u8) Pieces {
        return .{ .data = data, .splat = splat, .room = room };
    }

    /// The next piece, never empty, good until the one after it.
    pub fn next(p: *Pieces) ?[]const u8 {
        while (p.index < p.data.len - 1) {
            const slice = p.data[p.index];
            p.index += 1;
            if (slice.len != 0) return slice;
        }
        const last = p.data[p.data.len - 1];
        if (p.splat == 0 or last.len == 0) return null;
        const times = @min(p.splat, p.room.len / last.len);
        if (times < 2) {
            p.splat -= 1;
            return last;
        }
        // The first is the longest: the others are the start of it.
        while (p.gathered < times) : (p.gathered += 1) @memcpy(p.room[p.gathered * last.len ..][0..last.len], last);
        p.splat -= times;
        return p.room[0 .. times * last.len];
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const aegis = @import("aegis");
const test_io = @import("../testing/io.zig");

const Recorder = struct {
    got: std.ArrayList(u8) = .empty,
    fail: bool = false,

    fn transmit(r: *Recorder, bytes: []const u8) bool {
        if (r.fail) return false;
        r.got.appendSlice(testing.allocator, bytes) catch return false;
        return true;
    }
};

const TestShared = struct { outbox: Outbox };

test "a sender writes what was encoded in order, the lock released while it writes, and frames added meanwhile go in its next round" {
    const io = test_io.io();
    var lock: aegis.BlockingGuarded(TestShared) = .init(.{ .outbox = .init(testing.allocator) });
    defer {
        lock.teardown().outbox.deinit();
    }
    var sending: std.ArrayList(u8) = .empty;
    defer sending.deinit(testing.allocator);

    const Sink = struct {
        recorder: Recorder = .{},
        lock: *aegis.BlockingGuarded(TestShared),
        rounds: u32 = 0,

        fn transmit(s: *@This(), bytes: []const u8) bool {
            s.rounds += 1;
            // The lock is free while a round is written: another task
            // adds a frame, which the next round carries.
            if (s.rounds == 1) {
                var other = s.lock.acquireUncancelable(test_io.io());
                defer other.deinit(test_io.io());
                const o = &other.value().outbox;
                std.testing.expect(o.busy) catch return false;
                o.writer().writeAll("third") catch return false;
            }
            return s.recorder.transmit(bytes);
        }
    };
    var sink: Sink = .{ .lock = &lock };
    defer sink.recorder.got.deinit(testing.allocator);

    var held = lock.acquireUncancelable(io);
    defer held.deinit(io);
    try held.value().outbox.writer().writeAll("first ");
    try held.value().outbox.writer().writeAll("second ");
    try testing.expect(held.value().outbox.ready());
    while (held.value().outbox.ready()) try testing.expect(Outbox.send(io, &lock, &held, &sending, &sink));
    try testing.expect(!held.value().outbox.busy);
    try expect.equal(@as(usize, 0), held.value().outbox.backlog());
    try testing.expectEqualStrings("first second third", sink.recorder.got.items);
    try expect.equal(@as(u32, 2), sink.rounds);
}

test "a slice repeated goes in pieces as long as the room, and every other slice whole" {
    var room: [10]u8 = undefined;
    const Case = struct { data: []const []const u8, splat: usize, pieces: []const []const u8 };
    for ([_]Case{
        .{ .data = &.{ "head", "", "x" }, .splat = 23, .pieces = &.{ "head", "xxxxxxxxxx", "xxxxxxxxxx", "xxx" } },
        .{ .data = &.{"abc"}, .splat = 5, .pieces = &.{ "abcabcabc", "abcabc" } },
        .{ .data = &.{"longer than half"}, .splat = 2, .pieces = &.{ "longer than half", "longer than half" } },
        .{ .data = &.{ "a", "b" }, .splat = 1, .pieces = &.{ "a", "b" } },
        .{ .data = &.{ "a", "b" }, .splat = 0, .pieces = &.{"a"} },
        .{ .data = &.{""}, .splat = 9, .pieces = &.{} },
    }) |case| {
        var pieces: Pieces = .init(case.data, case.splat, &room);
        for (case.pieces) |piece| try testing.expectEqualStrings(piece, pieces.next().?);
        try expect.equal(null, pieces.next());
    }
}

test "what waits for a peer is over the most it may once it is past it" {
    var outbox: Outbox = .init(testing.allocator);
    defer outbox.deinit();
    try outbox.writer().splatByteAll('x', most);
    try testing.expect(!outbox.over());
    try outbox.writer().writeByte('x');
    try testing.expect(outbox.over());
}

test "an outbox at rest keeps small buffers and frees large ones" {
    var outbox: Outbox = .init(testing.allocator);
    defer outbox.deinit();
    var sending: std.ArrayList(u8) = .empty;
    defer sending.deinit(testing.allocator);
    for ([_]usize{ 100, high_water }) |n| {
        for (0..2) |_| {
            try outbox.writer().splatByteAll('x', n);
            outbox.take(&sending);
            sending.clearRetainingCapacity();
        }
        outbox.rest(&sending);
        try expect.equal(n <= kept, outbox.pending.writer.buffer.len != 0);
        try expect.equal(n <= kept, sending.capacity != 0);
    }
}

test "a failed write drops what was pending and gives the role back" {
    const io = test_io.io();
    var lock: aegis.BlockingGuarded(TestShared) = .init(.{ .outbox = .init(testing.allocator) });
    defer {
        lock.teardown().outbox.deinit();
    }
    var sending: std.ArrayList(u8) = .empty;
    defer sending.deinit(testing.allocator);
    var sink: Recorder = .{ .fail = true };
    var held = lock.acquireUncancelable(io);
    defer held.deinit(io);
    try held.value().outbox.writer().writeAll("lost");
    try testing.expect(!Outbox.send(io, &lock, &held, &sending, &sink));
    try testing.expect(!held.value().outbox.ready());
    try testing.expect(!held.value().outbox.busy);
}
