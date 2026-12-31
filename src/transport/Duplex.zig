//! An exchange whose two messages go at the same time: one task writes a body while
//! another reads what comes. What each has to know of the other is here, and neither
//! waits for it.
//!
//! The time either way has is the silence of both: a way that is quiet goes on for as
//! long as something moves the other way, and the two end together.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const awake = @import("awake.zig");
const span = @import("../span.zig");

const Duplex = @This();

/// Two tasks have the exchange. Set before the second one does.
on: bool = false,
/// Private: where the body that is written stands.
body: aegis.Atomic(Written) = .init(.coming),
/// Private: when something last moved, either way.
moved: aegis.Atomic(awake.Instant) = .init(.fromRaw(std.math.minInt(i64))),
/// What the task that writes asks while a write waits.
heed: ?*Heed = null,

const Written = enum(u8) {
    coming,
    /// Its end was written.
    ended,
    /// It has no use any more.
    left,
};

/// Whether the body that is written will not come to its end, which a writer that waits
/// for the other end's room would not hear of.
pub const Heed = struct {
    /// Called on the task that writes, with nothing locked, up to ten times a second.
    /// It waits for nothing.
    endedFn: *const fn (h: *Heed, io: Io) bool,
};

/// How often a write that waits asks its `heed`, and a read of a connection others share looks at its own stream.
const heed_every = aegis.units.Duration(.second, u32).literal("1s").toIoDuration();

/// Something moved, either way.
pub fn mark(d: *Duplex, io: Io) void {
    if (d.on) d.moved.store(awake.now(io), .monotonic);
}

/// When a silence that began for one way at `since` ends for both.
pub fn endsAt(d: *const Duplex, since: Io.Timestamp, silence: Io.Duration) Io.Timestamp {
    const moved = d.moved.load(.monotonic).toTimestamp();
    return span.after(if (d.on and span.before(since, moved)) moved else since, silence);
}

/// When the silence of both ends, where that of one way is over: null where it is over
/// for both, and for an exchange that goes one way at a time.
pub fn goesOnUntil(d: *const Duplex, io: Io, silence: ?Io.Duration) ?Io.Timestamp {
    if (!d.on) return null;
    const end = d.endsAt(awake.Instant.fromRaw(std.math.minInt(i64)).toTimestamp(), silence orelse return null);
    return if (span.before(Io.Clock.awake.now(io), end)) end else null;
}

/// The body that is written has no use any more, and what is written of it from here
/// on goes nowhere: whether this said so first, before its end was written.
pub fn leave(d: *Duplex) bool {
    return d.body.cmpxchgStrong(.coming, .left, .acq_rel, .acquire) == null;
}

pub fn isLeft(d: *const Duplex) bool {
    return d.body.load(.acquire) == .left;
}

/// The end of the body that is written has gone.
pub fn bodyOver(d: *Duplex) void {
    _ = d.body.cmpxchgStrong(.coming, .ended, .acq_rel, .acquire);
}

/// When a write that waits from now on asks whether it is `isOver`; null where nobody
/// is to be asked.
pub fn asksAt(d: *const Duplex, io: Io) ?Io.Timestamp {
    return if (d.heed == null) null else span.after(Io.Clock.awake.now(io), heed_every);
}

/// When a read that waits from now on looks whether the task that writes gave the exchange up, where nothing wakes
/// it: it reads the connection for every stream. Null for an exchange that goes one way at a time.
pub fn looksAt(d: *const Duplex, io: Io) ?Io.Timestamp {
    return if (d.on) span.after(Io.Clock.awake.now(io), heed_every) else null;
}

/// Whether the body has no use any more, its `heed` asked. For the task that writes.
pub fn isOver(d: *Duplex, io: Io) bool {
    if (d.isLeft()) return true;
    const heed = d.heed orelse return false;
    if (!heed.endedFn(heed, io)) return false;
    _ = d.leave();
    return true;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a silence is over once both ways were silent for it, and with one way only as it always was" {
    const shakedown = @import("shakedown");
    var clock: shakedown.Clock = .init(testing.io, .{});
    const io = clock.io();
    var d: Duplex = .{};
    const start = Io.Clock.awake.now(io);
    d.mark(io);
    try expect.equal(null, d.goesOnUntil(io, .fromSeconds(30)));
    try expect.equal(span.after(start, .fromSeconds(30)), d.endsAt(start, .fromSeconds(30)));
    d.on = true;
    try expect.equal(null, d.goesOnUntil(io, .fromSeconds(30)));
    d.mark(io);
    const moved = d.goesOnUntil(io, .fromSeconds(30)).?;
    try testing.expect(!span.before(moved, span.after(start, .fromSeconds(30))));
    try expect.equal(moved, d.endsAt(start, .fromSeconds(30)));
    try expect.equal(null, d.goesOnUntil(io, null));
    try expect.equal(null, d.goesOnUntil(io, .zero));
}

test "a body is left once, by either task or by what its writer heeds" {
    const Gone = struct {
        heed: Heed = .{ .endedFn = ended },
        is_gone: bool = false,

        fn ended(h: *Heed, _: Io) bool {
            const gone: *const @This() = @alignCast(@fieldParentPtr("heed", h));
            return gone.is_gone;
        }
    };
    var gone: Gone = .{};
    var d: Duplex = .{ .on = true };
    try testing.expect(!d.isOver(testing.io));
    try expect.equal(null, d.asksAt(testing.io));
    d.heed = &gone.heed;
    try testing.expect(d.asksAt(testing.io) != null);
    try testing.expect(!d.isOver(testing.io));
    gone.is_gone = true;
    try testing.expect(d.isOver(testing.io) and d.isLeft());
    try testing.expect(!d.leave());
    var whole: Duplex = .{ .on = true };
    whole.bodyOver();
    try testing.expect(!whole.leave() and !whole.isLeft());
}
