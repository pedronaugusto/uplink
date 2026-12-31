//! An operation made in a task of its own while the caller looks, every so often,
//! whether it is still wanted: for a write that waits on a peer that takes nothing,
//! whose deadline cannot be moved once it is under way.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;

/// How long the operation waits before the caller looks.
pub const look_every = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();

/// `operation` called with `args` in a task of its own, while this one asks
/// `watch.isOver(io)` every `look_every`: whether that said so first, the
/// operation given up. `result` is what the operation returned, of one given up how
/// it ended. A cancel gives it up too, and so does an error of the watch's, which is
/// returned. `ConcurrencyUnavailable`: there is no task to spare, and it was not
/// called.
pub fn call(io: Io, comptime operation: anytype, args: anytype, result: anytype, watch: anytype) !bool {
    const Result = @typeInfo(@TypeOf(result)).pointer.child;
    const Args = @TypeOf(args);
    const Doing = struct {
        fn run(done: *aegis.Signal(void), within: Io, given: Args) Result {
            defer _ = done.set(within, {});
            return @call(.auto, operation, given);
        }
    };
    var done: aegis.Signal(void) = .init();
    var doing = try io.concurrent(Doing.run, .{ &done, io, args });
    while (true) {
        const over = if (done.waitTimeout(io, .{ .duration = .{ .raw = look_every, .clock = .awake } })) |_| break else |err| switch (err) {
            error.Timeout => watch.isOver(io),
            error.Canceled => error.Canceled,
        };
        // A failure ends the wait as its end does, and is what the caller is told.
        if (!(over catch true)) continue;
        result.* = doing.cancel(io);
        return over;
    }
    result.* = doing.await(io);
    return false;
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

test "an operation is watched until it is done, or until it is wanted no more" {
    try test_io.simulated(struct {
        const Watch = struct {
            looks: *u32,
            most: u32,

            fn isOver(w: Watch, _: Io) error{TimedOut}!bool {
                w.looks.* += 1;
                return w.looks.* == w.most;
            }
        };

        fn sleep(io: Io, seconds: i64) Io.Cancelable!u8 {
            try io.sleep(.fromSeconds(seconds), .awake);
            return 7;
        }

        fn inSim() !void {
            const io = test_io.io();
            var result: Io.Cancelable!u8 = undefined;
            var looks: u32 = 0;
            try testing.expect(!try call(io, sleep, .{ io, @as(i64, 1) }, &result, Watch{ .looks = &looks, .most = 100 }));
            try expect.equal(@as(u8, 7), try result);
            try testing.expect(looks >= 9);
            looks = 0;
            const before = Io.Clock.awake.now(io);
            try testing.expect(try call(io, sleep, .{ io, @as(i64, 60) }, &result, Watch{ .looks = &looks, .most = 3 }));
            try expect.failure(error.Canceled, result);
            try testing.expect(before.durationTo(Io.Clock.awake.now(io)).toSeconds() < 1);
        }
    }.inSim, .{});
}
