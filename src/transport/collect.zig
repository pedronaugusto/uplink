//! A body read whole into memory of its length, where the length is known:
//! one allocation, and reads straight into it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// What a length alone may claim before its bytes come: the length is the
/// peer's word, and a peer may send nothing after it.
const reserve_max = 1 << 20;

/// What `r` still gives, at most `limit` bytes, in `gpa`. `length` is how much
/// that is said to be, null where nothing says: a hint of what to reserve,
/// which `r` alone holds the body to.
pub fn collect(r: *Io.Reader, gpa: Allocator, limit: Io.Limit, length: ?u64) Io.Reader.LimitedAllocError![]u8 {
    const most = limit.toInt() orelse std.math.maxInt(usize);
    const said = length orelse return r.allocRemaining(gpa, limit);
    // Past the limit: refused where the limit is, as any body is.
    if (said > most) return r.allocRemaining(gpa, limit);
    const whole: usize = @intCast(said);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try list.ensureTotalCapacityPrecise(gpa, @min(whole, reserve_max));
    while (true) {
        const room = list.unusedCapacitySlice();
        const n = try r.readSliceShort(room);
        list.items.len += n;
        if (n < room.len) break;
        // Full: the end takes no room, so none is made before a byte needs it.
        var next: [1]u8 = undefined;
        if (try r.readSliceShort(&next) == 0) break;
        if (list.items.len == most) return error.StreamTooLong;
        const wanted = @max(list.capacity, 64) *| 2;
        try list.ensureTotalCapacityPrecise(gpa, @min(wanted, if (list.capacity < whole) whole else most));
        list.appendAssumeCapacity(next[0]);
    }
    if (list.items.len == list.capacity) {
        defer list = .empty;
        return list.items;
    }
    return list.toOwnedSlice(gpa);
}

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;

test "a length known is one allocation, whatever the bytes come to and the length says" {
    var no_resize: shakedown.alloc.NoResize = .init(testing.allocator);
    var bytes: [5000]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_]struct { say: ?u64, limit: Io.Limit, allocations: ?u64 }{
        .{ .say = bytes.len, .limit = .unlimited, .allocations = 1 },
        .{ .say = bytes.len, .limit = .limited(bytes.len), .allocations = 1 },
        // Too much said, too little, and nothing.
        .{ .say = 9000, .limit = .unlimited, .allocations = 2 },
        .{ .say = 3000, .limit = .unlimited, .allocations = null },
        .{ .say = 0, .limit = .unlimited, .allocations = null },
        .{ .say = null, .limit = .unlimited, .allocations = null },
    }) |case| {
        errdefer std.debug.print("said {?d}\n", .{case.say});
        var counting: shakedown.alloc.Counting = .init(no_resize.allocator());
        const gpa = counting.allocator();
        var r: Io.Reader = .fixed(&bytes);
        const got = try collect(&r, gpa, case.limit, case.say);
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, &bytes, got);
        if (case.allocations) |n| try expect.equal(n, counting.allocations);
    }
}

test "a body past the limit is refused whatever its length says, and one of no bytes is empty" {
    const bytes: [100]u8 = @splat('b');
    for ([_]?u64{ null, 0, 50, 99, 100, 1 << 40 }) |say| {
        var r: Io.Reader = .fixed(&bytes);
        try testing.expectError(error.StreamTooLong, collect(&r, testing.allocator, .limited(99), say));
        r = .fixed("");
        const none = try collect(&r, testing.allocator, .limited(99), say);
        defer testing.allocator.free(none);
        try expect.equal(@as(usize, 0), none.len);
    }
}

test "a length with nothing after it claims no more than 1 MiB" {
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var r: Io.Reader = .fixed("short");
    const got = try collect(&r, failing.allocator(), .unlimited, 1 << 40);
    defer failing.allocator().free(got);
    try testing.expectEqualStrings("short", got);
    try testing.expect(failing.allocated_bytes <= reserve_max + got.len);
}
