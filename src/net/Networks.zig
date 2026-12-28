//! Whom to believe: the addresses and ranges of the peers whose word counts,
//! a load balancer's or a proxy's. What anyone else says of who asked is
//! theirs to make up.

const std = @import("std");
const Io = std.Io;

const Networks = @This();

/// The ranges; none of them, as at first, is no one.
ranges: []const Range = &.{},
/// Whether a peer with no address counts: one on a Unix socket or a named
/// pipe, whose file says who may connect.
local: bool = false,

/// No one.
pub const none: Networks = .{};

/// Whether `address` is in one of the ranges; null is a peer with none. An
/// IPv4 address written as an IPv6 one (`::ffff:192.0.2.1`) is the IPv4 one,
/// and no range of IPv6's covers it.
pub fn contains(n: Networks, address: ?Io.net.IpAddress) bool {
    const bytes = wide(address orelse return n.local);
    for (n.ranges) |r| if (r.covers(bytes)) return true;
    return false;
}

/// The addresses that begin as one does.
pub const Range = struct {
    /// The first, an IPv4 one after `::ffff:`.
    first: [16]u8,
    /// How many of its bits the others share.
    shared: u8,

    /// `10.0.0.0/8` or `fd00::/8`, or one address alone. A range whose
    /// address has bits past the shared ones is refused: it says one thing
    /// and would be another.
    pub fn parse(text: []const u8) error{InvalidNetwork}!Range {
        const slash = std.mem.findScalar(u8, text, '/');
        const address = Io.net.IpAddress.parse(text[0 .. slash orelse text.len], 0) catch return error.InvalidNetwork;
        const most: u8, const before: u8 = switch (address) {
            .ip4 => .{ 32, 96 },
            .ip6 => .{ 128, 0 },
        };
        var bits = most;
        if (slash) |at| {
            const digits = text[at + 1 ..];
            if (digits.len == 0 or (digits.len > 1 and digits[0] == '0')) return error.InvalidNetwork;
            for (digits) |c| if (!std.ascii.isDigit(c)) return error.InvalidNetwork;
            bits = std.fmt.parseUnsigned(u8, digits, 10) catch return error.InvalidNetwork;
            if (bits > most) return error.InvalidNetwork;
        }
        const r: Range = .{ .first = wide(address), .shared = before + bits };
        for (r.first, 0..) |byte, i| if (byte & ~r.mask(i) != 0) return error.InvalidNetwork;
        return r;
    }

    /// `parse`, for a range the program names itself.
    pub fn of(comptime text: []const u8) Range {
        return comptime parse(text) catch @compileError("not an address or a range: " ++ text);
    }

    fn covers(r: Range, bytes: [16]u8) bool {
        if (r.shared < 96 and std.mem.startsWith(u8, &bytes, &mapped)) return false;
        for (r.first, bytes, 0..) |a, b, i| if ((a ^ b) & r.mask(i) != 0) return false;
        return true;
    }

    /// The bits of byte `i` that are shared.
    fn mask(r: Range, i: usize) u8 {
        const before = i * 8;
        if (r.shared <= before) return 0;
        const bits = r.shared - before;
        return if (bits >= 8) 0xff else ~(@as(u8, 0xff) >> @intCast(bits));
    }
};

/// What an IPv4 address begins with as an IPv6 one (RFC 4291 §2.5.5.2).
const mapped: [12]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

fn wide(address: Io.net.IpAddress) [16]u8 {
    return switch (address) {
        .ip4 => |a| mapped ++ a.bytes,
        .ip6 => |a| a.bytes,
    };
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "an address counts when a range covers it, whichever way an IPv4 one is written" {
    const believed: Networks = .{ .ranges = &.{ .of("10.0.0.0/8"), .of("192.0.2.128/25"), .of("203.0.113.7"), .of("fd00::/8"), .of("2001:db8::1") } };
    const all: Networks = .{ .ranges = &.{.of("0.0.0.0/0")} };
    const all6: Networks = .{ .ranges = &.{.of("::/0")} };
    const Case = struct { []const u8, bool };
    for ([_]Case{
        .{ "10.0.0.0", true },     .{ "10.255.255.255", true },  .{ "11.0.0.0", false },         .{ "9.255.255.255", false },
        .{ "192.0.2.128", true },  .{ "192.0.2.255", true },     .{ "192.0.2.127", false },      .{ "203.0.113.7", true },
        .{ "203.0.113.6", false }, .{ "fd12::1", true },         .{ "fe00::1", false },          .{ "2001:db8::1", true },
        .{ "2001:db8::2", false }, .{ "::ffff:10.1.2.3", true }, .{ "::ffff:192.0.2.1", false },
    }) |case| {
        errdefer std.debug.print("address: {s}\n", .{case[0]});
        const address: Io.net.IpAddress = try .parse(case[0], 443);
        try expect.equal(case[1], believed.contains(address));
        const is4 = std.mem.findScalar(u8, case[0], '.') != null;
        try expect.equal(is4, all.contains(address));
        try expect.equal(!is4, all6.contains(address));
        try testing.expect(!Networks.none.contains(address));
    }
}

test "a peer with no address counts only when it is said to" {
    try testing.expect(!(Networks{ .ranges = &.{ .of("0.0.0.0/0"), .of("::/0") } }).contains(null));
    try testing.expect((Networks{ .local = true }).contains(null));
    try testing.expect(!(Networks{ .local = true }).contains(try .parse("127.0.0.1", 1)));
}

test "a range that says two things, or is none, is refused" {
    for ([_][]const u8{ "", "/8", "10.0.0.0/", "10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/+8", "10.0.0.0/1_0", "10.0.0.0/256", "10.0.0.1/8", "::/129", "fd00::1/8", "10.0.0", "a.example", "10.0.0.0/8 ", "10.0.0.0/8/8", "[::1]" }) |text| {
        errdefer std.debug.print("text: {s}\n", .{text});
        try expect.failure(error.InvalidNetwork, Range.parse(text));
    }
    try expect.equal(@as(u8, 96), (try Range.parse("0.0.0.0/0")).shared);
}
