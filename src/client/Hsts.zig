//! The hosts that asked to be reached over TLS alone (RFC 6797), and until
//! when: a request to one by `http` goes by `https`, before anything is sent.
//! The caller's, as a `CookieJar` is: one may serve several clients, and is
//! safe to share between tasks. It reads and writes the file curl keeps
//! (`--hsts`), so what was learned outlives the program.
//!
//! A host is believed over TLS whose certificate was checked, and never an
//! address. No list of hosts is built in.

const std = @import("std");
const aegis = @import("aegis");
const wire = @import("uplink.wire");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const date = wire.date;

const Hsts = @This();

gpa: Allocator,
options: Options,
/// Private: lower-cased hosts, owned, to what each asked for.
rules: aegis.BlockingGuarded(std.StringHashMapUnmanaged(Rule)) = .init(.empty),
/// Private: how many there are, readable without the lock: a request finds
/// an empty store with it alone.
total: sync.Gauge = .init(.fromRaw(0)),

/// How much a store keeps.
pub const Options = struct {
    /// Hosts kept. A full store lets go of those whose time is over and
    /// learns no more until one is: a server with many names cannot push the
    /// others out.
    max_hosts: u32 = 10_000,
};

const Rule = struct {
    /// Exclusive.
    expires: date.Second,
    subdomains: bool,
};

pub fn init(gpa: Allocator, options: Options) Hsts {
    return .{ .gpa = gpa, .options = options };
}

/// Free every host. No task may be using the store.
pub fn deinit(h: *Hsts, io: Io) void {
    _ = io;
    const rules = h.rules.teardown();
    var keys = rules.keyIterator();
    while (keys.next()) |key| h.gpa.free(key.*);
    rules.deinit(h.gpa);
    h.* = undefined;
}

/// How many hosts are kept, those not yet met whose time is over included.
pub fn count(h: *const Hsts) u32 {
    return h.total.load(.monotonic).raw();
}

/// Whether `host` is to be reached over TLS alone: it asked so, or a host
/// above it did for all under it.
pub fn covers(h: *Hsts, io: Io, host: []const u8) bool {
    if (h.count() == 0) return false;
    var buf: [Io.net.HostName.max_len]u8 = undefined;
    const name = nameOf(&buf, host) orelse return false;
    const now = span.calendar(io);
    var held = h.rules.acquireUncancelable(io);
    defer held.deinit(io);
    var at: []const u8 = name;
    while (true) {
        if (held.value().get(at)) |rule| if (rule.expires.compare(now) == .gt and (rule.subdomains or at.len == name.len)) return true;
        at = at[(std.mem.findScalar(u8, at, '.') orelse return false) + 1 ..];
    }
}

/// Take what `host` said in a `Strict-Transport-Security` field, over TLS
/// that was checked. One that is no policy, and one from an address, changes
/// nothing.
pub fn learn(h: *Hsts, io: Io, host: []const u8, value: []const u8) Allocator.Error!void {
    const policy = wire.hsts.parse(value) orelse return;
    var buf: [Io.net.HostName.max_len]u8 = undefined;
    const name = nameOf(&buf, host) orelse return;
    const now = span.calendar(io);
    const rule: ?Rule = if (policy.max_age == 0) null else .{
        .expires = now.saturatingAdd(.fromRaw(std.math.lossyCast(i64, policy.max_age))),
        .subdomains = policy.subdomains,
    };
    return h.put(io, name, rule, now);
}

/// `host` as the store has it, in `buf`: lower-cased, without a root's dot;
/// null for an address or for what is no name.
fn nameOf(buf: *[Io.net.HostName.max_len]u8, host: []const u8) ?[]const u8 {
    const bare = if (std.mem.endsWith(u8, host, ".")) host[0 .. host.len - 1] else host;
    if (bare.len == 0 or bare.len > buf.len) return null;
    // What does not parse as an address is a name.
    return if (Io.net.IpAddress.parse(bare, 0)) |_| null else |_| std.ascii.lowerString(buf, bare);
}

fn put(h: *Hsts, io: Io, name: []const u8, rule: ?Rule, now: date.Second) Allocator.Error!void {
    var held = h.rules.acquireUncancelable(io);
    defer held.deinit(io);
    const rules = held.value();
    defer h.total.store(.fromRaw(rules.count()), .monotonic);
    const new = rule orelse {
        if (rules.fetchRemove(name)) |old| h.gpa.free(old.key);
        return;
    };
    if (rules.getPtr(name)) |known| {
        known.* = new;
        return;
    }
    if (rules.count() >= h.options.max_hosts and !h.sweep(rules, now)) return;
    try rules.ensureUnusedCapacity(h.gpa, 1);
    rules.putAssumeCapacity(try h.gpa.dupe(u8, name), new);
}

/// Let go of the hosts whose time is over: whether there is room now.
fn sweep(h: *Hsts, rules: *std.StringHashMapUnmanaged(Rule), now: date.Second) bool {
    var it = rules.iterator();
    while (it.next()) |entry| if (entry.value_ptr.expires.compare(now) != .gt) {
        const key = entry.key_ptr.*;
        rules.removeByPtr(entry.key_ptr);
        h.gpa.free(key);
    };
    return rules.count() < h.options.max_hosts;
}

/// Errors from `load`.
pub const LoadError = error{
    ReadFailed,
    /// A line longer than the reader's buffer.
    StreamTooLong,
    OutOfMemory,
};

/// Take the hosts of a file `save` or curl wrote: on each line a host, with
/// a dot before it when it speaks for those under it, and in quotes the time
/// it asked for (`"20301231 23:59:59"`, or `"unlimited"`). A line that is
/// none of these, a comment among them, is passed over, and so is a host
/// whose time is over; one here already takes what the file says.
pub fn load(h: *Hsts, io: Io, r: *Io.Reader) LoadError!void {
    const now = span.calendar(io);
    while (true) {
        const raw = try r.takeDelimiter('\n') orelse return;
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const space = std.mem.findAny(u8, line, " \t") orelse continue;
        const when = std.mem.trimStart(u8, line[space..], " \t");
        if (when.len < 2 or when[0] != '"' or when[when.len - 1] != '"') continue;
        const expires = timeIn(when[1 .. when.len - 1]) orelse continue;
        if (expires.compare(now) != .gt) continue;
        const under = line[0] == '.';
        var buf: [Io.net.HostName.max_len]u8 = undefined;
        const name = nameOf(&buf, line[@intFromBool(under)..space]) orelse continue;
        try h.put(io, name, .{ .expires = expires, .subdomains = under }, now);
    }
}

const unlimited = "unlimited";
const forever: date.Second = .fromRaw(std.math.maxInt(i64));

fn timeIn(text: []const u8) ?date.Second {
    if (std.mem.eql(u8, text, unlimited)) return forever;
    if (text.len != 17 or text[8] != ' ' or text[11] != ':' or text[14] != ':') return null;
    var parts: [6]u32 = undefined;
    for (&parts, [_][2]usize{ .{ 0, 4 }, .{ 4, 6 }, .{ 6, 8 }, .{ 9, 11 }, .{ 12, 14 }, .{ 15, 17 } }) |*part, at| {
        const digits = text[at[0]..at[1]];
        for (digits) |c| if (!std.ascii.isDigit(c)) return null;
        part.* = std.fmt.parseUnsigned(u32, digits, 10) catch return null;
    }
    return date.civil(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
}

/// Write the hosts whose time is not over, in the form `load` and curl read.
pub fn save(h: *Hsts, io: Io, w: *Io.Writer) Io.Writer.Error!void {
    const now = span.calendar(io);
    const last = comptime date.civil(9999, 12, 31, 23, 59, 59).?;
    var held = h.rules.acquireUncancelable(io);
    defer held.deinit(io);
    try w.writeAll("# Hosts reached over TLS alone: a host, and until when.\n");
    var it = held.value().iterator();
    while (it.next()) |entry| {
        const rule = entry.value_ptr;
        if (rule.expires.compare(now) != .gt) continue;
        try w.print("{s}{s} \"", .{ if (rule.subdomains) "." else "", entry.key_ptr.* });
        if (rule.expires.compare(last) == .gt) {
            try w.writeAll(unlimited);
        } else {
            const c: date.Civil = .of(rule.expires);
            try w.print("{d:0>4}{d:0>2}{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{ c.year, c.month, c.day, c.hour, c.minute, c.second });
        }
        try w.writeAll("\"\n");
    }
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const shakedown = @import("shakedown");
const test_io = @import("../testing/io.zig");

test "a host is held to TLS for as long as it asked, with those under it when it said so" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var clock: shakedown.Clock = .init(test_io.io(), .{});
            const io = clock.io();
            var h: Hsts = .init(testing.allocator, .{});
            defer h.deinit(io);
            try testing.expect(!h.covers(io, "a.example"));
            try h.learn(io, "A.example.", "max-age=100");
            try h.learn(io, "b.example", "max-age=200; includeSubDomains");
            for ([_]struct { []const u8, bool }{
                .{ "a.example", true },   .{ "A.EXAMPLE", true },     .{ "a.example.", true }, .{ "x.a.example", false },
                .{ "b.example", true },   .{ "x.y.b.example", true }, .{ "example", false },   .{ "ab.example", false },
                .{ "xb.example", false }, .{ "", false },             .{ ".", false },
            }) |case| {
                errdefer std.debug.print("host: {s}\n", .{case[0]});
                try expect.equal(case[1], h.covers(io, case[0]));
            }
            // Said again, the time counts from then; said with none, it is over.
            clock.advance(.fromSeconds(99));
            try testing.expect(h.covers(io, "a.example"));
            clock.advance(.fromSeconds(1));
            try testing.expect(!h.covers(io, "a.example"));
            try h.learn(io, "b.example", "max-age=200");
            try testing.expect(!h.covers(io, "x.b.example"));
            clock.advance(.fromSeconds(150));
            try testing.expect(h.covers(io, "b.example"));
            try h.learn(io, "b.example", "max-age=0");
            try testing.expect(!h.covers(io, "b.example"));
            // Neither an address nor what is no policy is taken.
            for ([_][]const u8{ "192.0.2.1", "2001:db8::1", "::1" }) |address| try h.learn(io, address, "max-age=9");
            try h.learn(io, "c.example", "includeSubDomains");
            try expect.equal(@as(u32, 1), h.count());
        }
    }.inSim, .{});
}

test "a full store keeps the hosts it has, and takes others once a time is over" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var clock: shakedown.Clock = .init(test_io.io(), .{});
            const io = clock.io();
            var h: Hsts = .init(testing.allocator, .{ .max_hosts = 2 });
            defer h.deinit(io);
            try h.learn(io, "a.example", "max-age=10");
            try h.learn(io, "b.example", "max-age=100");
            try h.learn(io, "c.example", "max-age=100");
            try testing.expect(!h.covers(io, "c.example"));
            try h.learn(io, "b.example", "max-age=200");
            clock.advance(.fromSeconds(10));
            try h.learn(io, "c.example", "max-age=100");
            for ([_]struct { []const u8, bool }{ .{ "a.example", false }, .{ "b.example", true }, .{ "c.example", true } }) |case| try expect.equal(case[1], h.covers(io, case[0]));
            try expect.equal(@as(u32, 2), h.count());
        }
    }.inSim, .{});
}

test "a file holds the hosts for the next run, and one of curl's is read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const curls =
                "# Your HSTS cache. https://curl.se/docs/hsts.html\n" ++
                ".b.example \"21000102 03:04:05\"\r\n" ++
                "a.example \"unlimited\"\n" ++
                "old.example \"20010101 00:00:00\"\n" ++
                "none.example \"21001301 00:00:00\"\n" ++
                "none.example 21000101 00:00:00\n" ++
                "none.example\n" ++
                "192.0.2.1 \"21000101 00:00:00\"\n";
            var from: Io.Reader = .fixed(curls);
            var h: Hsts = .init(gpa, .{});
            defer h.deinit(io);
            try h.load(io, &from);
            try expect.equal(@as(u32, 2), h.count());
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            try h.save(io, &out.writer);
            for ([_][]const u8{ "\n.b.example \"21000102 03:04:05\"\n", "\na.example \"unlimited\"\n" }) |line| try testing.expect(std.mem.find(u8, out.written(), line) != null);
            var again: Io.Reader = .fixed(out.written());
            var second: Hsts = .init(gpa, .{});
            defer second.deinit(io);
            try second.load(io, &again);
            for ([_]struct { []const u8, bool }{ .{ "x.b.example", true }, .{ "a.example", true }, .{ "x.a.example", false }, .{ "old.example", false } }) |case| try expect.equal(case[1], second.covers(io, case[0]));
        }
    }.inSim, .{});
}

test "a host there is no memory for is not learned, and nothing is lost" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for (0..2) |fail| {
                var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail });
                var h: Hsts = .init(failing.allocator(), .{});
                defer h.deinit(io);
                try expect.failure(error.OutOfMemory, h.learn(io, "a.example", "max-age=9"));
                try expect.equal(@as(u32, 0), h.count());
            }
        }
    }.inSim, .{});
}
