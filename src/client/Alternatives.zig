//! What a client knows of the ways to an origin over HTTP/3: where the origin
//! said that it answers (`Alt-Svc`, RFC 7838), and whether HTTP/3 was tried and
//! did not work. A client's own, in memory, shared by its tasks.
//!
//! What an origin says replaces all it said before. A way that did not work is
//! left alone for `first_rest`, and for twice as long each time it fails again;
//! once it works that is forgotten. Another place the origin names meanwhile is
//! tried at once, one in each rest. What failed is forgotten, too, where the
//! machine is somewhere else by then: after it slept, or once the origin is
//! reached from another address of the machine's than the one it was reached from
//! when HTTP/3 failed. No system is asked about its networks, so another network
//! that gives the same address goes unnoticed until the rest is over.

const std = @import("std");
const aegis = @import("aegis");
const wire = @import("uplink.wire");
const span = @import("../span.zig");
const Networks = @import("../net/Networks.zig");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Second = wire.Second;

const Alternatives = @This();

/// Origins something is known of: past them, the one longest not asked for
/// goes, so that a server with many names has no more kept.
pub const max_origins = 256;

/// How long HTTP/3 to an origin is left alone after it failed, and the longest
/// that doubling makes of it.
const first_rest = aegis.units.Duration(.second, u32).fromRaw(5 * 60).toIoDuration();
const longest_rest = aegis.units.Duration(.second, u32).fromRaw(48 * 60 * 60).toIoDuration();
/// How long it is where a dial came to nothing for no reason of the origin's or
/// of the way there.
const short_rest = aegis.units.Duration(.second, u32).literal("1m").toIoDuration();
/// How much longer one clock may have run than the other for the machine not to
/// have slept: they are read one after the other.
const least_sleep = aegis.units.Duration(.second, u32).literal("10s").toIoDuration();

/// Addresses that lead each machine somewhere else: its own, those of its link,
/// and the private ones of its network.
pub const near: Networks = .{ .ranges = &near_ranges };
const near_ranges = ranges: {
    @setEvalBranchQuota(20_000);
    break :ranges [_]Networks.Range{
        .of("0.0.0.0/8"),
        .of("127.0.0.0/8"),
        .of("::/127"),
        .of("169.254.0.0/16"),
        .of("fe80::/10"),
        .of("10.0.0.0/8"),
        .of("172.16.0.0/12"),
        .of("192.168.0.0/16"),
        .of("100.64.0.0/10"),
        .of("fc00::/7"),
    };
};

gpa: Allocator,
/// Private: origins, as `Key` writes them, owned, to what is known.
known: aegis.BlockingGuarded(Known) = .init(.{}),
/// Private: how many there are, readable without the lock: a request finds an
/// empty store with it alone.
total: sync.Gauge = .init(.fromRaw(0)),

const Known = struct {
    origins: std.StringHashMapUnmanaged(Origin) = .empty,
    /// The turn of the next to be asked for.
    next_turn: u64 = 0,
};

const Origin = struct {
    said: ?Said = null,
    failure: ?Failure = null,
    /// When a connection over HTTP/3 came to nothing under a request (`doubt`).
    doubted: ?Moment = null,
    /// When a dial over HTTP/3 came to nothing for a reason of this machine's
    /// (`cameToNothing`).
    came_to_nothing: ?Moment = null,
    /// `Known.next_turn` when it was asked for last.
    turn: u64,
};

const Said = struct {
    place: Place,
    /// Exclusive.
    expires: Second,
};

const Failure = struct {
    /// How long HTTP/3 is left alone, from `at` on.
    rest: Io.Duration,
    at: Moment,
    /// The machine's own address on the connection that worked instead.
    from: ?IpAddress,
    elsewhere: Elsewhere = .untried,

    /// What became of the first other place the origin named during the rest.
    const Elsewhere = enum { untried, due, failed };

    /// Whether HTTP/3 is still left alone for it.
    fn holds(failure: *const Failure, now: Moment) bool {
        return failure.elsewhere != .due and failure.lasts(now);
    }

    fn lasts(failure: *const Failure, now: Moment) bool {
        return failure.at.isWithin(failure.rest, now);
    }
};

/// A moment on the clock that runs while the machine sleeps, and on the one
/// that does not.
pub const Moment = struct {
    /// Private: the two, read one after the other.
    all: Io.Timestamp,
    up: Io.Timestamp,

    pub fn now(io: Io) Moment {
        return .{ .all = Io.Clock.boot.now(io), .up = Io.Clock.awake.now(io) };
    }

    /// Whether `long` is not over, on a machine that did not sleep since.
    fn isWithin(then: Moment, long: Io.Duration, later: Moment) bool {
        return !then.sleptUntil(later) and span.shorter(then.all.durationTo(later.all), long);
    }

    /// Whether the machine slept between the two.
    pub fn sleptUntil(then: Moment, later: Moment) bool {
        const up = then.up.durationTo(later.up);
        return span.shorter(span.sum(up, least_sleep), then.all.durationTo(later.all));
    }
};

/// Where an origin says that it answers.
pub const Place = struct {
    /// Private: the host's bytes; `host` reads them.
    name: Name,
    port: u16,
    /// The origin itself was reached at an address that is `near`: the place it
    /// names may be at one too.
    may_be_near: bool = false,

    const Name = aegis.bounded.Array(u8, Io.net.HostName.max_len);

    /// The host, without IPv6 brackets; empty for the origin's own.
    pub fn host(p: *const Place) []const u8 {
        return p.name.constItems();
    }
};

/// What is known of an origin.
pub const Answer = struct {
    /// Where it said that it answers over HTTP/3; null where it did not, or no
    /// longer.
    said: ?Place = null,
    /// HTTP/3 to it failed not long ago.
    rests: bool = false,
    /// A connection over HTTP/3 came to nothing under a request, and the origin
    /// was not asked since.
    is_doubted: bool = false,
    /// A dial over HTTP/3 came to nothing a moment ago, which says nothing of the
    /// origin: another would too.
    came_to_nothing: bool = false,
};

/// An origin's name in the store: its host lower-cased, and its port.
const Key = struct {
    bytes: [Io.net.HostName.max_len + 6]u8 = undefined,

    fn of(k: *Key, host: []const u8, port: u16) ?[]const u8 {
        if (host.len > Io.net.HostName.max_len) return null;
        const name = std.ascii.lowerString(&k.bytes, host);
        const rest = std.mem.print(k.bytes[name.len..], ":{d}", .{port}) catch aegis.assert.never("a port has five digits at most");
        return k.bytes[0 .. name.len + rest.len];
    }
};

pub fn init(gpa: Allocator) Alternatives {
    return .{ .gpa = gpa };
}

/// Free everything. No task may be using the store.
pub fn deinit(a: *Alternatives) void {
    const known = a.known.teardown();
    var keys = known.origins.keyIterator();
    while (keys.next()) |key| a.gpa.free(key.*);
    known.origins.deinit(a.gpa);
    a.* = undefined;
}

/// What is known of the `https` origin `host` on `port`.
pub fn of(a: *Alternatives, io: Io, host: []const u8, port: u16) Answer {
    if (a.isEmpty()) return .{};
    var key: Key = .{};
    const name = key.of(host, port) orelse return .{};
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    const known = held.value();
    const origin = known.origins.getPtr(name) orelse return .{};
    touch(known, origin);
    if (origin.said) |said| if (said.expires.compare(span.calendar(io)) != .gt) {
        origin.said = null;
    };
    var answer: Answer = .{ .said = if (origin.said) |said| said.place else null };
    if (origin.failure) |failure| {
        const now: Moment = .now(io);
        answer.rests = failure.holds(now);
        if (failure.at.sleptUntil(now)) origin.failure = null;
    }
    if (origin.doubted) |at| {
        const now: Moment = .now(io);
        answer.is_doubted = at.isWithin(first_rest, now);
        if (!answer.is_doubted) origin.doubted = null;
    }
    if (origin.came_to_nothing) |at| {
        answer.came_to_nothing = at.isWithin(short_rest, .now(io));
        if (!answer.came_to_nothing) origin.came_to_nothing = null;
    }
    return answer;
}

/// Take what the origin said in the `Alt-Svc` fields of a response of its own,
/// over TLS that was checked. The first way over HTTP/3 it names is kept, and
/// where it names none, what it said before goes. Without memory for it nothing
/// is learned, and requests go as they did. The origin was reached at `peer`, null
/// where the response came from a place it had named.
pub fn learn(a: *Alternatives, io: Io, host: []const u8, port: u16, headers: *const wire.fields.Headers, peer: ?IpAddress) void {
    if (headers.getKnown(.@"alt-svc") == null) return;
    var said = read(headers, span.calendar(io)) orelse return a.forget(io, host, port);
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    const origin = a.enter(held.value(), name) orelse return;
    said.place.may_be_near = if (peer) |address| near.contains(address) else if (origin.said) |before| before.place.may_be_near else false;
    // Another place did not fail. An origin that names one after the other has one
    // of them tried.
    if (origin.said) |before| if (before.place.port != said.place.port or !std.ascii.eqlIgnoreCase(before.place.host(), said.place.host())) {
        if (origin.failure) |*failure| if (failure.elsewhere == .untried) {
            failure.elsewhere = .due;
        };
    };
    origin.said = said;
}

fn read(headers: *const wire.fields.Headers, now: Second) ?Said {
    var found: ?Said = null;
    var elements = headers.values("alt-svc");
    while (elements.next()) |element| {
        if (std.mem.eql(u8, element, wire.alt_svc.clear)) return null;
        if (found != null) continue;
        const way = wire.alt_svc.Alternative.parse(element) orelse continue;
        if (!std.mem.eql(u8, way.protocol, "h3")) continue;
        const left = way.max_age -| wire.cache.age(headers);
        if (left == 0) continue;
        // A host longer than a name may be is nowhere.
        const name = (Place.Name.fromSlice(way.host) catch null) orelse continue;
        found = .{ .place = .{ .name = name, .port = way.port }, .expires = now.saturatingAdd(.fromRaw(left)) };
    }
    return found;
}

/// A connection to the origin over HTTP/3 came to nothing under a request. The
/// next goes without HTTP/3: that reaches the origin, and HTTP/3 `failed`, or it
/// does not, and nothing is known (`undoubt`). A doubt nobody asked about for as
/// long as the first rest is none any more.
pub fn doubt(a: *Alternatives, io: Io, host: []const u8, port: u16) void {
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    // Without memory for it, HTTP/3 is tried again.
    const origin = a.enter(held.value(), name) orelse return;
    origin.doubted = .now(io);
}

/// A dial to the origin over HTTP/3 came to nothing for a reason of this
/// machine's, or found nowhere to go: the next is left for a moment.
pub fn cameToNothing(a: *Alternatives, io: Io, host: []const u8, port: u16) void {
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    // Without memory for it, it is tried again.
    const origin = a.enter(held.value(), name) orelse return;
    origin.came_to_nothing = .now(io);
}

/// The origin was not reached without HTTP/3 either.
pub fn undoubt(a: *Alternatives, io: Io, host: []const u8, port: u16) void {
    if (a.isEmpty()) return;
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    const origin = held.value().origins.getPtr(name) orelse return;
    origin.doubted = null;
    a.tidy(held.value(), name);
}

/// HTTP/3 to the origin did not work, and another connection did, from the
/// machine's address `from`: leave it alone for a while. Two that failed at once
/// failed once.
pub fn failed(a: *Alternatives, io: Io, host: []const u8, port: u16, from: ?IpAddress) void {
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    // Without memory for it, it is tried again.
    const origin = a.enter(held.value(), name) orelse return;
    origin.doubted = null;
    const now: Moment = .now(io);
    if (origin.failure) |*before| if (before.holds(now)) return;
    const rest = if (origin.failure) |before| if (before.at.sleptUntil(now)) first_rest else longer(before.rest) else first_rest;
    const is_elsewhere = if (origin.failure) |*before| before.elsewhere == .due and before.lasts(now) else false;
    origin.failure = .{ .rest = rest, .at = now, .from = from, .elsewhere = if (is_elsewhere) .failed else .untried };
}

fn longer(rest: Io.Duration) Io.Duration {
    const twice = span.sum(rest, rest);
    return if (span.shorter(twice, longest_rest)) twice else longest_rest;
}

/// HTTP/3 to the origin works: a response came over it.
pub fn worked(a: *Alternatives, io: Io, host: []const u8, port: u16) void {
    a.forgive(io, host, port, null);
}

/// The origin was reached without HTTP/3, from the machine's address `from`:
/// where that is not the one it was reached from when HTTP/3 failed, the machine
/// is on another network, and what failed on the last one may work on this.
pub fn reached(a: *Alternatives, io: Io, host: []const u8, port: u16, from: IpAddress) void {
    a.forgive(io, host, port, from);
}

/// Forget the failure, and with it any doubt; with `from`, the failure alone, and
/// not one of the network that is on.
fn forgive(a: *Alternatives, io: Io, host: []const u8, port: u16, from: ?IpAddress) void {
    if (a.isEmpty()) return;
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    const origin = held.value().origins.getPtr(name) orelse return;
    if (from) |here| {
        const failure = origin.failure orelse return;
        if (!isElsewhere(failure.from orelse return, here)) return;
    } else {
        origin.doubted = null;
        origin.came_to_nothing = null;
    }
    origin.failure = null;
    a.tidy(held.value(), name);
}

/// Whether two addresses of the machine's tell of two networks: one of another
/// family says nothing.
fn isElsewhere(then: IpAddress, now: IpAddress) bool {
    return switch (then) {
        .ip4 => |x| now == .ip4 and !std.mem.eql(u8, &x.bytes, &now.ip4.bytes),
        .ip6 => |x| now == .ip6 and !std.mem.eql(u8, &x.bytes, &now.ip6.bytes),
    };
}

/// What the origin said is taken back, by itself or because the place it named
/// does not speak for it (RFC 7838 §6).
pub fn forget(a: *Alternatives, io: Io, host: []const u8, port: u16) void {
    if (a.isEmpty()) return;
    var key: Key = .{};
    const name = key.of(host, port) orelse return;
    var held = a.known.acquireUncancelable(io);
    defer held.deinit(io);
    const origin = held.value().origins.getPtr(name) orelse return;
    origin.said = null;
    a.tidy(held.value(), name);
}

fn isEmpty(a: *const Alternatives) bool {
    return a.total.load(.monotonic).eql(.fromRaw(0));
}

fn touch(known: *Known, origin: *Origin) void {
    origin.turn = known.next_turn;
    known.next_turn += 1;
}

/// The origin `name`, entered where it is not known; null without memory for it.
fn enter(a: *Alternatives, known: *Known, name: []const u8) ?*Origin {
    if (known.origins.getPtr(name)) |origin| {
        touch(known, origin);
        return origin;
    }
    known.origins.ensureUnusedCapacity(a.gpa, 1) catch return null;
    const key = a.gpa.dupe(u8, name) catch return null;
    if (known.origins.count() == max_origins) a.dropOldest(known);
    const entry = known.origins.getOrPutAssumeCapacity(key);
    entry.value_ptr.* = .{ .turn = 0 };
    touch(known, entry.value_ptr);
    a.total.store(.fromRaw(known.origins.count()), .monotonic);
    return entry.value_ptr;
}

/// Let go of an origin nothing is known of any more.
fn tidy(a: *Alternatives, known: *Known, name: []const u8) void {
    const origin = known.origins.getPtr(name) orelse return;
    if (origin.said == null and origin.failure == null and origin.doubted == null and origin.came_to_nothing == null) a.drop(known, name);
}

fn dropOldest(a: *Alternatives, known: *Known) void {
    var oldest: ?[]const u8 = null;
    var turn: u64 = std.math.maxInt(u64);
    var it = known.origins.iterator();
    while (it.next()) |entry| if (entry.value_ptr.turn < turn) {
        turn = entry.value_ptr.turn;
        oldest = entry.key_ptr.*;
    };
    a.drop(known, oldest orelse return);
}

fn drop(a: *Alternatives, known: *Known, name: []const u8) void {
    const entry = known.origins.fetchRemove(name) orelse return;
    a.gpa.free(entry.key);
    a.total.store(.fromRaw(known.origins.count()), .monotonic);
}

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const test_io = @import("../testing/io.zig");

/// A store on a clock the test moves.
const Try = struct {
    clock: shakedown.Clock,
    io: Io = undefined,
    store: Alternatives,

    fn begin(t: *Try, gpa: Allocator) void {
        t.* = .{ .clock = .init(test_io.io(), .{}), .store = .init(gpa) };
        t.io = t.clock.io();
    }

    fn says(t: *Try, host: []const u8, value: []const u8) void {
        t.hears(host, &.{.{ .name = "Alt-Svc", .value = value }});
    }

    fn hears(t: *Try, host: []const u8, fields: []const wire.fields.Field) void {
        const headers: wire.fields.Headers = .init(fields);
        t.store.learn(t.io, host, 443, &headers, there);
    }

    /// The port the origin named, zero for none.
    fn port(t: *Try, host: []const u8) u16 {
        const said = t.store.of(t.io, host, 443).said orelse return 0;
        return said.port;
    }

    fn rests(t: *Try) bool {
        return t.store.of(t.io, "a.example", 443).rests;
    }

    fn fails(t: *Try) void {
        t.store.failed(t.io, "a.example", 443, here);
    }

    fn count(t: *Try) u32 {
        return t.store.total.load(.monotonic).raw();
    }

    const here: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 50_000 } };
    /// The origin.
    const there: IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 443 } };
};

test "an origin may name a place at a near address where it was reached at one itself" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            const headers: wire.fields.Headers = .init(&.{.{ .name = "Alt-Svc", .value = "h3=\":1\"" }});
            const Case = struct { ?[]const u8, bool };
            for ([_]Case{
                .{ null, false },
                .{ "127.0.0.1", true },
                // A place it named says no more than it did.
                .{ null, true },
                .{ "203.0.113.7", false },
                .{ null, false },
                .{ "::1", true },
                .{ "2001:db8::1", false },
                .{ "fe80::1", true },
                .{ "::ffff:203.0.113.7", false },
                .{ "::ffff:192.168.1.1", true },
            }) |case| {
                const peer, const may_be_near = case;
                errdefer std.debug.print("reached at {s}\n", .{peer orelse "a place it named"});
                t.store.learn(t.io, "a.example", 443, &headers, if (peer) |text| try .parse(text, 443) else null);
                const said = t.store.of(t.io, "a.example", 443).said orelse return error.NothingLearned;
                try expect.equal(may_be_near, said.may_be_near);
            }
        }
    }.inSim, .{});
}

test "an origin's word on HTTP/3 counts for as long as it says, and its last one alone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            try expect.equal(@as(u16, 0), t.port("a.example"));
            t.says("A.Example", "h2=\":1\", h3=\"b.example:2\"; ma=100, h3=\":3\"");
            const said = t.store.of(t.io, "a.example", 443).said orelse return error.NothingLearned;
            try testing.expectEqualStrings("b.example", said.host());
            try expect.equal(@as(u16, 2), said.port);
            // Another port is another origin.
            try expect.equal(true, t.store.of(t.io, "a.example", 8443).said == null);
            t.clock.advance(.fromSeconds(99));
            try expect.equal(@as(u16, 2), t.port("a.example"));
            t.clock.advance(.fromSeconds(1));
            try expect.equal(@as(u16, 0), t.port("a.example"));
            for ([_]struct { []const u8, u16 }{
                .{ "h3=\":4\"", 4 },
                .{ "h3=\":5\"; ma=0", 0 },
                .{ "h3=\":6\"", 6 },
                .{ "h2=\":7\"", 0 },
                .{ "h3=\":8\"", 8 },
                .{ "clear", 0 },
                .{ "h3-29=\":9\", nonsense, h3=\":10\"", 10 },
                .{ "h3=\":11\", clear", 0 },
            }) |case| {
                errdefer std.debug.print("value: {s}\n", .{case[0]});
                t.says("a.example", case[0]);
                try expect.equal(case[1], t.port("a.example"));
            }
            try expect.equal(@as(u32, 0), t.count());
            // What a cache on the way kept is as much older.
            t.hears("a.example", &.{ .{ .name = "Age", .value = "60" }, .{ .name = "Alt-Svc", .value = "h3=\":12\"; ma=100" } });
            t.clock.advance(.fromSeconds(39));
            try expect.equal(@as(u16, 12), t.port("a.example"));
            t.clock.advance(.fromSeconds(1));
            try expect.equal(@as(u16, 0), t.port("a.example"));
        }
    }.inSim, .{});
}

test "a way that failed is left alone, for twice as long each time, until it works" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            for ([_]i64{ 5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 2880, 2880 }) |minutes| {
                errdefer std.debug.print("minutes: {d}\n", .{minutes});
                t.fails();
                t.clock.advance(.fromSeconds(minutes * 60 - 1));
                try expect.equal(true, t.rests());
                t.clock.advance(.fromSeconds(1));
                try expect.equal(false, t.rests());
            }
            t.store.worked(t.io, "a.example", 443);
            try expect.equal(@as(u32, 0), t.count());
            // Two that failed at once, as two requests' may, are one failure.
            t.fails();
            t.fails();
            t.clock.advance(.fromSeconds(5 * 60));
            try expect.equal(false, t.rests());
            // The same place said again failed all the same; another did not.
            t.says("a.example", "h3=\":1\"");
            t.fails();
            t.says("a.example", "h3=\":1\"; ma=9");
            try expect.equal(true, t.rests());
            t.says("a.example", "h3=\":2\"");
            try expect.equal(false, t.rests());
        }
    }.inSim, .{});
}

test "an origin that names one place after the other has one more of them tried in each rest" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            t.says("a.example", "h3=\":1\"");
            t.fails();
            for ([_]i64{ 10, 40, 160, 640 }) |minutes| {
                errdefer std.debug.print("minutes: {d}\n", .{minutes});
                try expect.equal(true, t.rests());
                t.says("a.example", "h3=\":2\"");
                try expect.equal(false, t.rests());
                t.fails();
                for (0..3) |_| for ([_][]const u8{ "h3=\":1\"", "h3=\":2\"" }) |place| {
                    t.says("a.example", place);
                    try expect.equal(true, t.rests());
                };
                t.clock.advance(.fromSeconds(minutes * 60 - 1));
                try expect.equal(true, t.rests());
                t.clock.advance(.fromSeconds(1));
                try expect.equal(false, t.rests());
                t.says("a.example", "h3=\":1\"");
                t.fails();
            }
        }
    }.inSim, .{});
}

test "a doubt lasts until the origin is reached one way or the other, or nobody asked for as long as the first rest" {
    try test_io.simulated(struct {
        const After = enum { failed, undoubted, worked, time, sleep };

        fn inSim() !void {
            for (std.enums.values(After)) |after| {
                errdefer std.debug.print("after: {t}\n", .{after});
                var t: Try = undefined;
                t.begin(testing.allocator);
                defer t.store.deinit();
                t.store.doubt(t.io, "a.example", 443);
                t.clock.advance(.fromSeconds(5 * 60 - 1));
                const known = t.store.of(t.io, "a.example", 443);
                try testing.expect(known.is_doubted and !known.rests);
                switch (after) {
                    .failed => t.fails(),
                    .undoubted => t.store.undoubt(t.io, "a.example", 443),
                    .worked => t.store.worked(t.io, "a.example", 443),
                    .time => t.clock.advance(.fromSeconds(1)),
                    .sleep => t.clock.suspendFor(.fromSeconds(60)),
                }
                const then = t.store.of(t.io, "a.example", 443);
                try expect.equal(false, then.is_doubted);
                try expect.equal(after == .failed, then.rests);
            }
        }
    }.inSim, .{});
}

test "what failed is tried again once the machine slept, or has another address" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            t.fails();
            t.clock.suspendFor(.fromSeconds(5));
            try expect.equal(true, t.rests());
            t.clock.suspendFor(.fromSeconds(60));
            try expect.equal(false, t.rests());
            // The failures before the sleep do not count either.
            t.fails();
            t.clock.advance(.fromSeconds(5 * 60));
            try expect.equal(false, t.rests());
            t.fails();
            t.store.reached(t.io, "a.example", 443, .{ .ip4 = .{ .bytes = Try.here.ip4.bytes, .port = 50_001 } });
            t.store.reached(t.io, "a.example", 443, .{ .ip6 = .{ .bytes = @splat(1), .port = 1 } });
            t.store.reached(t.io, "b.example", 443, .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 1 } });
            try expect.equal(true, t.rests());
            t.store.reached(t.io, "a.example", 443, .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 1 } });
            try expect.equal(false, t.rests());
        }
    }.inSim, .{});
}

test "a full store lets go of the origin longest not asked for" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            t.begin(testing.allocator);
            defer t.store.deinit();
            var name: [16]u8 = undefined;
            for (0..max_origins) |i| t.says(try std.mem.print(&name, "{d}.example", .{i}), "h3=\":1\"");
            try expect.equal(@as(u16, 1), t.port("0.example"));
            t.says("new.example", "h3=\":1\"");
            try expect.equal(@as(u32, max_origins), t.count());
            try expect.equal(@as(u16, 1), t.port("0.example"));
            try expect.equal(@as(u16, 0), t.port("1.example"));
            try expect.equal(@as(u16, 1), t.port("new.example"));
            // The place it named does not speak for it.
            t.store.forget(t.io, "new.example", 443);
            try expect.equal(@as(u16, 0), t.port("new.example"));
        }
    }.inSim, .{});
}

test "without memory nothing is learned, and nothing is lost" {
    try test_io.simulated(struct {
        fn inSim() !void {
            for (0..2) |fail| {
                var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail });
                var t: Try = undefined;
                t.begin(failing.allocator());
                defer t.store.deinit();
                t.says("a.example", "h3=\":1\"");
                try expect.equal(@as(u32, 0), t.count());
            }
        }
    }.inSim, .{});
}
