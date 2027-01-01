//! uplink's spans of time: std's `Io.Duration`, in every option it takes and
//! every event it reports. A caller may write any span: one below zero is
//! zero, and one past what a u64 of nanoseconds holds (584 years) is that
//! (aegis's `clampSpan`). A span meets a clock in one place, `after`, so no
//! moment overflows; an `Io.Timeout` a caller gives goes through aegis's
//! `clampTimeout` before it is turned into a deadline, for the same reason.
//! The calendar clock is read in one place, `calendar`, as the instant HTTP
//! dates name.

const std = @import("std");
const expect = @import("shakedown").expect;
const aegis = @import("aegis");
const Io = std.Io;
const almanac = @import("almanac");
const Second = @import("uplink.wire").Second;

/// The calendar clock now, in the whole seconds an HTTP date names: what a
/// cache stamps a response with and a cookie's expiry is measured against.
pub fn calendar(io: Io) Second {
    return .fromTimestampClamped(Io.Clock.real.now(io), .down);
}

/// The instant an HTTP date names, whatever weekday it says; null for what is
/// none. `now` tells the century of a year of two digits.
pub fn httpDate(text: []const u8, now: Second) ?Second {
    const present = almanac.instant.timestamp(now) catch return null;
    const at = almanac.text.http.read(text, present, .{ .weekday = .ignore }) catch return null;
    return almanac.instant.convert(Second, at, .floor) catch null;
}

/// The longest text `httpDateOf` gives.
pub const http_date_len = almanac.text.http.text_len;

/// `at` as an HTTP date, in `out`; null in a year four digits do not name.
pub fn httpDateOf(at: Second, out: *[http_date_len]u8) ?[]const u8 {
    var w: Io.Writer = .fixed(out);
    almanac.text.http.write(&w, at) catch |err| switch (err) {
        error.WriteFailed => aegis.assert.never("an HTTP date has one length"),
        error.OutOfRange => return null,
    };
    return w.buffered();
}

/// The moment `d` after `from`: `from` itself for a span below zero, and
/// 584 years on for one longer.
pub fn after(from: Io.Timestamp, d: Io.Duration) Io.Timestamp {
    return from.addDuration(aegis.units.clampSpan(d));
}

/// A wait of `d`, on the awake clock.
pub fn within(d: Io.Duration) Io.Timeout {
    return aegis.units.clampTimeout(.{ .duration = .{ .raw = d, .clock = .awake } });
}

/// When a wait of `timeout` that starts now ends, on the awake clock; null
/// for one with no end.
pub fn ending(io: Io, timeout: Io.Timeout) ?Io.Timestamp {
    return switch (timeout) {
        .none => null,
        .duration => |d| after(Io.Clock.awake.now(io), d.raw),
        .deadline => |d| if (d.clock == .awake) d.raw else after(Io.Clock.awake.now(io), d.durationFromNow(io).raw),
    };
}

/// How long an operation waits: for as long as nothing moves, until a
/// moment on the awake clock, whichever is first, or with neither for good.
pub const Patience = struct {
    until: ?Io.Timestamp = null,
    silence: ?Io.Duration = null,

    /// When a wait that starts now ends; null for one with no end.
    pub fn end(p: Patience, io: Io) ?Io.Timestamp {
        const quiet = after(Io.Clock.awake.now(io), p.silence orelse return p.until);
        const until = p.until orelse return quiet;
        return if (before(until, quiet)) until else quiet;
    }
};

/// The nearer of two moments, null being none.
pub fn nearer(a: ?Io.Timestamp, b: ?Io.Timestamp) ?Io.Timestamp {
    const x = a orelse return b;
    const y = b orelse return a;
    return if (before(y, x)) y else x;
}

/// How long ago `from` was, on the awake clock it was read from: zero when
/// the clock stepped back since.
pub fn since(io: Io, from: Io.Timestamp) Io.Duration {
    return aegis.units.clampSpan(from.durationTo(Io.Clock.awake.now(io)));
}

/// std's span, as aegis holds it: the same nanoseconds, signed.
const Span = aegis.units.Duration(.nanosecond, i96);

/// Whether `a` is a shorter span than `b`.
pub fn shorter(a: Io.Duration, b: Io.Duration) bool {
    return Span.fromIoDuration(a, .exact).compare(.fromIoDuration(b, .exact)) == .lt;
}

/// `a` and `b` one after the other, clamped as one span is.
pub fn sum(a: Io.Duration, b: Io.Duration) Io.Duration {
    return aegis.units.clampSpan(Span.fromIoDuration(a, .exact).saturatingAdd(.fromIoDuration(b, .exact)).toIoDuration());
}

/// `n` times `a`, clamped as one span is.
pub fn times(a: Io.Duration, n: u32) Io.Duration {
    return aegis.units.clampSpan(Span.fromIoDuration(a, .exact).saturatingMul(n).toIoDuration());
}

/// Whether what is left of a wait is nothing: none, or less, its deadline
/// passed.
pub fn spent(left: Io.Duration) bool {
    return !Span.fromIoDuration(left, .exact).isPositive();
}

/// A moment as std's timestamps hold it, on the clock it was read from: what
/// two timestamps of one clock compare as.
const Moment = aegis.units.Instant(.any, .nanosecond, i96);

/// How `a` and `b`, two timestamps of one clock, are ordered.
pub fn order(a: Io.Timestamp, b: Io.Timestamp) std.math.Order {
    return Moment.fromTimestamp(a, .exact).compare(.fromTimestamp(b, .exact));
}

/// Whether `a` comes before `b`, two timestamps of one clock.
pub fn before(a: Io.Timestamp, b: Io.Timestamp) bool {
    return order(a, b) == .lt;
}

test "an HTTP date is read against now, whatever its weekday, and a year past four digits has none" {
    const at: Second = .fromRaw(784111777);
    try expect.equal(@as(?Second, at), httpDate("Mon, 06 Nov 1994 08:49:37 GMT", at));
    try expect.equal(@as(?Second, at), httpDate("Sunday, 06-Nov-94 08:49:37 GMT", at));
    try expect.equal(null, httpDate("yesterday", at));
    var buf: [http_date_len]u8 = undefined;
    try std.testing.expectEqualStrings("Sun, 06 Nov 1994 08:49:37 GMT", httpDateOf(at, &buf).?);
    try std.testing.expectEqualStrings("Fri, 31 Dec 9999 23:59:59 GMT", httpDateOf(.fromRaw(253402300799), &buf).?);
    try expect.equal(null, httpDateOf(.fromRaw(253402300800), &buf));
    try expect.equal(null, httpDateOf(.fromRaw(std.math.minInt(i64)), &buf));
}

test "a moment after any span is no earlier than its start, and never overflows" {
    const now: Io.Timestamp = .fromNanoseconds(1_800_000_000 * std.time.ns_per_s);
    const longest: Io.Timestamp = .fromNanoseconds(now.nanoseconds + std.math.maxInt(u64));
    try expect.equal(now, after(now, .fromSeconds(-1)));
    try expect.equal(now, after(now, .fromNanoseconds(std.math.minInt(i96))));
    try expect.equal(Io.Timestamp.fromNanoseconds(now.nanoseconds + 250 * std.time.ns_per_ms), after(now, .fromMilliseconds(250)));
    try expect.equal(longest, after(now, .max));
}

test "a wait ends its span from now, at its deadline whatever its clock, or never" {
    const shakedown = @import("shakedown");
    var clock: shakedown.Clock = .init(std.testing.io, .{});
    const io = clock.io();
    const now = Io.Clock.awake.now(io);
    try expect.equal(null, ending(io, .none));
    try expect.equal(after(now, .fromSeconds(2)), ending(io, within(.fromSeconds(2))).?);
    try expect.equal(after(now, .max), ending(io, within(.max)).?);
    try expect.equal(now, ending(io, within(.fromSeconds(-1))).?);
    for ([_]Io.Clock{ .awake, .real, .boot }) |which| {
        const at: Io.Timeout = .{ .deadline = .{ .raw = after(which.now(io), .fromSeconds(3)), .clock = which } };
        try expect.equal(after(now, .fromSeconds(3)), ending(io, at).?);
    }
}

test "patience ends at its moment or after its silence, whichever is first" {
    const shakedown = @import("shakedown");
    var clock: shakedown.Clock = .init(std.testing.io, .{});
    const io = clock.io();
    const soon = after(Io.Clock.awake.now(io), .fromSeconds(1));
    const late = after(Io.Clock.awake.now(io), .fromSeconds(3));
    try expect.equal(null, (Patience{}).end(io));
    try expect.equal(soon, (Patience{ .until = soon }).end(io).?);
    try expect.equal(soon, (Patience{ .silence = .fromSeconds(1) }).end(io).?);
    try expect.equal(soon, (Patience{ .until = late, .silence = .fromSeconds(1) }).end(io).?);
    try expect.equal(soon, (Patience{ .until = soon, .silence = .fromSeconds(3) }).end(io).?);
}

test "spans compare and add as they are, a sum and a multiple held to what one span may be" {
    try std.testing.expect(shorter(.fromSeconds(-1), .zero));
    try std.testing.expect(shorter(.fromMilliseconds(999), .fromSeconds(1)));
    try std.testing.expect(!shorter(.max, .max));
    try expect.equal(Io.Duration.fromMilliseconds(1250), sum(.fromSeconds(1), .fromMilliseconds(250)));
    try expect.equal(Io.Duration.fromNanoseconds(std.math.maxInt(u64)), sum(.max, .max));
    try expect.equal(Io.Duration.fromMilliseconds(750), times(.fromMilliseconds(250), 3));
    try expect.equal(Io.Duration.fromNanoseconds(std.math.maxInt(u64)), times(.max, 2));
}

test "timestamps order as their clock's moments, and a span left is spent at zero or less" {
    const one: Io.Timestamp = .fromNanoseconds(1);
    try std.testing.expect(before(.zero, one));
    try std.testing.expect(!before(one, one));
    try expect.equal(std.math.Order.gt, order(one, .fromNanoseconds(-1)));
    try std.testing.expect(spent(.zero));
    try std.testing.expect(spent(.fromSeconds(-1)));
    try std.testing.expect(!spent(.fromNanoseconds(1)));
}
