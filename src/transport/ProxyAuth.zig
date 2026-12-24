//! How a client answers its proxy, once the proxy has asked: one answer,
//! shared by every connection, so a tunnel through a proxy that wants one
//! is answered once. A Digest answer counts its uses of the nonce across
//! them; a stale nonce is answered once more with the fresh one.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const auth = wire.auth;
const fields = wire.fields;
const Proxy = @import("Proxy.zig");

const ProxyAuth = @This();

/// Private: what the proxy is answered, reached only through the lock
/// beside it.
state: aegis.BlockingGuarded(State),

const State = struct {
    /// The scheme chosen, once the proxy asked or Basic was asked for from
    /// the start.
    answer: ?Answer = null,
    /// Which answer that is.
    current: Given = .none,

    /// Answer with `next` from here on, in place of what was, or with none
    /// until the proxy asks again.
    fn put(state: *State, next: ?Answer) void {
        if (state.answer) |*previous| switch (previous.*) {
            .basic => {},
            .digest => |*d| d.deinit(),
        };
        state.answer = next;
        state.current = @fromBackingInt(@backingInt(state.current) + 1);
    }
};

const Answer = union(enum) {
    basic,
    digest: auth.Digest,
};

/// Which of the proxy's answers a request carried, in the order they were
/// made: `writeField` says, and `challenged` takes it back.
pub const Given = enum(u64) {
    none,
    _,
};

pub const init: ProxyAuth = .{ .state = .init(.{}) };

pub fn deinit(pa: *ProxyAuth, io: Io) void {
    var held = pa.state.acquireUncancelable(io);
    if (held.value().answer) |*a| switch (a.*) {
        .basic => {},
        .digest => |*d| d.deinit(),
    };
    held.deinit(io);
    pa.* = undefined;
}

/// Write `Proxy-Authorization: …` and its line end for a request `method`
/// to `uri` — the request target, `host:port` for a `CONNECT` — when the
/// proxy is answered. Returns the answer written, `.none` when no field was.
pub fn writeField(pa: *ProxyAuth, io: Io, w: *Io.Writer, credential: ?Proxy.Credential, method: []const u8, uri: []const u8) Io.Writer.Error!Given {
    const c = credential orelse return .none;
    var held = pa.state.acquireUncancelable(io);
    defer held.deinit(io);
    const state = held.value();
    if (state.answer == null and c.method == .basic) state.put(.basic);
    const answer = if (state.answer) |*a| a else return .none;
    try w.writeAll("Proxy-Authorization: ");
    switch (answer.*) {
        .basic => try auth.writeBasic(w, c.user, c.password),
        .digest => |*d| try d.writeAnswer(w, c.user, c.password, method, uri),
    }
    try w.writeAll("\r\n");
    return state.current;
}

/// Errors from `challenged`.
pub const ChallengeError = error{
    /// The proxy offers only schemes not spoken here, or none the
    /// credential's method allows; `offered` names them.
    ProxyAuthMethodUnsupported,
    OutOfMemory,
};

/// Take the challenges of a 407 to a request that carried `given`: whether
/// it is to be made again with an answer. False when there is no credential
/// to answer with, or when the answer the proxy has now is the one it
/// refused: a Digest nonce gone stale is answered again, and a Digest answer
/// refused otherwise is given to no other request. When nothing can answer,
/// the offered schemes go to `offered`.
pub fn challenged(pa: *ProxyAuth, gpa: Allocator, io: Io, credential: ?Proxy.Credential, given: Given, headers: *const fields.Headers, offered: *Io.Writer) ChallengeError!bool {
    const c = credential orelse return false;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var challenges: std.ArrayList(auth.Challenge) = .empty;
    var it = headers.iterator();
    while (it.next()) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "proxy-authenticate")) continue;
        const list = auth.parse(arena, f.value) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.MalformedChallenge => continue,
        };
        try challenges.appendSlice(arena, list);
    }
    var held = pa.state.acquireUncancelable(io);
    defer held.deinit(io);
    const state = held.value();
    if (state.answer) |previous| {
        // Another request's challenge was answered while this one was under way.
        if (given != state.current) return true;
        // Answered and refused, unless the nonce only went stale.
        if (previous != .digest) return false;
        const fresh = for (challenges.items) |ch| {
            if (ch.scheme != .digest) continue;
            const stale = ch.param("stale") orelse continue;
            if (std.ascii.eqlIgnoreCase(stale, "true") and auth.Digest.speaks(ch)) break ch;
        } else {
            // A proxy may forget a nonce and not say stale: the answer goes,
            // and the next request is asked, and answers the nonce there is.
            state.put(null);
            return false;
        };
        state.put(.{ .digest = try .init(gpa, fresh, &cnonce(io)) });
        return true;
    }
    switch (auth.pick(challenges.items, c.method, offered)) {
        .digest => |ch| state.put(.{ .digest = try .init(gpa, ch, &cnonce(io)) }),
        .basic => state.put(.basic),
        .unsupported => return error.ProxyAuthMethodUnsupported,
    }
    return true;
}

/// A client nonce for Digest: thirty-two random hex digits, in base64.
fn cnonce(io: Io) [44]u8 {
    var raw: [16]u8 = undefined;
    io.random(&raw);
    const hex = std.fmt.bytesToHex(raw, .lower);
    var out: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &hex);
    return out;
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");

fn headersOf(comptime challenge: []const u8) fields.Headers {
    const list = [_]fields.Field{.{ .name = "Proxy-Authenticate", .value = challenge }};
    return .init(&list);
}

test "Basic is sent from the start when asked for, else only once the proxy asks" {
    const io = test_io.io();
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    var pa: ProxyAuth = .init;
    defer pa.deinit(io);
    try testing.expect(try pa.writeField(io, &w, .{ .user = "a", .password = "b" }, "GET", "/") == .none);
    try testing.expect(try pa.writeField(io, &w, .{ .user = "a", .password = "b", .method = .basic }, "GET", "/") != .none);
    try testing.expectEqualStrings("Proxy-Authorization: Basic YTpi\r\n", w.buffered());
}

test "a Digest challenge is answered, a stale nonce answered again, and a refusal not" {
    const io = test_io.io();
    var pa: ProxyAuth = .init;
    defer pa.deinit(io);
    var offered_buf: [64]u8 = undefined;
    var offered: Io.Writer = .fixed(&offered_buf);
    const credential: Proxy.Credential = .{ .user = "a", .password = "b" };
    try testing.expect(try pa.challenged(testing.allocator, io, credential, .none, &headersOf("Digest realm=\"p\", nonce=\"n1\", qop=\"auth\""), &offered));
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    const first = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(first != .none);
    try testing.expect(std.mem.find(u8, w.buffered(), "nonce=\"n1\"") != null);
    try testing.expect(try pa.challenged(testing.allocator, io, credential, first, &headersOf("Digest realm=\"p\", nonce=\"n2\", stale=true"), &offered));
    w = .fixed(&buf);
    const second = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(std.mem.find(u8, w.buffered(), "nonce=\"n2\"") != null);
    const again = headersOf("Digest realm=\"p\", nonce=\"n3\"");
    try testing.expect(!try pa.challenged(testing.allocator, io, credential, second, &again, &offered));
    // The next request does not give the answer refused, and answers what it
    // is asked.
    w = .fixed(&buf);
    const third = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(third == .none);
    try testing.expect(try pa.challenged(testing.allocator, io, credential, third, &again, &offered));
    _ = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(std.mem.find(u8, w.buffered(), "nonce=\"n3\"") != null);
    var unanswered: ProxyAuth = .init;
    defer unanswered.deinit(io);
    try expect.failure(error.ProxyAuthMethodUnsupported, unanswered.challenged(testing.allocator, io, credential, .none, &headersOf("Negotiate"), &offered));
    try testing.expectEqualStrings("Negotiate", offered.buffered());
    try testing.expect(!try unanswered.challenged(testing.allocator, io, null, .none, &headersOf("Basic"), &offered));
}

test "a request challenged for an answer it did not carry goes again with the one there is" {
    const io = test_io.io();
    const credential: Proxy.Credential = .{ .user = "a", .password = "b" };
    var offered_buf: [64]u8 = undefined;
    var offered: Io.Writer = .fixed(&offered_buf);
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    {
        // Two requests at once, before the proxy asked for anything.
        var pa: ProxyAuth = .init;
        defer pa.deinit(io);
        const asked = headersOf("Basic realm=\"p\"");
        try testing.expect(try pa.challenged(testing.allocator, io, credential, .none, &asked, &offered));
        try testing.expect(try pa.challenged(testing.allocator, io, credential, .none, &asked, &offered));
        const given = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
        try testing.expect(!try pa.challenged(testing.allocator, io, credential, given, &asked, &offered));
    }
    // Two with one nonce, gone stale for both: one fresh nonce serves them.
    var pa: ProxyAuth = .init;
    defer pa.deinit(io);
    try testing.expect(try pa.challenged(testing.allocator, io, credential, .none, &headersOf("Digest realm=\"p\", nonce=\"n1\", qop=\"auth\""), &offered));
    const given = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(try pa.challenged(testing.allocator, io, credential, given, &headersOf("Digest realm=\"p\", nonce=\"n2\", stale=true"), &offered));
    try testing.expect(try pa.challenged(testing.allocator, io, credential, given, &headersOf("Digest realm=\"p\", nonce=\"n3\", stale=true"), &offered));
    w = .fixed(&buf);
    _ = try pa.writeField(io, &w, credential, "CONNECT", "h:443");
    try testing.expect(std.mem.find(u8, w.buffered(), "nonce=\"n2\"") != null);
}

test "a challenge leaves nothing allocated when allocation stops" {
    const shakedown = @import("shakedown");
    const Check = struct {
        fn run(gpa: Allocator) !void {
            var pa: ProxyAuth = .init;
            defer pa.deinit(test_io.io());
            var offered_buf: [64]u8 = undefined;
            var offered: Io.Writer = .fixed(&offered_buf);
            _ = try pa.challenged(gpa, test_io.io(), .{ .user = "a", .password = "b" }, .none, &headersOf("Negotiate, Digest realm=\"r\", nonce=\"n\", opaque=\"o\""), &offered);
        }
    };
    var no_resize: shakedown.alloc.NoResize = .init(testing.allocator);
    try testing.checkAllAllocationFailures(no_resize.allocator(), Check.run, .{});
}
