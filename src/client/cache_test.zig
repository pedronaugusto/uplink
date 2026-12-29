//! The client's HTTP cache (RFC 9111) against a server of the tests' own:
//! what is served from store, what goes to the network, and what is kept.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const aegis = @import("aegis");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const test_io = @import("../testing/io.zig");
const Client = @import("Client.zig");
const Cache = @import("Cache.zig");
const CookieJar = @import("CookieJar.zig");
const Credentials = @import("Credentials.zig");
const Prepare = @import("Prepare.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const url_mod = @import("uplink.wire").url;
const Held = @import("uplink.wire").cache.Kind;
const Method = @import("uplink.wire").Method;
const Server = @import("../testing/Server.zig");
const policy = @import("policy.zig");
const Diagnostics = @import("../transport/Diagnostics.zig");
const Observer = @import("../transport/Observer.zig");
const repeat = shakedown.corpus.repeat;

/// The stores every exchange below runs over.
const Kind = enum { memory, disk };
const kinds = [_]Kind{ .memory, .disk };

/// A cache in memory or in a directory, and a client over it.
const Fixture = struct {
    store: union(Kind) { memory: Cache.Memory, disk: struct { tmp: testing.TmpDir, disk: Cache.Disk } },
    cache: Cache,
    client: Client,

    fn init(f: *Fixture, io: Io, kind: Kind) !void {
        switch (kind) {
            .memory => f.store = .{ .memory = .init(testing.allocator, .literal("1MiB")) },
            .disk => {
                var tmp = testing.tmpDir(.{ .iterate = true });
                errdefer tmp.cleanup();
                f.store = .{ .disk = .{ .tmp = tmp, .disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") }) } };
            },
        }
        f.cache = .init(switch (f.store) {
            .memory => |*m| m.store(),
            .disk => |*d| d.disk.store(),
        }, .{});
        f.client = .init(testing.allocator, .{ .cache = &f.cache, .decompress = false });
    }

    fn deinit(f: *Fixture, io: Io) void {
        f.client.deinit(io);
        switch (f.store) {
            .memory => |*m| m.deinit(io),
            .disk => |*d| {
                d.disk.deinit(io);
                d.tmp.cleanup();
            },
        }
    }
};

const Got = struct {
    status: u16,
    cache: Response.CacheStatus,
    body: []u8,
    age: ?[]const u8 = null,
};

/// A whole exchange: the body read to its end.
fn get(f: *Fixture, io: Io, url: []const u8, headers: []const std.http.Header) !Got {
    return ask(&f.client, io, .{ .url = url, .headers = headers });
}

fn ask(client: *Client, io: Io, request: Request) !Got {
    var response = try client.send(io, request);
    defer response.deinit(io);
    const body = try response.collect(testing.allocator, io, .limited(1 << 20));
    return .{ .status = @backingInt(response.status), .cache = response.cache, .body = body };
}

fn expectGot(got: Got, status: u16, cache: Response.CacheStatus, body: []const u8) !void {
    defer testing.allocator.free(got.body);
    try expect.equal(status, got.status);
    try expect.equal(cache, got.cache);
    try testing.expectEqualStrings(body, got.body);
}

test "a fresh response is served from the store, with its Age, and the server asked once" {
    for (kinds) |kind| try freshServed(kind);
}

fn freshServed(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/a");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    var response = try f.client.send(io, .{ .url = url });
    defer response.deinit(io);
    try expect.equal(Response.CacheStatus.hit, response.cache);
    try testing.expect(response.headers.get("age") != null);
    try testing.expectEqualStrings("3", response.headers.get("content-length").?);
    const body = try response.collect(testing.allocator, io, .limited(64));
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("one", body);
    try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
}

test "a response is as old as its Age said when it came, and stale by it" {
    for (kinds) |kind| {
        try agedServed(kind, "50", .hit);
        try agedServed(kind, "60", .miss);
        try agedServed(kind, "4294967296", .miss);
    }
}

/// A response with `Age: said` and a minute to live, asked for twice.
fn agedServed(kind: Kind, comptime said: []const u8, second: Response.CacheStatus) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nAge: " ++ said ++ "\r\nContent-Length: 3\r\n\r\none"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/a");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    var response = try f.client.send(io, .{ .url = url });
    defer response.deinit(io);
    try expect.equal(second, response.cache);
    if (second == .hit) try testing.expect(try ageIn(&response) >= 50);
}

fn ageIn(response: *const Response) !u32 {
    return std.fmt.parseUnsigned(u32, response.headers.get("age").?, 10);
}

/// A stale 200 from long ago, and a 304 that came through another cache half
/// a minute after its origin gave it, with no `Date`.
fn agedCheck(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "if-none-match") != null)
        return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\nAge: 30\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nETag: \"v1\"\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\none" };
}

test "a response a 304 brought up to date is as old as the 304" {
    for (kinds) |kind| try agedByCheck(kind);
}

fn agedByCheck(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = agedCheck });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/a");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    for ([_]Response.CacheStatus{ .revalidated, .hit }) |said| {
        var response = try f.client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(said, response.cache);
        const age = try ageIn(&response);
        try testing.expect(age >= 30);
        try testing.expect(age < 60);
    }
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
}

test "a response served from memory allocates nothing" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\none"));
    defer server.stop();
    var counting: shakedown.alloc.Counting = .init(testing.allocator);
    var memory: Cache.Memory = .init(counting.allocator(), .literal("1MiB"));
    defer memory.deinit(io);
    var cache: Cache = .init(memory.store(), .{});
    var client: Client = .init(counting.allocator(), .{ .cache = &cache });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/a");
    for (0..23) |i| {
        if (i == 3) counting = .{ .child = counting.child, .live_bytes = counting.live_bytes };
        var response = try client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(if (i == 0) Response.CacheStatus.miss else .hit, response.cache);
        try testing.expectEqualStrings("3", response.headers.get("content-length").?);
        try testing.expectEqualStrings("\"v1\"", response.headers.get("etag").?);
        try expect.equal(i != 0, response.headers.get("age") != null);
        var body: [8]u8 = undefined;
        const n = try response.reader(io).readSliceShort(&body);
        try testing.expectEqualStrings("one", body[0..n]);
    }
    try expect.equal(@as(u64, 0), counting.allocations);
    try expect.equal(@as(u64, 0), counting.frees);
}

/// A body far past what a response's reader holds, so one read in part
/// has not all arrived.
const large: [64 << 10]u8 = @splat('x');

test "a body read in part is never stored, and no-store is never stored" {
    for (kinds) |kind| try partNeverStored(kind);
}

fn partNeverStored(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 65536\r\n\r\n" ++ large));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/partial");
    {
        var response = try f.client.send(io, .{ .url = url });
        defer response.deinit(io);
        var two: [2]u8 = undefined;
        try response.reader(io).readSliceAll(&two);
    }
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, &large);
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
    // Read whole, it is.
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, &large);

    const never = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: no-store, max-age=60\r\nContent-Length: 2\r\n\r\nno"));
    defer never.stop();
    var nbuf: [64]u8 = undefined;
    const nurl = never.url(&nbuf, "/");
    try expectGot(try get(&f, io, nurl, &.{}), 200, .miss, "no");
    try expectGot(try get(&f, io, nurl, &.{}), 200, .miss, "no");
    try expect.equal(@as(u64, 2), never.requests.load(.monotonic).raw());
}

test "a body past max_entry is not stored, its length declared or not, and one at it is" {
    for (kinds) |kind| {
        try boundedEntry(kind, "Content-Length: 17\r\n\r\n" ++ "seventeen bytes..", .miss);
        try boundedEntry(kind, "Transfer-Encoding: chunked\r\n\r\n" ++ "8\r\nseventee\r\n9\r\nn bytes..\r\n0\r\n\r\n", .miss);
        try boundedEntry(kind, "Transfer-Encoding: chunked\r\n\r\n" ++ "8\r\nseventee\r\n8\r\nn bytes.\r\n0\r\n\r\n", .hit);
    }
}

fn boundedEntry(kind: Kind, comptime framed: []const u8, second: Response.CacheStatus) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n" ++ framed));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.cache.options.max_entry = .fromRaw(16);
    var buf: [64]u8 = undefined;
    const body: []const u8 = if (second == .hit) "seventeen bytes." else "seventeen bytes..";
    try expectGot(try get(&f, io, server.url(&buf, "/"), &.{}), 200, .miss, body);
    try expectGot(try get(&f, io, server.url(&buf, "/"), &.{}), 200, second, body);
}

test "a coded body read to its end is stored, though its chunks end after the coding does" {
    const io = test_io.io();
    // `one` as zlib, whose decoder stops at the checksum, before the last chunk.
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n" ++
        "b\r\n" ++ "\x78\xda\xcb\xcf\x4b\x05\x00\x02\x91\x01\x43" ++ "\r\n0\r\n\r\n"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    for ([_]Response.CacheStatus{ .miss, .hit }) |said| {
        var response = try client.send(io, .{ .url = server.url(&buf, "/coded") });
        defer response.deinit(io);
        const body = try response.collect(testing.allocator, io, .limited(64));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("one", body);
        try expect.equal(said, response.cache);
    }
    try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
}

/// An origin with an entity tag: a 200 stale at once, then 304s to a
/// request that names its tag, each with a new field and a lifetime.
const Validating = struct {
    fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
        if (Server.headerValue(request.head, "if-none-match")) |tag| if (std.mem.eql(u8, tag, "\"v1\""))
            return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\nX-Checked: yes\r\n\r\n" };
        return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\none" };
    }
};

test "a stale response with a validator is revalidated: a 304 serves the stored body with the 304's fields, then fresh" {
    for (kinds) |kind| try revalidated(kind);
}

fn revalidated(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Validating.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/v");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    {
        var response = try f.client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(Response.CacheStatus.revalidated, response.cache);
        try expect.equal(@as(u16, 200), @backingInt(response.status));
        try testing.expectEqualStrings("yes", response.headers.get("x-checked").?);
        const body = try response.collect(testing.allocator, io, .limited(64));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("one", body);
    }
    const seen = try server.received(testing.allocator);
    defer testing.allocator.free(seen);
    try testing.expect(std.mem.find(u8, seen, "If-None-Match: \"v1\"\r\n") != null);
    // The 304's max-age is the variant's now.
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "one");
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
}

test "a caller that asked no condition is given no 304, whichever allocation of its request fails" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Validating.answer });
    defer server.stop();
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/v");
    var fail: usize = 0;
    while (true) : (fail += 1) {
        errdefer std.debug.print("allocation {d} fails\n", .{fail});
        var memory: Cache.Memory = .init(testing.allocator, .literal("1MiB"));
        defer memory.deinit(io);
        var cache: Cache = .init(memory.store(), .{});
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var client: Client = .init(failing.allocator(), .{ .cache = &cache, .decompress = false });
        defer client.deinit(io);
        try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
        failing.fail_index = failing.alloc_index + fail;
        const got = ask(&client, io, .{ .url = url }) catch |err| {
            try expect.equal(error.OutOfMemory, err);
            continue;
        };
        defer testing.allocator.free(got.body);
        try expect.equal(@as(u16, 200), got.status);
        try testing.expectEqualStrings("one", got.body);
        if (!failing.has_induced_failure) break;
    }
    // The merged head is an allocation of its own.
    try testing.expect(fail > 0);
}

/// An origin whose 304 to any condition is as cacheable as its 200.
fn conditional(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "if-none-match") != null) return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none" };
}

test "a 304 to the caller's own condition is the caller's, and answers no later request" {
    for (kinds) |kind| try conditionAnswered(kind);
}

fn conditionAnswered(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = conditional });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{.{ .name = "If-None-Match", .value = "\"v1\"" }}), 304, .miss, "");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "one");
}

/// An origin whose representation is `A` at first and `B` from its second
/// request on, revalidated at every use.
fn changing(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.number == 0) return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"A\"\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\none" };
    if (Server.headerValue(request.head, "if-none-match")) |tag| if (std.mem.eql(u8, tag, "\"B\"")) return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"B\"\r\nCache-Control: max-age=60\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"B\"\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\ntwo" };
}

test "a caller's condition goes alone, and its 304 brings up to date only the variant it names" {
    for (kinds) |kind| try conditionAlone(kind);
}

fn conditionAlone(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = changing });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    const holding: []const std.http.Header = &.{.{ .name = "If-None-Match", .value = "\"B\"" }};
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    // The caller holds `B`, the store `A`: the 304 is about the caller's.
    try expectGot(try get(&f, io, url, holding), 304, .miss, "");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "two");
    // Now both hold `B`: the 304 gives the variant its minute too.
    try expectGot(try get(&f, io, url, holding), 304, .miss, "");
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "two");
    // The variant's own tag was sent when the caller named none, never with it.
    const seen = try server.received(testing.allocator);
    defer testing.allocator.free(seen);
    try expect.equal(@as(usize, 1), std.mem.count(u8, seen, "If-None-Match: \"A\"\r\n"));
    try expect.equal(@as(usize, 2), std.mem.count(u8, seen, "If-None-Match: \"B\"\r\n"));
}

/// An origin whose first answer is `one`, stale at once, and whose others are
/// `two`, good for a minute; its 304 to a condition has the fields `said`.
fn checkedBy(comptime said: []const u8) Server.Handler {
    return .{ .answer = struct {
        fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
            if (Server.headerValue(request.head, "if-none-match") != null) return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nX-Checked: yes\r\n" ++ said ++ "\r\n" };
            if (request.number == 0) return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nVary: Accept\r\nCache-Control: max-age=0\r\nX-A: a\r\nContent-Length: 3\r\n\r\none" };
            return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nVary: Accept\r\nCache-Control: max-age=60\r\nX-A: a\r\nContent-Length: 3\r\n\r\ntwo" };
        }
    }.answer };
}

/// What the second request and the third are given, and the requests the
/// origin sees for all three.
const Outcome = struct {
    second: struct { Response.CacheStatus, []const u8 },
    third: struct { Response.CacheStatus, []const u8 },
    requests: u64,

    const updated: Outcome = .{ .second = .{ .revalidated, "one" }, .third = .{ .hit, "one" }, .requests = 2 };
    const removed: Outcome = .{ .second = .{ .revalidated, "one" }, .third = .{ .miss, "two" }, .requests = 3 };
    const anew: Outcome = .{ .second = .{ .miss, "two" }, .third = .{ .hit, "two" }, .requests = 3 };
};

fn checkedAs(comptime said: []const u8, want: Outcome) !void {
    errdefer std.debug.print("{s}\n", .{said});
    for (kinds) |kind| {
        const io = test_io.io();
        const server = try Server.start(testing.allocator, io, checkedBy(said));
        defer server.stop();
        var f: Fixture = undefined;
        try f.init(io, kind);
        defer f.deinit(io);
        // The 200s fit, and a stored head with two fields more does not.
        f.client.shared.options.limits.max_fields = 6;
        f.client.shared.options.retries.max_attempts = 1;
        var buf: [64]u8 = undefined;
        const url = server.url(&buf, "/");
        try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
        try expectGot(try get(&f, io, url, &.{}), 200, want.second[0], want.second[1]);
        try expectGot(try get(&f, io, url, &.{}), 200, want.third[0], want.third[1]);
        try expect.equal(want.requests, server.requests.load(.monotonic).raw());
    }
}

test "a 304 about the variant, whose tag is weak or left out, brings it up to date" {
    try checkedAs("ETag: \"v1\"\r\nCache-Control: max-age=60\r\n", .updated);
    try checkedAs("ETag: W/\"v1\"\r\nCache-Control: max-age=60\r\n", .updated);
    try checkedAs("Cache-Control: max-age=60\r\n", .updated);
    try checkedAs("Vary: accept\r\nCache-Control: max-age=60\r\n", .updated);
    try checkedAs("Cache-Control: max-age=60, no-store, must-understand\r\n", .updated);
}

test "a 304 of another tag, or that makes a head past the limits, has the origin asked again without a condition" {
    try checkedAs("ETag: \"v0\"\r\nCache-Control: max-age=60\r\n", .anew);
    try checkedAs("Cache-Control: max-age=60\r\nX-B: b\r\nX-C: c\r\n", .anew);
}

test "a 304 that says no-store, or varies by a field no value is kept for, is the last answer from the variant" {
    try checkedAs("Cache-Control: no-store\r\n", .removed);
    try checkedAs("Cache-Control: max-age=60\r\nVary: Accept, Origin\r\n", .removed);
    try checkedAs("Cache-Control: max-age=60\r\nVary: *\r\n", .removed);
}

test "a 304 to the caller's own condition is the caller's, and removes the variant where it says no-store" {
    for (kinds) |kind| try callersNoStore(kind);
}

fn callersNoStore(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, checkedBy("ETag: \"v1\"\r\nCache-Control: no-store\r\n"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    try expectGot(try get(&f, io, url, &.{.{ .name = "If-None-Match", .value = "\"v1\"" }}), 304, .miss, "");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "two");
}

test "a request asked again without a condition sends the jar's cookie, and is no retry" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, checkedBy("ETag: \"v0\"\r\n"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .cookies = &jar, .retries = .none });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
    try jar.store(io, try url_mod.parse(url), "s=1");
    var diagnostics: Diagnostics = .{};
    try expectGot(try ask(&client, io, .{ .url = url, .diagnostics = &diagnostics }), 200, .miss, "two");
    try expect.equal(@as(u8, 0), diagnostics.retries);
    const seen = try server.received(testing.allocator);
    defer testing.allocator.free(seen);
    try expect.equal(@as(usize, 2), std.mem.count(u8, seen, "Cookie: s=1\r\n"));
    try expect.equal(@as(usize, 1), std.mem.count(u8, seen, "If-None-Match: \"v1\"\r\n"));
}

/// Answers with what came in the body, good for a minute.
fn searched(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (std.mem.eql(u8, request.body, "red")) return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\nred" };
    if (std.mem.eql(u8, request.body, "blue")) return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 4\r\n\r\nblue" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\nall" };
}

test "a GET with a body is answered by the server alone, and its answer is no other request's" {
    for (kinds) |kind| try bodyUnkept(kind);
}

fn bodyUnkept(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = searched });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/search");
    try expectGot(try ask(&f.client, io, .{ .url = url, .body = .{ .bytes = "red" } }), 200, .none, "red");
    var blue: Io.Reader = .fixed("blue");
    try expectGot(try ask(&f.client, io, .{ .url = url, .body = .{ .reader = .{ .reader = &blue, .length = 4 } } }), 200, .none, "blue");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "all");
    try expectGot(try ask(&f.client, io, .{ .url = url, .body = .{ .bytes = "red" } }), 200, .none, "red");
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "all");
    try expect.equal(@as(u64, 4), server.requests.load(.monotonic).raw());
    const stored_only: []const std.http.Header = &.{.{ .name = "Cache-Control", .value = "only-if-cached" }};
    try expectGot(try ask(&f.client, io, .{ .url = url, .headers = stored_only, .body = .{ .bytes = "red" } }), 504, .synthesized, "");
    try expect.equal(@as(u64, 4), server.requests.load(.monotonic).raw());
}

test "a variant's values cover the names they are kept for" {
    const vary = "accept:a/b\nx!y:1\norigin!\nx!!\n";
    for ([_]struct { []const u8, bool }{
        .{ "", true },
        .{ "Accept", true },
        .{ "Origin, accept , X!y", true },
        .{ "x!", true },
        .{ "x", false },
        .{ "accept, cookie", false },
        .{ "*", false },
        .{ "accept, *", false },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case[0]});
        try expect.equal(case[1], Cache.varyCovers(vary, case[0]));
    }
    try testing.expect(!Cache.varyCovers("", "accept"));
}

/// An origin whose response names a field of it as one user's.
fn oneUsers(_: ?*anyopaque, request: Server.Request) Server.Answer {
    return .{ .bytes = if (request.number == 0)
        "HTTP/1.1 200 OK\r\nCache-Control: private=\"X-User\", max-age=60\r\nX-User: ann\r\nContent-Length: 3\r\n\r\none"
    else
        "HTTP/1.1 200 OK\r\nCache-Control: private=\"X-User\", max-age=60\r\nX-User: bob\r\nContent-Length: 3\r\n\r\ntwo" };
}

test "a shared cache stores no response that names fields as private, and a private cache does" {
    for (kinds) |kind| for ([_]Held{ .shared, .private }) |held| try namedPrivate(kind, held);
}

fn namedPrivate(kind: Kind, held: Held) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = oneUsers });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.cache.options.kind = held;
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    var response = try f.client.send(io, .{ .url = url });
    defer response.deinit(io);
    try expect.equal(if (held == .shared) Response.CacheStatus.miss else .hit, response.cache);
    try testing.expectEqualStrings(if (held == .shared) "bob" else "ann", response.headers.get("x-user").?);
}

/// An origin whose 304s, good for a minute, name a field of theirs as one
/// user's.
fn oneUsersCheck(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "if-none-match") != null)
        return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nCache-Control: private=\"X-User\", max-age=60\r\nX-User: ann\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\none" };
}

test "a 304 that names fields as private brings no stored response up to date in a shared cache" {
    for (kinds) |kind| try namedPrivateCheck(kind);
}

fn namedPrivateCheck(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = oneUsersCheck });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.cache.options.kind = .shared;
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    // Each is given its own 304's fields, and the next asks again.
    for (0..2) |_| {
        var response = try f.client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(Response.CacheStatus.revalidated, response.cache);
        try testing.expectEqualStrings("ann", response.headers.get("x-user").?);
        const body = try response.collect(testing.allocator, io, .limited(64));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("one", body);
    }
    try expect.equal(@as(u64, 3), server.requests.load(.monotonic).raw());
}

/// An origin that answers only a request with an `Authorization`.
const Guarded = struct {
    fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
        if (Server.headerValue(request.head, "authorization") == null)
            return .{ .bytes = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n" };
        return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none" };
    }
};

fn fillPassword(_: Io, _: *Credentials, _: Credentials.Query) Credentials.FillError!?Credentials.Secret {
    return .{ .password = .{ .user = "a", .password = "b" } };
}

fn addAuthorization(_: Io, _: *Prepare, attempt: *Prepare.Attempt) Prepare.Error!void {
    attempt.add(.{ .name = "Authorization", .value = "Bearer t" }) catch return error.PrepareFailed;
}

test "a shared cache stores no answer to a request sent with an Authorization, whoever added it" {
    for (kinds) |kind| try authorizedNeverShared(kind);
}

fn authorizedNeverShared(kind: Kind) !void {
    const io = test_io.io();
    const gpa = testing.allocator;
    const server = try Server.start(gpa, io, .{ .answer = Guarded.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.cache.options.kind = .shared;
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/guarded");
    // The caller's own field, past any number of others.
    var many: [81]std.http.Header = @splat(.{ .name = "X-Other", .value = "1" });
    many[80] = .{ .name = "Authorization", .value = "Bearer t" };
    var filling: Credentials = .{ .fillFn = fillPassword };
    var preparing: Prepare = .{ .prepareFn = addAuthorization };
    const Case = struct { options: Client.Options = .{}, headers: []const std.http.Header = &.{}, auth: ?Request.Auth = null };
    for ([_]Case{
        .{ .headers = &many },
        .{ .auth = .{ .bearer = "t" } },
        .{ .auth = .{ .basic = .{ .user = "a", .password = "b" } } },
        .{ .options = .{ .credentials = &filling } },
        .{ .options = .{ .prepare = &preparing } },
    }) |case| {
        var options = case.options;
        options.cache = &f.cache;
        var client: Client = .init(gpa, options);
        defer client.deinit(io);
        var response = try client.send(io, .{ .url = url, .headers = case.headers, .auth = case.auth });
        defer response.deinit(io);
        const body = try response.collect(gpa, io, .limited(64));
        try expectGot(.{ .status = @backingInt(response.status), .cache = response.cache, .body = body }, 200, .miss, "one");
        // Another program's client over the same cache asks without one.
        try expectGot(try get(&f, io, url, &.{}), 401, .miss, "");
    }
}

/// An origin that says which of its fields are for the connection alone, in a
/// 200 and in the 304 after it.
fn hopping(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "if-none-match") != null)
        return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: x-kept\r\nX-Kept: later\r\nX-Other: later\r\nCache-Control: max-age=60\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nConnection: X-Hop, Cache-Control\r\nConnection: x-too\r\nX-Hop: 1\r\nX-Too: 1\r\nX-Kept: first\r\nX-Other: first\r\nCache-Control: max-age=0\r\nContent-Length: 3\r\n\r\none" };
}

test "a field its Connection names is the connection's, and not stored" {
    for (kinds) |kind| try hopsUnstored(kind);
}

fn hopsUnstored(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = hopping });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    // `Cache-Control` is for the cache whatever `Connection` says: the stored
    // response is stale at once, and asked about.
    for ([_]Response.CacheStatus{ .revalidated, .hit }) |said| {
        var response = try f.client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(said, response.cache);
        try expect.equal(null, response.headers.get("x-hop"));
        try expect.equal(null, response.headers.get("x-too"));
        try testing.expectEqualStrings("first", response.headers.get("x-kept").?);
        try testing.expectEqualStrings("later", response.headers.get("x-other").?);
    }
}

/// An origin whose 401, which has no body, may be kept for a minute as its
/// 200 may.
fn guardedForAMinute(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "authorization") == null)
        return .{ .bytes = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nCache-Control: max-age=60\r\nContent-Length: 0\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none" };
}

test "a 401 is answered with the client's credentials, whatever lifetime it has" {
    for (kinds) |kind| try challengeAnswered(kind);
}

fn challengeAnswered(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = guardedForAMinute });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var filling: Credentials = .{ .fillFn = fillPassword };
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .credentials = &filling });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/guarded");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .hit, "one");
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
}

/// An origin unavailable to its first request, in an answer that may be kept
/// for a minute.
fn availableLater(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.number == 0) return .{ .bytes = "HTTP/1.1 503 Service Unavailable\r\nCache-Control: max-age=60\r\nContent-Length: 0\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none" };
}

test "a response that is tried again is not stored, and the server is asked" {
    for (kinds) |kind| try retriedUnstored(kind);
}

fn retriedUnstored(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = availableLater });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.client.shared.options.retries = .{ .statuses = policy.Retries.transient, .base = .fromMilliseconds(1) };
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
    // The last try's answer is the request's, and is stored as any is.
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "one");
}

/// An origin whose answer varies by language.
const Varying = struct {
    fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
        const lang = Server.headerValue(request.head, "accept-language") orelse "none";
        if (std.mem.eql(u8, lang, "fr")) return .{ .bytes = "HTTP/1.1 200 OK\r\nVary: Accept-Language\r\nCache-Control: max-age=60\r\nContent-Length: 7\r\n\r\nbonjour" };
        return .{ .bytes = "HTTP/1.1 200 OK\r\nVary: Accept-Language\r\nCache-Control: max-age=60\r\nContent-Length: 5\r\n\r\nhello" };
    }
};

test "Vary keeps a variant per value of the fields it names" {
    for (kinds) |kind| try varyVariants(kind);
}

fn varyVariants(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Varying.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/lang");
    const en: []const std.http.Header = &.{.{ .name = "Accept-Language", .value = "en" }};
    const fr: []const std.http.Header = &.{.{ .name = "Accept-Language", .value = "fr" }};
    try expectGot(try get(&f, io, url, en), 200, .miss, "hello");
    try expectGot(try get(&f, io, url, fr), 200, .miss, "bonjour");
    try expectGot(try get(&f, io, url, en), 200, .hit, "hello");
    try expectGot(try get(&f, io, url, fr), 200, .hit, "bonjour");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "hello");
    try expect.equal(@as(u64, 3), server.requests.load(.monotonic).raw());
}

test "a variant answers only the values it was stored for" {
    const Sent = struct {
        value: ?[]const u8,

        fn of(sent: *const @This(), name: []const u8) ?[]const u8 {
            return if (std.ascii.eqlIgnoreCase(name, "accept-language")) sent.value else null;
        }
    };
    const values = [_]?[]const u8{ null, "", "!", "x!", "x", "x:!", ":" };
    for (values) |stored| {
        const vary = (try Cache.varyOf(testing.allocator, "Accept-Language, Origin", &Sent{ .value = stored }, Sent.of)).?;
        defer testing.allocator.free(vary);
        for (values) |asked| {
            const same = if (stored) |s| asked != null and std.mem.eql(u8, s, asked.?) else asked == null;
            try expect.equal(same, Cache.varyMatches(vary, &Sent{ .value = asked }, Sent.of));
        }
    }
    // A member that is no field's name selects nothing: not stored.
    try testing.expect(try Cache.varyOf(testing.allocator, "Accept-Language, a:b", &Sent{ .value = null }, Sent.of) == null);
    for (kinds) |kind| try valuesTellApart(kind);
}

fn valuesTellApart(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Varying.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/lang");
    try expectGot(try get(&f, io, url, &.{.{ .name = "Accept-Language", .value = "x!" }}), 200, .miss, "hello");
    try expectGot(try get(&f, io, url, &.{.{ .name = "Accept-Language", .value = "fr" }}), 200, .miss, "bonjour");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "hello");
    try expectGot(try get(&f, io, url, &.{.{ .name = "Accept-Language", .value = "x!" }}), 200, .hit, "hello");
}

/// An origin whose answer varies by who asks, whose pages say who that is.
const Personal = struct {
    fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
        const cookie = Server.headerValue(request.head, "cookie") orelse "";
        const authorization = Server.headerValue(request.head, "authorization") orelse "";
        if (std.mem.eql(u8, cookie, "s=1") or std.mem.eql(u8, authorization, "Bearer one")) return page("one");
        if (std.mem.eql(u8, cookie, "s=2") or std.mem.eql(u8, authorization, "Bearer two")) return page("two");
        return page("who");
    }

    fn page(comptime name: []const u8) Server.Answer {
        return .{ .bytes = "HTTP/1.1 200 OK\r\nVary: Accept\r\nVary: Authorization, Cookie\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\n" ++ name };
    }
};

test "Vary tells apart the credentials and the cookies the client adds, and no store is given them" {
    for (kinds) |kind| try personalVariants(kind);
}

fn personalVariants(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Personal.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .cookies = &jar, .decompress = false });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/me");
    const one: Request = .{ .url = url, .auth = .{ .bearer = "one" } };
    const two: Request = .{ .url = url, .auth = .{ .bearer = "two" } };
    try expectGot(try ask(&client, io, one), 200, .miss, "one");
    try expectGot(try ask(&client, io, two), 200, .miss, "two");
    try expectGot(try ask(&client, io, one), 200, .hit, "one");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "who");
    const parsed = try url_mod.parse(url);
    try jar.store(io, parsed, "s=1");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .hit, "one");
    try jar.store(io, parsed, "s=2");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "two");
    // What a store holds of a variant names no secret.
    var found: [Cache.max_variants]Cache.Entry = undefined;
    const n = try f.cache.store.lookup(io, url, &found);
    try testing.expect(n != 0);
    for (found[0..n]) |*e| {
        defer f.cache.store.release(io, e);
        for ([_][]const u8{ "one", "two", "s=1", "s=2" }) |secret| try expect.equal(null, std.mem.find(u8, e.meta.vary, secret));
    }
}

test "a shared cache keeps no answer to credentials the client added, unless the answer allows it" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = struct {
        fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
            if (Server.headerValue(request.head, "authorization") == null) return .{ .bytes = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n" };
            return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none" };
        }
    }.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    f.cache.options.kind = .shared;
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try ask(&f.client, io, .{ .url = url, .auth = .{ .basic = .{ .user = "u", .password = "p" } } }), 200, .miss, "one");
    try expectGot(try ask(&f.client, io, .{ .url = url }), 401, .miss, "");
    // The same for an answer the client keeps for the origin.
    var store: struct {
        filling: Credentials = .{ .fillFn = fill },

        fn fill(_: Io, _: *Credentials, _: Credentials.Query) Credentials.FillError!?Credentials.Secret {
            return .{ .password = .{ .user = "u", .password = "p" } };
        }
    } = .{};
    {
        var answering: Client = .init(testing.allocator, .{ .cache = &f.cache, .credentials = &store.filling });
        defer answering.deinit(io);
        for (0..2) |_| try expectGot(try ask(&answering, io, .{ .url = url }), 200, .miss, "one");
    }
    try expectGot(try ask(&f.client, io, .{ .url = url }), 401, .miss, "");
}

test "a field a prepare hook adds, or might, answers no lookup, which comes before the hook" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Personal.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var signer: struct {
        value: ?[]const u8 = null,
        preparing: Prepare = .{ .prepareFn = prepare },

        fn prepare(_: Io, p: *Prepare, attempt: *Prepare.Attempt) Prepare.Error!void {
            const s: *@This() = @alignCast(@fieldParentPtr("preparing", p));
            const value = s.value orelse return;
            attempt.add(.{ .name = "Authorization", .value = value }) catch return error.PrepareFailed;
        }
    } = .{};
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .prepare = &signer.preparing, .decompress = false });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/me");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "who");
    signer.value = "Bearer one";
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
    signer.value = "Bearer two";
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "two");
}

test "every line of a field counts, and every field of a request" {
    for (kinds) |kind| try everyField(kind);
}

fn everyField(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Varying.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/lang");
    const both: []const std.http.Header = &.{ .{ .name = "Accept-Language", .value = "en" }, .{ .name = "accept-language", .value = "fr" } };
    try expectGot(try get(&f, io, url, both), 200, .miss, "hello");
    try expectGot(try get(&f, io, url, both[0..1]), 200, .miss, "hello");
    try expectGot(try get(&f, io, url, both), 200, .hit, "hello");
    // One line of the same values is the same request.
    try expectGot(try get(&f, io, url, &.{.{ .name = "Accept-Language", .value = "en, fr" }}), 200, .hit, "hello");
    // A directive after many other fields is read as one before them is.
    const many: [70]std.http.Header = @splat(.{ .name = "X-Pad", .value = "1" });
    const last = many ++ [_]std.http.Header{.{ .name = "Cache-Control", .value = "no-store" }};
    var other: [64]u8 = undefined;
    for (0..2) |_| try expectGot(try get(&f, io, server.url(&other, "/many"), &last), 200, .miss, "hello");
}

test "an unsafe method's success removes what is stored for its URL" {
    for (kinds) |kind| try unsafeRemoves(kind);
}

fn unsafeRemoves(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/item");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "ok");
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "ok");
    {
        var response = try f.client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "x" } });
        response.deinit(io);
    }
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "ok");
    try expect.equal(@as(u64, 3), server.requests.load(.monotonic).raw());
}

/// An origin whose answer to a `POST` names another of its URLs, of 2 KiB and
/// more.
const Elsewhere = struct {
    const path = "/" ++ @as([3000]u8, @splat('p'));

    fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
        if (std.mem.startsWith(u8, request.head, "POST ")) return .{ .bytes = "HTTP/1.1 201 Created\r\nLocation: " ++ path ++ "\r\nContent-Length: 0\r\n\r\n" };
        return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok" };
    }
};

test "an unsafe method's success removes what is stored for the URL its Location names, however long" {
    for (kinds) |kind| try unsafeRemovesElsewhere(kind);
}

fn unsafeRemovesElsewhere(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Elsewhere.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    var long_buf: [64 + Elsewhere.path.len]u8 = undefined;
    const long = server.url(&long_buf, Elsewhere.path);
    try expectGot(try get(&f, io, long, &.{}), 200, .miss, "ok");
    {
        var response = try f.client.send(io, .{ .method = .post, .url = server.url(&buf, "/item"), .body = .{ .bytes = "x" } });
        response.deinit(io);
    }
    try expectGot(try get(&f, io, long, &.{}), 200, .miss, "ok");
}

/// A page, and a protocol of its own to a request that asks to switch.
fn switching(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (std.mem.find(u8, request.head, "Upgrade: echo") != null) return .{ .bytes = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", .echo = true };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 4\r\n\r\npage" };
}

test "a request that asks to upgrade goes to the server, whatever is stored for its URL" {
    for (kinds) |kind| try upgradeUnanswered(kind);
}

fn upgradeUnanswered(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = switching });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/both");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "page");
    {
        var response = try f.client.send(io, .{ .url = url, .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "echo" } } });
        defer response.deinit(io);
        try expect.equal(.switching_protocols, response.status);
        var upgraded = try response.upgrade(io);
        upgraded.close(io);
    }
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "page");
}

test "a URL's fragment, its host's case and its bare host are no other resource to the cache" {
    for (kinds) |kind| try oneResource(kind);
}

fn oneResource(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var bufs: [4][64]u8 = undefined;
    const whole = server.url(&bufs[0], "/item");
    const part = server.url(&bufs[1], "/item#a");
    try expectGot(try get(&f, io, part, &.{}), 200, .miss, "ok");
    try expectGot(try get(&f, io, whole, &.{}), 200, .hit, "ok");
    try expectGot(try ask(&f.client, io, .{ .method = .post, .url = whole, .body = .{ .bytes = "x" } }), 200, .none, "ok");
    try expectGot(try get(&f, io, part, &.{}), 200, .miss, "ok");
    try expectGot(try get(&f, io, server.url(&bufs[2], ""), &.{}), 200, .miss, "ok");
    try expectGot(try get(&f, io, server.url(&bufs[3], "/"), &.{}), 200, .hit, "ok");
}

/// `/a` moved to `/b` for good, and says so in a body; `/b` is not stored.
fn moved(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (std.mem.startsWith(u8, request.head, "GET /a ")) return .{ .bytes = "HTTP/1.1 301 Moved Permanently\r\nLocation: /b\r\nCache-Control: max-age=60\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nIt has moved on.\r\n0\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nContent-Length: 4\r\n\r\nhere" };
}

test "a redirect that is followed is stored with its body, and answers the next request" {
    for (kinds) |kind| try redirectStored(kind);
}

fn redirectStored(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = moved });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/a");
    for (0..2) |_| try expectGot(try get(&f, io, url, &.{}), 200, .miss, "here");
    // Both for `/b`, and `/a` once.
    try expect.equal(@as(u64, 3), server.requests.load(.monotonic).raw());
    try expectGot(try ask(&f.client, io, .{ .url = url, .redirects = .none }), 301, .hit, "It has moved on.");
}

test "a success to a body the caller wrote removes what is stored for its URL" {
    for (kinds) |kind| try writtenRemoves(kind);
}

fn writtenRemoves(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/item");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "ok");
    try expectGot(try get(&f, io, url, &.{}), 200, .hit, "ok");
    {
        var out = try f.client.begin(io, .{ .method = .put, .url = url, .body = .{ .streamed = .{ .length = 3 } } });
        defer out.deinit(io);
        try out.writer().writeAll("new");
        var response = try out.finish(io);
        response.deinit(io);
    }
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "ok");
}

test "a response from the store sets no cookie again" {
    for (kinds) |kind| try cookiesOnce(kind);
}

fn cookiesOnce(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = struct {
        fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
            if (std.mem.startsWith(u8, request.head, "GET /kept")) return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nSet-Cookie: s=1\r\nContent-Length: 4\r\n\r\nkept" };
            if (Server.headerValue(request.head, "if-none-match") != null) return .{ .bytes = "HTTP/1.1 304 Not Modified\r\nETag: \"v\"\r\n\r\n" };
            return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: no-cache\r\nETag: \"v\"\r\nSet-Cookie: s=2\r\nContent-Length: 5\r\n\r\nasked" };
        }
    }.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .cookies = &jar });
    defer client.deinit(io);
    var kept_url: [64]u8 = undefined;
    const kept = server.url(&kept_url, "/kept");
    var asked_url: [64]u8 = undefined;
    const asked = server.url(&asked_url, "/asked");
    try expectGot(try ask(&client, io, .{ .url = kept }), 200, .miss, "kept");
    try expectCookie(&jar, io, kept, "Cookie: s=1\r\n");
    try expectGot(try ask(&client, io, .{ .url = asked }), 200, .miss, "asked");
    try expectGot(try ask(&client, io, .{ .url = kept }), 200, .hit, "kept");
    try expectCookie(&jar, io, kept, "Cookie: s=2\r\n");
    // Nor does one a 304 brought up to date, beyond the 304's own.
    try jar.store(io, try url_mod.parse(kept), "s=3");
    try expectGot(try ask(&client, io, .{ .url = asked }), 200, .revalidated, "asked");
    try expectCookie(&jar, io, kept, "Cookie: s=3\r\n");
}

fn expectCookie(jar: *CookieJar, io: Io, url: []const u8, line: []const u8) !void {
    var buf: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    _ = try jar.writeField(io, &w, try url_mod.parse(url));
    try testing.expectEqualStrings(line, w.buffered());
}

test "only-if-cached with nothing stored is a 504 the cache makes, and the server is never asked" {
    for (kinds) |kind| try onlyIfCached(kind);
}

fn onlyIfCached(kind: Kind) !void {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    try expectGot(try get(&f, io, server.url(&buf, "/none"), &.{.{ .name = "Cache-Control", .value = "only-if-cached" }}), 504, .synthesized, "");
    try expect.equal(@as(u64, 0), server.requests.load(.monotonic).raw());
}

test "the cache's own 504 is not tried again, whatever the retries cover" {
    const io = test_io.io();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    f.client.shared.options.retries = .{ .statuses = policy.Retries.transient, .base = .fromMilliseconds(1) };
    var diagnostics: Diagnostics = .{};
    const got = try ask(&f.client, io, .{
        .url = "http://127.0.0.1:9/none",
        .headers = &.{.{ .name = "Cache-Control", .value = "only-if-cached" }},
        .diagnostics = &diagnostics,
    });
    try expectGot(got, 504, .synthesized, "");
    try expect.equal(@as(u8, 0), diagnostics.retries);
}

/// A store over another whose call `at` waits, and ends with the cancel it
/// meets, or fails at once.
const Waiting = struct {
    under: *Cache.Store,
    at: Call,
    fails: bool = false,
    reached: aegis.Signal(void) = .init(),
    storing: Cache.Store = .{ .vtable = &vtable },

    const Call = enum { lookup, begin, append, commit, update, remove };

    const vtable: Cache.Store.VTable = .{
        .lookup = lookup,
        .release = release,
        .begin = begin,
        .append = append,
        .commit = commit,
        .abort = abort,
        .update = update,
        .remove = remove,
    };

    fn meet(w: *Waiting, io: Io, call: Call) Cache.Error!void {
        if (w.at != call) return;
        if (w.fails) return error.StoreFailed;
        _ = w.reached.set(io, {});
        const never: aegis.Signal(void) = .init();
        _ = try never.wait(io);
    }

    fn of(s: *Cache.Store) *Waiting {
        return @alignCast(@fieldParentPtr("storing", s));
    }

    fn lookup(s: *Cache.Store, io: Io, key: []const u8, out: []Cache.Entry) Cache.Error!usize {
        try of(s).meet(io, .lookup);
        return of(s).under.lookup(io, key, out);
    }
    fn release(s: *Cache.Store, io: Io, entry: *const Cache.Entry) void {
        of(s).under.release(io, entry);
    }
    fn begin(s: *Cache.Store, io: Io, key: []const u8, meta: Cache.Meta, head: []const u8) Cache.Error!?Cache.Writing {
        try of(s).meet(io, .begin);
        return of(s).under.begin(io, key, meta, head);
    }
    fn append(s: *Cache.Store, io: Io, writing: Cache.Writing, bytes: []const u8) Cache.Error!bool {
        try of(s).meet(io, .append);
        return of(s).under.append(io, writing, bytes);
    }
    fn commit(s: *Cache.Store, io: Io, writing: Cache.Writing) Cache.Error!void {
        of(s).meet(io, .commit) catch |err| {
            // The write is over, kept or not.
            of(s).under.abort(io, writing);
            return err;
        };
        return of(s).under.commit(io, writing);
    }
    fn abort(s: *Cache.Store, io: Io, writing: Cache.Writing) void {
        of(s).under.abort(io, writing);
    }
    fn update(s: *Cache.Store, io: Io, entry: *const Cache.Entry, meta: Cache.Meta, head: []const u8) Cache.Error!void {
        try of(s).meet(io, .update);
        return of(s).under.update(io, entry, meta, head);
    }
    fn remove(s: *Cache.Store, io: Io, key: []const u8) Cache.Error!void {
        try of(s).meet(io, .remove);
        return of(s).under.remove(io, key);
    }

    /// A whole exchange, then the task's next cancelation point.
    fn exchange(client: *Client, io: Io, request: Request) anyerror!void {
        {
            var response = try client.send(io, request);
            defer response.deinit(io);
            const body = try response.collect(testing.allocator, io, .limited(64));
            testing.allocator.free(body);
        }
        return io.checkCancel();
    }
};

test "a cancel met in the store ends the request, or is told at the task's next cancelation point" {
    // `send` asks no server after a cancel in the lookup.
    try canceledAt(.lookup, .get, 0);
    try canceledAt(.begin, .get, 1);
    try canceledAt(.append, .get, 1);
    try canceledAt(.commit, .get, 1);
    try canceledAt(.update, .get, 2);
    try canceledAt(.remove, .post, 1);
}

fn canceledAt(call: Waiting.Call, method: Method, requests: u64) !void {
    errdefer std.debug.print("{t}\n", .{call});
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = Validating.answer });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    // A stored response for the 304 to bring up to date.
    if (call == .update) try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    var waiting: Waiting = .{ .under = f.cache.store, .at = call };
    f.cache.store = &waiting.storing;
    var task = io.concurrent(Waiting.exchange, .{ &f.client, io, .{ .url = url, .method = method } }) catch return error.SkipZigTest;
    // A second cancel gives the first's result again, freed by neither.
    defer task.cancel(io) catch {};
    _ = try waiting.reached.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } });
    try expect.failure(error.Canceled, task.cancel(io));
    try expect.equal(requests, server.requests.load(.monotonic).raw());
}

test "only-if-cached asks no server when the store fails, or keeps a head past the client's limits" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    const stored_only: []const std.http.Header = &.{.{ .name = "Cache-Control", .value = "only-if-cached" }};
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    try expectGot(try get(&f, io, url, stored_only), 200, .hit, "one");
    var failing: Waiting = .{ .under = f.cache.store, .at = .lookup, .fails = true };
    f.cache.store = &failing.storing;
    try expectGot(try get(&f, io, url, stored_only), 504, .synthesized, "");
    try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
    // One that says nothing of it goes to the server.
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "one");
    f.cache.store = failing.under;
    f.client.shared.options.limits.max_fields = 0;
    try expectGot(try get(&f, io, url, stored_only), 504, .synthesized, "");
    try expect.equal(@as(u64, 2), server.requests.load(.monotonic).raw());
}

/// What an observer hears of the cache, in order.
const Heard = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,
    observing: Observer = .{ .eventFn = on },

    fn on(o: *Observer, event: Observer.Event) void {
        const h: *Heard = @alignCast(@fieldParentPtr("observing", o));
        const word = switch (event) {
            .cache => |c| c.status,
            .cache_failed => |c| c.error_name,
            else => return,
        };
        const line = std.mem.print(h.buf[h.len..], "{s} ", .{word}) catch unreachable; // unreachable: the tests' events fit
        h.len += line.len;
    }

    fn text(h: *const Heard) []const u8 {
        return h.buf[0..h.len];
    }
};

test "a head that would be past the client's limits as it is stored is not stored" {
    // Its lines end in LF alone, and no space follows a colon: the store's are
    // longer.
    const head = "HTTP/1.1 200 OK\nCache-Control:max-age=60\n" ++ repeat("X:1\n", 20) ++ "Content-Length:3\n\n";
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, Server.fixed(head ++ "one"));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var heard: Heard = .{};
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .observer = &heard.observing, .limits = .{ .max_head = .fromRaw(head.len) } });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    for (0..2) |_| try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "one");
    try testing.expect(std.mem.find(u8, heard.text(), "StoreFailed") == null);
    try expect.equal(@as(u64, 0), bytesOf(&f.store.memory, io));
}

/// What the observer hears of the cache for `requests`, one after another, by
/// a store whose call `fails` does.
fn hears(want: []const u8, handler: Server.Handler, fails: ?Waiting.Call, requests: []const Request) !void {
    errdefer std.debug.print("{s}\n", .{want});
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, handler);
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var failing: Waiting = .{ .under = f.cache.store, .at = fails orelse .lookup, .fails = true };
    if (fails != null) f.cache.store = &failing.storing;
    var heard: Heard = .{};
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .observer = &heard.observing, .retries = .{ .max_attempts = 2, .base = .fromMilliseconds(1) } });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    for (requests) |request| {
        var asked = request;
        asked.url = url;
        const got = ask(&client, io, asked) catch |err| switch (err) {
            error.ConnectionFailed => continue,
            else => |e| return e,
        };
        testing.allocator.free(got.body);
    }
    try testing.expectEqualStrings(want, heard.text());
}

test "the observer hears of the cache once for each response, and once for a request that has none" {
    const fresh = Server.fixed("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 3\r\n\r\none");
    const unavailable = comptime statusAlone("503 Service Unavailable");
    const plain: Request = .{ .url = "" };
    const stored_only: Request = .{ .url = "", .headers = &.{.{ .name = "Cache-Control", .value = "only-if-cached" }} };
    const unstored: Request = .{ .url = "", .headers = &.{.{ .name = "Cache-Control", .value = "no-store" }} };
    const twice: []const Request = &.{ plain, plain };
    try hears("miss hit ", fresh, null, twice);
    try hears("miss miss ", fresh, null, &.{ plain, unstored });
    try hears("miss revalidated ", .{ .answer = Validating.answer }, null, twice);
    // Replaced by a new response, and asked again without a condition.
    try hears("miss miss ", .{ .answer = changing }, null, twice);
    try hears("miss miss ", checkedBy("ETag: \"v0\"\r\n"), null, twice);
    // An error answered for, and one that is not, each after a retry.
    try hears("miss stale ", failingAfter("max-age=0, stale-if-error=600", unavailable), null, twice);
    try hears("miss stale ", failingAfter("max-age=0, stale-if-error=600", gone), null, twice);
    try hears("miss miss ", failingAfter("max-age=0", gone), null, twice);
    try hears("synthesized ", fresh, null, &.{stored_only});
    try hears("miss synthesized ", failingAfter("max-age=0", gone), null, &.{ plain, stored_only });
    // A store that fails is told of by itself.
    try hears("StoreFailed miss ", fresh, .lookup, &.{plain});
    try hears("StoreFailed synthesized ", fresh, .lookup, &.{stored_only});
    try hears("StoreFailed miss ", fresh, .begin, &.{plain});
    try hears("miss StoreFailed revalidated ", .{ .answer = Validating.answer }, .update, twice);
    try hears("", fresh, null, &.{ .{ .url = "", .method = .post }, .{ .url = "", .body = .{ .bytes = "red" } } });
}

/// Closes the connection of a request without an answer.
const gone: Server.Answer = .{ .close = true };

fn statusAlone(comptime status: []const u8) Server.Answer {
    return .{ .bytes = "HTTP/1.1 " ++ status ++ "\r\nContent-Length: 0\r\n\r\n" };
}

test "an error to a revalidation, answered or met on the way, serves the stale response where stale-if-error allows" {
    const allowed = "max-age=0, stale-if-error=600";
    for (kinds) |kind| {
        inline for (comptime [_]Server.Answer{
            statusAlone("500 Internal Server Error"),
            statusAlone("502 Bad Gateway"),
            statusAlone("503 Service Unavailable"),
            statusAlone("504 Gateway Timeout"),
            gone,
        }) |then| try expectGot(try keptThen(kind, allowed, then, .none), 200, .stale, "kept");
        try expectGot(try keptThen(kind, allowed, .{ .silent = true }, .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } }), 200, .stale, "kept");
        // No error by RFC 5861 §4.
        try expectGot(try keptThen(kind, allowed, statusAlone("501 Not Implemented"), .none), 501, .miss, "");
        // With no word on errors, the failure is the caller's.
        try expect.failure(error.ConnectionFailed, keptThen(kind, "max-age=0", gone, .none));
    }
}

/// An origin whose first answer has no validator, as RFC 5861 §4's own example
/// has none, and which then does as `then` has it.
fn untagged(comptime then: Server.Answer) Server.Handler {
    return .{ .answer = struct {
        fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
            if (request.number != 0) return then;
            return .{ .bytes = "HTTP/1.1 200 OK\r\nCache-Control: max-age=0, stale-if-error=600\r\nContent-Length: 4\r\n\r\nkept" };
        }
    }.answer };
}

test "a stale response with no validator stands in for an error too, and for nothing else" {
    const Case = struct { Server.Answer, u16, Response.CacheStatus, []const u8 };
    inline for (comptime [_]Case{
        .{ statusAlone("500 Internal Server Error"), 200, .stale, "kept" },
        .{ gone, 200, .stale, "kept" },
        .{ statusAlone("404 Not Found"), 404, .miss, "" },
        // An answer to a question nobody asked is the caller's to see.
        .{ .{ .bytes = "HTTP/1.1 304 Not Modified\r\n\r\n" }, 304, .miss, "" },
    }) |case| {
        const io = test_io.io();
        const server = try Server.start(testing.allocator, io, untagged(case[0]));
        defer server.stop();
        var f: Fixture = undefined;
        try f.init(io, .memory);
        defer f.deinit(io);
        f.client.shared.options.retries.max_attempts = 1;
        var buf: [64]u8 = undefined;
        const url = server.url(&buf, "/");
        try expectGot(try get(&f, io, url, &.{}), 200, .miss, "kept");
        try expectGot(try get(&f, io, url, &.{}), case[1], case[2], case[3]);
    }
}

/// What the second request for a response is given, `then` being what its
/// origin does once it has given one that is stale at once and says `said`.
fn keptThen(kind: Kind, comptime said: []const u8, comptime then: Server.Answer, timeout: Io.Timeout) !Got {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, failingAfter(said, then));
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, kind);
    defer f.deinit(io);
    f.client.shared.options.retries.max_attempts = 1;
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/flaky");
    try expectGot(try get(&f, io, url, &.{}), 200, .miss, "kept");
    return ask(&f.client, io, .{ .url = url, .timeout = timeout });
}

/// Counts what a store of credentials is told of the secret it gave.
const Told = struct {
    times: u32 = 0,
    filling: Credentials = .{ .fillFn = fillPassword, .doneFn = done },

    fn done(_: Io, c: *Credentials, _: Credentials.Query, _: Credentials.Secret, _: bool) void {
        const t: *Told = @alignCast(@fieldParentPtr("filling", c));
        t.times += 1;
    }
};

/// An origin that answers once, asks the next request for credentials, and is
/// gone when they come.
fn goneOnceAsked(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (Server.headerValue(request.head, "authorization") != null) return gone;
    if (request.number != 0) return .{ .bytes = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n" };
    return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"a\"\r\nCache-Control: max-age=0, stale-if-error=600\r\nContent-Length: 4\r\n\r\nkept" };
}

test "the stale response is served once the retries are used up, and says nothing of the credentials sent" {
    const io = test_io.io();
    const server = try Server.start(testing.allocator, io, .{ .answer = goneOnceAsked });
    defer server.stop();
    var f: Fixture = undefined;
    try f.init(io, .memory);
    defer f.deinit(io);
    var told: Told = .{};
    var client: Client = .init(testing.allocator, .{ .cache = &f.cache, .credentials = &told.filling, .retries = .{ .max_attempts = 3, .base = .fromMilliseconds(1) } });
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    try expectGot(try ask(&client, io, .{ .url = url }), 200, .miss, "kept");
    var diagnostics: Diagnostics = .{};
    try expectGot(try ask(&client, io, .{ .url = url, .diagnostics = &diagnostics }), 200, .stale, "kept");
    try expect.equal(@as(u8, 2), diagnostics.retries);
    try expect.equal(@as(u32, 0), told.times);
}

/// An origin that gives a tagged answer once, with `said` as its
/// `Cache-Control`, then fails as `then` has it.
fn failingAfter(comptime said: []const u8, comptime then: Server.Answer) Server.Handler {
    return .{ .answer = struct {
        fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
            if (request.number != 0) return then;
            return .{ .bytes = "HTTP/1.1 200 OK\r\nETag: \"a\"\r\nCache-Control: " ++ said ++ "\r\nContent-Length: 4\r\n\r\nkept" };
        }
    }.answer };
}

test "stale-if-error serves no response that is to be asked about first" {
    try askedFirst(.private, "no-cache, stale-if-error=600", &.{});
    try askedFirst(.private, "max-age=0, must-revalidate, stale-if-error=600", &.{});
    try askedFirst(.shared, "max-age=0, proxy-revalidate, stale-if-error=600", &.{});
    try askedFirst(.shared, "s-maxage=0, stale-if-error=600", &.{});
    try askedFirst(.private, "max-age=60, stale-if-error=600", &.{.{ .name = "Cache-Control", .value = "no-cache" }});
}

fn askedFirst(held: Held, comptime said: []const u8, headers: []const std.http.Header) !void {
    errdefer std.debug.print("{t}: {s}\n", .{ held, said });
    const io = test_io.io();
    inline for (comptime [_]Server.Answer{ statusAlone("503 Service Unavailable"), gone }) |then| {
        const server = try Server.start(testing.allocator, io, failingAfter(said, then));
        defer server.stop();
        var f: Fixture = undefined;
        try f.init(io, .memory);
        defer f.deinit(io);
        f.cache.options.kind = held;
        f.client.shared.options.retries.max_attempts = 1;
        var buf: [64]u8 = undefined;
        const url = server.url(&buf, "/");
        try expectGot(try get(&f, io, url, &.{}), 200, .miss, "kept");
        if (then.close) {
            try expect.failure(error.ConnectionFailed, get(&f, io, url, headers));
        } else try expectGot(try get(&f, io, url, headers), 503, .miss, "");
    }
}

test "a store keeps no more than its bound, the least recently used evicted" {
    const io = test_io.io();
    const head = "HTTP/1.1 200 OK\r\n";
    const body: [200]u8 = @splat('x');
    // Room for two variants and not three, whatever the build makes a
    // variant's record: a bound guessed from a safe build's held three in
    // ReleaseFast.
    const variant = "a".len + head.len + body.len + Cache.Memory.overhead;
    var memory: Cache.Memory = .init(testing.allocator, .fromRaw(2 * variant + variant / 2));
    defer memory.deinit(io);
    const store = memory.store();
    for ([_][]const u8{ "a", "b", "c" }) |key| {
        const w = (try store.begin(io, key, .{ .requested = .fromRaw(0), .received = .fromRaw(0), .age = 0, .vary = "" }, head)).?;
        try testing.expect(try store.append(io, w, &body));
        try store.commit(io, w);
    }
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 0), try store.lookup(io, "a", &out));
    const n = try store.lookup(io, "c", &out);
    try expect.equal(@as(usize, 1), n);
    // A variant held while it is removed stays readable until released.
    try store.remove(io, "c");
    try expect.equal(@as(usize, 200), out[0].body.bytes.len);
    store.release(io, &out[0]);
}

test "a variant revalidated many times holds one head, and what it replaced is counted while held" {
    const io = test_io.io();
    var counting: shakedown.alloc.Counting = .init(testing.allocator);
    var memory: Cache.Memory = .init(counting.allocator(), .literal("1MiB"));
    defer memory.deinit(io);
    const store = memory.store();
    const meta: Cache.Meta = .{ .requested = .fromRaw(0), .received = .fromRaw(0), .age = 0, .vary = "" };
    const head = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\n";
    const writing = (try store.begin(io, "http://a.test/", meta, head)).?;
    try testing.expect(try store.append(io, writing, "body"));
    try store.commit(io, writing);
    const stored = bytesOf(&memory, io);
    var live: ?@TypeOf(counting.live_bytes) = null;
    for (0..100) |_| {
        var found: [Cache.max_variants]Cache.Entry = undefined;
        try expect.equal(@as(usize, 1), try store.lookup(io, "http://a.test/", &found));
        try store.update(io, &found[0], meta, head);
        // The head its holder read is still there, and counted.
        try testing.expectEqualStrings(head, found[0].head);
        try expect.equal(stored + head.len, bytesOf(&memory, io));
        store.release(io, &found[0]);
        try expect.equal(stored, bytesOf(&memory, io));
        if (live) |bytes| try expect.equal(bytes, counting.live_bytes) else live = counting.live_bytes;
    }
}

test "a variant kept in memory holds the bytes it is counted as" {
    const io = test_io.io();
    const body: [10_000]u8 = @splat('x');
    for ([_]bool{ false, true }) |in_place| {
        var no_resize: shakedown.alloc.NoResize = .init(testing.allocator);
        var counting: shakedown.alloc.Counting = .init(if (in_place) testing.allocator else no_resize.allocator());
        var memory: Cache.Memory = .init(counting.allocator(), .literal("1MiB"));
        defer memory.deinit(io);
        const store = memory.store();
        const meta: Cache.Meta = .{ .requested = .fromRaw(0), .received = .fromRaw(0), .age = 0, .vary = "" };
        var live: usize = 0;
        // The second takes the first's place, and no more room than it.
        for (0..2) |i| {
            const writing = (try store.begin(io, "a", meta, "HTTP/1.1 200 OK\r\n")).?;
            for (0..4) |part| try testing.expect(try store.append(io, writing, body[part * 2500 ..][0..2500]));
            try store.commit(io, writing);
            if (i == 0) live = counting.live_bytes else try expect.equal(live, counting.live_bytes);
        }
        // What is not counted is the index of keys: far less than the room a
        // body that grew would have left over.
        try testing.expect(counting.live_bytes < bytesOf(&memory, io) + 1024);
        var found: [Cache.max_variants]Cache.Entry = undefined;
        try expect.equal(@as(usize, 1), try store.lookup(io, "a", &found));
        try testing.expectEqualStrings(&body, found[0].body.bytes);
        store.release(io, &found[0]);
    }
}

fn bytesOf(memory: *Cache.Memory, io: Io) u64 {
    var held = memory.state.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().bytes;
}
