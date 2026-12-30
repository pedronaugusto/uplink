//! QPACK's static table (RFC 9204 Appendix A): 99 fields both ends have
//! from the start, looked up by index and by name.

const std = @import("std");

/// A name and a value.
pub const Entry = struct { []const u8, []const u8 };

/// The entries, each at its index. The values of 73 and 74 are in capitals
/// as the RFC prints them, whatever a server sends (erratum 7277): the index
/// means what the table says.
const entries = [_]Entry{
    .{ ":authority", "" },
    .{ ":path", "/" },
    .{ "age", "0" },
    .{ "content-disposition", "" },
    .{ "content-length", "0" },
    .{ "cookie", "" },
    .{ "date", "" },
    .{ "etag", "" },
    .{ "if-modified-since", "" },
    .{ "if-none-match", "" },
    .{ "last-modified", "" },
    .{ "link", "" },
    .{ "location", "" },
    .{ "referer", "" },
    .{ "set-cookie", "" },
    .{ ":method", "CONNECT" },
    .{ ":method", "DELETE" },
    .{ ":method", "GET" },
    .{ ":method", "HEAD" },
    .{ ":method", "OPTIONS" },
    .{ ":method", "POST" },
    .{ ":method", "PUT" },
    .{ ":scheme", "http" },
    .{ ":scheme", "https" },
    .{ ":status", "103" },
    .{ ":status", "200" },
    .{ ":status", "304" },
    .{ ":status", "404" },
    .{ ":status", "503" },
    .{ "accept", "*/*" },
    .{ "accept", "application/dns-message" },
    .{ "accept-encoding", "gzip, deflate, br" },
    .{ "accept-ranges", "bytes" },
    .{ "access-control-allow-headers", "cache-control" },
    .{ "access-control-allow-headers", "content-type" },
    .{ "access-control-allow-origin", "*" },
    .{ "cache-control", "max-age=0" },
    .{ "cache-control", "max-age=2592000" },
    .{ "cache-control", "max-age=604800" },
    .{ "cache-control", "no-cache" },
    .{ "cache-control", "no-store" },
    .{ "cache-control", "public, max-age=31536000" },
    .{ "content-encoding", "br" },
    .{ "content-encoding", "gzip" },
    .{ "content-type", "application/dns-message" },
    .{ "content-type", "application/javascript" },
    .{ "content-type", "application/json" },
    .{ "content-type", "application/x-www-form-urlencoded" },
    .{ "content-type", "image/gif" },
    .{ "content-type", "image/jpeg" },
    .{ "content-type", "image/png" },
    .{ "content-type", "text/css" },
    .{ "content-type", "text/html; charset=utf-8" },
    .{ "content-type", "text/plain" },
    .{ "content-type", "text/plain;charset=utf-8" },
    .{ "range", "bytes=0-" },
    .{ "strict-transport-security", "max-age=31536000" },
    .{ "strict-transport-security", "max-age=31536000; includesubdomains" },
    .{ "strict-transport-security", "max-age=31536000; includesubdomains; preload" },
    .{ "vary", "accept-encoding" },
    .{ "vary", "origin" },
    .{ "x-content-type-options", "nosniff" },
    .{ "x-xss-protection", "1; mode=block" },
    .{ ":status", "100" },
    .{ ":status", "204" },
    .{ ":status", "206" },
    .{ ":status", "302" },
    .{ ":status", "400" },
    .{ ":status", "403" },
    .{ ":status", "421" },
    .{ ":status", "425" },
    .{ ":status", "500" },
    .{ "accept-language", "" },
    .{ "access-control-allow-credentials", "FALSE" },
    .{ "access-control-allow-credentials", "TRUE" },
    .{ "access-control-allow-headers", "*" },
    .{ "access-control-allow-methods", "get" },
    .{ "access-control-allow-methods", "get, post, options" },
    .{ "access-control-allow-methods", "options" },
    .{ "access-control-expose-headers", "content-length" },
    .{ "access-control-request-headers", "content-type" },
    .{ "access-control-request-method", "get" },
    .{ "access-control-request-method", "post" },
    .{ "alt-svc", "clear" },
    .{ "authorization", "" },
    .{ "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'" },
    .{ "early-data", "1" },
    .{ "expect-ct", "" },
    .{ "forwarded", "" },
    .{ "if-range", "" },
    .{ "origin", "" },
    .{ "purpose", "prefetch" },
    .{ "server", "" },
    .{ "timing-allow-origin", "*" },
    .{ "upgrade-insecure-requests", "1" },
    .{ "user-agent", "" },
    .{ "x-forwarded-for", "" },
    .{ "x-frame-options", "deny" },
    .{ "x-frame-options", "sameorigin" },
};

/// Entry `index`, or null past the last.
pub fn get(index: u64) ?Entry {
    return if (index < entries.len) entries[@intCast(index)] else null; // safe: within the table
}

/// Where the table has a field.
pub const Found = struct {
    /// The entry with its name and its value.
    whole: ?u8 = null,
    /// The first entry with its name.
    name: ?u8 = null,
};

/// Where the table has `name`, and `value` under it.
pub fn find(name: []const u8, value: []const u8) Found {
    const group = groups.get(name) orelse return .{};
    const indices = by_name.order[group.start..][0..group.count];
    for (indices) |i| if (std.mem.eql(u8, entries[i][1], value)) return .{ .whole = i, .name = indices[0] };
    return .{ .name = indices[0] };
}

/// The entries of one name: `count` places of `Order.order` from `start`.
const Group = struct { start: u8, count: u8 };
const Named = struct { []const u8, Group };

/// The indices with those of one name together, which they are not in the
/// table itself.
const Order = struct {
    order: [entries.len]u8,
    /// As many as there are entries, which is more than there are names:
    /// `count` says how many are one.
    names: [entries.len]Named,
    count: usize,
};

const by_name: Order = blk: {
    @setEvalBranchQuota(2_000_000);
    var sorted: Order = .{ .order = undefined, .names = @splat(.{ "", .{ .start = 0, .count = 0 } }), .count = 0 };
    var placed: usize = 0;
    for (entries, 0..) |entry, i| {
        const again = for (entries[0..i]) |before| {
            if (std.mem.eql(u8, before[0], entry[0])) break true;
        } else false;
        if (again) continue;
        const start = placed;
        for (entries[i..], i..) |other, j| {
            if (!std.mem.eql(u8, other[0], entry[0])) continue;
            sorted.order[placed] = j;
            placed += 1;
        }
        sorted.names[sorted.count] = .{ entry[0], .{ .start = start, .count = placed - start } };
        sorted.count += 1;
    }
    break :blk sorted;
};

const groups = blk: {
    @setEvalBranchQuota(2_000_000);
    break :blk std.StaticStringMap(Group).initComptime(by_name.names[0..by_name.count]);
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "the table is the RFC's" {
    // SHA-256 of the 99 rows of RFC 9204's table 4, taken from its text, each
    // as `name: value` and a line feed.
    var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
    for (entries) |entry| {
        hash.update(entry[0]);
        hash.update(": ");
        hash.update(entry[1]);
        hash.update("\n");
    }
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "f778de50d45b042ede99d0781252e2d318286eb3b71e0271c0228ff02051b5c2");
    try expect.equalSlices(u8, &want, &digest);
    try expect.equal(99, entries.len);
    try testing.expectEqualStrings("text/html; charset=utf-8", get(52).?[1]);
    try testing.expectEqualStrings("sameorigin", get(98).?[1]);
    try testing.expect(get(99) == null);
}

test "every entry is found by its field, and a name by its first entry" {
    for (entries, 0..) |entry, i| {
        const found = find(entry[0], entry[1]);
        try expect.equal(i, found.whole.?);
        const first = for (entries, 0..) |other, j| {
            if (std.mem.eql(u8, other[0], entry[0])) break j;
        } else unreachable; // the entry itself is there
        try expect.equal(first, found.name.?);
        const other = find(entry[0], "no value of the table's");
        try testing.expect(other.whole == null);
        try expect.equal(first, other.name.?);
    }
    try testing.expect(find("x-none", "").name == null);
    try testing.expect(find("", "").name == null);
}
