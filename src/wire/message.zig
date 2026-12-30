//! HTTP/2's and HTTP/3's messages as fields (RFC 9113 §8, RFC 9114 §4): a
//! decoded block checked as a request, a response or a trailer section; a
//! request's pseudo-fields put first; fields written as HTTP/1.1 lines
//! turned into a block; and a block kept in a buffer of its own. The two
//! versions refuse the same messages. Where a comment names one section it
//! is RFC 9113's, and RFC 9114 §4.2 to §4.4 say the same.

const std = @import("std");
const hpack = @import("hpack.zig");
const fields_mod = @import("fields.zig");
const h1 = @import("h1.zig");
const Method = @import("Method.zig");
const Field = fields_mod.Field;

/// The fields that belong to one HTTP/1.1 connection, never sent over
/// HTTP/2 or HTTP/3 (§8.2.2); `te` is allowed with `trailers` alone.
const connection_own = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };

/// Whether `name` (lower case) with `value` may not go over HTTP/2 or HTTP/3.
pub fn connectionSpecific(name: []const u8, value: []const u8) bool {
    for (connection_own) |own| if (std.mem.eql(u8, name, own)) return true;
    return std.mem.eql(u8, name, "te") and !std.mem.eql(u8, value, "trailers");
}

/// A request's head, from its block.
pub const Request = struct {
    method: Method,
    /// Empty for a `CONNECT` without `:protocol`.
    path: []const u8,
    authority: ?[]const u8,
    scheme: ?[]const u8,
    /// The extended `CONNECT` of RFC 8441, and of RFC 9220 over HTTP/3.
    protocol: ?[]const u8,
    /// The regular fields, after the pseudo-fields.
    fields: []const Field,
    content_length: ?u64,
};

/// A response's final or interim head, from its block.
pub const Response = struct {
    status: u10,
    fields: []const Field,
    content_length: ?u64,
};

/// The regular fields of a block, checked: names in lower case and tokens,
/// none of a connection's own, values without controls or edge whitespace,
/// every `content-length` the same number. Null for a malformed one.
fn checkRegular(fields: []const Field, content_length: *?u64) bool {
    for (fields) |f| {
        if (f.name.len == 0 or f.name[0] == ':') return false;
        for (f.name) |ch| if (ch >= 'A' and ch <= 'Z') return false;
        if (!fields_mod.isToken(f.name)) return false;
        if (connectionSpecific(f.name, f.value)) return false;
        // RFC 9113 §8.2.1: no control character, and no space or tab at
        // either end; the test h1's writer and reader hold a value to.
        if (!fields_mod.isFieldValue(f.value)) return false;
        if (std.mem.eql(u8, f.name, "content-length")) {
            const n = h1.parseLength(f.value) orelse return false;
            if (content_length.*) |was| if (was != n) return false;
            content_length.* = n;
        }
    }
    return true;
}

/// Where the pseudo-fields end: they come first, each in lower case.
fn pseudoEnd(fields: []const Field) usize {
    for (fields, 0..) |f, i| if (f.name.len == 0 or f.name[0] != ':') return i;
    return fields.len;
}

/// A request's block, checked as §8.3.1 asks: its pseudo-fields first,
/// each once, those a request needs. Null for a malformed one.
pub fn checkRequest(fields: []const Field) ?Request {
    var h: Request = .{ .method = undefined, .path = "", .authority = null, .scheme = null, .protocol = null, .fields = &.{}, .content_length = null };
    var method: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    const end = pseudoEnd(fields);
    for (fields[0..end]) |f| {
        const slot: *?[]const u8 = if (std.mem.eql(u8, f.name, ":method")) &method else if (std.mem.eql(u8, f.name, ":path")) &path else if (std.mem.eql(u8, f.name, ":authority")) &h.authority else if (std.mem.eql(u8, f.name, ":scheme")) &h.scheme else if (std.mem.eql(u8, f.name, ":protocol")) &h.protocol else return null;
        // A pseudo-field's value is a field's (§8.2.1).
        if (slot.* != null or !fields_mod.isFieldValue(f.value)) return null;
        slot.* = f.value;
    }
    for ([_]?[]const u8{ h.scheme, h.protocol }) |name| if (name) |n| if (!fields_mod.isToken(n)) return null;
    h.fields = fields[end..];
    if (!checkRegular(h.fields, &h.content_length)) return null;
    const m = method orelse return null;
    if (!fields_mod.isToken(m)) return null;
    h.method = .{ .name = m };
    if (h.method.eql(.connect) and h.protocol == null) {
        // CONNECT: an authority, no scheme or path.
        if (h.authority == null or h.scheme != null or path != null) return null;
        h.path = "";
    } else {
        h.path = path orelse return null;
        // A path and query, in the bytes h1's request line holds, or the
        // `*` of an OPTIONS: a host stands in `:authority` alone.
        if (!h1.isTarget(h.path) or h.scheme == null) return null;
        if (h.path[0] != '/' and !(h.method.eql(.options) and std.mem.eql(u8, h.path, "*"))) return null;
        if (h.protocol != null and !h.method.eql(.connect)) return null;
    }
    return h;
}

/// A response's block, checked as §8.3.2 asks: `:status` alone, first,
/// three digits. Null for a malformed one.
pub fn checkResponse(fields: []const Field) ?Response {
    const end = pseudoEnd(fields);
    if (end != 1 or !std.mem.eql(u8, fields[0].name, ":status")) return null;
    const text = fields[0].value;
    if (text.len != 3) return null;
    for (text) |ch| if (!std.ascii.isDigit(ch)) return null;
    const status = std.fmt.parseUnsigned(u10, text, 10) catch return null;
    if (status < 100) return null;
    var r: Response = .{ .status = status, .fields = fields[1..], .content_length = null };
    if (!checkRegular(r.fields, &r.content_length)) return null;
    return r;
}

/// A trailer section's block: regular fields alone (§8.1).
pub fn checkTrailers(fields: []const Field) bool {
    var ignored: ?u64 = null;
    return checkRegular(fields, &ignored);
}

/// What a request's pseudo-fields say (§8.3.1), for one that is written.
pub const Pseudo = struct {
    method: []const u8,
    /// Null for a `CONNECT` to a host, as `path` is.
    scheme: ?[]const u8 = null,
    authority: ?[]const u8 = null,
    path: ?[]const u8 = null,
    /// An extended `CONNECT`'s, which has a scheme and a path too: `websocket`
    /// asks for a WebSocket (RFC 8441 §5, RFC 9220 §3). It may be sent only to
    /// a server whose settings take one.
    protocol: ?[]const u8 = null,

    /// Put them at the front of `out`; how many they are.
    pub fn put(p: Pseudo, out: []hpack.Field) error{TooManyFields}!usize {
        const all = [_]struct { []const u8, ?[]const u8 }{
            .{ ":method", p.method },
            .{ ":scheme", p.scheme },
            .{ ":authority", p.authority },
            .{ ":path", p.path },
            .{ ":protocol", p.protocol },
        };
        var count: usize = 0;
        for (all) |field| {
            const name, const given = field;
            const value = given orelse continue;
            if (count == out.len) return error.TooManyFields;
            out[count] = .{ .name = name, .value = value };
            count += 1;
        }
        return count;
    }
};

/// Add the fields of `lines`, each `Name: value\r\n` as an HTTP/1.1 head
/// is written, to `out` after its first `n`: names turned to lower case
/// in place, the fields of a connection's own left out. The count after.
pub fn appendLines(out: []hpack.Field, n: usize, lines: []u8) error{TooManyFields}!usize {
    var count = n;
    var at: usize = 0;
    while (at < lines.len) {
        const line_end = std.mem.findPos(u8, lines, at, "\r\n") orelse lines.len;
        const line = lines[at..line_end];
        at = @min(line_end + 2, lines.len);
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        const name = line[0..colon];
        for (name) |*ch| ch.* = std.ascii.toLower(ch.*);
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (connectionSpecific(name, value)) continue;
        if (count == out.len) return error.TooManyFields;
        out[count] = .{ .name = name, .value = value };
        count += 1;
    }
    return count;
}

/// Have the fields of `out` that `names` names, in either case, never put in a
/// table.
pub fn neverIndex(out: []hpack.Field, names: []const []const u8) void {
    for (names) |name| for (out) |*f| {
        if (std.ascii.eqlIgnoreCase(f.name, name)) f.never_index = true;
    };
}

/// The room `copy` needs for `fields`, in one buffer laid out as `Layout`
/// says, with slack for its alignment.
pub fn copySize(fields: []const hpack.Field) usize {
    var n: usize = fields.len * @sizeOf(Field) + @alignOf(Field);
    for (fields) |f| n += f.name.len + f.value.len;
    return n;
}

/// Where a block kept in one buffer goes: its strings from the start,
/// `strings` bytes, then its fields from `fields_at`, aligned for a `Field`.
pub const Layout = struct {
    strings: usize,
    fields_at: usize,

    pub fn of(fields: []const hpack.Field) Layout {
        var bytes: usize = 0;
        for (fields) |f| bytes += f.name.len + f.value.len;
        return .{ .strings = bytes, .fields_at = std.mem.alignForward(usize, bytes, @alignOf(Field)) };
    }

    /// The bytes the block takes, its fields' included.
    pub fn len(l: Layout, count: usize) usize {
        return l.fields_at + count * @sizeOf(Field);
    }
};

/// Copy `fields`, as decoded: their strings into `strings`, the fields
/// into `out`, which they point into. `Layout` says how one buffer holds
/// both.
pub fn copy(strings: []u8, out: []Field, fields: []const hpack.Field) error{NoSpaceLeft}![]Field {
    if (out.len < fields.len) return error.NoSpaceLeft;
    var at: usize = 0;
    for (fields, 0..) |f, i| {
        if (strings.len - at < f.name.len + f.value.len) return error.NoSpaceLeft;
        @memcpy(strings[at..][0..f.name.len], f.name);
        @memcpy(strings[at + f.name.len ..][0..f.value.len], f.value);
        out[i] = .{ .name = strings[at..][0..f.name.len], .value = strings[at + f.name.len ..][0..f.value.len], .never_index = f.never_index };
        at += f.name.len + f.value.len;
    }
    return out[0..fields.len];
}

/// `copy`, of a request's block: the `cookie` fields a client may split
/// its cookies over stand as the one field the rest of HTTP reads, where
/// the first was, joined by "; " (§8.2.3).
pub fn copyRequest(strings: []u8, out: []Field, fields: []const hpack.Field) error{NoSpaceLeft}![]Field {
    var at: usize = 0;
    var count: usize = 0;
    var joined = false;
    for (fields, 0..) |f, i| {
        const joins = isCookie(f);
        if (joins and joined) continue;
        if (count == out.len or strings.len - at < f.name.len + f.value.len) return error.NoSpaceLeft;
        @memcpy(strings[at..][0..f.name.len], f.name);
        const name = strings[at..][0..f.name.len];
        at += f.name.len;
        const start = at;
        @memcpy(strings[at..][0..f.value.len], f.value);
        at += f.value.len;
        var never = f.never_index;
        if (joins) for (fields[i + 1 ..]) |more| if (isCookie(more) and more.value.len != 0) {
            never = never or more.never_index;
            const between = if (at == start) "" else "; ";
            if (strings.len - at < between.len + more.value.len) return error.NoSpaceLeft;
            @memcpy(strings[at..][0..between.len], between);
            @memcpy(strings[at + between.len ..][0..more.value.len], more.value);
            at += between.len + more.value.len;
        };
        joined = joined or joins;
        out[count] = .{ .name = name, .value = strings[start..at], .never_index = never };
        count += 1;
    }
    return out[0..count];
}

/// Whether `f` is a `cookie` field that joins others: one whose value
/// `checkRequest` would refuse stands alone, for it to.
fn isCookie(f: hpack.Field) bool {
    return std.mem.eql(u8, f.name, "cookie") and fields_mod.isFieldValue(f.value);
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a request's cookie fields are kept as one, where the first was" {
    const block: []const hpack.Field = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = "cookie", .value = "a=1" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = "cookie", .value = "session=x" },
        .{ .name = "cookie", .value = "b=2" },
    };
    // The room `Layout` gives the block holds it joined.
    var strings: [64]u8 = undefined;
    var out: [5]Field = undefined;
    const kept = try copyRequest(strings[0..Layout.of(block).strings], &out, block);
    try expect.equal(@as(usize, 3), kept.len);
    try testing.expectEqualStrings("a=1; session=x; b=2", kept[1].value);
    try testing.expectEqualStrings("cookie", kept[1].name);
    try testing.expectEqualStrings("*/*", kept[2].value);
    try expect.failure(error.NoSpaceLeft, copyRequest(strings[0..30], &out, block));
    try expect.failure(error.NoSpaceLeft, copyRequest(&strings, out[0..2], block));
    // An empty one adds nothing, first or later.
    const sparse = try copyRequest(&strings, &out, &.{ .{ .name = "cookie", .value = "" }, .{ .name = "cookie", .value = "a=1" }, .{ .name = "cookie", .value = "" }, .{ .name = "cookie", .value = "b=2" } });
    try expect.equal(@as(usize, 1), sparse.len);
    try testing.expectEqualStrings("a=1; b=2", sparse[0].value);
    // A value no field may hold is not hidden inside the joined one.
    const bad = try copyRequest(&strings, &out, &.{ .{ .name = "cookie", .value = "a=1" }, .{ .name = "cookie", .value = " b=2" }, .{ .name = "cookie", .value = "c=3" } });
    try expect.equal(@as(usize, 2), bad.len);
    try testing.expect(!checkTrailers(bad));
}

test "a request's pseudo-fields are put first, those it has, and read back" {
    var out: [5]hpack.Field = undefined;
    var strings: [128]u8 = undefined;
    var kept: [5]Field = undefined;
    const socket: Pseudo = .{ .method = "CONNECT", .scheme = "https", .authority = "example.com", .path = "/chat", .protocol = "websocket" };
    const extended = checkRequest(try copy(&strings, &kept, out[0..try socket.put(&out)])).?;
    try testing.expectEqualStrings("websocket", extended.protocol.?);
    try testing.expectEqualStrings("/chat", extended.path);
    const tunnel: Pseudo = .{ .method = "CONNECT", .authority = "example.com:443" };
    try expect.equal(2, try tunnel.put(&out));
    const plain = checkRequest(try copy(&strings, &kept, out[0..2])).?;
    try testing.expectEqualStrings("example.com:443", plain.authority.?);
    try expect.failure(error.TooManyFields, socket.put(out[0..4]));
}

test "a request block is checked as RFC 9113 and RFC 9114 ask" {
    const ok = [_]Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/a" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = "te", .value = "trailers" },
    };
    const r = checkRequest(&ok).?;
    try testing.expectEqualStrings("/a", r.path);
    try expect.equal(2, r.fields.len);
    const bad = [_][]const Field{
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" }, .{ .name = "Accept", .value = "x" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" }, .{ .name = "connection", .value = "close" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" }, .{ .name = "te", .value = "gzip" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = "a", .value = "b" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" }, .{ .name = ":path", .value = "/" } },
        &.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "a:1" }, .{ .name = ":path", .value = "/" } },
        &.{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = "/" }, .{ .name = "content-length", .value = "1" }, .{ .name = "content-length", .value = "2" } },
    };
    for (bad) |b| try expect.equal(null, checkRequest(b));
}

test "a :path begins with a slash, but for the asterisk of an OPTIONS" {
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "GET", "/x?q", true },
        .{ "OPTIONS", "*", true },
        .{ "GET", "*", false },
        .{ "OPTIONS", "**", false },
        .{ "GET", "http://a.example/x", false },
        .{ "GET", "x", false },
        .{ "GET", "?q", false },
    };
    for (cases) |case| {
        const block = [_]Field{ .{ .name = ":method", .value = case[0] }, .{ .name = ":scheme", .value = "http" }, .{ .name = ":authority", .value = "b.example" }, .{ .name = ":path", .value = case[1] } };
        try expect.equal(case[2], checkRequest(&block) != null);
    }
}

test "a request's pseudo-fields hold what a field may, and its scheme and protocol are tokens" {
    const names = [_][]const u8{ ":method", ":scheme", ":authority", ":path", ":protocol" };
    const values = [_][]const u8{ "CONNECT", "https", "example.com", "/", "websocket" };
    var block: [names.len]Field = undefined;
    for (&block, names, values) |*f, name, value| f.* = .{ .name = name, .value = value };
    try testing.expect(checkRequest(&block) != null);
    for (&block) |*f| {
        const was = f.value;
        defer f.value = was;
        for ([_][]const u8{ "a\r\nb", "a\nb", "a\x00b", "a\x7fb", " a", "a\t" }) |value| {
            f.value = value;
            try expect.equal(null, checkRequest(&block));
        }
    }
    for ([_]usize{ 1, 4 }) |i| {
        const was = block[i].value;
        defer block[i].value = was;
        for ([_][]const u8{ "", "a b", "a/b" }) |value| {
            block[i].value = value;
            try expect.equal(null, checkRequest(&block));
        }
    }
}

test "a response block has its status alone among the pseudo-fields" {
    const ok = [_]Field{ .{ .name = ":status", .value = "204" }, .{ .name = "content-length", .value = "0" } };
    const r = checkResponse(&ok).?;
    try expect.equal(204, r.status);
    try expect.equal(0, r.content_length.?);
    const bad = [_][]const Field{
        &.{.{ .name = "a", .value = "b" }},
        &.{.{ .name = ":status", .value = "20" }},
        &.{.{ .name = ":status", .value = "2x0" }},
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = ":path", .value = "/" } },
        &.{ .{ .name = ":status", .value = "200" }, .{ .name = "upgrade", .value = "h2c" } },
    };
    for (bad) |b| try expect.equal(null, checkResponse(b));
    try testing.expect(!checkTrailers(&.{.{ .name = ":status", .value = "200" }}));
    try testing.expect(checkTrailers(&.{.{ .name = "grpc-status", .value = "0" }}));
}

test "lines become fields, lower case, a connection's own left out" {
    var text = "Accept: */*\r\nConnection: keep-alive\r\nX-Two: a b\r\nTE: trailers\r\n".*;
    var out: [8]hpack.Field = undefined;
    const n = try appendLines(&out, 0, &text);
    try expect.equal(3, n);
    try testing.expectEqualStrings("accept", out[0].name);
    try testing.expectEqualStrings("x-two", out[1].name);
    try testing.expectEqualStrings("a b", out[1].value);
    try testing.expectEqualStrings("te", out[2].name);
    try expect.failure(error.TooManyFields, appendLines(out[0..1], 0, &text));
}

test "a field never to be put in a table stays one in its copy, and one that is named becomes one" {
    const block: []const hpack.Field = &.{
        .{ .name = "x-token", .value = "secret", .never_index = true },
        .{ .name = "cookie", .value = "a=1" },
        .{ .name = "x-app", .value = "1" },
        .{ .name = "cookie", .value = "b=2", .never_index = true },
    };
    var strings: [64]u8 = undefined;
    var out: [4]Field = undefined;
    for (try copy(&strings, &out, block), block) |kept, f| try expect.equal(f.never_index, kept.never_index);
    // The cookies are one, with what was asked of either.
    const joined = try copyRequest(&strings, &out, block);
    try expect.equal(3, joined.len);
    for (joined, [_]bool{ true, true, false }) |kept, never| try expect.equal(never, kept.never_index);

    var sent = [_]hpack.Field{ .{ .name = "x-token", .value = "secret" }, .{ .name = "x-app", .value = "1" } };
    neverIndex(&sent, &.{ "X-Token", "x-other" });
    try testing.expect(sent[0].never_index);
    try testing.expect(!sent[1].never_index);
}

test "a block is copied into room of its own" {
    var strings: [16]u8 = undefined;
    var out: [2]Field = undefined;
    const block: []const hpack.Field = &.{ .{ .name = ":status", .value = "200" }, .{ .name = "a", .value = "b" } };
    const kept = try copy(&strings, &out, block);
    try testing.expectEqualStrings(":status", kept[0].name);
    try testing.expectEqualStrings("b", kept[1].value);
    try expect.equal(@as(usize, 12), Layout.of(block).strings);
    try expect.equal(Layout.of(block).fields_at + 2 * @sizeOf(Field), Layout.of(block).len(2));
    var small: [4]u8 = undefined;
    try expect.failure(error.NoSpaceLeft, copy(&small, &out, &.{.{ .name = "abc", .value = "def" }}));
    try expect.failure(error.NoSpaceLeft, copy(&strings, out[0..1], block));
}

test "a field value a block may hold is one h1's writer sends, at either end and inside" {
    for (0..256) |i| {
        const c: u8 = @intCast(i);
        for ([_][3]u8{ .{ c, 'a', 'a' }, .{ 'a', c, 'a' }, .{ 'a', 'a', c } }) |value| {
            const written = if (h1.checkHeader(.{ .name = "x-a", .value = &value })) |_| true else |_| false;
            var content_length: ?u64 = null;
            try expect.equal(written, checkRegular(&.{.{ .name = "x-a", .value = &value }}, &content_length));
        }
    }
}

test "a :path a block may hold is a target h1's request line holds" {
    for (0..256) |i| {
        const piece = [_]u8{ '/', @intCast(i) };
        const block = [_]Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":path", .value = &piece } };
        try expect.equal(h1.isTarget(&piece), checkRequest(&block) != null);
    }
}
