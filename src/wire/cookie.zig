//! Cookies on the wire (RFC 6265bis): a `Set-Cookie` value read into its
//! name, value and attributes, the lenient date its `Expires` carries, the
//! domain and path rules a cookie store decides with, the pairs of a
//! `Cookie` field as a server reads them, and the `Set-Cookie` value a server
//! writes (`New`). Storage, expiry and the `Cookie` field a request sends are
//! a store's; this is the grammar it is built from.
//!
//! A `Set-Cookie` is read the way RFC 6265bis §5.6 tells a user agent to
//! read it, which is more forgiving than the syntax a server must write: an
//! attribute that cannot be read is skipped, not the cookie, and a value is
//! kept as written, quotes included.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const almanac = @import("almanac");
const fields = @import("fields.zig");
const Second = @import("time.zig").Second;

/// The pairs of a `Cookie` field, as a server reads them (RFC 6265bis
/// §5.7.4 written, read leniently): split at `;`, each trimmed, its name
/// before the first `=`; a pair with no `=` is a value with an empty name,
/// and an empty pair is skipped. Slices point into the field.
pub const Pairs = struct {
    rest: []const u8,

    pub const Pair = struct { name: []const u8, value: []const u8 };

    pub fn init(field: []const u8) Pairs {
        return .{ .rest = field };
    }

    pub fn next(p: *Pairs) ?Pair {
        while (p.rest.len != 0) {
            const semi = std.mem.findScalar(u8, p.rest, ';') orelse p.rest.len;
            const pair = std.mem.trim(u8, p.rest[0..semi], " \t");
            p.rest = if (semi == p.rest.len) "" else p.rest[semi + 1 ..];
            if (pair.len == 0) continue;
            const eq = std.mem.findScalar(u8, pair, '=') orelse return .{ .name = "", .value = pair };
            return .{ .name = std.mem.trim(u8, pair[0..eq], " \t"), .value = std.mem.trim(u8, pair[eq + 1 ..], " \t") };
        }
        return null;
    }
};

/// A `Max-Age`, in whole seconds.
pub const MaxAge = aegis.units.Duration(.second, u32);

/// One `Set-Cookie` value, read. Every slice points into the text.
pub const SetCookie = struct {
    name: []const u8,
    value: []const u8,
    /// `Expires`, in seconds since the epoch.
    expires: ?Second = null,
    /// `Max-Age`, from when the cookie arrived: zero (written as zero or
    /// less) expires it at once. Held to 2^31-1 seconds. It wins over
    /// `Expires`.
    max_age: ?MaxAge = null,
    /// `Domain`, its leading dot removed, as written: compare without case.
    domain: ?[]const u8 = null,
    /// `Path`, when it is one; null takes the request's default path.
    path: ?[]const u8 = null,
    secure: bool = false,
    http_only: bool = false,
    same_site: SameSite = .default,
    partitioned: bool = false,
};

/// The `SameSite` attribute. A client that is not a browser sends cookies
/// the same way whatever it says; it is kept so a store can write it back.
pub const SameSite = enum { default, strict, lax, none };

/// The most a name and value may hold together, and an attribute's value.
pub const max_name_value = 4096;
pub const max_attribute = 1024;

/// A `Set-Cookie` value, or null when RFC 6265bis has it ignored: a
/// control character, no name and no value, or a name and value longer
/// than `max_name_value`.
pub fn parse(text: []const u8) ?SetCookie {
    for (text) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return null;
    const end = std.mem.findScalar(u8, text, ';') orelse text.len;
    const pair = text[0..end];
    var c: SetCookie = undefined;
    if (std.mem.findScalar(u8, pair, '=')) |eq| {
        c = .{ .name = trim(pair[0..eq]), .value = trim(pair[eq + 1 ..]) };
    } else c = .{ .name = "", .value = trim(pair) };
    if (c.name.len == 0 and c.value.len == 0) return null;
    if (c.name.len + c.value.len > max_name_value) return null;
    var rest = if (end < text.len) text[end + 1 ..] else "";
    while (rest.len != 0) {
        const next = std.mem.findScalar(u8, rest, ';') orelse rest.len;
        attribute(&c, rest[0..next]);
        rest = if (next < rest.len) rest[next + 1 ..] else "";
    }
    return c;
}

fn trim(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t");
}

/// Apply one `name[=value]` attribute; the last of a name wins.
fn attribute(c: *SetCookie, av: []const u8) void {
    const eq = std.mem.findScalar(u8, av, '=');
    const name = trim(if (eq) |i| av[0..i] else av);
    const value = if (eq) |i| trim(av[i + 1 ..]) else "";
    if (value.len > max_attribute) return;
    if (std.ascii.eqlIgnoreCase(name, "expires")) {
        if (parseDate(value)) |t| c.expires = t;
    } else if (std.ascii.eqlIgnoreCase(name, "max-age")) {
        if (parseMaxAge(value)) |n| c.max_age = n;
    } else if (std.ascii.eqlIgnoreCase(name, "domain")) {
        // An empty domain is ignored, as RFC 6265bis advises.
        const d = if (value.len != 0 and value[0] == '.') value[1..] else value;
        if (d.len != 0) c.domain = d;
    } else if (std.ascii.eqlIgnoreCase(name, "path")) {
        c.path = if (value.len != 0 and value[0] == '/') value else null;
    } else if (std.ascii.eqlIgnoreCase(name, "secure")) {
        c.secure = true;
    } else if (std.ascii.eqlIgnoreCase(name, "httponly")) {
        c.http_only = true;
    } else if (std.ascii.eqlIgnoreCase(name, "samesite")) {
        c.same_site = if (std.ascii.eqlIgnoreCase(value, "strict"))
            .strict
        else if (std.ascii.eqlIgnoreCase(value, "lax"))
            .lax
        else if (std.ascii.eqlIgnoreCase(value, "none"))
            .none
        else
            .default;
    } else if (std.ascii.eqlIgnoreCase(name, "partitioned")) {
        c.partitioned = true;
    }
}

/// A cookie a server sets, written as RFC 6265bis §4.1 has a server write
/// one. What is left out is the safe choice: over TLS alone, hidden from
/// scripts, and not sent with another site's requests but when its user
/// follows a link.
///
/// A browser takes a `secure` cookie over TLS and, most of them, from
/// `localhost`. A cookie is taken back by setting it again with the same
/// name, `domain` and `path`, and a `max_age` of zero.
pub const New = struct {
    /// A token. One that starts with `__Secure-` or `__Host-`, in any case, is
    /// held to what a browser asks of it: `secure`, and for `__Host-` no
    /// `domain` and the path `/`.
    name: []const u8,
    /// Visible ASCII without a space, `"`, `,`, `;` or `\`, or that between
    /// quotes. Anything else is refused, not escaped: how it is coded is for
    /// who reads it to know.
    value: []const u8,
    /// How long the browser keeps it; with this and `expires` null, until it
    /// closes. It wins over `expires`.
    max_age: ?MaxAge = null,
    /// In a year from 1601 to 9999, as a cookie's date is.
    expires: ?Second = null,
    /// The domain it is sent to with all under it; null is the host that set
    /// it alone.
    domain: ?[]const u8 = null,
    /// The path it is sent to with all under it; null is the directory of the
    /// request it answers.
    path: ?[]const u8 = "/",
    secure: bool = true,
    http_only: bool = true,
    /// `.none` needs `secure`; `.default` says nothing and leaves it to the
    /// browser.
    same_site: SameSite = .lax,
    /// Kept apart for each site that embeds this one; needs `secure`.
    partitioned: bool = false,

    /// Not a cookie a server may set, or one a browser would not keep.
    pub const Error = error{InvalidCookie};

    /// The longest value `write` writes of a cookie `check` takes.
    pub const max_len = max_name_value + 2 * max_attribute + 256;

    /// Whether every browser takes the cookie as it is meant.
    pub fn check(c: New) Error!void {
        if (!fields.isToken(c.name) or !isValue(c.value)) return error.InvalidCookie;
        if (c.name.len + c.value.len > max_name_value) return error.InvalidCookie;
        if (c.max_age) |age| if (age.compare(.fromRaw(std.math.maxInt(i32))) == .gt) return error.InvalidCookie;
        if (c.expires) |at| {
            const civil = almanac.instant.toDateTime(at, .utc) catch return error.InvalidCookie;
            if (civil.date.year.compare(.literal(first_year)) == .lt) return error.InvalidCookie;
        }
        if (c.domain) |d| if (d.len > max_attribute or !isDomain(d)) return error.InvalidCookie;
        if (c.path) |p| if (p.len > max_attribute or !isPath(p)) return error.InvalidCookie;
        if (!c.secure and (c.same_site == .none or c.partitioned)) return error.InvalidCookie;
        if (std.ascii.startsWithIgnoreCase(c.name, "__secure-") and !c.secure) return error.InvalidCookie;
        if (std.ascii.startsWithIgnoreCase(c.name, "__host-")) {
            if (!c.secure or c.domain != null) return error.InvalidCookie;
            if (!std.mem.eql(u8, c.path orelse "", "/")) return error.InvalidCookie;
        }
    }

    /// The cookie as a `Set-Cookie` value, checked first.
    pub fn write(c: New, w: *Io.Writer) (Error || Io.Writer.Error)!void {
        try c.check();
        try w.print("{s}={s}", .{ c.name, c.value });
        if (c.max_age) |age| try w.print("; Max-Age={d}", .{age.raw()});
        if (c.expires) |at| {
            try w.writeAll("; Expires=");
            almanac.text.http.write(w, at) catch |err| switch (err) {
                error.WriteFailed => return error.WriteFailed,
                error.OutOfRange => aegis.assert.never("`check` refused a year a date has no digits for"),
            };
        }
        if (c.domain) |d| try w.print("; Domain={s}", .{d});
        if (c.path) |p| try w.print("; Path={s}", .{p});
        if (c.secure) try w.writeAll("; Secure");
        if (c.http_only) try w.writeAll("; HttpOnly");
        switch (c.same_site) {
            .default => {},
            .strict => try w.writeAll("; SameSite=Strict"),
            .lax => try w.writeAll("; SameSite=Lax"),
            .none => try w.writeAll("; SameSite=None"),
        }
        if (c.partitioned) try w.writeAll("; Partitioned");
    }

    /// `cookie-value` (RFC 6265bis §4.1.1).
    fn isValue(text: []const u8) bool {
        const quoted = text.len >= 2 and text[0] == '"' and text[text.len - 1] == '"';
        for (if (quoted) text[1 .. text.len - 1] else text) |c| switch (c) {
            0x21, 0x23...0x2b, 0x2d...0x3a, 0x3c...0x5b, 0x5d...0x7e => {},
            else => return false,
        };
        return true;
    }

    /// A host's name, no leading dot: a browser would drop it, and the cookie
    /// is sent to the names under it either way.
    fn isDomain(text: []const u8) bool {
        if (text.len == 0 or text[0] == '.') return false;
        for (text) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '.' and c != '_') return false;
        return true;
    }

    fn isPath(text: []const u8) bool {
        if (text.len == 0 or text[0] != '/') return false;
        for (text) |c| if (c < 0x20 or c > 0x7e or c == ';') return false;
        return text[text.len - 1] != ' ';
    }
};

/// `Max-Age`: an optional `-` and digits; a huge one is clamped.
fn parseMaxAge(text: []const u8) ?MaxAge {
    if (text.len == 0) return null;
    const negative = text[0] == '-';
    const digits = if (negative) text[1..] else text;
    if (digits.len == 0) return null;
    const most = std.math.maxInt(i32);
    var n: u32 = 0;
    for (digits) |d| {
        if (d < '0' or d > '9') return null;
        // No cookie lives past a few hundred years; this keeps sums in range.
        n = @min(n *| 10 +| (d - '0'), most);
    }
    // Zero or less expires the cookie at once (RFC 6265bis §5.6.2).
    return .fromRaw(if (negative) 0 else n);
}

/// A cookie date (RFC 6265bis §5.1.1): the time, day, month and year found
/// among the tokens in whatever order, as browsers read `Expires`. Seconds
/// since the epoch, or null.
pub fn parseDate(text: []const u8) ?Second {
    var time: ?[3]u32 = null;
    var day: ?u32 = null;
    var month: ?u32 = null;
    var year: ?u32 = null;
    var i: usize = 0;
    while (i < text.len) {
        while (i < text.len and isDelimiter(text[i])) i += 1;
        const start = i;
        while (i < text.len and !isDelimiter(text[i])) i += 1;
        const token = text[start..i];
        if (token.len == 0) continue;
        if (time == null) if (hmsTime(token)) |t| {
            time = t;
            continue;
        };
        if (day == null) if (leadingDigits(token, 1, 2)) |d| {
            day = d;
            continue;
        };
        if (month == null) if (monthOf(token)) |m| {
            month = m;
            continue;
        };
        if (year == null) if (leadingDigits(token, 2, 4)) |y| {
            year = y;
            continue;
        };
    }
    const t = time orelse return null;
    var y = year orelse return null;
    if (y >= 70 and y <= 99) y += 1900;
    if (y <= 69) y += 2000;
    if (y < first_year) return null;
    // Each has four digits at most.
    const civil: almanac.DateTime = .{
        .date = almanac.Date.init(@intCast(y), @intCast(month orelse return null), @intCast(day orelse return null)) catch return null,
        .time = almanac.Time.init(@intCast(t[0]), @intCast(t[1]), @intCast(t[2]), 0) catch return null,
    };
    const at = almanac.instant.fromDateTime(civil, .utc) catch return null;
    return almanac.instant.convert(Second, at, .floor) catch null;
}

/// The first year a cookie's date may be in (RFC 6265bis §5.1.1).
const first_year = 1601;

fn isDelimiter(c: u8) bool {
    return c == 0x09 or (c >= 0x20 and c <= 0x2f) or (c >= 0x3b and c <= 0x40) or (c >= 0x5b and c <= 0x60) or (c >= 0x7b and c <= 0x7e);
}

/// `min` to `max` digits at the token's start, and no digit after them.
fn leadingDigits(token: []const u8, min: usize, max: usize) ?u32 {
    var n: u32 = 0;
    var count: usize = 0;
    while (count < token.len and std.ascii.isDigit(token[count])) : (count += 1) {
        if (count == max) return null;
        n = n * 10 + (token[count] - '0');
    }
    if (count < min) return null;
    return n;
}

/// `h:m:s`, each one or two digits, and anything not a digit after.
fn hmsTime(token: []const u8) ?[3]u32 {
    var out: [3]u32 = undefined;
    var at: usize = 0;
    for (&out, 0..) |*part, n| {
        var count: usize = 0;
        var v: u32 = 0;
        while (at < token.len and std.ascii.isDigit(token[at]) and count < 3) : (at += 1) {
            v = v * 10 + (token[at] - '0');
            count += 1;
        }
        if (count == 0 or count > 2) return null;
        part.* = v;
        if (n < 2) {
            if (at >= token.len or token[at] != ':') return null;
            at += 1;
        }
    }
    if (at < token.len and std.ascii.isDigit(token[at])) return null;
    return out;
}

fn monthOf(token: []const u8) ?u32 {
    if (token.len < 3) return null;
    const names = [_][]const u8{ "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" };
    for (names, 1..) |m, n| if (std.ascii.eqlIgnoreCase(token[0..3], m)) return @intCast(n);
    return null;
}

/// Whether `host` lies in `domain` (RFC 6265bis §5.1.3): the same name,
/// without case, or a name under it that is not an IP address.
pub fn domainMatch(host: []const u8, domain: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(host, domain)) return true;
    if (host.len <= domain.len or !std.ascii.endsWithIgnoreCase(host, domain)) return false;
    if (host[host.len - domain.len - 1] != '.') return false;
    return !isAddress(host);
}

/// Whether `host` is an IP address rather than a name.
pub fn isAddress(host: []const u8) bool {
    if (std.mem.findScalar(u8, host, ':') != null) return true;
    if (host.len == 0) return false;
    // An IPv4 address: its last label is a number.
    const dot = std.mem.findScalarLast(u8, host, '.') orelse return false;
    const last = host[dot + 1 ..];
    if (last.len == 0) return false;
    for (last) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Whether a request for `request_path` gets a cookie of `cookie_path`
/// (RFC 6265bis §5.1.4).
pub fn pathMatch(request_path: []const u8, cookie_path: []const u8) bool {
    if (!std.mem.startsWith(u8, request_path, cookie_path)) return false;
    if (request_path.len == cookie_path.len) return true;
    return cookie_path[cookie_path.len - 1] == '/' or request_path[cookie_path.len] == '/';
}

/// The path a cookie with no `Path` gets from the request's
/// (RFC 6265bis §5.1.4): up to its last `/`, or `/`.
pub fn defaultPath(request_path: []const u8) []const u8 {
    if (request_path.len == 0 or request_path[0] != '/') return "/";
    const last = std.mem.findScalarLast(u8, request_path, '/').?;
    if (last == 0) return "/";
    return request_path[0..last];
}

/// The path of a request target: up to its query.
pub fn pathOf(target: []const u8) []const u8 {
    const end = std.mem.findAny(u8, target, "?#") orelse target.len;
    return if (end == 0) "/" else target[0..end];
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a Set-Cookie value is read as a browser reads it" {
    const c = parse("SID=31d4d96e407aad42; Path=/; Secure; HttpOnly; Domain=.Example.com; Max-Age=60; SameSite=Lax").?;
    try testing.expectEqualStrings("SID", c.name);
    try testing.expectEqualStrings("31d4d96e407aad42", c.value);
    try testing.expectEqualStrings("Example.com", c.domain.?);
    try testing.expectEqualStrings("/", c.path.?);
    try testing.expect(c.secure and c.http_only);
    try expect.equal(MaxAge.literal("1m"), c.max_age.?);
    try expect.equal(SameSite.lax, c.same_site);
    const bare = parse(" lone value ; path=relative; max-age=x; domain=; expires=never").?;
    try testing.expectEqualStrings("", bare.name);
    try testing.expectEqualStrings("lone value", bare.value);
    try expect.equal(null, bare.path);
    try expect.equal(null, bare.max_age);
    try expect.equal(null, bare.domain);
    try expect.equal(null, bare.expires);
    const quoted = parse("q=\"a b\"; Max-Age=-5; Max-Age=99999999999999999999").?;
    try testing.expectEqualStrings("\"a b\"", quoted.value);
    try expect.equal(@as(u32, std.math.maxInt(i32)), quoted.max_age.?.raw());
    try expect.equal(MaxAge.literal("0"), parse("a=b; Max-Age=-5").?.max_age.?);
    try expect.equal(null, parse(""));
    try expect.equal(null, parse(" = ; Path=/"));
    try expect.equal(null, parse("a=b\x00c"));
    const long: [max_name_value]u8 = @splat('v');
    try expect.equal(null, parse("n=" ++ long));
}

test "cookie dates are found among their tokens in any order" {
    const want: ?Second = .fromRaw(784111777);
    for ([_][]const u8{
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "06 nOvember 1994 8:49:37",
        "8:49:37 1994-Nov-06",
    }) |text| {
        expect.equal(want, parseDate(text)) catch |err| {
            std.debug.print("{s}\n", .{text});
            return err;
        };
    }
    for ([_][]const u8{ "", "Sun, 06 Nov 1600 08:49:37 GMT", "31 Feb 2020 00:00:00", "06 Nov 1994", "06 Nov 1994 25:00:00", "06 Xyz 1994 08:49:37" }) |bad| {
        try expect.equal(@as(?Second, null), parseDate(bad));
    }
    try expect.equal(@as(?Second, .fromRaw(1767225600)), parseDate("Thu, 01 Jan 26 00:00:00 GMT"));
}

test "domains match without case and only above a label, never for an address" {
    try testing.expect(domainMatch("example.com", "Example.COM"));
    try testing.expect(domainMatch("www.example.com", "example.com"));
    try testing.expect(!domainMatch("wwwexample.com", "example.com"));
    try testing.expect(!domainMatch("example.com", "www.example.com"));
    try testing.expect(!domainMatch("1.2.3.4", "2.3.4"));
    try testing.expect(domainMatch("1.2.3.4", "1.2.3.4"));
    try testing.expect(isAddress("::1") and isAddress("10.0.0.1") and !isAddress("a.b") and !isAddress("x.1a"));
}

test "paths match on whole segments, and a default path is the request's directory" {
    try testing.expect(pathMatch("/docs/web", "/docs"));
    try testing.expect(pathMatch("/docs/", "/docs/"));
    try testing.expect(pathMatch("/docs", "/docs"));
    try testing.expect(!pathMatch("/docsets", "/docs"));
    try testing.expect(!pathMatch("/", "/docs"));
    try testing.expectEqualStrings("/", defaultPath(""));
    try testing.expectEqualStrings("/", defaultPath("/file"));
    try testing.expectEqualStrings("/a/b", defaultPath("/a/b/c"));
    try testing.expectEqualStrings("/a/b", pathOf("/a/b?c=/d"));
    try testing.expectEqualStrings("/", pathOf("?q"));
}

test "fuzz: any Set-Cookie value is read or ignored, and a read one keeps its limits" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ "a=b; Path=/; Expires=Sun, 06 Nov 1994 08:49:37 GMT", "x; Max-Age=-1; Domain=.e.com" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [256]u8 = undefined;
            const text = inputs.draw(case, &buf, &seeds, 32);
            const c = parse(text) orelse return;
            try testing.expect(c.name.len + c.value.len <= max_name_value);
            if (c.path) |p| try testing.expect(p[0] == '/');
            _ = parseDate(text);
        }
    }.one, .{});
}

test "a Cookie field's pairs are read as a server reads them" {
    var it: Pairs = .init(" a=1;b = two ;; flag; c=x=y;");
    const want = [_]Pairs.Pair{ .{ .name = "a", .value = "1" }, .{ .name = "b", .value = "two" }, .{ .name = "", .value = "flag" }, .{ .name = "c", .value = "x=y" } };
    for (want) |w| {
        const got = it.next().?;
        try std.testing.expectEqualStrings(w.name, got.name);
        try std.testing.expectEqualStrings(w.value, got.value);
    }
    try expect.equal(null, it.next());
}

fn expectWritten(want: []const u8, c: New) !void {
    var buf: [New.max_len]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try c.write(&w);
    try testing.expectEqualStrings(want, w.buffered());
}

test "a cookie is written with the safe attributes, and with those asked for" {
    try expectWritten("id=a1; Path=/; Secure; HttpOnly; SameSite=Lax", .{ .name = "id", .value = "a1" });
    // The date is RFC 9110 §5.6.7's own example.
    try expectWritten("id=; Max-Age=0; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Domain=example.com; Path=/a; Secure; SameSite=None; Partitioned", .{
        .name = "id",
        .value = "",
        .max_age = .fromRaw(0),
        .expires = .fromRaw(784111777),
        .domain = "example.com",
        .path = "/a",
        .http_only = false,
        .same_site = .none,
        .partitioned = true,
    });
    try expectWritten("q=\"a:b\"", .{ .name = "q", .value = "\"a:b\"", .path = null, .secure = false, .http_only = false, .same_site = .default });
    try expectWritten("__Host-id=1; Path=/; Secure; HttpOnly; SameSite=Strict", .{ .name = "__Host-id", .value = "1", .same_site = .strict });
}

test "a cookie that is none, or that a browser would refuse or take for another, is refused" {
    const long: [max_name_value]u8 = @splat('v');
    const deep: [max_attribute + 1]u8 = @splat('/');
    const bad = [_]New{
        .{ .name = "", .value = "1" },
        .{ .name = "a b", .value = "1" },
        .{ .name = "a=b", .value = "1" },
        .{ .name = "a", .value = "1; Domain=evil.example" },
        .{ .name = "a", .value = "1\r\nX: y" },
        .{ .name = "a", .value = "two words" },
        .{ .name = "a", .value = "\"" },
        .{ .name = "a", .value = "\"in\"side\"" },
        .{ .name = "a", .value = "caf\xc3\xa9" },
        .{ .name = "a", .value = &long },
        .{ .name = "a", .value = "1", .domain = "" },
        .{ .name = "a", .value = "1", .domain = ".example.com" },
        .{ .name = "a", .value = "1", .domain = "e.com; Path=/" },
        .{ .name = "a", .value = "1", .path = "" },
        .{ .name = "a", .value = "1", .path = "relative" },
        .{ .name = "a", .value = "1", .path = "/a;b" },
        .{ .name = "a", .value = "1", .path = "/a " },
        .{ .name = "a", .value = "1", .path = &deep },
        .{ .name = "a", .value = "1", .max_age = .fromRaw(1 << 31) },
        // A second before 1601, and one past 9999.
        .{ .name = "a", .value = "1", .expires = .fromRaw(-11644473601) },
        .{ .name = "a", .value = "1", .expires = .fromRaw(253402300800) },
        .{ .name = "a", .value = "1", .expires = .fromRaw(std.math.maxInt(i64)) },
        .{ .name = "a", .value = "1", .secure = false, .same_site = .none },
        .{ .name = "a", .value = "1", .secure = false, .partitioned = true },
        .{ .name = "__secure-a", .value = "1", .secure = false },
        .{ .name = "__Host-a", .value = "1", .secure = false },
        .{ .name = "__HOST-a", .value = "1", .domain = "example.com" },
        .{ .name = "__Host-a", .value = "1", .path = "/a" },
        .{ .name = "__Host-a", .value = "1", .path = null },
    };
    for (bad, 0..) |c, i| {
        errdefer std.debug.print("cookie {d}\n", .{i});
        try expect.failure(error.InvalidCookie, c.check());
        var buf: [New.max_len]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        try expect.failure(error.InvalidCookie, c.write(&w));
        try expect.equal(@as(usize, 0), w.buffered().len);
    }
}

test "the longest cookie there is has room in max_len, and what is written is read back the same" {
    const name: [8]u8 = @splat('n');
    const value: [max_name_value - name.len]u8 = @splat('v');
    const domain: [max_attribute]u8 = @splat('d');
    const path: [max_attribute]u8 = @splat('/');
    const longest: New = .{
        .name = &name,
        .value = &value,
        .max_age = .fromRaw(std.math.maxInt(i32)),
        .expires = .fromRaw(784111777),
        .domain = &domain,
        .path = &path,
        .same_site = .strict,
        .partitioned = true,
    };
    var buf: [New.max_len]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try longest.write(&w);
    const read = parse(w.buffered()).?;
    try testing.expectEqualStrings(&name, read.name);
    try testing.expectEqualStrings(&value, read.value);
    try testing.expectEqualStrings(&domain, read.domain.?);
    try testing.expectEqualStrings(&path, read.path.?);
    try expect.equal(longest.max_age.?, read.max_age.?);
    try expect.equal(longest.expires.?, read.expires.?);
    try expect.equal(SameSite.strict, read.same_site);
    try testing.expect(read.secure and read.http_only and read.partitioned);
}
