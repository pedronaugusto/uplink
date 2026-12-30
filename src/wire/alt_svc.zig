//! `Alt-Svc` (RFC 7838): where else an origin says that it answers, and in
//! which protocol. An alternative is another way to the same origin: what it is
//! asked, and the name its certificate has, are the origin's.

const std = @import("std");
const cache = @import("cache.zig");
const directives = @import("directives.zig");
const fields = @import("fields.zig");
const url = @import("url.zig");

/// The element that stands alone in the field, and takes back all the origin
/// said before.
pub const clear = "clear";

/// How long an alternative counts that does not say so: a day (§3.1).
const default_max_age = 24 * 60 * 60;

/// One alternative. Its slices point into the field.
pub const Alternative = struct {
    /// The protocol's ALPN id as a token has it, percent-encoded where it is
    /// none: `h3`, `h2`.
    protocol: []const u8,
    /// The host, without IPv6 brackets; empty for the origin's own.
    host: []const u8,
    port: u16,
    /// For how many seconds it counts, from when the response was made: less
    /// the response's `Age` from when it arrived.
    max_age: u32 = default_max_age,
    /// Whether it counts on another network too.
    persist: bool = false,

    /// The alternative that `element`, one of the field's list, names (§3); null
    /// for `clear`, and for what is none: a list's others count all the same. A
    /// parameter of another name is passed over.
    pub fn parse(element: []const u8) ?Alternative {
        const equals = std.mem.findScalar(u8, element, '=') orelse return null;
        const protocol = element[0..equals];
        if (!fields.isToken(protocol)) return null;
        const rest = element[equals + 1 ..];
        const first = directives.end(rest) orelse return null;
        const authority = std.mem.trimEnd(u8, rest[0..first], " \t");
        // A string, never a token (§3).
        if (authority.len < 2 or authority[0] != '"' or authority[authority.len - 1] != '"') return null;
        var found = place(authority[1 .. authority.len - 1]) orelse return null;
        found.protocol = protocol;
        return if (found.take(rest[first..])) found else null;
    }

    /// Take the parameters `text` holds, each behind its `;`: whether they are
    /// parameters.
    fn take(a: *Alternative, text: []const u8) bool {
        var rest = text;
        while (rest.len != 0) {
            rest = rest[1..];
            const end = directives.end(rest) orelse return false;
            const parameter = std.mem.trim(u8, rest[0..end], " \t");
            rest = rest[end..];
            if (parameter.len == 0) continue;
            const equals = std.mem.findScalar(u8, parameter, '=') orelse return false;
            const name = parameter[0..equals];
            const value = directives.unquoted(parameter[equals + 1 ..]) orelse return false;
            if (!fields.isToken(name)) return false;
            if (std.ascii.eqlIgnoreCase(name, "ma")) {
                a.max_age = cache.deltaSeconds(value) orelse return false;
            } else if (std.ascii.eqlIgnoreCase(name, "persist")) {
                // Any other value is to be passed over (§3.1).
                a.persist = std.mem.eql(u8, value, "1");
            }
        }
        return true;
    }
};

/// The place an `[host]:port` names, its protocol still to come.
fn place(authority: []const u8) ?Alternative {
    const colon = std.mem.findScalarLast(u8, authority, ':') orelse return null;
    const digits = authority[colon + 1 ..];
    // std's reader takes a sign, and `_` between digits.
    for (digits) |c| if (!std.ascii.isDigit(c)) return null;
    const port = std.fmt.parseInt(u16, digits, 10) catch return null;
    if (port == 0) return null;
    return .{ .protocol = "", .host = bare(authority[0..colon]) orelse return null, .port = port };
}

/// `host` without an IPv6 address's brackets; null for what is no host.
fn bare(host: []const u8) ?[]const u8 {
    if (host.len > std.Io.net.HostName.max_len) return null;
    if (host.len == 0 or host[0] != '[') {
        for (host) |c| if (c >= 0x80 or url.forbiddenDomainCodePoint(c)) return null;
        return host;
    }
    if (host[host.len - 1] != ']') return null;
    const address = host[1 .. host.len - 1];
    if (address.len == 0) return null;
    for (address) |c| if (!std.ascii.isHex(c) and c != ':' and c != '.') return null;
    return address;
}

const expect = @import("shakedown").expect;

test "an alternative is read as RFC 7838 states it" {
    const day = default_max_age;
    for ([_]struct { []const u8, Alternative }{
        .{ "h3=\":443\"", .{ .protocol = "h3", .host = "", .port = 443, .max_age = day } },
        .{ "h3=\":443\"; ma=2592000", .{ .protocol = "h3", .host = "", .port = 443, .max_age = 2592000 } },
        .{ "h2=\"alt.example.com:8000\"", .{ .protocol = "h2", .host = "alt.example.com", .port = 8000, .max_age = day } },
        .{ "h3=\"[2001:db8::1]:8443\" ;\tMA=\"60\" ; persist=1", .{ .protocol = "h3", .host = "2001:db8::1", .port = 8443, .max_age = 60, .persist = true } },
        .{ "w%3Dx%3Ay#z=\":443\";persist=2;other=\"a;b\"", .{ .protocol = "w%3Dx%3Ay#z", .host = "", .port = 443, .max_age = day } },
        .{ "h3=\":443\";; ma=5;", .{ .protocol = "h3", .host = "", .port = 443, .max_age = 5 } },
        .{ "h3=\":443\";ma=99999999999999999999", .{ .protocol = "h3", .host = "", .port = 443, .max_age = cache.max_seconds } },
    }) |case| {
        errdefer std.debug.print("element: {s}\n", .{case[0]});
        const got = Alternative.parse(case[0]) orelse return error.NotRead;
        try std.testing.expectEqualDeep(case[1], got);
    }
}

test "what is no alternative is none" {
    for ([_][]const u8{
        "",                       clear,                "h3",                "h3=",
        "h3=:443",                "h3=\"\"",            "h3=\"443\"",        "h3=\":\"",
        "h3=\":0\"",              "h3=\":+1\"",         "h3=\":65536\"",     "h3=\":443",
        "=\":443\"",              "h 3=\":443\"",       "h3=\"a b:443\"",    "h3=\"a/b:443\"",
        "h3=\"::1:443\"",         "h3=\"[::1:443\"",    "h3=\"[]:443\"",     "h3=\"[a.example]:443\"",
        "h3=\"u@a.example:443\"", "h3=\"\\a:443\"",     "h3=\":443\" ma=1",  "h3=\":443\";=1",
        "h3=\":443\";ma",         "h3=\":443\";ma=",    "h3=\":443\";ma=-1", "h3=\":443\";ma=1.5",
        "h3=\":443\"; a b=1",     "h3=\":443\";ma=\"1",
    }) |element| {
        errdefer std.debug.print("element: {s}\n", .{element});
        try expect.equal(true, Alternative.parse(element) == null);
    }
}

test "a list's alternatives are each read by themselves" {
    const headers: fields.Headers = .init(&.{
        .{ .name = "Alt-Svc", .value = "h3-29=\":443\", broken, h3=\"a.example:1\"; x=\"a,b\"" },
        .{ .name = "Server", .value = "h3=\":9\"" },
        .{ .name = "alt-svc", .value = "h2=\":2\"" },
    });
    var elements = headers.values("alt-svc");
    var ports: [4]u16 = undefined;
    var count: usize = 0;
    while (elements.next()) |element| if (Alternative.parse(element)) |a| {
        ports[count] = a.port;
        count += 1;
    };
    try expect.equalSlices(u16, &.{ 443, 1, 2 }, ports[0..count]);
}
