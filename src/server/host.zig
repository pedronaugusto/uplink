//! The host a request names, held to one rule over HTTP/1.1 and HTTP/2:
//! what a `Host` field or an `:authority` may say, and that the two agree.

const std = @import("std");
const wire = @import("uplink.wire");
const Field = wire.fields.Field;

/// Whether `value` is a `Host` as an http or https URI's authority has
/// it: a host, never empty (RFC 9110 §4.2.1), an IP literal or a name of
/// the characters a URI's host takes, and a port of digits. A comma, which
/// a second host could hide behind, is refused too.
pub fn valid(value: []const u8) bool {
    return split(value) != null;
}

/// The host an HTTP/2 request names (RFC 9113 §8.3.1): its `:authority`,
/// else its one `host` field; empty when it has neither. Null when what it
/// gives is no host, or when the two name different ones.
pub fn ofStream(authority: ?[]const u8, scheme: ?[]const u8, fields: []const Field) ?[]const u8 {
    var named = authority;
    if (authority) |a| if (!valid(a)) return null;
    for (fields) |f| {
        if (!std.ascii.eqlIgnoreCase(f.name, "host")) continue;
        if (!valid(f.value)) return null;
        if (authority) |a| {
            if (!same(a, f.value, scheme)) return null;
        } else if (named != null) return null else named = f.value;
    }
    return named orelse "";
}

/// Whether a request of `scheme` has a host, as an `http` or an `https` URI does:
/// over HTTP/3 one that names none is malformed (RFC 9114 §4.3.1).
pub fn isNeeded(scheme: ?[]const u8) bool {
    const named = scheme orelse return false;
    return std.ascii.eqlIgnoreCase(named, "https") or std.ascii.eqlIgnoreCase(named, "http");
}

/// Whether two valid hosts are one: names compare without their case, and
/// a port left out or empty is the scheme's own.
pub fn same(a: []const u8, b: []const u8, scheme: ?[]const u8) bool {
    const own = if (std.ascii.eqlIgnoreCase(scheme orelse "", "https")) "443" else "80";
    const host_a, const port_a = split(a) orelse return false;
    const host_b, const port_b = split(b) orelse return false;
    return std.ascii.eqlIgnoreCase(host_a, host_b) and
        std.mem.eql(u8, if (port_a.len != 0) port_a else own, if (port_b.len != 0) port_b else own);
}

/// A valid host's name, an IPv6 literal in its brackets, and its port,
/// empty when there is none; null for a value that is no host.
fn split(value: []const u8) ?struct { []const u8, []const u8 } {
    var end: usize = 0;
    if (value.len != 0 and value[0] == '[') {
        const close = std.mem.findScalar(u8, value, ']') orelse return null;
        if (close == 1) return null;
        for (value[1..close]) |ch| if (!(std.ascii.isHex(ch) or ch == ':' or ch == '.')) return null;
        end = close + 1;
        if (end != value.len and value[end] != ':') return null;
    } else {
        end = std.mem.findScalar(u8, value, ':') orelse value.len;
        if (end == 0) return null;
        for (value[0..end]) |ch| if (!(std.ascii.isAlphanumeric(ch) or std.mem.findScalar(u8, "-._~%!$&'()*+;=", ch) != null)) return null;
    }
    const port = if (end == value.len) "" else value[end + 1 ..];
    for (port) |ch| if (!std.ascii.isDigit(ch)) return null;
    return .{ value[0..end], port };
}

const testing = std.testing;

test "a host is a name or an IP literal, and a port of digits" {
    for ([_][]const u8{ "a", "example.com", "example.com:80", "example.com:", "[::1]", "[::1]:8080", "127.0.0.1:1" }) |value| try testing.expect(valid(value));
    for ([_][]const u8{ "", ":80", "[]", "[::1", "[::1]80", "[g]", "a,b", "a b", "a/b", "user@a", "a:8x", "a:1:2", "a\r\nb" }) |value| try testing.expect(!valid(value));
}

test "an HTTP/2 request names one host, by its authority or its host field" {
    const field: Field = .{ .name = "host", .value = "example.com" };
    try testing.expectEqualStrings("example.com", ofStream(null, "http", &.{field}).?);
    try testing.expectEqualStrings("EXAMPLE.com:80", ofStream("EXAMPLE.com:80", "http", &.{field}).?);
    try testing.expectEqualStrings("a", ofStream("a", "http", &.{}).?);
    try testing.expectEqualStrings("", ofStream(null, "http", &.{}).?);
    try testing.expect(ofStream("example.com:80", "https", &.{field}) == null);
    try testing.expect(ofStream("other.example", "http", &.{field}) == null);
    try testing.expect(ofStream(null, "http", &.{ field, field }) == null);
    try testing.expect(ofStream("example.com", "http", &.{.{ .name = "host", .value = "" }}) == null);
    try testing.expect(ofStream("", "http", &.{}) == null);
    try testing.expect(ofStream("a/b", "http", &.{}) == null);
}
