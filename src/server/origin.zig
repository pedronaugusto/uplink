//! The origin a browser says a request comes from: what an `Origin` field
//! holds (RFC 6454 §6.1, the Fetch standard's serialized origin), and
//! whether it is the host the request was sent to.

const std = @import("std");
const host = @import("host.zig");

/// Whether `text` is an origin as a browser writes it: a scheme, `://`, and a
/// host with a port where that is not the scheme's own, in lower case, and
/// nothing after. An origin written any other way (a `/` at its end, `:443`
/// after https) is equal to none a browser sends. `null` is what a browser
/// says for a page that has none, whoever made it, and is no origin.
pub fn valid(text: []const u8) bool {
    const scheme, const authority = split(text) orelse return false;
    for (text) |c| if (std.ascii.isUpper(c)) return false;
    for (scheme, 0..) |c, i| switch (c) {
        'a'...'z' => {},
        '0'...'9', '+', '-', '.' => if (i == 0) return false,
        else => return false,
    };
    if (!host.valid(authority) or authority[authority.len - 1] == ':') return false;
    const own: []const u8 = if (std.mem.eql(u8, scheme, "https")) ":443" else if (std.mem.eql(u8, scheme, "http")) ":80" else return true;
    return !std.mem.endsWith(u8, authority, own);
}

/// Whether the origin `text` is at `named`, the host a request was sent to, by
/// its name and port. The scheme is not compared: a server behind a proxy that
/// ends TLS does not know its own.
pub fn isAt(text: []const u8, named: []const u8) bool {
    const scheme, const authority = split(text) orelse return false;
    return host.same(authority, named, scheme);
}

fn split(text: []const u8) ?struct { []const u8, []const u8 } {
    const at = std.mem.find(u8, text, "://") orelse return null;
    return if (at == 0) null else .{ text[0..at], text[at + 3 ..] };
}

const testing = std.testing;

test "an origin is one a browser writes, and no URL or null" {
    for ([_][]const u8{
        "https://example.com",    "http://localhost:3000", "https://example.com:8443",     "http://[::1]:3000",
        "http://example.com:443", "app://localhost",       "chrome-extension://abcdefghi", "https://xn--caf-dma.example",
    }) |origin| {
        errdefer std.debug.print("{s}\n", .{origin});
        try testing.expect(valid(origin));
    }
    for ([_][]const u8{
        "",                      "null",                "*",                   "example.com",           "https://",              "://a",                 "https://example.com/",   "https://example.com:443",
        "http://example.com:80", "https://Example.com", "HTTPS://example.com", "https://a@example.com", "https://example.com?q", "https://exa mple.com", "https://*.example.com/", "https://example.com:",
        "1a://b",
    }) |none| {
        errdefer std.debug.print("{s}\n", .{none});
        try testing.expect(!valid(none));
    }
}

test "an origin is at the host a request names by name and port, whatever the scheme says of TLS" {
    for ([_][2][]const u8{
        .{ "https://example.com", "example.com" },   .{ "https://example.com", "EXAMPLE.com:443" },
        .{ "http://example.com", "example.com:80" }, .{ "https://example.com:8443", "example.com:8443" },
        .{ "http://[::1]:3000", "[::1]:3000" },
    }) |pair| try testing.expect(isAt(pair[0], pair[1]));
    for ([_][2][]const u8{
        .{ "https://example.com", "www.example.com" }, .{ "https://example.com:8443", "example.com" },
        .{ "https://example.com", "example.com:80" },  .{ "null", "null" },
        .{ "", "" },                                   .{ "https://example.com/x", "example.com" },
        .{ "https://", "" },
    }) |pair| try testing.expect(!isAt(pair[0], pair[1]));
}
