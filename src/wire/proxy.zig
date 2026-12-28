//! The PROXY protocol, versions 1 and 2, read: what a load balancer sends
//! before a connection's own bytes to say whose they are
//! (haproxy.org/download/3.0/doc/proxy-protocol.txt).

const std = @import("std");
const Io = std.Io;

/// What came before a connection's own bytes.
pub const Header = struct {
    /// Its length. Of a version 2 header more may still be to come: what
    /// follows the addresses, which nothing here reads.
    len: u32,
    /// Who opened the connection to the balancer. Null when it does not say,
    /// as for a check of its own (`LOCAL`) or a Unix socket: the connection
    /// is then its own.
    source: ?Io.net.IpAddress,
};

/// The most bytes `parse` needs to answer: version 1's longest line.
pub const max_needed = 107;

const signature = "\r\n\r\n\x00\r\nQUIT\n";

/// The header `bytes` begin with; null when they may be the start of one and
/// more must come. Anything else is no header.
pub fn parse(bytes: []const u8) error{InvalidProxyHeader}!?Header {
    const n = @min(bytes.len, signature.len);
    if (std.mem.eql(u8, bytes[0..n], signature[0..n])) return if (n < signature.len) null else parseBinary(bytes);
    return parseLine(bytes);
}

/// Version 1: `PROXY TCP4 192.0.2.1 198.51.100.1 56324 443`, and its CR LF.
fn parseLine(bytes: []const u8) error{InvalidProxyHeader}!?Header {
    const start = "PROXY ";
    const n = @min(bytes.len, start.len);
    if (!std.mem.eql(u8, bytes[0..n], start[0..n])) return error.InvalidProxyHeader;
    const seen = bytes[0..@min(bytes.len, max_needed)];
    const lf = std.mem.findScalar(u8, seen, '\n') orelse return if (seen.len == max_needed) error.InvalidProxyHeader else null;
    if (bytes[lf - 1] != '\r') return error.InvalidProxyHeader;
    const len: u32 = @intCast(lf + 1);
    var words = std.mem.splitScalar(u8, bytes[start.len .. lf - 1], ' ');
    const family = words.first();
    // Whatever follows `UNKNOWN` says nothing.
    if (std.mem.eql(u8, family, "UNKNOWN")) return .{ .len = len, .source = null };
    const v6 = std.mem.eql(u8, family, "TCP6");
    if (!v6 and !std.mem.eql(u8, family, "TCP4")) return error.InvalidProxyHeader;
    const from = words.next() orelse return error.InvalidProxyHeader;
    const to = words.next() orelse return error.InvalidProxyHeader;
    const from_port = try port(words.next() orelse return error.InvalidProxyHeader);
    _ = try port(words.next() orelse return error.InvalidProxyHeader);
    if (words.next() != null) return error.InvalidProxyHeader;
    _ = try address(to, v6, 0);
    return .{ .len = len, .source = try address(from, v6, from_port) };
}

fn address(text: []const u8, v6: bool, at: u16) error{InvalidProxyHeader}!Io.net.IpAddress {
    const parsed = if (v6) Io.net.IpAddress.parseIp6(text, at) else Io.net.IpAddress.parseIp4(text, at);
    return parsed catch error.InvalidProxyHeader;
}

fn port(text: []const u8) error{InvalidProxyHeader}!u16 {
    if (text.len == 0 or (text.len > 1 and text[0] == '0')) return error.InvalidProxyHeader;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidProxyHeader;
    return std.fmt.parseUnsigned(u16, text, 10) catch error.InvalidProxyHeader;
}

/// Version 2: the signature, a version and a command, a family, a length,
/// and that many bytes, the addresses first.
fn parseBinary(bytes: []const u8) error{InvalidProxyHeader}!?Header {
    const fixed = 16;
    if (bytes.len > signature.len and bytes[signature.len] >> 4 != 2) return error.InvalidProxyHeader;
    if (bytes.len < fixed) return null;
    const rest: u32 = std.mem.readInt(u16, bytes[14..16], .big);
    const len = fixed + rest;
    switch (bytes[12] & 0xf) {
        0 => return .{ .len = len, .source = null },
        1 => {},
        else => return error.InvalidProxyHeader,
    }
    // The family is the high half; how it is carried, the low, is no matter.
    const addresses: u32 = switch (bytes[13] >> 4) {
        1 => 12,
        2 => 36,
        0, 3 => return .{ .len = len, .source = null },
        else => return error.InvalidProxyHeader,
    };
    if (rest < addresses) return error.InvalidProxyHeader;
    if (bytes.len < fixed + addresses) return null;
    const a = bytes[fixed..][0..addresses];
    return .{ .len = len, .source = if (addresses == 12)
        .{ .ip4 = .{ .bytes = a[0..4].*, .port = std.mem.readInt(u16, a[8..10], .big) } }
    else
        .{ .ip6 = .{ .bytes = a[0..16].*, .port = std.mem.readInt(u16, a[32..34], .big) } } };
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const repeat = @import("shakedown").corpus.repeat;

fn expectSource(want: ?[]const u8, got: Header) !void {
    var buf: [64]u8 = undefined;
    const said = if (got.source) |s| try std.mem.print(&buf, "{f}", .{s}) else null;
    if (want) |w| try testing.expectEqualStrings(w, said.?) else try testing.expect(said == null);
}

const v2_tcp4 = signature ++ "\x21\x11\x00\x0c" ++ "\xc0\x00\x02\x01" ++ "\xc6\x33\x64\x01" ++ "\xdc\x04" ++ "\x01\xbb";
const v2_tcp6 = signature ++ "\x21\x21\x00\x24" ++ "\x20\x01\x0d\xb8" ++ repeat("\x00", 11) ++ "\x01" ++ "\x20\x01\x0d\xb8" ++ repeat("\x00", 11) ++ "\x02" ++ "\xdc\x04" ++ "\x01\xbb";

test "a header of either version says who asked, and every part of one waits for the rest" {
    for ([_]struct { []const u8, ?[]const u8 }{
        .{ "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n", "192.0.2.1:56324" },
        .{ "PROXY TCP6 2001:db8::1 2001:db8::2 56324 443\r\n", "[2001:db8::1]:56324" },
        .{ "PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535\r\n", "255.255.255.255:65535" },
        .{ "PROXY UNKNOWN\r\n", null },
        .{ "PROXY UNKNOWN ffff::1 ffff::2 65535 65535\r\n", null },
        .{ v2_tcp4, "192.0.2.1:56324" },
        .{ v2_tcp6, "[2001:db8::1]:56324" },
        .{ signature ++ "\x20\x00\x00\x00", null },
        .{ signature ++ "\x21\x00\x00\x00", null },
    }) |case| {
        errdefer std.debug.print("header: {f}\n", .{std.zig.fmtString(case[0])});
        for (0..case[0].len) |n| try testing.expect(try parse(case[0][0..n]) == null);
        const got = (try parse(case[0])).?;
        try expect.equal(@as(u32, @intCast(case[0].len)), got.len);
        try expectSource(case[1], got);
        // The connection's own bytes after it change nothing.
        var more: [256]u8 = undefined;
        const after = (try parse(try std.mem.print(&more, "{s}GET / HTTP/1.1\r\n", .{case[0]}))).?;
        try expect.equal(got.len, after.len);
    }
}

test "what follows a version 2 header's addresses is counted and not waited for" {
    const got = (try parse(signature ++ "\x21\x11\x01\x00" ++ "\xc0\x00\x02\x01" ++ "\xc6\x33\x64\x01" ++ "\xdc\x04" ++ "\x01\xbb")).?;
    try expect.equal(@as(u32, 16 + 256), got.len);
    try expectSource("192.0.2.1:56324", got);
    try expect.equal(@as(u32, 16 + 216), (try parse(signature ++ "\x21\x31\x00\xd8")).?.len);
}

test "what is no header is refused as soon as it shows" {
    for ([_][]const u8{
        "G",                                                "PROXX",
        "\r\n\r\nG",                                        "\x16\x03\x01",
        "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\n",    "PROXY TCP4 192.0.2.1 198.51.100.1 56324\r\n",
        "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443 \r\n", "PROXY TCP4  192.0.2.1 198.51.100.1 56324 443\r\n",
        "PROXY TCP4 192.0.2.1 198.51.100.1 056 443\r\n",    "PROXY TCP4 192.0.2.1 198.51.100.1 65536 443\r\n",
        "PROXY TCP4 2001:db8::1 2001:db8::2 1 2\r\n",       "PROXY TCP6 192.0.2.1 198.51.100.1 1 2\r\n",
        "PROXY TCP4 192.0.2.1 a.example 1 2\r\n",           "PROXY UDP4 192.0.2.1 198.51.100.1 1 2\r\n",
        "PROXY \r\n",                                       "PROXY UNKNOWN " ++ repeat("x", 93),
        signature ++ "\x11",                                signature ++ "\x22\x11\x00\x0c",
        signature ++ "\x21\x41\x00\x0c",                    signature ++ "\x21\x11\x00\x0b",
        signature ++ "\x21\x21\x00\x23",
    }) |text| {
        errdefer std.debug.print("text: {f}\n", .{std.zig.fmtString(text)});
        try expect.failure(error.InvalidProxyHeader, parse(text));
    }
}
