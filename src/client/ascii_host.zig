//! A URL's host as DNS has it: in IDNA's ASCII form (UTS #46 ToASCII with the
//! URL Standard's options, xenoglyph's `idna`). Nearly every host is that
//! already, which one look at its bytes tells.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const url = @import("uplink.wire").url;
const idna = @import("xenoglyph").idna;

/// The longest ASCII form taken.
pub const max_len = 256;

/// Test builds only: the hosts IDNA was asked about on this thread.
pub const testing_only = if (builtin.is_test) struct {
    pub threadlocal var asked: usize = 0;
} else struct {};

/// `host`'s ASCII form: `host` itself where it is that already, else written to
/// `buffer`. One IDNA refuses is an invalid URL.
pub fn of(host: []const u8, buffer: *[max_len]u8) error{InvalidUrl}![]const u8 {
    if (plain(host)) return host;
    if (builtin.is_test) testing_only.asked += 1;
    var w: Io.Writer = .fixed(buffer);
    const failures = idna.toAscii(&w, host, .url) catch return error.InvalidUrl;
    if (failures.any()) return error.InvalidUrl;
    // The URL Standard's host parser: no forbidden domain code point in what
    // domain-to-ASCII gave, which its URL mode leaves to it.
    for (w.buffered()) |byte| if (url.forbiddenDomainCodePoint(byte)) return error.InvalidUrl;
    return w.buffered();
}

/// `host` without the dot of DNS's root at its end: `example.com.` and
/// `example.com` are one name. One dot alone is taken off, and what is left
/// may be empty.
pub fn withoutRoot(host: []const u8) []const u8 {
    return std.mem.cutSuffix(u8, host, ".") orelse host;
}

/// Whether `host` is its own ASCII form for all to see: labels of lower-case
/// letters, digits, `-` and `_`, none empty and none in Punycode, whose form
/// has rules of its own. Any other host is IDNA's to judge.
fn plain(host: []const u8) bool {
    if (host.len > max_len) return false;
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or std.mem.startsWith(u8, label, "xn--")) return false;
        for (label) |c| switch (c) {
            'a'...'z', '0'...'9', '-', '_' => {},
            else => return false,
        };
    }
    return true;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "one dot at a name's end is the root's" {
    for ([_][2][]const u8{ .{ "example.com.", "example.com" }, .{ "example.com", "example.com" }, .{ "a..", "a." }, .{ ".", "" }, .{ "", "" } }) |case| {
        errdefer std.debug.print("{s}\n", .{case[0]});
        try testing.expectEqualStrings(case[1], withoutRoot(case[0]));
    }
}

test "a plain host is its own ASCII form, and IDNA is not asked" {
    var buffer: [max_len]u8 = undefined;
    const long: [max_len]u8 = @splat('a');
    for ([_][]const u8{ "localhost", "127.0.0.1", "api.example.com", "a-b_c.x9.test", "-a-.b", "ab--c.test", "1", &long }) |host| {
        errdefer std.debug.print("{s}\n", .{host});
        const before = testing_only.asked;
        try testing.expectEqualStrings(host, try of(host, &buffer));
        try expect.equal(before, testing_only.asked);
        // What IDNA says of it is the same.
        var w: Io.Writer = .fixed(&buffer);
        const failures = try idna.toAscii(&w, host, .url);
        try testing.expect(!failures.any());
        try testing.expectEqualStrings(host, w.buffered());
    }
}

test "any other host is IDNA's to judge" {
    var buffer: [max_len]u8 = undefined;
    const too_long: [max_len + 1]u8 = @splat('a');
    const Case = struct { host: []const u8, form: ?[]const u8 };
    for ([_]Case{
        .{ .host = "EXAMPLE.com", .form = "example.com" },
        .{ .host = "b\u{fc}cher.test", .form = "xn--bcher-kva.test" },
        .{ .host = "xn--bcher-kva.test", .form = "xn--bcher-kva.test" },
        .{ .host = "a b", .form = null },
        .{ .host = "a%b", .form = null },
        .{ .host = &too_long, .form = null },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case.host});
        const before = testing_only.asked;
        if (case.form) |form| try testing.expectEqualStrings(form, try of(case.host, &buffer)) else try testing.expectError(error.InvalidUrl, of(case.host, &buffer));
        try expect.equal(before + 1, testing_only.asked);
    }
}
