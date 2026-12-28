//! `Strict-Transport-Security` (RFC 6797): a host's wish to be reached over
//! TLS alone.

const std = @import("std");
const fields = @import("fields.zig");

/// What a host asks for.
pub const Policy = struct {
    /// For how many seconds from now; zero forgets what was asked before.
    max_age: u64,
    /// Whether it speaks for every host under it too.
    subdomains: bool = false,
};

/// The policy `value` states; null for one that states none, as §6.1 has it:
/// a `max-age` missing, a directive given twice, or what is no directive. One
/// of another name is passed over.
pub fn parse(value: []const u8) ?Policy {
    var max_age: ?u64 = null;
    var subdomains = false;
    var rest = value;
    while (true) {
        const end = directiveEnd(rest) orelse return null;
        const text = std.mem.trim(u8, rest[0..end], " \t");
        if (text.len != 0) {
            const equals = std.mem.findScalar(u8, text, '=');
            const name = std.mem.trimEnd(u8, text[0 .. equals orelse text.len], " \t");
            if (!fields.isToken(name)) return null;
            const given: ?[]const u8 = if (equals) |at| unquoted(std.mem.trimStart(u8, text[at + 1 ..], " \t")) orelse return null else null;
            if (std.ascii.eqlIgnoreCase(name, "max-age")) {
                if (max_age != null) return null;
                max_age = seconds(given orelse return null) orelse return null;
            } else if (std.ascii.eqlIgnoreCase(name, "includeSubDomains")) {
                if (subdomains or given != null) return null;
                subdomains = true;
            }
        }
        if (end == rest.len) break;
        rest = rest[end + 1 ..];
    }
    return .{ .max_age = max_age orelse return null, .subdomains = subdomains };
}

/// Where the first directive of `text` ends, a `;` in quotes being its own;
/// null for a quote that is not closed.
fn directiveEnd(text: []const u8) ?usize {
    var quoted = false;
    var i: usize = 0;
    while (i < text.len) : (i += 1) switch (text[i]) {
        '"' => quoted = !quoted,
        '\\' => if (quoted) {
            i += 1;
        },
        ';' => if (!quoted) return i,
        else => {},
    };
    return if (quoted) null else text.len;
}

/// A token, or what is between a string's quotes, as it stands there.
fn unquoted(text: []const u8) ?[]const u8 {
    if (fields.isToken(text)) return text;
    if (text.len < 2 or text[0] != '"' or text[text.len - 1] != '"') return null;
    return text[1 .. text.len - 1];
}

/// A number of seconds; one past what a `u64` holds is the most it holds.
fn seconds(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    var n: u64 = 0;
    for (text) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n *| 10 +| (c - '0');
    }
    return n;
}

const expect = @import("shakedown").expect;

test "a policy is read as RFC 6797 states it" {
    for ([_]struct { []const u8, ?Policy }{
        .{ "max-age=31536000", .{ .max_age = 31536000 } },
        .{ "max-age=15768000 ; includeSubDomains", .{ .max_age = 15768000, .subdomains = true } },
        .{ "max-age=\"31536000\"", .{ .max_age = 31536000 } },
        .{ "max-age=0", .{ .max_age = 0 } },
        .{ "max-age=0; includeSubDomains", .{ .max_age = 0, .subdomains = true } },
        .{ ";; INCLUDESUBDOMAINS;MAX-AGE = 5;preload; x=\"a;b\\\"\";", .{ .max_age = 5, .subdomains = true } },
        .{ "max-age=99999999999999999999999", .{ .max_age = std.math.maxInt(u64) } },
        .{ "", null },
        .{ "includeSubDomains", null },
        .{ "max-age", null },
        .{ "max-age=", null },
        .{ "max-age=\"\"", null },
        .{ "max-age=-1", null },
        .{ "max-age=+1", null },
        .{ "max-age=1.5", null },
        .{ "max-age=1; max-age=1", null },
        .{ "max-age=1; includeSubDomains; includeSubDomains", null },
        .{ "max-age=1; includeSubDomains=1", null },
        .{ "max-age=1; a b", null },
        .{ "max-age=1; x=\"a", null },
        .{ "max-age=1, max-age=2", null },
    }) |case| {
        errdefer std.debug.print("value: {s}\n", .{case[0]});
        try expect.equal(case[1], parse(case[0]));
    }
}
