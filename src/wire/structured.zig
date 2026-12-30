//! Structured fields (RFC 9651), as much as `Priority` and `Capsule-Protocol`
//! need: a dictionary's members and a single item, checked whole by the
//! RFC's grammar, with the values of integers and booleans. A value of
//! another type is checked and only said to be `other`; a parameter is
//! checked and left out.

const std = @import("std");
const fields = @import("fields.zig");

/// The field is not what RFC 9651 allows, and counts as absent (§4.2).
pub const Error = error{Malformed};

/// A value, as far as the fields read here need it.
pub const Value = union(enum) {
    integer: i64,
    boolean: bool,
    other,
};

/// A dictionary's member. A key given twice has the last one's value: the
/// caller lets a later member replace an earlier.
pub const Member = struct { key: []const u8, value: Value };

/// The single item that `text` is.
pub fn item(text: []const u8) Error!Value {
    var c: Cursor = .{ .text = text };
    c.skip(" ");
    const value = try c.itemOrList(false);
    c.skip(" ");
    if (c.at != text.len) return error.Malformed;
    return value;
}

/// The members of a dictionary, one line of it.
pub const Dictionary = struct {
    /// Private: what is left to read.
    cursor: Cursor,
    started: bool = false,

    /// The members of `text`, which may be none.
    pub fn init(text: []const u8) Dictionary {
        return .{ .cursor = .{ .text = text } };
    }

    /// The next member, null after the last. The dictionary is good only
    /// once null is reached: a fault after a member makes that one void too.
    pub fn next(d: *Dictionary) Error!?Member {
        const c = &d.cursor;
        c.skip(if (d.started) " \t" else " ");
        const over = c.peek() == null;
        if (d.started) {
            if (over) return null;
            if (!c.take(',')) return error.Malformed;
            c.skip(" \t");
            if (c.peek() == null) return error.Malformed;
        } else if (over) return null;
        d.started = true;
        const key = try c.key();
        if (c.take('=')) return .{ .key = key, .value = try c.itemOrList(true) };
        try c.parameters();
        return .{ .key = key, .value = .{ .boolean = true } };
    }
};

/// A place in the text.
const Cursor = struct {
    text: []const u8,
    at: usize = 0,

    fn peek(c: *const Cursor) ?u8 {
        return if (c.at < c.text.len) c.text[c.at] else null;
    }

    fn byte(c: *Cursor) Error!u8 {
        const b = c.peek() orelse return error.Malformed;
        c.at += 1;
        return b;
    }

    fn take(c: *Cursor, want: u8) bool {
        if (c.peek() != want) return false;
        c.at += 1;
        return true;
    }

    fn skip(c: *Cursor, set: []const u8) void {
        while (c.peek()) |b| : (c.at += 1) if (std.mem.findScalar(u8, set, b) == null) return;
    }

    /// §4.2.3.3.
    fn key(c: *Cursor) Error![]const u8 {
        const start = c.at;
        const first = try c.byte();
        if (!std.ascii.isLower(first) and first != '*') return error.Malformed;
        while (c.peek()) |b| : (c.at += 1) {
            if (!std.ascii.isLower(b) and !std.ascii.isDigit(b) and std.mem.findScalar(u8, "_-.*", b) == null) break;
        }
        return c.text[start..c.at];
    }

    /// An item and its parameters (§4.2.3), or, where `lists` says one may
    /// stand here, an inner list (§4.2.1.2).
    fn itemOrList(c: *Cursor, lists: bool) Error!Value {
        const value: Value = if (lists and c.take('(')) try c.innerList() else try c.bare();
        try c.parameters();
        return value;
    }

    fn innerList(c: *Cursor) Error!Value {
        while (true) {
            c.skip(" ");
            if (c.take(')')) return .other;
            _ = try c.bare();
            try c.parameters();
            const after = c.peek() orelse return error.Malformed;
            if (after != ' ' and after != ')') return error.Malformed;
        }
    }

    /// §4.2.3.2.
    fn parameters(c: *Cursor) Error!void {
        while (c.take(';')) {
            c.skip(" ");
            _ = try c.key();
            if (c.take('=')) _ = try c.bare();
        }
    }

    /// §4.2.3.1.
    fn bare(c: *Cursor) Error!Value {
        switch (try c.byte()) {
            '-', '0'...'9' => {
                c.at -= 1;
                return c.number();
            },
            '"' => try c.string(),
            '*', 'A'...'Z', 'a'...'z' => while (c.peek()) |b| : (c.at += 1) {
                if (!fields.isTokenChar(b) and b != ':' and b != '/') break;
            },
            ':' => while (true) {
                const b = try c.byte();
                if (b == ':') break;
                if (!std.ascii.isAlphanumeric(b) and std.mem.findScalar(u8, "+/=", b) == null) return error.Malformed;
            },
            '?' => return .{ .boolean = switch (try c.byte()) {
                '0' => false,
                '1' => true,
                else => return error.Malformed,
            } },
            '@' => if (try c.number() == .other) return error.Malformed,
            '%' => try c.display(),
            else => return error.Malformed,
        }
        return .other;
    }

    /// An integer, or a decimal, which is `other` (§4.2.4).
    fn number(c: *Cursor) Error!Value {
        const negative = c.take('-');
        const whole = c.digits();
        if (whole.len == 0) return error.Malformed;
        if (c.take('.')) {
            const fraction = c.digits();
            if (whole.len > 12 or fraction.len == 0 or fraction.len > 3) return error.Malformed;
            return .other;
        }
        if (whole.len > 15) return error.Malformed;
        var value: i64 = 0;
        for (whole) |digit| value = value * 10 + (digit - '0');
        return .{ .integer = if (negative) -value else value };
    }

    fn digits(c: *Cursor) []const u8 {
        const start = c.at;
        while (c.peek()) |b| : (c.at += 1) if (!std.ascii.isDigit(b)) break;
        return c.text[start..c.at];
    }

    /// The rest of a string, past its opening quote (§4.2.5).
    fn string(c: *Cursor) Error!void {
        while (true) switch (try c.byte()) {
            '"' => return,
            '\\' => {
                const escaped = try c.byte();
                if (escaped != '"' and escaped != '\\') return error.Malformed;
            },
            0x00...0x1f, 0x7f...0xff => return error.Malformed,
            else => {},
        };
    }

    /// The rest of a display string, past its percent sign (§4.2.10). That
    /// its bytes are UTF-8 is not checked.
    fn display(c: *Cursor) Error!void {
        if (try c.byte() != '"') return error.Malformed;
        while (true) switch (try c.byte()) {
            '"' => return,
            '%' => for (0..2) |_| switch (try c.byte()) {
                '0'...'9', 'a'...'f' => {},
                else => return error.Malformed,
            },
            0x00...0x1f, 0x7f...0xff => return error.Malformed,
            else => {},
        };
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a dictionary's members are read, with those of every type passed over whole" {
    var d: Dictionary = .init("u=2, i , a=1.5;q=\"x,\\\"y\", b=(1 tok;p \"s\");z,\tc=:aGk=:, d=?0, e=@1659578233, f=%\"%c3%bc\", g=-7, h=*a/b:c");
    const want = [_]Member{
        .{ .key = "u", .value = .{ .integer = 2 } },
        .{ .key = "i", .value = .{ .boolean = true } },
        .{ .key = "a", .value = .other },
        .{ .key = "b", .value = .other },
        .{ .key = "c", .value = .other },
        .{ .key = "d", .value = .{ .boolean = false } },
        .{ .key = "e", .value = .other },
        .{ .key = "f", .value = .other },
        .{ .key = "g", .value = .{ .integer = -7 } },
        .{ .key = "h", .value = .other },
    };
    for (want) |member| {
        const got = (try d.next()).?;
        try testing.expectEqualStrings(member.key, got.key);
        try expect.equal(member.value, got.value);
    }
    try testing.expect(try d.next() == null);
    var empty: Dictionary = .init("  ");
    try testing.expect(try empty.next() == null);
}

test "what RFC 9651 does not allow in a dictionary is refused" {
    const refused = [_][]const u8{
        "u=2,",  "u=2 i",     ",u=2",       "U=2",        "u=",      "u=1.",   "u=1.2345",          "u=1234567890123456",
        "u=\"a", "u=\"\\a\"", "u=:a",       "u=:-:",      "u=?2",    "u=(1",   "u=(1,2)",           "u=(1\"a\")",
        "u=1;",  "u=1;A",     "u=@1.5",     "u=%\"%C3\"", "u=%a",    "u=\x01", "u=-",               "\tu=1",
        "u = 1", "u=1;q=(1)", "u=\"\x7f\"", "u=\x80",     "u=1, ,i", "=1",     "u=1234567890123.1", "u=%\"a",
    };
    for (refused) |text| {
        var d: Dictionary = .init(text);
        const err: Error!void = while (d.next()) |member| {
            if (member == null) break;
        } else |err| err;
        try expect.failure(error.Malformed, err);
    }
}

test "an item is one value with its parameters" {
    try expect.equal(Value{ .boolean = true }, try item("?1"));
    try expect.equal(Value{ .boolean = true }, try item(" ?1;a=b;c "));
    try expect.equal(Value{ .integer = 999_999_999_999_999 }, try item("999999999999999"));
    try expect.equal(Value.other, try item("token"));
    for ([_][]const u8{ "", "?1, ?1", "?1 a", "(1)", "?", "?true" }) |text| try expect.failure(error.Malformed, item(text));
}

test "fuzz: any text is read to its end or refused" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ "u=2, i", "a=(1 tok;p \"s\");z, b=%\"%c3%bc\"", "c=:aGk=:, d=?0;x=1.5" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [96]u8 = undefined;
            const text = inputs.draw(case, &buf, &seeds, 24);
            var d: Dictionary = .init(text);
            // Each member takes a byte at least, so there are no more than bytes.
            for (0..text.len + 1) |_| {
                const member = (d.next() catch return) orelse return expect.equal(text.len, d.cursor.at);
                try testing.expect(member.key.len != 0);
            }
            return error.TestUnexpectedResult;
        }
    }.one, .{});
}
