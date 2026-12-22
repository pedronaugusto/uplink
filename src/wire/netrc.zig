//! `.netrc`: the logins a user keeps per machine, as ftp, curl and git
//! read them. Tokens are separated by spaces, tabs and line ends; a value
//! may be quoted, with `\"`, `\\`, `\n`, `\r` and `\t` escapes, as curl
//! reads it. `machine <name>` starts an entry, `default` the entry for any
//! machine, which ends the file's search; `login`, `password` and
//! `account` fill the entry; `macdef <name>` skips its macro, to the next
//! blank line, whether lines end in LF or CRLF. A `#` where a keyword may
//! stand starts a comment, to the line's end; in a value it is the value's.
//!
//! Nothing here reads a file: the caller hands over the text, and the
//! result's slices point into it, or into the buffer a quoted value is
//! unescaped into.

const std = @import("std");

/// The login for one machine.
pub const Entry = struct {
    login: ?[]const u8 = null,
    password: ?[]const u8 = null,
    account: ?[]const u8 = null,
};

/// Why a `.netrc` cannot be read.
pub const Error = error{
    /// A keyword without its value, or a quoted value without its end.
    InvalidNetrc,
    /// The quoted values of the host's entry longer, together, than the
    /// buffer given for them, or a quoted machine longer than it.
    ValueTooLong,
};

/// The entry for `host`, compared without case, or the `default` entry
/// when no machine before it names the host; null when neither is there.
/// The entry's quoted values are unescaped into `buffer`; those of other
/// entries take no room in it.
pub fn find(text: []const u8, host: []const u8, buffer: []u8) Error!?Entry {
    var t: Tokens = .{ .text = text, .buffer = buffer };
    // The host's entry, once its `machine` or `default` was read.
    var current: ?Entry = null;
    while (true) {
        while (t.comment()) {}
        // Only the entry's values stay in the buffer: a keyword and a
        // machine's name are done with once they are compared.
        const kept = t.used;
        const word = (try t.next()) orelse return current;
        t.used = kept;
        // A word that is not one of the format's is passed over, as curl
        // and ftp pass it.
        switch (std.meta.stringToEnum(Keyword, word) orelse continue) {
            .machine => {
                if (current != null) return current;
                const name = (try t.next()) orelse return error.InvalidNetrc;
                t.used = kept;
                if (std.ascii.eqlIgnoreCase(name, host)) current = .{};
            },
            .default => {
                if (current != null) return current;
                current = .{};
            },
            inline .login, .password, .account => |field| if (current) |*e| {
                @field(e, @tagName(field)) = (try t.next()) orelse return error.InvalidNetrc;
            } else try t.skip(),
            .macdef => {
                try t.skip();
                t.skipMacro();
            },
        }
    }
}

const Keyword = enum { machine, default, login, password, account, macdef };

const Tokens = struct {
    text: []const u8,
    at: usize = 0,
    buffer: []u8,
    used: usize = 0,

    /// Pass over the comment that comes next, if one does.
    fn comment(t: *Tokens) bool {
        t.space();
        if (t.at == t.text.len or t.text[t.at] != '#') return false;
        t.at = std.mem.findScalarPos(u8, t.text, t.at, '\n') orelse t.text.len;
        return true;
    }

    fn space(t: *Tokens) void {
        while (t.at < t.text.len and isSpace(t.text[t.at])) t.at += 1;
    }

    /// The next token, a quoted one unescaped into the buffer after what it
    /// holds; null at the text's end.
    fn next(t: *Tokens) Error!?[]const u8 {
        return t.token(true);
    }

    /// Pass over the value that comes next, whatever its length.
    fn skip(t: *Tokens) Error!void {
        _ = (try t.token(false)) orelse return error.InvalidNetrc;
    }

    /// The next token; a quoted one goes into the buffer when it is to be
    /// kept, and is empty otherwise.
    fn token(t: *Tokens, keep: bool) Error!?[]const u8 {
        t.space();
        if (t.at == t.text.len) return null;
        if (t.text[t.at] != '"') {
            const start = t.at;
            while (t.at < t.text.len and !isSpace(t.text[t.at])) t.at += 1;
            return t.text[start..t.at];
        }
        t.at += 1;
        const start = t.used;
        while (true) {
            if (t.at == t.text.len) return error.InvalidNetrc;
            var c = t.text[t.at];
            t.at += 1;
            if (c == '"') break;
            if (c == '\\') {
                if (t.at == t.text.len) return error.InvalidNetrc;
                c = switch (t.text[t.at]) {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    else => |e| e,
                };
                t.at += 1;
            }
            if (!keep) continue;
            if (t.used == t.buffer.len) return error.ValueTooLong;
            t.buffer[t.used] = c;
            t.used += 1;
        }
        return t.buffer[start..t.used];
    }

    /// Past a macro's body: to the first blank line after its own line.
    fn skipMacro(t: *Tokens) void {
        while (std.mem.findScalarPos(u8, t.text, t.at, '\n')) |line_end| {
            t.at = line_end + 1;
            const rest = t.text[t.at..];
            if (std.mem.startsWith(u8, rest, "\n") or std.mem.startsWith(u8, rest, "\r\n")) return;
        }
        t.at = t.text.len;
    }

    fn isSpace(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\n' or c == '\r';
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "the entry for a machine, the default after none, and quoted values" {
    const text =
        \\machine example.com login alice password "s3 cr\"et"
        \\macdef init
        \\machine evil.example password nope
        \\
        \\machine Other.Example
        \\  login bob
        \\  password hunter2 account acct
        \\default login anon password guest
        \\machine late.example login never
    ;
    var buf: [64]u8 = undefined;
    const a = (try find(text, "example.com", &buf)).?;
    try testing.expectEqualStrings("alice", a.login.?);
    try testing.expectEqualStrings("s3 cr\"et", a.password.?);
    const b = (try find(text, "other.example", &buf)).?;
    try testing.expectEqualStrings("bob", b.login.?);
    try testing.expectEqualStrings("hunter2", b.password.?);
    try testing.expectEqualStrings("acct", b.account.?);
    // A machine inside a macro is the macro's, and one after `default` is
    // never reached.
    const d = (try find(text, "evil.example", &buf)).?;
    try testing.expectEqualStrings("anon", d.login.?);
    const late = (try find(text, "late.example", &buf)).?;
    try testing.expectEqualStrings("anon", late.login.?);
    try expect.equal(null, try find("machine a login b", "c", &buf));
    try expect.failure(error.InvalidNetrc, find("machine a login", "a", &buf));
    try expect.failure(error.InvalidNetrc, find("machine a password \"open", "a", &buf));
    var tiny: [2]u8 = undefined;
    try expect.failure(error.ValueTooLong, find("machine a password \"long\"", "a", &tiny));
}

test "the buffer holds the values of the host's entry alone, however many come before it" {
    var text_buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text_buf);
    for (0..30) |i| try w.print("machine \"m{d}.example\" login \"user\" password \"0123456789012345678901234567890123456789\"\n", .{i});
    try w.writeAll("machine example.com login \"alice\" password \"s3 cret\"\n");
    var buf: [12]u8 = undefined;
    const e = (try find(w.buffered(), "example.com", &buf)).?;
    try testing.expectEqualStrings("alice", e.login.?);
    try testing.expectEqualStrings("s3 cret", e.password.?);
    try expect.failure(error.ValueTooLong, find(w.buffered(), "example.com", buf[0..11]));
}

test "a macro ends at a blank line, whichever line ends the file has" {
    const lines = "macdef init\nmachine example.com password macro\nput a\n\nmachine example.com login alice password new\n";
    var crlf_buf: [2 * lines.len]u8 = undefined;
    var crlf: std.Io.Writer = .fixed(&crlf_buf);
    for (lines) |c| {
        if (c == '\n') try crlf.writeByte('\r');
        try crlf.writeByte(c);
    }
    for ([_][]const u8{ lines, crlf.buffered() }) |text| {
        const e = (try find(text, "example.com", &.{})).?;
        try testing.expectEqualStrings("alice", e.login.?);
        try testing.expectEqualStrings("new", e.password.?);
    }
    // An empty macro, and one the file's end cuts.
    const empty = (try find("macdef a\n\nmachine h login b", "h", &.{})).?;
    try testing.expectEqualStrings("b", empty.login.?);
    try expect.equal(null, try find("macdef a\nmachine h login b\n", "h", &.{}));
}

test "a comment is passed over where a keyword may stand, and a value keeps its #" {
    const text =
        \\# machine example.com login alice password old
        \\machine example.com login alice # login bob
        \\  #password older
        \\  password #new"#
        \\#
        \\machine other.example login "#carol" password a#b # account c
    ;
    var buf: [16]u8 = undefined;
    const a = (try find(text, "example.com", &buf)).?;
    try testing.expectEqualStrings("alice", a.login.?);
    try testing.expectEqualStrings("#new\"#", a.password.?);
    const b = (try find(text, "other.example", &buf)).?;
    try testing.expectEqualStrings("#carol", b.login.?);
    try testing.expectEqualStrings("a#b", b.password.?);
    try expect.equal(null, b.account);
    try expect.equal(null, try find("# default login a password b", "example.com", &buf));
}

test "fuzz: any text is read or refused, and an entry found is the host's" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ "machine h login u password p\n", "default login \"a\\tb\"\nmacdef m\nx\n\nmachine h", "machine H account x", "# machine h\nmachine h login #a # b" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var text_buf: [128]u8 = undefined;
            const text = inputs.draw(case, &text_buf, &seeds, 32);
            var buf: [64]u8 = undefined;
            const entry = find(text, "h", &buf) catch return;
            if (entry) |e| for ([_]?[]const u8{ e.login, e.password, e.account }) |v| if (v) |s| {
                // A value is the text's, or the buffer's when it was quoted.
                const in_text = @intFromPtr(s.ptr) >= @intFromPtr(text.ptr) and @intFromPtr(s.ptr) + s.len <= @intFromPtr(text.ptr) + text.len; // safe: addresses compared only
                const in_buf = @intFromPtr(s.ptr) >= @intFromPtr(&buf) and @intFromPtr(s.ptr) + s.len <= @intFromPtr(&buf) + buf.len; // safe: addresses compared only
                try testing.expect(in_text or in_buf);
            };
        }
    }.one, .{});
}
