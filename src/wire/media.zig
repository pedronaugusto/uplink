//! Media types (RFC 9110 §8.3.1), and the ranges of them that an `Accept`
//! field weighs (§12.5.1). A media type is a type, a subtype and parameters;
//! names have no case, and a parameter's value is the same whether it came as
//! a token or as a quoted string. Nothing here allocates: every slice points
//! into the text that was read.

const std = @import("std");
const coding = @import("coding.zig");
const fields = @import("fields.zig");
const Headers = fields.Headers;

pub const ParseError = error{
    /// The text is no media type.
    Invalid,
};

/// One media type, or one media range: `text/html;charset=utf-8`, `text/*`.
pub const Type = struct {
    /// The type and the subtype with their `/`, as written: `text/html`.
    essence: []const u8,
    type: []const u8,
    subtype: []const u8,
    /// Private: what follows the essence, which `parse` has read.
    parameter_text: []const u8 = "",

    /// The media type `text` is, whole: the value of a `Content-Type`. An
    /// empty parameter, as in `text/html;`, is passed over (RFC 9110 §5.6.6);
    /// whitespace around a `=`, a name without a value, a quote that is not
    /// closed and a list of types are all `Invalid`. `*` is a character of
    /// names, so `text/*` is read too.
    pub fn parse(text: []const u8) ParseError!Type {
        const t = std.mem.trim(u8, text, " \t");
        const slash = tokenEnd(t, 0);
        if (slash == 0 or slash == t.len or t[slash] != '/') return error.Invalid;
        const end = tokenEnd(t, slash + 1);
        if (end == slash + 1) return error.Invalid;
        const read: Type = .{ .essence = t[0..end], .type = t[0..slash], .subtype = t[slash + 1 .. end], .parameter_text = t[end..] };
        var it = read.parameters();
        while (try it.take()) |_| {}
        return read;
    }

    /// Whether it is the type `name` (`application/json`), without case and
    /// whatever its parameters.
    pub fn is(t: Type, name: []const u8) bool {
        return std.ascii.eqlIgnoreCase(t.essence, name);
    }

    /// Its parameters, in the order they were written.
    pub fn parameters(t: Type) Parameters {
        return .{ .text = t.parameter_text };
    }

    /// The value of the parameter `name`, compared without case. Of one given
    /// twice, which is an error of the sender's (RFC 6838 §4.3), the first.
    pub fn parameter(t: Type, name: []const u8) ?Value {
        var it = t.parameters();
        while (it.next()) |p| if (std.ascii.eqlIgnoreCase(p.name, name)) return p.value;
        return null;
    }

    /// The `charset` parameter. Its value has no case (§8.3.2): compare it
    /// with `eqlIgnoreCase`.
    pub fn charset(t: Type) ?Value {
        return t.parameter("charset");
    }
};

/// One parameter of a media type.
pub const Parameter = struct {
    name: []const u8,
    value: Value,
};

/// A parameter's value, a token or a quoted string.
pub const Value = struct {
    /// As written, a string's quotes and backslashes included.
    raw: []const u8,

    /// Whether the value is `text`: what the quotes hold, each `\` and the
    /// octet after it standing for that octet (RFC 9110 §5.6.4).
    pub fn eql(v: Value, text: []const u8) bool {
        return same(v.octets(), .{ .text = text, .quoted = false }, .exact);
    }

    /// `eql` without case.
    pub fn eqlIgnoreCase(v: Value, text: []const u8) bool {
        return same(v.octets(), .{ .text = text, .quoted = false }, .ignored);
    }

    /// The value written to `out`, without quotes and backslashes. It is never
    /// longer than `raw`.
    pub fn read(v: Value, out: []u8) error{NoSpaceLeft}![]u8 {
        var it = v.octets();
        var n: usize = 0;
        while (it.next()) |c| : (n += 1) {
            if (n == out.len) return error.NoSpaceLeft;
            out[n] = c;
        }
        return out[0..n];
    }

    fn octets(v: Value) Octets {
        if (v.raw.len < 2 or v.raw[0] != '"') return .{ .text = v.raw, .quoted = false };
        return .{ .text = v.raw[1 .. v.raw.len - 1], .quoted = true };
    }
};

/// The parameters of a media type, from `Type.parameters`.
pub const Parameters = struct {
    /// Private: what is still to be read.
    text: []const u8,

    /// The next parameter. `Type.parse` has read them all once, so none is
    /// malformed.
    pub fn next(p: *Parameters) ?Parameter {
        return p.take() catch null;
    }

    /// `*( OWS ";" OWS [ parameter ] )`, one parameter further.
    fn take(p: *Parameters) ParseError!?Parameter {
        while (true) {
            const before = std.mem.trimStart(u8, p.text, " \t");
            if (before.len == 0) return null;
            if (before[0] != ';') return error.Invalid;
            const text = std.mem.trimStart(u8, before[1..], " \t");
            const equals = tokenEnd(text, 0);
            if (equals == 0) {
                // None between this `;` and the next.
                p.text = text;
                continue;
            }
            if (equals == text.len or text[equals] != '=') return error.Invalid;
            const end = try valueEnd(text, equals + 1);
            p.text = text[end..];
            return .{ .name = text[0..equals], .value = .{ .raw = text[equals + 1 .. end] } };
        }
    }
};

/// What a client wants, of its `Accept` field: how much it wants a type, and
/// which of several it wants most.
pub const Accept = struct {
    /// Private: the field's elements; null where it was not sent.
    ranges: ?Headers.ValueIterator,

    /// The `Accept` of a request, over every line it was sent on.
    pub fn of(headers: *const Headers) Accept {
        return .{ .ranges = if (headers.get("accept") == null) null else headers.values("accept") };
    }

    /// The `Accept` whose value is `value`, null for a request without one.
    pub fn init(value: ?[]const u8) Accept {
        const text = value orelse return .{ .ranges = null };
        return .{ .ranges = .{ .fields = &.{}, .at = 0, .name = "accept", .list = .{ .text = text } } };
    }

    /// How much the client wants the type `offered`, in thousandths: 0 for not
    /// at all, 1000 for the most.
    ///
    /// The most specific range that holds the type says it, wherever it stands:
    /// `*/*`, then `text/*`, then `text/html`, then `text/html;level=1`, and of
    /// two as specific the first. A range with parameters holds the types that
    /// have them all, so `text/html;level=1` says nothing of `text/html`.
    /// Values are compared exactly, and a charset without case. A parameter
    /// named `q` is the weight, in whatever place.
    ///
    /// A request without the field wants every type (§12.4.1). An element that
    /// is no media range is passed over; a weight that is none is 0. 0 too for
    /// an `offered` that is no media type.
    pub fn weight(a: Accept, offered: []const u8) u16 {
        const wanted = Type.parse(offered) catch return 0;
        var it = a.ranges orelse return 1000;
        var best: ?Precedence = null;
        var q: u16 = 0;
        while (it.next()) |element| {
            const range = (Type.parse(element) catch null) orelse continue;
            const found = Precedence.of(range, wanted) orelse continue;
            if (best) |b| if (!found.over(b)) continue;
            best = found;
            q = if (range.parameter("q")) |v| coding.qvalue(v.raw) else 1000;
        }
        return q;
    }

    /// The type to answer with: of `offered`, in the server's order of
    /// preference, the one the client wants most; null where it wants none of
    /// them, which a server may answer with 406 or pass over (§12.4.1).
    pub fn negotiate(a: Accept, offered: []const []const u8) ?[]const u8 {
        var best: ?[]const u8 = null;
        var best_q: u16 = 0;
        for (offered) |name| {
            const q = a.weight(name);
            if (q > best_q) {
                best = name;
                best_q = q;
            }
        }
        return best;
    }
};

/// How specific a range is, of those that hold a type (§12.5.1).
const Precedence = struct {
    /// 0 for `*/*`, 1 for `text/*`, 2 for `text/html`.
    names: u8,
    /// How many parameters it asks for.
    asked: usize,

    /// The precedence of `range` for `wanted`; null where it does not hold it.
    fn of(range: Type, wanted: Type) ?Precedence {
        const any = std.mem.eql(u8, range.subtype, "*");
        var p: Precedence = .{ .names = 2, .asked = 0 };
        if (std.mem.eql(u8, range.type, "*")) {
            // `*/json` is no range.
            if (!any) return null;
            p.names = 0;
        } else {
            if (!std.ascii.eqlIgnoreCase(range.type, wanted.type)) return null;
            if (any) {
                p.names = 1;
            } else if (!std.ascii.eqlIgnoreCase(range.subtype, wanted.subtype)) return null;
        }
        var it = range.parameters();
        while (it.next()) |asked| {
            if (std.ascii.eqlIgnoreCase(asked.name, "q")) continue;
            const has = wanted.parameter(asked.name) orelse return null;
            const case: Case = if (std.ascii.eqlIgnoreCase(asked.name, "charset")) .ignored else .exact;
            if (!same(asked.value.octets(), has.octets(), case)) return null;
            p.asked += 1;
        }
        return p;
    }

    fn over(p: Precedence, other: Precedence) bool {
        return if (p.names == other.names) p.asked > other.asked else p.names > other.names;
    }
};

const Case = enum { exact, ignored };

/// The octets a value stands for.
const Octets = struct {
    text: []const u8,
    quoted: bool,
    at: usize = 0,

    fn next(o: *Octets) ?u8 {
        if (o.at == o.text.len) return null;
        if (o.quoted and o.text[o.at] == '\\' and o.at + 1 < o.text.len) o.at += 1;
        defer o.at += 1;
        return o.text[o.at];
    }
};

fn same(a: Octets, b: Octets, case: Case) bool {
    var x = a;
    var y = b;
    while (x.next()) |c| {
        const d = y.next() orelse return false;
        switch (case) {
            .exact => if (c != d) return false,
            .ignored => if (std.ascii.toLower(c) != std.ascii.toLower(d)) return false,
        }
    }
    return y.next() == null;
}

/// Where the token that begins at `start` ends; `start` where there is none.
fn tokenEnd(text: []const u8, start: usize) usize {
    var i = start;
    while (i < text.len and fields.isTokenChar(text[i])) i += 1;
    return i;
}

/// Where the token or the quoted string that begins at `start` ends
/// (RFC 9110 §5.6.4).
fn valueEnd(text: []const u8, start: usize) ParseError!usize {
    if (start == text.len or text[start] != '"') {
        const end = tokenEnd(text, start);
        return if (end == start) error.Invalid else end;
    }
    var i = start + 1;
    while (i < text.len) : (i += 1) {
        if (text[i] == '"') return i + 1;
        if (text[i] == '\\') i += 1;
        if (i == text.len or isControl(text[i])) return error.Invalid;
    }
    return error.Invalid;
}

/// A character no quoted string holds: every control character but a tab.
fn isControl(c: u8) bool {
    return (c < 0x20 and c != '\t') or c == 0x7f;
}

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;

test "RFC 9110 §8.3.1: four spellings of one type, its names without case, its value quoted or not" {
    for ([_][]const u8{
        "text/html;charset=utf-8",
        "Text/HTML;Charset=\"utf-8\"",
        "text/html; charset=\"utf-8\"",
        "text/html;charset=UTF-8",
        " text/html \t; charset=utf-8 ",
    }) |text| {
        errdefer std.debug.print("for \"{s}\"\n", .{text});
        const t = try Type.parse(text);
        try testing.expect(t.is("text/html"));
        try testing.expect(!t.is("text/htm"));
        try testing.expect(!t.is("text/html;charset=utf-8"));
        try testing.expect(std.ascii.eqlIgnoreCase("text", t.type));
        try testing.expect(std.ascii.eqlIgnoreCase("html", t.subtype));
        try testing.expect(t.charset().?.eqlIgnoreCase("utf-8"));
        try testing.expect(!t.charset().?.eqlIgnoreCase("utf-16"));
        try testing.expect(!t.charset().?.eqlIgnoreCase("utf-"));
    }
    const latin = try Type.parse("text/html; charset=ISO-8859-4");
    try testing.expectEqualStrings("ISO-8859-4", latin.charset().?.raw);
    try testing.expectEqualStrings("text/html", latin.essence);
    try testing.expect((try Type.parse("text/html")).charset() == null);
}

test "RFC 9110 §5.6.4: a backslash in a quoted string stands for the octet after it" {
    const t = try Type.parse("multipart/mixed; boundary=\"a;\\\"b\\\\,\\c\"; x=\"\"");
    const boundary = t.parameter("BOUNDARY").?;
    try testing.expect(boundary.eql("a;\"b\\,c"));
    try testing.expect(!boundary.eql("a;\"b\\,C"));
    try testing.expect(boundary.eqlIgnoreCase("a;\"b\\,C"));
    var out: [7]u8 = undefined;
    try testing.expectEqualStrings("a;\"b\\,c", try boundary.read(&out));
    try expect.failure(error.NoSpaceLeft, boundary.read(out[0..6]));
    try testing.expect(t.parameter("x").?.eql(""));
    // A token has no escapes to undo.
    try testing.expect((try Type.parse("a/b;c='d'")).parameter("c").?.eql("'d'"));
}

test "parameters come in their order, an empty one passed over, the first of two alike" {
    const t = try Type.parse("a/b;; c=1 ; ;D=\"2\";c=3;");
    var it = t.parameters();
    for ([_][2][]const u8{ .{ "c", "1" }, .{ "D", "\"2\"" }, .{ "c", "3" } }) |want| {
        const p = it.next().?;
        try testing.expectEqualStrings(want[0], p.name);
        try testing.expectEqualStrings(want[1], p.value.raw);
    }
    try testing.expect(it.next() == null);
    try testing.expect(t.parameter("c").?.eql("1"));
}

test "a text that is no media type is refused" {
    for ([_][]const u8{
        "",
        "text",
        "text/",
        "/html",
        "text /html",
        "text/ html",
        "text/html/x",
        "text/html charset=utf-8",
        "text/html, text/plain",
        "text/html;charset",
        "text/html;charset=",
        "text/html;=utf-8",
        "text/html;charset =utf-8",
        "text/html;charset= utf-8",
        "text/html;charset=utf-8 x",
        "text/html;charset=a/b",
        "text/html;charset=\"utf-8",
        "text/html;charset=\"utf-8\\",
        "text/html;charset=\"utf-8\\\"",
        "text/html;charset=\"utf-8\"x",
        "text/html;charset=\"a\nb\"",
        "text/html;charset=\"a\\\x00b\"",
        "text/html\r\n",
        "t\xc3\xa9xt/html",
    }) |text| {
        errdefer std.debug.print("for \"{s}\"\n", .{text});
        try expect.failure(error.Invalid, Type.parse(text));
    }
}

test "RFC 9110 §12.5.1: the most specific range gives a type its weight, in any order" {
    // The RFC's table prints 0.7 for `text/html;level=3`, a row left from RFC
    // 7231, where the field had `text/html;q=0.7`. By the rule, `text/*` gives
    // it 0.3.
    const Row = struct { []const u8, u16 };
    const rows = [_]Row{
        .{ "text/plain;format=flowed", 1000 }, .{ "text/plain", 700 },              .{ "text/html", 300 },
        .{ "image/jpeg", 500 },                .{ "text/plain;format=fixed", 400 }, .{ "text/html;level=3", 300 },
        .{ "Text/Plain; Format=fixed", 400 },  .{ "text/plain;format=Fixed", 700 }, .{ "text/plain;a=b;format=\"fixed\"", 400 },
    };
    for ([_][]const u8{
        "text/*;q=0.3, text/plain;q=0.7, text/plain;format=flowed, text/plain;format=fixed;q=0.4, */*;q=0.5",
        "*/*;q=0.5, text/plain;format=fixed;q=0.4, text/plain;format=flowed, text/plain;q=0.7, text/*;q=0.3",
    }) |field| for (rows) |row| {
        errdefer std.debug.print("for {s} in \"{s}\"\n", .{ row[0], field });
        try expect.equal(row[1], Accept.init(field).weight(row[0]));
    };
    // RFC 7231's own field, and its last row.
    const older: Accept = .init("text/*;q=0.3, text/html;q=0.7, text/html;level=1, text/html;level=2;q=0.4, */*;q=0.5");
    try expect.equal(@as(u16, 700), older.weight("text/html;level=3"));
    try expect.equal(@as(u16, 1000), older.weight("text/html;level=1"));
}

test "an Accept weighs a type, 0 for a refusal and for what it does not name" {
    const Row = struct { ?[]const u8, []const u8, u16 };
    for ([_]Row{
        .{ "audio/*; q=0.2, audio/basic", "audio/basic", 1000 },
        .{ "audio/*; q=0.2, audio/basic", "audio/mpeg", 200 },
        .{ "audio/*; q=0.2, audio/basic", "text/html", 0 },
        // A refusal counts against a wider range, before it or behind it.
        .{ "*/*, text/html;q=0", "text/html", 0 },
        .{ "text/html;q=0.000, */*", "text/html", 0 },
        .{ "text/html;q=0, */*", "text/plain", 1000 },
        .{ "*/*;q=0", "text/html", 0 },
        // No field wants all; an empty one names nothing.
        .{ null, "text/html", 1000 },
        .{ "", "text/html", 0 },
        .{ " , ,", "text/html", 0 },
        // The weight in any place, its name without case.
        .{ "text/html;Q=0.25;level=1", "text/html;level=1", 250 },
        .{ "text/html;q=0.25;level=1", "text/html", 0 },
        // A weight that is none is 0.
        .{ "text/html;q=2", "text/html", 0 },
        .{ "text/html;q=0.1234", "text/html", 0 },
        .{ "text/html;q=\"0.5\"", "text/html", 0 },
        .{ "text/html;q=-1, */*", "text/html", 0 },
        // An element that is no range is passed over, and the others count.
        .{ "text, /, text/, */html, text/html;x, text/html;q=0.5", "text/html", 500 },
        .{ "*/html", "text/html", 0 },
        .{ "text/plain;x=\"a, text/html", "text/html", 0 },
        .{ "text/plain;x=\"a, b\", text/html", "text/html", 1000 },
        // The first of two as specific.
        .{ "text/html;q=0.5, TEXT/html;q=0.9", "text/html", 500 },
        // A charset has no case; a range's parameter is asked for.
        .{ "text/html;charset=UTF-8", "text/html;charset=\"utf-8\"", 1000 },
        .{ "text/html;charset=utf-8", "text/html", 0 },
        // What is offered is a media type.
        .{ "*/*", "html", 0 },
        .{ null, "html", 0 },
    }) |row| {
        errdefer std.debug.print("for {s} in \"{s}\"\n", .{ row[1], row[0] orelse "no field" });
        try expect.equal(row[2], Accept.init(row[0]).weight(row[1]));
    }
}

test "a type is chosen by the client's weights, then the server's order" {
    const offered: []const []const u8 = &.{ "text/plain", "text/x-dvi", "text/x-c", "text/html" };
    // RFC 9110 §12.5.1's second example.
    const example: Accept = .init("text/plain; q=0.5, text/html, text/x-dvi; q=0.8, text/x-c");
    try testing.expectEqualStrings("text/x-c", example.negotiate(offered).?);
    try testing.expectEqualStrings("text/x-dvi", example.negotiate(offered[0..2]).?);
    try testing.expectEqualStrings("text/plain", example.negotiate(offered[0..1]).?);
    try testing.expectEqualStrings("text/plain", Accept.init(null).negotiate(offered).?);
    try testing.expectEqualStrings("text/x-dvi", Accept.init("text/plain;q=0, */*;q=0.1").negotiate(offered).?);
    try testing.expect(Accept.init("image/png").negotiate(offered) == null);
    try testing.expect(Accept.init("text/*;q=0").negotiate(offered) == null);
    try testing.expect(Accept.init(null).negotiate(&.{}) == null);
}

test "an Accept sent on several lines is read as one" {
    const lines = [_]fields.Field{
        .{ .name = "accept", .value = "application/json" },
        .{ .name = "host", .value = "a.example" },
        .{ .name = "Accept", .value = "text/event-stream;q=0.5" },
    };
    const accept: Accept = .of(&Headers.init(&lines));
    try expect.equal(@as(u16, 1000), accept.weight("application/json"));
    try expect.equal(@as(u16, 500), accept.weight("text/event-stream"));
    try expect.equal(@as(u16, 0), accept.weight("text/html"));
    try expect.equal(@as(u16, 1000), Accept.of(&Headers.init(lines[1..2])).weight("text/html"));
}

fn anyField(_: void, case: *shakedown.Case) !void {
    const examples = [_][]const u8{
        "text/html;charset=\"u\\tf-8\";q=0.5",
        "text/*;q=0.3, text/plain;q=0.7, text/plain;format=flowed, */*;q=0.5",
        "*/*;q=0, a/b;;c=\"d,e;f\"",
    };
    var buffer: [96]u8 = undefined;
    const text = shakedown.gen.mutated(case.source, &buffer, &examples);
    const accept: Accept = .init(text);
    for ([_][]const u8{ "text/plain;format=flowed", "a/b;c=\"d,e;f\"", text }) |offered| {
        try testing.expect(accept.weight(offered) <= 1000);
    }
    const t = Type.parse(text) catch return testing.expect(accept.weight(text) == 0);
    var it = t.parameters();
    var out: [96]u8 = undefined;
    while (it.next()) |p| {
        try testing.expect(fields.isToken(p.name));
        try testing.expect(p.value.eql(try p.value.read(&out)));
    }
    // Nothing was left unread.
    try expect.equal(@as(usize, 0), std.mem.trim(u8, it.text, " \t").len);
}

test "property: any field is read to its end, and no weight is above 1000" {
    try shakedown.check(testing.allocator, {}, anyField, .{ .cases = 5000, .seed = 0x8312 });
}
