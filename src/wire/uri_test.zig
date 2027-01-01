//! `wire.uri` against RFC 3986 and RFC 3987: JSON-Schema-Test-Suite's `uri`, `uri-reference`,
//! `iri` and `iri-reference` cases (testdata/json-schema, release 23.2.0), every IPv6 form and its
//! near misses, the IRI ranges, the components pointing into the text, which URIs are equivalent
//! and which only look so, and properties that what is accepted recomposes to the same text, on
//! mutated references and raw bytes, and that comparing says what the normal forms say.
const std = @import("std");
const aegis = @import("aegis");
const shakedown = @import("shakedown");
const json_schema = @import("json_schema");
const uri = @import("uri.zig");
const testing = std.testing;
const expect = @import("shakedown").expect;
const Untrusted = aegis.input.Untrusted([]const u8);

const Case = struct { description: []const u8, data: std.json.Value, valid: bool };
const Group = struct { description: []const u8, schema: std.json.Value, tests: []const Case };

fn suite(bytes: []const u8, form: uri.Form, charset: uri.Charset) !usize {
    const parsed = try std.json.parseFromSlice([]const Group, testing.allocator, bytes, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    var n: usize = 0;
    for (parsed.value) |group| for (group.tests) |case| {
        // A format asserts nothing of a value that is no string.
        if (case.data != .string) continue;
        if (uri.check(case.data.string, form, charset) != case.valid) {
            std.debug.print("{s}: \"{s}\" should be {s}\n", .{ case.description, case.data.string, if (case.valid) "valid" else "invalid" });
            return error.TestUnexpectedResult;
        }
        n += 1;
    };
    return n;
}

test "JSON-Schema-Test-Suite's uri, uri-reference, iri and iri-reference cases" {
    try testing.expectEqualStrings("23.2.0\n", json_schema.version);
    const n = try suite(json_schema.uri, .uri, .uri) + try suite(json_schema.@"uri-reference", .reference, .uri) +
        try suite(json_schema.iri, .uri, .iri) + try suite(json_schema.@"iri-reference", .reference, .iri);
    try expect.equal(43, n);
}

fn parse(s: []const u8, form: uri.Form, charset: uri.Charset) !uri.Reference {
    return uri.parse(Untrusted.init(s), form, charset, null);
}

test "the components, each pointing into the text" {
    const text = "https://user:pw@[2001:db8::7]:8080/a/b;p?q=1&r#frag";
    const r = try parse(text, .uri, .uri);
    try testing.expectEqualStrings("https", r.scheme.?);
    const a = r.authority.?;
    try testing.expectEqualStrings("user:pw", a.userinfo.?);
    try testing.expectEqualStrings("2001:db8::7", a.host.ipv6);
    try testing.expectEqualStrings("[2001:db8::7]", a.host_text);
    try testing.expectEqualStrings("8080", a.port.?);
    try testing.expectEqualStrings("/a/b;p", r.path);
    try testing.expectEqualStrings("q=1&r", r.query.?);
    try testing.expectEqualStrings("frag", r.fragment.?);
    for ([_][]const u8{ r.scheme.?, a.userinfo.?, a.host_text, a.port.?, r.path, r.query.?, r.fragment.? }) |c| {
        try testing.expect(@intFromPtr(c.ptr) >= @intFromPtr(text.ptr) and @intFromPtr(c.ptr) + c.len <= @intFromPtr(text.ptr) + text.len);
    }
    try expect.equal(uri.Form.uri, r.form());
    try expect.equal([4]u8{ 192, 0, 2, 1 }, (try parse("http://192.0.2.1/", .uri, .uri)).authority.?.host.ipv4);
    // An all-digit name that is no IPv4 address is a reg-name.
    try testing.expectEqualStrings("256.0.0.1", (try parse("http://256.0.0.1/", .uri, .uri)).authority.?.host.name);
    try testing.expectEqualStrings("v1.x:y", (try parse("http://[v1.x:y]/", .uri, .uri)).authority.?.host.ipv_future);
    try expect.equal(uri.Form.absolute, (try parse("mailto:a@b.c", .uri, .uri)).form());
    try expect.equal(uri.Form.relative, (try parse("../a?b", .reference, .uri)).form());
}

test "every RFC 3986 IPv6 form, and near misses" {
    const valid = [_][]const u8{
        "1:2:3:4:5:6:7:8",     "::2:3:4:5:6:7:8", "1::3:4:5:6:7:8", "1:2::4:5:6:7:8",     "1:2:3:4:5:6::8",
        "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4",       "::ffff:1.2.3.4", "1::",                "::",
        "::1",                 "1:2:3:4:5:6:7::", "ABCD:ef01::",    "1:2:3:4:5::1.2.3.4",
    };
    for (valid) |v| {
        var buffer: [64]u8 = undefined;
        const text = try std.mem.print(&buffer, "http://[{s}]/", .{v});
        errdefer std.debug.print("refused {s}\n", .{v});
        _ = try parse(text, .uri, .uri);
    }
    const invalid = [_][]const u8{
        "1:2:3:4:5:6:7:8:9",     "1:2:3:4:5:6:7", "1::2::3",   ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:",
        "12345::",               "::1.2.3",       "1.2.3.4::", "::1.2.3.04",     "fe80::1%25eth0",
        "1:2:3:4:5:6:7:1.2.3.4", "g::",           "",          "::256.1.1.1",
    };
    for (invalid) |v| {
        var buffer: [64]u8 = undefined;
        const text = try std.mem.print(&buffer, "http://[{s}]/", .{v});
        errdefer std.debug.print("accepted {s}\n", .{v});
        try expect.failure(error.Invalid, parse(text, .uri, .uri));
    }
}

test "what RFC 3986 refuses, and where" {
    var d: uri.Diagnostic = .{};
    const refused = [_]struct { []const u8, uri.Form }{
        .{ "http://a b/", .uri },    .{ "http://a/%zz", .uri },  .{ "http://a/%2", .uri },
        .{ "http://a:8o/", .uri },   .{ "http://[::1/", .uri },  .{ "1http://a", .uri },
        .{ "//a/b", .uri },          .{ "http:a#b", .absolute }, .{ "http://a/b", .relative },
        .{ "a:b\\c", .reference },   .{ "http://a/\x01", .uri }, .{ "http://\xc3\xa9/", .uri },
        .{ "a:b", .relative },       .{ "1a:b", .reference },    .{ "http://a@b@c/", .uri },
        .{ "http://[::1]x/", .uri }, .{ "", .uri },
    };
    for (refused) |c| {
        errdefer std.debug.print("accepted {s}\n", .{c[0]});
        try expect.failure(error.Invalid, uri.parse(Untrusted.init(c[0]), c[1], .uri, &d));
    }
    try expect.failure(error.Invalid, uri.parse(Untrusted.init("http://a/b%g0"), .uri, .uri, &d));
    // At the '%'.
    try expect.equal(10, d.offset);
    // What it takes: an empty authority, an empty port, an empty path, a bare fragment.
    for ([_][]const u8{ "file:///etc", "http://a:/", "a:", "a:#", "a:?", "urn:isbn:0-486-27557-4", "tel:+1-816-555-1212", "http:////a" }) |s| _ = try parse(s, .uri, .uri);
    for ([_][]const u8{ "", "#", "?", "../g", "g;x=1/../y", "//g", "/", ".", "./g:h" }) |s| _ = try parse(s, .reference, .uri);
}

test "IRIs: ucschar everywhere, iprivate in the query alone, no bidi formatting" {
    _ = try parse("http://例え.テスト/パス?クエリ#フラグ", .uri, .iri);
    _ = try parse("http://a/?\u{E000}", .uri, .iri);
    try expect.failure(error.Invalid, parse("http://a/\u{E000}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/#\u{E000}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/\u{200E}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/\u{FFFE}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/\u{1FFFF}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/\xc3", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://[\u{0661}::1]/", .uri, .iri));
    _ = try parse("http://a/\u{10000}\u{E1000}", .uri, .iri);
    try expect.failure(error.Invalid, parse("http://a/\u{E0001}", .uri, .iri));
    try expect.failure(error.Invalid, parse("http://a/é", .uri, .uri));
}

const examples = [_][]const u8{
    "https://user:pw@[2001:db8::7]:8080/a/b;p?q=1&r#frag", "http://192.0.2.1/x", "urn:isbn:0-486-27557-4",
    "../g?y#s",                                            "//g/h",              "mailto:a@b.c",
    "http://[v1.x:y]/",                                    "file:///etc/hosts",
    "http://例え.テスト/パス?q#f",
};

fn anyText(_: void, case: *shakedown.Case) !void {
    var buffer: [96]u8 = undefined;
    const s = if (shakedown.gen.boolean(case.source)) shakedown.gen.mutated(case.source, &buffer, &examples) else shakedown.gen.bytesInto(case.source, buffer[0..shakedown.gen.intRange(case.source, usize, 0, buffer.len)]);
    for ([_]uri.Charset{ .uri, .iri }) |charset| for (std.enums.values(uri.Form)) |form| {
        const r = parse(s, form, charset) catch continue;
        // What is accepted recomposes to itself, and is the form it was read as.
        var out: [128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try r.format(&w);
        try testing.expectEqualStrings(s, w.buffered());
        try testing.expect(uri.check(s, .reference, charset));
        if (form == .uri or form == .absolute) try testing.expect(r.scheme != null);
        // An IRI's charset holds a URI's.
        if (charset == .uri) try testing.expect(uri.check(s, form, .iri));
    };
}

test "fuzz: on mutated references and raw bytes, what is accepted recomposes to itself" {
    try shakedown.check(testing.allocator, {}, anyText, .{ .cases = 5000, .seed = 0x3986 });
}

test "Appendix B's split takes any text apart, unchecked" {
    const s = uri.split("http://a b@h/p q?x?y#f#g");
    try testing.expectEqualStrings("http", s.scheme.?);
    try testing.expectEqualStrings("a b@h", s.authority.?);
    try testing.expectEqualStrings("/p q", s.path);
    try testing.expectEqualStrings("x?y", s.query.?);
    try testing.expectEqualStrings("f#g", s.fragment.?);
    const relative = uri.split("a/b:c");
    try expect.equal(@as(?[]const u8, null), relative.scheme);
    try testing.expectEqualStrings("a/b:c", relative.path);
    try expect.equal(@as(?[]const u8, null), uri.split(":x").scheme);
    try testing.expectEqualStrings("1a", uri.split("1a://h").scheme.?);
    const empty = uri.split("");
    try testing.expect(empty.scheme == null and empty.authority == null and empty.query == null and empty.fragment == null);
    try testing.expectEqualStrings("", empty.path);
}

fn anySplit(_: void, case: *shakedown.Case) !void {
    var buffer: [96]u8 = undefined;
    const s = if (shakedown.gen.boolean(case.source)) shakedown.gen.mutated(case.source, &buffer, &examples) else shakedown.gen.bytesInto(case.source, buffer[0..shakedown.gen.intRange(case.source, usize, 0, buffer.len)]);
    const parts = uri.split(s);
    // The parts, put back with their delimiters, are the text.
    var out: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    if (parts.scheme) |scheme| try w.print("{s}:", .{scheme});
    if (parts.authority) |authority| try w.print("//{s}", .{authority});
    try w.writeAll(parts.path);
    if (parts.query) |query| try w.print("?{s}", .{query});
    if (parts.fragment) |fragment| try w.print("#{s}", .{fragment});
    try testing.expectEqualStrings(s, w.buffered());
    // A reference `parse` accepts splits into the same parts.
    const r = parse(s, .reference, .iri) catch return;
    try expect.equalDeep(r.scheme, parts.scheme);
    try expect.equalDeep(r.path, parts.path);
    try expect.equalDeep(r.query, parts.query);
    try expect.equalDeep(r.fragment, parts.fragment);
    try expect.equal(r.authority != null, parts.authority != null);
}

test "fuzz: split puts back to the text, and agrees with parse where parse accepts" {
    try shakedown.check(testing.allocator, {}, anySplit, .{ .cases = 5000, .seed = 0xB });
}

test "RFC 3986 §5.4: all 42 resolution examples, 23 normal and 19 abnormal" {
    const base = try parse("http://a/b/c/d;p?q", .uri, .uri);
    const cases = [_]struct { []const u8, []const u8 }{
        // §5.4.1, normal.
        .{ "g:h", "g:h" },                      .{ "g", "http://a/b/c/g" },               .{ "./g", "http://a/b/c/g" },
        .{ "g/", "http://a/b/c/g/" },           .{ "/g", "http://a/g" },                  .{ "//g", "http://g" },
        .{ "?y", "http://a/b/c/d;p?y" },        .{ "g?y", "http://a/b/c/g?y" },           .{ "#s", "http://a/b/c/d;p?q#s" },
        .{ "g#s", "http://a/b/c/g#s" },         .{ "g?y#s", "http://a/b/c/g?y#s" },       .{ ";x", "http://a/b/c/;x" },
        .{ "g;x", "http://a/b/c/g;x" },         .{ "g;x?y#s", "http://a/b/c/g;x?y#s" },   .{ "", "http://a/b/c/d;p?q" },
        .{ ".", "http://a/b/c/" },              .{ "./", "http://a/b/c/" },               .{ "..", "http://a/b/" },
        .{ "../", "http://a/b/" },              .{ "../g", "http://a/b/g" },              .{ "../..", "http://a/" },
        .{ "../../", "http://a/" },             .{ "../../g", "http://a/g" },
        // §5.4.2, abnormal.
                    .{ "../../../g", "http://a/g" },
        .{ "../../../../g", "http://a/g" },     .{ "/./g", "http://a/g" },                .{ "/../g", "http://a/g" },
        .{ "g.", "http://a/b/c/g." },           .{ ".g", "http://a/b/c/.g" },             .{ "g..", "http://a/b/c/g.." },
        .{ "..g", "http://a/b/c/..g" },         .{ "./../g", "http://a/b/g" },            .{ "./g/.", "http://a/b/c/g/" },
        .{ "g/./h", "http://a/b/c/g/h" },       .{ "g/../h", "http://a/b/c/h" },          .{ "g;x=1/./y", "http://a/b/c/g;x=1/y" },
        .{ "g;x=1/../y", "http://a/b/c/y" },    .{ "g?y/./x", "http://a/b/c/g?y/./x" },   .{ "g?y/../x", "http://a/b/c/g?y/../x" },
        .{ "g#s/./x", "http://a/b/c/g#s/./x" }, .{ "g#s/../x", "http://a/b/c/g#s/../x" },
        // A strict parser takes the scheme as written (§5.4.2's last example).
        .{ "http:g", "http:g" },
    };
    try expect.equal(42, cases.len);
    for (cases) |e| {
        var out: [64]u8 = undefined;
        const ref = try parse(e[0], .reference, .uri);
        errdefer std.debug.print("{s}\n", .{e[0]});
        try testing.expectEqualStrings(e[1], try uri.resolve(base, ref, &out));
    }
    var small: [8]u8 = undefined;
    try expect.failure(error.NoSpaceLeft, uri.resolve(base, try parse("g", .reference, .uri), &small));
    var out: [64]u8 = undefined;
    try expect.failure(error.NotAbsolute, uri.resolve(try parse("/a", .reference, .uri), try parse("g", .reference, .uri), &out));
    // A base with an authority and no path merges onto "/"; a base's fragment is dropped.
    try testing.expectEqualStrings("http://a/g", try uri.resolve(try parse("http://a", .uri, .uri), try parse("g", .reference, .uri), &out));
    try testing.expectEqualStrings("http://a/b/g", try uri.resolve(try parse("http://a/b/c#f", .uri, .uri), try parse("g", .reference, .uri), &out));
    // With no authority, a path left beginning with "//" keeps "/." before it, so it reads back
    // as a path and not an authority (§3.3); resolving the target again gives it back.
    const urn = try parse("urn:a:b", .uri, .uri);
    const target = try uri.resolve(urn, try parse("/.//", .reference, .uri), &out);
    try testing.expectEqualStrings("urn:/.//", target);
    var again: [64]u8 = undefined;
    try testing.expectEqualStrings(target, try uri.resolve(urn, try parse(target, .uri, .uri), &again));
}

fn anyResolution(_: void, case: *shakedown.Case) !void {
    var base_buffer: [96]u8 = undefined;
    var ref_buffer: [96]u8 = undefined;
    const base_text = shakedown.gen.mutated(case.source, &base_buffer, &.{ "http://a/b/c/d;p?q", "https://x.y/z/", "urn:a:b", "file:///", "http://[::1]:80/a/../b" });
    const ref_text = shakedown.gen.mutated(case.source, &ref_buffer, &.{ "../g?y#s", "./../g", "//h/i", "g;x=1/../y", ".", "..", "/./g", "?q", "#f", "a:b" });
    const base = parse(base_text, .uri, .uri) catch return;
    const ref = parse(ref_text, .reference, .uri) catch return;
    var out: [256]u8 = undefined;
    const target = try uri.resolve(base, ref, &out);
    // What resolution makes is a URI, with no "." or ".." segment left in its path but the "/."
    // §3.3 puts before a path that would begin with "//" where there is no authority (`urn:a:b`
    // and "/.//" give "urn:/.//"); what follows that one begins with "//".
    const t = try parse(target, .uri, .uri);
    const path = if (t.authority == null and std.mem.startsWith(u8, t.path, "/.//")) t.path[2..] else t.path;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |s| {
        try testing.expect(!std.mem.eql(u8, s, ".") and !std.mem.eql(u8, s, ".."));
    }
}

test "property: a resolution is a URI with no dot segments left" {
    try shakedown.check(testing.allocator, {}, anyResolution, .{ .cases = 3000, .seed = 0x3987, .regressions = &.{"0:2:0:0:6:1:0:3:2f"} });
}

/// The normal form of `s`, in a buffer as long as `normalize` says is enough.
fn normal(s: []const u8, out: []u8) ![]const u8 {
    return try uri.normalize(try parse(s, .uri, .iri), out[0 .. s.len + 1]);
}

test "URIs that RFC 3986 §6.2 and RFC 9110 §4.2.3 call equivalent are, and have one normal form" {
    for ([_]struct { []const u8, []const []const u8 }{
        // RFC 3986 §6.2.2.
        .{ "example://a/b/c/%7Bfoo%7D", &.{ "example://a/b/c/%7Bfoo%7D", "eXAMPLE://a/./b/../b/%63/%7bfoo%7d" } },
        // §6.2.2.1.
        .{ "http://www.example.com/", &.{ "HTTP://www.EXAMPLE.com/", "http://www.example.com/" } },
        // §6.2.3.
        .{ "http://example.com/", &.{ "http://example.com", "http://example.com/", "http://example.com:/", "http://example.com:80/" } },
        // RFC 9110 §4.2.3.
        .{ "http://example.com/~smith/home.html", &.{
            "http://example.com:80/~smith/home.html",
            "http://EXAMPLE.com/%7Esmith/home.html",
            "http://EXAMPLE.com:/%7esmith/home.html",
        } },
        .{ "https://a.example/?q#f", &.{ "https://a.example:443?q#f", "https://%41.example/?%71#%66", "https://a.example/b/..?q#f" } },
        .{ "wss://a/", &.{ "wss://a:443", "WSS://A:" } },
        .{ "ws://a/", &.{ "ws://a:80", "ws://a" } },
        // Another scheme's empty port and empty path, and its default that is not known here.
        .{ "ftp://a/", &.{ "ftp://a:", "ftp://a" } },
        .{ "ftp://a:21/", &.{"ftp://a:21"} },
        // Dot segments, encoded ones too; none goes above the root.
        .{ "http://a/b", &.{ "http://a/../b", "http://a/c/%2E%2e/b", "http://a/.%2E/./b", "http://a/c/d/../../../b" } },
        .{ "http://a/b/", &.{ "http://a/b/.", "http://a/b/c/..", "http://a/b/%2e", "http://a/c/../b/" } },
        .{ "http://a//b", &.{ "http://a//b", "http://a/./c/..//b", "http://a//c/../b" } },
        // A path left with "//" at its start is no authority (§3.3).
        .{ "foo:/.//b", &.{ "foo:/.//b", "foo:/a/..//b", "foo:/%2e//b" } },
        // Hex digits in an address, and in a userinfo.
        .{ "http://u%3A:P@[fe80::a]/", &.{ "http://u%3a:P@[FE80::A]", "http://%75%3A:P@[fe80::a]:80/" } },
    }) |class| for (class[1]) |text| {
        errdefer std.debug.print("for \"{s}\"\n", .{text});
        var out: [64]u8 = undefined;
        try testing.expectEqualStrings(class[0], try normal(text, &out));
        const r = try parse(text, .uri, .uri);
        for (class[1]) |other| try testing.expect(uri.equivalent(r, try parse(other, .uri, .uri), .whole));
    };
}

test "URIs that only look alike are not equivalent" {
    for ([_][2][]const u8{
        // A reserved character is not its encoding, and nothing is decoded twice.
        .{ "http://a/b/c", "http://a/b%2Fc" },
        .{ "http://a/b/../c", "http://a/b%2F..%2Fc" },
        .{ "http://a/b?c", "http://a/b%3Fc" },
        .{ "http://a/b;c", "http://a/b%3Bc" },
        .{ "http://a/%2E", "http://a/%252E" },
        .{ "http://a/~", "http://a/%257E" },
        .{ "http://a/%2525", "http://a/%25" },
        .{ "http://a/", "http://a%2F" },
        .{ "http://u:p@a/", "http://u%3Ap@a/" },
        .{ "http://a:81/", "http://a%3A81/" },
        // A userinfo counts, an empty one too, and so does its case.
        .{ "http://a/", "http://u@a/" },
        .{ "http://a/", "http://@a/" },
        .{ "http://u@a/", "http://U@a/" },
        .{ "http://a@b/", "http://b@a/" },
        // The case of a path, a query and a fragment.
        .{ "http://a/b", "http://a/B" },
        .{ "http://a/?b", "http://a/?B" },
        .{ "http://a/#b", "http://a/#B" },
        // RFC 3986 §6.2.3: a delimiter with nothing behind it counts.
        .{ "http://example.com/", "http://example.com/?" },
        .{ "http://example.com/", "http://example.com/#" },
        // §6.2.4's `/data` and `/data/`, and an empty segment.
        .{ "http://example.com/data", "http://example.com/data/" },
        .{ "http://a/b/c", "http://a/b//c" },
        .{ "http://a/b/..", "http://a/b" },
        .{ "http://a/...", "http://a/" },
        // Another scheme, its port, and another spelling of a port.
        .{ "http://a/", "https://a/" },
        .{ "http://a:443/", "https://a:443/" },
        .{ "http://a/", "http://a:443/" },
        .{ "http://a/", "http://a:080/" },
        // Hosts by another name.
        .{ "http://a.example/", "http://a.example./" },
        .{ "http://[::1]/", "http://[0::1]/" },
        .{ "file:///b", "file://localhost/b" },
        .{ "file:///b", "file:/b" },
        .{ "http://a/\xc3\xa9", "http://a/%C3%A9" },
        // What only the scheme knows, and a path that is no hierarchy.
        .{ "mailto:Joe@Example.COM", "mailto:Joe@example.com" },
        .{ "urn:a/./b", "urn:a/b" },
        .{ "foo:a", "foo:/a" },
        .{ "foo:", "foo:/" },
    }) |pair| {
        errdefer std.debug.print("for \"{s}\" and \"{s}\"\n", .{ pair[0], pair[1] });
        const a = try parse(pair[0], .uri, .iri);
        const b = try parse(pair[1], .uri, .iri);
        try testing.expect(!uri.equivalent(a, b, .whole));
        try testing.expect(!uri.equivalent(b, a, .whole));
        var first: [64]u8 = undefined;
        var second: [64]u8 = undefined;
        try testing.expect(!std.mem.eql(u8, try normal(pair[0], &first), try normal(pair[1], &second)));
    }
}

test "a caller says how much of two URIs counts, and what has no scheme equals nothing" {
    const a = try parse("https://a.example/a%2fb?q=1#x", .uri, .uri);
    const other_fragment = try parse("https://a.example/a%2Fb?q=1#y", .uri, .uri);
    const other_query = try parse("https://a.example/a%2Fb", .uri, .uri);
    const other_path = try parse("https://a.example/a/b?q=1#x", .uri, .uri);
    try testing.expect(!uri.equivalent(a, other_fragment, .whole));
    try testing.expect(uri.equivalent(a, other_fragment, .without_fragment));
    try testing.expect(!uri.equivalent(a, other_query, .without_fragment));
    try testing.expect(uri.equivalent(a, other_query, .without_query));
    try testing.expect(!uri.equivalent(a, other_path, .without_query));
    const relative = try parse("//a.example/a", .reference, .uri);
    try testing.expect(!uri.equivalent(relative, relative, .whole));
    try testing.expect(!uri.equivalent(a, relative, .whole));
    var out: [64]u8 = undefined;
    try expect.failure(error.NotAbsolute, uri.normalize(relative, &out));
    // `https://a.example/a%2Fb?q=1#x` is 29 bytes.
    try testing.expectEqualStrings("https://a.example/a%2Fb?q=1#x", try uri.normalize(a, out[0..29]));
    try expect.failure(error.NoSpaceLeft, uri.normalize(a, out[0..28]));
}

test "comparing and normalizing agree on every pair of paths of five characters" {
    const count = 3 * 3 * 3 * 3 * 3;
    var texts: [count]["http://h/".len + 5]u8 = undefined;
    var forms: [count][16]u8 = undefined;
    var references: [count]uri.Reference = undefined;
    var normals: [count][]const u8 = undefined;
    for (0..count) |i| {
        texts[i] = "http://h/.....".*;
        var n = i;
        for (texts[i]["http://h/".len..]) |*c| {
            c.* = "/.a"[n % 3];
            n /= 3;
        }
        references[i] = try parse(&texts[i], .uri, .uri);
        normals[i] = try uri.normalize(references[i], &forms[i]);
    }
    for (references, normals) |a, x| for (references, normals) |b, y| {
        errdefer std.debug.print("for \"{s}\" and \"{s}\"\n", .{ x, y });
        try expect.equal(std.mem.eql(u8, x, y), uri.equivalent(a, b, .whole));
    };
}

fn anyPair(_: void, case: *shakedown.Case) !void {
    const alike = [_][]const u8{
        "http://a/b",                 "HTTP://A:80/%62",      "http://a:/c/../b", "http://a/b?#", "http://u@a/b",
        "http://a/%2E%2E/b/",         "http://a",             "http://a/",        "http://a/%2F", "http://a/%252F",
        "foo:/.//b",                  "foo:/a/..//b",         "foo:a/../b",       "foo:b",        "http://[::A]/?q#f",
        "http://a/\xc3\xa9?\xc3\xa9", "http://a/%C3%A9/./..",
    };
    var buffers: [2][96]u8 = undefined;
    var forms: [2][97]u8 = undefined;
    const a_text = shakedown.gen.mutated(case.source, &buffers[0], &alike);
    const b_text = shakedown.gen.mutated(case.source, &buffers[1], &alike);
    const a = parse(a_text, .uri, .iri) catch return;
    const b = parse(b_text, .uri, .iri) catch return;
    const x = try uri.normalize(a, forms[0][0 .. a_text.len + 1]);
    const y = try uri.normalize(b, forms[1][0 .. b_text.len + 1]);
    const same = uri.equivalent(a, b, .whole);
    try expect.equal(same, uri.equivalent(b, a, .whole));
    try expect.equal(same, std.mem.eql(u8, x, y));
    // To compare less is to compare URIs without those parts.
    var bare = [2]uri.Reference{ a, b };
    for (&bare) |*r| r.fragment = null;
    try expect.equal(uri.equivalent(bare[0], bare[1], .whole), uri.equivalent(a, b, .without_fragment));
    for (&bare) |*r| r.query = null;
    try expect.equal(uri.equivalent(bare[0], bare[1], .whole), uri.equivalent(a, b, .without_query));
    // A URI is its own normal form's equal, and that form is a URI whose normal form it is.
    const form = try parse(x, .uri, .iri);
    try testing.expect(uri.equivalent(a, form, .whole));
    var again: [98]u8 = undefined;
    try testing.expectEqualStrings(x, try uri.normalize(form, &again));
}

test "property: comparing is symmetric and says what the normal forms say, and a URI equals its own" {
    try shakedown.check(testing.allocator, {}, anyPair, .{ .cases = 8000, .seed = 0x6230 });
}
