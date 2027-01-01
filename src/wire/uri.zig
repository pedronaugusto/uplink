//! URIs and IRIs, strictly: RFC 3986's generic syntax with every component's grammar, and RFC
//! 3987's IRIs, which allow `ucschar` in every component and `iprivate` in the query. The family's
//! one URI recognizer: JSON Schema's `uri`, `uri-reference`, `iri` and `iri-reference` formats are
//! `check`, and `$id` and `$ref` resolve through `resolve`. Two URIs are compared under §6.2's
//! normalization by `equivalent`, and `normalize` writes the form they are compared in. Sans I/O and
//! allocation-free; it reads only the text it is given.
//!
//! Every slice in a `Reference` (and its `Authority` and `Host`) points into the text it was parsed
//! from: a caller may compute a component's offset as `component.ptr - text.ptr`.
const std = @import("std");
const aegis = @import("aegis");

/// RFC 3986's characters, or RFC 3987's: UTF-8, `ucschar` in every component, `iprivate` in the
/// query.
pub const Charset = enum { uri, iri };

/// The production a text must be.
pub const Form = enum {
    /// `URI`: a scheme, a fragment allowed. JSON Schema's `uri` (`iri` in the IRI charset).
    uri,
    /// `URI-reference`: a `URI` or a `relative-ref`. JSON Schema's `uri-reference`.
    reference,
    /// `absolute-URI`: a scheme and no fragment (a base URI).
    absolute,
    /// `relative-ref`: no scheme.
    relative,
};

pub const Host = union(enum) {
    /// An RFC 3986 `IPv6address`, without its brackets.
    ipv6: []const u8,
    /// An `IPvFuture` (`v1.x`), without its brackets.
    ipv_future: []const u8,
    /// An `IPv4address`: four dec-octets, no leading zeros.
    ipv4: [4]u8,
    /// A `reg-name` (`ireg-name` in the IRI charset), possibly empty.
    name: []const u8,
};

pub const Authority = struct {
    /// The userinfo before `@`, without the `@`.
    userinfo: ?[]const u8,
    host: Host,
    /// The host as written, brackets and all.
    host_text: []const u8,
    /// The digits after `:`, possibly none (`http://a:/` has an empty port).
    port: ?[]const u8,
};

/// A reference taken apart. Every slice points into the text it was parsed from. `authority` is
/// present after `//`; `query` and `fragment` are present after `?` and `#`, possibly empty.
pub const Reference = struct {
    scheme: ?[]const u8 = null,
    authority: ?Authority = null,
    path: []const u8 = "",
    query: ?[]const u8 = null,
    fragment: ?[]const u8 = null,

    /// The narrowest production it is: `absolute`, `uri`, or `relative`.
    pub fn form(r: Reference) Form {
        if (r.scheme == null) return .relative;
        return if (r.fragment == null) .absolute else .uri;
    }

    /// RFC 3986 §5.3's recomposition: the text it was parsed from.
    pub fn format(r: Reference, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (r.scheme) |s| try w.print("{s}:", .{s});
        if (r.authority) |a| {
            try w.writeAll("//");
            if (a.userinfo) |u| try w.print("{s}@", .{u});
            try w.writeAll(a.host_text);
            if (a.port) |p| try w.print(":{s}", .{p});
        }
        try w.writeAll(r.path);
        if (r.query) |q| try w.print("?{s}", .{q});
        if (r.fragment) |f| try w.print("#{s}", .{f});
    }
};

pub const ParseError = error{Invalid};

/// Where reading stopped, and what was expected there.
pub const Diagnostic = struct {
    offset: usize = 0,
    expected: []const u8 = "",
};

// Character classes.

const Set = std.bit_set.Static(128);

fn set(comptime chars: []const u8) Set {
    var s: Set = .empty;
    for (chars) |c| s.set(c);
    return s;
}

fn merge(comptime sets: []const Set) Set {
    var s: Set = .empty;
    for (sets) |x| s.setUnion(x);
    return s;
}

const alpha = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
const digit = set("0123456789");
const unreserved = merge(&.{ alpha, digit, set("-._~") });
const sub_delims = set("!$&'()*+,;=");
const pchar = merge(&.{ unreserved, sub_delims, set(":@") });
const query_chars = merge(&.{ pchar, set("/?") });
const userinfo_chars = merge(&.{ unreserved, sub_delims, set(":") });
const reg_name_chars = merge(&.{ unreserved, sub_delims });
const segment_nz_nc = merge(&.{ unreserved, sub_delims, set("@") });
const scheme_chars = merge(&.{ alpha, digit, set("+-.") });

/// RFC 3987's `ucschar`: every plane's characters but its last two, from U+A0, less the
/// surrogates, the noncharacters U+FDD0-FDEF, and the private use areas (`iprivate`).
fn ucschar(c: u21) bool {
    return switch (c) {
        0xA0...0xD7FF, 0xF900...0xFDCF, 0xFDF0...0xFFEF => true,
        // Planes 1 to 13 but each plane's last two; plane 14 from U+E1000.
        0x10000...0xDFFFF => (c & 0xFFFF) <= 0xFFFD,
        0xE1000...0xEFFFD => true,
        else => false,
    };
}

/// RFC 3987's `iprivate`: the private use areas.
fn iprivate(c: u21) bool {
    return switch (c) {
        0xE000...0xF8FF, 0xF0000...0xFFFFD, 0x100000...0x10FFFD => true,
        else => false,
    };
}

/// The bidi formatting characters RFC 3987 §4.1 forbids in an IRI.
fn bidiFormatting(c: u21) bool {
    return c == 0x200E or c == 0x200F or (c >= 0x202A and c <= 0x202E);
}

const Reader = struct {
    text: []const u8,
    charset: Charset,
    diagnostic: ?*Diagnostic,

    fn fail(r: *const Reader, at: usize, expected: []const u8) ParseError {
        if (r.diagnostic) |d| d.* = .{ .offset = at, .expected = expected };
        return error.Invalid;
    }

    /// Checks `s` (at `start` in the text) holds only `allowed`, percent-encodings and, in the IRI
    /// charset, `ucschar` (and `iprivate` where `private`).
    fn chars(r: *const Reader, start: usize, s: []const u8, comptime allowed: Set, private: bool, expected: []const u8) ParseError!void {
        var i: usize = 0;
        while (i < s.len) {
            const c = s[i];
            if (c == '%') {
                if (i + 2 >= s.len or !std.ascii.isHex(s[i + 1]) or !std.ascii.isHex(s[i + 2])) return r.fail(start + i, "two hex digits after '%'");
                i += 3;
                continue;
            }
            if (c < 0x80) {
                if (!allowed.isSet(c)) return r.fail(start + i, expected);
                i += 1;
                continue;
            }
            if (r.charset == .uri) return r.fail(start + i, "ASCII: a URI has no other characters");
            const len = std.unicode.utf8ByteSequenceLength(c) catch return r.fail(start + i, "UTF-8");
            if (i + len > s.len) return r.fail(start + i, "UTF-8");
            const cp = decodeUtf8(s[i..][0..len]) catch return r.fail(start + i, "UTF-8");
            if (bidiFormatting(cp)) return r.fail(start + i, "no bidi formatting character");
            if (!(ucschar(cp) or (private and iprivate(cp)))) return r.fail(start + i, if (private) "ucschar or iprivate" else "ucschar");
            i += len;
        }
    }

    fn authority(r: *const Reader, start: usize, s: []const u8) ParseError!Authority {
        var a: Authority = .{ .userinfo = null, .host = undefined, .host_text = undefined, .port = null };
        var rest = s;
        var at = start;
        if (std.mem.findScalarLast(u8, rest, '@')) |i| {
            try r.chars(at, rest[0..i], userinfo_chars, false, "a userinfo character");
            a.userinfo = rest[0..i];
            rest = rest[i + 1 ..];
            at += i + 1;
        }
        // The port: after the last ':' that follows the host (an IPv6 literal holds colons).
        var host_end = rest.len;
        if (rest.len > 0 and rest[0] == '[') {
            const close = std.mem.findScalar(u8, rest, ']') orelse return r.fail(at, "']' closing the IP literal");
            host_end = close + 1;
            if (host_end < rest.len and rest[host_end] != ':') return r.fail(at + host_end, "':' and a port, or the authority's end");
        } else if (std.mem.findScalarLast(u8, rest, ':')) |i| host_end = i;
        if (host_end < rest.len) {
            const port = rest[host_end + 1 ..];
            for (port, 0..) |c, i| if (!std.ascii.isDigit(c)) return r.fail(at + host_end + 1 + i, "a port digit");
            a.port = port;
        }
        const host = rest[0..host_end];
        a.host_text = host;
        a.host = try r.hostOf(at, host);
        return a;
    }

    fn hostOf(r: *const Reader, at: usize, host: []const u8) ParseError!Host {
        if (host.len > 0 and host[0] == '[') {
            const inner = host[1 .. host.len - 1];
            if (inner.len > 0 and (inner[0] == 'v' or inner[0] == 'V')) {
                const dot = std.mem.findScalar(u8, inner, '.') orelse return r.fail(at + 1, "'.' in an IPvFuture");
                if (dot < 2) return r.fail(at + 2, "a hex digit after 'v'");
                for (inner[1..dot], 0..) |c, i| if (!std.ascii.isHex(c)) return r.fail(at + 2 + i, "a hex digit");
                if (dot + 1 == inner.len) return r.fail(at + 1 + inner.len, "a character after '.'");
                for (inner[dot + 1 ..], 0..) |c, i| {
                    if (c >= 0x80 or !userinfo_chars.isSet(c)) return r.fail(at + 2 + dot + i, "an IPvFuture character");
                }
                return .{ .ipv_future = inner };
            }
            if (!ipv6(inner)) return r.fail(at + 1, "an IPv6 address (no zone identifier)");
            return .{ .ipv6 = inner };
        }
        if (ipv4(host)) |octets| return .{ .ipv4 = octets };
        try r.chars(at, host, reg_name_chars, false, "a host character");
        return .{ .name = host };
    }
};

/// RFC 3986's `dec-octet`: 0 to 255, no leading zero.
fn decOctet(s: []const u8) ?u8 {
    if (s.len == 0 or s.len > 3) return null;
    for (s) |c| if (!std.ascii.isDigit(c)) return null;
    if (s.len > 1 and s[0] == '0') return null;
    const v = std.fmt.parseInt(u16, s, 10) catch return null;
    return if (v > 255) null else @intCast(v);
}

/// RFC 3986's `IPv4address`.
fn ipv4(s: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var parts = std.mem.splitScalar(u8, s, '.');
    var i: usize = 0;
    while (parts.next()) |part| : (i += 1) {
        if (i == 4) return null;
        out[i] = decOctet(part) orelse return null;
    }
    return if (i == 4) out else null;
}

fn h16(s: []const u8) bool {
    if (s.len == 0 or s.len > 4) return false;
    for (s) |c| if (!std.ascii.isHex(c)) return false;
    return true;
}

/// RFC 3986's `IPv6address`, all nine of its forms: eight groups of `h16` (the last two possibly an
/// IPv4 address), or fewer with one `::` standing for the rest.
fn ipv6(s: []const u8) bool {
    if (s.len < 2) return false;
    const gap = std.mem.find(u8, s, "::");
    if (gap) |g| if (std.mem.findPos(u8, s, g + 1, "::") != null) return false;
    // The groups before and after the gap (or all of them, where there is none).
    const head = if (gap) |g| s[0..g] else s;
    const tail = if (gap) |g| s[g + 2 ..] else "";
    var groups: usize = 0;
    for ([_][]const u8{ head, tail }, 0..) |part, which| {
        if (part.len == 0) continue;
        var it = std.mem.splitScalar(u8, part, ':');
        while (it.next()) |g| {
            const last = it.peek() == null and (which == 1 or gap == null);
            if (last and std.mem.findScalar(u8, g, '.') != null) {
                if (ipv4(g) == null) return false;
                groups += 2;
            } else {
                if (!h16(g)) return false;
                groups += 1;
            }
        }
    }
    if (gap == null) return groups == 8;
    // `::` stands for at least one group.
    return groups <= 7;
}

/// Takes `text` apart as `form` in `charset`, or refuses it with where and why in `diagnostic`.
pub fn parse(text: aegis.input.Untrusted([]const u8), form: Form, charset: Charset, diagnostic: ?*Diagnostic) ParseError!Reference {
    const s = text.readForParse();
    const r: Reader = .{ .text = s, .charset = charset, .diagnostic = diagnostic };
    var out: Reference = .{};
    // The fragment and the query, from the first '#' and the first '?' before it.
    var rest = s;
    if (std.mem.findScalar(u8, rest, '#')) |h| {
        out.fragment = rest[h + 1 ..];
        try r.chars(h + 1, out.fragment.?, query_chars, false, "a fragment character");
        rest = rest[0..h];
    }
    if (std.mem.findScalar(u8, rest, '?')) |q| {
        out.query = rest[q + 1 ..];
        try r.chars(q + 1, out.query.?, query_chars, true, "a query character");
        rest = rest[0..q];
    }
    // The scheme: letters first, up to a ':' before any '/'.
    var at: usize = 0;
    if (rest.len > 0 and rest[0] < 0x80 and alpha.isSet(rest[0])) {
        var i: usize = 1;
        while (i < rest.len and rest[i] < 0x80 and scheme_chars.isSet(rest[i])) i += 1;
        if (i < rest.len and rest[i] == ':') {
            out.scheme = rest[0..i];
            rest = rest[i + 1 ..];
            at = i + 1;
        }
    }
    switch (form) {
        .uri, .absolute => if (out.scheme == null) return r.fail(0, "a scheme and ':'"),
        .relative => if (out.scheme != null) return r.fail(0, "no scheme"),
        .reference => {},
    }
    if (form == .absolute and out.fragment != null) return r.fail(s.len - out.fragment.?.len - 1, "no fragment");
    // The authority after "//", to the path's first '/'.
    if (std.mem.startsWith(u8, rest, "//")) {
        const end = std.mem.findScalarPos(u8, rest, 2, '/') orelse rest.len;
        out.authority = try r.authority(at + 2, rest[2..end]);
        at += end;
        rest = rest[end..];
    }
    out.path = rest;
    // The path: segments of `pchar`; without a scheme or an authority the first segment has no ':'
    // (`path-noscheme`), and without an authority it does not begin with "//".
    if (out.authority == null and std.mem.startsWith(u8, rest, "//")) return r.fail(at, "a path not beginning with \"//\"");
    var segments = std.mem.splitScalar(u8, rest, '/');
    var offset = at;
    var first = true;
    while (segments.next()) |segment| {
        const relative_first = first and out.scheme == null and out.authority == null and segment.len > 0;
        if (relative_first) {
            try r.chars(offset, segment, segment_nz_nc, false, "a first segment with no ':' (a relative path)");
        } else {
            try r.chars(offset, segment, pchar, false, "a path character");
        }
        offset += segment.len + 1;
        first = false;
    }
    return out;
}

/// Whether `text` is exactly the production `form` in `charset`: JSON Schema's `uri` (`.uri`,
/// `.uri`), `uri-reference` (`.reference`, `.uri`), `iri` (`.uri`, `.iri`) and `iri-reference`
/// (`.reference`, `.iri`).
pub fn check(text: []const u8, form: Form, charset: Charset) bool {
    _ = parse(.init(text), form, charset, null) catch return false;
    return true;
}

/// A reference's five parts by RFC 3986 Appendix B's expression, none of them checked. Each slice
/// points into the text split.
pub const Split = struct {
    /// Before the first ':', when no '/', '?' or '#' comes first and it is not empty.
    scheme: ?[]const u8 = null,
    /// After "//", to the first '/', '?' or '#'.
    authority: ?[]const u8 = null,
    path: []const u8 = "",
    /// After the first '?' before any '#', to the '#'.
    query: ?[]const u8 = null,
    /// After the first '#'.
    fragment: ?[]const u8 = null,
};

/// `text` split by Appendix B's `^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?`, which
/// every string matches: the split a lenient reader starts from, before checks of its own.
pub fn split(text: []const u8) Split {
    var out: Split = .{};
    var at: usize = 0;
    if (std.mem.findAny(u8, text, ":/?#")) |i| if (i > 0 and text[i] == ':') {
        out.scheme = text[0..i];
        at = i + 1;
    };
    if (std.mem.startsWith(u8, text[at..], "//")) {
        const end = std.mem.findAnyPos(u8, text, at + 2, "/?#") orelse text.len;
        out.authority = text[at + 2 .. end];
        at = end;
    }
    const path_end = std.mem.findAnyPos(u8, text, at, "?#") orelse text.len;
    out.path = text[at..path_end];
    at = path_end;
    if (at < text.len and text[at] == '?') {
        const end = std.mem.findScalarPos(u8, text, at, '#') orelse text.len;
        out.query = text[at + 1 .. end];
        at = end;
    }
    if (at < text.len) out.fragment = text[at + 1 ..];
    return out;
}

pub const ResolveError = error{
    /// The base, or what is to be normalized, has no scheme: it has to be a `URI`.
    NotAbsolute,
    /// The result does not fit `out`.
    NoSpaceLeft,
};

/// The target RFC 3986 §5.2.2 makes of `reference` against `base` (a `URI`, its fragment
/// dropped), dot segments removed by §5.2.4, recomposed by §5.3 into `out`. No normalization beyond
/// §5.2's: case and percent-encodings stay as written.
pub fn resolve(base: Reference, reference: Reference, out: []u8) ResolveError![]u8 {
    if (base.scheme == null) return error.NotAbsolute;
    var w: Out = .{ .buffer = out };
    const r = reference;
    // T.scheme, T.authority, and where T.path and T.query come from.
    const scheme = r.scheme orelse base.scheme.?;
    try w.write(scheme);
    try w.write(":");
    var query: ?[]const u8 = r.query;
    const from_reference = r.scheme != null or r.authority != null;
    const authority = if (from_reference) r.authority else base.authority;
    const path_start = blk: {
        if (from_reference) {
            if (r.authority) |a| try w.authority(a);
            const start = w.end;
            try w.write(r.path);
            break :blk start;
        }
        if (base.authority) |a| try w.authority(a);
        const start = w.end;
        if (r.path.len == 0) {
            try w.write(base.path);
            if (r.query == null) query = base.query;
        } else if (r.path[0] == '/') {
            try w.write(r.path);
        } else {
            // §5.2.3's merge: the base path up to its last '/', or "/" where the base has an
            // authority and no path.
            if (base.authority != null and base.path.len == 0) {
                try w.write("/");
            } else if (std.mem.findScalarLast(u8, base.path, '/')) |slash| {
                try w.write(base.path[0 .. slash + 1]);
            }
            try w.write(r.path);
        }
        break :blk start;
    };
    w.end = path_start + removeDotSegments(w.buffer[path_start..w.end]);
    // §3.3: with no authority the path cannot begin with "//", which would read back as an
    // authority (`urn:a:b` and `/.//` give the path "//"). The URL Standard's answer, which
    // removing dot segments takes back to the same path: "/." before it.
    if (authority == null and std.mem.startsWith(u8, w.buffer[path_start..w.end], "//")) try w.insert(path_start, "/.");
    if (query) |q| {
        try w.write("?");
        try w.write(q);
    }
    if (r.fragment) |f| {
        try w.write("#");
        try w.write(f);
    }
    return w.buffer[0..w.end];
}

/// How much of two URIs `equivalent` compares.
pub const Extent = enum {
    /// All of them.
    whole,
    /// All before the fragment, which is never sent: what two requests ask for.
    without_fragment,
    /// All before the query: RFC 9449's `htu`.
    without_query,
};

/// Whether `a` and `b`, each a `URI`, are the same under RFC 3986 §6.2.2's and §6.2.3's
/// normalization, which is RFC 9110 §4.2.3's for `http`. Equal are:
///
/// - a scheme and a host in capitals and in small letters, and the hex digits of an encoding;
/// - an unreserved character (a letter, a digit, `-`, `.`, `_`, `~`) and its encoding, `%7E` and `~`;
/// - a path with `.` and `..` segments, encoded ones too, and the path they lead to;
/// - no port, an empty one, and the scheme's own: 80 for `http` and `ws`, 443 for `https` and `wss`;
/// - after an authority, no path and `/`.
///
/// Nothing else is: `false` may be said of two names of one resource. Not equal are:
///
/// - any other character and its encoding, `/` and `%2F` above all, and a character past ASCII and
///   its encoding. An encoding is undone once: `%252E` is not `%2E`;
/// - a userinfo and none, an empty one included; its letters have their case;
/// - an empty query or fragment and none, and a path with a `/` at its end and one without;
/// - an IP address in two spellings (`[::1]` and `[0::1]`), a name with a dot at its end and without,
///   a name's Unicode and its `xn--` form, a port with zeros before it (`080`);
/// - dot segments in a path that does not begin with `/` (`urn:a/./b`), which is no hierarchy;
/// - what a scheme's own rules add: the case of `mailto:`'s host, `file://localhost/` and `file:///`.
///
/// As the target of an `OPTIONS` request no path is not `/` (RFC 9110 §4.2.3): a caller that compares
/// those sees to it. A reference without a scheme names nothing until it is resolved, and equals
/// nothing, itself included.
pub fn equivalent(a: Reference, b: Reference, extent: Extent) bool {
    const scheme = a.scheme orelse return false;
    if (!sameText(scheme, b.scheme orelse return false, .lower)) return false;
    if (a.authority) |x| {
        if (!sameAuthority(scheme, x, b.authority orelse return false)) return false;
    } else if (b.authority != null) return false;
    if (!samePath(a, b)) return false;
    if (extent == .without_query) return true;
    if (!samePart(a.query, b.query)) return false;
    return extent == .without_fragment or samePart(a.fragment, b.fragment);
}

/// The normal form of `r`, a `URI`, written to `out`: two URIs are `equivalent` as a whole exactly
/// where these are the same bytes. Scheme and host in small letters, hex digits in capitals, no
/// unreserved character encoded, no dot segments, no default port, `/` for an empty path after an
/// authority. One byte more than the URI's own text is always room enough.
pub fn normalize(r: Reference, out: []u8) ResolveError![]u8 {
    const scheme = r.scheme orelse return error.NotAbsolute;
    var w: Out = .{ .buffer = out };
    try w.normal(scheme, .lower);
    try w.write(":");
    if (r.authority) |a| {
        try w.write("//");
        if (a.userinfo) |u| {
            try w.normal(u, .kept);
            try w.write("@");
        }
        try w.normal(a.host_text, .lower);
        if (ownPort(scheme, a.port)) |p| {
            try w.write(":");
            try w.write(p);
        }
    }
    const path_start = w.end;
    if (r.path.len == 0 and r.authority != null) try w.write("/") else try w.normal(r.path, .kept);
    if (isRooted(r)) {
        w.end = path_start + removeDotSegments(w.buffer[path_start..w.end]);
        // As in `resolve`: "/." before a path that would read back as an authority (§3.3).
        if (r.authority == null and std.mem.startsWith(u8, w.buffer[path_start..w.end], "//")) try w.insert(path_start, "/.");
    }
    if (r.query) |q| {
        try w.write("?");
        try w.normal(q, .kept);
    }
    if (r.fragment) |f| {
        try w.write("#");
        try w.normal(f, .kept);
    }
    return w.buffer[0..w.end];
}

/// Whether a component's letters have their case, or are all taken as small ones.
const Letters = enum { kept, lower };

/// A component's characters as they are compared: an unreserved one that was encoded is itself, and
/// any other encoding is its octet with `Units.encoded` set, which no character is.
const Units = struct {
    text: []const u8,
    letters: Letters,
    at: usize = 0,

    const encoded = 0x100;

    fn next(u: *Units) ?u16 {
        if (u.at == u.text.len) return null;
        const written = u.text[u.at];
        const octet = octetOf(u.text[u.at..]) orelse {
            u.at += 1;
            return u.cased(written);
        };
        u.at += 3;
        if (octet < 0x80 and unreserved.isSet(octet)) return u.cased(octet);
        return encoded | @as(u16, octet);
    }

    fn cased(u: *const Units, c: u8) u8 {
        return switch (u.letters) {
            .kept => c,
            .lower => std.ascii.toLower(c),
        };
    }
};

/// The octet of the percent-encoding `s` begins with; null where it begins with none.
fn octetOf(s: []const u8) ?u8 {
    if (s.len < 3 or s[0] != '%') return null;
    const high = std.fmt.charToDigit(s[1], 16) catch return null;
    const low = std.fmt.charToDigit(s[2], 16) catch return null;
    return high * 16 + low;
}

fn sameText(a: []const u8, b: []const u8, letters: Letters) bool {
    var x: Units = .{ .text = a, .letters = letters };
    var y: Units = .{ .text = b, .letters = letters };
    while (x.next()) |unit| if (unit != (y.next() orelse return false)) return false;
    return y.next() == null;
}

/// Whether two parts that may be absent are both absent, or the same.
fn samePart(a: ?[]const u8, b: ?[]const u8) bool {
    const x = a orelse return b == null;
    return sameText(x, b orelse return false, .kept);
}

fn sameAuthority(scheme: []const u8, a: Authority, b: Authority) bool {
    return samePart(a.userinfo, b.userinfo) and sameText(a.host_text, b.host_text, .lower) and
        samePart(ownPort(scheme, a.port), ownPort(scheme, b.port));
}

/// The port where it says more than the scheme does; null for an empty one and the scheme's own.
fn ownPort(scheme: []const u8, port: ?[]const u8) ?[]const u8 {
    const p = port orelse return null;
    if (p.len == 0) return null;
    const defaults = [_][2][]const u8{ .{ "http", "80" }, .{ "https", "443" }, .{ "ws", "80" }, .{ "wss", "443" } };
    for (defaults) |d| if (std.ascii.eqlIgnoreCase(scheme, d[0])) return if (std.mem.eql(u8, p, d[1])) null else p;
    return p;
}

/// Whether the path is one of segments from a root, where "." and ".." mean something.
fn isRooted(r: Reference) bool {
    return if (r.path.len == 0) r.authority != null else r.path[0] == '/';
}

fn samePath(a: Reference, b: Reference) bool {
    if (isRooted(a) != isRooted(b)) return false;
    if (!isRooted(a)) return sameText(a.path, b.path, .kept);
    var x: Segments = .of(a.path);
    var y: Segments = .of(b.path);
    while (x.next()) |segment| if (!sameText(segment, y.next() orelse return false, .kept)) return false;
    return y.next() == null;
}

/// The segments `removeDotSegments` leaves of a path that begins with '/', the last first: from the
/// end a ".." says how many segments before it are gone, and no buffer is needed.
const Segments = struct {
    /// The path after its first '/', less the segments walked; null when all are.
    rest: ?[]const u8,
    /// How many of the segments ahead a ".." takes away.
    gone: usize = 0,
    /// Whether the path's last segment is still to come.
    last: bool = true,

    fn of(path: []const u8) Segments {
        return .{ .rest = if (path.len == 0) path else path[1..] };
    }

    fn next(s: *Segments) ?[]const u8 {
        while (s.rest) |rest| {
            const slash = std.mem.findScalarLast(u8, rest, '/');
            const segment = if (slash) |i| rest[i + 1 ..] else rest;
            s.rest = if (slash) |i| rest[0..i] else null;
            const last = s.last;
            s.last = false;
            const dots = dotsOf(segment);
            if (dots != 0) {
                if (dots == 2) s.gone += 1;
                // The path ends with the '/' before it.
                if (last) return "";
            } else if (s.gone > 0) {
                s.gone -= 1;
            } else return segment;
        }
        return null;
    }
};

/// 1 for the segment ".", 2 for "..", encoded or not; 0 for any other.
fn dotsOf(segment: []const u8) u8 {
    var units: Units = .{ .text = segment, .letters = .kept };
    var n: u8 = 0;
    while (units.next()) |unit| : (n += 1) if (n == 2 or unit != '.') return 0;
    return n;
}

const Out = struct {
    buffer: []u8,
    end: usize = 0,

    fn write(o: *Out, s: []const u8) ResolveError!void {
        if (s.len > o.buffer.len - o.end) return error.NoSpaceLeft;
        @memcpy(o.buffer[o.end..][0..s.len], s);
        o.end += s.len;
    }

    /// Writes the component `s` in its normal form.
    fn normal(o: *Out, s: []const u8, letters: Letters) ResolveError!void {
        const hex = "0123456789ABCDEF";
        var units: Units = .{ .text = s, .letters = letters };
        while (units.next()) |unit| {
            const octet: u8 = @truncate(unit);
            if (unit < Units.encoded) try o.write(&.{octet}) else try o.write(&.{ '%', hex[octet >> 4], hex[octet & 15] });
        }
    }

    /// Puts `s` at `at`, moving what follows it.
    fn insert(o: *Out, at: usize, s: []const u8) ResolveError!void {
        if (s.len > o.buffer.len - o.end) return error.NoSpaceLeft;
        @memmove(o.buffer[at + s.len .. o.end + s.len], o.buffer[at..o.end]);
        @memcpy(o.buffer[at..][0..s.len], s);
        o.end += s.len;
    }

    fn authority(o: *Out, a: Authority) ResolveError!void {
        try o.write("//");
        if (a.userinfo) |u| {
            try o.write(u);
            try o.write("@");
        }
        try o.write(a.host_text);
        if (a.port) |p| {
            try o.write(":");
            try o.write(p);
        }
    }
};

/// RFC 3986 §5.2.4, in place: the path with its "." and ".." segments removed, its new length.
/// The output never outruns the input, so the one buffer holds both.
fn removeDotSegments(path: []u8) usize {
    var in: usize = 0; // the input buffer's start
    var len = path.len; // the input buffer's end
    var out: usize = 0;
    while (in < len) {
        const rest = path[in..len];
        if (std.mem.startsWith(u8, rest, "../")) {
            in += 3;
        } else if (std.mem.startsWith(u8, rest, "./")) {
            in += 2;
        } else if (std.mem.startsWith(u8, rest, "/./")) {
            in += 2;
        } else if (std.mem.eql(u8, rest, "/.")) {
            // "/." at the end is replaced by "/".
            in += 1;
            path[in] = '/';
            len = in + 1;
        } else if (std.mem.startsWith(u8, rest, "/../") or std.mem.eql(u8, rest, "/..")) {
            if (rest.len == 3) {
                in += 2;
                path[in] = '/';
                len = in + 1;
            } else in += 3;
            // The last segment of the output goes, with the '/' before it.
            out = if (std.mem.findScalarLast(u8, path[0..out], '/')) |slash| slash else 0;
        } else if (std.mem.eql(u8, rest, ".") or std.mem.eql(u8, rest, "..")) {
            in = len;
        } else {
            // The first segment, its '/' with it, moves to the output.
            const next = std.mem.findScalarPos(u8, path[0..len], in + 1, '/') orelse len;
            @memmove(path[out..][0 .. next - in], path[in..next]);
            out += next - in;
            in = next;
        }
    }
    return out;
}

/// The code point of a sequence of two to four bytes, as `utf8ByteSequenceLength` measured it.
fn decodeUtf8(bytes: []const u8) !u21 {
    return switch (bytes.len) {
        2 => std.unicode.utf8Decode2(bytes[0..2].*),
        3 => std.unicode.utf8Decode3(bytes[0..3].*),
        4 => std.unicode.utf8Decode4(bytes[0..4].*),
        else => error.Utf8InvalidStartByte,
    };
}
