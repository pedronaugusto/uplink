//! The answer whose bytes are there to be read from any place in them: a
//! page in memory, a file, or a source of the caller's own. A `GET` or
//! `HEAD` for it is answered with the conditions of RFC 9110 §13 in their
//! order (`If-Match`, `If-Unmodified-Since`, `If-None-Match`,
//! `If-Modified-Since`), and a `GET` with its byte ranges (`If-Range`; one,
//! or several as `multipart/byteranges`), as Go's `ServeContent` answers it.
//! No other method has ranges (§14.2): a `HEAD` is told of the whole.
//!
//! A `HEAD` reads nothing of the source. What the caller set on the response
//! before goes out with whichever answer it is.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Status = std.http.Status;
const wire = @import("uplink.wire");
const clock = @import("../span.zig");
const range = wire.range;
const Request = @import("Request.zig");
const Response = @import("Response.zig");

const Content = @This();

source: Source,
content_type: []const u8 = "application/octet-stream",
/// The coding `source`'s bytes are under already, sent as
/// `Content-Encoding`: the length, the ranges and the tag are the coded
/// bytes'. Whether the client takes the coding is for the caller to know.
coding: wire.coding.ContentCoding = .identity,
/// The entity tag, quotes included, `W/` before them for a weak one: bytes
/// that differ must have another. Null is a file's own, made of its size and
/// time, and none for any other source: without one no condition on a tag
/// holds but `*`.
etag: ?[]const u8 = null,
/// Sent as `Last-Modified`; null is a file's own time, and none for any
/// other source: conditions on a time are then passed over.
modified: ?wire.Second = null,
/// Sent as `Cache-Control` with a 200, its ranges and its 304, and with
/// nothing else: how long a refusal is kept is not said by this.
cache_control: ?[]const u8 = null,
/// Anything but 200, a page for what was not found say, is answered whole:
/// a condition or a range asks about what is there.
status: Status = .ok,

/// Where the bytes are.
pub const Source = union(enum) {
    /// In memory, until the handler returns.
    bytes: []const u8,
    /// In a file the caller keeps open, `stat` as it said of itself.
    file: struct { file: aegis.own.Unowned(Io.File), stat: Io.File.Stat },
    /// Wherever `At` reads them.
    at: *At,

    fn len(s: Source) u64 {
        return switch (s) {
            .bytes => |b| b.len,
            .file => |f| f.stat.size,
            .at => |a| a.length,
        };
    }
};

/// A source of the caller's own: a field of the type that has the bytes,
/// which its function finds by `@fieldParentPtr`.
pub const At = struct {
    /// How many bytes there are.
    length: u64,
    /// Read some of the bytes from `offset` on into `buffer`, at least one
    /// and as many as it likes; `offset` is under `length`, and `buffer` holds
    /// no more than what is left there. None says the source has ended before
    /// its length: the answer is cut.
    readFn: *const fn (a: *At, io: Io, offset: u64, buffer: []u8) anyerror!usize,
};

/// Answer `request` with the content. A tag that is none, or a field that
/// cannot be sent, is `InvalidHeader`, with nothing sent.
pub fn serve(c: Content, io: Io, request: *const Request, response: *Response) anyerror!void {
    var etag_buf: [Known.max_tag]u8 = undefined;
    const known: Known = try .of(c, &etag_buf);
    if (!wire.fields.isFieldValue(c.content_type)) return error.InvalidHeader;
    const asked = c.status == .ok and (request.method.eql(.get) or request.method.eql(.head));
    const judged: Judged = if (asked) known.judge(io, &request.headers) else .holds;
    if (judged == .fails) return refuse(io, response, .precondition_failed);

    if (known.etag) |etag| try response.header("ETag", etag);
    if (known.modified) |at| {
        var date_buf: [clock.http_date_len]u8 = undefined;
        if (clock.httpDateOf(at, &date_buf)) |date| try response.header("Last-Modified", date);
    }
    if (judged == .unchanged) {
        if (c.cache_control) |cc| try response.header("Cache-Control", cc);
        if (c.coding == .identity) response.standFor(c.content_type, c.source.len());
        response.status = .not_modified;
        return response.end(io);
    }
    const size = c.source.len();
    var spans: [range.max_ranges]range.Span = undefined;
    const ranges: range.Ranges = if (asked and request.method.eql(.get)) known.ranges(io, &request.headers, size, &spans) else .whole;
    if (asked) try response.header("Accept-Ranges", "bytes");
    if (ranges == .unsatisfiable) {
        var buf: [32]u8 = undefined;
        try response.header("Content-Range", std.mem.print(&buf, "bytes */{d}", .{size}) catch aegis.assert.never("a u64 has at most 20 digits"));
        return refuse(io, response, .range_not_satisfiable);
    }
    if (c.status == .ok) if (c.cache_control) |cc| try response.header("Cache-Control", cc);
    if (c.coding != .identity) try response.header("Content-Encoding", @tagName(c.coding));
    switch (ranges) {
        .unsatisfiable => unreachable, // unreachable: refused above
        .whole => {
            response.status = c.status;
            try response.header("Content-Type", c.content_type);
            return c.send(io, response, 0, size);
        },
        .some => |list| {
            response.status = .partial_content;
            if (list.len > 1) return c.multipart(io, response, list, size);
            var buf: [96]u8 = undefined;
            var w: Io.Writer = .fixed(&buf);
            range.writeContentRange(&w, list[0], size) catch aegis.assert.never("three u64s have at most 60 digits");
            try response.header("Content-Range", w.buffered());
            try response.header("Content-Type", c.content_type);
            return c.send(io, response, list[0].first, list[0].len());
        },
    }
}

/// What a request's conditions come to.
const Judged = enum {
    /// They hold, or there are none: the content is sent.
    holds,
    /// The client has it already: 304.
    unchanged,
    /// It is not what the client takes it for: 412.
    fails,
};

/// The tag and time the content goes by.
const Known = struct {
    etag: ?[]const u8,
    modified: ?wire.Second,

    /// A file's modification time to the nanosecond, for its tag.
    const Mtime = aegis.units.Instant(.real, .nanosecond, i96);

    /// The longest tag made of a file: its size, its time and a coding's name.
    const max_tag = 64;

    /// The content's own, or its file's: the tag made in `buffer`.
    fn of(c: Content, buffer: *[max_tag]u8) error{InvalidHeader}!Known {
        if (c.etag) |tag| if (!isTag(tag)) return error.InvalidHeader;
        var k: Known = .{ .etag = c.etag, .modified = c.modified };
        switch (c.source) {
            .bytes, .at => {},
            .file => |f| {
                // The time's bits in hex, big-endian: nothing reads them as a time. A coded
                // file may be as long and as old as the plain one: the coding tells them apart.
                if (k.etag == null) k.etag = std.mem.print(buffer, "\"{x}-{x}{s}{s}\"", .{
                    f.stat.size,
                    &Mtime.fromTimestamp(f.stat.mtime, .exact).encode(.big),
                    if (c.coding == .identity) "" else "-",
                    if (c.coding == .identity) "" else @tagName(c.coding),
                }) catch aegis.assert.never("a size and a time have at most 40 digits");
                // The last whole second, as HTTP dates name it; a file a calendar can
                // no longer hold is at its end.
                if (k.modified == null) k.modified = .fromTimestampClamped(f.stat.mtime, .down);
            },
        }
        return k;
    }

    /// RFC 9110 §13.2.2, in its order, for a `GET` or `HEAD`.
    fn judge(k: Known, io: Io, h: *const wire.fields.Headers) Judged {
        if (h.get("if-match") != null) {
            if (!k.named(h, "if-match", .strong)) return .fails;
        } else if (h.get("if-unmodified-since")) |v| {
            if (k.after(io, v)) |later| if (later) return .fails;
        }
        if (h.get("if-none-match") != null) {
            if (k.named(h, "if-none-match", .weak)) return .unchanged;
        } else if (h.get("if-modified-since")) |v| {
            if (k.after(io, v)) |later| if (!later) return .unchanged;
        }
        return .holds;
    }

    /// The ranges asked for that are to be answered.
    fn ranges(k: Known, io: Io, h: *const wire.fields.Headers, size: u64, spans: *[range.max_ranges]range.Span) range.Ranges {
        const wanted = h.get("range") orelse return .whole;
        if (h.get("if-range")) |condition| if (!k.stands(io, condition)) return .whole;
        return range.parse(wanted, size, spans);
    }

    const Strength = enum { strong, weak };

    /// Whether the entity tags of the field `name` have the content's or are
    /// `*`; `weak` compares without the `W/`, and `strong` never finds a weak
    /// one the same (RFC 9110 §8.8.3.2).
    fn named(k: Known, h: *const wire.fields.Headers, name: []const u8, strength: Strength) bool {
        var it = h.values(name);
        while (it.next()) |raw| {
            if (std.mem.eql(u8, raw, "*")) return true;
            const etag = k.etag orelse continue;
            if (strength == .strong and (isWeak(raw) or isWeak(etag))) continue;
            if (std.mem.eql(u8, opaqueOf(raw), opaqueOf(etag))) return true;
        }
        return false;
    }

    /// Whether the content changed after the date `text`; null when either
    /// time is not known.
    fn after(k: Known, io: Io, text: []const u8) ?bool {
        const modified = k.modified orelse return null;
        const since = clock.httpDate(std.mem.trim(u8, text, " \t"), clock.calendar(io)) orelse return null;
        return modified.compare(since) == .gt;
    }

    /// Whether `If-Range` lets the ranges stand: the tag, which must be a
    /// strong one, or the exact date, once its second is over. Within it the
    /// content may change again under the same date, so the date is no strong
    /// validator yet (RFC 9110 §13.1.5, §8.8.2.2); after it, only the client
    /// knows whether it had the content within that second, and is then not to
    /// ask by the date.
    fn stands(k: Known, io: Io, condition: []const u8) bool {
        const v = std.mem.trim(u8, condition, " \t");
        if (std.mem.startsWith(u8, v, "\"")) return std.mem.eql(u8, v, k.etag orelse return false);
        const modified = k.modified orelse return false;
        const now = clock.calendar(io);
        const date = clock.httpDate(v, now) orelse return false;
        return date.eql(modified) and modified.compare(now) == .lt;
    }
};

fn isWeak(etag: []const u8) bool {
    return std.mem.startsWith(u8, etag, "W/");
}

/// The tag without its `W/`.
fn opaqueOf(etag: []const u8) []const u8 {
    return if (isWeak(etag)) etag[2..] else etag;
}

/// Whether `text` is an entity tag (RFC 9110 §8.8.3).
fn isTag(text: []const u8) bool {
    const quoted = opaqueOf(text);
    if (quoted.len < 2 or quoted[0] != '"' or quoted[quoted.len - 1] != '"') return false;
    for (quoted[1 .. quoted.len - 1]) |c| if (c < 0x21 or c == '"' or c == 0x7f) return false;
    return true;
}

fn refuse(io: Io, response: *Response, status: Status) Response.Error!void {
    response.status = status;
    return response.send(io, "");
}

/// Send `len` bytes from `offset` on, their length declared; a `HEAD` is
/// answered with that alone, the source not read.
fn send(c: Content, io: Io, response: *Response, offset: u64, len: u64) anyerror!void {
    try response.setLength(len);
    if (response.head_only) return response.end(io);
    switch (c.source) {
        .bytes => |b| return response.send(io, b[@intCast(offset)..][0..@intCast(len)]),
        .file, .at => {},
    }
    try c.copyTo(io, try response.writer(io), offset, len);
    return response.end(io);
}

/// `len` bytes of the source from `offset` on, onto `w`.
fn copyTo(c: Content, io: Io, w: *Io.Writer, offset: u64, len: u64) anyerror!void {
    var at = offset;
    var left = len;
    while (left > 0) {
        const n: usize = switch (c.source) {
            .bytes => |b| return w.writeAll(b[@intCast(at)..][0..@intCast(left)]),
            .file => |f| read: {
                const part = try room(w, left);
                break :read try f.file.get().readPositional(io, &.{part}, at);
            },
            .at => |a| read: {
                const part = try room(w, left);
                const n = try a.readFn(a, io, at, part);
                aegis.assert.invariant(n <= part.len, "a source reads no more than its buffer holds");
                break :read n;
            },
        };
        if (n == 0) return error.ContentShrank;
        w.advance(n);
        at += n;
        left -= n;
    }
}

/// Where the next of `left` bytes are read to: `w`'s own buffer.
fn room(w: *Io.Writer, left: u64) Io.Writer.Error![]u8 {
    const free = try w.writableSliceGreedy(1);
    return free[0..@intCast(@min(free.len, left))];
}

/// Several ranges as `multipart/byteranges` (RFC 9110 §14.6), with its
/// length counted before the body is sent.
fn multipart(c: Content, io: Io, response: *Response, list: []const range.Span, size: u64) anyerror!void {
    var boundary_bytes: [12]u8 = undefined;
    io.random(&boundary_bytes);
    const boundary = std.fmt.bytesToHex(boundary_bytes, .lower);
    var type_buf: [64]u8 = undefined;
    try response.header("Content-Type", std.mem.print(&type_buf, "multipart/byteranges; boundary={s}", .{&boundary}) catch aegis.assert.never("the boundary has 24 digits"));
    var counted: Io.Writer.Discarding = .init(&.{});
    var total: u64 = 0;
    for (list) |span| {
        try c.partHead(&counted.writer, &boundary, span, size);
        total += span.len() + "\r\n".len;
    }
    try partsEnd(&counted.writer, &boundary);
    try response.setLength(total + counted.fullCount());
    const w = try response.writer(io);
    for (list) |span| {
        try c.partHead(w, &boundary, span, size);
        try c.copyTo(io, w, span.first, span.len());
        try w.writeAll("\r\n");
    }
    try partsEnd(w, &boundary);
    return response.end(io);
}

fn partHead(c: Content, w: *Io.Writer, boundary: []const u8, span: range.Span, size: u64) Io.Writer.Error!void {
    try w.print("--{s}\r\nContent-Type: {s}\r\nContent-Range: ", .{ boundary, c.content_type });
    try range.writeContentRange(w, span, size);
    try w.writeAll("\r\n\r\n");
}

fn partsEnd(w: *Io.Writer, boundary: []const u8) Io.Writer.Error!void {
    return w.print("--{s}--\r\n", .{boundary});
}

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;

fn headersOf(list: []const wire.fields.Field) wire.fields.Headers {
    return .init(list);
}

test "entity tags are told from what is none" {
    for ([_][]const u8{ "\"\"", "\"v1\"", "W/\"v1\"", "\"a,b'\\c\"", "\"caf\xc3\xa9\"" }) |tag| try testing.expect(isTag(tag));
    for ([_][]const u8{ "", "v1", "\"", "\"v1", "v1\"", "w/\"v1\"", "W/v1", "\"a b\"", "\"a\"b\"", "\"a\r\nX: y\"", "\"\x7f\"" }) |none| {
        try testing.expect(!isTag(none));
    }
}

test "conditions are judged in RFC 9110's order, by tag before time, weak and strong told apart" {
    const at: wire.Second = .fromRaw(784111777);
    const same = "Sun, 06 Nov 1994 08:49:37 GMT";
    const before = "Sun, 06 Nov 1994 08:49:36 GMT";
    const later = "Sun, 06 Nov 1994 08:49:38 GMT";
    const strong: Known = .{ .etag = "\"a\"", .modified = at };
    const weak: Known = .{ .etag = "W/\"a\"", .modified = at };
    const none: Known = .{ .etag = null, .modified = null };
    const Field = wire.fields.Field;
    const cases = [_]struct { Known, []const Field, Judged }{
        .{ strong, &.{}, .holds },
        .{ strong, &.{.{ .name = "If-Match", .value = "\"b\", \"a\"" }}, .holds },
        .{ strong, &.{.{ .name = "If-Match", .value = "W/\"a\"" }}, .fails },
        .{ weak, &.{.{ .name = "If-Match", .value = "W/\"a\"" }}, .fails },
        .{ weak, &.{.{ .name = "If-Match", .value = "*" }}, .holds },
        .{ none, &.{.{ .name = "If-Match", .value = "\"a\"" }}, .fails },
        .{ none, &.{.{ .name = "If-Match", .value = "*" }}, .holds },
        // A list may come in several lines.
        .{ strong, &.{ .{ .name = "If-Match", .value = "\"b\"" }, .{ .name = "If-Match", .value = "\"a\"" } }, .holds },
        .{ strong, &.{ .{ .name = "If-None-Match", .value = "\"b\"" }, .{ .name = "If-None-Match", .value = "\"a\"" } }, .unchanged },
        .{ strong, &.{.{ .name = "If-None-Match", .value = "W/\"a\"" }}, .unchanged },
        .{ weak, &.{.{ .name = "If-None-Match", .value = "\"a\"" }}, .unchanged },
        .{ strong, &.{.{ .name = "If-None-Match", .value = "\"b\"" }}, .holds },
        .{ none, &.{.{ .name = "If-None-Match", .value = "\"b\"" }}, .holds },
        .{ strong, &.{.{ .name = "If-Unmodified-Since", .value = before }}, .fails },
        .{ strong, &.{.{ .name = "If-Unmodified-Since", .value = same }}, .holds },
        .{ strong, &.{.{ .name = "If-Unmodified-Since", .value = "yesterday" }}, .holds },
        .{ none, &.{.{ .name = "If-Unmodified-Since", .value = before }}, .holds },
        .{ strong, &.{.{ .name = "If-Modified-Since", .value = same }}, .unchanged },
        .{ strong, &.{.{ .name = "If-Modified-Since", .value = later }}, .unchanged },
        .{ strong, &.{.{ .name = "If-Modified-Since", .value = before }}, .holds },
        .{ none, &.{.{ .name = "If-Modified-Since", .value = later }}, .holds },
        // The tag's condition is the one that counts, and the first that fails.
        .{ strong, &.{ .{ .name = "If-None-Match", .value = "\"b\"" }, .{ .name = "If-Modified-Since", .value = later } }, .holds },
        .{ strong, &.{ .{ .name = "If-Match", .value = "\"a\"" }, .{ .name = "If-Unmodified-Since", .value = before } }, .holds },
        .{ strong, &.{ .{ .name = "If-Match", .value = "\"b\"" }, .{ .name = "If-None-Match", .value = "\"a\"" } }, .fails },
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const h = headersOf(case[1]);
        try expect.equal(case[2], case[0].judge(testing.io, &h));
    }
}

test "If-Range lets a range stand by the exact date only once its second is over" {
    const at: wire.Second = .fromRaw(784111777);
    const known: Known = .{ .etag = null, .modified = at };
    const start: Io.Timestamp = .fromNanoseconds(784111777 * 1_000_000_000);
    var time: shakedown.Clock = .init(testing.io, .{ .real = start });
    try testing.expect(!known.stands(time.io(), "Sun, 06 Nov 1994 08:49:37 GMT"));
    time.stepReal(start.addDuration(.fromMilliseconds(999)));
    try testing.expect(!known.stands(time.io(), "Sun, 06 Nov 1994 08:49:37 GMT"));
    time.stepReal(start.addDuration(.fromSeconds(1)));
    try testing.expect(known.stands(time.io(), "Sun, 06 Nov 1994 08:49:37 GMT"));
}

test "If-Range lets a range stand by a strong tag or the exact date, and by nothing else" {
    const at: wire.Second = .fromRaw(784111777);
    const strong: Known = .{ .etag = "\"a\"", .modified = at };
    try testing.expect(strong.stands(testing.io, "\"a\""));
    try testing.expect(strong.stands(testing.io, "Sun, 06 Nov 1994 08:49:37 GMT"));
    try testing.expect(!strong.stands(testing.io, "\"b\""));
    try testing.expect(!strong.stands(testing.io, "W/\"a\""));
    try testing.expect(!strong.stands(testing.io, "Sun, 06 Nov 1994 08:49:38 GMT"));
    try testing.expect(!strong.stands(testing.io, ""));
    const weak: Known = .{ .etag = "W/\"a\"", .modified = null };
    try testing.expect(!weak.stands(testing.io, "W/\"a\""));
    try testing.expect(!weak.stands(testing.io, "\"a\""));
    try testing.expect(!weak.stands(testing.io, "Sun, 06 Nov 1994 08:49:37 GMT"));
}
