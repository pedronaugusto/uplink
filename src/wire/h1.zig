//! HTTP/1.1 message syntax (RFC 9112), sans I/O: heads parsed in place,
//! the body's framing decided, chunked bodies decoded from and encoded to
//! byte slices, request heads written with everything in them checked.
//!
//! **Strict on requests, lenient on responses.** A response may end its
//! lines with a bare LF and fold a field value over lines (`obs-fold`), as
//! RFC 9112 §2.2 and §5.2 allow a recipient to accept; the fold is replaced by spaces in place. A request doing either is
//! refused, as a server must refuse it.
//!
//! Nothing here allocates. The head's lines are found sixteen and thirty-two
//! bytes at a time, and a field value's characters are checked the same way.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const fields_mod = @import("fields.zig");
const Method = @import("Method.zig");
const Version = @import("version.zig").Version;

const Field = fields_mod.Field;
const Headers = fields_mod.Headers;
const Status = std.http.Status;
const Header = std.http.Header;

/// The largest head and the most fields one may have.
pub const Limits = struct {
    /// The head's bytes, its blank line included.
    max_head: aegis.units.Bytes(u32) = .literal("64KiB"),
    max_fields: u16 = 100,

    /// Whether `len` bytes of a head with no end yet reach `max_head`.
    pub fn headFull(l: Limits, len: usize) bool {
        return aegis.units.Bytes(usize).fromRaw(len).compare(l.max_head.convert(usize)) != .lt;
    }
};

/// Which of RFC 9112's allowances a parse takes.
pub const Lenience = enum {
    /// Bare LF line ends and folded values accepted.
    response,
    /// Both refused.
    request,
};

/// A response's head. Every slice points into the bytes it was parsed from.
pub const ResponseHead = struct {
    version: Version,
    status: Status,
    reason: []const u8,
    headers: Headers,
};

/// A request's head. Every slice points into the bytes it was parsed from.
pub const RequestHead = struct {
    method: Method,
    target: []const u8,
    version: Version,
    headers: Headers,
};

/// A head and how many bytes it took, its blank line included.
pub fn Parsed(comptime Head: type) type {
    return struct { head: Head, len: usize };
}

/// Why a head was refused.
pub const ParseError = error{
    /// No blank line within `Limits.max_head` bytes.
    HeadTooLarge,
    /// More fields than `Limits.max_fields`, or than the slice given.
    TooManyFields,
    /// A status or request line that is not RFC 9112's.
    InvalidStartLine,
    /// A version other than HTTP/1.x.
    UnsupportedVersion,
    /// A field name that is not a token, or a line with no colon.
    InvalidFieldName,
    /// A control character in a value.
    InvalidFieldValue,
    /// A request line ending in LF alone.
    BareLineFeed,
    /// A request field folded over lines.
    ObsoleteLineFolding,
};

/// Where a head ends: the index just past its blank line, or null when the
/// blank line has not arrived. `from` is where to resume a search over
/// bytes that have grown: anything before the last three bytes searched.
pub fn findHeadEnd(bytes: []const u8, from: usize) ?usize {
    var i = from;
    while (nextLf(bytes, i)) |lf| {
        if (lf + 1 < bytes.len and bytes[lf + 1] == '\n') return lf + 2;
        if (lf + 2 < bytes.len and bytes[lf + 1] == '\r' and bytes[lf + 2] == '\n') return lf + 3;
        i = lf + 1;
    }
    return null;
}

/// The next LF at or after `from`, thirty-two bytes at a time.
fn nextLf(bytes: []const u8, from: usize) ?usize {
    var i = from;
    while (i + 32 <= bytes.len) : (i += 32) {
        const v: @Vector(32, u8) = bytes[i..][0..32].*;
        const hits: u32 = @bitCast(v == @as(@Vector(32, u8), @splat('\n')));
        if (hits != 0) return i + @ctz(hits);
    }
    while (i < bytes.len) : (i += 1) if (bytes[i] == '\n') return i;
    return null;
}

/// A response head at the start of `bytes`, or null when it is not all
/// there yet. Fields go into `fields`. A folded value is unfolded in
/// `bytes`, which is why they are mutable.
pub fn parseResponse(bytes: []u8, fields: []Field, limits: Limits) ParseError!?Parsed(ResponseHead) {
    const end = try headEnd(bytes, limits) orelse return null;
    const line, const next = lineAt(bytes[0..end], 0, .response) catch return error.InvalidStartLine;
    var head: ResponseHead = undefined;
    try parseStatusLine(line, &head);
    const n = try parseFields(bytes[0..end], next, fields[0..@min(fields.len, limits.max_fields)], .response);
    head.headers = .init(fields[0..n]);
    return .{ .head = head, .len = end };
}

/// A request head at the start of `bytes`, or null when it is not all there
/// yet. Empty lines before the request line are skipped, as RFC 9112 §2.2
/// asks of a server.
pub fn parseRequest(bytes: []u8, fields: []Field, limits: Limits) ParseError!?Parsed(RequestHead) {
    var start: usize = 0;
    while (bytes.len - start >= 2 and bytes[start] == '\r' and bytes[start + 1] == '\n') start += 2;
    const end = try headEnd(bytes[start..], limits) orelse return null;
    const message = bytes[start..][0..end];
    const line, const next = try lineAt(message, 0, .request);
    var head: RequestHead = undefined;
    try parseRequestLine(line, &head);
    const n = try parseFields(message, next, fields[0..@min(fields.len, limits.max_fields)], .request);
    head.headers = .init(fields[0..n]);
    return .{ .head = head, .len = start + end };
}

fn headEnd(bytes: []const u8, limits: Limits) ParseError!?usize {
    const window = bytes[0..@min(bytes.len, limits.max_head.raw())];
    if (findHeadEnd(window, 0)) |end| return end;
    if (limits.headFull(bytes.len)) return error.HeadTooLarge;
    return null;
}

/// The line at `from` in `bytes` without its line end, and where the next
/// one starts. `bytes` holds a whole head, so a line end is always there.
fn lineAt(bytes: []const u8, from: usize, lenience: Lenience) ParseError!struct { []const u8, usize } {
    const lf = nextLf(bytes, from) orelse return error.InvalidStartLine;
    if (lf > from and bytes[lf - 1] == '\r') return .{ bytes[from .. lf - 1], lf + 1 };
    if (lenience == .request) return error.BareLineFeed;
    return .{ bytes[from..lf], lf + 1 };
}

fn parseVersion(text: []const u8) ParseError!Version {
    if (text.len != 8 or !std.mem.startsWith(u8, text, "HTTP/") or text[6] != '.') return error.InvalidStartLine;
    if (!std.ascii.isDigit(text[5]) or !std.ascii.isDigit(text[7])) return error.InvalidStartLine;
    if (text[5] != '1') return error.UnsupportedVersion;
    // A later 1.x is read as the latest this speaks (RFC 9110 §2.5).
    return if (text[7] == '0') .http1_0 else .http1_1;
}

fn parseStatusLine(line: []const u8, head: *ResponseHead) ParseError!void {
    if (line.len < 12 or line[8] != ' ') return error.InvalidStartLine;
    head.version = try parseVersion(line[0..8]);
    const digits = line[9..12];
    for (digits) |d| if (!std.ascii.isDigit(d)) return error.InvalidStartLine;
    const code: u10 = @intCast(@as(u16, digits[0] - '0') * 100 + @as(u16, digits[1] - '0') * 10 + (digits[2] - '0'));
    if (!isStatusCode(code)) return error.InvalidStartLine;
    head.status = @fromBackingInt(code);
    head.reason = "";
    if (line.len > 12) {
        if (line[12] != ' ') return error.InvalidStartLine;
        head.reason = line[13..];
        if (!isReason(head.reason)) return error.InvalidStartLine;
    }
}

/// Whether a status line may carry `code`: three digits, the first of them
/// 1 to 9 (RFC 9110 §15). The one test of a status code, the status line's
/// reader's and its writer's.
pub fn isStatusCode(code: u10) bool {
    return code >= 100 and code <= 999;
}

/// Whether `text` may be a status line's reason phrase (RFC 9112 §4):
/// tabs, spaces, visible characters and `obs-text`, no control character.
/// The one test of a reason, the reader's and the writer's.
pub fn isReason(text: []const u8) bool {
    return !fields_mod.hasControl(text);
}

fn parseRequestLine(line: []const u8, head: *RequestHead) ParseError!void {
    const sp1 = std.mem.findScalar(u8, line, ' ') orelse return error.InvalidStartLine;
    const sp2 = std.mem.findScalarPos(u8, line, sp1 + 1, ' ') orelse return error.InvalidStartLine;
    head.method = Method.parse(line[0..sp1]) catch return error.InvalidStartLine;
    head.target = line[sp1 + 1 .. sp2];
    if (!isTarget(head.target)) return error.InvalidStartLine;
    head.version = try parseVersion(line[sp2 + 1 ..]);
}

/// Whether `c` may be a byte of a request target (RFC 9112 §3.2): a
/// target is URI characters, which are visible ASCII, and has no fragment,
/// so no `#`; no space, tab or control character, and no byte past 0x7e.
/// The one test of a target's bytes, the request line's reader's
/// (`parseRequestLine`), its writer's (`checkRequestHead`) and HTTP/2's
/// `:path` reader's: kept apart, the writer sent a byte past ASCII the
/// reader refused (uplink's fuzz job, tape 30d40:e:0:30d40:0:0:0:30d40).
pub fn isTargetByte(c: u8) bool {
    return c > ' ' and c < 0x7f and c != '#';
}

/// Whether `text` may be a request target: not empty, and every byte one
/// a target holds (`isTargetByte`).
pub fn isTarget(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| if (!isTargetByte(c)) return false;
    return true;
}

/// The fields after the start line, which ends at `from`, up to the blank
/// line. Returns how many went into `out`.
fn parseFields(bytes: []u8, from: usize, out: []Field, lenience: Lenience) ParseError!usize {
    var n: usize = 0;
    var at = from;
    // Up to here, what follows the last field's value is spaces already.
    var spaced = from;
    while (true) {
        const line, const next = try lineAt(bytes, at, lenience);
        if (line.len == 0) return n;
        if (line[0] == ' ' or line[0] == '\t') {
            if (lenience == .request) return error.ObsoleteLineFolding;
            if (n == 0) return error.InvalidFieldName;
            try unfold(bytes, &out[n - 1], spaced, at, line);
            spaced = at;
        } else {
            if (n == out.len) return error.TooManyFields;
            out[n] = try parseField(line, lenience);
            n += 1;
        }
        at = next;
    }
}

fn parseField(line: []const u8, lenience: Lenience) ParseError!Field {
    const colon = std.mem.findScalar(u8, line, ':') orelse return error.InvalidFieldName;
    var name = line[0..colon];
    // Whitespace before the colon: refused in a request, dropped from a
    // response, as RFC 9112 §5.1 tells a proxy to drop it.
    if (lenience == .response) name = std.mem.trimEnd(u8, name, " \t");
    if (!fields_mod.isToken(name)) return error.InvalidFieldName;
    // Trimmed, as RFC 9112 §5 reads it, the value is one a writer may send.
    const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
    if (!fields_mod.isFieldValue(value)) return error.InvalidFieldValue;
    return .{ .name = name, .value = value };
}

/// Join a continuation line to `field`: the line end and the whitespace
/// between become spaces, in place, and the value runs on to the line's
/// end (RFC 9112 §5.2). What lies between the value and `spaced` is spaces
/// already, so a line costs its own length, however many blank ones it
/// follows.
fn unfold(bytes: []u8, field: *Field, spaced: usize, line_start: usize, line: []const u8) ParseError!void {
    const value_start = @intFromPtr(field.value.ptr) - @intFromPtr(bytes.ptr); // safe: the value was sliced from `bytes`, so its address lies within them
    const value_end = value_start + field.value.len;
    @memset(bytes[@max(value_end, spaced)..line_start], ' ');
    const text = std.mem.trimStart(u8, line, " \t");
    // An empty first line leaves the value starting at the continuation.
    const start = if (field.value.len == 0) line_start + (line.len - text.len) else value_start;
    const joined = std.mem.trimEnd(u8, text, " \t");
    if (joined.len == 0) return;
    if (!fields_mod.isFieldValue(joined)) return error.InvalidFieldValue;
    field.value = bytes[start .. line_start + (line.len - text.len) + joined.len];
}

/// The fields of a chunked body's trailer section (RFC 9112 §7.1.2):
/// `bytes` is the section as the decoder consumed it, its blank line
/// included, read leniently as a response head is; a request's holds only
/// what the strict decoder let through. Fields go into `fields`; a folded
/// value is unfolded in `bytes`.
pub fn parseTrailer(bytes: []u8, fields: []Field) ParseError!Headers {
    if (findHeadEnd(bytes, 0) == null) {
        // Only the blank line: no fields.
        if (bytes.len <= 2) return .{};
        return error.InvalidFieldName;
    }
    const n = try parseFields(bytes, 0, fields, .response);
    return .init(fields[0..n]);
}

/// How a message's body is delimited.
pub const Framing = union(enum) {
    /// No body.
    none,
    /// Exactly this many bytes.
    length: u64,
    /// Chunked transfer coding.
    chunked,
    /// Until the connection closes: responses only.
    until_close,
};

/// A response's framing, and whether its connection may carry another
/// exchange after it.
pub const ResponseFraming = struct {
    framing: Framing,
    keep_alive: bool,
};

/// Why a message's framing cannot be trusted.
pub const FramingError = error{
    /// A `Content-Length` that is not digits, or overflows.
    InvalidContentLength,
    /// `Content-Length` values that differ.
    ConflictingContentLength,
    /// `chunked` more than once, or a request whose last coding is not
    /// `chunked`, or one with both `Transfer-Encoding` and
    /// `Content-Length`.
    InvalidTransferEncoding,
};

/// RFC 9112 §6.3, in its order, for a response to `method`.
pub fn responseFraming(method: Method, head: *const ResponseHead) FramingError!ResponseFraming {
    var keep_alive = keepAlive(head.version, &head.headers);
    const code = @backingInt(head.status);
    // A switch or a tunnel: what follows is no longer HTTP, so the
    // connection carries no other exchange, taken over or not.
    if (code == 101 or (method.eql(.connect) and code / 100 == 2)) return .{ .framing = .none, .keep_alive = false };
    if (method.bodiless() or code / 100 == 1 or code == 204 or code == 304) return .{ .framing = .none, .keep_alive = keep_alive };
    if (head.headers.getKnown(.@"transfer-encoding") != null) {
        const chunked_last = try chunkedLast(&head.headers);
        // Both: Transfer-Encoding wins, and the connection is not trusted
        // with another exchange. HTTP/1.0 with Transfer-Encoding likewise.
        if (head.headers.getKnown(.@"content-length") != null or head.version == .http1_0) keep_alive = false;
        if (!chunked_last) return .{ .framing = .until_close, .keep_alive = false };
        return .{ .framing = .chunked, .keep_alive = keep_alive };
    }
    if (try contentLength(&head.headers)) |n| return .{ .framing = .{ .length = n }, .keep_alive = keep_alive };
    return .{ .framing = .until_close, .keep_alive = false };
}

/// RFC 9112 §6.3 for a request, with the smuggling rules: a request whose
/// last coding is not `chunked`, whose `chunked` has parameters, or that
/// names both `Transfer-Encoding` and `Content-Length`, is refused.
pub fn requestFraming(head: *const RequestHead) FramingError!Framing {
    if (head.headers.getKnown(.@"transfer-encoding") != null) {
        if (head.headers.getKnown(.@"content-length") != null) return error.InvalidTransferEncoding;
        if (head.version == .http1_0) return error.InvalidTransferEncoding;
        // `chunked` has no parameters (RFC 9112 §7.1): a reader that knows it
        // by its name alone and one that does not would end the body apart.
        var codings = head.headers.values("transfer-encoding");
        while (codings.next()) |coding| {
            const name = codingName(coding);
            if (std.ascii.eqlIgnoreCase(name, "chunked") and name.len != coding.len) return error.InvalidTransferEncoding;
        }
        if (!try chunkedLast(&head.headers)) return error.InvalidTransferEncoding;
        return .chunked;
    }
    if (try contentLength(&head.headers)) |n| return if (n == 0) .none else .{ .length = n };
    return .none;
}

/// Whether `chunked` is the last transfer coding; `chunked` anywhere else,
/// or twice, is refused.
fn chunkedLast(headers: *const Headers) FramingError!bool {
    var it = headers.values("transfer-encoding");
    var seen = false;
    var last = false;
    while (it.next()) |coding| {
        const is_chunked = std.ascii.eqlIgnoreCase(codingName(coding), "chunked");
        if (is_chunked and seen) return error.InvalidTransferEncoding;
        seen = seen or is_chunked;
        last = is_chunked;
    }
    return last;
}

/// A coding's name without its parameters: `gzip` of `gzip;q=1`.
fn codingName(element: []const u8) []const u8 {
    const end = std.mem.findScalar(u8, element, ';') orelse element.len;
    return std.mem.trimEnd(u8, element[0..end], " \t");
}

/// Every `Content-Length` value, which must agree; `5, 5` is one value.
fn contentLength(headers: *const Headers) FramingError!?u64 {
    if (headers.getKnown(.@"content-length") == null) return null;
    var it = headers.values("content-length");
    var length: ?u64 = null;
    while (it.next()) |text| {
        const n = parseLength(text) orelse return error.InvalidContentLength;
        if (length) |was| if (was != n) return error.ConflictingContentLength;
        length = n;
    }
    return length orelse error.InvalidContentLength;
}

/// `1*DIGIT`, with no sign, no separator and no overflow.
pub fn parseLength(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    var n: u64 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return null;
        n = (aegis.int.Checked(u64).init(n).mul(10) catch return null).raw();
        n = (aegis.int.Checked(u64).init(n).add(c - '0') catch return null).raw();
    }
    return n;
}

/// Whether a message's connection may carry another exchange, as its
/// version and `Connection` say.
pub fn keepAlive(version: Version, headers: *const Headers) bool {
    return switch (version) {
        .http1_0 => headers.hasToken("connection", "keep-alive"),
        .http1_1 => !headers.hasToken("connection", "close"),
        .h2, .h3 => true,
    };
}

/// The chunked transfer coding, decoded from bytes as they come: framing
/// bytes are consumed here, and the data between them is handed to the
/// caller in place, never copied.
pub const ChunkedDecoder = struct {
    state: State = .size,
    lenience: Lenience = .response,
    /// Data bytes left in the current chunk, or the size being read.
    remaining: u64 = 0,
    /// Digits of the size read so far, or bytes of the whitespace after it
    /// or of the current extension.
    count: u32 = 0,
    /// Private: what the framing so far takes past what its chunks are free to
    /// (`max_excess`).
    excess: u32 = 0,
    /// Trailer bytes so far.
    trailer_len: u32 = 0,
    /// Where a strict read is inside a chunk extension.
    ext: Extension = .name_start,

    /// The grammar of a chunk extension, read strictly (RFC 9112 §7.1.1):
    /// `*( BWS ";" BWS name [ BWS "=" BWS ( token / quoted-string ) ] )`.
    pub const Extension = enum { name_start, name, after_name, value_start, token, quoted, escaped, quoted_end, after_value };

    /// The most digits of a chunk size, leading zeros included: a `u64`'s.
    pub const max_size_digits = 16;
    /// The longest chunk extension skipped, the longest whitespace before
    /// it, and the most trailer bytes.
    pub const max_extension = 4 << 10;
    /// The most a body's framing may take beside its data: this many bytes
    /// past 16 for each chunk and twice the data's own length. A body of
    /// one-byte chunks stays under it, and one that is mostly extensions does
    /// not.
    pub const max_excess = 16 << 10;
    /// What a chunk's framing takes free of charge, beside its data's share.
    const free_framing = 16;
    pub const max_trailer = 64 << 10;

    /// The states `feed` stops at come last, so one compare per byte tells
    /// it to go on.
    pub const State = enum { size, size_space, extension, size_lf, data_cr, data_lf, trailer_name, trailer_line, trailer_lf, end_lf, data, trailer_start, done };

    /// Why a chunked body is malformed.
    pub const Error = error{
        InvalidChunkSize,
        /// A size of more than `max_size_digits`.
        ChunkSizeOverflow,
        /// An extension or the whitespace before one past `max_extension`, or
        /// a body whose framing takes more than `max_excess` allows.
        ChunkExtensionTooLong,
        /// A chunk's data not followed by its line end.
        InvalidChunkEnd,
        TrailerTooLarge,
        /// A trailer section that does not end in CRLF, or holds a NUL; read
        /// strictly, a line of it that is not a field ended by CRLF.
        InvalidTrailer,
    };

    /// What `feed` found: `consumed` framing bytes, then, in a chunk,
    /// `data` bytes of it at `in[consumed..]`, which the caller passes on
    /// and reports with `take`.
    pub const Step = struct { consumed: usize, data: usize };

    /// Read framing bytes from `in` up to the next data, a line of the
    /// trailer section, or the end. Once `inTrailer` says so before a feed,
    /// every byte it consumes is the trailer's, its closing blank line
    /// included, for a caller that keeps trailers to gather.
    pub fn feed(d: *ChunkedDecoder, in: []const u8) Error!Step {
        var i: usize = 0;
        while (i < in.len) : (i += 1) {
            if (@backingInt(d.state) >= @backingInt(State.data)) switch (d.state) {
                .data => return .{ .consumed = i, .data = @min(d.remaining, in.len - i) },
                .done => break,
                // A line of the trailer section starts: stop before it, so
                // the caller gathers the section from the next feed on.
                .trailer_start => if (i != 0) return .{ .consumed = i, .data = 0 },
                else => unreachable, // unreachable: only the states past `data` get here
            };
            try d.byte(in[i]);
        }
        const data: usize = if (d.state == .data) @min(d.remaining, in.len - i) else 0;
        return .{ .consumed = i, .data = data };
    }

    /// The caller passed on `n` data bytes of the current chunk; none is
    /// always allowed.
    pub fn take(d: *ChunkedDecoder, n: usize) void {
        if (n == 0) return;
        aegis.assert.invariant(d.state == .data, "d.state == .data");
        aegis.assert.invariant(n <= d.remaining, "n <= d.remaining");
        d.remaining -= n;
        if (d.remaining == 0) d.state = .data_cr;
    }

    /// The bytes of the current chunk's data still to come, when the
    /// decoder is inside one; 0 while it reads framing.
    pub fn pending(d: *const ChunkedDecoder) u64 {
        return if (d.state == .data) d.remaining else 0;
    }

    /// Whether the last chunk and the trailer have been read.
    pub fn done(d: *const ChunkedDecoder) bool {
        return d.state == .done;
    }

    /// Whether the last chunk has been read and its trailer section, if
    /// any, is being read.
    pub fn inTrailer(d: *const ChunkedDecoder) bool {
        return switch (d.state) {
            .trailer_start, .trailer_name, .trailer_line, .trailer_lf, .end_lf => true,
            else => false,
        };
    }

    fn byte(d: *ChunkedDecoder, c: u8) Error!void {
        switch (d.state) {
            .size => try d.sizeByte(c),
            .size_space => switch (c) {
                ' ', '\t' => {
                    d.count += 1;
                    if (d.count > max_extension) return error.ChunkExtensionTooLong;
                },
                ';' => d.enter(.extension),
                // Whitespace after a size is the BWS before an extension.
                '\r' => if (d.lenience == .response) {
                    d.state = .size_lf;
                } else return error.InvalidChunkSize,
                '\n' => try d.lineFeedAfterSize(),
                else => return error.InvalidChunkSize,
            },
            .extension => switch (c) {
                '\r' => {
                    if (d.lenience == .request) try d.extensionEnds();
                    d.state = .size_lf;
                },
                '\n' => try d.lineFeedAfterSize(),
                else => {
                    if ((c < 0x20 and c != '\t') or c == 0x7f) return error.InvalidChunkSize;
                    d.count += 1;
                    if (d.count > max_extension) return error.ChunkExtensionTooLong;
                    if (d.lenience == .request) try d.extensionByte(c);
                },
            },
            .size_lf => if (c == '\n') try d.sizeDone() else return error.InvalidChunkSize,
            .data => unreachable, // unreachable: `feed` returns before a data byte
            .data_cr => switch (c) {
                '\r' => d.state = .data_lf,
                '\n' => if (d.lenience == .response) d.nextChunk() else return error.InvalidChunkEnd,
                else => return error.InvalidChunkEnd,
            },
            .data_lf => if (c == '\n') d.nextChunk() else return error.InvalidChunkEnd,
            .trailer_start => switch (c) {
                '\r' => d.state = .end_lf,
                '\n' => if (d.lenience == .response) {
                    d.state = .done;
                } else return error.InvalidTrailer,
                else => {
                    // Strictly, a line starts with a field's name: a folded
                    // one starts with whitespace.
                    if (d.lenience == .request and !fields_mod.isTokenChar(c)) return error.InvalidTrailer;
                    d.state = if (d.lenience == .request) .trailer_name else .trailer_line;
                    try d.trailerByte(c);
                },
            },
            .trailer_name => {
                if (c == ':') {
                    d.state = .trailer_line;
                } else if (!fields_mod.isTokenChar(c)) return error.InvalidTrailer;
                try d.trailerByte(c);
            },
            .trailer_line => switch (c) {
                '\n' => if (d.lenience == .response) {
                    d.state = .trailer_start;
                } else return error.InvalidTrailer,
                '\r' => {
                    if (d.lenience == .request) d.state = .trailer_lf;
                    try d.trailerByte(c);
                },
                else => {
                    if (d.lenience == .request and fields_mod.hasControl(&.{c})) return error.InvalidTrailer;
                    try d.trailerByte(c);
                },
            },
            .trailer_lf => if (c == '\n') {
                d.state = .trailer_start;
            } else return error.InvalidTrailer,
            .end_lf => if (c == '\n') {
                d.state = .done;
            } else return error.InvalidTrailer,
            .done => unreachable, // unreachable: `feed` stops at the end
        }
    }

    fn sizeByte(d: *ChunkedDecoder, c: u8) Error!void {
        const digit: ?u8 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => null,
        };
        if (digit) |v| {
            if (d.count == max_size_digits) return error.ChunkSizeOverflow;
            d.remaining = (d.remaining << 4) | v; // sixteen digits fill the u64, and no seventeenth comes
            d.count += 1;
            return;
        }
        if (d.count == 0) return error.InvalidChunkSize;
        switch (c) {
            ' ', '\t' => d.enter(.size_space),
            ';' => d.enter(.extension),
            '\r' => d.state = .size_lf,
            '\n' => try d.lineFeedAfterSize(),
            else => return error.InvalidChunkSize,
        }
    }

    fn enter(d: *ChunkedDecoder, state: State) void {
        d.excess += d.count + 1; // what was counted, and the byte that ended it
        d.state = state;
        d.count = 0;
        d.ext = .name_start;
    }

    /// One byte of an extension, past the `;` that opened it, read
    /// strictly.
    fn extensionByte(d: *ChunkedDecoder, c: u8) Error!void {
        const space = c == ' ' or c == '\t';
        const tchar = fields_mod.isTokenChar(c);
        d.ext = switch (d.ext) {
            .name_start => if (space) .name_start else if (tchar) .name else return error.InvalidChunkSize,
            .name => if (tchar) .name else if (space) .after_name else if (c == '=') .value_start else if (c == ';') .name_start else return error.InvalidChunkSize,
            .after_name => if (space) .after_name else if (c == '=') .value_start else if (c == ';') .name_start else return error.InvalidChunkSize,
            .value_start => if (space) .value_start else if (c == '"') .quoted else if (tchar) .token else return error.InvalidChunkSize,
            .token => if (tchar) .token else if (space) .after_value else if (c == ';') .name_start else return error.InvalidChunkSize,
            .quoted => if (c == '"') .quoted_end else if (c == '\\') .escaped else .quoted,
            .escaped => .quoted,
            .quoted_end => if (space) .after_value else if (c == ';') .name_start else return error.InvalidChunkSize,
            .after_value => if (space) .after_value else if (c == ';') .name_start else return error.InvalidChunkSize,
        };
    }

    /// A strict extension ends its line right after a name or a value:
    /// whitespace is allowed only around `;` and `=`.
    fn extensionEnds(d: *const ChunkedDecoder) Error!void {
        switch (d.ext) {
            .name, .token, .quoted_end => {},
            .name_start, .after_name, .value_start, .quoted, .escaped, .after_value => return error.InvalidChunkSize,
        }
    }

    fn lineFeedAfterSize(d: *ChunkedDecoder) Error!void {
        if (d.lenience == .request) return error.InvalidChunkSize;
        try d.sizeDone();
    }

    /// The size line has ended: it and the data's line end are weighed against
    /// the data they bring.
    fn sizeDone(d: *ChunkedDecoder) Error!void {
        const line_ends: u32 = 2 * "\r\n".len;
        d.excess += d.count + line_ends;
        const free = free_framing +| 2 *| d.remaining;
        d.excess = if (free < d.excess) d.excess - @as(u32, @intCast(free)) else 0;
        if (d.excess > max_excess) return error.ChunkExtensionTooLong;
        d.count = 0;
        d.state = if (d.remaining == 0) .trailer_start else .data;
    }

    fn nextChunk(d: *ChunkedDecoder) void {
        d.state = .size;
        d.remaining = 0;
        d.count = 0;
    }

    fn trailerByte(d: *ChunkedDecoder, c: u8) Error!void {
        d.trailer_len += 1;
        if (d.trailer_len > max_trailer) return error.TrailerTooLarge;
        if (c == 0) return error.InvalidTrailer;
    }
};

/// What a request head writer is given.
pub const RequestHeadOut = struct {
    method: Method,
    /// Origin form (`/path?query`), absolute form for a proxy, or
    /// `host:port` for `CONNECT`, in pieces written one after another.
    target: []const []const u8,
    /// The `Host` field's value, written first.
    host: []const u8,
    /// Fields of the sender's own, written after `Host`.
    own: []const Header = &.{},
    /// The caller's fields, in their order and case.
    headers: []const Header = &.{},
    /// Written last: `Content-Length` or `Transfer-Encoding: chunked`.
    framing: Framing = .none,
};

/// Why a head was not written.
pub const WriteHeadError = error{
    /// The writer failed.
    WriteFailed,
    /// A method that is not a token, or a target with a byte no target
    /// holds (`isTargetByte`), which the request line's reader refuses.
    InvalidRequestLine,
    /// A field name that is not a token, or a value with a control
    /// character or whitespace at its ends.
    InvalidHeader,
};

/// Write a request head, checking every name, value and the request line
/// before a byte is written, so nothing a caller passes can add a line.
pub fn writeRequestHead(w: *Io.Writer, head: RequestHeadOut) WriteHeadError!void {
    try checkRequestHead(head);
    try w.writeAll(head.method.name);
    try w.writeByte(' ');
    for (head.target) |piece| try w.writeAll(piece);
    try w.writeAll(" HTTP/1.1\r\nHost: ");
    try w.writeAll(head.host);
    try w.writeAll("\r\n");
    for (head.own) |h| try writeField(w, h);
    for (head.headers) |h| try writeField(w, h);
    switch (head.framing) {
        .none, .until_close => {},
        .length => |n| try w.print("Content-Length: {d}\r\n", .{n}),
        .chunked => try w.writeAll("Transfer-Encoding: chunked\r\n"),
    }
    try w.writeAll("\r\n");
}

/// Check everything `writeRequestHead` would write, writing nothing.
pub fn checkRequestHead(head: RequestHeadOut) error{ InvalidRequestLine, InvalidHeader }!void {
    if (!fields_mod.isToken(head.method.name)) return error.InvalidRequestLine;
    var target_len: usize = 0;
    for (head.target) |piece| {
        for (piece) |c| if (!isTargetByte(c)) return error.InvalidRequestLine;
        target_len += piece.len;
    }
    if (target_len == 0) return error.InvalidRequestLine;
    if (!fields_mod.isFieldValue(head.host)) return error.InvalidHeader;
    for (head.own) |h| try checkHeader(h);
    for (head.headers) |h| try checkHeader(h);
}

/// Check one field: a token name and a value with nothing that would end
/// its line.
pub fn checkHeader(h: Header) error{InvalidHeader}!void {
    if (!fields_mod.isToken(h.name) or !fields_mod.isFieldValue(h.value)) return error.InvalidHeader;
}

/// Write one checked field and its line end.
pub fn writeField(w: *Io.Writer, h: Header) Io.Writer.Error!void {
    try w.writeAll(h.name);
    try w.writeAll(": ");
    try w.writeAll(h.value);
    try w.writeAll("\r\n");
}

/// Why a status line was not written.
pub const WriteStatusError = error{
    /// The writer failed.
    WriteFailed,
    /// A code that is not three digits from 100 (`isStatusCode`), which the
    /// status line's reader refuses; nothing was written.
    InvalidStatusLine,
};

/// Write a response's status line, its line end included: always
/// `HTTP/1.1`, the highest version of the protocol a server speaks, and the
/// status's reason phrase, or none for a code without one. A code or reason
/// the reader refuses is refused before a byte is written.
pub fn writeStatusLine(w: *Io.Writer, status: Status) WriteStatusError!void {
    if (!isStatusCode(@backingInt(status))) return error.InvalidStatusLine;
    const reason = status.phrase() orelse "";
    if (!isReason(reason)) return error.InvalidStatusLine;
    try w.print("HTTP/1.1 {d} ", .{@backingInt(status)});
    try w.writeAll(reason);
    try w.writeAll("\r\n");
}

/// A body written in chunks onto `out`: each drain of the buffer is one
/// chunk, and `end` writes the last one.
pub const ChunkedWriter = struct {
    out: *Io.Writer,
    interface: Io.Writer,

    pub fn init(out: *Io.Writer, buffer: []u8) ChunkedWriter {
        return .{ .out = out, .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    /// Write what is buffered as a chunk, then the last chunk.
    pub fn end(cw: *ChunkedWriter) Io.Writer.Error!void {
        cw.endWith(&.{}) catch |err| switch (err) {
            error.InvalidHeader => aegis.assert.never("no field is no invalid one"),
            error.WriteFailed => return error.WriteFailed,
        };
    }

    /// `end`, with `trailers` after the last chunk (RFC 9112 §7.1.2). One
    /// that cannot be sent is refused before anything is written.
    pub fn endWith(cw: *ChunkedWriter, trailers: []const std.http.Header) (Io.Writer.Error || error{InvalidHeader})!void {
        for (trailers) |t| checkHeader(t) catch return error.InvalidHeader;
        try cw.interface.flush();
        try cw.out.writeAll("0\r\n");
        for (trailers) |t| try writeField(cw.out, t);
        try cw.out.writeAll("\r\n");
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const cw: *ChunkedWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a ChunkedWriter's interface
        const buffered = w.buffered();
        var total: usize = buffered.len;
        for (data[0 .. data.len - 1]) |d| total += d.len;
        total += data[data.len - 1].len * splat;
        if (total == 0) return 0;
        try cw.out.print("{x}\r\n", .{total});
        try cw.out.writeAll(buffered);
        for (data[0 .. data.len - 1]) |d| try cw.out.writeAll(d);
        try cw.out.splatBytesAll(data[data.len - 1], splat);
        try cw.out.writeAll("\r\n");
        return w.consume(total);
    }
};

/// A body of a declared length written onto `out`: writing past the length
/// fails, and `remaining` says what is still owed.
pub const LengthWriter = struct {
    out: *Io.Writer,
    remaining: u64,
    /// Set when a write would have gone past the declared length.
    overflowed: bool = false,
    /// Set when a write to `out` failed: `out` says why.
    failed: bool = false,
    interface: Io.Writer,

    pub fn init(out: *Io.Writer, length: u64, buffer: []u8) LengthWriter {
        return .{ .out = out, .remaining = length, .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const lw: *LengthWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a LengthWriter's interface
        const buffered = w.buffered();
        var total: u64 = buffered.len;
        for (data[0 .. data.len - 1]) |d| total += d.len;
        total += @as(u64, data[data.len - 1].len) * splat;
        if (total > lw.remaining) {
            lw.overflowed = true;
            return error.WriteFailed;
        }
        lw.put(buffered, data, splat) catch {
            lw.failed = true;
            return error.WriteFailed;
        };
        lw.remaining -= total;
        return w.consume(@intCast(total));
    }

    fn put(lw: *LengthWriter, buffered: []const u8, data: []const []const u8, splat: usize) Io.Writer.Error!void {
        try lw.out.writeAll(buffered);
        for (data[0 .. data.len - 1]) |d| try lw.out.writeAll(d);
        try lw.out.splatBytesAll(data[data.len - 1], splat);
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const repeat = @import("shakedown").corpus.repeat;

test "a response head is parsed in place, its fields indexed and its framing decided" {
    var bytes = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Encoding: gzip\r\nLocation: /x\r\n\r\nbody".*;
    var fields: [8]Field = undefined;
    const parsed = (try parseResponse(&bytes, &fields, .{})).?;
    try expect.equal(bytes.len - 4, parsed.len);
    const head = &parsed.head;
    try expect.equal(Status.ok, head.status);
    try expect.equal(Version.http1_1, head.version);
    try testing.expectEqualStrings("OK", head.reason);
    try testing.expectEqualStrings("/x", head.headers.get("location").?);
    const f = try responseFraming(.get, head);
    try expect.equal(@as(u64, 12), f.framing.length);
    try testing.expect(f.keep_alive);
    try expect.equal(Framing.none, (try responseFraming(.head, head)).framing);
}

test "a head not yet whole is asked for more, and one past the limit is refused" {
    var fields: [8]Field = undefined;
    var partial = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n".*;
    try expect.equal(null, try parseResponse(&partial, &fields, .{}));
    var long = ("HTTP/1.1 200 OK\r\nX: " ++ repeat("a", 100)).*;
    try expect.failure(error.HeadTooLarge, parseResponse(&long, &fields, .{ .max_head = .fromRaw(64) }));
    var many = ("HTTP/1.1 200 OK\r\n" ++ repeat("A: b\r\n", 9) ++ "\r\n").*;
    try expect.failure(error.TooManyFields, parseResponse(&many, &fields, .{}));
    try expect.failure(error.TooManyFields, parseResponse(&many, &fields, .{ .max_fields = 3 }));
}

test "a response is read leniently: bare LF, a folded value, a missing reason" {
    var bytes = "HTTP/1.1 200\nX-Fold: first\r\n  second\n\tthird\nB : spaced\n\n".*;
    var fields: [8]Field = undefined;
    const parsed = (try parseResponse(&bytes, &fields, .{})).?;
    try expect.equal(bytes.len, parsed.len);
    try testing.expectEqualStrings("", parsed.head.reason);
    const folded = parsed.head.headers.get("x-fold").?;
    try testing.expect(std.mem.startsWith(u8, folded, "first"));
    try testing.expect(std.mem.endsWith(u8, folded, "third"));
    try testing.expect(!fields_mod.hasControl(folded));
    try testing.expectEqualStrings("spaced", parsed.head.headers.get("B").?);
}

test "a folded value runs over blank lines to its last text, each line read once" {
    var fields: [4]Field = undefined;
    var bytes = "HTTP/1.1 200 OK\r\nA: v\t \n \n\t\n  w\t\r\n \nEmpty:\n \n\tlate \n \nNone:\n \n\n".*;
    const parsed = (try parseResponse(&bytes, &fields, .{})).?;
    try testing.expectEqualStrings("v" ++ repeat(" ", 9) ++ "w", parsed.head.headers.get("a").?);
    try testing.expectEqualStrings("late", parsed.head.headers.get("empty").?);
    try testing.expectEqualStrings("", parsed.head.headers.get("none").?);
    inline for (.{ "HTTP/1.1 200 OK\nA: v\n \n x\x00\n\n", "HTTP/1.1 200 OK\nA: v\n \x7f\n\n", "HTTP/1.1 200 OK\nA:\n \r\r\n\n" }) |text| {
        var bad = text.*;
        try expect.failure(error.InvalidFieldValue, parseResponse(&bad, &fields, .{}));
    }
    // A blank line is joined without going back over the ones before it: a
    // mark left among them stays.
    var folded = "v\n \n \n \n w".*;
    var field: Field = .{ .name = "A", .value = folded[0..1] };
    try unfold(&folded, &field, 0, 2, folded[2..3]);
    folded[1] = '!';
    try unfold(&folded, &field, 2, 4, folded[4..5]);
    try unfold(&folded, &field, 4, 6, folded[6..7]);
    try expect.equalSlices(u8, "v!     \n w", &folded);
    try testing.expectEqualStrings("v", field.value);
    try unfold(&folded, &field, 6, 8, folded[8..10]);
    try testing.expectEqualStrings("v!       w", field.value);
}

test "a URL's target with bytes past ASCII is written as the request parser takes it" {
    const url = @import("url.zig");
    const u = try url.parse("http://h/caf\xc3\xa9?q=\xc3\xa9");
    var buf: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try w.writeAll("GET ");
    try u.writeTarget(&w);
    try w.writeAll(" HTTP/1.1\r\nHost: h\r\n\r\n");
    var fields: [4]Field = undefined;
    const parsed = (try parseRequest(w.buffered(), &fields, .{})).?;
    try testing.expectEqualStrings("/caf%C3%A9?q=%C3%A9", parsed.head.target);
    // Written as the URL holds it, the parser refuses the line.
    var raw = "GET /caf\xc3\xa9 HTTP/1.1\r\nHost: h\r\n\r\n".*;
    try expect.failure(error.InvalidStartLine, parseRequest(&raw, &fields, .{}));
}

test "a request is read strictly: bare LF, folding and spaced names are refused" {
    var fields: [8]Field = undefined;
    var ok = "\r\nGET /a?b HTTP/1.1\r\nHost: x\r\n\r\n".*;
    const parsed = (try parseRequest(&ok, &fields, .{})).?;
    try expect.equal(ok.len, parsed.len);
    try testing.expect(parsed.head.method.eql(.get));
    try testing.expectEqualStrings("/a?b", parsed.head.target);
    var bare = "GET / HTTP/1.1\nHost: x\r\n\r\n".*;
    try expect.failure(error.BareLineFeed, parseRequest(&bare, &fields, .{}));
    var fold = "GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n".*;
    try expect.failure(error.ObsoleteLineFolding, parseRequest(&fold, &fields, .{}));
    var spaced = "GET / HTTP/1.1\r\nA : b\r\n\r\n".*;
    try expect.failure(error.InvalidFieldName, parseRequest(&spaced, &fields, .{}));
    var double = "GET  / HTTP/1.1\r\n\r\n".*;
    try expect.failure(error.InvalidStartLine, parseRequest(&double, &fields, .{}));
}

test "status lines are three digits and a space, versions HTTP/1.x only" {
    var fields: [4]Field = undefined;
    inline for (.{
        "HTTP/1.1 2000 OK\r\n\r\n",
        "HTTP/1.1 20 OK\r\n\r\n",
        "HTTP/1.1 099 OK\r\n\r\n",
        "HTTP/1.1 2x0 OK\r\n\r\n",
        "HTTP/1.1  200 OK\r\n\r\n",
        "HTTP/1.1 200OK\r\n\r\n",
        "HTTP/11 200 OK\r\n\r\n",
        "HTTX/1.1 200 OK\r\n\r\n",
        "HTTP/1.1 200 O\x00K\r\n\r\n",
    }) |text| {
        var bytes = text.*;
        try expect.failure(error.InvalidStartLine, parseResponse(&bytes, &fields, .{}));
    }
    var two = "HTTP/2.0 200 OK\r\n\r\n".*;
    try expect.failure(error.UnsupportedVersion, parseResponse(&two, &fields, .{}));
    var later = "HTTP/1.7 599 Odd\r\n\r\n".*;
    const parsed = (try parseResponse(&later, &fields, .{})).?;
    try expect.equal(Version.http1_1, parsed.head.version);
    try expect.equal(@as(u10, 599), @backingInt(parsed.head.status));
}

test "fields with no colon, a bad name or a control character are refused" {
    var fields: [4]Field = undefined;
    inline for (.{
        .{ "HTTP/1.1 200 OK\r\nNo-Colon\r\n\r\n", error.InvalidFieldName },
        .{ "HTTP/1.1 200 OK\r\n: empty\r\n\r\n", error.InvalidFieldName },
        .{ "HTTP/1.1 200 OK\r\nBad Name: v\r\n\r\n", error.InvalidFieldName },
        .{ "HTTP/1.1 200 OK\r\n folded-first: v\r\n\r\n", error.InvalidFieldName },
        .{ "HTTP/1.1 200 OK\r\nA: v\x00w\r\n\r\n", error.InvalidFieldValue },
        .{ "HTTP/1.1 200 OK\r\nA: v\rw\r\n\r\n", error.InvalidFieldValue },
        .{ "HTTP/1.1 200 OK\r\nA: v\r\r\n\r\n", error.InvalidFieldValue },
    }) |case| {
        var bytes = case[0].*;
        try expect.failure(case[1], parseResponse(&bytes, &fields, .{}));
    }
}

test "framing follows RFC 9112 §6.3 in its order" {
    var fields: [8]Field = undefined;
    const Case = struct { []const u8, Method, Framing, bool };
    const cases = [_]Case{
        .{ "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", .get, .none, true },
        .{ "HTTP/1.1 304 Not Modified\r\n\r\n", .get, .none, true },
        .{ "HTTP/1.1 101 Switching\r\n\r\n", .get, .none, false },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 5\r\n\r\n", .get, .chunked, false },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", .get, .until_close, false },
        .{ "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n", .get, .chunked, false },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\nContent-Length: 5\r\n\r\n", .get, .{ .length = 5 }, true },
        .{ "HTTP/1.1 200 OK\r\n\r\n", .get, .until_close, false },
        .{ "HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n", .get, .{ .length = 1 }, false },
        .{ "HTTP/1.0 200 OK\r\nContent-Length: 1\r\nConnection: Keep-Alive\r\n\r\n", .get, .{ .length = 1 }, true },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: Upgrade, Close\r\n\r\n", .get, .{ .length = 1 }, false },
        .{ "HTTP/1.1 200 Connection established\r\n\r\n", .connect, .none, false },
    };
    for (cases) |case| {
        const copy = try testing.allocator.dupe(u8, case[0]);
        defer testing.allocator.free(copy);
        const parsed = (try parseResponse(copy, &fields, .{})).?;
        const f = try responseFraming(case[1], &parsed.head);
        expect.equal(case[2], f.framing) catch |err| {
            std.debug.print("{s}\n", .{case[0]});
            return err;
        };
        try expect.equal(case[3], f.keep_alive);
    }
    inline for (.{
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", error.ConflictingContentLength },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\n", error.InvalidContentLength },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n", error.InvalidContentLength },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n", error.InvalidContentLength },
        .{ "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n", error.InvalidContentLength },
        .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", error.InvalidTransferEncoding },
    }) |case| {
        var bytes = case[0].*;
        const parsed = (try parseResponse(&bytes, &fields, .{})).?;
        try expect.failure(case[1], responseFraming(.get, &parsed.head));
    }
}

test "request framing refuses the smuggling patterns" {
    var fields: [8]Field = undefined;
    inline for (.{
        .{ "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n", error.InvalidTransferEncoding },
        .{ "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n", error.InvalidTransferEncoding },
        .{ "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n", error.InvalidTransferEncoding },
        .{ "POST / HTTP/1.1\r\nTransfer-Encoding: chunked;x=y\r\n\r\n", error.InvalidTransferEncoding },
        .{ "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked ;x\r\n\r\n", error.InvalidTransferEncoding },
        .{ "POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n", error.ConflictingContentLength },
    }) |case| {
        var bytes = case[0].*;
        const parsed = (try parseRequest(&bytes, &fields, .{})).?;
        try expect.failure(case[1], requestFraming(&parsed.head));
    }
    var chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n".*;
    try expect.equal(Framing.chunked, try requestFraming(&(try parseRequest(&chunked, &fields, .{})).?.head));
}

/// Decode `in` whole through `d`, one byte or all at once.
fn decodeAll(d: *ChunkedDecoder, in: []const u8, out: *std.ArrayList(u8), piece: usize) !usize {
    var at: usize = 0;
    while (at < in.len and !d.done()) {
        const window = in[at..@min(in.len, at + piece)];
        const step = try d.feed(window);
        try out.appendSlice(testing.allocator, window[step.consumed..][0..step.data]);
        d.take(step.data);
        at += step.consumed + step.data;
    }
    return at;
}

test "a chunked body's framing may take only so much beside its data" {
    const gpa = testing.allocator;
    const Case = struct { chunk: []const u8, count: usize, fits: bool };
    const ext = ";" ++ repeat("e", 63);
    for ([_]Case{
        // A byte a chunk, and a name on every chunk, for as long as it goes on.
        .{ .chunk = "1\r\na\r\n", .count = 40_000, .fits = true },
        .{ .chunk = "1;ab=cdefghij\r\na\r\n", .count = 40_000, .fits = true },
        // Long extensions are free beside enough data, and for a while without.
        .{ .chunk = "40" ++ ext ++ "\r\n" ++ repeat("d", 64) ++ "\r\n", .count = 2_000, .fits = true },
        .{ .chunk = "1" ++ ext ++ "\r\na\r\n", .count = 300, .fits = true },
        .{ .chunk = "1" ++ ext ++ "\r\na\r\n", .count = 400, .fits = false },
        .{ .chunk = "1" ++ repeat(" ", 64) ++ ext ++ "\r\na\r\n", .count = 200, .fits = false },
    }) |case| {
        errdefer std.debug.print("{d} of {s}\n", .{ case.count, case.chunk });
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        for (0..case.count) |_| try body.appendSlice(gpa, case.chunk);
        try body.appendSlice(gpa, "0\r\n\r\n");
        for ([_]Lenience{ .request, .response }) |lenience| for ([_]usize{ 1, 7, body.items.len }) |piece| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            var d: ChunkedDecoder = .{ .lenience = lenience };
            const used = decodeAll(&d, body.items, &out, piece);
            if (case.fits) try expect.equal(body.items.len, try used) else try expect.failure(error.ChunkExtensionTooLong, used);
        };
    }
}

test "a chunked body decodes the same whether it comes whole or a byte at a time" {
    const body = "4\r\nWiki\r\n5;ext=\"v\"\r\npedia\r\nE \t; a\r\n in\r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\nNEXT";
    for ([_]usize{ 1, 2, 3, 7, body.len }) |piece| {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var d: ChunkedDecoder = .{};
        const used = try decodeAll(&d, body, &out, piece);
        try testing.expect(d.done());
        try testing.expectEqualStrings("Wikipedia in\r\n\r\nchunks.", out.items);
        try testing.expectEqualStrings("NEXT", body[used..]);
    }
}

test "the trailer section is handed over apart from the framing, and its fields read" {
    const body = "3\r\nabc\r\n0\r\nChecksum: 1\r\nX-Fold: a\r\n b\r\n\r\nNEXT";
    for ([_]usize{ 1, 4, body.len }) |piece| {
        var d: ChunkedDecoder = .{};
        var trailer: std.ArrayList(u8) = .empty;
        defer trailer.deinit(testing.allocator);
        var at: usize = 0;
        while (!d.done()) {
            const window = body[at..@min(body.len, at + piece)];
            const was_trailer = d.inTrailer();
            const step = try d.feed(window);
            if (was_trailer) try trailer.appendSlice(testing.allocator, window[0..step.consumed]);
            d.take(step.data);
            at += step.consumed + step.data;
        }
        try testing.expectEqualStrings("NEXT", body[at..]);
        var fields: [4]Field = undefined;
        const t = try parseTrailer(trailer.items, &fields);
        try testing.expectEqualStrings("1", t.get("checksum").?);
        try testing.expectEqualStrings("a   b", t.get("x-fold").?);
    }
    var none = "\r\n".*;
    var fields: [1]Field = undefined;
    try expect.equal(@as(usize, 0), (try parseTrailer(&none, &fields)).count());
}

test "chunk sizes are hex only and overflow is refused; data must end its line" {
    inline for (.{
        .{ "x\r\n", error.InvalidChunkSize },
        .{ ";\r\n", error.InvalidChunkSize },
        .{ "-1\r\n", error.InvalidChunkSize },
        .{ "0x5\r\n", error.InvalidChunkSize },
        .{ "1_0\r\n", error.InvalidChunkSize },
        .{ "10000000000000000\r\n", error.ChunkSizeOverflow },
        .{ "00000000000000001\r\n", error.ChunkSizeOverflow },
        .{ repeat("0", 64), error.ChunkSizeOverflow },
        .{ "1\r\nab", error.InvalidChunkEnd },
        .{ "1\r\na\rb", error.InvalidChunkEnd },
        .{ "1\r\na\r\n0\r\n\rX", error.InvalidTrailer },
    }) |case| {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var d: ChunkedDecoder = .{};
        try expect.failure(case[1], decodeAll(&d, case[0], &out, 1));
    }
    var long_ext: [ChunkedDecoder.max_extension + 8]u8 = @splat('a');
    long_ext[0] = '1';
    long_ext[1] = ';';
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    var d: ChunkedDecoder = .{};
    try expect.failure(error.ChunkExtensionTooLong, decodeAll(&d, &long_ext, &out, 64));
    // Whitespace before an extension, or before a line's end, is bounded too.
    var long_space: [ChunkedDecoder.max_extension + 8]u8 = @splat(' ');
    long_space[0] = '1';
    for ([_]Lenience{ .request, .response }) |lenience| {
        var spaced: ChunkedDecoder = .{ .lenience = lenience };
        try expect.failure(error.ChunkExtensionTooLong, decodeAll(&spaced, &long_space, &out, 64));
    }
    // The largest size, and one with leading zeros.
    var most: ChunkedDecoder = .{};
    try expect.equal(18, (try most.feed("ffffffffffffffff\r\n")).consumed);
    try expect.equal(std.math.maxInt(u64), most.pending());
    var padded: ChunkedDecoder = .{};
    try expect.equal(18, (try padded.feed("0000000000000010\r\n")).consumed);
    try expect.equal(16, padded.pending());
    // Strict decoding, as a request's body is decoded, wants CRLF, and
    // extensions as RFC 9112 writes them.
    for ([_][]const u8{ "1\na\r\n", "5;\r\n", "5;a b\r\n", "5;a=\r\n", "5 \r\n", "5;a=b \r\n", "5;=b\r\n", "5;a=\"b\r\n", "5;a@b\r\n" }) |bad| {
        var strict: ChunkedDecoder = .{ .lenience = .request };
        try expect.failure(error.InvalidChunkSize, decodeAll(&strict, bad, &out, 4));
    }
    for ([_][]const u8{ "1;a\r\nx\r\n0\r\n\r\n", "1 ; a = b ; c=\"d;\\\"e\"\r\nx\r\n0\r\n\r\n", "1;a;b=c\r\nx\r\n0\r\n\r\n" }) |good| {
        out.clearRetainingCapacity();
        var strict: ChunkedDecoder = .{ .lenience = .request };
        _ = try decodeAll(&strict, good, &out, 4);
        try testing.expectEqualStrings("x", out.items);
    }
}

test "a request's trailer section is fields ended by CRLF, a response's is read leniently" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    // What a strict read refuses, a lenient one takes whole.
    for ([_][]const u8{
        "0\r\nX: y\n\r\n",
        "0\r\nX: y\r\nZ: w\n\r\n",
        "0\r\nX: y\r\n folded\r\n\r\n",
        "0\r\nX: y\r\n\tfolded\r\n\r\n",
        "0\r\nno colon\r\n\r\n",
        "0\r\nno-colon\r\n\r\n",
        "0\r\nX : y\r\n\r\n",
        "0\r\n: y\r\n\r\n",
        "0\r\nX: y\rz\r\n\r\n",
        "0\r\nX: y\x01\r\n\r\n",
        "0\r\nX: y\x7f\r\n\r\n",
    }) |section| for ([_]usize{ 1, 3, section.len }) |piece| {
        var strict: ChunkedDecoder = .{ .lenience = .request };
        try expect.failure(error.InvalidTrailer, decodeAll(&strict, section, &out, piece));
        var lenient: ChunkedDecoder = .{};
        try expect.equal(section.len, try decodeAll(&lenient, section, &out, piece));
        try testing.expect(lenient.done());
    };
    const good = "0\r\nX: y\r\nEmpty:\r\nTabbed:\ta\tb \xff\r\n\r\nNEXT";
    for ([_]usize{ 1, 3, good.len }) |piece| {
        var strict: ChunkedDecoder = .{ .lenience = .request };
        try expect.equal(good.len - 4, try decodeAll(&strict, good, &out, piece));
        try testing.expect(strict.done());
    }
    try expect.equal(0, out.items.len);
}

test "a request head is written with its framing, and nothing unchecked reaches the wire" {
    var buffer: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try writeRequestHead(&w, .{
        .method = .post,
        .target = &.{"/upload?x=1"},
        .host = "example.com:8080",
        .own = &.{.{ .name = "User-Agent", .value = "uplink" }},
        .headers = &.{.{ .name = "X-Case", .value = "Kept As Is" }},
        .framing = .{ .length = 3 },
    });
    try testing.expectEqualStrings(
        "POST /upload?x=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: uplink\r\nX-Case: Kept As Is\r\nContent-Length: 3\r\n\r\n",
        w.buffered(),
    );
    const bad = [_]struct { RequestHeadOut, WriteHeadError }{
        .{ .{ .method = .get, .target = &.{"/a b"}, .host = "h" }, error.InvalidRequestLine },
        .{ .{ .method = .get, .target = &.{"/a\r\nX: y"}, .host = "h" }, error.InvalidRequestLine },
        .{ .{ .method = .get, .target = &.{""}, .host = "h" }, error.InvalidRequestLine },
        .{ .{ .method = .{ .name = "G T" }, .target = &.{"/"}, .host = "h" }, error.InvalidRequestLine },
        .{ .{ .method = .get, .target = &.{"/"}, .host = "h\r\nX: y" }, error.InvalidHeader },
        .{ .{ .method = .get, .target = &.{"/"}, .host = "h", .headers = &.{.{ .name = "X", .value = "a\r\nInjected: 1" }} }, error.InvalidHeader },
        .{ .{ .method = .get, .target = &.{"/"}, .host = "h", .headers = &.{.{ .name = "X:Y", .value = "a" }} }, error.InvalidHeader },
        .{ .{ .method = .get, .target = &.{"/"}, .host = "h", .headers = &.{.{ .name = "X", .value = "a\x00" }} }, error.InvalidHeader },
    };
    for (bad) |case| {
        w = .fixed(&buffer);
        try expect.failure(case[1], writeRequestHead(&w, case[0]));
        try expect.equal(@as(usize, 0), w.end);
    }
}

test "a written request head parses back to what was written" {
    var buffer: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    const headers = [_]Header{
        .{ .name = "Accept", .value = "*/*" },
        .{ .name = "X-Empty", .value = "" },
        .{ .name = "X-Inner", .value = "a \t b" },
    };
    try writeRequestHead(&w, .{ .method = .put, .target = &.{ "/", "p" }, .host = "h", .headers = &headers, .framing = .chunked });
    var fields: [8]Field = undefined;
    const parsed = (try parseRequest(w.buffered(), &fields, .{})).?;
    try testing.expect(parsed.head.method.eql(.put));
    try testing.expectEqualStrings("h", parsed.head.headers.get("host").?);
    for (headers, 1..) |h, i| {
        try testing.expectEqualStrings(h.name, parsed.head.headers.fields[i].name);
        try testing.expectEqualStrings(h.value, parsed.head.headers.fields[i].value);
    }
    try expect.equal(Framing.chunked, try requestFraming(&parsed.head));
}

test "chunked and length writers frame what passes through them" {
    var buffer: [256]u8 = undefined;
    var out: Io.Writer = .fixed(&buffer);
    var small: [4]u8 = undefined;
    var cw: ChunkedWriter = .init(&out, &small);
    try cw.interface.writeAll("hello, world");
    try cw.interface.splatBytesAll("ab", 3);
    try cw.end();
    var d: ChunkedDecoder = .{ .lenience = .request };
    var decoded: std.ArrayList(u8) = .empty;
    defer decoded.deinit(testing.allocator);
    _ = try decodeAll(&d, out.buffered(), &decoded, 5);
    try testing.expect(d.done());
    try testing.expectEqualStrings("hello, worldababab", decoded.items);

    out = .fixed(&buffer);
    var lw: LengthWriter = .init(&out, 5, &small);
    try lw.interface.writeAll("abc");
    try lw.interface.flush();
    try expect.equal(@as(u64, 2), lw.remaining);
    try expect.failure(error.WriteFailed, lw.interface.writeAll("defgh"));
    try testing.expect(lw.overflowed);
}

test "fuzz: any response head is parsed or refused by name, and a parsed one holds no control character" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n", "HTTP/1.1 200 OK\nA: b\n c\n\n", "HTTP/1.0 404 Nope\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [512]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 32);
            var fields: [16]Field = undefined;
            const parsed = (parseResponse(bytes, &fields, .{ .max_head = .fromRaw(400), .max_fields = 16 }) catch return) orelse return;
            try testing.expect(parsed.len <= bytes.len);
            var it = parsed.head.headers.iterator();
            while (it.next()) |f| {
                try testing.expect(fields_mod.isToken(f.name));
                try testing.expect(!fields_mod.hasControl(f.value));
            }
            _ = responseFraming(.get, &parsed.head) catch return;
        }
    }.one, .{});
}

test "fuzz: a chunked body fed in any pieces decodes as it does whole" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = [_][]const u8{ "3\r\nabc\r\n0\r\n\r\n", "1;x=y\r\na\r\n0\r\nT: v\r\n\r\n" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [256]u8 = undefined;
            const in = inputs.draw(case, &buf, &seeds, 32);
            var whole: std.ArrayList(u8) = .empty;
            defer whole.deinit(testing.allocator);
            var a: ChunkedDecoder = .{};
            const whole_result = decodeAll(&a, in, &whole, in.len + 1);
            var pieces: std.ArrayList(u8) = .empty;
            defer pieces.deinit(testing.allocator);
            var b: ChunkedDecoder = .{};
            const piece_result = decodeAll(&b, in, &pieces, 3);
            if (whole_result) |n| {
                try expect.equal(n, try piece_result);
                try testing.expectEqualStrings(whole.items, pieces.items);
                try expect.equal(a.done(), b.done());
            } else |err| try expect.failure(err, piece_result);
        }
    }.one, .{});
}

test "a status line names the status and its reason" {
    var buf: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeStatusLine(&w, .not_found);
    try writeStatusLine(&w, @fromBackingInt(@intCast(299)));
    try testing.expectEqualStrings("HTTP/1.1 404 Not Found\r\nHTTP/1.1 299 \r\n", w.buffered());
}

test "a request target's writer refuses exactly the bytes its reader refuses" {
    for (0..256) |i| {
        const c: u8 = @intCast(i);
        const piece = [_]u8{c};
        var out_buffer: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&out_buffer);
        const written = if (writeRequestHead(&w, .{ .method = .get, .target = &.{ "/", &piece }, .host = "h" })) |_| true else |err| refused: {
            try expect.equal(error.InvalidRequestLine, err);
            try expect.equal(0, w.buffered().len);
            break :refused false;
        };
        var line_buffer: [64]u8 = undefined;
        const line = try std.mem.print(&line_buffer, "GET /{c} HTTP/1.1\r\nHost: h\r\n\r\n", .{c});
        var fields: [4]Field = undefined;
        const read = if (parseRequest(line, &fields, .{})) |parsed| parsed != null else |_| false;
        try expect.equal(written, read);
        try expect.equal(written, isTargetByte(c));
    }
}

test "a status line's writer refuses exactly the codes its reader refuses" {
    for (0..1024) |i| {
        const code: u10 = @intCast(i);
        var out_buffer: [64]u8 = undefined;
        var w: Io.Writer = .fixed(&out_buffer);
        const written = if (writeStatusLine(&w, @fromBackingInt(code))) |_| true else |err| refused: {
            try expect.equal(error.InvalidStatusLine, err);
            try expect.equal(0, w.buffered().len);
            break :refused false;
        };
        var line_buffer: [96]u8 = undefined;
        const line = if (written)
            try std.mem.print(&line_buffer, "{s}\r\n", .{w.buffered()})
        else
            try std.mem.print(&line_buffer, "HTTP/1.1 {d} \r\n\r\n", .{code});
        var fields: [4]Field = undefined;
        const parsed = parseResponse(line, &fields, .{}) catch null;
        try expect.equal(written, parsed != null);
        if (parsed) |p| try expect.equal(code, @backingInt(p.head.status));
    }
}
