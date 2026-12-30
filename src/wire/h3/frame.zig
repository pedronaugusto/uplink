//! HTTP/3's frames, stream types and error codes (RFC 9114 §6.2, §7, §8.1):
//! what each number means, a frame's head read and written, and the small
//! frames written whole.

const std = @import("std");
const varint = @import("../varint.zig");
const Priority = @import("../priority.zig").Priority;
const Field = @import("../hpack.zig").Field;
const Io = std.Io;

/// Who an end of the connection is. A frame one may send is often one the
/// other may not.
pub const Role = enum { client, server };

/// A frame's type (§7.2, and RFC 9218 §7.2's two). An unknown one is passed
/// over wherever it stands (§9).
pub const FrameType = enum(u62) {
    data = 0x00,
    headers = 0x01,
    cancel_push = 0x03,
    settings = 0x04,
    push_promise = 0x05,
    goaway = 0x07,
    max_push_id = 0x0d,
    /// PRIORITY_UPDATE of a request's response.
    priority_update = 0xf0700,
    /// PRIORITY_UPDATE of a push.
    priority_update_push = 0xf0701,
    _,

    /// Whether it is a frame HTTP/2 has and HTTP/3 has not, which nobody may
    /// send (§7.2.8).
    pub fn isHttp2(kind: FrameType) bool {
        return switch (@backingInt(kind)) {
            // PRIORITY, PING, WINDOW_UPDATE and CONTINUATION.
            0x02, 0x06, 0x08, 0x09 => true,
            else => false,
        };
    }
};

/// What a unidirectional stream is for, its first number (§6.2, RFC 9204
/// §4.2).
pub const StreamType = enum(u62) {
    control = 0x00,
    push = 0x01,
    qpack_encoder = 0x02,
    qpack_decoder = 0x03,
    _,
};

/// The code a stream or the connection is ended with. One that is not known
/// is as good as `no_error` (§9).
pub const ErrorCode = enum(u62) {
    /// A datagram or a capsule that is not one (RFC 9297 §5.2).
    datagram_error = 0x33,
    no_error = 0x100,
    general_protocol_error = 0x101,
    internal_error = 0x102,
    stream_creation_error = 0x103,
    closed_critical_stream = 0x104,
    frame_unexpected = 0x105,
    frame_error = 0x106,
    excessive_load = 0x107,
    id_error = 0x108,
    settings_error = 0x109,
    missing_settings = 0x10a,
    /// Nothing was done with the request: it may go again.
    request_rejected = 0x10b,
    request_cancelled = 0x10c,
    request_incomplete = 0x10d,
    message_error = 0x10e,
    connect_error = 0x10f,
    version_fallback = 0x110,
    qpack_decompression_failed = 0x200,
    qpack_encoder_stream_error = 0x201,
    qpack_decoder_stream_error = 0x202,
    _,

    /// The code that says `err` to the peer.
    pub fn of(err: Error) ErrorCode {
        return switch (err) {
            error.StreamCreationError => .stream_creation_error,
            error.ClosedCriticalStream => .closed_critical_stream,
            error.FrameUnexpected => .frame_unexpected,
            error.FrameError => .frame_error,
            error.ExcessiveLoad => .excessive_load,
            error.IdError => .id_error,
            error.SettingsError => .settings_error,
            error.MissingSettings => .missing_settings,
            error.RequestIncomplete => .request_incomplete,
            error.MessageError => .message_error,
            error.DatagramError => .datagram_error,
            error.DecompressionFailed => .qpack_decompression_failed,
            error.EncoderStreamError => .qpack_encoder_stream_error,
            error.DecoderStreamError => .qpack_decoder_stream_error,
        };
    }
};

/// What a peer does that the RFCs do not allow, each with a code of its own
/// (`ErrorCode.of`).
pub const Error = error{
    /// A second control or QPACK stream, or one a peer may not open.
    StreamCreationError,
    /// The control stream or a QPACK stream ended.
    ClosedCriticalStream,
    /// A frame where it may not stand.
    FrameUnexpected,
    /// A frame longer or shorter than its fields, or cut short.
    FrameError,
    /// More work than the requests are worth.
    ExcessiveLoad,
    /// A stream or push id that cannot be, or one that goes the wrong way.
    IdError,
    /// A setting HTTP/3 does not have, one given twice, a value out of range,
    /// or less than what was remembered.
    SettingsError,
    /// The control stream begins with another frame than SETTINGS.
    MissingSettings,
    /// A request's stream ended before its head.
    RequestIncomplete,
    /// A malformed message (§4.1.2).
    MessageError,
    /// A datagram without a stream it can belong to (RFC 9297 §2.1).
    DatagramError,
    /// RFC 9204 §6's three.
    DecompressionFailed,
    EncoderStreamError,
    DecoderStreamError,
};

/// Whether `err` ends the connection. The others end the one stream they are
/// found on, and the rest of the connection goes on.
pub fn endsConnection(err: Error) bool {
    return switch (err) {
        error.RequestIncomplete, error.MessageError => false,
        else => true,
    };
}

/// A frame's type and the length of its payload.
pub const Head = struct {
    kind: FrameType,
    len: u62,

    /// The most bytes a head takes.
    pub const max_len = 2 * varint.max_len;

    /// Read the head at `pos.*`; where the bytes end within it, `pos` stays.
    pub fn read(bytes: []const u8, pos: *usize) error{Truncated}!Head {
        var at = pos.*;
        const kind = try varint.read(bytes, &at);
        const len = try varint.read(bytes, &at);
        pos.* = at;
        return .{ .kind = @fromBackingInt(kind), .len = len };
    }

    /// Write the head. The payload follows, `len` bytes: a DATA frame's data,
    /// a HEADERS frame's section.
    pub fn write(h: Head, w: *Io.Writer) Io.Writer.Error!void {
        try varint.write(w, @backingInt(h.kind));
        try varint.write(w, h.len);
    }
};

/// The one number that is the whole payload of a GOAWAY, a MAX_PUSH_ID or a
/// CANCEL_PUSH.
pub fn readId(payload: []const u8) error{FrameError}!u62 {
    var pos: usize = 0;
    const id = varint.read(payload, &pos) catch |err| switch (err) {
        error.Truncated => return error.FrameError,
    };
    if (pos != payload.len) return error.FrameError;
    return id;
}

/// Write a GOAWAY, a MAX_PUSH_ID or a CANCEL_PUSH with its id.
pub fn writeId(w: *Io.Writer, kind: FrameType, id: u62) Io.Writer.Error!void {
    try (Head{ .kind = kind, .len = @intCast(varint.encodedLen(id)) }).write(w); // safe: 8 at most
    try varint.write(w, id);
}

/// Write a PRIORITY_UPDATE for the response on `stream`, on a client's
/// control stream (RFC 9218 §7.2).
pub fn writePriorityUpdate(w: *Io.Writer, stream: u62, priority: Priority) Io.Writer.Error!void {
    var value: [Priority.max_len]u8 = undefined;
    var vw: Io.Writer = .fixed(&value);
    try priority.write(&vw);
    try (Head{ .kind = .priority_update, .len = @intCast(varint.encodedLen(stream) + vw.end) }).write(w); // safe: 15 at most
    try varint.write(w, stream);
    try w.writeAll(vw.buffered());
}

/// The size of `fields` as SETTINGS_MAX_FIELD_SECTION_SIZE counts it (§4.2.2):
/// every name and value, and 32 for each field. A section larger than the
/// peer's setting is not sent.
pub fn sectionSize(fields: []const Field) u64 {
    var size: u64 = 0;
    for (fields) |f| size += f.name.len + f.value.len + 32;
    return size;
}

/// The `n`th of the numbers that are reserved to mean nothing, for frames,
/// streams, settings and codes alike (§7.2.8): sent now and then, they keep
/// peers passing over what they do not know.
pub fn reserved(n: u32) u62 {
    return 0x1f * @as(u62, n) + 0x21;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a head is written and read, and one cut short waits" {
    var buffer: [Head.max_len]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try (Head{ .kind = .headers, .len = 300 }).write(&w);
    try expect.equalSlices(u8, &.{ 0x01, 0x41, 0x2c }, w.buffered());
    var pos: usize = 0;
    try expect.failure(error.Truncated, Head.read(w.buffered()[0..2], &pos));
    try expect.equal(0, pos);
    const head = try Head.read(w.buffered(), &pos);
    try expect.equal(.headers, head.kind);
    try expect.equal(300, head.len);
    try expect.equal(3, pos);
}

test "the frames of one id, and a priority, are written as their RFCs lay them out" {
    var buffer: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try writeId(&w, .goaway, 100);
    try expect.equalSlices(u8, &.{ 0x07, 0x02, 0x40, 0x64 }, w.buffered());
    try expect.equal(100, try readId(w.buffered()[2..]));
    try expect.failure(error.FrameError, readId(&.{}));
    try expect.failure(error.FrameError, readId(&.{ 0x40, 0x64, 0x00 }));
    w = .fixed(&buffer);
    try writePriorityUpdate(&w, 4, .{ .urgency = 0, .incremental = true });
    // 0xf0700 in four bytes, seven of payload.
    try expect.equalSlices(u8, "\x80\x0f\x07\x00\x07\x04u=0, i", w.buffered());
}

test "the reserved numbers are the RFC's, and HTTP/2's frames are known for what they are" {
    try expect.equal(0x21, reserved(0));
    try expect.equal(0x40, reserved(1));
    var http2: usize = 0;
    for (0..0x20) |n| {
        if (@as(FrameType, @fromBackingInt(@intCast(n))).isHttp2()) http2 += 1; // safe: under 0x20
    }
    try expect.equal(4, http2);
}

test "every error has a code of its own" {
    const errors = [_]Error{
        error.StreamCreationError, error.ClosedCriticalStream, error.FrameUnexpected,    error.FrameError,         error.ExcessiveLoad,
        error.IdError,             error.SettingsError,        error.MissingSettings,    error.RequestIncomplete,  error.MessageError,
        error.DatagramError,       error.DecompressionFailed,  error.EncoderStreamError, error.DecoderStreamError,
    };
    for (errors, 0..) |a, i| for (errors[0..i]) |b| try testing.expect(ErrorCode.of(a) != ErrorCode.of(b));
    try testing.expect(!endsConnection(error.MessageError));
    try testing.expect(endsConnection(error.FrameError));
}
