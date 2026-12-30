//! HTTP/3 (RFC 9114), sans I/O: its frames, settings and error codes, the
//! streams that go beside the requests, and the message on a request's own.
//! The field sections are `wire.qpack`'s. QUIC, and what ties the streams of
//! one connection together, is not here.
//!
//! Each reader is given all that came on its stream and was not used, and
//! says how much of it is done with; it keeps no bytes. What a peer does
//! wrong is an error with a code of its own (`ErrorCode.of`), and
//! `endsConnection` says whether it costs the stream or the connection.

const frame = @import("h3/frame.zig");
const Field = @import("hpack.zig").Field;

pub const Role = frame.Role;
pub const FrameType = frame.FrameType;
pub const StreamType = frame.StreamType;
pub const ErrorCode = frame.ErrorCode;
pub const Error = frame.Error;
pub const endsConnection = frame.endsConnection;
/// A frame's type and length.
pub const Head = frame.Head;
/// A GOAWAY, a MAX_PUSH_ID or a CANCEL_PUSH; `Control.writeGoaway` keeps a
/// GOAWAY's order.
pub const writeId = frame.writeId;
pub const writePriorityUpdate = frame.writePriorityUpdate;
pub const reserved = frame.reserved;
/// What each end says of itself, and what a client keeps of it for 0-RTT.
pub const Settings = @import("h3/Settings.zig");
/// The control streams.
pub const Control = @import("h3/Control.zig");
/// The unidirectional streams a peer opens.
pub const Streams = @import("h3/Streams.zig");
/// The message that comes on a request stream.
pub const Incoming = @import("h3/Incoming.zig");
/// HTTP datagrams in QUIC's.
pub const Datagram = @import("h3/Datagram.zig");

/// The size of `fields` as SETTINGS_MAX_FIELD_SECTION_SIZE counts it (§4.2.2):
/// every name and value, and 32 for each field. A section larger than the
/// peer's setting is not sent.
pub fn sectionSize(fields: []const Field) u64 {
    var size: u64 = 0;
    for (fields) |f| size += f.name.len + f.value.len + 32;
    return size;
}

test {
    _ = frame;
    _ = Settings;
    _ = Control;
    _ = Streams;
    _ = Incoming;
    _ = Datagram;
}

const std = @import("std");
const testing = std.testing;
const expect = @import("shakedown").expect;
const qpack = @import("qpack.zig");
const message = @import("message.zig");
const fields_mod = @import("fields.zig");

test "a request goes from fields to a stream's bytes and back" {
    const pseudo: message.Pseudo = .{ .method = "CONNECT", .scheme = "https", .authority = "a.example", .path = "/chat", .protocol = "websocket" };
    var sent: [6]Field = undefined;
    const n = try pseudo.put(&sent);
    sent[n] = .{ .name = "sec-websocket-version", .value = "13" };
    try expect.equal(6, n + 1);
    try expect.equal(7 + 7 + 7 + 5 + 10 + 9 + 5 + 5 + 9 + 9 + 21 + 2 + 6 * 32, sectionSize(&sent));

    // One end writes, without a dynamic table.
    var none: [0]u8 = .{};
    var entry: [2]qpack.Table.Entry = undefined;
    var encoder: qpack.Encoder = .init(.init(&none, entry[0..1], 0), &.{});
    var instructions: std.Io.Writer = .fixed(&none);
    var section_buffer: [256]u8 = undefined;
    const section = try encoder.encode(&instructions, 0, 0, &sent, &section_buffer);
    var stream: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&stream);
    try (Head{ .kind = .headers, .len = @intCast(section.len) }).write(&w); // safe: under 256
    try w.writeAll(section);
    try (Head{ .kind = .data, .len = 2 }).write(&w);
    try w.writeAll("hi");

    // The other reads.
    var in: Incoming = .init(.{ .request = .{ .connect_protocol = true } }, .{});
    const step = try in.next(w.buffered());
    var decoder: qpack.Decoder = .init(.init(&none, entry[1..], 0), &.{});
    var answers: std.Io.Writer = .fixed(&none);
    var text: [256]u8 = undefined;
    var decoded: [8]Field = undefined;
    const got = try decoder.decode(&answers, 0, step.what.section, &text, &decoded);
    var strings: [256]u8 = undefined;
    var kept: [8]fields_mod.Field = undefined;
    const head = try in.request(try message.copyRequest(&strings, &kept, got.fields));
    try testing.expectEqualStrings("websocket", head.protocol.?);
    try testing.expectEqualStrings("/chat", head.path);
    try testing.expectEqualStrings("13", head.fields[0].value);
    const data = try in.next(w.buffered()[step.used..]);
    try testing.expectEqualStrings("hi", data.what.data);
    try in.end(w.end - step.used - data.used);
}
