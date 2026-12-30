//! HTTP/3's settings (RFC 9114 §7.2.4): what each end says once, in the first
//! frame of its control stream. The defaults are those of a peer that says
//! nothing.
//!
//! 0-RTT data goes by the settings the server had the last time, or by the
//! defaults (§7.2.4.2). A client that goes by the former keeps them beside the
//! session's ticket, and a server has them in it: `store` writes them and `read`
//! reads them back, as it does a frame's payload.

const std = @import("std");
const varint = @import("../varint.zig");
const frame = @import("frame.zig");
const Io = std.Io;

const Settings = @This();

/// SETTINGS_QPACK_MAX_TABLE_CAPACITY (RFC 9204 §5): the largest dynamic table
/// the other end's encoder may make this one keep.
qpack_table: u62 = 0,
/// SETTINGS_MAX_FIELD_SECTION_SIZE: the largest message head it takes, each
/// field counted with 32 bytes more (`h3.sectionSize`); null for any.
max_field_section: ?u62 = null,
/// SETTINGS_QPACK_BLOCKED_STREAMS (RFC 9204 §5): how many streams may wait
/// for the encoder stream.
blocked_streams: u62 = 0,
/// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220 §3): a server takes extended
/// `CONNECT`, and so a WebSocket.
connect_protocol: bool = false,
/// SETTINGS_H3_DATAGRAM (RFC 9297 §2.1.1): HTTP datagrams are taken in QUIC's
/// own. They may be sent once both ends have said so.
datagrams: bool = false,

/// The identifiers known here.
const Id = enum(u62) {
    qpack_table = 0x01,
    max_field_section = 0x06,
    blocked_streams = 0x07,
    connect_protocol = 0x08,
    datagrams = 0x33,
    _,
};

/// The most bytes `store` writes.
pub const max_stored_len = 5 * 2 * varint.max_len;

/// Read a SETTINGS frame's payload, or what `store` wrote. A setting HTTP/2
/// has and HTTP/3 has not is refused, as is a known one given twice; an
/// unknown one is passed over.
pub fn read(payload: []const u8) error{ FrameError, SettingsError }!Settings {
    var s: Settings = .{};
    var seen: struct { qpack_table: bool = false, max_field_section: bool = false, blocked_streams: bool = false, connect_protocol: bool = false, datagrams: bool = false } = .{};
    var pos: usize = 0;
    while (pos < payload.len) {
        const id = try number(payload, &pos);
        const value = try number(payload, &pos);
        switch (@as(Id, @fromBackingInt(id))) {
            .qpack_table => {
                try once(&seen.qpack_table);
                s.qpack_table = value;
            },
            .max_field_section => {
                try once(&seen.max_field_section);
                s.max_field_section = value;
            },
            .blocked_streams => {
                try once(&seen.blocked_streams);
                s.blocked_streams = value;
            },
            .connect_protocol => {
                try once(&seen.connect_protocol);
                s.connect_protocol = try boolean(value);
            },
            .datagrams => {
                try once(&seen.datagrams);
                s.datagrams = try boolean(value);
            },
            // ENABLE_PUSH, MAX_CONCURRENT_STREAMS, INITIAL_WINDOW_SIZE and
            // MAX_FRAME_SIZE, and the number HTTP/2 left free (§7.2.4.1).
            _ => switch (id) {
                0x00, 0x02, 0x03, 0x04, 0x05 => return error.SettingsError,
                else => {},
            },
        }
    }
    return s;
}

fn number(payload: []const u8, pos: *usize) error{FrameError}!u62 {
    return varint.read(payload, pos) catch |err| return switch (err) {
        error.Truncated => error.FrameError,
    };
}

fn once(seen: *bool) error{SettingsError}!void {
    if (seen.*) return error.SettingsError;
    seen.* = true;
}

fn boolean(value: u62) error{SettingsError}!bool {
    return switch (value) {
        0 => false,
        1 => true,
        else => error.SettingsError,
    };
}

/// Write the settings that are not at their defaults, as a client keeps them:
/// a SETTINGS frame's payload.
pub fn store(s: Settings, w: *Io.Writer) Io.Writer.Error!void {
    if (s.qpack_table != 0) try setting(w, .qpack_table, s.qpack_table);
    if (s.max_field_section) |most| try setting(w, .max_field_section, most);
    if (s.blocked_streams != 0) try setting(w, .blocked_streams, s.blocked_streams);
    if (s.connect_protocol) try setting(w, .connect_protocol, 1);
    if (s.datagrams) try setting(w, .datagrams, 1);
}

fn setting(w: *Io.Writer, id: Id, value: u62) Io.Writer.Error!void {
    try varint.write(w, @backingInt(id));
    try varint.write(w, value);
}

/// Write the SETTINGS frame, and in it a reserved setting that a peer passes
/// over (§7.2.4.1), so that one which cannot shows early.
pub fn write(s: Settings, w: *Io.Writer) Io.Writer.Error!void {
    var payload: [max_stored_len + 2 * varint.max_len]u8 = undefined;
    var pw: Io.Writer = .fixed(&payload);
    try s.store(&pw);
    try varint.write(&pw, frame.reserved(0));
    try varint.write(&pw, 0);
    try (frame.Head{ .kind = .settings, .len = @intCast(pw.end) }).write(w); // safe: under 100
    try w.writeAll(pw.buffered());
}

/// Whether `now` still allows all that was done under `before`. A client
/// whose 0-RTT data was accepted under the settings it remembered holds the
/// server's frame to them; a server that would accept such data asks the same
/// of its own settings first, and refuses the data if they fail it.
pub fn allowsEarly(now: Settings, before: Settings) error{ SettingsError, DecoderStreamError }!void {
    // RFC 9204 §3.2.3: the capacity counts in every section's prefix.
    if (before.qpack_table != 0 and now.qpack_table != before.qpack_table) return error.DecoderStreamError;
    if (now.blocked_streams < before.blocked_streams) return error.SettingsError;
    if (before.connect_protocol and !now.connect_protocol) return error.SettingsError;
    if (before.datagrams and !now.datagrams) return error.SettingsError;
    // One that was given may not be left out, nor one come where none was.
    if ((now.max_field_section == null) != (before.max_field_section == null)) return error.SettingsError;
    if (now.max_field_section) |most| if (most < before.max_field_section.?) return error.SettingsError;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

test "settings are written, read and stored" {
    const settings: Settings = .{ .qpack_table = 4096, .max_field_section = 65_536, .blocked_streams = 16, .connect_protocol = true, .datagrams = true };
    var buffer: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try settings.write(&w);
    var pos: usize = 0;
    const head = try frame.Head.read(w.buffered(), &pos);
    try expect.equal(.settings, head.kind);
    try expect.equal(w.end - pos, head.len);
    try expect.equal(settings, try read(w.buffered()[pos..]));
    w = .fixed(&buffer);
    try settings.store(&w);
    try expect.equalSlices(u8, &.{ 0x01, 0x50, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x07, 0x10, 0x08, 0x01, 0x33, 0x01 }, w.buffered());
    try expect.equal(settings, try read(w.buffered()));
    // Defaults take no bytes.
    w = .fixed(&buffer);
    try (Settings{}).store(&w);
    try expect.equal(0, w.end);
    try expect.equal(Settings{}, try read(&.{}));
    const most = std.math.maxInt(u62);
    try (Settings{ .qpack_table = most, .max_field_section = most, .blocked_streams = most, .connect_protocol = true, .datagrams = true }).store(&w);
    try testing.expect(w.end <= max_stored_len);
}

test "settings HTTP/3 does not have, twice given or out of range are refused, and unknown ones passed over" {
    const refused = [_][]const u8{
        &.{ 0x00, 0x00 }, &.{ 0x02, 0x00 }, &.{ 0x03, 0x01 },             &.{ 0x04, 0x01 },             &.{ 0x05, 0x01 },
        &.{ 0x08, 0x02 }, &.{ 0x33, 0x02 }, &.{ 0x01, 0x00, 0x01, 0x00 }, &.{ 0x08, 0x01, 0x08, 0x01 },
    };
    for (refused) |payload| try expect.failure(error.SettingsError, read(payload));
    for ([_][]const u8{ &.{0x01}, &.{ 0x01, 0x40 }, &.{ 0x01, 0x00, 0x40 } }) |payload| {
        try expect.failure(error.FrameError, read(payload));
    }
    try expect.equal(Settings{ .blocked_streams = 3 }, try read(&.{ 0x21, 0x05, 0x07, 0x03, 0x21, 0x05 }));
}

test "settings that take back what early data relied on are refused" {
    const before: Settings = .{ .qpack_table = 100, .max_field_section = 1000, .blocked_streams = 4, .connect_protocol = true, .datagrams = true };
    try before.allowsEarly(before);
    try before.allowsEarly(.{ .max_field_section = 10 });
    var more = before;
    more.max_field_section = 2000;
    more.blocked_streams = 5;
    try more.allowsEarly(before);
    var now = before;
    now.qpack_table = 200;
    try expect.failure(error.DecoderStreamError, now.allowsEarly(before));
    now = before;
    now.max_field_section = 999;
    try expect.failure(error.SettingsError, now.allowsEarly(before));
    now.max_field_section = null;
    try expect.failure(error.SettingsError, now.allowsEarly(before));
    try expect.failure(error.SettingsError, before.allowsEarly(now));
    now = before;
    now.blocked_streams = 3;
    try expect.failure(error.SettingsError, now.allowsEarly(before));
    now = before;
    now.connect_protocol = false;
    try expect.failure(error.SettingsError, now.allowsEarly(before));
    now = before;
    now.datagrams = false;
    try expect.failure(error.SettingsError, now.allowsEarly(before));
}

test "fuzz: any payload is read or refused, and what is read is stored and read again" {
    const shakedown = @import("shakedown");
    const inputs = @import("../../testing/inputs.zig");
    const seeds = [_][]const u8{ &.{ 0x01, 0x50, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x07, 0x10, 0x08, 0x01, 0x33, 0x01 }, &.{ 0x21, 0x05, 0x07, 0x03 } };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [96]u8 = undefined;
            const payload = inputs.draw(case, &buf, &seeds, 16);
            const settings = read(payload) catch |err| switch (err) {
                error.FrameError, error.SettingsError => return,
            };
            var stored: [max_stored_len]u8 = undefined;
            var w: Io.Writer = .fixed(&stored);
            try settings.store(&w);
            try expect.equal(settings, try read(w.buffered()));
            try settings.allowsEarly(settings);
        }
    }.one, .{});
}
