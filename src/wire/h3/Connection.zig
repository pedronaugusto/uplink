//! One HTTP/3 connection's state beside its requests, sans I/O (RFC 9114):
//! the settings both ways, the streams that go beside the requests, both ends
//! of QPACK, GOAWAY both ways, and the limits that keep a peer from spending
//! this end's memory and time. A request's own stream is `Incoming`'s to
//! read; windows, resets and the streams at once are QUIC's.
//!
//! The driver moves bytes and knows no more of them. What the peer sends on a
//! unidirectional stream it reads into `room`, counts with `came`, and asks
//! `next` for until there is nothing. What this end has to say on its own
//! three is `pending`, and `sent` once QUIC has taken it.
//!
//! An `Error` ends the connection, with the code `ErrorCode.of` gives. So does
//! a peer that asks this end to stop one of its three streams: that is
//! `ClosedCriticalStream` too (§6.2.1).
//!
//! All memory is the caller's, given at `init`.

const std = @import("std");
const aegis = @import("aegis");
const varint = @import("../varint.zig");
const qpack = @import("../qpack.zig");
const Field = @import("../hpack.zig").Field;
const Priority = @import("../priority.zig").Priority;
const frame = @import("frame.zig");
const Settings = @import("Settings.zig");
const Control = @import("Control.zig");
const Streams = @import("Streams.zig");
const Io = std.Io;

const Connection = @This();

role: frame.Role,
limits: Limits,
/// The control streams: `settings` are the peer's once they are here, and
/// `goaway` and `sent_goaway` who closes.
control: Control,
/// Private: which of its streams the peer has opened.
streams: Streams,
/// Private: the two ends of QPACK.
decoder: qpack.Decoder,
encoder: qpack.Encoder,
/// Private: what came on the peer's three streams and is not used, and what
/// this end has for its own.
in: Buffers,
out: Buffers,
/// Private: the first request that has not begun, as far as is known here.
next_request: u62 = 0,
/// Private: the requests begun, and given up, since the count was last taken.
begun: u32 = 0,
given_up: u32 = 0,
/// Private: the streams of no known kind since a request last began.
strangers: u32 = 0,

const Buffers = std.EnumArray(Own, Held);

/// This end's three streams, each of which it opens first of all, and never
/// ends.
pub const Own = enum {
    control,
    /// What this end's QPACK encoder says.
    encoder,
    /// What its decoder answers.
    decoder,
};

/// What a client may spend.
pub const Limits = struct {
    /// The requests over which those given up are counted.
    window: u32 = 1000,
    /// How many of them a client may give up once they have begun: each costs
    /// a server its handler's start, and the client next to nothing (Rapid
    /// Reset, CVE-2023-44487). HTTP/2's figure.
    max_given_up: u32 = 200,
};

/// A unidirectional stream the peer opened, for as long as it is read.
pub const Uni = struct {
    /// What it carries, once it has said so.
    kind: ?Streams.Kind = null,
    /// Private: the bytes until then.
    first: [varint.max_len]u8 = undefined,
    len: usize = 0,
};

/// What one of the peer's streams told.
pub const Event = union(enum) {
    /// The peer's settings are here, in `control.settings`.
    settings,
    /// The peer closes: `control.goaway` has the id, and `unprocessed` says
    /// which of a client's requests may go again.
    goaway,
    /// To a server: a client changes a response's priority, perhaps before the
    /// request is here. That the id is one of the requests the client may open
    /// by now is the driver's to check, which knows how many it has allowed:
    /// past them it is `IdError` (RFC 9218 §7.2).
    priority: struct { stream: u62, priority: Priority },
    /// What the section of this request waited for has come: it is to be given
    /// to `section` again.
    unblocked: u62,
    /// The stream is of no kind known here. It is not read on: the driver asks
    /// the peer to stop it, with `ErrorCode.stream_creation_error`.
    unknown,
};

/// What ends the connection, all of it the peer's doing.
pub const Error = error{
    StreamCreationError,
    ClosedCriticalStream,
    FrameUnexpected,
    FrameError,
    ExcessiveLoad,
    IdError,
    SettingsError,
    MissingSettings,
    DecompressionFailed,
    EncoderStreamError,
    DecoderStreamError,
};

/// The memory a connection takes.
pub const Memory = struct {
    /// The peer's table: `qpack.Table.bytesFor` and `entriesFor` what the
    /// settings allow.
    decoder_bytes: []u8,
    decoder_entries: []qpack.Table.Entry,
    /// This end's own, at most `encoder_table` of what the peer allows.
    encoder_table: usize,
    encoder_bytes: []u8,
    encoder_entries: []qpack.Table.Entry,
    /// As many as the settings let wait.
    blocked: []qpack.Decoder.Blocked,
    /// The heads sent that the peer may have yet to acknowledge: with none
    /// free, a head goes without the table.
    sections: []qpack.Encoder.Section,
    /// `bytesFor` the peer's table.
    bytes: []u8,
};

/// The bytes of `Memory.bytes` for a peer's table of `table`.
pub fn bytesFor(table: usize) usize {
    return control_in + qpack.Decoder.instructionBytes(table) + decoder_in + control_out + encoder_out + decoder_out;
}

/// A whole frame of the peer's control stream.
const control_in = frame.Head.max_len + Control.max_payload;
/// The peer's acknowledgements, which are a few bytes each.
const decoder_in = 64;
/// The start, and the two GOAWAYs a connection says at most.
const control_out = varint.max_len + frame.Head.max_len + Settings.max_stored_len + 2 * varint.max_len + 2 * (frame.Head.max_len + varint.max_len);
/// The instructions of one head.
const encoder_out = 2048;
/// The answers to some hundred sections: a peer that takes none for so long
/// is not reading.
const decoder_out = 1024;

/// Bytes of one stream, in order.
const Held = struct {
    bytes: []u8,
    start: usize = 0,
    end: usize = 0,

    fn items(h: *const Held) []const u8 {
        return h.bytes[h.start..h.end];
    }

    /// The room behind the bytes, which move to the front for it.
    fn room(h: *Held) []u8 {
        if (h.start != 0) {
            const len = h.end - h.start;
            @memmove(h.bytes[0..len], h.bytes[h.start..h.end]);
            h.start = 0;
            h.end = len;
        }
        return h.bytes[h.end..];
    }

    /// The first `n` are done with.
    fn drop(h: *Held, n: usize) void {
        h.start += n;
        aegis.assert.invariant(h.start <= h.end, "only bytes that are held are done with");
    }
};

/// A connection as `role`, which says `local` of itself. The first bytes of its
/// three streams are pending.
pub fn init(role: frame.Role, local: Settings, limits: Limits, memory: Memory) Connection {
    const table = aegis.int.cast(usize, local.qpack_table) catch aegis.assert.never("a table in memory is counted in usize");
    aegis.assert.invariant(memory.blocked.len == local.blocked_streams, "as many sections may wait as the peer is told");
    aegis.assert.invariant(memory.bytes.len >= bytesFor(table), "memory.bytes.len >= bytesFor(table)");
    aegis.assert.invariant(limits.window != 0, "requests are counted over one at least");
    var left = memory.bytes;
    var c: Connection = .{
        .role = role,
        .limits = limits,
        .control = .{ .role = role },
        .streams = .{ .role = role },
        .decoder = .init(.init(memory.decoder_bytes, memory.decoder_entries, table), memory.blocked),
        .encoder = .init(.init(memory.encoder_bytes, memory.encoder_entries, memory.encoder_table), memory.sections),
        .in = .init(.{
            .control = cut(&left, control_in),
            .encoder = cut(&left, qpack.Decoder.instructionBytes(table)),
            .decoder = cut(&left, decoder_in),
        }),
        .out = .init(.{
            .control = cut(&left, control_out),
            .encoder = cut(&left, encoder_out),
            .decoder = cut(&left, decoder_out),
        }),
    };
    c.begins(.control, local);
    c.begins(.encoder, local);
    c.begins(.decoder, local);
    return c;
}

fn cut(left: *[]u8, n: usize) Held {
    defer left.* = left.*[n..];
    return .{ .bytes = left.*[0..n] };
}

/// The first bytes of a stream of this end's: its type, and on the control
/// stream the settings.
fn begins(c: *Connection, own: Own, local: Settings) void {
    const held = c.out.getPtr(own);
    var w: Io.Writer = .fixed(held.room());
    const written = switch (own) {
        .control => Control.writeStart(&w, local),
        .encoder => varint.write(&w, @backingInt(frame.StreamType.qpack_encoder)),
        .decoder => varint.write(&w, @backingInt(frame.StreamType.qpack_decoder)),
    };
    written catch aegis.assert.never("a new stream's buffer holds its first bytes");
    held.end += w.end;
}

/// Where the next bytes of `uni` go, never an empty place once `next` has
/// said there is no more. A stream of an unknown kind is not read on.
pub fn room(c: *Connection, uni: *Uni) []u8 {
    const place = if (uni.kind) |kind| c.in.getPtr(carried(kind)).room() else uni.first[uni.len..];
    aegis.assert.invariant(place.len != 0, "what came is read before more is taken");
    return place;
}

/// `n` bytes came where `room` said.
pub fn came(c: *Connection, uni: *Uni, n: usize) void {
    if (uni.kind) |kind| c.in.getPtr(carried(kind)).end += n else uni.len += n;
}

fn carried(kind: Streams.Kind) Own {
    return switch (kind) {
        .control => .control,
        .encoder => .encoder,
        .decoder => .decoder,
        .unknown => aegis.assert.never("a stream of an unknown kind is not read on"),
    };
}

/// What came on `uni` that the driver must know, asked for until it is null:
/// then more bytes are needed.
pub fn next(c: *Connection, uni: *Uni) Error!?Event {
    if (uni.kind == null) {
        const opened = try c.streams.open(uni.first[0..uni.len]) orelse return null;
        uni.kind = opened.kind;
        if (opened.kind == .unknown) {
            try c.stranger();
            return .unknown;
        }
        const rest = uni.first[opened.used..uni.len];
        @memcpy(c.room(uni)[0..rest.len], rest);
        c.came(uni, rest.len);
    }
    if (uni.kind.? == .unknown) return null;
    const own = carried(uni.kind.?);
    const held = c.in.getPtr(own);
    switch (own) {
        .control => {
            const step = try c.control.next(held.items());
            held.drop(step.used);
            switch (step.what) {
                .more => return null,
                .settings => |s| {
                    try c.encoder.setLimit(s.qpack_table);
                    return .settings;
                },
                .goaway => return .goaway,
                .priority => |p| return .{ .priority = .{ .stream = p.stream, .priority = p.priority } },
            }
        },
        .encoder => {
            held.drop(try c.decoder.instructions(held.items()));
            return if (c.decoder.unblocked()) |stream| .{ .unblocked = stream } else null;
        },
        .decoder => {
            held.drop(try c.encoder.acknowledgements(held.items()));
            return null;
        },
    }
}

/// `uni` ended, or was reset, with nothing of it unread. One that never said
/// what it is may (§6.2).
pub fn ended(c: *Connection, uni: *const Uni) error{ ClosedCriticalStream, ExcessiveLoad }!void {
    return Streams.ended(uni.kind orelse return c.stranger());
}

/// A stream came for nothing: a peer may open as many between two requests
/// as it may send frames that say nothing.
fn stranger(c: *Connection) error{ExcessiveLoad}!void {
    if (c.strangers == Control.max_idle) return error.ExcessiveLoad;
    c.strangers += 1;
}

/// What this end has to say on its stream `own`, to go as soon as QUIC takes
/// it; it stays where it is until something else is asked of the connection.
pub fn pending(c: *Connection, own: Own) []const u8 {
    // Entries that no section spoke for are told of once, for all that came.
    // Without room for it they are told with the next that finds some.
    const answers: ?*Held = if (own == .decoder) c.answering() catch null else null;
    if (answers) |held| {
        var w: Io.Writer = .fixed(held.room());
        c.decoder.increment(&w) catch aegis.assert.never("the room holds one answer");
        held.end += w.end;
    }
    return c.out.getPtr(own).items();
}

/// The first `n` bytes of `pending` went.
pub fn sent(c: *Connection, own: Own, n: usize) void {
    c.out.getPtr(own).drop(n);
}

/// The decoder stream's buffer, with room for one answer. A peer that leaves
/// it full lets sections come that it does not hear about.
fn answering(c: *Connection) error{ExcessiveLoad}!*Held {
    const held = c.out.getPtr(.decoder);
    if (held.room().len < qpack.Decoder.max_answer_len) return error.ExcessiveLoad;
    return held;
}

/// Whether a request is one this end or its peer still does something with.
pub const Begun = enum {
    taken,
    /// At a server, the client opened it past this end's GOAWAY: it is reset
    /// with `ErrorCode.request_rejected`, and the client may send it again. At
    /// a client, the server's GOAWAY came first: it goes on another connection.
    refused,
};

/// A request begins on the stream `id`, which a client opened: this end, or
/// the peer.
pub fn begin(c: *Connection, id: u62) Begun {
    aegis.assert.invariant(id % 4 == 0, "a request is on a bidirectional stream of the client's");
    const least = if (c.role == .server) c.control.sent_goaway else c.control.goaway;
    if (least) |first| if (id >= first) return .refused;
    c.next_request = @max(c.next_request, after(id));
    c.control.worked();
    c.strangers = 0;
    c.begun += 1;
    if (c.begun >= c.limits.window) {
        c.begun = 0;
        c.given_up = 0;
    }
    return .taken;
}

/// To a client: the server took nothing of what was sent ahead of the handshake
/// (0-RTT), so no request has begun, the ids of those begin anew, and there is
/// nothing to say of them. Before any of this end's streams has begun.
pub fn refusedEarly(c: *Connection) void {
    const held = c.out.getPtr(.decoder);
    aegis.assert.invariant(c.role == .client and held.start == 0, "a client's streams begin once its handshake is done");
    held.end = varint.encodedLen(@backingInt(frame.StreamType.qpack_decoder));
    c.next_request = 0;
    c.begun = 0;
}

/// The request after `id`; the last there can be has none, and stands for
/// itself.
fn after(id: u62) u62 {
    return @min(id, Control.last_request - 4) + 4;
}

/// To a server: the client reset a request that had begun, before its answer
/// was whole.
pub fn gaveUp(c: *Connection) error{ExcessiveLoad}!void {
    c.given_up += 1;
    if (c.given_up > c.limits.max_given_up) return error.ExcessiveLoad;
}

/// Whether a client may open another request here: neither end closes.
pub fn opens(c: *const Connection) bool {
    return c.control.goaway == null and c.control.sent_goaway == null;
}

/// To a client, after a GOAWAY: whether the server did nothing with the
/// request `id` and will not, so that it may go again.
pub fn unprocessed(c: *const Connection, id: u62) bool {
    aegis.assert.invariant(c.role == .client, "a server's peer has no requests to answer");
    return if (c.control.goaway) |first| id >= first else false;
}

/// How a server closes (§5.2).
pub const Leave = enum {
    /// It will: the client opens no more requests, and those on their way are
    /// still taken. `now` follows, a round trip later or more.
    soon,
    /// Those that have begun are answered, and no other.
    now,
};

/// Say with a GOAWAY that this end closes. A client's says at once that it
/// takes no push, whichever `how`.
pub fn leave(c: *Connection, how: Leave) void {
    const id: u62 = if (c.role == .client) 0 else switch (how) {
        .soon => Control.last_request,
        .now => c.next_request,
    };
    if (c.control.sent_goaway) |last| if (last <= id) return;
    const held = c.out.getPtr(.control);
    var w: Io.Writer = .fixed(held.room());
    c.control.writeGoaway(&w, id) catch aegis.assert.never("the buffer holds the two GOAWAYs there are");
    held.end += w.end;
}

/// What a section's reading may come to besides an end of the connection.
pub const SectionError = error{
    /// The peer's decoder stream is not taken, the section is none, or it
    /// breaks what the settings allow: the connection ends.
    ExcessiveLoad,
    DecompressionFailed,
    /// The fields do not fit `out`, or are more than `fields`: the message is
    /// too large, and the connection as good as before.
    HeaderListTooLarge,
    TooManyFields,
};

/// Read `bytes`, the whole field section `Incoming` gave of the request
/// `stream`, into `fields`, every name and value copied into `out`. One that is
/// `blocked` is kept, and given again once the event `unblocked` names its
/// stream.
pub fn section(c: *Connection, stream: u62, bytes: []const u8, out: []u8, fields: []Field) SectionError!qpack.Decoder.Decoded {
    const held = try c.answering();
    var w: Io.Writer = .fixed(held.room());
    // Also a section too large is acknowledged.
    defer held.end += w.end;
    return c.decoder.decode(&w, stream, bytes, out, fields) catch |err| return switch (err) {
        error.DecompressionFailed => error.DecompressionFailed,
        error.HeaderListTooLarge => error.HeaderListTooLarge,
        error.TooManyFields => error.TooManyFields,
        error.WriteFailed => aegis.assert.never("the room holds one answer"),
    };
}

/// No section of the request `stream` will be read any more, and one may be
/// unread: either end reset it, or `Incoming` found a section too large. The
/// peer may then let go of what they refer to. Said once for a stream, and
/// for none that was read to its end.
pub fn cancel(c: *Connection, stream: u62) error{ExcessiveLoad}!void {
    const held = try c.answering();
    var w: Io.Writer = .fixed(held.room());
    c.decoder.cancel(&w, stream) catch aegis.assert.never("the room holds one answer");
    held.end += w.end;
}

/// The room `head` needs for `fields`.
pub fn mostBytes(fields: []const Field) usize {
    return frame.Head.max_len + qpack.Encoder.mostBytes(fields);
}

pub const HeadError = error{
    /// Larger than the peer's settings allow (§4.2.2). Nothing was written.
    HeadTooLarge,
    /// `out` is smaller than `mostBytes`.
    NoSpaceLeft,
};

/// Write `fields` as the HEADERS frame of a head or of trailers on the request
/// `stream` to the front of `out`; the frame. `credit` is how much QUIC takes
/// on this end's encoder stream now, whose `pending` goes before the frame, or
/// with it.
///
/// A frame that is written is sent, or its stream reset: the table keeps what
/// it refers to until the peer says that it has read it.
pub fn head(c: *Connection, stream: u62, credit: usize, fields: []const Field, out: []u8) HeadError![]const u8 {
    if (c.control.settings) |s| if (s.max_field_section) |most| {
        if (frame.sectionSize(fields) > most) return error.HeadTooLarge;
    };
    if (out.len < frame.Head.max_len) return error.NoSpaceLeft;
    const held = c.out.getPtr(.encoder);
    const instructions = held.room();
    // Behind bytes that wait for credit nothing goes whole.
    const takes: usize = if (held.items().len != 0) 0 else @min(credit, instructions.len);
    var w: Io.Writer = .fixed(instructions);
    defer held.end += w.end;
    const coded = c.encoder.encode(&w, takes, stream, fields, out[frame.Head.max_len..]) catch |err| return switch (err) {
        error.NoSpaceLeft => error.NoSpaceLeft,
        error.WriteFailed => aegis.assert.never("the encoder keeps to the credit, which the room holds"),
    };
    var before: Io.Writer = .fixed(out[0..frame.Head.max_len]);
    (frame.Head{ .kind = .headers, .len = @intCast(coded.len) }).write(&before) catch aegis.assert.never("a head takes `Head.max_len` at most"); // safe: a slice is shorter than 2^62
    @memmove(out[before.end..][0..coded.len], coded);
    return out[0 .. before.end + coded.len];
}

const testing = std.testing;
const expect = @import("shakedown").expect;

/// The memory of a small connection, whose tables have the 220 bytes of RFC
/// 9204's appendix B.
const TestMemory = struct {
    db: [qpack.Table.bytesFor(table)]u8 = undefined,
    de: [qpack.Table.entriesFor(table)]qpack.Table.Entry = undefined,
    eb: [qpack.Table.bytesFor(table)]u8 = undefined,
    ee: [qpack.Table.entriesFor(table)]qpack.Table.Entry = undefined,
    blocked: [2]qpack.Decoder.Blocked = undefined,
    sections: [8]qpack.Encoder.Section = undefined,
    bytes: [bytesFor(table)]u8 = undefined,

    const table = 220;
    const local: Settings = .{ .qpack_table = table, .blocked_streams = 2 };

    fn connection(m: *TestMemory, role: frame.Role, settings: Settings, limits: Limits) Connection {
        return .init(role, settings, limits, .{
            .decoder_bytes = &m.db,
            .decoder_entries = &m.de,
            .encoder_table = table,
            .encoder_bytes = &m.eb,
            .encoder_entries = &m.ee,
            .blocked = &m.blocked,
            .sections = &m.sections,
            .bytes = &m.bytes,
        });
    }
};

/// What a test was told, in order.
const Told = struct {
    events: [32]Event = undefined,
    len: usize = 0,

    fn add(t: *Told, event: Event) void {
        t.events[t.len] = event;
        t.len += 1;
    }

    fn all(t: *const Told) []const Event {
        return t.events[0..t.len];
    }
};

/// Give `c` all of `bytes` on `uni`, `most` at a time.
fn feed(c: *Connection, uni: *Uni, bytes: []const u8, most: usize, told: *Told) Error!void {
    var at: usize = 0;
    while (at < bytes.len) {
        if (uni.kind) |kind| if (kind == .unknown) return;
        const place = c.room(uni);
        const n = @min(most, bytes.len - at, place.len);
        @memcpy(place[0..n], bytes[at..][0..n]);
        c.came(uni, n);
        at += n;
        while (try c.next(uni)) |event| told.add(event);
    }
}

/// A client and a server, and the three streams each opens.
const Ends = struct {
    client: Connection,
    server: Connection,
    of_client: std.EnumArray(Own, Uni) = .initFill(.{}),
    of_server: std.EnumArray(Own, Uni) = .initFill(.{}),
    client_told: Told = .{},
    server_told: Told = .{},

    /// Everything that is pending goes, both ways.
    fn pass(e: *Ends) !void {
        for (std.enums.values(Own)) |own| {
            const up = e.client.pending(own);
            try feed(&e.server, e.of_client.getPtr(own), up, 5, &e.server_told);
            e.client.sent(own, up.len);
        }
        for (std.enums.values(Own)) |own| {
            const down = e.server.pending(own);
            try feed(&e.client, e.of_server.getPtr(own), down, 5, &e.client_told);
            e.server.sent(own, down.len);
        }
    }

    /// Send `fields` on `stream` from the client to the server, with `credit`
    /// on the encoder stream; the bytes the frame took.
    fn ask(e: *Ends, stream: u62, credit: usize, fields: []const Field) !usize {
        var out: [512]u8 = undefined;
        const bytes = try e.client.head(stream, credit, fields, &out);
        var pos: usize = 0;
        const read = try frame.Head.read(bytes, &pos);
        try expect.equal(frame.FrameType.headers, read.kind);
        try expect.equal(bytes.len - pos, read.len);
        var text: [512]u8 = undefined;
        var got: [8]Field = undefined;
        const decoded = try e.server.section(stream, bytes[pos..], &text, &got);
        try testing.expect(decoded == .fields);
        try expect.equal(fields.len, decoded.fields.len);
        for (fields, decoded.fields) |want, have| {
            try testing.expectEqualStrings(want.name, have.name);
            try testing.expectEqualStrings(want.value, have.value);
        }
        return bytes.len;
    }
};

test "two ends say their settings, and a head that comes again goes in fewer bytes" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var server_settings = TestMemory.local;
    server_settings.connect_protocol = true;
    var e: Ends = .{
        .client = cm.connection(.client, TestMemory.local, .{}),
        .server = sm.connection(.server, server_settings, .{}),
    };
    try testing.expect(e.client.control.settings == null);
    try e.pass();
    try expect.equal(server_settings, e.client.control.settings.?);
    try expect.equal(TestMemory.local, e.server.control.settings.?);
    try testing.expect(e.client_told.len == 1 and e.client_told.events[0] == .settings);
    try testing.expect(e.server_told.len == 1 and e.server_told.events[0] == .settings);

    const fields = [_]Field{ .{ .name = ":method", .value = "GET" }, .{ .name = "x-tenant", .value = "a-long-enough" } };
    var sizes: [4]usize = undefined;
    for (&sizes, 0..) |*size, i| {
        const stream: u62 = @intCast(4 * i); // safe: a test makes four
        try expect.equal(Begun.taken, e.client.begin(stream));
        try expect.equal(Begun.taken, e.server.begin(stream));
        size.* = try e.ask(stream, 1000, &fields);
        try e.pass();
    }
    // Seen once, put into the table with the second, referred to from then on.
    try expect.equal(sizes[0], sizes[1]);
    try testing.expect(sizes[2] < sizes[1] and sizes[3] == sizes[2]);
}

test "an instruction goes only on credit, and not behind bytes that wait for some" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var e: Ends = .{
        .client = cm.connection(.client, TestMemory.local, .{}),
        .server = sm.connection(.server, TestMemory.local, .{}),
    };
    // Before the settings are here there is no table to say anything of.
    const fields = [_]Field{.{ .name = "x-tenant", .value = "a-long-enough-name" }};
    _ = try e.ask(0, 1000, &fields);
    try expect.equal(1, e.client.pending(.encoder).len);
    try e.pass();
    _ = try e.ask(4, 0, &fields);
    try expect.equal(0, e.client.pending(.encoder).len);
    _ = try e.ask(8, 1000, &fields);
    const waits = e.client.pending(.encoder).len;
    try testing.expect(waits > 1);
    _ = try e.ask(12, 1000, &.{.{ .name = "x-other", .value = "sent twice, so worth an entry" }});
    _ = try e.ask(16, 1000, &.{.{ .name = "x-other", .value = "sent twice, so worth an entry" }});
    try expect.equal(waits, e.client.pending(.encoder).len);
}

test "a section ahead of the encoder stream waits, and is given back when its entries are here" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{});
    // RFC 9204, appendix B.2: a capacity, two entries, and the section of
    // stream 4 that refers to both.
    const instructions = [_]u8{ 0x02, 0x3f, 0xbd, 0x01, 0xc0, 0x0f } ++ "www.example.com".* ++ [_]u8{ 0xc1, 0x0c } ++ "/sample/path".*;
    const coded = [_]u8{ 0x03, 0x81, 0x10, 0x11 };
    var text: [128]u8 = undefined;
    var fields: [4]Field = undefined;
    try testing.expect(try c.section(4, &coded, &text, &fields) == .blocked);
    var uni: Uni = .{};
    var told: Told = .{};
    try feed(&c, &uni, instructions[0 .. instructions.len - 1], 3, &told);
    try expect.equal(0, told.len);
    try feed(&c, &uni, instructions[instructions.len - 1 ..], 3, &told);
    try expect.equal(1, told.len);
    try expect.equal(4, told.events[0].unblocked);
    const decoded = try c.section(4, &coded, &text, &fields);
    try expect.equal(2, decoded.fields.len);
    try testing.expectEqualStrings("www.example.com", decoded.fields[0].value);
    try testing.expectEqualStrings("/sample/path", decoded.fields[1].value);
    // The acknowledgement speaks for the entries: no other word is needed.
    try expect.equalSlices(u8, &.{ 0x03, 0x84 }, c.pending(.decoder));
    // One that waits and is given up is told of, and waits no more.
    try testing.expect(try c.section(8, &.{ 0x04, 0x81, 0x10 }, &text, &fields) == .blocked);
    try c.cancel(8);
    try expect.equalSlices(u8, &.{ 0x03, 0x84, 0x48 }, c.pending(.decoder));
    try expect.equal(0, c.decoder.waiting);
}

test "each thing a peer may not do on its streams is an error of its own" {
    const Case = struct { frame.Role, []const []const u8, Error };
    const cases = [_]Case{
        // A second of each kind, and a push, which goes one way and was not allowed.
        .{ .server, &.{ "\x00\x04\x00", "\x00" }, error.StreamCreationError },
        .{ .server, &.{ "\x02", "\x02" }, error.StreamCreationError },
        .{ .client, &.{ "\x03", "\x03" }, error.StreamCreationError },
        .{ .server, &.{"\x01"}, error.StreamCreationError },
        .{ .client, &.{"\x01"}, error.IdError },
        .{ .server, &.{"\x00\x07\x01\x00"}, error.MissingSettings },
        .{ .server, &.{"\x00\x04\x02\x02\x00"}, error.SettingsError },
        .{ .server, &.{"\x00\x04\x00\x00\x00"}, error.FrameUnexpected },
        .{ .server, &.{"\x00\x04\x00\x07\x02\x00\x00"}, error.FrameError },
        // A capacity past what was allowed, and an acknowledgement of nothing.
        .{ .server, &.{"\x02\x3f\xbe\x01"}, error.EncoderStreamError },
        .{ .server, &.{"\x03\x84"}, error.DecoderStreamError },
    };
    for (cases) |case| {
        const role, const streams, const want = case;
        for ([_]usize{ 1, 64 }) |most| {
            var m: TestMemory = .{};
            var c = m.connection(role, TestMemory.local, .{});
            var told: Told = .{};
            for (streams, 1..) |bytes, i| {
                var uni: Uni = .{};
                const got = feed(&c, &uni, bytes, most, &told);
                if (i == streams.len) try expect.failure(want, got) else try got;
            }
        }
    }
}

test "the three streams of a peer may not end, and one that said nothing may" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{});
    var told: Told = .{};
    for ([_][]const u8{ "\x00", "\x02", "\x03" }) |bytes| {
        var uni: Uni = .{};
        try feed(&c, &uni, bytes, 1, &told);
        try expect.failure(error.ClosedCriticalStream, c.ended(&uni));
    }
    // Half of a type.
    var uni: Uni = .{};
    try feed(&c, &uni, "\x40", 1, &told);
    try c.ended(&uni);
    try expect.equal(0, told.len);
}

test "streams that are of no use are passed over, so many between two requests" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{});
    for (0..Control.max_idle) |_| {
        var told: Told = .{};
        var uni: Uni = .{};
        try feed(&c, &uni, "\x21what it says", 64, &told);
        try testing.expect(told.len == 1 and told.events[0] == .unknown);
        try expect.equal(null, try c.next(&uni));
        try c.ended(&uni);
    }
    var told: Told = .{};
    var uni: Uni = .{};
    try expect.failure(error.ExcessiveLoad, feed(&c, &uni, "\x21", 64, &told));
    try expect.equal(Begun.taken, c.begin(0));
    uni = .{};
    try feed(&c, &uni, "\x21", 64, &told);
}

test "a server leaves in two steps, and a client learns which requests may go again" {
    var cm: TestMemory = .{};
    var sm: TestMemory = .{};
    var e: Ends = .{
        .client = cm.connection(.client, TestMemory.local, .{}),
        .server = sm.connection(.server, TestMemory.local, .{}),
    };
    try testing.expect(e.client.opens());
    for ([_]u62{ 0, 4, 8, 12 }) |id| try expect.equal(Begun.taken, e.client.begin(id));
    // The second comes before the first.
    for ([_]u62{ 4, 0 }) |id| try expect.equal(Begun.taken, e.server.begin(id));
    e.server.leave(.soon);
    e.server.leave(.soon);
    try e.pass();
    try testing.expect(!e.client.opens());
    try testing.expect(!e.client.unprocessed(12));
    // On its way when the server said so.
    try expect.equal(Begun.taken, e.server.begin(8));
    e.server.leave(.now);
    try expect.equal(Begun.refused, e.server.begin(12));
    e.server.leave(.now);
    e.server.leave(.soon);
    try e.pass();
    try expect.equal(12, e.client.control.goaway.?);
    try testing.expect(e.client.unprocessed(12) and !e.client.unprocessed(8));
    try expect.equal(Begun.refused, e.client.begin(16));
    // The settings, and a GOAWAY each time.
    try expect.equal(3, e.client_told.len);

    e.client.leave(.now);
    e.client.leave(.soon);
    try e.pass();
    try expect.equal(0, e.server.control.goaway.?);
    try expect.equal(2, e.server_told.len);
}

test "of requests a server refused unread nothing is said" {
    const table = 512;
    var bytes: [bytesFor(table)]u8 = undefined;
    var decoder_bytes: [qpack.Table.bytesFor(table)]u8 = undefined;
    var decoder_entries: [qpack.Table.entriesFor(table)]qpack.Table.Entry = undefined;
    var encoder_bytes: [qpack.Table.bytesFor(table)]u8 = undefined;
    var encoder_entries: [qpack.Table.entriesFor(table)]qpack.Table.Entry = undefined;
    var sections: [1]qpack.Encoder.Section = undefined;
    var c: Connection = .init(.client, .{ .qpack_table = table }, .{}, .{
        .decoder_bytes = &decoder_bytes,
        .decoder_entries = &decoder_entries,
        .encoder_table = table,
        .encoder_bytes = &encoder_bytes,
        .encoder_entries = &encoder_entries,
        .blocked = &.{},
        .sections = &sections,
        .bytes = &bytes,
    });
    var start: [8]u8 = undefined;
    const first = c.pending(.decoder);
    const begins_with = start[0..first.len];
    @memcpy(begins_with, first);
    try expect.equal(.taken, c.begin(0));
    try expect.equal(.taken, c.begin(4));
    try c.cancel(0);
    try testing.expect(c.pending(.decoder).len > begins_with.len);
    c.refusedEarly();
    try expect.equalSlices(u8, begins_with, c.pending(.decoder));
    try expect.equal(.taken, c.begin(0));
}

test "a server that began nothing says so" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{});
    c.leave(.now);
    try expect.equal(0, c.control.sent_goaway.?);
    try expect.equal(Begun.refused, c.begin(0));
}

test "a client may give up a share of its requests and no more" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{ .window = 4, .max_given_up = 2 });
    // Two in every four, for as long as it likes.
    for (0..3) |round| for (0..4) |i| {
        try expect.equal(Begun.taken, c.begin(@intCast(4 * (4 * round + i)))); // safe: a test makes twelve
        if (i < 2) try c.gaveUp();
    };
    for (0..2) |_| try c.gaveUp();
    try expect.failure(error.ExcessiveLoad, c.gaveUp());
}

test "a peer that does not take the answers to its sections is stopped" {
    var m: TestMemory = .{};
    var c = m.connection(.server, TestMemory.local, .{});
    var text: [64]u8 = undefined;
    var fields: [2]Field = undefined;
    var n: usize = 0;
    while (n < decoder_out) : (n += 1) c.cancel(0) catch |err| {
        try expect.equal(error.ExcessiveLoad, err);
        break;
    };
    try testing.expect(n > 0 and n < decoder_out);
    try expect.failure(error.ExcessiveLoad, c.section(0, &.{ 0x00, 0x00, 0xd1 }, &text, &fields));
    c.sent(.decoder, c.pending(.decoder).len);
    try expect.equal(1, (try c.section(0, &.{ 0x00, 0x00, 0xd1 }, &text, &fields)).fields.len);
}

test "a head larger than the peer takes is not written, nor one there is no room for" {
    var m: TestMemory = .{};
    var c = m.connection(.client, TestMemory.local, .{});
    const fields = [_]Field{.{ .name = "name", .value = "value" }};
    var out: [128]u8 = undefined;
    try testing.expect(mostBytes(&fields) <= out.len);
    _ = try c.head(0, 0, &fields, &out);
    var uni: Uni = .{};
    var told: Told = .{};
    // The field counts 41: 40 are allowed.
    try feed(&c, &uni, "\x00\x04\x02\x06\x28", 64, &told);
    try expect.failure(error.HeadTooLarge, c.head(4, 0, &fields, &out));
    try expect.failure(error.NoSpaceLeft, c.head(4, 0, &.{}, out[0..frame.Head.max_len]));
}

test "fuzz: a peer's stream says the same however its bytes are cut" {
    const shakedown = @import("shakedown");
    const inputs = @import("../../testing/inputs.zig");
    const seeds = [_][]const u8{
        "\x00\x04\x05\x01\x40\x64\x21\x05\x21\x02ab\x07\x01\x04\x80\x0f\x07\x00\x07\x04u=0, i\x0d\x01\x05",
        "\x02\x3f\xbd\x01\xc0\x0fwww.example.com\xc1\x0c/sample/path\x4acustom-key\x0ccustom-value\x02",
        "\x03\x01\x84\x48",
        "\x40\x21what it says",
    };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            var buf: [96]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 32);
            const role: frame.Role = if (shakedown.gen.boolean(case.source)) .client else .server;
            var whole: Told = .{};
            var cut_up: Told = .{};
            const a = run(role, bytes, bytes.len, &whole);
            const b = run(role, bytes, shakedown.gen.intRange(case.source, usize, 1, 7), &cut_up);
            try expect.equal(a, b);
            try expect.equal(whole.len, cut_up.len);
            for (whole.all(), cut_up.all()) |x, y| try expect.equal(x, y);
        }

        fn run(role: frame.Role, bytes: []const u8, most: usize, told: *Told) ?Error {
            var m: TestMemory = .{};
            var c = m.connection(role, TestMemory.local, .{});
            var uni: Uni = .{};
            feed(&c, &uni, bytes, @max(1, most), told) catch |err| return err;
            return null;
        }
    }.one, .{});
}
