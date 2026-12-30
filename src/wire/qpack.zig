//! QPACK (RFC 9204): HTTP/3's field compression, both ways, sans I/O. Two
//! streams of instructions go beside the requests, one each way: `Encoder`
//! writes the encoder stream and reads the peer's decoder stream, `Decoder`
//! the other two. Neither allocates: the tables, the sections unacknowledged
//! and the streams that wait are the caller's memory, and so the bound of
//! what a peer can make either hold.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const static = @import("qpack/static.zig");

/// A field, HPACK's: `never_index` is QPACK's N bit, which an intermediary
/// passes on.
pub const Field = @import("hpack.zig").Field;
/// The dynamic table, HPACK's.
pub const Table = @import("FieldTable.zig");
/// The receiving end.
pub const Decoder = @import("qpack/Decoder.zig");
/// The sending end.
pub const Encoder = @import("qpack/Encoder.zig");

test {
    _ = static;
    _ = Table;
    _ = Decoder;
    _ = Encoder;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

fn fromHex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch aegis.assert.never("the tests' hex is well formed");
    return out;
}

/// The id of a connection's request `i`.
fn request(i: usize) u62 {
    return @intCast(4 * i); // safe: a test makes few
}

fn expectFields(want: []const Field, got: Decoder.Decoded) !void {
    try testing.expect(got == .fields);
    try expect.equal(want.len, got.fields.len);
    for (want, got.fields) |a, b| {
        try testing.expectEqualStrings(a.name, b.name);
        try testing.expectEqualStrings(a.value, b.value);
        try expect.equal(a.never_index, b.never_index);
    }
}

/// A decoder with the table RFC 9204's appendix B has, of 220 bytes, and
/// where what it says and reads goes.
const Receiving = struct {
    bytes: [Table.bytesFor(220)]u8 = undefined,
    entries: [Table.entriesFor(220)]Table.Entry = undefined,
    blocked: [1]Decoder.Blocked = undefined,
    answers: [64]u8 = undefined,
    w: Io.Writer = undefined,
    out: [256]u8 = undefined,
    fields: [8]Field = undefined,
    decoder: Decoder = undefined,

    fn start(r: *Receiving) void {
        r.decoder = .init(.init(&r.bytes, &r.entries, 220), &r.blocked);
        r.w = .fixed(&r.answers);
    }

    fn decode(r: *Receiving, stream: u62, section: []const u8) Decoder.DecodeError!Decoder.Decoded {
        return r.decoder.decode(&r.w, stream, section, &r.out, &r.fields);
    }

    fn instruct(r: *Receiving, bytes: []const u8) !void {
        try expect.equal(bytes.len, try r.decoder.instructions(bytes));
    }

    /// What was said since it was last asked.
    fn expectAnswer(r: *Receiving, want: []const u8) !void {
        try expect.equalSlices(u8, want, r.w.buffered());
        r.w = .fixed(&r.answers);
    }
};

/// Appendix B's encoder stream, by its sections.
const b2 = fromHex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
const b3 = fromHex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565");
const b4 = fromHex("02");
const b5 = fromHex("810d637573746f6d2d76616c756532");

test "RFC 9204 appendix B: the examples read, with the table and the answers the RFC gives" {
    var r: Receiving = .{};
    r.start();
    // B.1: a literal under a static name, and no table.
    try expectFields(&.{.{ .name = ":path", .value = "/index.html" }}, try r.decode(0, &fromHex("0000510b2f696e6465782e68746d6c")));
    try r.expectAnswer(&.{});

    // B.2: the section comes before the entries it refers to, and waits.
    const two = fromHex("03811011");
    try testing.expect(try r.decode(4, &two) == .blocked);
    try testing.expect(r.decoder.unblocked() == null);
    try r.instruct(&b2);
    try expect.equal(106, r.decoder.table.size);
    try expect.equal(4, r.decoder.unblocked().?);
    try testing.expect(r.decoder.unblocked() == null);
    try expectFields(&.{ .{ .name = ":authority", .value = "www.example.com" }, .{ .name = ":path", .value = "/sample/path" } }, try r.decode(4, &two));
    try r.expectAnswer(&fromHex("84"));
    // The acknowledged section spoke for both entries.
    try r.decoder.increment(&r.w);
    try r.expectAnswer(&.{});

    // B.3: an entry with no section.
    try r.instruct(&b3);
    try expect.equal(160, r.decoder.table.size);
    try r.decoder.increment(&r.w);
    try r.expectAnswer(&fromHex("01"));

    // B.4: a duplicate that is late, and a stream given up while it waits.
    const eight = fromHex("050080c181");
    try testing.expect(try r.decode(8, &eight) == .blocked);
    try r.decoder.cancel(&r.w, 8);
    try r.expectAnswer(&fromHex("48"));
    try r.instruct(&b4);
    try testing.expect(r.decoder.unblocked() == null);
    try expect.equal(217, r.decoder.table.size);
    try expectFields(&.{
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "custom-key", .value = "custom-value" },
    }, try r.decode(8, &eight));
    try r.expectAnswer(&fromHex("88"));

    // B.5: an entry that evicts the oldest.
    try r.instruct(&b5);
    try expect.equal(215, r.decoder.table.size);
    try expect.equal(4, r.decoder.table.count);
    try testing.expectEqualStrings("custom-key", r.decoder.table.get(0).?[0]);
    try testing.expectEqualStrings("custom-value2", r.decoder.table.get(0).?[1]);
}

test "RFC 9204 appendix B: the prefixes written, and the decoder's answers read" {
    var bytes: [Table.bytesFor(220)]u8 = undefined;
    var entries: [Table.entriesFor(220)]Table.Entry = undefined;
    var sections: [2]Encoder.Section = undefined;
    var e: Encoder = .init(.init(&bytes, &entries, 220), &sections);
    try e.setLimit(220);
    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try e.writePrefix(&w, 0, 0);
    try e.writePrefix(&w, 4, 4);
    try expect.equalSlices(u8, &fromHex("00000500"), w.buffered());
    // The capacity is announced with the first section.
    w = .fixed(&buffer);
    var out: [64]u8 = undefined;
    _ = try e.encode(&w, buffer.len, 0, &.{}, &out);
    try expect.equalSlices(u8, b2[0..3], w.buffered());

    // Four entries sent, two of them for the section on stream 4.
    e.inserted = 4;
    e.sections[0..2].* = .{ .{ .stream = 4, .required = 2, .least = 0 }, .{ .stream = 8, .required = 4, .least = 0 } };
    e.held = 2;
    try expect.equal(1, try e.acknowledgements(&fromHex("84")));
    try expect.equal(2, e.known);
    try expect.equal(1, e.held);
    try expect.equal(1, try e.acknowledgements(&fromHex("01")));
    try expect.equal(3, e.known);
    try expect.equal(1, try e.acknowledgements(&fromHex("48")));
    try expect.equal(0, e.held);
    try expect.equal(3, e.known);
}

test "an encoder stream that breaks the RFC is refused" {
    // Before a capacity is set, nothing fits.
    const early = [_][]const u8{ &.{ 0xc0, 0x00 }, &.{ 0x41, 'a', 0x00 }, &.{0x00} };
    for (early) |bytes| {
        var r: Receiving = .{};
        r.start();
        try expect.failure(error.EncoderStreamError, r.decoder.instructions(bytes));
    }
    const refused = [_][]const u8{
        // A capacity past the limit.
        &.{ 0x3f, 0xbe, 0x01 },
        // Entries that are not there, by a duplicate and by a name.
        &.{0x03},
        &.{ 0x83, 0x00 },
        // Past the static table.
        &.{ 0xff, 0x24, 0x00 },
        // A name in a broken Huffman code.
        &.{ 0x61, 0x00, 0x00 },
        // A name and a value longer than the table, though they are not all
        // there, and an integer without an end.
        &.{ 0x5f, 0xbe, 0x01 },
        &.{ 0x41, 'a', 0x7f, 0xde, 0x01 },
        &.{ 0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
    };
    for (refused) |bytes| {
        var r: Receiving = .{};
        r.start();
        try r.instruct(&b2);
        try r.instruct(&b3);
        try expect.failure(error.EncoderStreamError, r.decoder.instructions(bytes));
    }
}

test "an instruction not all there waits for the rest, and is within the bound given for it" {
    var r: Receiving = .{};
    r.start();
    const all = b2 ++ b3 ++ b4 ++ b5;
    var used: usize = 0;
    for (1..all.len + 1) |came| {
        used += try r.decoder.instructions(all[used..came]);
        try testing.expect(came - used <= Decoder.instructionBytes(220));
    }
    try expect.equal(all.len, used);
    try expect.equal(5, r.decoder.inserted);
    try expect.equal(215, r.decoder.table.size);
}

test "a name and a value that no entry holds together are refused before the value is here" {
    // Of 220 bytes a name of 200 leaves 20: not 21 in plain text, nor the 81
    // that no 20 take in Huffman's code.
    const wide = [_]u8{ 0x5f, 0xa9, 0x01 } ++ @as([200]u8, @splat('n'));
    for ([_][]const u8{ &(wide ++ [_]u8{21}), &(wide ++ [_]u8{0x80 | 81}) }) |bytes| {
        var r: Receiving = .{};
        r.start();
        try r.instruct(&.{ 0x3f, 0xbd, 0x01 });
        try expect.failure(error.EncoderStreamError, r.decoder.instructions(bytes));
    }
    var r: Receiving = .{};
    r.start();
    try r.instruct(&.{ 0x3f, 0xbd, 0x01 });
    try expect.equal(0, try r.decoder.instructions(&(wide ++ [_]u8{20})));
}

test "a peer that fills the table over and over with nothing to read is stopped" {
    var r: Receiving = .{};
    r.start();
    try r.instruct(&b2);
    const again: [1000]u8 = @splat(0x00);
    try expect.failure(error.ExcessiveLoad, r.decoder.instructions(&again));
    // The same, with sections read between.
    r.start();
    try r.instruct(&b2);
    for (0..1000) |_| {
        try r.instruct(&.{0x00});
        _ = try r.decode(0, &.{ 0x00, 0x00, 0xd1 });
    }
}

test "a section that breaks the RFC is refused" {
    const refused = [_][]const u8{
        // No prefix, and half of one.
        &.{},
        &.{0x00},
        // A count past what the wrapped form can say.
        &.{ 0x0d, 0x00 },
        // A base below zero.
        &.{ 0x06, 0x85 },
        // The dynamic table referred to by a section that requires nothing,
        // from before the base, after it and by name.
        &.{ 0x00, 0x00, 0x80 },
        &.{ 0x00, 0x00, 0x10 },
        &.{ 0x00, 0x00, 0x40, 0x00 },
        &.{ 0x00, 0x00, 0x00, 0x00 },
        // Past the static table.
        &.{ 0x00, 0x00, 0xff, 0x24 },
        // An entry that is evicted, and one past those required.
        &.{ 0x06, 0x00, 0x84 },
        &.{ 0x05, 0x01, 0x80 },
        // A value cut short, and one in a broken Huffman code.
        &.{ 0x00, 0x00, 0x51, 0x05, 'a' },
        &.{ 0x00, 0x00, 0x51, 0x81, 0x00 },
    };
    for (refused) |section| {
        var r: Receiving = .{};
        r.start();
        try r.instruct(&(b2 ++ b3 ++ b4 ++ b5));
        try expect.failure(error.DecompressionFailed, r.decode(0, section));
        try r.expectAnswer(&.{});
    }
}

test "more streams that wait than were allowed are refused, and one given up makes room" {
    var r: Receiving = .{};
    r.start();
    const waits = [_]u8{ 0x02, 0x00, 0x80 };
    try testing.expect(try r.decode(0, &waits) == .blocked);
    try testing.expect(try r.decode(0, &waits) == .blocked);
    try expect.failure(error.DecompressionFailed, r.decode(4, &waits));
    try r.decoder.cancel(&r.w, 0);
    try testing.expect(try r.decode(4, &waits) == .blocked);
}

test "a section past the caller's room is acknowledged, and leaves the decoder as good as it was" {
    var r: Receiving = .{};
    r.start();
    try r.instruct(&(b2 ++ b3));
    // The three entries: custom-key, :path and :authority.
    const section = [_]u8{ 0x04, 0x00, 0x80, 0x81, 0x82 };
    try expect.failure(error.HeaderListTooLarge, r.decoder.decode(&r.w, 4, &section, r.out[0..30], &r.fields));
    try r.expectAnswer(&.{0x84});
    try expect.failure(error.TooManyFields, r.decoder.decode(&r.w, 4, &section, &r.out, r.fields[0..2]));
    try r.expectAnswer(&.{0x84});
    var none: [0]u8 = .{};
    var full: Io.Writer = .fixed(&none);
    try expect.failure(error.WriteFailed, r.decoder.decode(&full, 4, &section, &r.out, &r.fields));
    const got = try r.decode(4, &section);
    try expect.equal(3, got.fields.len);
    try testing.expectEqualStrings("www.example.com", got.fields[2].value);
}

test "a decoder that allows no table takes sections without one, and nothing else" {
    var none: [0]u8 = .{};
    var entry: [1]Table.Entry = undefined;
    var d: Decoder = .init(.init(&none, &entry, 0), &.{});
    var answers: [16]u8 = undefined;
    var w: Io.Writer = .fixed(&answers);
    var out: [32]u8 = undefined;
    var fields: [2]Field = undefined;
    try expectFields(&.{.{ .name = ":method", .value = "GET" }}, try d.decode(&w, 0, &.{ 0x00, 0x00, 0xd1 }, &out, &fields));
    try expect.failure(error.DecompressionFailed, d.decode(&w, 0, &.{ 0x01, 0x00 }, &out, &fields));
    try expect.failure(error.EncoderStreamError, d.instructions(&.{0x21}));
    try expect.equal(1, try d.instructions(&.{0x20}));
    // There is nothing for a stream given up to let go of.
    try d.cancel(&w, 0);
    try expect.equal(0, w.end);
}

/// An encoder and a decoder, and the two streams between them.
const Pair = struct {
    eb: [Table.bytesFor(512)]u8 = undefined,
    ee: [Table.entriesFor(512)]Table.Entry = undefined,
    db: [Table.bytesFor(512)]u8 = undefined,
    de: [Table.entriesFor(512)]Table.Entry = undefined,
    sections: [3]Encoder.Section = undefined,
    encoder: Encoder = undefined,
    decoder: Decoder = undefined,
    to_decoder: [4096]u8 = undefined,
    to_encoder: [1024]u8 = undefined,
    ew: Io.Writer = undefined,
    dw: Io.Writer = undefined,
    /// What of each stream the other end has used.
    decoder_at: usize = 0,
    encoder_at: usize = 0,
    out: [1024]u8 = undefined,
    fields: [8]Field = undefined,

    /// A peer that allows `limit` and no stream to wait, and an encoder that
    /// uses up to `memory` of it.
    fn start(p: *Pair, limit: usize, memory: usize) !void {
        p.encoder = .init(.init(&p.eb, &p.ee, memory), &p.sections);
        p.decoder = .init(.init(&p.db, &p.de, limit), &.{});
        try p.encoder.setLimit(limit);
        p.ew = .fixed(&p.to_decoder);
        p.dw = .fixed(&p.to_encoder);
    }

    fn encode(p: *Pair, credit: usize, stream: u62, fields: []const Field, out: []u8) ![]const u8 {
        const before = p.ew.end;
        const section = try p.encoder.encode(&p.ew, credit, stream, fields, out);
        try testing.expect(p.ew.end - before <= credit);
        return section;
    }

    /// The decoder hears the encoder stream up to `came`, the encoder the
    /// decoder's up to `went`.
    fn hear(p: *Pair, came: usize, went: usize) !void {
        p.decoder_at += try p.decoder.instructions(p.to_decoder[p.decoder_at..came]);
        p.encoder_at += try p.encoder.acknowledgements(p.to_encoder[p.encoder_at..went]);
    }

    fn hearAll(p: *Pair) !void {
        try p.hear(p.ew.end, p.encoder_at);
        try p.decoder.increment(&p.dw);
        try p.hear(p.ew.end, p.dw.end);
        try expect.equal(p.ew.end, p.decoder_at);
        try expect.equal(p.dw.end, p.encoder_at);
    }

    fn read(p: *Pair, stream: u62, section: []const u8, want: []const Field) !void {
        try expectFields(want, try p.decoder.decode(&p.dw, stream, section, &p.out, &p.fields));
    }
};

test "a field that comes back is an entry the second time, and its index once the peer has it" {
    var p: Pair = .{};
    try p.start(512, 512);
    const fields = [_]Field{ .{ .name = ":method", .value = "GET" }, .{ .name = "x-app", .value = "one of some length" } };
    var out: [128]u8 = undefined;
    var section = try p.encode(100, 0, &fields, &out);
    try p.read(0, section, &fields);
    const announced = p.ew.end;
    section = try p.encode(100, 4, &fields, &out);
    try testing.expect(p.ew.end > announced);
    // The decoder has none of the encoder stream yet: the section stands
    // without it.
    try p.read(4, section, &fields);
    // Not confirmed: neither referred to nor added again.
    const inserted = p.ew.end;
    section = try p.encode(100, 8, &fields, &out);
    try expect.equal(inserted, p.ew.end);
    try p.read(8, section, &fields);
    try p.hearAll();
    section = try p.encode(100, 12, &fields, &out);
    try expect.equalSlices(u8, &.{ 0x02, 0x00, 0xd1, 0x80 }, section);
    try expect.equal(1, p.encoder.held);
    try p.read(12, section, &fields);
    try p.hearAll();
    try expect.equal(0, p.encoder.held);
}

test "a field never indexed stays so, and leaves nothing in either table" {
    var p: Pair = .{};
    try p.start(512, 512);
    const fields = [_]Field{
        .{ .name = "authorization", .value = "Bearer secret", .never_index = true },
        .{ .name = "x-token", .value = "secret", .never_index = true },
        // Whole in the static table, and still a literal.
        .{ .name = ":method", .value = "GET", .never_index = true },
    };
    var out: [128]u8 = undefined;
    for (0..4) |i| {
        const stream = request(i);
        try p.read(stream, try p.encode(200, stream, &fields, &out), &fields);
        try p.hearAll();
    }
    try expect.equal(0, p.encoder.inserted);
    try expect.equal(0, p.decoder.inserted);
}

test "an encoder whose peer allows no table sends no instruction, and its fields as they are" {
    var p: Pair = .{};
    try p.start(0, 512);
    const fields = [_]Field{ .{ .name = ":method", .value = "GET" }, .{ .name = "x-app", .value = "one" } };
    var out: [128]u8 = undefined;
    for (0..3) |i| {
        const stream = request(i);
        try p.read(stream, try p.encode(200, stream, &fields, &out), &fields);
    }
    try expect.equal(0, p.ew.end);
    try expect.equal(0, p.encoder.inserted);
}

test "an instruction goes whole within the credit or not at all" {
    const fields = [_]Field{ .{ .name = "x-app", .value = "one of some length" }, .{ .name = "server-timing", .value = "another" } };
    var most: usize = 0;
    for (0..80) |credit| {
        var p: Pair = .{};
        try p.start(512, 512);
        var out: [256]u8 = undefined;
        for (0..3) |i| {
            const stream = request(i);
            try p.read(stream, try p.encode(credit, stream, &fields, &out), &fields);
            try p.hearAll();
        }
        try testing.expect(p.encoder.inserted >= most);
        most = p.encoder.inserted;
    }
    try expect.equal(2, most);
}

test "no entry a section refers to is evicted before the section is acknowledged" {
    var p: Pair = .{};
    // Room for four entries of 5 + 1 + 32 and no more.
    try p.start(160, 160);
    var out: [3][128]u8 = undefined;
    const kept = [_]Field{.{ .name = "x-abc", .value = "`" }};
    for (0..2) |_| try p.read(0, try p.encode(200, 0, &kept, &out[0]), &kept);
    try p.hearAll();
    // Sent, and not read: its entry is held.
    const waiting = try p.encode(200, 4, &kept, &out[0]);
    try expect.equal(1, p.encoder.held);
    for ("0123456789") |c| {
        const value = [_]u8{c};
        const other = [_]Field{.{ .name = "x-xyz", .value = &value }};
        for (0..2) |_| try p.read(8, try p.encode(200, 8, &other, &out[1]), &other);
        try p.hear(p.ew.end, p.encoder_at);
    }
    try expect.equal(4, p.encoder.inserted);
    try p.read(4, waiting, &kept);
    try p.hearAll();
    try expect.equal(0, p.encoder.held);
    const next = [_]Field{.{ .name = "x-xyz", .value = "9" }};
    for (0..2) |_| try p.read(12, try p.encode(200, 12, &next, &out[2]), &next);
    try expect.equal(5, p.encoder.inserted);
}

test "with no room left for unacknowledged sections, they refer to nothing" {
    var p: Pair = .{};
    try p.start(512, 512);
    const fields = [_]Field{.{ .name = "x-app", .value = "some value" }};
    var out: [128]u8 = undefined;
    for (0..2) |_| try p.read(0, try p.encode(100, 0, &fields, &out), &fields);
    try p.hearAll();
    for (0..p.sections.len) |i| try testing.expect((try p.encode(100, request(i), &fields, &out))[0] != 0);
    const section = try p.encode(100, 40, &fields, &out);
    try expect.equal(0, section[0]);
    try p.read(40, section, &fields);
}

test "a buffer too small for a section leaves the encoder as good as it was" {
    var p: Pair = .{};
    try p.start(512, 512);
    const fields = [_]Field{ .{ .name = "x-app", .value = "some value" }, .{ .name = "x-other", .value = "`````" } };
    var out: [128]u8 = undefined;
    for (0..3) |round| {
        const stream = request(round);
        for (0..Encoder.mostBytes(&fields)) |room| {
            const section = p.encode(100, stream, &fields, out[0..room]) catch |err| {
                try expect.equal(error.NoSpaceLeft, err);
                continue;
            };
            try p.read(stream, section, &fields);
            break;
        } else return error.TestUnexpectedResult;
        try p.hearAll();
    }
}

test "a decoder stream that breaks the RFC is refused, and a limit that changes" {
    var p: Pair = .{};
    try p.start(512, 512);
    // An acknowledgment of no section, an increment of nothing, and one past
    // what was sent.
    for ([_][]const u8{ &.{0x80}, &.{0x00}, &.{0x01}, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } }) |bytes| {
        try expect.failure(error.DecoderStreamError, p.encoder.acknowledgements(bytes));
    }
    // A stream given up without a section is as good as any, and an
    // instruction cut short waits.
    try expect.equal(1, try p.encoder.acknowledgements(&.{ 0x44, 0xff }));
    try p.encoder.setLimit(512);
    try expect.failure(error.DecoderStreamError, p.encoder.setLimit(256));
    var q: Pair = .{};
    try q.start(0, 512);
    try q.encoder.setLimit(256);
    try expect.equal(256, q.encoder.capacity);
}

test "fuzz: however the streams are delayed, no section waits and each reads as it was written" {
    const shakedown = @import("shakedown");
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var p: Pair = .{};
            const limits = [_]usize{ 0, 64, 160, 256, 512 };
            try p.start(gen.oneOf(s, usize, &limits), gen.oneOf(s, usize, &limits));
            const long: [70]u8 = @splat('`');
            const names = [_][]const u8{ ":path", "x-a", "x-b", "cookie", "a-longer-name-than-the-others" };
            const values = [_][]const u8{ "/", "1", "22", "a value of some length", &long };
            const Sent = struct { bytes: [512]u8, len: usize, fields: [4]Field, count: usize, read: bool };
            var sent: [10]Sent = undefined;
            var went: usize = 0;
            var came: usize = 0;
            for (&sent, 0..) |*one_sent, i| {
                const stream = request(i);
                one_sent.count = gen.intRange(s, usize, 0, one_sent.fields.len);
                for (one_sent.fields[0..one_sent.count]) |*f| f.* = .{
                    .name = gen.oneOf(s, []const u8, &names),
                    .value = gen.oneOf(s, []const u8, &values),
                    .never_index = gen.intRange(s, u8, 0, 5) == 1,
                };
                var out: [512]u8 = undefined;
                const section = try p.encode(gen.intRange(s, usize, 0, 200), stream, one_sent.fields[0..one_sent.count], &out);
                @memcpy(one_sent.bytes[0..section.len], section);
                one_sent.len = section.len;
                one_sent.read = false;
                // Some of each stream arrives, and some of the sections, in
                // any order.
                came = gen.intRange(s, usize, came, p.ew.end);
                went = gen.intRange(s, usize, went, p.dw.end);
                try p.hear(came, went);
                for (sent[0 .. i + 1], 0..) |*waiting, j| {
                    if (waiting.read or gen.boolean(s)) continue;
                    waiting.read = true;
                    const id = request(j);
                    if (gen.intRange(s, u8, 0, 7) == 1) {
                        try p.decoder.cancel(&p.dw, id);
                    } else try p.read(id, waiting.bytes[0..waiting.len], waiting.fields[0..waiting.count]);
                }
                if (gen.boolean(s)) try p.decoder.increment(&p.dw);
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}

test "fuzz: any bytes on either stream, and any section, are read or refused" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const streams = [_][]const u8{ &(b2 ++ b3 ++ b4 ++ b5), &b2 };
    const blocks = [_][]const u8{ &.{ 0x05, 0x00, 0x80, 0xc1, 0x81 }, &.{ 0x03, 0x81, 0x10, 0x11 }, &.{ 0x00, 0x00, 0x51, 0x01, '/', 0x23, 'a', 'b', 'c', 0x81, 0x1f } };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var r: Receiving = .{};
            r.start();
            var buf: [256]u8 = undefined;
            // Refusing the bytes is a right answer; what is held to is that a
            // table never passes its capacity, nor the waiting their number.
            for (0..3) |i| {
                const stream = inputs.draw(case, &buf, &streams, 48);
                const used = r.decoder.instructions(stream) catch return;
                try testing.expect(used <= stream.len);
                try testing.expect(r.decoder.table.size <= r.decoder.table.max_size);
                try testing.expect(r.decoder.table.max_size <= 220);
                const section = inputs.draw(case, &buf, &blocks, 24);
                r.w = .fixed(&r.answers);
                if (r.decode(request(i), section)) |_| {} else |err| switch (err) {
                    error.DecompressionFailed => return,
                    error.HeaderListTooLarge, error.TooManyFields => {},
                    error.WriteFailed => return error.TestUnexpectedResult,
                }
                try testing.expect(r.decoder.waiting <= r.blocked.len);
            }
            var p: Pair = .{};
            try p.start(512, 512);
            p.encoder.inserted = gen.intRange(s, u64, 0, 9);
            const answers = inputs.draw(case, &buf, &.{&.{ 0x84, 0x01, 0x48 }}, 16);
            _ = p.encoder.acknowledgements(answers) catch return;
            try testing.expect(p.encoder.known <= p.encoder.inserted);
        }
        const gen = shakedown.gen;
    }.one, .{});
}
