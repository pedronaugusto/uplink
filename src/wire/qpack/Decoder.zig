//! The receiving end of QPACK (RFC 9204): the peer's encoder stream read
//! into the dynamic table, field sections read against it, and what is said
//! back on the decoder stream. It keeps no bytes of a stream: an instruction
//! not all there, and a section that has to wait, stay with the caller.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Table = @import("../FieldTable.zig");
const Field = @import("../hpack.zig").Field;
const prefixed = @import("../prefixed.zig");
const static = @import("static.zig");

const Decoder = @This();

table: Table,
/// The capacity the peer was told it may set, and the memory is for:
/// SETTINGS_QPACK_MAX_TABLE_CAPACITY.
limit: usize,
/// The entries ever inserted.
inserted: u64 = 0,
/// Private: how many of them the peer was told of, by either instruction.
told: u64 = 0,
/// Private: the streams whose section waits for entries, the first `waiting`.
blocked: []Blocked,
waiting: usize = 0,
/// Private: what was inserted since a section was last read.
churned: usize = 0,

/// A stream whose field section refers to entries that have not come.
pub const Blocked = struct {
    stream: u62,
    /// The entries that must have been inserted.
    required: u64,
};

/// A peer that inserts this many tables' worth of entries without one field
/// section being read does it for the work alone: a byte of a Duplicate has
/// a whole entry copied.
pub const max_churn = 64;

/// The most bytes an instruction on this end's decoder stream takes.
pub const max_answer_len = prefixed.max_int_len;

/// A connection error: the peer's encoder stream, or a section, is not what
/// RFC 9204 allows.
pub const InstructionError = error{
    /// QPACK_ENCODER_STREAM_ERROR (§6): an entry that is not there, one
    /// larger than the table, a capacity past the limit, a broken string.
    EncoderStreamError,
    /// H3_EXCESSIVE_LOAD: `max_churn` tables inserted and nothing read.
    ExcessiveLoad,
};

pub const DecodeError = error{
    /// QPACK_DECOMPRESSION_FAILED (§6), a connection error: the section
    /// refers to entries it may not, more streams wait than were allowed, or
    /// it is not a field section at all.
    DecompressionFailed,
    /// The fields do not fit the buffer they are copied into. The section is
    /// done with, and the connection as good as before.
    HeaderListTooLarge,
    /// More fields than the slice given; as `HeaderListTooLarge`.
    TooManyFields,
    /// The decoder stream's buffer has no room for the answer.
    WriteFailed,
};

/// A section read, or one that waits.
pub const Decoded = union(enum) {
    fields: []Field,
    /// It refers to entries that have not come. The stream is kept in
    /// `blocked`, and `unblocked` gives it back once they have.
    blocked,
};

/// A decoder with `table`, made for the capacity the peer is told; a peer may
/// make at most `blocked.len` streams wait, which is told it too
/// (SETTINGS_QPACK_BLOCKED_STREAMS). Until it sets one, the capacity is 0
/// (§3.2.3).
pub fn init(table: Table, blocked: []Blocked) Decoder {
    var empty = table;
    empty.setMaxSize(0);
    return .{ .table = empty, .limit = table.max_size, .blocked = blocked };
}

/// The bytes the longest instruction for a table of `limit` takes, so the
/// most of the encoder stream that is ever kept: an entry's strings, in the
/// longest codes, and their lengths.
pub fn instructionBytes(limit: usize) usize {
    return longestCoded(limit) + 2 * prefixed.max_int_len;
}

/// The longest Huffman codes are 30 bits, for 8.
fn longestCoded(text_len: usize) usize {
    return 4 * text_len;
}

/// Why an instruction is not carried out.
const Stop = InstructionError || error{Incomplete};

/// Carry out the instructions at the front of the peer's encoder stream; the
/// bytes they took. What is left is part of one: the caller keeps it and
/// gives it again with more behind it.
pub fn instructions(d: *Decoder, bytes: []const u8) InstructionError!usize {
    var used: usize = 0;
    while (used < bytes.len) {
        var pos = used;
        d.instruction(bytes, &pos) catch |err| switch (err) {
            error.Incomplete => return used,
            error.EncoderStreamError => return error.EncoderStreamError,
            error.ExcessiveLoad => return error.ExcessiveLoad,
        };
        used = pos;
    }
    return used;
}

/// One instruction (§4.3), which changes nothing before it is all there.
fn instruction(d: *Decoder, bytes: []const u8, pos: *usize) Stop!void {
    const first = bytes[pos.*];
    if (first & 0x80 != 0) {
        const index = try number(bytes, pos, 6);
        const name = if (first & 0x40 != 0) static.get(index) orelse return error.EncoderStreamError else try d.newest(index);
        const value = try string(bytes, pos, 7, d.table.max_size -| name[0].len);
        return d.insert(.{ .bytes = name[0] }, value);
    }
    if (first & 0x40 != 0) {
        const name = try string(bytes, pos, 5, d.table.max_size);
        // A broken code is EncoderStreamError here as in `insert`.
        const name_len = name.decodedLen() catch return error.EncoderStreamError;
        const value = try string(bytes, pos, 7, d.table.max_size -| name_len);
        return d.insert(name, value);
    }
    const n = try number(bytes, pos, 5);
    if (first & 0x20 != 0) {
        if (n > d.limit) return error.EncoderStreamError;
        return d.table.setMaxSize(@intCast(n)); // safe: at most the limit
    }
    const name, const value = try d.newest(n);
    try d.churn(name.len + value.len);
    d.table.addAgain(@intCast(n)); // safe: under the count, or `newest` had refused it
    d.inserted += 1;
}

fn number(bytes: []const u8, pos: *usize, comptime n: u4) Stop!u64 {
    return prefixed.readInt(bytes, pos, n) catch |err| return notRead(err);
}

fn notRead(err: prefixed.Error) Stop {
    return switch (err) {
        error.Truncated => error.Incomplete,
        error.Malformed => error.EncoderStreamError,
    };
}

/// A string of at most `room` bytes, what an entry has left for it: a longer
/// one is refused by its length alone, so that the caller never keeps one that
/// cannot be used.
fn string(bytes: []const u8, pos: *usize, comptime n: u4, room: usize) Stop!prefixed.Literal {
    var at = pos.*;
    if (at >= bytes.len) return error.Incomplete;
    const coded = bytes[at] & (1 << n) != 0;
    const len = try number(bytes, &at, n);
    const most = if (coded) longestCoded(room) else room;
    if (len > most) return error.EncoderStreamError;
    return prefixed.Literal.read(bytes, pos, n) catch |err| return notRead(err);
}

/// The entry `index` back from the newest, as the encoder stream counts
/// (§3.2.5).
fn newest(d: *const Decoder, index: u64) error{EncoderStreamError}!static.Entry {
    if (index >= d.table.count) return error.EncoderStreamError;
    const name, const value = d.table.get(@intCast(index)).?; // safe: under the count
    return .{ name, value };
}

fn insert(d: *Decoder, name: prefixed.Literal, value: prefixed.Literal) InstructionError!void {
    const name_len = name.decodedLen() catch return error.EncoderStreamError;
    const value_len = value.decodedLen() catch return error.EncoderStreamError;
    const entry = d.table.place(name_len, value_len) orelse return error.EncoderStreamError;
    try d.churn(entry.len);
    // The name may be an entry's own, evicted for this one (§3.2.2): its
    // bytes are there until they are written over.
    _ = name.decode(entry[0..name_len]) catch aegis.assert.never("the name's length was counted");
    _ = value.decode(entry[name_len..]) catch aegis.assert.never("the value's length was counted");
    d.inserted += 1;
}

/// Count an entry of `len` bytes towards what one section allows.
fn churn(d: *Decoder, len: usize) error{ExcessiveLoad}!void {
    d.churned += len + 32;
    if (d.churned > max_churn * d.limit) return error.ExcessiveLoad;
}

/// Read `section`, a HEADERS frame's whole payload on `stream`, into
/// `fields`, every name and value copied into `out`. The section is
/// acknowledged on `w`, the decoder stream, where it referred to the dynamic
/// table (§4.4.1).
///
/// One that has to wait is given again, on the same stream, once `unblocked`
/// names it.
pub fn decode(d: *Decoder, w: *Io.Writer, stream: u62, section: []const u8, out: []u8, fields: []Field) DecodeError!Decoded {
    var lines: Lines = .{ .bytes = section, .decoder = d, .required = 0, .base = 0 };
    lines.required = try d.requiredCount(try lines.int(8));
    if (lines.pos >= section.len) return error.DecompressionFailed;
    const negative = section[lines.pos] & 0x80 != 0;
    const delta = try lines.int(7);
    if (negative) {
        if (lines.required <= delta) return error.DecompressionFailed;
        lines.base = lines.required - delta - 1;
    } else lines.base = lines.required + delta;

    if (lines.required > d.inserted) return d.wait(stream, lines.required);
    d.forget(stream);
    d.churned = 0;
    const read = lines.read(out, fields);
    if (read) |_| {} else |err| switch (err) {
        error.DecompressionFailed => return error.DecompressionFailed,
        error.HeaderListTooLarge, error.TooManyFields => {},
    }
    // Also one past the caller's room is done with: the peer may let its
    // entries go.
    if (lines.required != 0) {
        try prefixed.writeInt(w, 0x80, 7, stream);
        d.told = @max(d.told, lines.required);
    }
    return .{ .fields = try read };
}

/// §4.5.1.1: the count from its encoded form, which wraps.
fn requiredCount(d: *const Decoder, encoded: u64) error{DecompressionFailed}!u64 {
    if (encoded == 0) return 0;
    const max_entries: u64 = d.limit / 32;
    const range = 2 * max_entries;
    if (encoded > range) return error.DecompressionFailed;
    const max_value = d.inserted + max_entries;
    const wrapped = (max_value / range) * range;
    var required = wrapped + encoded - 1;
    if (required > max_value) {
        if (required <= range) return error.DecompressionFailed;
        required -= range;
    }
    if (required == 0) return error.DecompressionFailed;
    return required;
}

/// Keep `stream` among those that wait, if one more may.
fn wait(d: *Decoder, stream: u62, required: u64) error{DecompressionFailed}!Decoded {
    for (d.blocked[0..d.waiting]) |*b| if (b.stream == stream) {
        b.required = required;
        return .blocked;
    };
    if (d.waiting == d.blocked.len) return error.DecompressionFailed;
    d.blocked[d.waiting] = .{ .stream = stream, .required = required };
    d.waiting += 1;
    return .blocked;
}

fn forget(d: *Decoder, stream: u62) void {
    for (d.blocked[0..d.waiting], 0..) |b, i| if (b.stream == stream) return d.drop(i);
}

fn drop(d: *Decoder, i: usize) void {
    d.waiting -= 1;
    d.blocked[i] = d.blocked[d.waiting];
}

/// A stream that waits no longer, asked for until there is none after
/// `instructions` inserted entries: its section is to be given to `decode`
/// again.
pub fn unblocked(d: *Decoder) ?u62 {
    for (d.blocked[0..d.waiting], 0..) |b, i| if (b.required <= d.inserted) {
        d.drop(i);
        return b.stream;
    };
    return null;
}

/// `stream` was reset, or its reading given up, before its sections were all
/// read: the peer may let go of what they refer to (§4.4.2).
pub fn cancel(d: *Decoder, w: *Io.Writer, stream: u62) Io.Writer.Error!void {
    d.forget(stream);
    // Without a table there is nothing to let go of (§2.2.2.2).
    if (d.limit != 0) try prefixed.writeInt(w, 0x40, 6, stream);
}

/// Tell the peer of the entries inserted that no acknowledged section spoke
/// for (§4.4.3), so that it may refer to them. Asked after `instructions`;
/// several calls of that may share one.
pub fn increment(d: *Decoder, w: *Io.Writer) Io.Writer.Error!void {
    if (d.inserted == d.told) return;
    try prefixed.writeInt(w, 0x00, 6, d.inserted - d.told);
    d.told = d.inserted;
}

/// A section's field lines (§4.5.2 to §4.5.6).
const Lines = struct {
    bytes: []const u8,
    pos: usize = 0,
    decoder: *const Decoder,
    required: u64,
    base: u64,

    fn int(l: *Lines, comptime n: u4) error{DecompressionFailed}!u64 {
        return prefixed.readInt(l.bytes, &l.pos, n) catch return error.DecompressionFailed;
    }

    fn read(l: *Lines, out: []u8, fields: []Field) error{ DecompressionFailed, HeaderListTooLarge, TooManyFields }![]Field {
        var used: usize = 0;
        var count: usize = 0;
        while (l.pos < l.bytes.len) : (count += 1) {
            if (count == fields.len) return error.TooManyFields;
            fields[count] = try l.line(out, &used);
        }
        return fields[0..count];
    }

    fn line(l: *Lines, out: []u8, used: *usize) error{ DecompressionFailed, HeaderListTooLarge }!Field {
        const first = l.bytes[l.pos];
        if (first & 0x80 != 0) return whole(try l.entry(first & 0x40 != 0, try l.int(6)), out, used);
        if (first & 0xf0 == 0x10) return whole(try l.dynamic(try l.after(try l.int(4))), out, used);
        var never = first & 0x20 != 0;
        const name = if (first & 0x40 != 0)
            try copy((try l.entry(first & 0x10 != 0, try l.int(4)))[0], out, used)
        else if (first & 0x20 != 0) blk: {
            never = first & 0x10 != 0;
            break :blk try l.text(3, out, used);
        } else blk: {
            never = first & 0x08 != 0;
            break :blk try copy((try l.dynamic(try l.after(try l.int(3))))[0], out, used);
        };
        return .{ .name = name, .value = try l.text(7, out, used), .never_index = never };
    }

    /// An index into the static table, or back from the base.
    fn entry(l: *const Lines, is_static: bool, index: u64) error{DecompressionFailed}!static.Entry {
        if (is_static) return static.get(index) orelse error.DecompressionFailed;
        if (index >= l.base) return error.DecompressionFailed;
        return l.dynamic(l.base - index - 1);
    }

    /// An index on from the base.
    fn after(l: *const Lines, index: u64) error{DecompressionFailed}!u64 {
        return std.math.add(u64, l.base, index) catch return error.DecompressionFailed;
    }

    /// The entry `absolute`, which the section must have said it requires and
    /// which must still be there (§2.2.1).
    fn dynamic(l: *const Lines, absolute: u64) error{DecompressionFailed}!static.Entry {
        if (absolute >= l.required) return error.DecompressionFailed;
        const back = l.decoder.inserted - 1 - absolute;
        if (back >= l.decoder.table.count) return error.DecompressionFailed;
        const name, const value = l.decoder.table.get(@intCast(back)).?; // safe: under the count
        return .{ name, value };
    }

    fn text(l: *Lines, comptime n: u4, out: []u8, used: *usize) error{ DecompressionFailed, HeaderListTooLarge }![]const u8 {
        const literal = prefixed.Literal.read(l.bytes, &l.pos, n) catch return error.DecompressionFailed;
        const got = literal.decode(out[used.*..]) catch |err| return switch (err) {
            error.Malformed => error.DecompressionFailed,
            error.NoSpaceLeft => error.HeaderListTooLarge,
        };
        used.* += got.len;
        return got;
    }

    fn whole(found: static.Entry, out: []u8, used: *usize) error{HeaderListTooLarge}!Field {
        return .{ .name = try copy(found[0], out, used), .value = try copy(found[1], out, used) };
    }

    fn copy(bytes: []const u8, out: []u8, used: *usize) error{HeaderListTooLarge}![]const u8 {
        if (out.len - used.* < bytes.len) return error.HeaderListTooLarge;
        const dest = out[used.*..][0..bytes.len];
        @memcpy(dest, bytes);
        used.* += bytes.len;
        return dest;
    }
};
