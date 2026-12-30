//! The sending end of QPACK (RFC 9204): field sections written, and what
//! they may refer to put on the encoder stream. A section refers only to
//! entries the peer has confirmed, so none ever waits for the encoder stream
//! and no stream is blocked, whatever number the peer allows. An instruction
//! goes only where the stream's credit holds it whole: the peer is never left
//! with half of one while the other half waits for credit (§2.1.3).

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Table = @import("../FieldTable.zig");
const Field = @import("../hpack.zig").Field;
const prefixed = @import("../prefixed.zig");
const static = @import("static.zig");

const Encoder = @This();

/// The entries, with the capacity in use, which is 0 until it is announced.
table: Table,
/// Private: the most the table's memory holds.
memory: usize,
/// What the peer allows: its SETTINGS_QPACK_MAX_TABLE_CAPACITY.
limit: u64 = 0,
/// Private: the capacity to use, announced with the first instruction.
capacity: usize = 0,
/// The entries ever inserted, and how many of them the peer has confirmed:
/// §2.1.4's Known Received Count.
inserted: u64 = 0,
known: u64 = 0,
/// Private: the sections sent that refer to the table and are not yet
/// acknowledged, oldest first, the first `held`.
sections: []Section,
held: usize = 0,
/// Private: hashes of fields sent as literals, the last of them.
seen: [64]u32 = @splat(0),
seen_at: u6 = 0,

/// A section the peer has yet to acknowledge.
pub const Section = struct {
    stream: u62,
    /// One past the newest entry it refers to.
    required: u64,
    /// The oldest entry it refers to, which stays until then.
    least: u64,
};

pub const EncodeError = error{
    /// The buffer for the section is too small (`mostBytes`). What went on
    /// the encoder stream stands, and the section may be encoded again.
    NoSpaceLeft,
    /// The encoder stream's writer took fewer bytes than the credit given.
    /// The encoder is not to be used again.
    WriteFailed,
};

/// The room kept for a section's prefix, which is known only at its end.
const prefix_room = 2 * prefixed.max_int_len;

/// An encoder with `table`, whose size is the most it will use of what the
/// peer allows, and room for the sections that may be unacknowledged: while
/// it is full, sections refer to the static table alone.
pub fn init(table: Table, sections: []Section) Encoder {
    var empty = table;
    empty.setMaxSize(0);
    return .{ .table = empty, .memory = table.max_size, .sections = sections };
}

/// The peer allows a table of `limit`: from its settings, or from those
/// remembered for 0-RTT and then from its settings again, where a limit that
/// was not 0 must be the same (§3.2.3).
pub fn setLimit(e: *Encoder, limit: u64) error{DecoderStreamError}!void {
    if (e.limit == limit) return;
    if (e.limit != 0) return error.DecoderStreamError;
    e.limit = limit;
    const most: usize = @intCast(@min(limit, e.memory)); // safe: at most the memory
    // Below this it holds nothing, and is left alone.
    e.capacity = if (most < 32) 0 else most;
}

/// The most bytes `encode` writes to `out` for `fields`.
pub fn mostBytes(fields: []const Field) usize {
    var n: usize = prefix_room;
    for (fields) |f| n += 2 * prefixed.max_int_len + f.name.len + f.value.len;
    return n;
}

/// Encode `fields` as the section of a HEADERS frame on `stream`, into `out`;
/// the part of it that is the section. `w` is the encoder stream, which can
/// take `credit` bytes now: instructions for the sections to come go there,
/// each whole or not at all.
///
/// The section holds its entries until the peer's decoder stream says it is
/// read or given up, so one that is encoded is sent, or its stream reset.
pub fn encode(e: *Encoder, w: *Io.Writer, credit: usize, stream: u62, fields: []const Field, out: []u8) EncodeError![]const u8 {
    if (out.len < prefix_room) return error.NoSpaceLeft;
    var instructions: Instructions = .{ .w = w, .left = credit };
    try e.announce(&instructions);
    var lines: Lines = .{
        .w = .fixed(out[prefix_room..]),
        .base = e.known,
        .refers = e.held < e.sections.len,
        .section = .{ .stream = stream, .required = 0, .least = std.math.maxInt(u64) },
    };
    for (fields) |f| try e.field(&instructions, &lines, f);

    const section = lines.section;
    var prefix: [prefix_room]u8 = undefined;
    var pw: Io.Writer = .fixed(&prefix);
    e.writePrefix(&pw, section.required, lines.base) catch aegis.assert.never("the prefix's room holds two integers");
    const start = prefix_room - pw.end;
    @memcpy(out[start..prefix_room], pw.buffered());
    if (section.required != 0) {
        e.sections[e.held] = section;
        e.held += 1;
    }
    return out[start .. prefix_room + lines.w.end];
}

/// §4.5.1: the required insert count, wrapped, and how far the base is past
/// it. The base is what the peer confirmed, never under what is required.
pub fn writePrefix(e: *const Encoder, w: *Io.Writer, required: u64, base: u64) Io.Writer.Error!void {
    if (required == 0) return w.writeAll(&.{ 0, 0 });
    const range = 2 * (e.limit / 32);
    try prefixed.writeInt(w, 0, 8, required % range + 1);
    try prefixed.writeInt(w, 0, 7, base - required);
}

/// Read the peer's decoder stream: sections acknowledged, streams given up,
/// entries confirmed (§4.4). The bytes taken; the few that are left are part
/// of an instruction, to be given again with more behind them.
pub fn acknowledgements(e: *Encoder, bytes: []const u8) error{DecoderStreamError}!usize {
    var used: usize = 0;
    while (used < bytes.len) {
        var pos = used;
        const first = bytes[used];
        const n = (if (first & 0x80 != 0) prefixed.readInt(bytes, &pos, 7) else prefixed.readInt(bytes, &pos, 6)) catch |err| switch (err) {
            error.Truncated => return used,
            error.Malformed => return error.DecoderStreamError,
        };
        if (first & 0x80 != 0) {
            try e.acknowledged(n);
        } else if (first & 0x40 != 0) {
            e.canceled(n);
        } else {
            // One of 0, or past what was sent (§4.4.3).
            if (n == 0 or n > e.inserted - e.known) return error.DecoderStreamError;
            e.known += n;
        }
        used = pos;
    }
    return used;
}

/// The oldest section of `stream` was read (§4.4.1).
fn acknowledged(e: *Encoder, stream: u64) error{DecoderStreamError}!void {
    const i = for (e.sections[0..e.held], 0..) |s, i| {
        if (s.stream == stream) break i;
    } else return error.DecoderStreamError;
    e.known = @max(e.known, e.sections[i].required);
    @memmove(e.sections[i .. e.held - 1], e.sections[i + 1 .. e.held]);
    e.held -= 1;
}

/// No section of `stream` will be read any more (§4.4.2).
fn canceled(e: *Encoder, stream: u64) void {
    var kept: usize = 0;
    for (e.sections[0..e.held]) |s| {
        if (s.stream == stream) continue;
        e.sections[kept] = s;
        kept += 1;
    }
    e.held = kept;
}

/// The encoder stream, for one section.
const Instructions = struct { w: *Io.Writer, left: usize };

/// Say what capacity is used, before anything is inserted (§4.3.1).
fn announce(e: *Encoder, to: *Instructions) Io.Writer.Error!void {
    if (e.table.max_size == e.capacity) return;
    const len = prefixed.intLen(5, e.capacity);
    if (len > to.left) return;
    try prefixed.writeInt(to.w, 0x20, 5, e.capacity);
    to.left -= len;
    e.table.setMaxSize(e.capacity);
}

fn field(e: *Encoder, to: *Instructions, lines: *Lines, f: Field) EncodeError!void {
    const fixed = static.find(f.name, f.value);
    if (!f.never_index) if (fixed.whole) |i| return lines.int(0xc0, 6, i);
    const found = if (e.table.max_size == 0) Found{} else e.find(f);

    if (found.whole) |at| {
        // One of the oldest would keep others from being added while it is
        // referred to: it is copied to the front, and left once the copy is
        // confirmed (§2.1.1.1).
        const good = !found.old or found.coming or (try e.duplicate(to, lines, at) and e.holds(at));
        if (good and lines.refers) return lines.refer(0x80, 6, at);
    } else if (!f.never_index and !found.coming and found.hashes != null and e.wasSent(found.hashes.?)) {
        try e.insert(to, lines, f, fixed.name, found);
    }

    const never: u8 = @intFromBool(f.never_index);
    if (fixed.name) |i| {
        try lines.int(0x50 | (never << 5), 4, i);
    } else if (lines.refers and found.name != null and e.holds(found.name.?)) {
        try lines.refer(0x40 | (never << 5), 4, found.name.?);
    } else try lines.string(0x20 | (never << 4), 3, f.name);
    try lines.string(0, 7, f.value);
}

/// Where the dynamic table has a field. Entries are said by their absolute
/// index (§3.2.4).
const Found = struct {
    /// The newest confirmed entry with its name and its value.
    whole: ?u64 = null,
    /// Whether that one is among the oldest, soon to be evicted.
    old: bool = false,
    /// Whether an entry of the field is there that is not yet confirmed.
    coming: bool = false,
    /// The newest confirmed entry with its name, none of the oldest.
    name: ?u64 = null,
    /// The newest entry with its name, confirmed or not.
    latest: ?u64 = null,
    /// What the name and the value hash to; null for a field that is never
    /// looked for whole.
    hashes: ?[2]u32 = null,
};

/// Look for `f` from the newest entry to the oldest. A field never indexed is
/// looked for by its name alone.
fn find(e: *const Encoder, f: Field) Found {
    const t = &e.table;
    const name_hash = Table.hashOf(f.name);
    const may_be_whole = !f.never_index and f.name.len + f.value.len + 32 <= t.max_size;
    const value_hash = if (may_be_whole) Table.hashOf(f.value) else 0;
    var found: Found = .{ .hashes = if (may_be_whole) .{ name_hash, value_hash } else null };
    // The size of the entries from the newest to the one looked at.
    var size: usize = 0;
    var at = t.first + t.count;
    for (0..t.count) |i| {
        at -= 1;
        const entry = t.entries[if (at >= t.entries.len) at - t.entries.len else at];
        size += entry.name_len + entry.value_len + 32;
        if (entry.name_hash != name_hash or entry.name_len != f.name.len) continue;
        const name, const value = t.textOf(entry);
        if (!std.mem.eql(u8, name, f.name)) continue;
        const absolute = e.inserted - 1 - i;
        const old = size > t.max_size - t.max_size / 4;
        if (found.latest == null) found.latest = absolute;
        if (found.name == null and absolute < e.known and !old) found.name = absolute;
        if (!may_be_whole or entry.value_hash != value_hash or !std.mem.eql(u8, value, f.value)) continue;
        if (absolute < e.known) {
            found.whole = absolute;
            found.old = old;
            return found;
        }
        found.coming = true;
    }
    return found;
}

/// Whether the entry is still there.
fn holds(e: *const Encoder, absolute: u64) bool {
    return absolute >= e.inserted - e.table.count;
}

/// Whether a field that hashes so was sent as a literal lately; if not, it
/// was now. Only one that comes back is worth an entry: a request's id or a
/// date goes by without pushing out what others use.
fn wasSent(e: *Encoder, hashes: [2]u32) bool {
    const hash = hashes[0] ^ std.math.rotl(u32, hashes[1], 7);
    if (std.mem.findScalar(u32, &e.seen, hash) != null) return true;
    e.seen[e.seen_at] = hash;
    e.seen_at +%= 1;
    return false;
}

/// Whether an entry of `size` can be added by evicting none that the peer has
/// not confirmed or that a section, this one or one not acknowledged, refers
/// to (§2.1.1).
fn makesRoom(e: *const Encoder, lines: *const Lines, size: usize) bool {
    const t = &e.table;
    if (size > t.max_size) return false;
    var free = t.max_size - t.size;
    if (free >= size) return true;
    var bound = @min(e.known, lines.section.least);
    for (e.sections[0..e.held]) |s| bound = @min(bound, s.least);
    const oldest = e.inserted - t.count;
    for (0..t.count) |i| {
        if (oldest + i >= bound) return false;
        const entry = t.entries[(t.first + i) % t.entries.len];
        free += entry.name_len + entry.value_len + 32;
        if (free >= size) return true;
    }
    return false;
}

/// Copy an entry to the front of the table (§4.3.4), and evict the oldest for
/// it, itself perhaps. False when it cannot be now.
fn duplicate(e: *Encoder, to: *Instructions, lines: *const Lines, absolute: u64) Io.Writer.Error!bool {
    const back: usize = @intCast(e.inserted - 1 - absolute); // safe: under the count
    const len = prefixed.intLen(5, back);
    const name, const value = e.table.get(back).?;
    if (len > to.left or !e.makesRoom(lines, name.len + value.len + 32)) return false;
    try prefixed.writeInt(to.w, 0x00, 5, back);
    to.left -= len;
    e.table.addAgain(back);
    e.inserted += 1;
    return true;
}

/// Add `f` to the table, for the sections after its confirmation (§4.3.2,
/// §4.3.3), if it is worth the place and fits it and the credit.
fn insert(e: *Encoder, to: *Instructions, lines: *const Lines, f: Field, static_name: ?u8, found: Found) Io.Writer.Error!void {
    const size = f.name.len + f.value.len + 32;
    if (size > e.table.max_size / 4 or !e.makesRoom(lines, size)) return;
    const latest: ?u64 = if (found.latest) |absolute| e.inserted - 1 - absolute else null;
    const name_len = if (static_name) |i| prefixed.intLen(6, i) else if (latest) |i| prefixed.intLen(6, i) else prefixed.textLen(5, f.name);
    const len = name_len + prefixed.textLen(7, f.value);
    if (len > to.left) return;
    if (static_name) |i| {
        try prefixed.writeInt(to.w, 0xc0, 6, i);
    } else if (latest) |i| {
        try prefixed.writeInt(to.w, 0x80, 6, i);
    } else try prefixed.writeString(to.w, 0x40, 5, f.name);
    try prefixed.writeString(to.w, 0x00, 7, f.value);
    to.left -= len;
    const hashes = found.hashes.?;
    e.table.addHashed(f.name, f.value, hashes[0], hashes[1]);
    e.inserted += 1;
}

/// A section's field lines (§4.5.2 to §4.5.6), being written.
const Lines = struct {
    w: Io.Writer,
    /// What relative indices count back from.
    base: u64,
    /// Whether it may refer to the dynamic table at all.
    refers: bool,
    section: Section,

    fn int(l: *Lines, flags: u8, comptime n: u4, value: u64) error{NoSpaceLeft}!void {
        prefixed.writeInt(&l.w, flags, n, value) catch return error.NoSpaceLeft;
    }

    fn string(l: *Lines, flags: u8, comptime n: u4, text: []const u8) error{NoSpaceLeft}!void {
        prefixed.writeString(&l.w, flags, n, text) catch return error.NoSpaceLeft;
    }

    /// The index of a confirmed entry, which stays from here on.
    fn refer(l: *Lines, flags: u8, comptime n: u4, absolute: u64) error{NoSpaceLeft}!void {
        try l.int(flags, n, l.base - 1 - absolute);
        l.section.required = @max(l.section.required, absolute + 1);
        l.section.least = @min(l.section.least, absolute);
    }
};
