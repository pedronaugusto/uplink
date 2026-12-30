//! HPACK (RFC 7541): HTTP/2's header compression, both ways. A decoder
//! reads a header block into fields, every name and value copied into the
//! caller's buffer, so a block past it is refused rather than grown (the
//! HPACK bomb); an encoder writes fields, indexing what it may and
//! Huffman-coding a string when that is shorter. The dynamic table is a
//! ring of bytes, each entry contiguous in it, so adding one and evicting
//! the oldest copy nothing but the new entry. Huffman codes are decoded
//! four bits at a time, by a state machine made at compile time from the
//! code table.

const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");
const Io = std.Io;
const huffman_codes = @import("hpack/huffman_codes.zig").codes;

/// A field as HPACK carries it.
pub const Field = struct {
    name: []const u8,
    value: []const u8,
    /// Never put in a table, here or by an intermediary: a credential.
    never_index: bool = false,
};

/// Why a header block is refused.
pub const Error = error{
    /// Not HPACK: an index past the tables, an integer that overflows, a
    /// string past its block, a broken Huffman code, a table size update
    /// past the limit or after a field.
    Compression,
    /// The fields do not fit the buffer they are copied into.
    HeaderListTooLarge,
    /// More fields than the slice given.
    TooManyFields,
};

const static_table = [_]struct { []const u8, []const u8 }{
    .{ ":authority", "" },                   .{ ":method", "GET" },                  .{ ":method", "POST" },
    .{ ":path", "/" },                       .{ ":path", "/index.html" },            .{ ":scheme", "http" },
    .{ ":scheme", "https" },                 .{ ":status", "200" },                  .{ ":status", "204" },
    .{ ":status", "206" },                   .{ ":status", "304" },                  .{ ":status", "400" },
    .{ ":status", "404" },                   .{ ":status", "500" },                  .{ "accept-charset", "" },
    .{ "accept-encoding", "gzip, deflate" }, .{ "accept-language", "" },             .{ "accept-ranges", "" },
    .{ "accept", "" },                       .{ "access-control-allow-origin", "" }, .{ "age", "" },
    .{ "allow", "" },                        .{ "authorization", "" },               .{ "cache-control", "" },
    .{ "content-disposition", "" },          .{ "content-encoding", "" },            .{ "content-language", "" },
    .{ "content-length", "" },               .{ "content-location", "" },            .{ "content-range", "" },
    .{ "content-type", "" },                 .{ "cookie", "" },                      .{ "date", "" },
    .{ "etag", "" },                         .{ "expect", "" },                      .{ "expires", "" },
    .{ "from", "" },                         .{ "host", "" },                        .{ "if-match", "" },
    .{ "if-modified-since", "" },            .{ "if-none-match", "" },               .{ "if-range", "" },
    .{ "if-unmodified-since", "" },          .{ "last-modified", "" },               .{ "link", "" },
    .{ "location", "" },                     .{ "max-forwards", "" },                .{ "proxy-authenticate", "" },
    .{ "proxy-authorization", "" },          .{ "range", "" },                       .{ "referer", "" },
    .{ "refresh", "" },                      .{ "retry-after", "" },                 .{ "server", "" },
    .{ "set-cookie", "" },                   .{ "strict-transport-security", "" },   .{ "transfer-encoding", "" },
    .{ "user-agent", "" },                   .{ "vary", "" },                        .{ "via", "" },
    .{ "www-authenticate", "" },
};

/// A static table name: the 0-based entry it is first at, and how many it has,
/// one after another.
const StaticName = struct { first: u8, count: u8 };

/// The longest of the static table's names.
const longest_static_name = blk: {
    var longest: usize = 0;
    for (static_table) |entry| longest = @max(longest, entry[0].len);
    break :blk longest;
};

/// The static table's names by their length: those of length `n` are `names`
/// from `starts[n]` to `starts[n + 1]`.
const StaticNames = struct {
    /// As many as there are entries, which is more than there are names: the
    /// last ones are no name, and `starts` reaches none of them.
    names: [static_table.len]StaticName,
    starts: [longest_static_name + 2]u8,
};

/// Its type is named because it is read at an index known only at run time.
/// An anonymous literal's fields are comptime fields, which have no place in
/// the value, and Zig 0.17.1 takes the address of a slice of one from zero.
const static_names: StaticNames = blk: {
    @setEvalBranchQuota(20_000);
    var by_length: StaticNames = .{ .names = @splat(.{ .first = 0, .count = 0 }), .starts = undefined };
    var n = 0;
    for (0..longest_static_name + 1) |len| {
        by_length.starts[len] = n;
        for (static_table, 0..) |entry, i| {
            if (entry[0].len != len) continue;
            if (i != 0 and std.mem.eql(u8, static_table[i - 1][0], entry[0])) {
                by_length.names[n - 1].count += 1;
                continue;
            }
            by_length.names[n] = .{ .first = i, .count = 1 };
            n += 1;
        }
    }
    by_length.starts[longest_static_name + 1] = n;
    break :blk by_length;
};

/// Where `name` is in the static table; null where it is not.
fn staticName(name: []const u8) ?StaticName {
    if (name.len > longest_static_name) return null;
    for (static_names.names[static_names.starts[name.len]..static_names.starts[name.len + 1]]) |s| {
        if (same(static_table[s.first][0], name)) return s;
    }
    return null;
}

/// Test builds only: the strings compared for an encoder on this thread.
const testing_only = if (builtin.is_test) struct {
    threadlocal var compared: usize = 0;
} else struct {};

/// Whether an entry's name or value is the field's.
fn same(entry: []const u8, text: []const u8) bool {
    if (builtin.is_test) testing_only.compared += 1;
    return std.mem.eql(u8, entry, text);
}

/// The dynamic table: entries in a ring of bytes, the newest last, each
/// counted as RFC 7541 §4.1 counts it (its name and value and 32).
pub const Table = struct {
    /// Private: the bytes the entries live in, twice the largest size so an
    /// entry that wraps to the start never meets the oldest live one.
    bytes: []u8,
    /// Private: the entries, oldest first from `first`.
    entries: []Entry,
    first: usize = 0,
    count: usize = 0,
    /// Where the next entry's bytes go.
    write: usize = 0,
    /// RFC 7541's size of the entries held, and the most it may be now.
    size: usize = 0,
    max_size: usize,

    pub const Entry = struct {
        at: u32,
        name_len: u32,
        value_len: u32,
        /// Of its name, and of its value: an encoder's to look by. A decoder
        /// looks by index alone, and leaves them zero.
        name_hash: u32 = 0,
        value_hash: u32 = 0,
    };

    fn hashOf(text: []const u8) u32 {
        return @truncate(std.hash.Wyhash.hash(0, text));
    }

    /// The memory a table of at most `max_size` needs: bytes, and room for
    /// as many entries as can fit.
    pub fn bytesFor(max_size: usize) usize {
        return 2 * max_size;
    }

    pub fn entriesFor(max_size: usize) usize {
        return max_size / 32 + 1;
    }

    pub fn init(bytes: []u8, entries: []Entry, max_size: usize) Table {
        aegis.assert.invariant(bytes.len >= bytesFor(max_size), "bytes.len >= bytesFor(max_size)");
        aegis.assert.invariant(entries.len >= entriesFor(max_size), "entries.len >= entriesFor(max_size)");
        return .{ .bytes = bytes, .entries = entries, .max_size = max_size };
    }

    /// Entry `i`, 0 the newest.
    pub fn get(t: *const Table, i: usize) ?struct { []const u8, []const u8 } {
        if (i >= t.count) return null;
        return t.textOf(t.entries[(t.first + t.count - 1 - i) % t.entries.len]);
    }

    fn textOf(t: *const Table, e: Entry) struct { []const u8, []const u8 } {
        const start: usize = e.at;
        return .{ t.bytes[start..][0..e.name_len], t.bytes[start + e.name_len ..][0..e.value_len] };
    }

    fn evictOldest(t: *Table) void {
        const e = t.entries[t.first];
        t.size -= e.name_len + e.value_len + 32;
        t.first = (t.first + 1) % t.entries.len;
        t.count -= 1;
        if (t.count == 0) t.write = 0;
    }

    /// Change the most the table may hold, evicting what no longer fits.
    pub fn setMaxSize(t: *Table, max_size: usize) void {
        aegis.assert.invariant(t.bytes.len >= bytesFor(max_size), "t.bytes.len >= bytesFor(max_size)");
        t.max_size = max_size;
        while (t.size > t.max_size) t.evictOldest();
    }

    /// Add an entry, evicting the oldest as RFC 7541 §4.4 says; one larger
    /// than the table empties it and is not added.
    pub fn add(t: *Table, name: []const u8, value: []const u8) void {
        t.addHashed(name, value, hashOf(name), hashOf(value));
    }

    /// `add` where the hashes are known.
    fn addHashed(t: *Table, name: []const u8, value: []const u8, name_hash: u32, value_hash: u32) void {
        const entry = t.place(name.len, value.len) orelse return;
        @memcpy(entry[0..name.len], name);
        @memcpy(entry[name.len..], value);
        const newest = &t.entries[(t.first + t.count - 1) % t.entries.len];
        newest.name_hash = name_hash;
        newest.value_hash = value_hash;
    }

    /// `add` for a name and a value of these lengths: the entry's bytes, for
    /// the caller to write, the name first, or null when it is larger than
    /// the table. Until they are written they hold what was there, evicted
    /// entries' bytes included.
    fn place(t: *Table, name_len: usize, value_len: usize) ?[]u8 {
        const len = name_len + value_len;
        while (t.count != 0 and t.size + len + 32 > t.max_size) t.evictOldest();
        if (len + 32 > t.max_size) return null;
        var at = t.write;
        if (at + len > t.bytes.len) at = 0;
        // The oldest entries whose bytes the new one would cover go too.
        while (t.count != 0) {
            const oldest = t.entries[t.first];
            const o_start: usize = oldest.at;
            const o_end = o_start + oldest.name_len + oldest.value_len;
            if (o_end <= at or o_start >= at + len or o_end == o_start) break;
            t.evictOldest();
            if (t.count == 0) at = 0;
        }
        t.entries[(t.first + t.count) % t.entries.len] = .{ .at = @intCast(at), .name_len = @intCast(name_len), .value_len = @intCast(value_len) };
        t.count += 1;
        t.size += len + 32;
        t.write = at + len;
        return t.bytes[at..][0..len];
    }
};

/// Read an integer of an `n`-bit prefix (RFC 7541 §5.1) from `bytes` at
/// `pos.*`.
fn readInt(bytes: []const u8, pos: *usize, comptime n: u4) Error!u64 {
    if (pos.* >= bytes.len) return error.Compression;
    const mask: u8 = (1 << n) - 1;
    var value: u64 = bytes[pos.*] & mask;
    pos.* += 1;
    if (value < mask) return value;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= bytes.len) return error.Compression;
        const b = bytes[pos.*];
        pos.* += 1;
        if (shift > 56) return error.Compression;
        value += @as(u64, b & 0x7f) << shift;
        if (b & 0x80 == 0) return value;
        shift += 7;
    }
}

/// Write `value` with an `n`-bit prefix, `flags` in the bits above it.
fn writeInt(w: *Io.Writer, flags: u8, comptime n: u4, value: u64) Io.Writer.Error!void {
    const mask: u8 = (1 << n) - 1;
    if (value < mask) return w.writeByte(flags | @as(u8, @intCast(value)));
    try w.writeByte(flags | mask);
    var rest = value - mask;
    while (rest >= 0x80) : (rest >>= 7) try w.writeByte(@as(u8, @truncate(rest)) | 0x80);
    try w.writeByte(@intCast(rest));
}

/// The bytes `writeInt` writes.
fn intLen(comptime n: u4, value: u64) usize {
    const mask: u8 = (1 << n) - 1;
    if (value < mask) return 1;
    var len: usize = 2;
    var rest = value - mask;
    while (rest >= 0x80) : (rest >>= 7) len += 1;
    return len;
}

/// The four-bit Huffman decoder: for each state (an inner node of the code
/// tree) and nibble, the state after it, the symbol it ends if one, and
/// whether a string may end there (only on padding of all-ones bits,
/// fewer than eight).
const Step = packed struct(u32) {
    next: u8,
    symbol: u8,
    emits: bool,
    accept: bool,
    fail: bool,
    _: u13 = 0,
};

const decode_table: [256][16]Step = blk: {
    @setEvalBranchQuota(2_000_000);
    // The tree: node 0 the root; children[node][bit], a leaf as 256 + symbol.
    var children: [256][2]u16 = @splat(.{ 0xffff, 0xffff });
    var nodes: usize = 1;
    for (huffman_codes, 0..) |entry, symbol| {
        const code, const len = entry;
        var node: usize = 0;
        var bit: usize = len;
        while (bit > 0) {
            bit -= 1;
            const b = (code >> @intCast(bit)) & 1;
            if (bit == 0) {
                children[node][b] = 256 + symbol;
            } else {
                if (children[node][b] == 0xffff) {
                    children[node][b] = nodes;
                    nodes += 1;
                }
                node = children[node][b];
            }
        }
    }
    // Which nodes are on the all-ones path from the root, and how deep.
    var ones_depth: [256]u8 = @splat(0xff);
    var n: usize = 0;
    var depth: u8 = 0;
    while (true) {
        ones_depth[n] = depth;
        const next = children[n][1];
        if (next >= 256) break;
        n = next;
        depth += 1;
    }
    var table: [256][16]Step = undefined;
    for (0..256) |state| for (0..16) |nibble| {
        var node: usize = state;
        var step: Step = .{ .next = 0, .symbol = 0, .emits = false, .accept = false, .fail = false };
        for (0..4) |i| {
            const b = (nibble >> @intCast(3 - i)) & 1;
            const child = children[node][b];
            if (child == 0xffff) {
                step.fail = true;
                break;
            }
            if (child >= 256) {
                if (child == 256 + 256) {
                    // EOS in a string is an error.
                    step.fail = true;
                    break;
                }
                step.symbol = @intCast(child - 256);
                step.emits = true;
                node = 0;
            } else node = child;
        }
        step.next = @intCast(node);
        step.accept = ones_depth[node] < 8;
        table[state][nibble] = step;
    };
    break :blk table;
};

/// Decode a Huffman-coded string into `out`; the bytes written.
pub fn huffmanDecode(in: []const u8, out: []u8) error{ Compression, HeaderListTooLarge }!usize {
    return huffmanRead(in, .keep, out);
}

/// Decode a Huffman-coded string into `out`, or, for `.count`, only count
/// the bytes it decodes to.
fn huffmanRead(in: []const u8, comptime what: enum { keep, count }, out: []u8) error{ Compression, HeaderListTooLarge }!usize {
    var state: u8 = 0;
    var accept = true;
    var n: usize = 0;
    for (in) |byte| {
        for ([_]u4{ @intCast(byte >> 4), @intCast(byte & 0xf) }) |nibble| {
            const step = decode_table[state][nibble];
            if (step.fail) return error.Compression;
            if (step.emits) {
                if (what == .keep) {
                    if (n == out.len) return error.HeaderListTooLarge;
                    out[n] = step.symbol;
                }
                n += 1;
            }
            state = step.next;
            accept = step.accept;
        }
    }
    if (!accept) return error.Compression;
    return n;
}

/// The length of `text` Huffman-coded, in bytes.
pub fn huffmanLen(text: []const u8) usize {
    var bits: usize = 0;
    for (text) |c| bits += huffman_codes[c][1];
    return (bits + 7) / 8;
}

/// Write `text` Huffman-coded, padded with ones.
pub fn huffmanEncode(w: *Io.Writer, text: []const u8) Io.Writer.Error!void {
    var acc: u64 = 0;
    var bits: u7 = 0;
    for (text) |c| {
        const code, const len = huffman_codes[c];
        acc = (acc << len) | code;
        bits += len;
        while (bits >= 8) {
            bits -= 8;
            try w.writeByte(@truncate(acc >> @intCast(bits)));
        }
    }
    if (bits > 0) try w.writeByte(@truncate((acc << @intCast(8 - bits)) | (@as(u64, 0xff) >> @intCast(bits))));
}

/// Reads header blocks.
pub const Decoder = struct {
    table: Table,
    /// The table size the peer was told it may use: a size update past it
    /// is an error.
    limit: usize,

    /// A decoder with `table`, whose size is the limit told to the peer.
    pub fn init(table: Table) Decoder {
        return .{ .table = table, .limit = table.max_size };
    }

    /// Decode `block` into `fields`, every name and value copied into
    /// `out`; the fields read. A block past either is refused only once it
    /// is read to its end: the table then holds what the peer's does, and
    /// the next block decodes as the peer wrote it.
    pub fn decode(d: *Decoder, block: []const u8, out: []u8, fields: []Field) Error![]Field {
        var pos: usize = 0;
        var used: usize = 0;
        var n: usize = 0;
        var updates_allowed = true;
        // The limit the block is past, once it is.
        var past: ?Error = null;
        while (pos < block.len) {
            if (block[pos] & 0xe0 == 0x20) {
                // A dynamic table size update: only before any field.
                if (!updates_allowed) return error.Compression;
                const size = try readInt(block, &pos, 5);
                if (size > d.limit) return error.Compression;
                d.table.setMaxSize(@intCast(size));
                continue;
            }
            updates_allowed = false;
            if (past == null) {
                const start = pos;
                if (n == fields.len) {
                    past = error.TooManyFields;
                } else if (d.field(block, &pos, out, &used)) |f| {
                    fields[n] = f;
                    n += 1;
                    continue;
                } else |err| switch (err) {
                    error.HeaderListTooLarge => {
                        past = err;
                        pos = start;
                    },
                    else => return err,
                }
            }
            try d.follow(block, &pos);
        }
        if (past) |err| return err;
        return fields[0..n];
    }

    /// The field at `pos.*`, copied into `out`, and indexed when it says so.
    /// One that does not fit `out` leaves the table as it was.
    fn field(d: *Decoder, block: []const u8, pos: *usize, out: []u8, used: *usize) Error!Field {
        const b = block[pos.*];
        if (b & 0x80 != 0) {
            const name, const value = try d.lookup(try readInt(block, pos, 7));
            return .{ .name = try copy(out, used, name), .value = try copy(out, used, value) };
        }
        const indexing = b & 0x40 != 0;
        const never = !indexing and b & 0x10 != 0;
        const index = if (indexing) try readInt(block, pos, 6) else try readInt(block, pos, 4);
        const name = if (index == 0) try readString(block, pos, out, used) else try copy(out, used, (try d.lookup(index))[0]);
        const value = try readString(block, pos, out, used);
        if (indexing) d.table.add(name, value);
        return .{ .name = name, .value = value, .never_index = never };
    }

    /// The field at `pos.*` read for what it does to the table, and kept
    /// nowhere else.
    fn follow(d: *Decoder, block: []const u8, pos: *usize) Error!void {
        const b = block[pos.*];
        if (b & 0x80 != 0) {
            _ = try d.lookup(try readInt(block, pos, 7));
            return;
        }
        const indexing = b & 0x40 != 0;
        const index = if (indexing) try readInt(block, pos, 6) else try readInt(block, pos, 4);
        const name: Literal = if (index == 0) try Literal.read(block, pos) else .{ .bytes = (try d.lookup(index))[0] };
        const value = try Literal.read(block, pos);
        const name_len = try name.decodedLen();
        const value_len = try value.decodedLen();
        if (!indexing) return;
        const entry = d.table.place(name_len, value_len) orelse return;
        // The name may be an entry's own, evicted for this one (RFC 7541
        // §4.4): its bytes are there until the first write.
        try name.decodeInto(entry[0..name_len]);
        try value.decodeInto(entry[name_len..]);
    }

    fn lookup(d: *const Decoder, index: u64) Error!struct { []const u8, []const u8 } {
        if (index == 0) return error.Compression;
        if (index <= static_table.len) return static_table[@intCast(index - 1)];
        return d.table.get(@intCast(index - static_table.len - 1)) orelse error.Compression;
    }
};

fn copy(out: []u8, used: *usize, bytes: []const u8) Error![]const u8 {
    if (out.len - used.* < bytes.len) return error.HeaderListTooLarge;
    const dest = out[used.*..][0..bytes.len];
    @memcpy(dest, bytes);
    used.* += bytes.len;
    return dest;
}

/// A string literal (RFC 7541 §5.2) as its block holds it.
const Literal = struct {
    bytes: []const u8,
    huffman: bool = false,

    fn read(block: []const u8, pos: *usize) Error!Literal {
        if (pos.* >= block.len) return error.Compression;
        const huffman = block[pos.*] & 0x80 != 0;
        const len = try readInt(block, pos, 7);
        if (len > block.len - pos.*) return error.Compression;
        const bytes = block[pos.*..][0..@intCast(len)];
        pos.* += bytes.len;
        return .{ .bytes = bytes, .huffman = huffman };
    }

    fn decodedLen(l: Literal) Error!usize {
        return if (l.huffman) huffmanRead(l.bytes, .count, &.{}) else l.bytes.len;
    }

    /// Decode into `out`, `decodedLen` bytes that may overlap its own.
    fn decodeInto(l: Literal, out: []u8) Error!void {
        if (l.huffman) {
            _ = try huffmanDecode(l.bytes, out);
        } else @memmove(out, l.bytes);
    }
};

fn readString(block: []const u8, pos: *usize, out: []u8, used: *usize) Error![]const u8 {
    const literal = try Literal.read(block, pos);
    if (!literal.huffman) return copy(out, used, literal.bytes);
    const n = try huffmanDecode(literal.bytes, out[used.*..]);
    const s = out[used.*..][0..n];
    used.* += n;
    return s;
}

/// Writes header blocks.
pub const Encoder = struct {
    table: Table,
    /// What the encoder must announce at the start of its next block, after
    /// the peer's setting changed its table's size.
    pending: ?Resized = null,

    /// The smallest size since the last block, whose evictions the peer's
    /// table must make too, and the size now (RFC 7541 §4.2).
    pub const Resized = struct { least: usize, now: usize };

    pub fn init(table: Table) Encoder {
        return .{ .table = table };
    }

    /// The peer allows a table of at most `size`: the encoder uses that,
    /// within what its memory holds, and says so in its next block.
    pub fn setLimit(e: *Encoder, size: usize) void {
        const fits = @min(size, e.table.bytes.len / 2);
        e.table.setMaxSize(fits);
        // Worked out first: in the literal below `pending` would already be the new one.
        const least = if (e.pending) |p| @min(p.least, fits) else fits;
        e.pending = .{ .least = least, .now = fits };
    }

    /// Whether `fields` surely encode within `room` bytes, counting none as
    /// indexed: asked before `encode`, which leaves the table ahead of the
    /// peer's when its writer fails halfway.
    pub fn fitsIn(e: *const Encoder, fields: []const Field, room: usize) bool {
        const size_update = if (e.pending) |p| intLen(5, p.now) + (if (p.least < p.now) intLen(5, p.least) else 0) else 0;
        // A name's index at the longest, the block's own fields in the table.
        const index = intLen(4, static_table.len + e.table.count + fields.len);
        var plain: usize = size_update;
        for (fields) |f| plain += index + stringLen(f.name.len) + stringLen(f.value.len);
        if (plain <= room) return true;
        var coded: usize = size_update;
        for (fields) |f| coded += index + stringLen(@min(f.name.len, huffmanLen(f.name))) + stringLen(@min(f.value.len, huffmanLen(f.value)));
        return coded <= room;
    }

    /// Write `fields` as one header block. A writer with no room for them
    /// fails it halfway (`fitsIn`), and the encoder is not to be used again.
    pub fn encode(e: *Encoder, w: *Io.Writer, fields: []const Field) Io.Writer.Error!void {
        if (e.pending) |p| {
            if (p.least < p.now) try writeInt(w, 0x20, 5, p.least);
            try writeInt(w, 0x20, 5, p.now);
            e.pending = null;
        }
        for (fields) |f| try e.field(w, f);
    }

    fn field(e: *Encoder, w: *Io.Writer, f: Field) Io.Writer.Error!void {
        const found = e.find(f);
        const name_index = switch (found.at) {
            .field => |i| return writeInt(w, 0x80, 7, i),
            .name => |i| i,
            .nowhere => null,
        };
        // Small fields are indexed for the next block; credentials never.
        const index_it = !f.never_index and f.name.len + f.value.len + 32 <= e.table.max_size / 2;
        const flags: u8 = if (f.never_index) 0x10 else if (index_it) 0x40 else 0x00;
        if (name_index) |i| {
            if (index_it) try writeInt(w, flags, 6, i) else try writeInt(w, flags, 4, i);
        } else {
            try w.writeByte(flags);
            try writeString(w, f.name);
        }
        try writeString(w, f.value);
        if (index_it) e.table.addHashed(f.name, f.value, found.name_hash orelse Table.hashOf(f.name), found.value_hash orelse Table.hashOf(f.value));
    }

    const Found = struct {
        /// The lowest index of the whole field, else of its name.
        at: union(enum) { field: usize, name: usize, nowhere },
        /// What was hashed on the way.
        name_hash: ?u32 = null,
        value_hash: ?u32 = null,
    };

    /// Where the tables have `f`, or its name: the static one, then the
    /// dynamic one from its newest entry. A field never indexed is found by
    /// its name alone.
    fn find(e: *const Encoder, f: Field) Found {
        var found: Found = .{ .at = .nowhere };
        if (staticName(f.name)) |s| {
            if (!f.never_index) for (static_table[s.first..][0..s.count], s.first + 1..) |entry, i| {
                if (same(entry[1], f.value)) return .{ .at = .{ .field = i } };
            };
            found.at = .{ .name = s.first + 1 };
        }
        const t = &e.table;
        // One that no table of this size holds is not looked for in it.
        const may_be_whole = !f.never_index and f.name.len + f.value.len + 32 <= t.max_size;
        if (t.count == 0 or (!may_be_whole and found.at == .name)) return found;
        const name_hash = Table.hashOf(f.name);
        found.name_hash = name_hash;
        var at = t.first + t.count;
        for (0..t.count) |i| {
            at -= 1;
            const entry = t.entries[if (at >= t.entries.len) at - t.entries.len else at];
            if (entry.name_hash != name_hash or entry.name_len != f.name.len) continue;
            const name, const value = t.textOf(entry);
            if (!same(name, f.name)) continue;
            const index = static_table.len + 1 + i;
            if (found.at == .nowhere) found.at = .{ .name = index };
            if (!may_be_whole) return found;
            if (entry.value_len != f.value.len) continue;
            const value_hash = found.value_hash orelse Table.hashOf(f.value);
            found.value_hash = value_hash;
            if (entry.value_hash == value_hash and same(value, f.value)) {
                found.at = .{ .field = index };
                return found;
            }
        }
        return found;
    }
};

/// The bytes a string of `n` takes, its length with it.
fn stringLen(n: usize) usize {
    return intLen(7, n) + n;
}

fn writeString(w: *Io.Writer, text: []const u8) Io.Writer.Error!void {
    const coded = huffmanLen(text);
    if (coded < text.len) {
        try writeInt(w, 0x80, 7, coded);
        try huffmanEncode(w, text);
    } else {
        try writeInt(w, 0x00, 7, text.len);
        try w.writeAll(text);
    }
}

const testing = std.testing;
const expect = @import("shakedown").expect;

fn fromHex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch aegis.assert.never("the tests' hex is well formed");
    return out;
}

test "RFC 7541's examples decode: a literal indexed under a new name, and Huffman-coded requests" {
    var bytes: [8192]u8 = undefined;
    var entries: [129]Table.Entry = undefined;
    var d: Decoder = .init(.init(&bytes, &entries, 4096));
    var out: [1024]u8 = undefined;
    var fields: [16]Field = undefined;
    // C.2.1
    const c21 = fromHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572");
    const got = try d.decode(&c21, &out, &fields);
    try testing.expectEqualStrings("custom-key", got[0].name);
    try testing.expectEqualStrings("custom-header", got[0].value);
    try expect.equal(@as(usize, 55), d.table.size);
    // C.4.1, a fresh decoder.
    var d2: Decoder = .init(.init(&bytes, &entries, 4096));
    const c41 = fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff");
    const req = try d2.decode(&c41, &out, &fields);
    try expect.equal(@as(usize, 4), req.len);
    try testing.expectEqualStrings(":authority", req[3].name);
    try testing.expectEqualStrings("www.example.com", req[3].value);
    // C.4.2: the authority from the table, and a Huffman-coded value.
    const c42 = fromHex("828684be5886a8eb10649cbf");
    const req2 = try d2.decode(&c42, &out, &fields);
    try testing.expectEqualStrings("www.example.com", req2[3].value);
    try testing.expectEqualStrings("cache-control", req2[4].name);
    try testing.expectEqualStrings("no-cache", req2[4].value);
}

test "what the encoder writes the decoder reads, across blocks, with a small table evicting" {
    var eb: [512]u8 = undefined;
    var ee: [9]Table.Entry = undefined;
    var db: [512]u8 = undefined;
    var de: [9]Table.Entry = undefined;
    var e: Encoder = .init(.init(&eb, &ee, 256));
    var d: Decoder = .init(.init(&db, &de, 256));
    var block: [1024]u8 = undefined;
    var out: [2048]u8 = undefined;
    var fields: [16]Field = undefined;
    for (0..20) |round| {
        var value_buf: [32]u8 = undefined;
        const value = try std.mem.print(&value_buf, "value-{d}", .{round % 7});
        const sent = [_]Field{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":path", .value = "/a/long/path/that/repeats" },
            .{ .name = "x-round", .value = value },
            .{ .name = "authorization", .value = "Bearer secret", .never_index = true },
            .{ .name = "x-Ünicode-free", .value = "\x00\xff binary-ish" },
        };
        var w: Io.Writer = .fixed(&block);
        try e.encode(&w, &sent);
        const got = try d.decode(w.buffered(), &out, &fields);
        try expect.equal(sent.len, got.len);
        for (sent, got) |s, g| {
            try testing.expectEqualStrings(s.name, g.name);
            try testing.expectEqualStrings(s.value, g.value);
            try expect.equal(s.never_index, g.never_index);
        }
        try expect.equal(e.table.size, d.table.size);
    }
}

test "the encoder finds what a look at every entry finds" {
    var bytes: [1024]u8 = undefined;
    var entries: [17]Table.Entry = undefined;
    var e: Encoder = .init(.init(&bytes, &entries, 512));
    var random: std.Random.DefaultPrng = .init(7541);
    const r = random.random();
    var block: [1024]u8 = undefined;
    for (0..4000) |_| {
        var buf: [40]u8 = undefined;
        const f: Field = .{
            .name = switch (r.uintLessThan(u8, 3)) {
                0 => static_table[r.uintLessThan(usize, static_table.len)][0],
                1 => try std.mem.print(buf[0..20], "x-{d}", .{r.uintLessThan(u8, 6)}),
                else => "server-timing",
            },
            .value = switch (r.uintLessThan(u8, 3)) {
                0 => static_table[r.uintLessThan(usize, static_table.len)][1],
                1 => try std.mem.print(buf[20..], "{d}", .{r.uintLessThan(u8, 4)}),
                else => @as(*const [300]u8, &@splat('v'))[0..r.uintAtMost(usize, 300)],
            },
            .never_index = r.uintLessThan(u8, 8) == 0,
        };
        var name: ?usize = null;
        const whole: ?usize = for (1..static_table.len + e.table.count + 1) |i| {
            const entry = if (i <= static_table.len) static_table[i - 1] else e.table.get(i - static_table.len - 1).?;
            if (!std.mem.eql(u8, entry[0], f.name)) continue;
            if (name == null) name = i;
            if (!f.never_index and std.mem.eql(u8, entry[1], f.value)) break i;
        } else null;
        switch (e.find(f).at) {
            .field => |i| try expect.equal(whole, i),
            .name => |i| {
                try expect.equal(null, whole);
                try expect.equal(name, i);
            },
            .nowhere => {
                try expect.equal(null, whole);
                try expect.equal(null, name);
            },
        }
        var w: Io.Writer = .fixed(&block);
        try e.encode(&w, &.{f});
    }
}

test "a field sent before is found among many without comparing it with each" {
    var bytes: [8192]u8 = undefined;
    var entries: [129]Table.Entry = undefined;
    var e: Encoder = .init(.init(&bytes, &entries, 4096));
    var block: [1024]u8 = undefined;
    const repeated: Field = .{ .name = "x-request-id", .value = "a" };
    var w: Io.Writer = .fixed(&block);
    try e.encode(&w, &.{repeated});
    for (0..60) |i| {
        var name: [16]u8 = undefined;
        w = .fixed(&block);
        try e.encode(&w, &.{.{ .name = try std.mem.print(&name, "x-other-{d:0>4}", .{i}), .value = "b" }});
    }
    w = .fixed(&block);
    testing_only.compared = 0;
    try e.encode(&w, &.{repeated});
    try expect.equal(@as(usize, 1), w.buffered().len);
    // The static names as long as it, its own name and its own value.
    try testing.expect(testing_only.compared <= 8);
}

test "a table made smaller and larger again before a block is announced as both" {
    var eb: [Table.bytesFor(4096)]u8 = undefined;
    var ee: [Table.entriesFor(4096)]Table.Entry = undefined;
    var db: [Table.bytesFor(4096)]u8 = undefined;
    var de: [Table.entriesFor(4096)]Table.Entry = undefined;
    var e: Encoder = .init(.init(&eb, &ee, 4096));
    var d: Decoder = .init(.init(&db, &de, 4096));
    var block: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    var fields: [2]Field = undefined;
    const field: Field = .{ .name = "x-a", .value = "1" };
    var w: Io.Writer = .fixed(&block);
    try e.encode(&w, &.{field});
    _ = try d.decode(w.buffered(), &out, &fields);
    e.setLimit(4096);
    e.setLimit(0);
    e.setLimit(4096);
    w = .fixed(&block);
    try e.encode(&w, &.{field});
    try testing.expect(std.mem.startsWith(u8, w.buffered(), &.{ 0x20, 0x3f, 0xe1, 0x1f }));
    const read = try d.decode(w.buffered(), &out, &fields);
    try testing.expectEqualStrings("1", read[0].value);
    try expect.equal(@as(usize, 1), d.table.count);
    // Once: the next block says nothing of it.
    w = .fixed(&block);
    try e.encode(&w, &.{field});
    try expect.equal(@as(usize, 1), w.buffered().len);
}

test "whatever sizes a peer allows between blocks, both tables stay the same" {
    var eb: [Table.bytesFor(4096)]u8 = undefined;
    var ee: [Table.entriesFor(4096)]Table.Entry = undefined;
    var db: [Table.bytesFor(4096)]u8 = undefined;
    var de: [Table.entriesFor(4096)]Table.Entry = undefined;
    const names = [_]Field{ .{ .name = "x-a", .value = "1" }, .{ .name = "x-b", .value = "2" }, .{ .name = "x-c", .value = "3" } };
    // Each line's sizes come before one block. Two fields are left at 100, one at 40, none at 0.
    const sizes = [_][]const usize{ &.{4096}, &.{ 100, 4096 }, &.{4096}, &.{ 4096, 100, 200 }, &.{ 40, 4096, 300 }, &.{ 0, 4096 }, &.{ 300, 200, 4096 } };
    var e: Encoder = .init(.init(&eb, &ee, 4096));
    var d: Decoder = .init(.init(&db, &de, 4096));
    var block: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    var fields: [names.len]Field = undefined;
    var w: Io.Writer = .fixed(&block);
    try e.encode(&w, &names);
    _ = try d.decode(w.buffered(), &out, &fields);
    for (sizes) |between| {
        for (between) |size| e.setLimit(size);
        try expect.equal(std.mem.min(usize, between), e.pending.?.least);
        w = .fixed(&block);
        try e.encode(&w, &names);
        const read = try d.decode(w.buffered(), &out, &fields);
        for (names, read) |want, got| try testing.expectEqualStrings(want.value, got.value);
        try expectSameTable(&e.table, &d.table);
    }
}

test "fields said to fit a room encode within it" {
    var eb: [512]u8 = undefined;
    var ee: [9]Table.Entry = undefined;
    var block: [512]u8 = undefined;
    const coded: [200]u8 = @splat('e');
    const plain: [200]u8 = @splat('`');
    const cases = [_][]const Field{
        &.{},
        &.{.{ .name = "x-a", .value = "1" }},
        &.{ .{ .name = ":path", .value = &plain }, .{ .name = "x-long", .value = &plain } },
        &.{ .{ .name = "cookie", .value = &coded, .never_index = true }, .{ .name = &coded, .value = &coded } },
    };
    for (cases) |fields| {
        var least: usize = 0;
        while (true) : (least += 1) {
            var e: Encoder = .init(.init(&eb, &ee, 256));
            e.setLimit(100);
            e.setLimit(200);
            if (!e.fitsIn(fields, least)) continue;
            var w: Io.Writer = .fixed(block[0..least]);
            try e.encode(&w, fields);
            break;
        }
    }
    const e: Encoder = .init(.init(&eb, &ee, 256));
    // Longer as it is than the room, and within it once coded.
    try testing.expect(e.fitsIn(&.{.{ .name = "x-long", .value = &coded }}, 160));
    try testing.expect(!e.fitsIn(&.{.{ .name = "x-long", .value = &plain }}, 160));
}

test "broken blocks are refused, and a block past its buffer is too large" {
    var bytes: [8192]u8 = undefined;
    var entries: [129]Table.Entry = undefined;
    var d: Decoder = .init(.init(&bytes, &entries, 4096));
    var out: [8]u8 = undefined;
    var fields: [4]Field = undefined;
    try expect.failure(error.Compression, d.decode(&.{0x80}, &out, &fields));
    try expect.failure(error.Compression, d.decode(&.{0xbf}, &out, &fields));
    try expect.failure(error.Compression, d.decode(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f }, &out, &fields));
    try expect.failure(error.Compression, d.decode(&.{ 0x3f, 0xe2, 0x1f }, &out, &fields));
    try expect.failure(error.HeaderListTooLarge, d.decode(&fromHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"), &out, &fields));
    // A Huffman string padded with a zero bit.
    var out2: [64]u8 = undefined;
    try expect.failure(error.Compression, huffmanDecode(&.{0x00}, &out2));
    var enc: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&enc);
    try huffmanEncode(&w, "www.example.com");
    try expect.equalSlices(u8, &fromHex("f1e3c2e5f23a6ba0ab90f4ff"), w.buffered());
}

fn expectSameTable(want: *const Table, got: *const Table) !void {
    try expect.equal(want.count, got.count);
    try expect.equal(want.size, got.size);
    for (0..want.count) |i| {
        const want_name, const want_value = want.get(i).?;
        const got_name, const got_value = got.get(i).?;
        try expect.equalSlices(u8, want_name, got_name);
        try expect.equalSlices(u8, want_value, got_value);
    }
}

test "a block past a limit is refused with the table brought up to date, and the next block reads as it was written" {
    var eb: [Table.bytesFor(256)]u8 = undefined;
    var ee: [Table.entriesFor(256)]Table.Entry = undefined;
    var db: [Table.bytesFor(256)]u8 = undefined;
    var de: [Table.entriesFor(256)]Table.Entry = undefined;
    var e: Encoder = .init(.init(&eb, &ee, 256));
    var d: Decoder = .init(.init(&db, &de, 256));
    var block: [1024]u8 = undefined;
    var out: [64]u8 = undefined;
    var fields: [3]Field = undefined;
    const last = [_]Field{.{ .name = "x-last", .value = "v" }};

    // More fields than there is room for, the last of them indexed.
    var w: Io.Writer = .fixed(&block);
    try e.encode(&w, &.{
        .{ .name = "x-a", .value = "1" },
        .{ .name = "x-b", .value = "2" },
        .{ .name = "x-c", .value = "3" },
        .{ .name = "x-d", .value = "4" },
        last[0],
    });
    try expect.failure(error.TooManyFields, d.decode(w.buffered(), &out, &fields));
    try expectSameTable(&e.table, &d.table);
    w = .fixed(&block);
    try e.encode(&w, &last);
    try expect.equal(1, w.end);
    var got = try d.decode(w.buffered(), &out, &fields);
    try testing.expectEqualStrings("x-last", got[0].name);
    try testing.expectEqualStrings("v", got[0].value);

    // A value longer than the buffer, Huffman-coded and as it is, under a
    // name the table holds, which the entry evicts in its turn.
    const coded: [80]u8 = @splat('e');
    const plain: [80]u8 = @splat(0xff);
    for ([_][]const u8{ &coded, &plain, &coded, &plain }) |value| {
        w = .fixed(&block);
        try e.encode(&w, &.{ .{ .name = "x-last", .value = value }, .{ .name = "x-after", .value = "w" } });
        try expect.failure(error.HeaderListTooLarge, d.decode(w.buffered(), &out, &fields));
        try expectSameTable(&e.table, &d.table);
    }

    // An entry larger than the table empties it.
    const large: [300]u8 = @splat(0xff);
    w = .fixed(&block);
    try w.writeByte(0x40);
    try writeString(&w, "x-large");
    try writeString(&w, &large);
    try expect.failure(error.HeaderListTooLarge, d.decode(w.buffered(), &out, &fields));
    try expect.equal(0, d.table.count);
    e.table.add("x-large", &large);
    w = .fixed(&block);
    try e.encode(&w, &last);
    got = try d.decode(w.buffered(), &out, &fields);
    try testing.expectEqualStrings("v", got[0].value);

    // What follows the limit is still held to HPACK.
    try expect.failure(error.Compression, d.decode(&.{ 0x82, 0x82, 0x82, 0x82, 0x80 }, &out, &fields));
}

test "fuzz: whatever limit a block is past, the decoder's table is the encoder's after it" {
    const shakedown = @import("shakedown");
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var eb: [Table.bytesFor(256)]u8 = undefined;
            var ee: [Table.entriesFor(256)]Table.Entry = undefined;
            var db: [Table.bytesFor(256)]u8 = undefined;
            var de: [Table.entriesFor(256)]Table.Entry = undefined;
            var e: Encoder = .init(.init(&eb, &ee, 256));
            var d: Decoder = .init(.init(&db, &de, 256));
            const names = [_][]const u8{ ":path", "x-a", "x-b", "cookie", "a-longer-name-than-the-others" };
            for (0..4) |_| {
                var text: [8][100]u8 = undefined;
                var sent: [8]Field = undefined;
                const count = gen.intRange(s, usize, 0, sent.len);
                for (sent[0..count], text[0..count]) |*f, *t| {
                    const len = gen.intRange(s, usize, 0, t.len);
                    @memset(t[0..len], gen.int(s, u8));
                    f.* = .{ .name = gen.oneOf(s, []const u8, &names), .value = t[0..len], .never_index = gen.boolean(s) };
                }
                var wire_buf: [2048]u8 = undefined;
                var w: Io.Writer = .fixed(&wire_buf);
                try e.encode(&w, sent[0..count]);
                var out: [1024]u8 = undefined;
                var fields: [8]Field = undefined;
                const room = gen.intRange(s, usize, 0, out.len);
                const most = gen.intRange(s, usize, 0, fields.len);
                if (d.decode(w.buffered(), out[0..room], fields[0..most])) |got| {
                    try expect.equal(count, got.len);
                } else |err| try testing.expect(err != error.Compression);
                try expectSameTable(&e.table, &d.table);
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}

test "fuzz: any block decodes or is refused, and what the encoder writes decodes back" {
    const shakedown = @import("shakedown");
    const inputs = @import("../testing/inputs.zig");
    const seeds = comptime [_][]const u8{ &fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff"), &fromHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"), &fromHex("3fe11f82") };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var buf: [512]u8 = undefined;
            const block = inputs.draw(case, &buf, &seeds, 64);
            var db: [Table.bytesFor(256)]u8 = undefined;
            var de: [Table.entriesFor(256)]Table.Entry = undefined;
            var d: Decoder = .init(.init(&db, &de, 256));
            var out: [1024]u8 = undefined;
            var fields: [32]Field = undefined;
            // Twice: a block that changed the table is read against it.
            // refusing the block is a right answer; the property is that nothing breaks
            for (0..2) |_| _ = d.decode(block, &out, &fields) catch {};
            var eb: [Table.bytesFor(256)]u8 = undefined;
            var ee: [Table.entriesFor(256)]Table.Entry = undefined;
            var e: Encoder = .init(.init(&eb, &ee, 256));
            var d2: Decoder = .init(.init(&db, &de, 256));
            const names = [_][]const u8{ ":path", "accept", "x-a", "cookie", "authorization", "content-type" };
            var text: [8][24]u8 = undefined;
            var sent: [8]Field = undefined;
            const count = gen.intRange(s, usize, 0, sent.len);
            for (sent[0..count], text[0..count]) |*f, *t| {
                const len = gen.intRange(s, usize, 0, t.len);
                for (t[0..len]) |*b| b.* = gen.int(s, u8);
                f.* = .{ .name = gen.oneOf(s, []const u8, &names), .value = t[0..len], .never_index = gen.boolean(s) };
            }
            var wire_buf: [1024]u8 = undefined;
            var w: Io.Writer = .fixed(&wire_buf);
            try e.encode(&w, sent[0..count]);
            const got = try d2.decode(w.buffered(), &out, &fields);
            try expect.equal(count, got.len);
            for (sent[0..count], got) |a, b| {
                try testing.expectEqualStrings(a.name, b.name);
                try expect.equalSlices(u8, a.value, b.value);
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}
