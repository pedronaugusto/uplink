//! The dynamic table of HPACK and QPACK: entries in a ring of bytes, the
//! newest last, each contiguous in it, so that adding one and evicting the
//! oldest copy nothing but the new entry. An entry counts as RFC 7541 §4.1
//! counts it: its name, its value and 32.

const std = @import("std");
const aegis = @import("aegis");

const Table = @This();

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

/// Where an entry's bytes are: its name, and its value right after.
pub const Entry = struct {
    at: u32,
    name_len: u32,
    value_len: u32,
    /// Of its name, and of its value: an encoder's to look by. A decoder
    /// looks by index alone, and leaves them zero.
    name_hash: u32 = 0,
    value_hash: u32 = 0,
};

/// What an entry's `name_hash` and `value_hash` are of.
pub fn hashOf(text: []const u8) u32 {
    return @truncate(std.hash.Wyhash.hash(0, text));
}

/// The bytes a table of at most `max_size` needs.
pub fn bytesFor(max_size: usize) usize {
    return 2 * max_size;
}

/// The entries a table of at most `max_size` needs room for.
pub fn entriesFor(max_size: usize) usize {
    return max_size / 32 + 1;
}

/// An empty table over the memory `bytesFor` and `entriesFor` say.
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

/// An entry's name and value.
pub fn textOf(t: *const Table, e: Entry) struct { []const u8, []const u8 } {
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
pub fn addHashed(t: *Table, name: []const u8, value: []const u8, name_hash: u32, value_hash: u32) void {
    const entry = t.place(name.len, value.len) orelse return;
    @memcpy(entry[0..name.len], name);
    @memcpy(entry[name.len..], value);
    const newest = &t.entries[(t.first + t.count - 1) % t.entries.len];
    newest.name_hash = name_hash;
    newest.value_hash = value_hash;
}

/// `add` of entry `i`, 0 the newest, once more: it may go for its own copy.
pub fn addAgain(t: *Table, i: usize) void {
    aegis.assert.invariant(i < t.count, "i < t.count");
    const e = t.entries[(t.first + t.count - 1 - i) % t.entries.len];
    const start: usize = e.at;
    const source = t.bytes[start..][0 .. e.name_len + e.value_len];
    const entry = t.place(e.name_len, e.value_len) orelse aegis.assert.never("an entry of the table fits it");
    // An evicted entry's bytes are there until they are written over.
    @memmove(entry, source);
    const newest = &t.entries[(t.first + t.count - 1) % t.entries.len];
    newest.name_hash = e.name_hash;
    newest.value_hash = e.value_hash;
}

/// `add` for a name and a value of these lengths: the entry's bytes, for
/// the caller to write, the name first, or null when it is larger than
/// the table. Until they are written they hold what was there, evicted
/// entries' bytes included.
pub fn place(t: *Table, name_len: usize, value_len: usize) ?[]u8 {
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

const testing = std.testing;
const expect = @import("shakedown").expect;

test "the oldest entries go for a new one, and one larger than the table empties it" {
    var bytes: [bytesFor(100)]u8 = undefined;
    var entries: [entriesFor(100)]Entry = undefined;
    var t: Table = .init(&bytes, &entries, 100);
    t.add("a", "1");
    t.add("b", "2");
    try expect.equal(68, t.size);
    t.add("c", "3");
    try expect.equal(68, t.size);
    try testing.expectEqualStrings("c", t.get(0).?[0]);
    try testing.expectEqualStrings("2", t.get(1).?[1]);
    try testing.expect(t.get(2) == null);
    const large: [100]u8 = @splat('x');
    t.add("d", &large);
    try expect.equal(0, t.count);
    try expect.equal(0, t.size);
}

test "an entry is added again, in its own place or in another's" {
    var bytes: [bytesFor(100)]u8 = undefined;
    var entries: [entriesFor(100)]Entry = undefined;
    var t: Table = .init(&bytes, &entries, 100);
    t.add("a", "1");
    t.add("b", "2");
    for ([_][]const u8{ "a", "b", "a" }) |name| {
        t.addAgain(1);
        try expect.equal(2, t.count);
        try testing.expectEqualStrings(name, t.get(0).?[0]);
        try expect.equal(hashOf(name), t.entries[(t.first + 1) % t.entries.len].name_hash);
    }
    const long: [60]u8 = @splat('x');
    t.add("c", &long);
    try expect.equal(1, t.count);
    t.addAgain(0);
    try expect.equal(1, t.count);
    try testing.expectEqualStrings(&long, t.get(0).?[1]);
}

test "entries keep their text however often the ring wraps" {
    var bytes: [bytesFor(200)]u8 = undefined;
    var entries: [entriesFor(200)]Entry = undefined;
    var t: Table = .init(&bytes, &entries, 200);
    for (0..500) |round| {
        const text: [60]u8 = @splat(@intCast(round % 251)); // safe: under 251
        t.add("name", text[0 .. (round * 7) % 60]);
        for (0..t.count) |i| {
            const name, const value = t.get(i).?;
            try testing.expectEqualStrings("name", name);
            try expect.equal(((round - i) * 7) % 60, value.len);
            for (value) |b| try expect.equal(@as(u8, @intCast((round - i) % 251)), b); // safe: under 251
        }
    }
}
