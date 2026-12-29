//! An HTTP cache (RFC 9111) a client consults before it goes to the
//! network: `Client.Options.cache`. A private cache by default, as a
//! client's own is; a shared one obeys `s-maxage`, `private` and
//! `Authorization` as §3.5 says.
//!
//! What it keeps lives in a `Store`: `Memory`, bounded by bytes and
//! evicting the least recently used, `Disk`, the same in a directory
//! written through airlock, or one of the caller's. A response is
//! stored as it came, its content codings and all, while the caller reads
//! it, and only once its body ended whole; one read in part is never kept.
//! What may be stored, how long it is fresh, how old it is and whether a
//! stored one may answer a request are `uplink.wire.cache`'s rules; this
//! keeps the entries and their variants (`Vary`).
//!
//! Only a `GET` without a body is answered from it and stored: a store knows a
//! response by its URL and the fields `Vary` names, so an answer to a body
//! goes to that request alone. One with a body and `only-if-cached` is a 504.
//!
//! A store that fails costs the cache, never the request: the request goes
//! to the network, or is the 504 of `only-if-cached` where it says that, and
//! the client's observer hears of it by name (`cache_failed`).

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const rules = wire.cache;

const Cache = @This();

store: *Store,
options: Options,

pub const Options = struct {
    /// A private cache (a client's own) or a shared one (§1).
    kind: rules.Kind = .private,
    /// The longest lifetime the heuristic of §4.2.2 gives a response with
    /// none of its own.
    heuristic_cap: Io.Duration = .fromSeconds(std.time.s_per_day),
    /// A response whose body is larger, as it came, is not stored: not begun
    /// when its length says so, and given up where it passes this.
    max_entry: aegis.units.Bytes(u64) = .literal("8MiB"),
};

pub fn init(store: *Store, options: Options) Cache {
    return .{ .store = store, .options = options };
}

/// Private: `Options.heuristic_cap` in the whole seconds a lifetime is counted in.
pub fn heuristicCap(c: *const Cache) u32 {
    return aegis.units.Duration(.second, u32).fromIoDurationClamped(c.options.heuristic_cap, .down).raw();
}

const store_types = @import("CacheStore.zig");
pub const Error = store_types.Error;
pub const Meta = store_types.Meta;
pub const Body = store_types.Body;
pub const Entry = store_types.Entry;
pub const Writing = store_types.Writing;
pub const Handle = store_types.Handle;
pub const Store = store_types.Store;
pub const max_variants = store_types.max_variants;

/// The store in a directory (`CacheDisk.zig`).
pub const Disk = @import("CacheDisk.zig");

/// The request's values of the fields `vary` names, as a store keeps them
/// to tell variants apart: a line `name:value` per field, the name in
/// lower case, `name!` for one the request does not send. A name is a token,
/// which has no colon, so the first one in a line ends the name whatever the
/// value holds. Null for `Vary: *`, which no stored response answers (§4.1),
/// and for a member that is no field's name. `value` gives the request's
/// value of a field.
pub fn varyOf(gpa: Allocator, vary_field: ?[]const u8, context: anytype, comptime value: fn (@TypeOf(context), []const u8) ?[]const u8) Allocator.Error!?[]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const list = vary_field orelse return try out.toOwnedSlice(gpa);
    var it: wire.fields.ListIterator = .{ .text = list };
    while (it.next()) |name| {
        if (std.mem.eql(u8, name, "*") or !wire.fields.isToken(name)) {
            out.deinit(gpa);
            return null;
        }
        for (name) |c| try out.append(gpa, std.ascii.toLower(c));
        if (value(context, name)) |v| {
            try out.append(gpa, ':');
            try out.appendSlice(gpa, std.mem.trim(u8, v, " \t"));
        } else try out.append(gpa, '!');
        try out.append(gpa, '\n');
    }
    return try out.toOwnedSlice(gpa);
}

/// Whether a stored variant's `Vary` values are the request's (§4.1).
pub fn varyMatches(stored: []const u8, context: anytype, comptime value: fn (@TypeOf(context), []const u8) ?[]const u8) bool {
    var lines = std.mem.splitScalar(u8, stored, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.findScalar(u8, line, ':') orelse {
            // No value: a field the stored request did not send.
            if (line[line.len - 1] != '!' or value(context, line[0 .. line.len - 1]) != null) return false;
            continue;
        };
        const now = value(context, line[0..colon]) orelse return false;
        if (!std.mem.eql(u8, std.mem.trim(u8, now, " \t"), line[colon + 1 ..])) return false;
    }
    return true;
}

/// Whether a variant's values, `stored`, are kept for every field that
/// `vary_field`, a `Vary` line of a later answer about it, names: not for `*`,
/// nor for a member that is no field's name, which `varyOf` keeps none for.
pub fn varyCovers(stored: []const u8, vary_field: []const u8) bool {
    var it: wire.fields.ListIterator = .{ .text = vary_field };
    names: while (it.next()) |name| {
        // `*` has no line: none of the names a store keeps is one.
        var lines = std.mem.splitScalar(u8, stored, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            // With no colon the line is a name and `!`.
            const its_name = line[0 .. std.mem.findScalar(u8, line, ':') orelse (line.len - 1)];
            if (std.ascii.eqlIgnoreCase(its_name, name)) continue :names;
        }
        return false;
    }
    return true;
}

/// A store in memory: every variant a buffer of the allocator's, bounded
/// in all by `max_bytes`, the least recently used evicted first. A variant
/// in use when it is evicted or replaced is freed when its last holder
/// releases it.
pub const Memory = struct {
    gpa: Allocator,
    max_bytes: u64,
    state: aegis.BlockingGuarded(State),
    /// Private: the store's functions.
    storing: Store = .{ .vtable = &vtable },

    const State = struct {
        /// Each key's newest variant; the others follow it on `next`.
        keys: std.StringHashMapUnmanaged(*Item) = .empty,
        /// Least recently used first.
        order: std.DoublyLinkedList = .{},
        bytes: u64 = 0,
    };

    const Item = struct {
        /// What a lookup or a write gives back for this item.
        handle: Handle,
        key: []u8,
        vary: []u8,
        head: []u8,
        body: std.ArrayList(u8),
        /// Heads a 304 replaced, still readable by those who held the
        /// variant then: freed once nobody holds it.
        retired: std.ArrayList([]u8) = .empty,
        /// The bytes of `retired`, counted with the variant.
        retired_bytes: u64 = 0,
        requested: wire.Second,
        received: wire.Second,
        age: u32,
        /// The next older variant of the same key.
        next: ?*Item = null,
        node: std.DoublyLinkedList.Node = .{},
        holders: u32 = 0,
        /// Out of the store: freed at its last release.
        gone: bool = false,
        /// Being written: not yet in the store.
        writing: bool = true,

        fn size(i: *const Item) u64 {
            return i.key.len + i.vary.len + i.head.len + i.retired_bytes + i.body.items.len + overhead;
        }
    };

    /// What each variant costs against `max_bytes` beyond its key, its
    /// `Vary` values, its head and its body: the store's record of it,
    /// whose size the build decides, a safe build's being larger.
    pub const overhead: u64 = @sizeOf(Item);

    pub fn init(gpa: Allocator, max_bytes: aegis.units.Bytes(u64)) Memory {
        return .{ .gpa = gpa, .max_bytes = max_bytes.raw(), .state = .init(.{}) };
    }

    pub fn deinit(m: *Memory, io: Io) void {
        var held = m.state.acquireUncancelable(io);
        const s = held.value();
        var it = s.keys.valueIterator();
        while (it.next()) |first| {
            var item: ?*Item = first.*;
            while (item) |i| {
                item = i.next;
                aegis.assert.invariant(i.holders == 0, "i.holders == 0");
                m.free(i);
            }
        }
        s.keys.deinit(m.gpa);
        held.deinit(io);
        m.* = undefined;
    }

    pub fn store(m: *Memory) *Store {
        return &m.storing;
    }

    const vtable: Store.VTable = .{
        .lookup = lookup,
        .release = release,
        .begin = begin,
        .append = append,
        .commit = commit,
        .abort = abort,
        .update = update,
        .remove = remove,
    };

    fn of(iface: *Store) *Memory {
        return @alignCast(@fieldParentPtr("storing", iface));
    }

    /// The item `handle` is a field of: one of this store's own.
    fn itemOf(m: *const Memory, handle: *Handle) *Item {
        aegis.assert.invariant(handle.store == &m.storing, "a handle this store gave");
        // a handle this store gave (asserted above) is an Item's `handle`, made only in `begin` and named by Entry and Writing
        return @alignCast(@fieldParentPtr("handle", handle));
    }

    fn entryOf(i: *Item) Entry {
        return .{ .handle = &i.handle, .meta = .{ .requested = i.requested, .received = i.received, .age = i.age, .vary = i.vary }, .head = i.head, .body = .{ .bytes = i.body.items } };
    }

    fn free(m: *Memory, i: *Item) void {
        m.gpa.free(i.key);
        m.gpa.free(i.vary);
        m.gpa.free(i.head);
        i.body.deinit(m.gpa);
        for (i.retired.items) |h| m.gpa.free(h);
        i.retired.deinit(m.gpa);
        m.gpa.destroy(i);
    }

    fn lookup(iface: *Store, io: Io, key: []const u8, out: []Entry) Error!usize {
        const m = of(iface);
        var held = m.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        var item = s.keys.get(key);
        var n: usize = 0;
        while (item) |i| : (item = i.next) {
            if (n == out.len) break;
            i.holders += 1;
            s.order.remove(&i.node);
            s.order.append(&i.node);
            out[n] = entryOf(i);
            n += 1;
        }
        return n;
    }

    fn release(iface: *Store, io: Io, entry: *const Entry) void {
        const m = of(iface);
        const i = m.itemOf(entry.handle);
        var held = m.state.acquireUncancelable(io);
        defer held.deinit(io);
        i.holders -= 1;
        if (i.holders != 0) return;
        if (i.gone) return m.free(i);
        for (i.retired.items) |h| m.gpa.free(h);
        i.retired.clearRetainingCapacity();
        held.value().bytes -= i.retired_bytes;
        i.retired_bytes = 0;
    }

    fn begin(iface: *Store, io: Io, key: []const u8, meta: Meta, head: []const u8) Error!?Writing {
        _ = io;
        const m = of(iface);
        if (key.len + meta.vary.len + head.len > m.max_bytes) return null;
        const i = try m.gpa.create(Item);
        errdefer m.gpa.destroy(i);
        const owned_key = try m.gpa.dupe(u8, key);
        errdefer m.gpa.free(owned_key);
        const vary = try m.gpa.dupe(u8, meta.vary);
        errdefer m.gpa.free(vary);
        i.* = .{ .key = owned_key, .vary = vary, .head = try m.gpa.dupe(u8, head), .body = .empty, .requested = meta.requested, .received = meta.received, .age = meta.age, .handle = .{ .store = &m.storing } };
        return .{ .handle = &i.handle };
    }

    fn append(iface: *Store, io: Io, writing: Writing, bytes: []const u8) Error!bool {
        _ = io;
        const m = of(iface);
        const i = m.itemOf(writing.handle);
        if (i.size() + bytes.len > m.max_bytes) return false;
        try i.body.appendSlice(m.gpa, bytes);
        return true;
    }

    fn commit(iface: *Store, io: Io, writing: Writing) Error!void {
        const m = of(iface);
        const i = m.itemOf(writing.handle);
        // Kept for as long as the store has it: at the size it is counted as,
        // the room it grew by given back.
        i.body.shrinkAndFree(m.gpa, i.body.items.len);
        var held = m.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        const slot = s.keys.getOrPut(m.gpa, i.key) catch |err| {
            m.free(i);
            return err;
        };
        i.writing = false;
        // The variant with the same `Vary` values goes; the rest stay behind
        // the new one.
        var older: ?*Item = if (slot.found_existing) slot.value_ptr.* else null;
        var kept: ?*Item = null;
        var last: ?*Item = null;
        while (older) |o| {
            older = o.next;
            o.next = null;
            if (std.mem.eql(u8, o.vary, i.vary)) {
                m.drop(s, o);
                continue;
            }
            if (last) |l| l.next = o else kept = o;
            last = o;
        }
        i.next = kept;
        // The map's key is the newest variant's own.
        slot.key_ptr.* = i.key;
        slot.value_ptr.* = i;
        s.order.append(&i.node);
        s.bytes += i.size();
        m.evict(s);
    }

    /// Takes `i` out of the order and the count; frees it unless held.
    fn drop(m: *Memory, s: *State, i: *Item) void {
        s.order.remove(&i.node);
        s.bytes -= i.size();
        i.gone = true;
        if (i.holders == 0) m.free(i);
    }

    /// The least recently used variants, out, until the store fits.
    fn evict(m: *Memory, s: *State) void {
        while (s.bytes > m.max_bytes) {
            const node = s.order.first orelse return;
            const i: *Item = @fieldParentPtr("node", node);
            m.unlink(s, i);
            m.drop(s, i);
        }
    }

    /// Takes `i` off its key's list of variants, the key with it when it
    /// was the only one.
    fn unlink(m: *Memory, s: *State, i: *Item) void {
        _ = m;
        const first = s.keys.getPtr(i.key) orelse return;
        if (first.* == i) {
            if (i.next) |n| {
                const entry = s.keys.getEntry(i.key).?;
                entry.key_ptr.* = n.key;
                entry.value_ptr.* = n;
            } else _ = s.keys.remove(i.key);
            i.next = null;
            return;
        }
        var at = first.*;
        while (at.next) |n| : (at = n) if (n == i) {
            at.next = i.next;
            i.next = null;
            return;
        };
    }

    fn abort(iface: *Store, io: Io, writing: Writing) void {
        _ = io;
        const m = of(iface);
        m.free(m.itemOf(writing.handle));
    }

    fn update(iface: *Store, io: Io, entry: *const Entry, meta: Meta, head: []const u8) Error!void {
        const m = of(iface);
        const i = m.itemOf(entry.handle);
        const fresh = try m.gpa.dupe(u8, head);
        errdefer m.gpa.free(fresh);
        var held = m.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        if (i.gone) {
            m.gpa.free(fresh);
            return;
        }
        // The old head stays readable by its holders until the last of them
        // releases the variant.
        try i.retired.append(m.gpa, i.head);
        s.bytes -= i.size();
        i.retired_bytes += i.head.len;
        i.head = fresh;
        i.requested = meta.requested;
        i.received = meta.received;
        i.age = meta.age;
        s.bytes += i.size();
        m.evict(s);
    }

    fn remove(iface: *Store, io: Io, key: []const u8) Error!void {
        const m = of(iface);
        var held = m.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        const removed = s.keys.fetchRemove(key) orelse return;
        var item: ?*Item = removed.value;
        while (item) |i| {
            item = i.next;
            i.next = null;
            m.drop(s, i);
        }
    }
};

test "a heuristic cap counts whole seconds, from none to the most a lifetime holds" {
    const expect = @import("shakedown").expect;
    var memory: Memory = .init(std.testing.allocator, .fromRaw(1 << 10));
    defer memory.deinit(std.testing.io);
    for ([_]struct { Io.Duration, u32 }{
        .{ .fromMilliseconds(1999), 1 },
        .{ .fromSeconds(-1), 0 },
        .{ .max, std.math.maxInt(u32) },
    }) |case| try expect.equal(case[1], init(memory.store(), .{ .heuristic_cap = case[0] }).heuristicCap());
}
