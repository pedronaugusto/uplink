//! `Cache.Disk` on its own: what a directory keeps across `open`, its
//! bound, the variants of one key, and the files it will not serve. The
//! exchanges through a client run over it in `cache_test.zig`.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const aegis = @import("aegis");
const airlock = @import("airlock");
const airlock_testing = @import("airlock.testing");
const Seam = airlock_testing.Seam;
const Cache = @import("Cache.zig");

const is_windows = @import("builtin").target.os.tag == .windows;
/// The raw call that takes a file away, and the one that puts one in place.
const removes: airlock_testing.Call = if (is_windows) .dispose else .unlink;
const renames: airlock_testing.Call = if (is_windows) .win_rename_ex else .rename;

const head = "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n";

fn meta(vary: []const u8) Cache.Meta {
    return .{ .requested = .fromRaw(1_700_000_000), .received = .fromRaw(1_700_000_001), .age = 7, .vary = vary };
}

/// Stores `body` under `key` with the `Vary` values `vary`.
fn put(store: *Cache.Store, io: Io, key: []const u8, vary: []const u8, body: []const u8) !void {
    const w = (try store.begin(io, key, meta(vary), head)).?;
    if (!try store.append(io, w, body)) {
        store.abort(io, w);
        return error.Declined;
    }
    try store.commit(io, w);
}

/// The body of a held variant, read as a response reads it.
fn bodyOf(io: Io, entry: Cache.Entry) ![]u8 {
    const f = entry.body.file;
    var reader = f.file.get().reader(io, &.{});
    try reader.seekTo(f.offset);
    return reader.interface.readAllocAll(testing.allocator, @intCast(f.length));
}

fn files(io: Io, dir: Io.Dir) !usize {
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |_| n += 1;
    return n;
}

/// How many keys the store's index has.
fn indexed(disk: *Cache.Disk, io: Io) usize {
    var held = disk.state.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().keys.count();
}

/// The tests' `Io` over a file system whose directories do not say what each
/// name is.
const Unsaid = struct {
    var under: *const Io.VTable = undefined;
    var vtable: Io.VTable = undefined;

    fn over(io: Io) Io {
        under = io.vtable;
        vtable = io.vtable.*;
        vtable.dirRead = read;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }

    fn read(userdata: ?*anyopaque, reader: *Io.Dir.Reader, entries: []Io.Dir.Entry) Io.Dir.Reader.Error!usize {
        const n = try under.dirRead(userdata, reader, entries);
        for (entries[0..n]) |*e| e.kind = .unknown;
        return n;
    }
};

/// Counts the syncs a store asks for, and makes them.
const Syncs = struct {
    blocking: airlock.Blocking = .{ .run = run },
    n: u32 = 0,

    fn run(self: *airlock.Blocking, _: Io, job: *airlock.Blocking.Job) Io.Cancelable!void {
        const s: *Syncs = @alignCast(@fieldParentPtr("blocking", self));
        s.n += 1;
        job.execute();
    }
};

test "a variant outlives its store: a second open finds it, its head, times, age and body" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    {
        var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
        defer disk.deinit(io);
        try put(disk.store(), io, "GET https://a.test/x", "accept-language:fr\n", "bonjour");
    }
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    try testing.expect(disk.bytes(io).compare(.fromRaw("bonjour".len + head.len)) == .gt);
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try disk.store().lookup(io, "GET https://a.test/x", &out));
    defer disk.store().release(io, &out[0]);
    try testing.expectEqualStrings(head, out[0].head);
    try testing.expectEqualStrings("accept-language:fr\n", out[0].meta.vary);
    try expect.equal(@as(i64, 1_700_000_000), out[0].meta.requested.raw());
    try expect.equal(@as(i64, 1_700_000_001), out[0].meta.received.raw());
    try expect.equal(@as(u32, 7), out[0].meta.age);
    const body = try bodyOf(io, out[0]);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("bonjour", body);
    try expect.equal(@as(usize, 0), try disk.store().lookup(io, "GET https://a.test/y", &out));
}

test "open counts the variants of a directory that does not say what its names are, and passes over what is no file" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const kept = blk: {
        var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
        defer disk.deinit(io);
        try put(disk.store(), io, "a", "", "one");
        try put(disk.store(), io, "b", "", "two");
        break :blk disk.bytes(io);
    };
    // A directory by a variant's name.
    try tmp.dir.createDir(io, "0123456789abcdef0123456789abcdef-0123456789abcdef0123456789abcdef", .default_dir);
    var disk: Cache.Disk = try .open(testing.allocator, Unsaid.over(io), tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    try expect.equal(kept.raw(), disk.bytes(io).raw());
    var out: [Cache.max_variants]Cache.Entry = undefined;
    for ([_][]const u8{ "a", "b" }) |key| {
        try expect.equal(@as(usize, 1), try disk.store().lookup(io, key, &out));
        disk.store().release(io, &out[0]);
    }
}

test "a key's variants are told apart by their Vary values, and one with the same values replaced" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "lang:fr\n", "bonjour");
    try put(store, io, "k", "lang:en\n", "hello");
    try put(store, io, "k", "lang:fr\n", "salut");
    var out: [Cache.max_variants]Cache.Entry = undefined;
    const n = try store.lookup(io, "k", &out);
    defer for (out[0..n]) |*e| store.release(io, e);
    try expect.equal(@as(usize, 2), n);
    // Newest first.
    try testing.expectEqualStrings("lang:fr\n", out[0].meta.vary);
    const body = try bodyOf(io, out[0]);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("salut", body);
    try expect.equal(@as(usize, 2), try files(io, tmp.dir));
}

test "a store keeps no more than its bound, the least recently used evicted and its file gone" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const body: [200]u8 = @splat('x');
    // Measure one variant's file, then bound the store at two and a half.
    const one = blk: {
        var probe = try tmp.dir.createDirPathOpen(io, "probe", .{ .open_options = .{ .iterate = true } });
        defer probe.close(io);
        var disk: Cache.Disk = try .open(testing.allocator, io, probe, .{ .max_bytes = .literal("1MiB") });
        defer disk.deinit(io);
        try put(disk.store(), io, "a", "", &body);
        break :blk disk.bytes(io);
    };
    var dir = try tmp.dir.createDirPathOpen(io, "store", .{ .open_options = .{ .iterate = true } });
    defer dir.close(io);
    var disk: Cache.Disk = try .open(testing.allocator, io, dir, .{ .max_bytes = try (try one.mul(2)).add(try one.divTrunc(2)) });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "a", "", &body);
    try put(store, io, "b", "", &body);
    var out: [Cache.max_variants]Cache.Entry = undefined;
    // "a" used last: "b" is the one to go.
    store.release(io, &out[0..try store.lookup(io, "a", &out)][0]);
    try put(store, io, "c", "", &body);
    try expect.equal(@as(usize, 0), try store.lookup(io, "b", &out));
    try expect.equal(@as(usize, 2), try files(io, dir));
    try testing.expect((try one.mul(2)).eql(disk.bytes(io)));
    // A variant larger than the store is declined as it grows.
    const big: [4096]u8 = @splat('y');
    const w = (try store.begin(io, "big", meta(""), head)).?;
    try testing.expect(!try store.append(io, w, &big));
    store.abort(io, w);
    try expect.equal(@as(usize, 2), try files(io, dir));
}

test "a variant held while it is removed stays readable until released" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "", "kept");
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    try store.remove(io, "k");
    try expect.equal(@as(usize, 0), try files(io, tmp.dir));
    const body = try bodyOf(io, out[0]);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("kept", body);
    store.release(io, &out[0]);
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
}

test "a 304's head replaces a held variant's, its body kept" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    var store = disk.store();
    try put(store, io, "k", "", "body");
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    const newer = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nX-Checked: yes\r\n";
    try store.update(io, &out[0], .{ .requested = .fromRaw(1_800_000_000), .received = .fromRaw(1_800_000_001), .age = 9, .vary = "" }, newer);
    store.release(io, &out[0]);
    const taken = disk.bytes(io);
    // The store that wrote it finds it, and so does the next to open.
    for (0..2) |_| {
        try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
        {
            defer store.release(io, &out[0]);
            try testing.expectEqualStrings(newer, out[0].head);
            try expect.equal(@as(i64, 1_800_000_001), out[0].meta.received.raw());
            try expect.equal(@as(u32, 9), out[0].meta.age);
            const body = try bodyOf(io, out[0]);
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("body", body);
        }
        try expect.equal(@as(usize, 2), try files(io, tmp.dir));
        disk.deinit(io);
        disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
        store = disk.store();
        try testing.expect(taken.eql(disk.bytes(io)));
    }
    // A variant stored anew has its own head, and the old one's file goes.
    try put(store, io, "k", "", "other");
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    try testing.expectEqualStrings(head, out[0].head);
    store.release(io, &out[0]);
    try store.remove(io, "k");
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
}

test "a 304 writes no body again and syncs nothing, and a head file that is torn or another's is passed over" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var syncs: Syncs = .{};
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB"), .blocking = &syncs.blocking });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "", "body");
    var name_buf: [128]u8 = undefined;
    const name = blk: {
        var it = tmp.dir.iterate();
        break :blk try std.mem.print(&name_buf, "{s}", .{(try it.next(io)).?.name});
    };
    const before = try tmp.dir.statFile(io, name, .{});
    const newer = "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\n";
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    syncs.n = 0;
    try store.update(io, &out[0], meta(""), newer);
    store.release(io, &out[0]);
    try expect.equal(@as(u32, 0), syncs.n);
    // The variant's file is the one that was there.
    try expect.equal(before.inode, (try tmp.dir.statFile(io, name, .{})).inode);

    var head_buf: [136]u8 = undefined;
    const head_name = try std.mem.print(&head_buf, "{s}.head", .{name});
    const whole = try tmp.dir.readFileAlloc(io, head_name, testing.allocator, .limited(1 << 10));
    defer testing.allocator.free(whole);
    for (0..whole.len + 1) |n| {
        try tmp.dir.writeFile(io, .{ .sub_path = head_name, .data = whole[0..n] });
        try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
        defer store.release(io, &out[0]);
        try testing.expectEqualStrings(if (n == whole.len) newer else head, out[0].head);
    }
    // Written for the variant before this one.
    try put(store, io, "k", "", "longer body");
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    try store.update(io, &out[0], meta(""), newer);
    store.release(io, &out[0]);
    try tmp.dir.writeFile(io, .{ .sub_path = head_name, .data = whole });
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    defer store.release(io, &out[0]);
    try testing.expectEqualStrings(head, out[0].head);
}

test "evicting syncs nothing, and removing a key's variants syncs the directory once" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var syncs: Syncs = .{};
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("16KiB"), .blocking = &syncs.blocking });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "0", "", "small");
    const a_store = syncs.n;
    try testing.expect(a_store != 0);
    var key_buf: [4]u8 = undefined;
    for (1..50) |i| try put(store, io, try std.mem.print(&key_buf, "{d}", .{i}), "", "small");
    syncs.n = 0;
    const most: [(16 << 10) - 200]u8 = @splat('m');
    try put(store, io, "large", "", &most);
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
    try expect.equal(a_store, syncs.n);

    for ([_][]const u8{ "a", "b", "c" }) |vary| try put(store, io, "k", vary, "small");
    syncs.n = 0;
    try store.remove(io, "k");
    try expect.equal(@as(u32, 1), syncs.n);
}

test "a removal tries every file of its key, and reports the one that would not go" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const seam = try Seam.create(testing.allocator, testing.io, .{ .plan = &.{airlock_testing.fail(removes, 1, airlock_testing.io_error)} });
    defer seam.destroy();
    const io = seam.io();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    for ([_][]const u8{ "a", "b", "c" }) |vary| try put(store, io, "k", vary, "small");
    // The newest has a head file, and is the first to go.
    var out: [Cache.max_variants]Cache.Entry = undefined;
    const n = try store.lookup(io, "k", &out);
    try store.update(io, &out[0], meta(""), head);
    for (out[0..n]) |*e| store.release(io, e);
    try expect.equal(@as(usize, 4), try files(io, tmp.dir));
    try expect.failure(error.StoreFailed, store.remove(io, "k"));
    // What is left is not served, and is counted by the next `open`.
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
    try expect.equal(@as(usize, 0), try store.lookup(io, "k", &out));
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
}

test "a variant stored while its name is being removed is kept" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var reached: Io.Event = .unset;
    var let_go: Io.Event = .unset;
    const seam = try Seam.create(testing.allocator, testing.io, .{ .gate = .{ .call = removes, .reached = &reached, .release = &let_go } });
    defer seam.destroy();
    const io = seam.io();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "", "old");
    {
        var removing = testing.io.concurrent(Cache.Store.remove, .{ store, io, "k" }) catch return error.SkipZigTest;
        defer removing.cancel(testing.io) catch {};
        // Whatever fails below, the task at the gate goes on.
        defer let_go.set(testing.io);
        try reached.waitTimeout(testing.io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(20) } });
        var storing = testing.io.concurrent(put, .{ store, io, "k", "", "new" }) catch return error.SkipZigTest;
        defer storing.cancel(testing.io) catch {};
        // Time for it to come as far as it can.
        try testing.io.sleep(.fromMilliseconds(50), .awake);
        let_go.set(testing.io);
        try removing.await(testing.io);
        try storing.await(testing.io);
    }
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    defer store.release(io, &out[0]);
    const body = try bodyOf(io, out[0]);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("new", body);
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
}

test "a removal is carried through a cancel, which the task is told after" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var reached: Io.Event = .unset;
    var let_go: Io.Event = .unset;
    const seam = try Seam.create(testing.allocator, testing.io, .{ .gate = .{ .call = removes, .reached = &reached, .release = &let_go } });
    defer seam.destroy();
    const io = seam.io();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    for ([_][]const u8{ "a", "b", "c" }) |vary| try put(store, io, "k", vary, "small");
    const Task = struct {
        fn removeThenWait(s: *Cache.Store, on: Io) !void {
            try s.remove(on, "k");
            const never: aegis.Signal(void) = .init();
            _ = try never.wait(on);
        }
        fn letGo(event: *Io.Event) void {
            // Not before the cancel is asked for, as a rule: the test holds
            // either way.
            testing.io.sleep(.fromMilliseconds(50), .awake) catch return event.set(testing.io);
            event.set(testing.io);
        }
    };
    var removing = testing.io.concurrent(Task.removeThenWait, .{ store, io }) catch return error.SkipZigTest;
    defer removing.cancel(testing.io) catch {};
    var letting = testing.io.concurrent(Task.letGo, .{&let_go}) catch return error.SkipZigTest;
    defer letting.cancel(testing.io);
    try reached.waitTimeout(testing.io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(20) } });
    try expect.failure(error.Canceled, removing.cancel(testing.io));
    try expect.equal(@as(usize, 0), try files(io, tmp.dir));
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
}

test "a write that cannot be put in place leaves the variant before it, and nothing in the index" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const seam = try Seam.create(testing.allocator, testing.io, .{ .plan = &.{
        airlock_testing.fail(renames, 2, airlock_testing.io_error),
        airlock_testing.fail(renames, 3, airlock_testing.io_error),
    } });
    defer seam.destroy();
    const io = seam.io();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "", "old");
    const taken = disk.bytes(io);
    try expect.failure(error.StoreFailed, put(store, io, "k", "", "longer"));
    try expect.failure(error.StoreFailed, put(store, io, "other", "", "new"));
    try testing.expect(taken.eql(disk.bytes(io)));
    try expect.equal(@as(usize, 1), indexed(&disk, io));
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 0), try store.lookup(io, "other", &out));
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    defer store.release(io, &out[0]);
    const body = try bodyOf(io, out[0]);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("old", body);
}

test "a 304's head for a variant replaced while it was held changes nothing" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "", "old");
    var before: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &before));
    defer store.release(io, &before[0]);
    try put(store, io, "k", "", "new");
    const taken = disk.bytes(io);
    try store.update(io, &before[0], meta(""), "HTTP/1.1 200 OK\r\nX-Checked: yes\r\n");
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
    try testing.expect(taken.eql(disk.bytes(io)));
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    defer store.release(io, &out[0]);
    try testing.expectEqualStrings(head, out[0].head);
}

test "open keeps no more than its bound" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const one = blk: {
        var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
        defer disk.deinit(io);
        try put(disk.store(), io, "a", "", "body");
        const size = disk.bytes(io);
        for ([_][]const u8{ "b", "c", "d", "e" }) |key| try put(disk.store(), io, key, "", "body");
        break :blk size;
    };
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = try one.mul(2) });
    defer disk.deinit(io);
    try testing.expect((try one.mul(2)).eql(disk.bytes(io)));
    try expect.equal(@as(usize, 2), try files(io, tmp.dir));
}

test "a file that is not a variant is never served: the lookup fails by name and the file goes" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    {
        var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
        defer disk.deinit(io);
        try put(disk.store(), io, "k", "", "body");
    }
    // The variant's file cut short, as no write of the store's leaves it.
    var it = tmp.dir.iterate();
    const name = (try it.next(io)).?.name;
    const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
    try file.setLength(io, 20);
    file.close(io);
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.failure(error.StoreFailed, disk.store().lookup(io, "k", &out));
    try expect.equal(@as(usize, 0), try disk.store().lookup(io, "k", &out));
    try expect.equal(@as(usize, 0), try files(io, tmp.dir));
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
}

test "a variant in another version of the format is not stored: the lookup finds the others, and its file goes" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    const store = disk.store();
    try put(store, io, "k", "lang:fr\n", "bonjour");
    {
        // The version is the eighth byte.
        var it = tmp.dir.iterate();
        const file = try tmp.dir.openFile(io, (try it.next(io)).?.name, .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, "1", 7);
    }
    try put(store, io, "k", "lang:en\n", "hello");
    var out: [Cache.max_variants]Cache.Entry = undefined;
    try expect.equal(@as(usize, 1), try store.lookup(io, "k", &out));
    defer store.release(io, &out[0]);
    try testing.expectEqualStrings("lang:en\n", out[0].meta.vary);
    try expect.equal(@as(usize, 1), try files(io, tmp.dir));
}

test "open removes a write a crash left and passes over names that are not a variant's" {
    const io = test_io.io();
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    // A temp as a write draws one: the prefix and 26 base32 characters.
    try tmp.dir.writeFile(io, .{ .sub_path = ".uplink-cache-abcdefghijklmnopqrstuvwxyz", .data = "half" });
    try tmp.dir.writeFile(io, .{ .sub_path = "notes.txt", .data = "the caller's" });
    var disk: Cache.Disk = try .open(testing.allocator, io, tmp.dir, .{ .max_bytes = .literal("1MiB") });
    defer disk.deinit(io);
    try expect.equal(@as(u64, 0), disk.bytes(io).raw());
    try expect.failure(error.FileNotFound, tmp.dir.statFile(io, ".uplink-cache-abcdefghijklmnopqrstuvwxyz", .{}));
    _ = try tmp.dir.statFile(io, "notes.txt", .{});
}
