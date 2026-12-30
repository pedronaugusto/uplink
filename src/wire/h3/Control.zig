//! A connection's two control streams (RFC 9114 §6.2.1): the peer's, read
//! frame by frame and held to what may stand there, and what this end says on
//! its own that has an order to keep. Server push is never allowed by a
//! client here nor made by a server, so every frame about a push is refused
//! or without effect.

const std = @import("std");
const varint = @import("../varint.zig");
const Priority = @import("../priority.zig").Priority;
const frame = @import("frame.zig");
const Settings = @import("Settings.zig");
const Io = std.Io;

const Control = @This();

/// Which end this is.
role: frame.Role,
/// The peer's settings, once they are here. Until then the defaults hold, or
/// those a client remembered with its 0-RTT data.
settings: ?Settings = null,
/// The last GOAWAY the peer sent: to a client, the first request that was not
/// processed and will not be; to a server, a push id.
goaway: ?u62 = null,
/// The last GOAWAY this end sent.
sent_goaway: ?u62 = null,
/// Private: the client's last MAX_PUSH_ID, which may only grow.
max_push: ?u62 = null,
/// Private: what is still to come of a frame passed over.
passing: u62 = 0,
/// Private: the frames that led to nothing since `worked`.
idle: u32 = 0,

/// The longest payload of a frame that is read whole; one said to be longer
/// is `ExcessiveLoad`. The caller keeps the bytes a frame has so far, so its
/// buffer holds this and `frame.Head.max_len` more.
pub const max_payload = 1024;

/// How many frames a peer may send between two requests.
pub const max_idle = 1000;

/// The id of a server's first GOAWAY when it closes in two steps: every
/// request is still taken, and the client learns to open no more here
/// (§5.2).
pub const last_request = std.math.maxInt(u62) - 3;

/// What the front of the peer's control stream is.
pub const Step = struct {
    /// How many bytes are done with, once `what` is.
    used: usize,
    what: What,

    pub const What = union(enum) {
        /// Nothing yet: more bytes are needed after the `used` ones.
        more,
        /// The peer's settings, its first frame, once.
        settings: Settings,
        /// The peer closes: `goaway` has the id.
        goaway: u62,
        /// To a server: the client changes a response's priority, perhaps
        /// before the request is here. That the id is one of the requests the
        /// client may open by now is the caller's to check: past them it is
        /// `IdError` (RFC 9218 §7.2).
        priority: struct { stream: u62, priority: Priority },
    };
};

pub const Error = error{ FrameUnexpected, FrameError, ExcessiveLoad, IdError, SettingsError, MissingSettings };

/// Read the front of `bytes`, all that came on the peer's control stream,
/// after its type, and was not used.
pub fn next(c: *Control, bytes: []const u8) Error!Step {
    var at: usize = 0;
    while (true) {
        const over: u62 = @min(c.passing, bytes.len - at);
        c.passing -= over;
        at += @intCast(over); // safe: at most the bytes there are
        if (c.passing != 0) return .{ .used = at, .what = .more };

        var pos = at;
        const head = frame.Head.read(bytes, &pos) catch |err| switch (err) {
            error.Truncated => return .{ .used = at, .what = .more },
        };
        if (!try c.reads(head)) {
            try c.idled();
            c.passing = head.len;
            at = pos;
            continue;
        }
        if (bytes.len - pos < head.len) return .{ .used = at, .what = .more };
        const payload = bytes[pos..][0..@intCast(head.len)]; // safe: within the bytes
        at = pos + payload.len;
        if (try c.read(head.kind, payload)) |what| return .{ .used = at, .what = what };
    }
}

/// Whether a frame is read, and not passed over; refused where it may not
/// stand at all, before its payload is waited for.
fn reads(c: *const Control, head: frame.Head) Error!bool {
    if (c.settings == null and head.kind != .settings) return error.MissingSettings;
    switch (head.kind) {
        .settings => if (c.settings != null) return error.FrameUnexpected,
        .data, .headers, .push_promise => return error.FrameUnexpected,
        .max_push_id, .priority_update, .priority_update_push => if (c.role == .client) return error.FrameUnexpected,
        .goaway, .cancel_push => {},
        _ => return if (head.kind.isHttp2()) error.FrameUnexpected else false,
    }
    switch (head.kind) {
        // One number and no more.
        .goaway, .cancel_push, .max_push_id => if (head.len > varint.max_len) return error.FrameError,
        else => if (head.len > max_payload) return error.ExcessiveLoad,
    }
    return true;
}

/// What a frame says, null where it is nothing to the caller.
fn read(c: *Control, kind: frame.FrameType, payload: []const u8) Error!?Step.What {
    if (kind == .settings) {
        const settings = try Settings.read(payload);
        c.settings = settings;
        return .{ .settings = settings };
    }
    try c.idled();
    switch (kind) {
        .goaway => {
            const id = try frame.readId(payload);
            // To a client it is a request's id (§7.2.6), and it never grows.
            if (c.role == .client and id % 4 != 0) return error.IdError;
            if (c.goaway) |last| if (id > last) return error.IdError;
            c.goaway = id;
            return .{ .goaway = id };
        },
        .max_push_id => {
            const id = try frame.readId(payload);
            if (c.max_push) |last| if (id < last) return error.IdError;
            c.max_push = id;
            return null;
        },
        .priority_update => {
            var pos: usize = 0;
            const stream = varint.read(payload, &pos) catch |err| switch (err) {
                error.Truncated => return error.FrameError,
            };
            if (stream % 4 != 0) return error.IdError;
            return .{ .priority = .{ .stream = stream, .priority = .parse(payload[pos..]) } };
        },
        // No push was ever allowed or promised, so there is none of any id.
        .cancel_push, .priority_update_push => return error.IdError,
        else => return null,
    }
}

fn idled(c: *Control) error{ExcessiveLoad}!void {
    if (c.idle == max_idle) return error.ExcessiveLoad;
    c.idle += 1;
}

/// A request came or was sent: the peer may send its `max_idle` frames anew.
pub fn worked(c: *Control) void {
    c.idle = 0;
}

/// Write the first bytes of this end's control stream: its type, and the
/// settings.
pub fn writeStart(w: *Io.Writer, settings: Settings) Io.Writer.Error!void {
    try varint.write(w, @backingInt(frame.StreamType.control));
    try settings.write(w);
}

/// Write a GOAWAY: from a server, the first request it has not processed and
/// will not (`last_request` where it does not know yet); from a client, a push
/// id, 0 as it takes none. An id past the last one sent is brought down to it
/// (§5.2).
pub fn writeGoaway(c: *Control, w: *Io.Writer, id: u62) Io.Writer.Error!void {
    const least = if (c.sent_goaway) |last| @min(last, id) else id;
    try frame.writeId(w, .goaway, least);
    c.sent_goaway = least;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

/// A control stream that has had its settings, all of them default.
fn settled(role: frame.Role) !Control {
    var c: Control = .{ .role = role };
    const step = try c.next(&.{ 0x04, 0x00 });
    try expect.equal(2, step.used);
    try expect.equal(Settings{}, step.what.settings);
    return c;
}

test "the settings come first and once, and what follows is read as it comes" {
    var buffer: [128]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try writeStart(&w, .{ .qpack_table = 100 });
    try expect.equal(0x00, buffer[0]);
    const start = w.end;
    // An unknown frame of 70 bytes, then two that say something.
    try (frame.Head{ .kind = @fromBackingInt(frame.reserved(1)), .len = 70 }).write(&w);
    try w.splatByteAll(0xff, 70);
    try frame.writePriorityUpdate(&w, 8, .{ .urgency = 1 });
    try frame.writeId(&w, .goaway, 0);
    const all = w.buffered()[1..];

    // Byte by byte, and all at once.
    for ([_]usize{ 1, all.len }) |stride| {
        var c: Control = .{ .role = .server };
        var at: usize = 0;
        var came: usize = 0;
        var said: usize = 0;
        while (came < all.len) {
            came = @min(all.len, came + stride);
            while (true) {
                const step = try c.next(all[at..came]);
                at += step.used;
                switch (step.what) {
                    .more => break,
                    .settings => |s| {
                        try expect.equal(100, s.qpack_table);
                        try expect.equal(start - 1, at);
                        try expect.equal(0, said);
                    },
                    .priority => |p| {
                        try expect.equal(8, p.stream);
                        try expect.equal(1, p.priority.urgency);
                        try expect.equal(1, said);
                    },
                    .goaway => |id| {
                        try expect.equal(0, id);
                        try expect.equal(2, said);
                    },
                }
                said += 1;
            }
        }
        try expect.equal(3, said);
        try expect.equal(all.len, at);
    }
}

test "a control stream that begins with another frame is refused" {
    for ([_][]const u8{ &.{ 0x00, 0x00 }, &.{ 0x07, 0x01, 0x00 }, &.{ 0x21, 0x00 }, &.{ 0x0d, 0x01, 0x00 } }) |bytes| {
        var c: Control = .{ .role = .server };
        try expect.failure(error.MissingSettings, c.next(bytes));
    }
}

test "a frame that may not stand on a control stream, or not from this peer, is refused" {
    const Case = struct { Error, ?frame.Role, []const u8 };
    const cases = [_]Case{
        .{ error.FrameUnexpected, null, &.{ 0x04, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x00, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x01, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x05, 0x00 } },
        // HTTP/2's PRIORITY, PING, WINDOW_UPDATE and CONTINUATION.
        .{ error.FrameUnexpected, null, &.{ 0x02, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x06, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x08, 0x00 } },
        .{ error.FrameUnexpected, null, &.{ 0x09, 0x00 } },
        // A client's alone.
        .{ error.FrameUnexpected, .client, &.{ 0x0d, 0x01, 0x05 } },
        .{ error.FrameUnexpected, .client, &.{ 0x80, 0x0f, 0x07, 0x00, 0x01, 0x00 } },
        // About pushes there are none of.
        .{ error.IdError, null, &.{ 0x03, 0x01, 0x00 } },
        .{ error.IdError, .server, &.{ 0x80, 0x0f, 0x07, 0x01, 0x01, 0x00 } },
        // Of a stream that is no request.
        .{ error.IdError, .server, &.{ 0x80, 0x0f, 0x07, 0x00, 0x01, 0x02 } },
        .{ error.IdError, .client, &.{ 0x07, 0x01, 0x03 } },
        // Longer and shorter than their number, and longer than any.
        .{ error.FrameError, null, &.{ 0x07, 0x02, 0x00, 0x00 } },
        .{ error.FrameError, null, &.{ 0x07, 0x00 } },
        .{ error.FrameError, null, &.{ 0x07, 0x09 } },
        .{ error.FrameError, .server, &.{ 0x80, 0x0f, 0x07, 0x00, 0x00 } },
        .{ error.ExcessiveLoad, .server, &.{ 0x80, 0x0f, 0x07, 0x00, 0x44, 0x01 } },
    };
    for (cases) |case| {
        const want, const only, const bytes = case;
        for ([_]frame.Role{ .client, .server }) |role| {
            if (only != null and only.? != role) continue;
            var c = try settled(role);
            try expect.failure(want, c.next(bytes));
        }
    }
}

test "a GOAWAY never grows and a MAX_PUSH_ID never shrinks" {
    var c = try settled(.client);
    try expect.equal(8, (try c.next(&.{ 0x07, 0x01, 0x08 })).what.goaway);
    try expect.equal(4, (try c.next(&.{ 0x07, 0x01, 0x04 })).what.goaway);
    try expect.failure(error.IdError, c.next(&.{ 0x07, 0x01, 0x08 }));
    var s = try settled(.server);
    const step = try s.next(&.{ 0x0d, 0x01, 0x05, 0x0d, 0x01, 0x05 });
    try expect.equal(6, step.used);
    try testing.expect(step.what == .more);
    try expect.failure(error.IdError, s.next(&.{ 0x0d, 0x01, 0x04 }));

    var buffer: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try s.writeGoaway(&w, last_request);
    try s.writeGoaway(&w, 8);
    try s.writeGoaway(&w, 12);
    var pos: usize = 0;
    for ([_]u62{ last_request, 8, 8 }) |want| {
        const head = try frame.Head.read(w.buffered(), &pos);
        const len: usize = @intCast(head.len); // safe: 8 at most
        try expect.equal(want, try frame.readId(w.buffered()[pos..][0..len]));
        pos += len;
    }
    try expect.equal(0, last_request % 4);
}

test "a peer that sends frame after frame to no end is stopped" {
    var c = try settled(.server);
    const unknown = [_]u8{ 0x21, 0x00 };
    for (0..max_idle) |_| try expect.equal(2, (try c.next(&unknown)).used);
    try expect.failure(error.ExcessiveLoad, c.next(&unknown));
    c.worked();
    try expect.equal(2, (try c.next(&unknown)).used);
}

test "fuzz: a control stream reads the same however its bytes are cut" {
    const shakedown = @import("shakedown");
    const inputs = @import("../../testing/inputs.zig");
    const seeds = [_][]const u8{ "\x04\x05\x01\x40\x64\x21\x05\x21\x02ab\x07\x01\x04\x80\x0f\x07\x00\x07\x04u=0, i\x0d\x01\x05", "\x04\x00\x07\x01\x00" };
    try shakedown.check(testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var buf: [128]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 32);
            const role: frame.Role = if (gen.boolean(s)) .server else .client;
            var whole: Control = .{ .role = role };
            const at_once = run(&whole, bytes, null);
            var cut: Control = .{ .role = role };
            const in_parts = run(&cut, bytes, s);
            if (at_once) |_| {
                try in_parts;
                try expect.equal(whole, cut);
            } else |err| try expect.failure(err, in_parts);
        }

        /// Read `bytes` to their end, a few more at a time where `s` is given.
        fn run(c: *Control, bytes: []const u8, s: ?*shakedown.Source) Error!void {
            var at: usize = 0;
            var came: usize = if (s == null) bytes.len else 0;
            while (true) {
                const step = try c.next(bytes[at..came]);
                at += step.used;
                if (step.what != .more) continue;
                if (came == bytes.len) return;
                came = @min(bytes.len, came + gen.intRange(s.?, usize, 1, 5));
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}
