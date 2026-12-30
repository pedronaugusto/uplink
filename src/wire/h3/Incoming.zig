//! The message that comes on a request stream (RFC 9114 §4.1): a request at a
//! server, a response at a client. It reads the stream's frames, holds them
//! to their order, checks the heads and trailers they carry, and counts the
//! body against its declared length. It keeps no bytes: the body is lent as
//! it came, and a field section is given whole for `qpack.Decoder`.
//!
//! The caller gives each section it was handed, decoded, to `request`,
//! `response` or `trailers`, as `expects` says, before it reads on. A stream
//! whose section waits for the encoder stream waits with it.

const std = @import("std");
const aegis = @import("aegis");
const Field = @import("../fields.zig").Field;
const message = @import("../message.zig");
const h1 = @import("../h1.zig");
const frame = @import("frame.zig");

const Incoming = @This();

/// Whose message it is, and what decides how it is read.
kind: Kind,
/// The largest section given, in bytes, as it is encoded.
max_section: usize,
/// How far the message is.
state: State = .head,
/// What is still to come of a frame, and whether it is passed over.
left: u62 = 0,
passing: bool = false,
/// Whether a section was given that no check has had yet.
due: bool = false,
/// The body's length as the head declared it, and what came of it.
declared: ?u64 = null,
received: u64 = 0,
/// Private: the frames that carried nothing since the last that did.
idle: u32 = 0,

pub const Kind = union(enum) {
    /// At a server. `connect_protocol` is whether its settings take extended
    /// `CONNECT`; if not, a request with `:protocol` is malformed.
    request: struct { connect_protocol: bool = false },
    /// At a client. The request's method decides what a response may carry:
    /// that to a `HEAD` has no body, whatever length it declares, and a 2xx
    /// to a `CONNECT` opens a tunnel.
    response: struct { head: bool = false, connect: bool = false },
};

/// How far a message is.
pub const State = enum {
    /// Before its final head: interim responses may come.
    head,
    body,
    /// After a `CONNECT`: DATA alone, without a length and without trailers
    /// (§4.4).
    tunnel,
    trailed,
    ended,
};

const Event = enum { interim, final, connect, data, trailers, end };

const Order = aegis.state.Machine(State, Event, .{ .initial = .head, .terminal = &.{.ended}, .edges = &.{
    .{ .from = .head, .on = .interim, .to = .head },
    .{ .from = .head, .on = .final, .to = .body },
    .{ .from = .head, .on = .connect, .to = .tunnel },
    .{ .from = .body, .on = .data, .to = .body },
    .{ .from = .body, .on = .trailers, .to = .trailed },
    .{ .from = .body, .on = .end, .to = .ended },
    .{ .from = .tunnel, .on = .data, .to = .tunnel },
    .{ .from = .tunnel, .on = .end, .to = .ended },
    .{ .from = .trailed, .on = .end, .to = .ended },
} });

/// How many frames without a byte of body, unknown ones and interim
/// responses among them, a message may have one after another.
pub const max_idle = 100;

pub const Error = error{ FrameUnexpected, FrameError, ExcessiveLoad, IdError, MessageError, RequestIncomplete };

/// What the front of the stream is.
pub const Step = struct {
    /// How many bytes are done with, once `what` is.
    used: usize,
    what: What,

    pub const What = union(enum) {
        /// Nothing yet: more bytes are needed after the `used` ones. A
        /// section is given whole, so there may be `max_section` and
        /// `frame.Head.max_len` of them that are kept.
        more,
        /// A piece of the body, or of what a tunnel carries.
        data: []const u8,
        /// A HEADERS frame's section, to be decoded and checked.
        section: []const u8,
        /// A section said to be longer than `max_section`. Nothing after it
        /// can be read: a server answers 431 and stops reading, a client
        /// gives the request up, and either cancels the stream with its
        /// `qpack.Decoder`.
        section_too_large,
    };
};

/// A message whose sections are held to `limits.max_head`. The count of its
/// fields is held to `limits.max_fields` by the slice they are decoded into.
pub fn init(kind: Kind, limits: h1.Limits) Incoming {
    return .{ .kind = kind, .max_section = limits.max_head.raw() };
}

/// What a section given is: a head, or trailers.
pub fn expects(in: *const Incoming) enum { head, trailers } {
    return if (in.state == .head) .head else .trailers;
}

/// Read the front of `bytes`, all that came on the stream and was not used.
pub fn next(in: *Incoming, bytes: []const u8) Error!Step {
    aegis.assert.invariant(!in.due, "a section is checked before the stream is read on");
    var at: usize = 0;
    while (true) {
        if (in.left != 0) {
            const here: u62 = @min(in.left, bytes.len - at);
            if (here == 0) return .{ .used = at, .what = .more };
            const piece = bytes[at..][0..@intCast(here)]; // safe: within the bytes
            in.left -= here;
            at += piece.len;
            if (in.passing) continue;
            try in.count(piece.len);
            return .{ .used = at, .what = .{ .data = piece } };
        }
        var pos = at;
        const head = frame.Head.read(bytes, &pos) catch |err| switch (err) {
            error.Truncated => return .{ .used = at, .what = .more },
        };
        const use = try in.useOf(head.kind);
        if (use == .section) {
            if (head.len > in.max_section) return .{ .used = pos, .what = .section_too_large };
            if (bytes.len - pos < head.len) return .{ .used = at, .what = .more };
            const section = bytes[pos..][0..@intCast(head.len)]; // safe: within the bytes
            in.due = true;
            return .{ .used = pos + section.len, .what = .{ .section = section } };
        }
        if (use == .pass or head.len == 0) try in.idled();
        in.passing = use == .pass;
        in.left = head.len;
        at = pos;
    }
}

/// What is done with a frame where the message is now (§4.1, §7.2).
fn useOf(in: *const Incoming, kind: frame.FrameType) Error!enum { data, section, pass } {
    switch (kind) {
        .data => {
            if (Order.next(in.state, .data) == null) return error.FrameUnexpected;
            return .data;
        },
        .headers => {
            if (in.state != .head and Order.next(in.state, .trailers) == null) return error.FrameUnexpected;
            return .section;
        },
        // A client that allows no push has none of any id (§7.2.5).
        .push_promise => return if (in.kind == .response) error.IdError else error.FrameUnexpected,
        .cancel_push, .settings, .goaway, .max_push_id, .priority_update, .priority_update_push => return error.FrameUnexpected,
        _ => return if (kind.isHttp2()) error.FrameUnexpected else .pass,
    }
}

fn idled(in: *Incoming) error{ExcessiveLoad}!void {
    if (in.idle == max_idle) return error.ExcessiveLoad;
    in.idle += 1;
}

/// Body bytes came: no more than were declared (§4.1.2).
fn count(in: *Incoming, n: usize) error{MessageError}!void {
    in.idle = 0;
    if (in.state == .tunnel) return;
    in.received += n;
    if (in.declared) |all| if (in.received > all) return error.MessageError;
}

/// Take the message on from where it is; each caller knows the event is one
/// that may come there.
fn go(in: *Incoming, event: Event) void {
    in.state = Order.next(in.state, event) orelse aegis.assert.never("the event was found to fit the state");
}

/// A section that is due, or the message is not where a check of it belongs.
fn take(in: *Incoming, head: bool) void {
    aegis.assert.invariant(in.due, "a section was given");
    aegis.assert.invariant((in.state == .head) == head, "`expects` says which check a section has");
    in.due = false;
}

/// Check a request's head. `fields` are the section's, its `cookie` fields
/// joined (`message.copyRequest`).
pub fn request(in: *Incoming, fields: []const Field) error{MessageError}!message.Request {
    const head = message.checkRequest(fields) orelse return error.MessageError;
    try in.asked(&head);
    return head;
}

/// `request`, for a head that `message.checkRequest` gave.
pub fn asked(in: *Incoming, head: *const message.Request) error{MessageError}!void {
    in.take(true);
    if (head.protocol != null and !in.kind.request.connect_protocol) return error.MessageError;
    if (head.method.eql(.connect)) {
        in.go(.connect);
    } else {
        in.declared = head.content_length;
        in.go(.final);
    }
}

/// Check a response's head. One of a 1xx is followed by another.
pub fn response(in: *Incoming, fields: []const Field) error{ MessageError, ExcessiveLoad }!message.Response {
    const head = message.checkResponse(fields) orelse return error.MessageError;
    try in.answered(head.status, head.content_length);
    return head;
}

/// `response`, for a head that `message.checkResponse` gave: its status and
/// the length it declares.
pub fn answered(in: *Incoming, status_code: u10, content_length: ?u64) error{ MessageError, ExcessiveLoad }!void {
    in.take(true);
    // There is no upgrade in HTTP/3 (§4.5).
    if (status_code == 101) return error.MessageError;
    if (status_code < 200) {
        try in.idled();
        return in.go(.interim);
    }
    const to = in.kind.response;
    if (to.connect and status_code < 300) return in.go(.connect);
    // One that has no body by its nature may declare the length it would have.
    const bodiless = to.head or status_code == 204 or status_code == 304;
    in.declared = if (bodiless) 0 else content_length;
    in.go(.final);
}

/// Check a trailer section.
pub fn trailers(in: *Incoming, fields: []const Field) error{MessageError}!void {
    if (!message.checkTrailers(fields)) return error.MessageError;
    return in.trailed();
}

/// `trailers`, for a section that `message.checkTrailers` passed. The body is
/// whole then, or it was not what the head declared.
pub fn trailed(in: *Incoming) error{MessageError}!void {
    in.take(false);
    if (in.declared) |all| if (in.received != all) return error.MessageError;
    in.go(.trailers);
}

/// The stream ended cleanly, with `unused` bytes that `next` left: the
/// message is whole, or it is refused.
pub fn end(in: *Incoming, unused: usize) Error!void {
    aegis.assert.invariant(!in.due, "a section is checked before the stream is read on");
    if (in.left != 0 or unused != 0) return error.FrameError;
    if (in.state == .head) return if (in.kind == .request) error.RequestIncomplete else error.MessageError;
    if (in.declared) |all| if (in.received != all) return error.MessageError;
    in.go(.end);
}

const testing = std.testing;
const expect = @import("shakedown").expect;

const get = [_]Field{ .{ .name = ":method", .value = "GET" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a.example" }, .{ .name = ":path", .value = "/" } };
const connect = [_]Field{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "a.example:443" } };
const extended = [_]Field{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":scheme", .value = "https" }, .{ .name = ":authority", .value = "a.example" }, .{ .name = ":path", .value = "/chat" }, .{ .name = ":protocol", .value = "websocket" } };
const checksum = [_]Field{.{ .name = "x-checksum", .value = "1" }};

/// A HEADERS frame whose section is one byte, which these tests do not
/// decode.
const headers_frame = [_]u8{ 0x01, 0x01, 0x00 };

fn posted(comptime length: []const u8) [get.len + 1]Field {
    return get ++ [_]Field{.{ .name = "content-length", .value = length }};
}

/// A message whose head was `fields`.
fn begun(kind: Kind, fields: []const Field) !Incoming {
    var in: Incoming = .init(kind, .{});
    const step = try in.next(&headers_frame);
    try expect.equal(headers_frame.len, step.used);
    try expect.equalSlices(u8, &.{0x00}, step.what.section);
    switch (kind) {
        .request => _ = try in.request(fields),
        .response => _ = try in.response(fields),
    }
    return in;
}

fn status(comptime code: []const u8) [1]Field {
    return .{.{ .name = ":status", .value = code }};
}

test "a request with a body in pieces, unknown frames between, and trailers" {
    var in = try begun(.{ .request = .{} }, &posted("5"));
    const bytes = "\x21\x03xyz" ++ "\x00\x03abc" ++ "\x00\x00" ++ "\x00\x02de" ++ "\x40\x40\x00" ++ "\x01\x01\x00";
    var body: [8]u8 = undefined;
    var n: usize = 0;
    var at: usize = 0;
    while (true) {
        // Seven bytes at the most at a time.
        const step = try in.next(bytes[at..@min(bytes.len, at + 7)]);
        at += step.used;
        switch (step.what) {
            .more => try testing.expect(step.used != 0),
            .section_too_large => return error.TestUnexpectedResult,
            .data => |piece| {
                @memcpy(body[n..][0..piece.len], piece);
                n += piece.len;
            },
            .section => break,
        }
    }
    try testing.expectEqualStrings("abcde", body[0..n]);
    try expect.equal(bytes.len, at);
    try expect.equal(.trailers, in.expects());
    try in.trailers(&checksum);
    try in.end(0);
    try expect.equal(.ended, in.state);
}

test "a frame out of its place is refused" {
    const Case = struct { Error, []const u8 };
    var fresh: Incoming = .init(.{ .request = .{} }, .{});
    try expect.failure(error.FrameUnexpected, fresh.next(&.{ 0x00, 0x00 }));
    // CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID, both
    // PRIORITY_UPDATEs, and HTTP/2's four.
    const nowhere = [_][]const u8{ "\x03", "\x04", "\x05", "\x07", "\x0d", "\x80\x0f\x07\x00", "\x80\x0f\x07\x01", "\x02", "\x06", "\x08", "\x09" };
    for (nowhere) |kind| {
        var bytes: [8]u8 = @splat(0);
        @memcpy(bytes[0..kind.len], kind);
        for ([_][]const Field{ &get, &connect }) |head| {
            var in = try begun(.{ .request = .{} }, head);
            try expect.failure(error.FrameUnexpected, in.next(bytes[0 .. kind.len + 1]));
        }
    }
    const after_trailers = [_]Case{ .{ error.FrameUnexpected, &.{ 0x00, 0x01 } }, .{ error.FrameUnexpected, &headers_frame } };
    for (after_trailers) |case| {
        var in = try begun(.{ .request = .{} }, &get);
        _ = try in.next(&headers_frame);
        try in.trailers(&checksum);
        try expect.failure(case[0], in.next(case[1]));
    }
    // A tunnel has DATA alone, and a client allows no push.
    var tunnel = try begun(.{ .request = .{} }, &connect);
    try expect.failure(error.FrameUnexpected, tunnel.next(&headers_frame));
    var answer: Incoming = .init(.{ .response = .{} }, .{});
    try expect.failure(error.IdError, answer.next(&.{ 0x05, 0x01, 0x00 }));
}

test "a body is as long as its head declared" {
    var long = try begun(.{ .request = .{} }, &posted("2"));
    try expect.failure(error.MessageError, long.next("\x00\x03abc"));
    var short = try begun(.{ .request = .{} }, &posted("2"));
    _ = try short.next("\x00\x01a");
    try expect.failure(error.MessageError, short.end(0));
    // Cut within a frame, within its payload and within its head.
    var cut = try begun(.{ .request = .{} }, &posted("2"));
    _ = try cut.next("\x00\x02a");
    try expect.failure(error.FrameError, cut.end(0));
    var headless = try begun(.{ .request = .{} }, &get);
    try expect.equal(0, (try headless.next("\x00")).used);
    try expect.failure(error.FrameError, headless.end(1));
}

test "a stream that ends before its head is incomplete" {
    var none: Incoming = .init(.{ .request = .{} }, .{});
    try expect.failure(error.RequestIncomplete, none.end(0));
    var interim = try begun(.{ .response = .{} }, &status("103"));
    try expect.failure(error.MessageError, interim.end(0));
}

test "responses: interim ones first, no body where there is none, and a tunnel after a CONNECT" {
    var in = try begun(.{ .response = .{} }, &status("103"));
    try expect.equal(.head, in.expects());
    _ = try in.next(&headers_frame);
    try expect.equal(200, (try in.response(&status("200"))).status);
    try testing.expectEqualStrings("ab", (try in.next("\x00\x02ab")).what.data);
    try in.end(0);

    var switched: Incoming = .init(.{ .response = .{} }, .{});
    _ = try switched.next(&headers_frame);
    try expect.failure(error.MessageError, switched.response(&status("101")));

    const sized = comptime (status("200") ++ [_]Field{.{ .name = "content-length", .value = "9" }});
    var to_head = try begun(.{ .response = .{ .head = true } }, &sized);
    try to_head.end(0);
    var no_content = try begun(.{ .response = .{} }, &status("204"));
    try expect.failure(error.MessageError, no_content.next("\x00\x01a"));

    var opened = try begun(.{ .response = .{ .connect = true } }, &sized);
    try expect.equal(.tunnel, opened.state);
    _ = try opened.next("\x00\x01a");
    try opened.end(0);
    var refused = try begun(.{ .response = .{ .connect = true } }, &status("407"));
    try expect.equal(.body, refused.state);
    try refused.end(0);
}

test "extended CONNECT is taken where it was offered, and is malformed where not" {
    const in = try begun(.{ .request = .{ .connect_protocol = true } }, &extended);
    try expect.equal(.tunnel, in.state);
    var never: Incoming = .init(.{ .request = .{} }, .{});
    _ = try never.next(&headers_frame);
    try expect.failure(error.MessageError, never.request(&extended));
}

test "malformed heads and trailers are refused" {
    var in: Incoming = .init(.{ .request = .{} }, .{});
    _ = try in.next(&headers_frame);
    try expect.failure(error.MessageError, in.request(&checksum));
    var trailing = try begun(.{ .request = .{} }, &get);
    _ = try trailing.next(&headers_frame);
    try expect.failure(error.MessageError, trailing.trailers(&status("200")));
}

test "a section waits until it is whole, and one past the limit is never waited for" {
    var in: Incoming = .init(.{ .request = .{} }, .{ .max_head = .literal("16B") });
    const step = try in.next("\x01\x10abc");
    try expect.equal(0, step.used);
    try testing.expect(step.what == .more);
    try testing.expect((try in.next("\x01\x11")).what == .section_too_large);
}

test "frames that carry nothing, one after another, are refused at last" {
    for ([_][]const u8{ "\x00\x00", "\x21\x00", "\x21\x01x" }) |empty| {
        var in = try begun(.{ .request = .{} }, &get);
        for (0..max_idle) |_| try expect.equal(empty.len, (try in.next(empty)).used);
        try expect.failure(error.ExcessiveLoad, in.next(empty));
    }
    var in = try begun(.{ .response = .{} }, &status("103"));
    for (1..max_idle) |_| {
        _ = try in.next(&headers_frame);
        _ = try in.response(&status("103"));
    }
    _ = try in.next(&headers_frame);
    try expect.failure(error.ExcessiveLoad, in.response(&status("103")));
}

test "frames that carry nothing are taken, however many, where body comes between them" {
    for ([_][]const Field{ &get, &connect }) |head| {
        var in = try begun(.{ .request = .{} }, head);
        for (0..10 * max_idle) |_| {
            try testing.expectEqualStrings("x", (try in.next("\x00\x01x")).what.data);
            try expect.equal(@as(usize, 2), (try in.next("\x00\x00")).used);
            try expect.equal(@as(usize, 2), (try in.next("\x21\x00")).used);
        }
    }
}

test "fuzz: a stream reads the same however its bytes are cut" {
    const shakedown = @import("shakedown");
    const inputs = @import("../../testing/inputs.zig");
    const seeds = [_][]const u8{ "\x01\x01\x00\x00\x03abc\x21\x02xy\x00\x02de\x01\x01\x00", "\x01\x02ab\x00\x40\x05hello", "\x01\x01\x00\x01\x01\x00\x00\x00" };
    try shakedown.check(testing.allocator, {}, struct {
        const Read = struct { result: Error!void, body: usize, sections: usize };

        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const s = case.source;
            var buf: [128]u8 = undefined;
            const bytes = inputs.draw(case, &buf, &seeds, 32);
            const kind: Kind = if (gen.boolean(s)) .{ .request = .{} } else .{ .response = .{} };
            const whole = run(kind, bytes, null);
            const cut = run(kind, bytes, s);
            try expect.equal(whole.result, cut.result);
            try expect.equal(whole.sections, cut.sections);
            // What came before a body that is too long depends on the cuts.
            if (whole.result) |_| try expect.equal(whole.body, cut.body) else |_| {}
        }

        /// Read `bytes` as a whole stream, a few more at a time where `s` is
        /// given.
        fn run(kind: Kind, bytes: []const u8, s: ?*shakedown.Source) Read {
            var in: Incoming = .init(kind, .{});
            var got: Read = .{ .result = {}, .body = 0, .sections = 0 };
            var at: usize = 0;
            var came: usize = if (s == null) bytes.len else 0;
            while (true) {
                const step = in.next(bytes[at..came]) catch |err| {
                    got.result = err;
                    return got;
                };
                at += step.used;
                switch (step.what) {
                    .more => {
                        if (came == bytes.len) break;
                        came = @min(bytes.len, came + gen.intRange(s.?, usize, 1, 5));
                    },
                    .data => |piece| got.body += piece.len,
                    .section_too_large => return got,
                    .section => {
                        got.sections += 1;
                        check(&in) catch |err| {
                            got.result = err;
                            return got;
                        };
                    },
                }
            }
            got.result = in.end(bytes.len - at);
            return got;
        }

        fn check(in: *Incoming) Error!void {
            switch (in.expects()) {
                .trailers => try in.trailers(&checksum),
                .head => switch (in.kind) {
                    .request => _ = try in.request(&get),
                    .response => _ = try in.response(&status("200")),
                },
            }
        }
        const gen = shakedown.gen;
    }.one, .{});
}
