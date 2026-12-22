//! A server's HTTP/2 connection (RFC 9113), from its preface to its end:
//! the reading task reads frames and hands each to the protocol state, a
//! sending task writes what every task encoded (`Session`), and every
//! request a stream carries is answered by the handler on a task of its
//! own, as the HTTP/1.1 connection's requests are, through the same
//! `Request` and `Response`. On an `Io` with no task to spare the streams
//! are answered one at a time, on the reading task, which writes as it
//! goes, and the server says so by allowing one stream at once.

const std = @import("std");
const aegis = @import("aegis");
const sync = @import("../../sync.zig");
const place = @import("../../place.zig");
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;
const Field = wire.fields.Field;
const span = @import("../../span.zig");
const BufferPool = @import("../../transport/BufferPool.zig");
const Decoder = @import("../../coding/Decoder.zig");
const Context = @import("../Context.zig");
const Socket = @import("../Socket.zig");
const Request = @import("../Request.zig");
const Response = @import("../Response.zig");
const Handler = @import("../Handler.zig");
const Session = @import("Session.zig");
const Stream = Session.Stream;

/// Serve `socket` as HTTP/2 to its end. The client's preface is the next
/// thing on it.
pub fn serve(context: *Context, handler: *Handler, socket: *Socket) void {
    run(context, handler, socket, null);
}

/// What an HTTP/1.1 request that switched the connection brings: the
/// request, as HTTP/2 fields, and the client's settings from its
/// `HTTP2-Settings`.
const Upgrade = struct { fields: []const hpack.Field, client_settings: []const u8 };

/// Serve `socket` as HTTP/2 to its end after a 101 to an HTTP/1.1
/// request's `Upgrade: h2c` (RFC 7540 §3.2): the request, as `fields`, is
/// stream 1, already ended on the client's side, and `client_settings` the
/// settings its `HTTP2-Settings` carried. The client's preface is the next
/// thing on the socket.
pub fn serveUpgraded(context: *Context, handler: *Handler, socket: *Socket, fields: []const hpack.Field, client_settings: []const u8) void {
    run(context, handler, socket, .{ .fields = fields, .client_settings = client_settings });
}

fn run(context: *Context, handler: *Handler, socket: *Socket, upgrade: ?Upgrade) void {
    const io = socket.io;
    // A frame and its head must fit the read buffer.
    if (socket.input.interface.buffer.len < h2.head_len + 16384 and !socket.secure) {
        if (!grow(context, socket)) return;
    }
    // Before any stream's task: from here on the streams write while this
    // task reads.
    socket.multiplex();
    var tasks: Io.Group = .init;
    const concurrent = probeConcurrency(io);
    // A connection with no memory for its session closes, counted.
    var session = Session.init(context, socket, if (concurrent) 100 else 1) catch return sync.bump(&context.counters.dropped);
    defer session.deinit();
    defer tasks.cancel(io);
    if (concurrent) session.startSending(&tasks);
    if (start(&session, upgrade)) {
        // The upgraded request is answered as any stream's is.
        if (upgrade) |u| if (upgraded(&session, u.fields)) |st| {
            if (concurrent) tasks.concurrent(io, answer, .{ &session, handler, st }) catch answer(&session, handler, st) else answer(&session, handler, st);
        };
        readFrames(&session, handler, &tasks, concurrent);
    }
    {
        var held = session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().closed = true;
    }
    // The streams end, and the sending task once what is encoded (a
    // GOAWAY, say) has gone.
    session.changed.broadcast(io);
    // The streams' tasks end with the connection. A cancel that ends the
    // wait is the caller's: it stays asked for at its next cancelation point.
    tasks.await(io) catch io.recancel();
}

/// Take the client's preface and send the server's, after taking an
/// upgrade's settings as the client's: false when the connection goes no
/// further.
fn start(session: *Session, upgrade: ?Upgrade) bool {
    const socket = session.socket;
    const io = socket.io;
    const in = socket.reader();
    const preface = in.peek(h2.preface.len) catch return false;
    var held = session.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    // The settings were checked before the 101 went.
    if (upgrade) |u| shared.conn.upgradeServer(u.client_settings) catch return false;
    if (!shared.conn.checkPreface(preface)) {
        // The connection closes next; a GOAWAY the outbox cannot take for
        // want of memory closes it at once.
        shared.conn.goaway(Session.out(shared), .protocol_error) catch {
            shared.closed = true;
        };
        session.post(shared);
        return false;
    }
    in.toss(h2.preface.len);
    shared.conn.start(Session.out(shared)) catch return false;
    session.post(shared);
    return true;
}

/// The upgraded request's stream 1, made as a stream whose HEADERS came;
/// null when it is refused.
fn upgraded(session: *Session, fields: []const hpack.Field) ?*Stream {
    var held = session.shared.acquireUncancelable(session.socket.io);
    defer held.deinit(session.socket.io);
    const shared = held.value();
    defer session.post(shared);
    return startStream(session, shared, 1, fields, true) catch null;
}

/// Whether this `Io` can run a stream's handler beside the reading task.
fn probeConcurrency(io: Io) bool {
    var f = io.concurrent(struct {
        fn nothing() void {}
    }.nothing, .{}) catch return false;
    f.await(io);
    return true;
}

/// A plain connection reads into a buffer that holds a whole frame.
fn grow(context: *Context, socket: *Socket) bool {
    const r = &socket.input.interface;
    const larger = context.buffers.acquire(socket.io, .record) catch return false;
    const buffered = r.buffered();
    @memcpy(larger[0..buffered.len], buffered);
    const len = buffered.len;
    context.buffers.release(socket.io, socket.input.reclaim());
    socket.input.give(larger);
    r.end = len;
    return true;
}

fn readFrames(session: *Session, handler: *Handler, tasks: *Io.Group, concurrent: bool) void {
    const socket = session.socket;
    const context = session.context;
    const io = socket.io;
    const in = socket.reader();
    while (true) {
        // Between streams the wait is the idle timeout's; while any is
        // open, a read waits as long as the streams take.
        const busy = blk: {
            var held = session.shared.acquireUncancelable(io);
            defer held.deinit(io);
            break :blk held.value().streams.items.len != 0;
        };
        if (busy) socket.startH2() else socket.startIdle(io);
        if (context.isStopping()) {
            var held = session.shared.acquireUncancelable(io);
            defer held.deinit(io);
            const shared = held.value();
            if (shared.conn.goaway_sent == null) {
                // The connection drains its streams and ends; a GOAWAY the
                // outbox cannot take for want of memory ends it at once.
                shared.conn.goaway(Session.out(shared), .no_error) catch {
                    shared.closed = true;
                };
                session.post(shared);
            }
            if (shared.streams.items.len == 0) return;
        }
        // A connection that ends or fails between frames ends the session;
        // a read that failed marks the socket broken, unless it said why.
        const head_bytes = in.peek(h2.head_len) catch |err| switch (err) {
            error.EndOfStream => return,
            error.ReadFailed => return socket.noteBroken(),
        };
        const head = h2.Head.parse(head_bytes[0..h2.head_len]);
        socket.startH2();
        // A frame past the read buffer is past any size this end allows;
        // the protocol state answers it from its head.
        const whole = h2.head_len + @as(usize, head.len);
        // A connection that ends or fails within a frame ends the session,
        // the socket marked broken unless it said why.
        const payload: []const u8 = if (whole <= in.buffer.len) (in.peek(whole) catch return socket.noteBroken())[h2.head_len..] else &.{};
        var spawn: ?*Stream = null;
        const handled = blk: {
            var held = session.shared.acquireUncancelable(io);
            defer held.deinit(io);
            const shared = held.value();
            const event = shared.conn.receive(Session.out(shared), head, payload) catch {
                shared.closed = true;
                session.post(shared);
                break :blk false;
            };
            if (event) |e| spawn = handle(session, shared, e) catch {
                shared.closed = true;
                session.post(shared);
                break :blk false;
            };
            // A client that does not read what it asks for gets no more:
            // nothing the server could still say would reach it.
            if (shared.outbox.over()) {
                shared.closed = true;
                socket.cut();
                break :blk false;
            }
            session.post(shared);
            break :blk !shared.closed;
        };
        const consumed = handled and if (whole <= in.buffer.len) consumed: {
            in.toss(whole);
            break :consumed true;
        } else if (in.discardAll(whole)) |_| true else |_| false;
        session.changed.broadcast(io);
        if (spawn) |st| {
            // A request the connection ends under is not answered.
            if (!consumed) {
                finish(session, st);
            } else if (concurrent) {
                tasks.concurrent(io, answer, .{ session, handler, st }) catch answer(session, handler, st);
            } else answer(session, handler, st);
        }
        if (!consumed) return;
    }
}

/// What the reading task does with an event, under the lock; a new
/// request's stream to answer.
fn handle(session: *Session, shared: *Session.Shared, event: h2.Connection.Event) error{OutOfMemory}!?*Stream {
    const gpa = session.context.gpa;
    switch (event) {
        .headers => |hd| {
            if (Session.find(shared, hd.stream)) |st| {
                // Trailers: kept for the request, which ends with them.
                st.trailer_buffer = session.context.buffers.acquire(session.socket.io, BufferPool.Class.fitting(h2.message.copySize(hd.fields)) orelse .large) catch return null;
                const kept = place.fields(st.trailer_buffer, hd.fields);
                if (kept == null or !h2.message.checkTrailers(kept.?)) {
                    // A malformed trailer section is the stream's error (RFC 9113 §8.1.1):
                    // the reset is the answer, and one the outbox cannot take ends the connection.
                    shared.conn.reset(Session.out(shared), st.id, .protocol_error) catch {
                        shared.closed = true;
                    };
                    st.reset_code = .protocol_error;
                    return null;
                }
                st.trailers = kept;
                st.recv_end = true;
                return null;
            }
            const st = try startStream(session, shared, hd.stream, hd.fields, hd.end_stream);
            return st;
        },
        .data => |d| {
            const st = Session.find(shared, d.stream) orelse {
                // A stream already answered: its data is given back.
                shared.conn.giveBack(Session.out(shared), d.stream, d.bytes.len) catch {
                    shared.closed = true;
                };
                return null;
            };
            try st.deliver(gpa, d.bytes, d.end_stream);
        },
        .reset => |rs| if (Session.find(shared, rs.stream)) |st| {
            st.reset_code = rs.code;
        },
        .reset_sent => |rs| if (Session.find(shared, rs.stream)) |st| {
            st.reset_code = rs.code;
        },
        .goaway => {},
        .window, .settings, .settings_ack, .ping_ack => {},
    }
    return null;
}

/// A new request's stream: its fields kept, its state made.
fn startStream(session: *Session, shared: *Session.Shared, id: u31, fields: []const hpack.Field, end_stream: bool) error{OutOfMemory}!?*Stream {
    const gpa = session.context.gpa;
    const pool = &session.context.buffers;
    const io = session.socket.io;
    // A stream past those answered at once is refused, and so is a head too
    // large to keep; the connection goes on.
    const class = (if (session.hasRoom(shared)) BufferPool.Class.fitting(h2.message.copySize(fields) + 1024) else null) orelse {
        // A refusal the outbox cannot take ends the connection.
        shared.conn.reset(Session.out(shared), id, .refused_stream) catch {
            shared.closed = true;
        };
        return null;
    };
    const buffer = try pool.acquire(io, class);
    errdefer pool.release(io, buffer);
    const kept = place.fields(buffer, fields) orelse aegis.assert.never("the class fits the fields");
    // A malformed request is a stream error at once (RFC 9113 §8.1.1), one
    // that declares data and ends without any among them; a declared length
    // is checked against the data as it comes.
    const checked = h2.message.checkRequest(kept);
    const head = if (checked != null and !(end_stream and (checked.?.content_length orelse 0) != 0)) checked.? else {
        pool.release(io, buffer);
        // The reset is the answer; one the outbox cannot take ends the connection.
        shared.conn.reset(Session.out(shared), id, .protocol_error) catch {
            shared.closed = true;
        };
        return null;
    };
    if (shared.conn.stream(id)) |s| s.content_length = head.content_length;
    const st = try gpa.create(Stream);
    errdefer gpa.destroy(st);
    st.* = .{ .session = session, .id = id, .head_buffer = buffer, .fields = kept, .recv_end = end_stream, .content_length = head.content_length, .interface = undefined };
    st.initReader();
    try shared.streams.append(gpa, st);
    return st;
}

/// Answer the request on `st` with the handler, then forget the stream.
/// A stream whose answer cannot be written is reset (RFC 9113 §8.1): CANCEL for a cancel, which stays asked for at
/// the task's next cancelation point, and INTERNAL_ERROR for any other failure.
fn ended(st: *Stream, io: Io, err: anyerror) void {
    if (err == error.Canceled) {
        st.reset(io, .cancel);
        io.recancel();
    } else st.reset(io, .internal_error);
}

fn answer(session: *Session, handler: *Handler, st: *Stream) void {
    const context = session.context;
    const io = session.socket.io;
    defer finish(session, st);
    const head = h2.message.checkRequest(st.fields).?; // `startStream` refused a malformed head
    const target_text = if (head.method.eql(.connect) and head.protocol == null) head.authority.? else head.path;
    const parsed = if (head.protocol != null) Request.Target.parseExtended(target_text) else Request.Target.parse(head.method, target_text);
    const target = parsed catch return st.reset(io, .protocol_error);
    // Whether the request's data is still to come, as the reading task left
    // it by now; the stream's state is read under the session's lock.
    const body_coming = !st.dataEnded();
    var request: Request = .{
        .method = head.method,
        .target = target_text,
        .path = target.path,
        .query = target.query,
        .version = .h2,
        .protocol = head.protocol,
        .headers = .init(head.fields),
        .host = head.authority orelse "",
        .remote = session.socket.remote(),
        .secure = session.socket.secure,
        .peer_certificate = session.socket.peerCertificate(),
        .socket = session.socket,
        .body = .init(Io.Reader.ending, .none, &.{}),
        .stream = st,
        .expects_continue = std.ascii.eqlIgnoreCase(std.mem.trim(u8, requestExpect(head.fields), " \t"), "100-continue") and body_coming,
    };
    defer request.release(io);
    if (context.options.max_body) |max| st.allowance = max.raw();
    // A body declared longer than the server takes is refused before it is read,
    // and so is one coded in a way the server cannot read (RFC 9110, section
    // 8.4.1), never handed on as if it were decoded.
    const too_large = if (context.options.max_body) |max| (head.content_length orelse 0) > max.raw() else false;
    const unreadable: ?wire.coding.Codings.Error = if (context.options.decompress and body_coming and !too_large) codings: {
        const headers: wire.fields.Headers = .init(head.fields);
        const codings = wire.coding.Codings.of(&headers) catch |err| break :codings err;
        if (codings.len != 0 and Decoder.decodes(codings.slice()))
            request.decoder = Decoder.init(io, context.gpa, &context.buffers, &context.windows, codings.slice()) catch |err| return ended(st, io, err);
        break :codings null;
    } else null;
    defer if (request.decoder) |*d| d.deinit(io, context.gpa, &context.buffers, &context.windows);
    var response: Response = .init(session.socket, head.method.eql(.head), false, request.headers.getKnown(.@"accept-encoding"));
    response.stream = st;
    defer response.release(io);
    sync.bump(&context.counters.requests);
    if (too_large) return refuse(st, io, context, &response, .payload_too_large, "body too large");
    if (unreadable) |err| return refuse(st, io, context, &response, .unsupported_media_type, codingRefusal(err));
    const arrived = Io.Clock.awake.now(io);
    handler.handle(io, &request, &response) catch |err| {
        if (context.options.observer) |o| o.emit(.{ .failed = .{ .method = head.method.name, .path = target.path, .error_name = @errorName(err), .head_sent = response.headSent() } });
        if (response.headSent()) return ended(st, io, err);
        // A canceled task answers nothing more: the stream is reset.
        if (err == error.Canceled) return ended(st, io, err);
        response.reset(io);
        response.status = request.bodyFault() orelse .internal_server_error;
        // A 500 that cannot be written ends the stream too: it does not stay open with no answer.
        response.send(io, "") catch |e| return ended(st, io, e);
        return st.refuseRest(io);
    };
    response.end(io) catch |err| return ended(st, io, err);
    if (context.options.observer) |o| o.emit(.{ .answered = .{ .method = head.method.name, .path = target.path, .status = @backingInt(response.status), .took = span.of(arrived.durationTo(Io.Clock.awake.now(io))) } });
    // A request body the handler left: the client is told to stop sending.
    st.refuseRest(io);
}

/// Answer a request the server refuses before any handler sees it with
/// `status`, and tell its client to stop sending the body.
fn refuse(st: *Stream, io: Io, context: *Context, response: *Response, status: std.http.Status, reason: []const u8) void {
    if (context.options.observer) |o| o.emit(.{ .refused = .{ .status = @backingInt(status), .reason = reason } });
    response.status = status;
    response.end(io) catch |err| return ended(st, io, err);
    st.refuseRest(io);
}

fn requestExpect(fields: []const Field) []const u8 {
    for (fields) |f| if (std.mem.eql(u8, f.name, "expect")) return f.value;
    return "";
}

/// Forget `st`: off the session's list, its slot freed once it is closed
/// both ways, its buffers back.
fn finish(session: *Session, st: *Stream) void {
    const io = session.socket.io;
    const pool = &session.context.buffers;
    {
        var held = session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        const shared = held.value();
        for (shared.streams.items, 0..) |s, i| if (s == st) {
            _ = shared.streams.swapRemove(i);
            break;
        };
        if (shared.conn.stream(st.id)) |s| {
            if (s.state == .closed) shared.conn.release(st.id) else if (st.recv_end or st.reset_code != null) shared.conn.release(st.id);
        }
        // Data the handler left unread: no one will take it, and the
        // connection's window is the other streams' too.
        if (st.recv_len != 0 and !shared.closed) {
            shared.conn.giveBack(Session.out(shared), null, st.recv_len) catch {
                shared.closed = true;
            };
            session.post(shared);
        }
    }
    pool.release(io, st.head_buffer);
    if (st.trailer_buffer.len != 0) pool.release(io, st.trailer_buffer);
    if (st.recv.len != 0) session.context.gpa.free(st.recv);
    session.context.gpa.destroy(st);
    session.changed.broadcast(io);
}

/// Why a request's codings were refused, for the observer.
fn codingRefusal(err: wire.coding.Codings.Error) []const u8 {
    return switch (err) {
        error.UnknownCoding => "unknown content coding",
        error.TooManyCodings => "too many codings",
    };
}
