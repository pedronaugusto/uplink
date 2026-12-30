//! A server's HTTP/2 connection (RFC 9113), from its preface to its end:
//! the reading task reads frames and hands each to the protocol state, a
//! sending task writes what every task encoded (`Session`), and every
//! request a stream carries is answered by the handler on a task of its
//! own, as the HTTP/1.1 connection's requests are, through the same
//! `Request` and `Response`. On an `Io` with no task to spare the streams
//! are answered one at a time, on the reading task, which writes as it
//! goes and reads the connection where a handler waits, and the server says
//! so by allowing one stream at once.

const std = @import("std");
const sync = @import("../../sync.zig");
const Io = std.Io;
const wire = @import("uplink.wire");
const h2 = wire.h2;
const hpack = wire.hpack;
const Field = wire.fields.Field;
const aegis = @import("aegis");
const span = @import("../../span.zig");
const Context = @import("../Context.zig");
const Socket = @import("../Socket.zig");
const Request = @import("../Request.zig");
const Response = @import("../Response.zig");
const Handler = @import("../Handler.zig");
const hosts = @import("../host.zig");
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
    var session = Session.init(context, socket, !concurrent) catch return sync.bump(&context.counters.dropped);
    defer session.deinit();
    defer tasks.cancel(io);
    if (concurrent) session.startSending(&tasks);
    if (context.options.http2_settings.ping != null) socket.pulse = &session.pulse;
    defer socket.pulse = null;
    if (start(&session, upgrade)) {
        // The upgraded request is answered as any stream's is.
        if (upgrade) |u| if (upgraded(&session, u.fields)) |st| dispatch(&session, handler, &tasks, st);
        readFrames(&session, handler, &tasks);
    }
    {
        var held = session.shared.acquireUncancelable(io);
        defer held.deinit(io);
        // The streams end, and the sending task once what is encoded (a
        // GOAWAY, say) has gone.
        session.hangUp(held.value());
        session.stir(held.value());
    }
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
    // The preface comes within the head timeout, as a first request does.
    socket.startHead(io);
    const preface = in.peek(h2.preface.len) catch {
        if (socket.failed() == .timed_out) socket.noteTimeout(.head);
        return false;
    };
    var held = session.shared.acquireUncancelable(io);
    defer held.deinit(io);
    const shared = held.value();
    // The settings were checked before the 101 went.
    if (upgrade) |u| shared.conn.upgradeServer(u.client_settings) catch return false;
    if (!shared.conn.checkPreface(preface)) {
        // The connection closes next; a GOAWAY the outbox cannot take for
        // want of memory closes it at once.
        shared.conn.goaway(Session.out(shared), .protocol_error) catch session.hangUp(shared);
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
    return session.startStream(shared, 1, fields, true) catch null;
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

/// Read the connection's frames until it ends, each request's stream
/// answered as it begins.
fn readFrames(session: *Session, handler: *Handler, tasks: *Io.Group) void {
    const context = session.context;
    const io = session.socket.io;
    while (true) {
        {
            var held = session.shared.acquireUncancelable(io);
            defer held.deinit(io);
            const shared = held.value();
            shared.serving = true;
            // Ended while a stream was answered here.
            if (shared.closed) return;
            if (context.isStopping()) {
                // The connection drains its streams and ends.
                session.leave(shared);
                if (shared.streams.items.len == 0) return;
            } else session.settle(shared);
        }
        const read = session.readFrame();
        if (read.began) |st| {
            // A request the connection ends under is not answered.
            if (read.ended) finish(session, st) else dispatch(session, handler, tasks, st);
        }
        if (read.ended) return;
    }
}

/// Answer `st` on a task of its own, or on this one when the connection has
/// no other. A stream that gets no task on a connection whose others have
/// theirs is refused, which its client may ask again: this task reads for
/// them all.
fn dispatch(session: *Session, handler: *Handler, tasks: *Io.Group, st: *Stream) void {
    const io = session.socket.io;
    if (session.alone) return answer(session, handler, st);
    tasks.concurrent(io, answer, .{ session, handler, st }) catch {
        st.reset(io, .refused_stream);
        finish(session, st);
    };
}

/// The answer to `st` ended with `err`: the stream is reset (RFC 9113 §8.1),
/// with CANCEL for a cancel and INTERNAL_ERROR for any other failure.
fn ended(st: *Stream, io: Io, err: anyerror) void {
    if (err != error.Canceled) return st.reset(io, .internal_error);
    st.reset(io, .cancel);
    canceled(st, io);
}

/// The handler of `st` ended with a cancel. It may have been another task's,
/// one the handler waited for, so nothing is asked of this one again. A
/// stream's own task ends here anyway; the reading task, where it answers the
/// streams itself, ends the connection, as HTTP/1.1's does: the cancel may
/// have been its own.
fn canceled(st: *Stream, io: Io) void {
    const session = st.session;
    if (!session.alone) return;
    session.socket.noteCanceled();
    var held = session.shared.acquireUncancelable(io);
    defer held.deinit(io);
    session.hangUp(held.value());
}

/// Answer the request on `st` with the handler, then forget the stream.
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
    const host = hosts.ofStream(head.authority, head.scheme, head.fields);
    var request: Request = .{
        .method = head.method,
        .target = target_text,
        .path = target.path,
        .query = target.query,
        .version = .h2,
        .protocol = head.protocol,
        .headers = .init(head.fields),
        .host = host orelse "",
        .remote = session.socket.peer.remote,
        .secure = session.socket.peer.secure,
        .tls = session.socket.peer.tls,
        .peer_certificate = session.socket.peer.certificate,
        .socket = session.socket,
        .body = .init(Io.Reader.ending, .none, &.{}),
        .stream = st,
        .expects_continue = std.ascii.eqlIgnoreCase(std.mem.trim(u8, requestExpect(head.fields), " \t"), "100-continue") and body_coming,
    };
    defer request.release(io);
    if (context.options.max_body) |max| st.allowance = max.raw();
    // A body declared longer than the server takes is refused before it is read.
    const too_large = if (context.options.max_body) |max| aegis.units.Bytes(u64).fromRaw(head.content_length orelse 0).compare(max) == .gt else false;
    // Also a body that has all come: it is coded as one still to come is.
    if (context.options.decompress and !st.bodiless and !too_large) request.readCodings(io) catch |err| return ended(st, io, err);
    var response: Response = .{
        .socket = session.socket,
        .head_only = head.method.eql(.head),
        .http1_0 = false,
        .accept_encoding = request.headers.getKnown(.@"accept-encoding"),
        .stream = st,
    };
    defer response.release(io);
    sync.bump(&context.counters.requests);
    if (host == null) return refuse(st, io, context, &response, .bad_request, "host");
    if (too_large) return refuse(st, io, context, &response, .payload_too_large, "body too large");
    // For the observer and the request's own time alone.
    const limit = context.options.timeouts.request;
    const arrived: Io.Timestamp = if (context.options.observer != null or limit != null) Io.Clock.awake.now(io) else .zero;
    st.answer_by = if (limit) |time| span.after(arrived, time) else null;
    const handled = handler.handle(io, &request, &response);
    // A handler that did not end its response has it ended now; one that
    // cannot be ended is the handler's failure, as its own error is.
    const answered: anyerror!void = if (handled) |_| response.end(io) else |err| err;
    // What is said for a handler that failed is no part of the time the
    // request had.
    const overdue = request.overdue(io);
    st.answer_by = null;
    answered catch |err| {
        // The end of a stream taken over is its own protocol's.
        const failed = if (handled) |_| response.state.current() != .hijacked else |_| true;
        if (failed) if (context.options.observer) |o| o.emit(.{ .failed = .{ .method = head.method.name, .path = target.path, .error_name = @errorName(err), .head_sent = response.headSent() } });
        if (response.keepsConnection()) {
            // The client has its answer whole, whatever failed after it.
            st.refuseRest(io);
            if (err == error.Canceled) canceled(st, io);
            return;
        }
        if (response.headSent()) return ended(st, io, err);
        // A canceled task answers nothing more: the stream is reset.
        if (err == error.Canceled) return ended(st, io, err);
        response.reset(io);
        response.status = request.bodyFault() orelse if (overdue) .service_unavailable else .internal_server_error;
        // A 500 that cannot be written ends the stream too: it does not stay open with no answer.
        response.send(io, "") catch |e| return ended(st, io, e);
        return st.refuseRest(io);
    };
    if (context.options.observer) |o| o.emit(.{ .answered = .{ .method = head.method.name, .path = target.path, .status = @backingInt(response.status), .took = span.since(io, arrived) } });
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
        session.retire(shared, st);
        session.settle(shared);
    }
}
