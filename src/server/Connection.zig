//! One connection a server serves, from its first request to its end: the
//! requests read in order, pipelined ones included, each checked as a
//! server must, answered by the handler, and the connection kept for the
//! next or closed.

const std = @import("std");
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const Io = std.Io;
const Endpoint = @import("../net/stream.zig").Endpoint;
const wire = @import("uplink.wire");
const h1 = wire.h1;
const hpack = wire.hpack;
const span = @import("../span.zig");
const BufferPool = @import("../transport/BufferPool.zig");
const Head = @import("../transport/Head.zig");
const Context = @import("Context.zig");
const Peer = @import("Peer.zig");
const Socket = @import("Socket.zig");
const Tasks = @import("Tasks.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Handler = @import("Handler.zig");
const hosts = @import("host.zig");
const h2_serve = @import("h2.zig");

const Connection = @This();

socket: Socket,
handler: *Handler,

/// Serve `endpoint` to its end on the caller's task, then close it. `task` is that task,
/// where it is the connection's own.
pub fn serve(context: *Context, handler: *Handler, io: Io, endpoint: Endpoint, task: ?Tasks.Handle) void {
    var c: Connection = .{ .socket = .init(context, io, endpoint), .handler = handler };
    if (context.options.cancel_gone) c.socket.turn.task = task;
    context.enter(io, &c.socket.entry);
    defer context.leave(io, &c.socket.entry);
    defer c.socket.close();
    // Idle until its first request begins, so that `shutdown` ends one that
    // has said nothing yet at once.
    if (!context.setIdle(io, &c.socket.entry, true)) return;
    const in_class: BufferPool.Class = if (context.options.tls != null) .record else .small;
    // A connection no buffer is left for closes, counted.
    c.socket.input.give(context.buffers.acquire(io, in_class) catch return sync.bump(&context.counters.dropped));
    if (context.options.proxy_protocol) |from| if (!c.socket.takeProxyHeader(from)) return;
    // A failed handshake ends its connection; the observer and the socket were told why.
    if (context.options.tls) |options| if (!c.socket.handshake(options)) return;
    if (!c.awaitFirst()) return;
    if (std.mem.eql(u8, c.socket.alpn(), "h2")) return h2_serve.serve(context, handler, &c.socket);
    if (!c.socket.secure) switch (context.options.h2c) {
        .off => {},
        .only => return h2_serve.serve(context, handler, &c.socket),
        .alongside_http1 => if (c.priorKnowledge()) return h2_serve.serve(context, handler, &c.socket),
    };
    while (c.serveOne()) if (!c.awaitRequest()) return;
}

/// Answer `bytes`, one request in HTTP/1.1 that came from `peer`, to `sink`, as
/// a connection that has just been accepted would, and no more. False when only
/// the connection's end would tell that the answer was cut short.
pub fn answerOnce(context: *Context, handler: *Handler, io: Io, sink: *Io.Writer, peer: Peer, bytes: []u8) bool {
    var c: Connection = .{ .socket = .initOffline(context, io, sink, peer, bytes), .handler = handler };
    defer c.socket.closeOffline();
    c.socket.startHead(io);
    // Whether it may carry another request is nothing to a connection that ends here.
    _ = c.serveOne();
    return !c.socket.reset_on_close;
}

/// Whether the connection starts with HTTP/2's preface: the client knows
/// the server speaks it. Within the head timeout `awaitFirst` started.
fn priorKnowledge(c: *Connection) bool {
    const r = c.socket.reader();
    const want = wire.h2.preface;
    while (r.bufferedLen() < want.len) {
        const have = r.buffered();
        if (!std.mem.startsWith(u8, want, have)) return false;
        r.fillMore() catch return false;
    }
    return std.mem.startsWith(u8, r.buffered(), want);
}

/// Wait for the connection's first byte, within the head timeout, which
/// starts here for the whole of the first head. The connection is idle until
/// then. False when it ends: the client closed it, the time ran out, or the
/// server is stopping.
fn awaitFirst(c: *Connection) bool {
    const io = c.socket.io;
    c.socket.startHead(io);
    const r = c.socket.reader();
    const came = if (r.bufferedLen() != 0) {} else r.fillMore();
    const stopping = !c.socket.context.setIdle(io, &c.socket.entry, false);
    came catch |err| {
        if (err == error.ReadFailed and c.socket.failed() == .timed_out) c.socket.noteTimeout(.head);
        return false;
    };
    return !stopping;
}

/// Wait for the next request's first byte, or take one already buffered
/// (pipelined). False when the connection ends: the client closed it, the
/// idle wait ran out, or the server is stopping.
fn awaitRequest(c: *Connection) bool {
    const s = c.socket.context;
    const io = c.socket.io;
    const r = c.socket.reader();
    if (r.bufferedLen() != 0) {
        if (s.isStopping()) return false;
        c.socket.startHead(io);
        return true;
    }
    c.socket.park();
    if (!s.setIdle(io, &c.socket.entry, true)) return false;
    c.socket.startIdle(io);
    // An idle connection past its time is closed cleanly where the `Io`
    // can wait without a deadline that aborts the socket: a FIN, not a
    // reset that could take the last response's bytes with it.
    if (s.options.timeouts.idle) |idle| switch (c.socket.awaitReadable(io, span.within(idle)) catch |err| switch (err) {
        // The task serving the connection was canceled: it ends here.
        error.Canceled => {
            _ = s.setIdle(io, &c.socket.entry, false);
            c.socket.noteCanceled();
            return false;
        },
    }) {
        .ready, .unbounded => {},
        .timed_out => {
            _ = s.setIdle(io, &c.socket.entry, false);
            c.socket.noteTimeout(.idle);
            return false;
        },
    };
    // What the wait read is the request's start; else the read waits for it.
    const more = if (r.bufferedLen() != 0) {} else r.fillMore();
    const stopping = !s.setIdle(io, &c.socket.entry, false);
    more catch |err| {
        if (err == error.ReadFailed and c.socket.failed() == .timed_out) c.socket.noteTimeout(.idle);
        return false;
    };
    if (stopping) return false;
    c.socket.startHead(io);
    return true;
}

/// Read one request and answer it. False when the connection is not to
/// carry another.
fn serveOne(c: *Connection) bool {
    const s = c.socket.context;
    const io = c.socket.io;
    const options = &s.options;
    var progress = false;
    var head = Head.gather(io, &s.buffers, c.socket.reader(), options.limits, &progress) catch |err| return switch (err) {
        error.HeadTooLarge => c.refuse(.request_header_fields_too_large, "head too large"),
        error.StartLineTooLong => c.refuse(.uri_too_long, "target too long"),
        error.NoStartLine => c.refuse(.bad_request, "no request line"),
        error.EndOfStream => false,
        error.ReadFailed => {
            if (c.socket.failed() == .timed_out) c.socket.noteTimeout(.head);
            return false;
        },
        error.OutOfMemory => c.refuse(.service_unavailable, "out of memory"),
    };
    defer head.release(io, &s.buffers);
    // For the observer and the request's own time alone.
    const arrived: Io.Timestamp = if (options.observer != null or options.timeouts.request != null) Io.Clock.awake.now(io) else .zero;
    c.socket.answer_by = if (options.timeouts.request) |time| span.after(arrived, time) else null;
    c.socket.startAnswer();
    if (c.socket.output.pooled.len == 0) c.socket.output.give(s.buffers.acquire(io, .record) catch return false);

    const maybe = h1.parseRequest(head.bytes(), head.fields(), options.limits) catch |err| return switch (err) {
        error.UnsupportedVersion => c.refuse(.http_version_not_supported, "version"),
        error.TooManyFields => c.refuse(.request_header_fields_too_large, "too many fields"),
        error.HeadTooLarge => c.refuse(.request_header_fields_too_large, "head too large"),
        else => c.refuse(.bad_request, @errorName(err)),
    };
    const parsed = maybe orelse return c.refuse(.bad_request, "no head");
    const rh = &parsed.head;
    if (rh.version != .http1_0 and rh.version != .http1_1) return c.refuse(.http_version_not_supported, "version");
    const target = Request.Target.parse(rh.method, rh.target) catch return c.refuse(.bad_request, "target");
    // RFC 9112 §3.2: an HTTP/1.1 request has exactly one Host.
    const host_field = rh.headers.getKnown(.host);
    if (rh.version == .http1_1 and (host_field == null or countFields(&rh.headers, "host") != 1)) return c.refuse(.bad_request, "host");
    if (host_field) |h| if (!hosts.valid(h)) return c.refuse(.bad_request, "host");
    // A target's own host, an absolute one's or a CONNECT's, stands in the
    // field's place.
    if (target.authority) |a| if (!hosts.valid(a)) return c.refuse(.bad_request, "host");
    const framing = h1.requestFraming(rh) catch return c.refuse(.bad_request, "framing");
    var expects_continue = false;
    if (rh.headers.getKnown(.expect)) |e| {
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, e, " \t"), "100-continue")) return c.refuse(.expectation_failed, "expectation");
        expects_continue = rh.version == .http1_1 and framing != .none;
    }
    if (options.max_body) |max| switch (framing) {
        .length => |n| if (aegis.units.Bytes(u64).fromRaw(n).compare(max) == .gt) return c.refuse(.payload_too_large, "body too large"),
        else => {},
    };
    // A request with no body that asks to switch to HTTP/2 over plain TCP
    // has it, as Apache's and nghttpx's do; one with a body is answered in
    // HTTP/1.1, and so is a CONNECT, which asks for a tunnel.
    if (!c.socket.secure and options.h2c == .alongside_http1 and rh.version == .http1_1 and framing == .none and !rh.method.eql(.connect)) {
        var settings_buf: [max_upgrade_settings]u8 = undefined;
        // unreachable: an HTTP/1.1 request without a Host was refused above
        if (upgradeSettings(&rh.headers, &settings_buf)) |settings| return c.switchToH2(rh.method.name, target, target.authority orelse host_field orelse unreachable, &rh.headers, settings);
    }
    var request: Request = .{
        .method = rh.method,
        .target = rh.target,
        .path = target.path,
        .query = target.query,
        .version = rh.version,
        .headers = rh.headers,
        .host = target.authority orelse host_field orelse "",
        .remote = c.socket.peer.remote,
        .secure = c.socket.peer.secure,
        .tls = c.socket.peer.tls,
        .peer_certificate = c.socket.peer.certificate,
        // Whatever its value (RFC 8470 §5.1).
        .early = if (rh.headers.getKnown(.@"early-data") != null) .passed_on else .no,
        .carrier = .{ .socket = &c.socket },
        .body = .initStrict(c.socket.reader(), framing, head.bodyBuffer()),
        .expects_continue = expects_continue,
    };
    defer request.release(io);
    request.body.trailer_pool = &s.buffers;
    request.body.trailer_io = io;
    if (options.max_body) |max| request.body.cap(max.raw());
    defer if (request.body.trailer.len != 0) s.buffers.release(io, request.body.trailer);
    if (options.decompress and framing != .none) request.readCodings(io) catch return c.refuse(.service_unavailable, "out of memory");

    var response: Response = .{
        .carrier = .{ .socket = &c.socket },
        .request = &request,
        .head_only = rh.method.eql(.head),
        .http1_0 = rh.version == .http1_0,
        .accept_encoding = rh.headers.getKnown(.@"accept-encoding"),
    };
    defer response.release(io);
    defer if (response.cutShort()) c.socket.resetOnClose();
    const keep_alive = h1.keepAlive(rh.version, &rh.headers);
    if (!keep_alive) response.closeAfter();
    sync.bump(&s.counters.requests);

    const handled, const client = c.handle(&request, &response);
    // A handler that did not end its response has it ended now; one that
    // cannot be ended is the handler's failure, as its own error is.
    const answered: anyerror!void = if (handled) |_| ended: {
        if (c.socket.hijacked) return false;
        break :ended response.end(io);
    } else |err| err;
    // What is said for a handler that failed, and what is read after it, is
    // no part of the time the request had.
    const overdue = request.overdue(io);
    c.socket.answer_by = null;
    answered catch |err| {
        if (options.observer) |o| o.emit(.{ .failed = .{ .method = rh.method.name, .path = target.path, .error_name = @errorName(err), .head_sent = response.headSent() } });
        c.handlerFailed(&request, &response, err, overdue);
        return false;
    };
    if (options.observer) |o| o.emit(.{ .answered = .{ .method = rh.method.name, .path = target.path, .status = @backingInt(response.status), .took = span.since(io, arrived) } });
    if (client == .gone or !response.keepsConnection() or c.socket.failed() != .none or c.socket.timed.fired()) return false;
    return c.finishBody(&request);
}

/// Have the handler answer, its client asked after meanwhile: how it ended, and whether the
/// client had left. Where it had, the task may still be canceled, and takes no other request.
fn handle(c: *Connection, request: *Request, response: *Response) struct { anyerror!void, enum { there, gone } } {
    const io = c.socket.io;
    request.body.whole = &c.socket.turn.whole;
    c.socket.beginTurn(request.body.state.current() == .done);
    const handled = c.handler.handleInTurn(io, request, response);
    const is_gone = c.socket.letGo(io) == .gone;
    // The `Io` the handler answered with may have been its own, gone with it.
    c.socket.goOneWay();
    c.socket.adopt(io);
    return .{ handled, if (is_gone) .gone else .there };
}

/// The handler failed with `err`: a 500 when nothing of its answer went out,
/// or what the body's own fault asks for, or a 503 when the request's time
/// had run out. The connection closes next.
fn handlerFailed(c: *Connection, request: *Request, response: *Response, err: anyerror, overdue: bool) void {
    // A canceled task answers nothing more.
    if (err == error.Canceled) {
        c.socket.noteCanceled();
        return;
    }
    if (response.headSent()) {
        // What went out stays out, cut where the handler stopped: the
        // client sees a truncation, never a short success.
        // A flush that fails marks the connection broken.
        c.socket.flush() catch c.socket.noteBroken();
        return;
    }
    response.reset(c.socket.io);
    response.status = request.bodyFault() orelse if (overdue) .service_unavailable else .internal_server_error;
    response.closeAfter();
    // The connection closes either way; a 500 that cannot be written
    // marks it broken.
    response.send(c.socket.io, "") catch c.socket.noteBroken();
}

/// The request's body, read to its end so the connection can carry the
/// next: what is left of it, when it ends within the server's `drain`. A
/// client still waiting for `100 Continue` will not send it at all, so its
/// connection is closed instead.
fn finishBody(c: *Connection, request: *Request) bool {
    if (!request.body.complete() and request.expects_continue and !request.continued) return false;
    return request.finishBody() catch |err| switch (err) {
        // It stays asked for at the task's next cancelation point; the
        // connection is not kept.
        error.Canceled => {
            c.socket.io.recancel();
            return false;
        },
    };
}

/// The most bytes of settings an upgrade's `HTTP2-Settings` may carry:
/// every setting there is, twice over.
const max_upgrade_settings = 16 * 6;

/// The settings an HTTP/1.1 request that asks to switch to HTTP/2 carries
/// (RFC 7540 §3.2): `Upgrade` names `h2c`, `Connection` names `Upgrade` and
/// `HTTP2-Settings`, and one `HTTP2-Settings` holds, base64url-encoded, a
/// SETTINGS payload this end takes. Null for any other request, which is
/// answered in HTTP/1.1.
fn upgradeSettings(headers: *const wire.fields.Headers, buf: *[max_upgrade_settings]u8) ?[]const u8 {
    if (!headers.hasToken("upgrade", "h2c")) return null;
    if (!headers.hasToken("connection", "upgrade") or !headers.hasToken("connection", "http2-settings")) return null;
    if (countFields(headers, "http2-settings") != 1) return null;
    // unreachable: counted once just above
    const text = std.mem.trimEnd(u8, std.mem.trim(u8, headers.get("http2-settings") orelse unreachable, " \t"), "=");
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const n = decoder.calcSizeForSlice(text) catch return null;
    if (n > buf.len) return null;
    decoder.decode(buf[0..n], text) catch return null;
    var probe: wire.h2.Settings = .{};
    probe.apply(buf[0..n], false) catch return null;
    return buf[0..n];
}

/// Answer a request's upgrade with a 101, then serve the connection in
/// HTTP/2 to its end, the request on stream 1 as HTTP/2 fields: the
/// pseudo-fields, `host` and the path and query of `target` among them,
/// then its own less a connection's (RFC 9113 §8.2.2), named in lower case.
/// Always false: nothing more goes in HTTP/1.1.
fn switchToH2(c: *Connection, method: []const u8, target: Request.Target, host: []const u8, headers: *const wire.fields.Headers, client_settings: []const u8) bool {
    const s = c.socket.context;
    // An absolute target's path and query may not stand side by side in it.
    const path = std.mem.concat(s.gpa, u8, &.{
        if (target.path.len == 0) "*" else target.path,
        if (target.query != null) "?" else "",
        target.query orelse "",
    }) catch return c.refuse(.service_unavailable, "out of memory");
    defer s.gpa.free(path);
    var names_len: usize = 0;
    var it = headers.iterator();
    while (it.next()) |f| names_len += f.name.len;
    const list = s.gpa.alloc(hpack.Field, 4 + headers.count()) catch return c.refuse(.service_unavailable, "out of memory");
    defer s.gpa.free(list);
    const names = s.gpa.alloc(u8, names_len) catch return c.refuse(.service_unavailable, "out of memory");
    defer s.gpa.free(names);
    list[0..4].* = .{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":authority", .value = host },
        .{ .name = ":path", .value = path },
    };
    var n: usize = 4;
    var at: usize = 0;
    it = headers.iterator();
    while (it.next()) |f| {
        if (connectionSpecific(f.name)) continue;
        const name = std.ascii.lowerString(names[at..][0..f.name.len], f.name);
        at += f.name.len;
        list[n] = .{ .name = name, .value = f.value };
        n += 1;
    }
    const w = c.socket.writer();
    w.writeAll("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n") catch return false;
    c.socket.flush() catch return false;
    // The request's own time is its stream's now, not the connection's.
    c.socket.answer_by = null;
    h2_serve.serveUpgraded(s, c.handler, &c.socket, list[0..n], client_settings);
    return false;
}

/// A field of the connection, not the request, which HTTP/2 does not carry:
/// `Host` goes as `:authority`.
fn connectionSpecific(name: []const u8) bool {
    inline for (.{ "connection", "upgrade", "http2-settings", "host", "keep-alive", "proxy-connection", "transfer-encoding", "te" }) |n| {
        if (std.ascii.eqlIgnoreCase(name, n)) return true;
    }
    return false;
}

/// How many fields named `name` the head has.
fn countFields(headers: *const wire.fields.Headers, name: []const u8) usize {
    var n: usize = 0;
    var it = headers.iterator();
    while (it.next()) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, name)) n += 1;
    }
    return n;
}

/// Answer a request the server refuses before any handler sees it, and
/// end the connection: its head was not trusted, so nothing after it is.
fn refuse(c: *Connection, status: std.http.Status, reason: []const u8) bool {
    const s = c.socket.context;
    if (s.options.observer) |o| o.emit(.{ .refused = .{ .status = @backingInt(status), .reason = reason } });
    if (c.socket.output.pooled.len == 0) c.socket.output.give(s.buffers.acquire(c.socket.io, .small) catch return false);
    c.socket.startAnswer();
    const w = c.socket.writer();
    h1.writeStatusLine(w, status) catch return false;
    c.socket.writeDate() catch return false;
    w.writeAll("Content-Length: 0\r\nConnection: close\r\n\r\n") catch return false;
    // The connection closes next; a flush that fails marks it broken.
    c.socket.flush() catch c.socket.noteBroken();
    return false;
}
