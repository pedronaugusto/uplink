//! A request that came on a stream of a connection that carries several,
//! answered by the handler through the same `Request` and `Response` as
//! HTTP/1.1's: whatever version the stream is of.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const sync = @import("../sync.zig");
const span = @import("../span.zig");
const wire = @import("uplink.wire");
const message = wire.message;
const Field = wire.fields.Field;
const Peer = @import("Peer.zig");
const Stream = @import("Stream.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Handler = @import("Handler.zig");
const hosts = @import("host.zig");

/// Answer the request on `st`, which `peer` sent in `version`, with `handler`:
/// its head was checked as it came. The stream is the caller's still, to end.
pub fn answer(handler: *Handler, st: *Stream, peer: *const Peer, version: wire.Version) void {
    const context = st.context;
    const io = st.io;
    const head = message.checkRequest(st.fields).?; // a stream is made of a head that passed
    const target_text = if (head.method.eql(.connect) and head.protocol == null) head.authority.? else head.path;
    const parsed = if (head.protocol != null) Request.Target.parseExtended(target_text) else Request.Target.parse(head.method, target_text);
    const target = parsed catch return st.reset(io, .malformed);
    // Whether the request's data is still to come, as the reading task left
    // it by now; the stream's state is read under the session's lock.
    const body_coming = !st.dataEnded();
    const host = hosts.ofStream(head.authority, head.scheme, head.fields);
    var request: Request = .{
        .method = head.method,
        .target = target_text,
        .path = target.path,
        .query = target.query,
        .version = version,
        .protocol = head.protocol,
        .headers = .init(head.fields),
        .host = host orelse "",
        .remote = peer.remote,
        .secure = peer.secure,
        .tls = peer.tls,
        .peer_certificate = peer.certificate,
        .early = if (st.early) .ahead else .no,
        .carrier = .{ .stream = st },
        .body = .init(Io.Reader.ending, .none, &.{}),
        .expects_continue = std.ascii.eqlIgnoreCase(std.mem.trim(u8, requestExpect(head.fields), " \t"), "100-continue") and body_coming,
    };
    defer request.release(io);
    // Beside a handshake that goes on the field is for `confirm` to heed: until then
    // the client itself is not known, whatever it says.
    if (request.early == .no and request.headers.getKnown(.@"early-data") != null) request.early = .passed_on;
    if (context.options.max_body) |max| st.allowance = max.raw();
    // A body declared longer than the server takes is refused before it is read.
    const too_large = if (context.options.max_body) |max| aegis.units.Bytes(u64).fromRaw(head.content_length orelse 0).compare(max) == .gt else false;
    // Also a body that has all come: it is coded as one still to come is.
    if (context.options.decompress and !st.bodiless and !too_large) request.readCodings(io) catch |err| return ended(st, io, err);
    var response: Response = .{
        .carrier = .{ .stream = st },
        .head_only = head.method.eql(.head),
        .http1_0 = false,
        .accept_encoding = request.headers.getKnown(.@"accept-encoding"),
    };
    defer response.release(io);
    sync.bump(&context.counters.requests);
    if (host == null or (version == .h3 and host.?.len == 0 and hosts.isNeeded(head.scheme))) return refuse(st, io, &response, .bad_request, "host");
    if (too_large) return refuse(st, io, &response, .payload_too_large, "body too large");
    // For the observer and the request's own time alone.
    const limit = context.options.timeouts.request;
    const arrived: Io.Timestamp = if (context.options.observer != null or limit != null) Io.Clock.awake.now(io) else .zero;
    st.answer_by = if (limit) |time| span.after(arrived, time) else null;
    const handled = handler.handleInTurn(io, &request, &response);
    // A handler that did not end its response has it ended now; one that
    // cannot be ended is the handler's failure, as its own error is.
    const answered: anyerror!void = if (handled) |_| response.end(io) else |err| err;
    // What is said for a handler that failed is no part of the time the
    // request had.
    const overdue = request.overdue(io);
    st.answer_by = null;
    answered catch |err| {
        // A client that never proved to be there is owed no answer, and it is no
        // failure of the handler's that waited for it. A handler's own
        // `ConnectionFailed`, a client's of it for one, is.
        if (request.abandoned) return ended(st, io, err);
        // The end of a stream taken over is its own protocol's.
        const failed = if (handled) |_| response.state.current() != .hijacked else |_| true;
        if (failed) if (context.options.observer) |o| o.emit(.{ .failed = .{ .method = head.method.name, .path = target.path, .error_name = @errorName(err), .head_sent = response.headSent() } });
        if (response.keepsConnection()) {
            // The client has its answer whole, whatever failed after it.
            st.reset(io, .answered);
            if (err == error.Canceled) st.noteCanceled(io);
            return;
        }
        if (response.headSent()) return ended(st, io, err);
        // A canceled task answers nothing more: the stream is reset.
        if (err == error.Canceled) return ended(st, io, err);
        response.reset(io);
        response.status = request.bodyFault() orelse if (overdue) .service_unavailable else .internal_server_error;
        // A 500 that cannot be written ends the stream too: it does not stay open with no answer.
        response.send(io, "") catch |e| return ended(st, io, e);
        return st.reset(io, .answered);
    };
    if (context.options.observer) |o| o.emit(.{ .answered = .{ .method = head.method.name, .path = target.path, .status = @backingInt(response.status), .took = span.since(io, arrived) } });
    // A request body the handler left: the client is told to stop sending.
    st.reset(io, .answered);
}

/// The answer to `st` ended with `err`: the stream is reset, as canceled for
/// a cancel and as failed for anything else.
fn ended(st: *Stream, io: Io, err: anyerror) void {
    if (err != error.Canceled) return st.reset(io, .failed);
    st.reset(io, .canceled);
    st.noteCanceled(io);
}

/// Answer a request the server refuses before any handler sees it with
/// `status`, and tell its client to stop sending the body.
fn refuse(st: *Stream, io: Io, response: *Response, status: std.http.Status, reason: []const u8) void {
    if (st.context.options.observer) |o| o.emit(.{ .refused = .{ .status = @backingInt(status), .reason = reason } });
    response.status = status;
    response.end(io) catch |err| return ended(st, io, err);
    st.reset(io, .answered);
}

fn requestExpect(fields: []const Field) []const u8 {
    for (fields) |f| if (std.mem.eql(u8, f.name, "expect")) return f.value;
    return "";
}
