//! What a server does for each request: a function called with the request
//! and the response that answers it. A handler is a field of the type that
//! answers, which its function finds by `@fieldParentPtr`; a server holds a
//! pointer to it. The pointer is mutable, so the type that answers reaches
//! its own state. A server calls `handleFn` for many requests at once, from
//! as many tasks, so a handler guards whatever state it changes.

const std = @import("std");
const Io = std.Io;
const Request = @import("Request.zig");
const Response = @import("Response.zig");

const Handler = @This();

handleFn: *const fn (h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void,
/// Whether the handler takes `request` early, before its client's handshake is
/// done (`Request.early`), which is asked of such a request alone: for answers
/// that do no harm when anybody has them given again. Null for a handler that
/// takes none: a request then waits for the handshake before the handler is
/// called, and one that cannot is answered with a 425 (RFC 8470 §3). It is asked
/// again of one that waited and is a proxy's early one (`Request.Early.passed_on`).
/// A handler around another asks that one.
takesEarlyFn: ?*const fn (h: *Handler, request: *const Request) bool = null,

/// Answer `request` through `response`. An error before the response's
/// head was sent is answered with a 500; after it, the connection is
/// closed, an unfinished chunked body cut without its last chunk and a
/// body that only the connection's end marks ended with a reset, so the
/// client sees a truncation, never a short success; without TLS, a Unix
/// socket has no reset to show it by. A handler's own errors pass through
/// whatever they are: the server needs to know only that one happened, and
/// the observer is told its name.
///
/// Its task is canceled when the client leaves before the answer is whole
/// (`Server.Options.cancel_gone`), and when the server ends: what has to be done
/// whoever waits goes under `io.swapCancelProtection(.blocked)`.
pub fn handle(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    return h.handleFn(h, io, request, response);
}

/// Whether the handler takes `request` early (`takesEarlyFn`).
pub fn takesEarly(h: *Handler, request: *const Request) bool {
    const takes = h.takesEarlyFn orelse return false;
    return takes(h, request);
}

/// Private: answer `request`, for the server that has it or a handler around this one:
/// one that came early once it may be answered. What was set of `response` before
/// stays, also with a 425.
pub fn handleInTurn(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    if (request.early == .no) return h.handle(io, request, response);
    const before = response.mark();
    const handled = if (try isInTurn(h, request, io)) h.handle(io, request, response) else error.TooEarly;
    handled catch |err| {
        if (err != error.TooEarly or request.early == .no or response.headSent()) return err;
        // Not a failure: whoever sent it early is told that it may ask again (RFC 8470
        // §5.2).
        response.resetTo(io, before);
        response.status = .too_early;
        return response.send(io, "");
    };
}

/// Whether `h` is to have `request`, which waits for its client's handshake where `h`
/// does not take it before.
fn isInTurn(h: *Handler, request: *Request, io: Io) !bool {
    if (h.takesEarly(request)) return true;
    // One that waited may be a proxy's early one, which `h` was not asked of yet.
    request.confirm(io) catch |err| return if (err == error.TooEarly) h.takesEarly(request) else err;
    return true;
}

/// A handler calling `function`, which needs nothing else: one for each
/// function, made at compile time.
pub fn of(comptime function: fn (Io, *Request, *Response) anyerror!void) *Handler {
    return &struct {
        var handler: Handler = .{ .handleFn = call };
        fn call(_: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
            return function(io, request, response);
        }
    }.handler;
}
