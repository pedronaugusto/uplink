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

/// Answer `request` through `response`. An error before the response's
/// head was sent is answered with a 500; after it, the connection is
/// closed, an unfinished chunked body cut without its last chunk and a
/// body that only the connection's end marks ended with a reset, so the
/// client sees a truncation, never a short success; without TLS, a Unix
/// socket has no reset to show it by. A handler's own errors pass through
/// whatever they are: the server needs to know only that one happened, and
/// the observer is told its name.
pub fn handle(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    return h.handleFn(h, io, request, response);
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
