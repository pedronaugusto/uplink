//! Refuses the requests that change something and that a page of another site
//! had a browser send: a handler around the one that answers. A browser puts
//! a user's cookies on such a request, so the handler within would take it
//! for the user's own (cross-site request forgery). No token goes in any
//! form: every browser of the last years says where a request comes from, in
//! `Sec-Fetch-Site`, and those before it in `Origin`.
//!
//! A request with neither is let through. It comes from no browser that could
//! be tricked, or from one too old to say: cookies that are `SameSite=Lax`,
//! which `Response.setCookie` makes them, are what is left against those.
//!
//! `GET`, `HEAD` and `OPTIONS` are let through, as links and pictures are
//! made of them, so a handler must change nothing for them. A request that
//! opens a WebSocket is a `GET` that is held to the rule: what goes over it
//! may change anything, and no browser keeps it from other sites.

const std = @import("std");
const Io = std.Io;
const Handler = @import("Handler.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Router = @import("Router.zig");
const origin = @import("origin.zig");

const CrossSite = @This();

/// The handler that answers.
next: *Handler,
options: Options,
/// Private: this as a handler.
handling: Handler = .{ .handleFn = handled, .takesEarlyFn = takesEarly },

pub const Options = struct {
    /// Other origins whose pages may, those of a neighbouring name
    /// (`www.` beside `app.`) among them, each as a browser writes it:
    /// `https://app.example`, with a port where it is not the scheme's own and
    /// without a `/` at its end.
    trusted: []const []const u8 = &.{},
};

/// `next`, given no request that changes something from a page of a site that
/// is neither its own nor trusted. `InvalidOrigin` is a trusted one no browser
/// would send.
pub fn init(next: *Handler, options: Options) error{InvalidOrigin}!CrossSite {
    for (options.trusted) |each| if (!origin.valid(each)) return error.InvalidOrigin;
    return .{ .next = next, .options = options };
}

/// This as the server's handler, or another's.
pub fn handler(c: *CrossSite) *Handler {
    return &c.handling;
}

/// As the handler within does.
fn takesEarly(h: *Handler, request: *const Request) bool {
    const c: *const CrossSite = @alignCast(@fieldParentPtr("handling", h));
    return c.next.takesEarly(request);
}

fn handled(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const c: *CrossSite = @alignCast(@fieldParentPtr("handling", h));
    if (c.lets(request)) return c.next.handle(io, request, response);
    return Router.plain(io, response, .forbidden, "refused: sent by a page of another site\n");
}

/// Whether the handler within is given `request`.
fn lets(c: *const CrossSite, request: *const Request) bool {
    const h = &request.headers;
    const method = request.method;
    const opens = request.protocol != null or h.hasToken("upgrade", "websocket");
    if (!opens and (method.eql(.get) or method.eql(.head) or method.eql(.options))) return true;
    const from = h.get("origin");
    if (from) |f| for (c.options.trusted) |each| if (std.mem.eql(u8, each, f)) return true;
    // `none` is the user's own doing: an address typed, a bookmark.
    if (h.get("sec-fetch-site")) |site| return std.mem.eql(u8, site, "same-origin") or std.mem.eql(u8, site, "none");
    return origin.isAt(from orelse return true, request.host);
}
