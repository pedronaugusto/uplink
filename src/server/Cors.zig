//! Which pages of other origins may read a handler's answers, told to their
//! browsers (the Fetch standard's CORS protocol): a handler around the one
//! that answers. A browser keeps an answer from a page until the server
//! names the page's origin, and asks first, with an `OPTIONS` of its own,
//! before a request no form could send. That question is answered here and
//! never reaches the handler within.
//!
//! This opens what browsers keep shut, and protects nothing: a request from
//! another origin still arrives and is still answered. `CrossSite` is what
//! refuses those that change something.
//!
//! The handler within leaves the `Access-Control-` fields alone: a second
//! `Access-Control-Allow-Origin` has a browser refuse the answer.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const wire = @import("uplink.wire");
const fields = wire.fields;
const Handler = @import("Handler.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const origin = @import("origin.zig");

const Cors = @This();

/// The handler that answers.
next: *Handler,
options: Options,
/// Private: this as a handler.
handling: Handler = .{ .handleFn = handled, .takesEarlyFn = takesEarly },

pub const Options = struct {
    origins: Origins,
    /// The methods a page may send. `GET`, `HEAD` and `POST` a browser sends
    /// for any page, named or not.
    methods: []const []const u8 = &.{ "GET", "HEAD", "POST" },
    /// The fields a page may set beyond those any page may.
    request_headers: RequestHeaders = .{ .list = &.{} },
    /// The fields of an answer a page may read beyond the few any page may.
    response_headers: []const []const u8 = &.{},
    /// Whether a page may have the browser send its cookies and other
    /// credentials, and read what is answered to them.
    credentials: bool = false,
    /// How long a browser may keep what it was told before it asks again; null
    /// leaves it to the browser, a few seconds.
    max_age: ?MaxAge = null,
};

pub const MaxAge = aegis.units.Duration(.second, u32);

/// Whose pages may read.
pub const Origins = union(enum) {
    /// Anyone's. Not together with `credentials`.
    any,
    /// These, each as a browser writes it: `https://app.example`, with a port
    /// where it is not the scheme's own and without a `/` at its end.
    list: []const []const u8,
    /// Those `Judge` says.
    judge: *Judge,
};

/// Says whose pages may read: a field of the type that knows, which its
/// function finds by `@fieldParentPtr`.
pub const Judge = struct {
    /// Whether the pages of `from`, an `Origin` as it came, may read. `null`,
    /// said for a page of no origin, is never asked about. A suffix is no
    /// name: `https://evil-example.com` ends in `example.com`. It is asked too
    /// before the client's handshake is done, or of a proxy's early request
    /// (`Request.early`), so it goes by `from` and changes nothing.
    allowsFn: *const fn (j: *Judge, io: Io, request: *const Request, from: []const u8) bool,
};

pub const RequestHeaders = union(enum) {
    /// Whatever a page asks to set, `Authorization` among it.
    any,
    list: []const []const u8,
};

/// Why the options are none.
pub const InitError = error{
    /// Any origin's pages with credentials: every page on the web could act as
    /// whoever looks at it.
    CredentialsForAnyOrigin,
    /// An origin of the list no browser would send.
    InvalidOrigin,
    /// A method or a field that is not a name of one.
    InvalidName,
};

/// `next`, whose answers the pages of `options.origins` may read.
pub fn init(next: *Handler, options: Options) InitError!Cors {
    switch (options.origins) {
        .any => if (options.credentials) return error.CredentialsForAnyOrigin,
        .list => |list| for (list) |one| if (!origin.valid(one)) return error.InvalidOrigin,
        .judge => {},
    }
    const asked: []const []const u8 = switch (options.request_headers) {
        .any => &.{},
        .list => |list| list,
    };
    for ([_][]const []const u8{ options.methods, asked, options.response_headers }) |list| {
        for (list) |name| if (!fields.isToken(name)) return error.InvalidName;
    }
    return .{ .next = next, .options = options };
}

/// This as the server's handler, or another's.
pub fn handler(c: *Cors) *Handler {
    return &c.handling;
}

/// As the handler within does; and what is answered here, whether that is a browser's
/// question or that a proxy's early request came too early, so that a page can read it.
fn takesEarly(h: *Handler, request: *const Request) bool {
    const c: *const Cors = @alignCast(@fieldParentPtr("handling", h));
    return asksLeave(request) or request.early == .passed_on or c.next.takesEarly(request);
}

/// Whether `request` is a browser's question what a page may send (a preflight), which
/// changes nothing.
fn asksLeave(request: *const Request) bool {
    return request.method.eql(.options) and request.headers.get("origin") != null and request.headers.get("access-control-request-method") != null;
}

fn handled(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const c: *Cors = @alignCast(@fieldParentPtr("handling", h));
    const from = request.headers.get("origin");
    // Said to every request, one without an `Origin` too: a cache that keeps
    // this answer must not give it to a page of another origin.
    if (c.options.origins != .any) try response.header("Vary", "Origin");
    const allowed = if (from) |f| c.allows(io, request, f) else false;
    if (allowed) try c.allow(response, from.?);
    if (!asksLeave(request)) {
        if (allowed and c.options.response_headers.len != 0) try each(response, "Access-Control-Expose-Headers", c.options.response_headers);
        return c.next.handleInTurn(io, request, response);
    }
    try response.header("Vary", "Access-Control-Request-Method, Access-Control-Request-Headers");
    // A page that may not is told nothing: that is what its browser reads.
    if (allowed) try c.permit(request, response);
    response.status = .no_content;
    return response.end(io);
}

fn allows(c: *const Cors, io: Io, request: *const Request, from: []const u8) bool {
    return switch (c.options.origins) {
        .any => true,
        .list => |all| for (all) |one| {
            if (std.mem.eql(u8, one, from)) break true;
        } else false,
        .judge => |j| !std.mem.eql(u8, from, "null") and j.allowsFn(j, io, request, from),
    };
}

/// Name the page's origin as one that may read.
fn allow(c: *const Cors, response: *Response, from: []const u8) Response.Error!void {
    try response.header("Access-Control-Allow-Origin", if (c.options.origins == .any) "*" else from);
    if (c.options.credentials) try response.header("Access-Control-Allow-Credentials", "true");
}

/// Say what a page may send, to a browser that asks.
fn permit(c: *const Cors, request: *const Request, response: *Response) Response.Error!void {
    if (c.options.methods.len != 0) try each(response, "Access-Control-Allow-Methods", c.options.methods);
    switch (c.options.request_headers) {
        .list => |names| if (names.len != 0) try each(response, "Access-Control-Allow-Headers", names),
        // Named one by one: a `*` leaves `Authorization` out.
        .any => {
            var asked = request.headers.values("access-control-request-headers");
            while (asked.next()) |name| if (fields.isToken(name)) try response.header("Access-Control-Allow-Headers", name);
        },
    }
    if (c.options.max_age) |age| {
        var buf: [10]u8 = undefined;
        try response.header("Access-Control-Max-Age", std.mem.print(&buf, "{d}", .{age.raw()}) catch aegis.assert.never("a u32 has at most 10 digits"));
    }
}

/// A field for each of `names`: a list may come in several lines.
fn each(response: *Response, name: []const u8, names: []const []const u8) Response.Error!void {
    for (names) |one| try response.header(name, one);
}
