//! Routes requests to handlers by pattern, with Go 1.22's semantics
//! (`Pattern`): order-independent, the most specific pattern wins, two that
//! conflict are refused at `add`, `GET` serves `HEAD`, a path that matches
//! only under other methods is a 405 with `Allow`, a path that is not
//! clean is redirected to its clean form, a path that names a subtree
//! without its trailing `/` is redirected to it, and anything else is a
//! 404. Segments are matched with their escapes undone, so `%2F` stays
//! inside its segment; a capture's value has its escapes undone too, and is
//! not safe to join to a file's path (`Request.Params`).
//!
//! The patterns live in a tree of path segments: a node's literal children
//! in sorted order for a binary search, one wildcard child whatever the
//! names patterns give it, and the routes that end there. A match walks
//! it, literal before wildcard before the rest of the path, and backs out
//! of a branch that ends without a route for the method: conflicts having
//! been refused, the first route found is the most specific. A match
//! allocates nothing; a capture's value is unescaped into a buffer of the
//! server's, kept with the request.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const Method = wire.Method;
const Pattern = @import("Pattern.zig");
const Handler = @import("Handler.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const aegis = @import("aegis");

const Router = @This();

gpa: Allocator,
/// Private: what the patterns, their segments and their copies live in.
arena: std.heap.ArenaAllocator,
/// Private: the tree of patterns with no host.
any_host: Node = .{},
/// Private: a tree per host patterns name.
hosts: std.ArrayList(HostTree) = .empty,
/// Private: every route, for the conflict check.
routes: std.ArrayList(*Route) = .empty,
/// What a request no pattern matches is handed to; null answers 404.
not_found: ?*Handler = null,
/// Private: the router as a handler.
handling: Handler = .{ .handleFn = handled, .takesEarlyFn = takesEarly },
/// After `add` refused a pattern as a conflict: the pattern it conflicts
/// with.
conflict: ?[]const u8 = null,

const HostTree = struct { host: []const u8, root: Node };

pub const Route = struct {
    pattern: Pattern,
    handler: *Handler,
    /// Its requests may be answered ahead of their client's handshake
    /// (`takeEarly`).
    early: bool = false,
};

pub const Node = struct {
    /// Children by literal segment, sorted.
    literals: std.ArrayList(Child) = .empty,
    wildcard: ?*Node = null,
    /// Routes whose path ends here.
    here: std.ArrayList(*const Route) = .empty,
    /// Routes whose path ends with `{$}` here.
    end: std.ArrayList(*const Route) = .empty,
    /// Routes whose path takes the rest from here.
    rest: std.ArrayList(*const Route) = .empty,

    const Child = struct { text: []const u8, node: *Node };

    fn literal(n: *const Node, escaped: []const u8) ?*Node {
        // Sorted by unescaped text, which an escaped segment is compared
        // to as it is undone: a segment with no escape is found by a binary
        // search, one with escapes by a walk.
        if (std.mem.findScalar(u8, escaped, '%') == null) {
            const i = std.sort.binarySearch(Child, n.literals.items, escaped, struct {
                fn order(key: []const u8, c: Child) std.math.Order {
                    return std.mem.order(u8, key, c.text);
                }
            }.order) orelse return null;
            return n.literals.items[i].node;
        }
        for (n.literals.items) |c| if (Pattern.eqlEscaped(c.text, escaped)) return c.node;
        return null;
    }
};

/// An empty router.
pub fn init(gpa: Allocator) Router {
    return .{ .gpa = gpa, .arena = .init(gpa) };
}

/// Free the tree. Handlers are the caller's.
pub fn deinit(r: *Router) void {
    r.arena.deinit();
    r.* = undefined;
}

/// Why a pattern was not added.
pub const AddError = Pattern.Error || error{
    /// It conflicts with a pattern added before: `conflict` names it.
    Conflict,
    OutOfMemory,
};

/// Route requests `pattern` matches to `target`.
pub fn add(r: *Router, pattern: []const u8, target: *Handler) AddError!void {
    const a = r.arena.allocator();
    const text = try a.dupe(u8, pattern);
    const segments = try a.alloc(Pattern.Segment, Pattern.countSegments(text));
    const scratch = try a.alloc(u8, text.len);
    const parsed = try Pattern.parse(text, segments, scratch);
    for (r.routes.items) |other| if (parsed.conflicts(&other.pattern)) {
        r.conflict = other.pattern.text;
        return error.Conflict;
    };
    const route = try a.create(Route);
    route.* = .{ .pattern = parsed, .handler = target };
    try r.routes.append(a, route);
    const root = try r.rootFor(parsed.host);
    var node = root;
    for (parsed.segments) |seg| switch (seg.kind) {
        .literal => node = try r.literalChild(node, seg.text),
        .wildcard => {
            if (node.wildcard == null) {
                const child = try a.create(Node);
                child.* = .{};
                node.wildcard = child;
            }
            node = node.wildcard.?;
        },
        .multi => return node.rest.append(a, route),
        .end => return node.end.append(a, route),
    };
    try node.here.append(a, route);
}

/// Route requests `pattern` matches to `function`, called with `context`
/// first: a pointer to the program's own state, say, which outlives the
/// router. The binding of the two is in the router's arena. The server
/// calls `function` from many tasks at once: what it changes through
/// `context` it guards.
pub fn addFor(r: *Router, pattern: []const u8, context: anytype, comptime function: fn (@TypeOf(context), Io, *Request, *Response) anyerror!void) AddError!void {
    const Context = @TypeOf(context);
    const Binding = struct {
        context: Context,
        handling: Handler = .{ .handleFn = call },

        fn call(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
            const b: *const @This() = @alignCast(@fieldParentPtr("handling", h));
            return function(b.context, io, request, response);
        }
    };
    const binding = try r.arena.allocator().create(Binding);
    binding.* = .{ .context = context };
    return r.add(pattern, &binding.handling);
}

/// Answer the requests `pattern` matches, as it was added, also ahead of their
/// client's handshake (`Request.early`). Anybody who saw one can have it answered
/// again: for what may be read any number of times, a page or a picture, and
/// never for what changes something. The handler can wait after all, with
/// `Request.confirm`.
pub fn takeEarly(r: *Router, pattern: []const u8) error{UnknownPattern}!void {
    for (r.routes.items) |route| if (std.mem.eql(u8, route.pattern.text, pattern)) {
        route.early = true;
        return;
    };
    return error.UnknownPattern;
}

fn rootFor(r: *Router, host: ?[]const u8) Allocator.Error!*Node {
    const h = host orelse return &r.any_host;
    for (r.hosts.items) |*t| if (std.ascii.eqlIgnoreCase(t.host, h)) return &t.root;
    try r.hosts.append(r.arena.allocator(), .{ .host = h, .root = .{} });
    return &r.hosts.items[r.hosts.items.len - 1].root;
}

fn literalChild(r: *Router, node: *Node, text: []const u8) Allocator.Error!*Node {
    const items = node.literals.items;
    const at = std.sort.lowerBound(Node.Child, items, text, struct {
        fn order(key: []const u8, c: Node.Child) std.math.Order {
            return std.mem.order(u8, key, c.text);
        }
    }.order);
    if (at < items.len and std.mem.eql(u8, items[at].text, text)) return items[at].node;
    const a = r.arena.allocator();
    const child = try a.create(Node);
    child.* = .{};
    try node.literals.insert(a, at, .{ .text = text, .node = child });
    return child;
}

/// The methods the patterns matching a path allow, when none allows the
/// request's: for `Allow`.
pub const Allowed = struct {
    methods: [16][]const u8 = undefined,
    len: u8 = 0,
    /// Any method: a pattern with none matched.
    any: bool = false,

    pub fn add(a: *Allowed, method: []const u8) void {
        for (a.methods[0..a.len]) |m| if (std.mem.eql(u8, m, method)) return;
        if (a.len == a.methods.len) return;
        a.methods[a.len] = method;
        a.len += 1;
    }

    /// The methods, sorted, `GET` bringing `HEAD`.
    pub fn sorted(a: *Allowed) []const []const u8 {
        var has_get = false;
        var has_head = false;
        for (a.methods[0..a.len]) |m| {
            has_get = has_get or std.mem.eql(u8, m, "GET");
            has_head = has_head or std.mem.eql(u8, m, "HEAD");
        }
        if (has_get and !has_head) a.add("HEAD");
        std.mem.sort([]const u8, a.methods[0..a.len], {}, struct {
            fn less(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.less);
        return a.methods[0..a.len];
    }
};

/// A route a request matched, and the escaped values its wildcards took,
/// in the pattern's order.
pub const Match = struct {
    route: *const Route,
    values: [Pattern.max_wildcards][]const u8 = undefined,
    len: u8 = 0,

    /// The pattern that matched.
    pub fn pattern(m: *const Match) []const u8 {
        return m.route.pattern.text;
    }
};

/// The route for `method` on `host` (its port left off) and `path` (as
/// sent, escapes in), or null; `allowed` gathers the methods of patterns
/// that matched the path under another method.
pub fn match(r: *const Router, method: Method, host: []const u8, path: []const u8, allowed: *Allowed) ?Match {
    aegis.assert.invariant(path.len != 0, "path.len != 0");
    aegis.assert.invariant(path[0] == '/', "path[0] == '/'");
    const name = hostName(host);
    for (r.hosts.items) |*t| if (std.ascii.eqlIgnoreCase(t.host, name)) {
        var found: Match = undefined;
        if (walk(&t.root, method.name, path[1..], true, &found, allowed)) return found;
    };
    var found: Match = undefined;
    if (walk(&r.any_host, method.name, path[1..], true, &found, allowed)) return found;
    return null;
}

/// A host without its port.
pub fn hostName(host: []const u8) []const u8 {
    if (host.len != 0 and host[0] == '[') {
        const close = std.mem.findScalar(u8, host, ']') orelse return host;
        return host[0 .. close + 1];
    }
    const colon = std.mem.findScalarLast(u8, host, ':') orelse return host;
    return host[0..colon];
}

/// The walk from `node` over `rest`, the path after a `/` when `slash`,
/// or after the end of a segment with nothing following.
fn walk(node: *const Node, method: []const u8, rest: []const u8, slash: bool, found: *Match, allowed: *Allowed) bool {
    if (rest.len == 0) {
        if (!slash) return pick(node.here.items, method, found, allowed);
        // The path ends in `/`: `{$}`, then what takes the rest (nothing).
        if (pick(node.end.items, method, found, allowed)) return true;
        if (pickRest(node.rest.items, method, rest, found, allowed)) return true;
        return false;
    }
    const cut = std.mem.findScalar(u8, rest, '/');
    const segment = rest[0 .. cut orelse rest.len];
    const next = if (cut) |c| rest[c + 1 ..] else "";
    const next_slash = cut != null;
    if (node.literal(segment)) |child| {
        if (walk(child, method, next, next_slash, found, allowed)) return true;
    }
    if (node.wildcard) |child| if (segment.len != 0) {
        if (walk(child, method, next, next_slash, found, allowed)) {
            // Captures are gathered as the walk returns: shift this one in
            // front of those deeper.
            insertValue(found, segment);
            return true;
        }
    };
    return pickRest(node.rest.items, method, rest, found, allowed);
}

fn insertValue(found: *Match, value: []const u8) void {
    @memmove(found.values[1 .. found.len + 1], found.values[0..found.len]);
    found.values[0] = value;
    found.len += 1;
}

/// The route among `routes` for `method`: its own, else `GET`'s for a
/// `HEAD`, else one for any method.
fn choose(routes: []const *const Route, method: []const u8) ?*const Route {
    var get: ?*const Route = null;
    var any: ?*const Route = null;
    for (routes) |route| {
        const m = route.pattern.method orelse {
            any = route;
            continue;
        };
        if (std.mem.eql(u8, m, method)) return route;
        if (std.mem.eql(u8, m, "GET") and std.mem.eql(u8, method, "HEAD")) get = route;
    }
    return get orelse any;
}

fn pick(routes: []const *const Route, method: []const u8, found: *Match, allowed: *Allowed) bool {
    if (choose(routes, method)) |route| {
        found.* = .{ .route = route };
        return true;
    }
    for (routes) |route| allowed.add(route.pattern.method.?);
    return false;
}

fn pickRest(routes: []const *const Route, method: []const u8, rest: []const u8, found: *Match, allowed: *Allowed) bool {
    if (choose(routes, method)) |route| {
        found.* = .{ .route = route };
        // A named rest captures it; the trailing `/` names nothing.
        if (route.pattern.segments[route.pattern.segments.len - 1].text.len != 0) {
            found.values[0] = rest;
            found.len = 1;
        }
        return true;
    }
    for (routes) |route| allowed.add(route.pattern.method.?);
    return false;
}

/// The router as the server's handler.
pub fn handler(r: *Router) *Handler {
    return &r.handling;
}

fn handled(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const r: *const Router = @alignCast(@fieldParentPtr("handling", h));
    return dispatch(r, io, request, response);
}

/// A path that leads to no route of its own waits, though what it would be told
/// is no secret.
fn takesEarly(h: *Handler, request: *const Request) bool {
    const r: *const Router = @alignCast(@fieldParentPtr("handling", h));
    if (!leads(request.path)) return false;
    var ignored: Allowed = .{};
    const found = r.match(request.method, request.host, request.path, &ignored) orelse return false;
    return found.route.early or found.route.handler.takesEarly(request);
}

/// Private: whether a route may be looked for by `path` as it is.
pub fn leads(path: []const u8) bool {
    return path.len != 0 and validEscapes(path) and isClean(path);
}

/// Route `request`: redirect a path that is not clean or that names a
/// subtree without its `/`, answer 405 or 404, or call the handler with the
/// captures in `request.params`.
pub fn serve(r: *const Router, io: Io, request: *Request, response: *Response) anyerror!void {
    return dispatch(r, io, request, response);
}

/// Private: the router's side of `dispatch`.
pub fn find(r: *const Router, method: Method, host: []const u8, path: []const u8, allowed: *Allowed) ?Match {
    return r.match(method, host, path, allowed);
}

/// Private: the pattern `found` is a match of.
pub fn patternOf(_: *const Router, found: Match) *const Pattern {
    return &found.route.pattern;
}

/// Private: call the handler `found` names, its captures in `request.params`.
pub fn run(_: *const Router, found: Match, io: Io, request: *Request, response: *Response) anyerror!void {
    try capture(io, request, found.route.pattern.segments, found.values[0..found.len]);
    return found.route.handler.handle(io, request, response);
}

/// Private: what a request no pattern matches gets.
pub fn notFound(r: *const Router, io: Io, request: *Request, response: *Response) anyerror!void {
    if (r.not_found) |h| return h.handle(io, request, response);
    return plain(io, response, .not_found, "not found\n");
}

/// Private: answer `request` as a router does, whichever router `table` is: a
/// value with `find`, `patternOf`, `run` and `notFound` as `Router` has them. A
/// path that is not clean is redirected to its clean form, one with a broken
/// escape is a 400, one that names a subtree without its `/` is
/// redirected to it unless a pattern names the path itself, one that matches only under other methods is a 405
/// with `Allow`, and one nothing matches is the table's `notFound`.
pub fn dispatch(table: anytype, io: Io, request: *Request, response: *Response) anyerror!void {
    const path = request.path;
    if (path.len == 0) {
        // `OPTIONS *` asks about the server, which answers for itself.
        if (request.method.eql(.options)) return plain(io, response, .ok, "");
        // A `CONNECT` to a host and port names no resource a pattern can:
        // no method is allowed there (RFC 9110 §15.5.6, an empty `Allow`).
        try response.header("Allow", "");
        return plain(io, response, .method_not_allowed, "method not allowed\n");
    }
    if (!validEscapes(path)) return plain(io, response, .bad_request, "bad request\n");
    if (!isClean(path)) {
        const buffer = try locationBuffer(io, request);
        return redirect(io, request, response, buffer, clean(path, buffer).len);
    }
    var allowed: Allowed = .{};
    const found = table.find(request.method, request.host, path, &allowed);
    // A wider subtree's match, `/`'s say, does not hide the one the path names.
    const named = if (found) |f| table.patternOf(f).exact(path) else false;
    if (!named and path[path.len - 1] != '/') {
        const buffer = try locationBuffer(io, request);
        @memcpy(buffer[0..path.len], path);
        buffer[path.len] = '/';
        var ignored: Allowed = .{};
        const slashed = buffer[0 .. path.len + 1];
        if (table.find(request.method, request.host, slashed, &ignored)) |f| if (table.patternOf(f).exact(slashed))
            return redirect(io, request, response, buffer, slashed.len);
    }
    if (found) |f| return table.run(f, io, request, response);
    if (allowed.len != 0) {
        // The Allow list holds the methods that fit its 256 bytes, each whole.
        var list_buf: [256]u8 = undefined;
        var len: usize = 0;
        for (allowed.sorted()) |m| {
            const separator: []const u8 = if (len == 0) "" else ", ";
            if (list_buf.len - len < separator.len + m.len) break;
            @memcpy(list_buf[len..][0..separator.len], separator);
            @memcpy(list_buf[len + separator.len ..][0..m.len], m);
            len += separator.len + m.len;
        }
        try response.header("Allow", list_buf[0..len]);
        return plain(io, response, .method_not_allowed, "method not allowed\n");
    }
    return table.notFound(io, request, response);
}

/// Answer with `status` and a short plain-text `body`.
pub fn plain(io: Io, response: *Response, status: std.http.Status, body: []const u8) Response.Error!void {
    response.status = status;
    try response.header("Content-Type", "text/plain; charset=utf-8");
    return response.send(io, body);
}

/// Room for a redirect's `Location`: the request's path, a `/` more, and its
/// query. The request's scratch buffer, which any head the server takes fits.
pub fn locationBuffer(io: Io, request: *Request) error{OutOfMemory}![]u8 {
    const query = if (request.query) |q| q.len + 1 else 0;
    return request.scratchBuffer(io, request.path.len + 1 + query);
}

/// A redirect to the path in the first `len` bytes of `buffer`, which is
/// `locationBuffer`'s, the request's query kept: 301 for a `GET` or a
/// `HEAD`, as Go answers, and 308 for any other method, whose client a
/// 301 would let change it to `GET`.
pub fn redirect(io: Io, request: *const Request, response: *Response, buffer: []u8, len: usize) Response.Error!void {
    var end = len;
    if (request.query) |q| {
        buffer[end] = '?';
        @memcpy(buffer[end + 1 ..][0..q.len], q);
        end += 1 + q.len;
    }
    response.status = if (request.method.eql(.get) or request.method.eql(.head)) .moved_permanently else .permanent_redirect;
    try response.header("Location", buffer[0..end]);
    return plain(io, response, response.status, "");
}

/// Private: the values captured for `segments`' wildcards, their escapes
/// undone, in `request.params`.
pub fn capture(io: Io, request: *Request, segments: []const Pattern.Segment, values: []const []const u8) error{OutOfMemory}!void {
    if (values.len == 0) return;
    var need: usize = 0;
    // A value with no escape is the path's own.
    for (values) |v| if (std.mem.findScalar(u8, v, '%') != null) {
        need += v.len;
    };
    const buffer = try request.captureBuffer(io, need);
    var at: usize = 0;
    var i: usize = 0;
    for (segments) |seg| {
        if (seg.kind != .wildcard and !(seg.kind == .multi and seg.text.len != 0)) continue;
        const value = Pattern.unescape(values[i], buffer[at..]) orelse values[i];
        if (value.ptr == buffer[at..].ptr) at += value.len;
        request.params.put(seg.text, value);
        i += 1;
    }
}

fn validEscapes(path: []const u8) bool {
    var i: usize = 0;
    while (std.mem.findScalarPos(u8, path, i, '%')) |at| {
        if (at + 2 >= path.len) return false;
        if (!std.ascii.isHex(path[at + 1]) or !std.ascii.isHex(path[at + 2])) return false;
        i = at + 3;
    }
    return true;
}

/// Whether `path` has no `.` or `..` segment and no empty one but at its end.
fn isClean(path: []const u8) bool {
    var it = std.mem.splitScalar(u8, path[1..], '/');
    while (it.next()) |seg| {
        const last = it.index == null;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
        if (seg.len == 0 and !last) return false;
    }
    return true;
}

/// `path` cleaned as Go's `path.Clean`, its trailing `/` kept, into `out`.
fn clean(path: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, path[1..], '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            // Back to the `/` before the last segment kept.
            while (n > 0 and out[n - 1] != '/') n -= 1;
            if (n > 0) n -= 1;
            continue;
        }
        out[n] = '/';
        @memcpy(out[n + 1 ..][0..seg.len], seg);
        n += 1 + seg.len;
    }
    const last = path[path.len - 1];
    const trailing = last == '/' or std.mem.endsWith(u8, path, "/.") or std.mem.endsWith(u8, path, "/..");
    if (n == 0 or trailing) {
        out[n] = '/';
        n += 1;
    }
    return out[0..n];
}

const testing = std.testing;
const expect = @import("shakedown").expect;

fn nop(_: Io, _: *Request, _: *Response) anyerror!void {}

fn matched(r: *const Router, method: Method, path: []const u8) ?[]const u8 {
    var allowed: Allowed = .{};
    const m = r.match(method, "example.com", path, &allowed) orelse return null;
    return m.pattern();
}

test "the most specific pattern wins, whatever the order they were added in" {
    var r: Router = .init(testing.allocator);
    defer r.deinit();
    const h: *Handler = .of(nop);
    for ([_][]const u8{ "/", "/a/", "/a/b", "/a/{x}", "/a/{x}/c", "GET /a/b", "/static/{rest...}", "/{$}", "other.com/a/b", "/x/{y}/z/" }) |p| try r.add(p, h);
    try testing.expectEqualStrings("GET /a/b", matched(&r, .get, "/a/b").?);
    try testing.expectEqualStrings("GET /a/b", matched(&r, .head, "/a/b").?);
    try testing.expectEqualStrings("/a/b", matched(&r, .post, "/a/b").?);
    try testing.expectEqualStrings("/a/{x}", matched(&r, .get, "/a/q").?);
    try testing.expectEqualStrings("/a/{x}/c", matched(&r, .get, "/a/q/c").?);
    try testing.expectEqualStrings("/a/", matched(&r, .get, "/a/q/d").?);
    try testing.expectEqualStrings("/a/", matched(&r, .get, "/a/").?);
    try testing.expectEqualStrings("/{$}", matched(&r, .get, "/").?);
    try testing.expectEqualStrings("/", matched(&r, .get, "/zzz").?);
    try testing.expectEqualStrings("/static/{rest...}", matched(&r, .get, "/static/css/a.css").?);
    try testing.expectEqualStrings("/a/{x}", matched(&r, .get, "/a/b%2Fc").?);
    try testing.expectEqualStrings("/x/{y}/z/", matched(&r, .get, "/x/1/z/deep/er").?);
    var allowed: Allowed = .{};
    try testing.expectEqualStrings("other.com/a/b", r.match(.get, "other.com:8080", "/a/b", &allowed).?.pattern());
}

test "a route takes early requests where it was told to, or its handler does by itself" {
    var inner: Router = .init(testing.allocator);
    defer inner.deinit();
    const h: *Handler = .of(nop);
    try inner.add("GET /in/a", h);
    try inner.add("GET /in/b", h);
    try inner.takeEarly("GET /in/a");
    var r: Router = .init(testing.allocator);
    defer r.deinit();
    try r.add("GET /page", h);
    try r.add("POST /page", h);
    try r.add("/in/", &inner.handling);
    try expect.failure(error.UnknownPattern, r.takeEarly("/page"));
    try r.takeEarly("GET /page");
    const Case = struct { method: Method, path: []const u8, takes: bool };
    for ([_]Case{
        .{ .method = .get, .path = "/page", .takes = true },
        .{ .method = .head, .path = "/page", .takes = true },
        .{ .method = .post, .path = "/page", .takes = false },
        .{ .method = .get, .path = "/in/a", .takes = true },
        .{ .method = .get, .path = "/in/b", .takes = false },
        .{ .method = .get, .path = "/none", .takes = false },
        // What is redirected waits, and what has no path.
        .{ .method = .get, .path = "//page", .takes = false },
        .{ .method = .get, .path = "/page%2", .takes = false },
        .{ .method = .options, .path = "", .takes = false },
    }) |case| {
        errdefer std.debug.print("{s} {s}\n", .{ case.method.name, case.path });
        var request: Request = undefined;
        request.method = case.method;
        request.path = case.path;
        request.host = "example.com";
        try expect.equal(case.takes, r.handling.takesEarly(&request));
    }
}

test "conflicting patterns are refused, naming the one already there" {
    var r: Router = .init(testing.allocator);
    defer r.deinit();
    const h: *Handler = .of(nop);
    try r.add("/a/{x}", h);
    try expect.failure(error.Conflict, r.add("/a/{y}", h));
    try testing.expectEqualStrings("/a/{x}", r.conflict.?);
    try r.add("/{z}/b/", h);
    try expect.failure(error.Conflict, r.add("GET /{q}/b", h));
    try expect.failure(error.InvalidPattern, r.add("GET {h}/b", h));
    try r.add("POST /a/{x}", h);
}

test "a path under another method is gathered for Allow, and captures come back in order" {
    var r: Router = .init(testing.allocator);
    defer r.deinit();
    const h: *Handler = .of(nop);
    try r.add("POST /items/{id}", h);
    try r.add("GET /items/{id}", h);
    try r.add("GET /users/{user}/repos/{repo...}", h);
    var allowed: Allowed = .{};
    try expect.equal(null, r.match(.delete, "h", "/items/7", &allowed));
    try expect.equal(@as(usize, 3), allowed.sorted().len);
    try testing.expectEqualStrings("GET", allowed.sorted()[0]);
    try testing.expectEqualStrings("HEAD", allowed.sorted()[1]);
    allowed = .{};
    const m = r.match(.get, "h", "/users/ann/repos/zig/std", &allowed).?;
    try expect.equal(@as(u8, 2), m.len);
    try testing.expectEqualStrings("ann", m.values[0]);
    try testing.expectEqualStrings("zig/std", m.values[1]);
}

test "paths are cleaned as Go cleans them" {
    var buf: [64]u8 = undefined;
    try testing.expect(isClean("/a/b/"));
    try testing.expect(!isClean("/a//b"));
    try testing.expect(!isClean("/a/./b"));
    try testing.expectEqualStrings("/a/c", clean("/a/b/../c", &buf));
    try testing.expectEqualStrings("/a/", clean("/a/b/..", &buf));
    try testing.expectEqualStrings("/", clean("/..", &buf));
    try testing.expectEqualStrings("/a/b/", clean("//a//b//", &buf));
    try testing.expect(validEscapes("/a%20b"));
    try testing.expect(!validEscapes("/a%2"));
    try testing.expect(!validEscapes("/a%zz"));
}
