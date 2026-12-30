//! A router whose patterns are known at compile time: the same grammar
//! and the same answers as `Router` (Go 1.22's semantics), with two
//! differences that the compiler makes possible. Two patterns that
//! conflict are a compile error naming both, and each handler takes its
//! captures as a struct with a `[]const u8` field per wildcard, named as
//! the pattern names it, so a capture that does not exist does not
//! compile. A handler's state is of the program's own type: the table is
//! made for one, a pointer say, and every handler takes it first.
//!
//! ```
//! const Api = uplink.server.Routes(*App, .{
//!     .{ "GET /users/{id}", getUser },
//!     .{ "POST /users", createUser },
//! });
//! fn getUser(app: *App, io: Io, request: *Request, response: *Response, captures: uplink.server.Captures("GET /users/{id}")) anyerror!void {
//!     ... captures.id ...
//! }
//! var api: Api = .init(&app);
//! var server: uplink.Server = .init(gpa, api.handler(), .{});
//! ```
//!
//! The patterns are ordered at compile time, the more specific before the
//! more general, and a request is matched against them in that order, each
//! match unrolled into the comparisons its literal segments need.

const std = @import("std");
const Io = std.Io;
const wire = @import("uplink.wire");
const Method = wire.Method;
const Pattern = @import("Pattern.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Handler = @import("Handler.zig");
const Router = @import("Router.zig");

/// `pattern` parsed at compile time, its storage its own.
fn parsed(comptime pattern: []const u8) Pattern {
    comptime {
        var segments: [Pattern.countSegments(pattern)]Pattern.Segment = undefined;
        var scratch: [pattern.len]u8 = undefined;
        const p = Pattern.parse(pattern, &segments, &scratch) catch @compileError("not a route pattern: \"" ++ pattern ++ "\"");
        const kept_segments = segments[0..p.segments.len].*;
        var copies: [p.segments.len]Pattern.Segment = kept_segments;
        // Literals unescaped into the scratch keep their text in a copy of
        // their own.
        for (&copies) |*seg| {
            const text = seg.text[0..seg.text.len].*;
            seg.text = &text;
        }
        const frozen = copies;
        return .{ .text = pattern, .method = p.method, .host = p.host, .segments = &frozen };
    }
}

/// The names of `pattern`'s wildcards, in order.
fn wildcardNames(comptime p: Pattern) []const []const u8 {
    comptime {
        var names: [p.segments.len][]const u8 = undefined;
        var n = 0;
        for (p.segments) |seg| if (seg.kind == .wildcard or (seg.kind == .multi and seg.text.len != 0)) {
            names[n] = seg.text;
            n += 1;
        };
        const kept = names[0..n].*;
        return &kept;
    }
}

/// The captures of `pattern`: a `[]const u8` field per wildcard, with its
/// escapes undone: the client's text, not safe to join to a file's path
/// (`Request.Params`).
pub fn Captures(comptime pattern: []const u8) type {
    const names = wildcardNames(parsed(pattern));
    const types: [names.len]type = @splat([]const u8);
    return @Struct(.auto, null, names, &types, &@splat(.{}));
}

/// A router over `table`, a tuple of `.{ pattern, function }`, checked and
/// ordered at compile time. Each function is a
/// `fn (Context, Io, *Request, *Response, Captures(pattern)) anyerror!void`;
/// with `void` for `Context`, the same without the first parameter. A route
/// written `.{ pattern, function, .early }` answers its requests also ahead of
/// their client's handshake, as `Router.takeEarly` has it. The type's values are
/// made by `init`, each with a context of its own.
pub fn Routes(comptime Context: type, comptime table: anytype) type {
    // The table ends, and so does every loop over it here and in the
    // functions below: how long it may be is the program's to say.
    @setEvalBranchQuota(std.math.maxInt(u32));
    const count = table.len;
    const patterns: [count]Pattern = comptime blk: {
        var ps: [count]Pattern = undefined;
        for (0..count) |i| ps[i] = parsed(table[i][0]);
        for (0..count) |i| for (i + 1..count) |j| {
            if (ps[i].conflicts(&ps[j])) @compileError("route \"" ++ ps[j].text ++ "\" conflicts with \"" ++ ps[i].text ++ "\"");
        };
        for (0..count) |i| {
            const Want = if (Context == void)
                fn (Io, *Request, *Response, Captures(table[i][0])) anyerror!void
            else
                fn (Context, Io, *Request, *Response, Captures(table[i][0])) anyerror!void;
            if (table[i].len > 3 or (table[i].len == 3 and !std.mem.eql(u8, @tagName(table[i][2]), "early"))) @compileError("a route is a pattern and its handler, and `.early` or nothing: \"" ++ ps[i].text ++ "\"");
            if (@TypeOf(table[i][1]) != Want) @compileError("the handler of \"" ++ ps[i].text ++ "\" is not a " ++ @typeName(Want));
        }
        break :blk ps;
    };
    // The more specific first: each pattern goes after every one more
    // specific than it among those it overlaps, and one with a host before
    // any without.
    const order: [count]usize = comptime blk: {
        var placed: [count]bool = @splat(false);
        var out: [count]usize = undefined;
        for (0..count) |k| {
            const next = pick: for (0..count) |i| {
                if (placed[i]) continue;
                for (0..count) |j| {
                    if (placed[j] or j == i) continue;
                    if (before(&patterns[j], &patterns[i])) continue :pick;
                }
                break :pick i;
            } else unreachable;
            placed[next] = true;
            out[k] = next;
        }
        break :blk out;
    };
    return struct {
        const Self = @This();

        /// What every function is given first.
        context: Context,
        /// Private: the routes as a handler.
        handling: Handler = .{ .handleFn = handled, .takesEarlyFn = takesEarly },

        /// The routes for `context`, which outlives them where it is a
        /// pointer. The server calls the functions from many tasks at once:
        /// what they change through it they guard.
        pub fn init(context: Context) Self {
            return .{ .context = context };
        }

        /// The routes as the server's handler. `self` stays where it is, and
        /// outlives the server.
        pub fn handler(self: *Self) *Handler {
            return &self.handling;
        }

        fn handled(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
            const self: *const Self = @alignCast(@fieldParentPtr("handling", h));
            return Router.dispatch(self, io, request, response);
        }

        fn takesEarly(h: *Handler, request: *const Request) bool {
            const self: *const Self = @alignCast(@fieldParentPtr("handling", h));
            if (!Router.leads(request.path)) return false;
            var ignored: Router.Allowed = .{};
            const hit = self.find(request.method, request.host, request.path, &ignored) orelse return false;
            return is_early[hit.index];
        }

        const is_early: [count]bool = blk: {
            var all: [count]bool = undefined;
            for (0..count) |i| all[i] = table[i].len == 3;
            const kept = all;
            break :blk kept;
        };

        /// Private: the route a request matched, and the escaped values its
        /// wildcards took.
        pub const Hit = struct {
            index: usize,
            values: [Pattern.max_wildcards][]const u8 = undefined,
            len: u8 = 0,
        };

        /// Private: the table's side of `Router.dispatch`.
        pub fn find(_: *const Self, method: Method, host: []const u8, path: []const u8, allowed: *Router.Allowed) ?Hit {
            @setEvalBranchQuota(std.math.maxInt(u32));
            const name = Router.hostName(host);
            inline for (order) |i| {
                const p = comptime &patterns[i];
                const host_ok = if (comptime p.host) |h| std.ascii.eqlIgnoreCase(h, name) else true;
                if (host_ok) {
                    var hit: Hit = .{ .index = i };
                    if (p.matchPath(path, &hit.values)) |n| {
                        if (p.takesMethod(method.name)) {
                            hit.len = n;
                            return hit;
                        }
                        allowed.add(p.method.?);
                    }
                }
            }
            return null;
        }

        /// Private: the pattern `hit` is a match of.
        pub fn patternOf(_: *const Self, hit: Hit) *const Pattern {
            @setEvalBranchQuota(std.math.maxInt(u32));
            inline for (0..count) |i| if (hit.index == i) return comptime &patterns[i];
            unreachable; // unreachable: `find` names a route of the table
        }

        /// Private: call the function `hit` names.
        pub fn run(self: *const Self, hit: Hit, io: Io, request: *Request, response: *Response) anyerror!void {
            @setEvalBranchQuota(std.math.maxInt(u32));
            inline for (0..count) |i| if (hit.index == i) {
                const p = comptime &patterns[i];
                try Router.capture(io, request, p.segments, hit.values[0..hit.len]);
                var captures: Captures(table[i][0]) = undefined;
                inline for (comptime wildcardNames(p.*)) |field| @field(captures, field) = request.param(field).?;
                return if (Context == void)
                    table[i][1](io, request, response, captures)
                else
                    table[i][1](self.context, io, request, response, captures);
            };
            unreachable; // unreachable: `find` names a route of the table
        }

        /// Private: what a request no pattern matches gets.
        pub fn notFound(_: *const Self, io: Io, _: *Request, response: *Response) anyerror!void {
            return Router.plain(io, response, .not_found, "not found\n");
        }
    };
}

/// Whether `a` must be tried before `b`: it has a host and `b` has none,
/// or both have the same host and `a` is more specific.
fn before(comptime a: *const Pattern, comptime b: *const Pattern) bool {
    if (a.host != null and b.host == null) return true;
    if ((a.host == null) != (b.host == null)) return false;
    if (a.host) |h| if (!std.ascii.eqlIgnoreCase(h, b.host.?)) return false;
    return a.compare(b) == .more_specific;
}

const testing = std.testing;
const expect = @import("shakedown").expect;

fn user(io: Io, _: *Request, response: *Response, captures: Captures("GET /users/{id}")) anyerror!void {
    var buf: [64]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "user {s}", .{captures.id}));
}

fn anyUser(io: Io, _: *Request, response: *Response, captures: Captures("/users/{rest...}")) anyerror!void {
    var buf: [64]u8 = undefined;
    try response.send(io, try std.mem.print(&buf, "rest {s}", .{captures.rest}));
}

test "comptime routes order their patterns by specificity and type their captures" {
    const R = Routes(void, .{
        .{ "/users/{rest...}", anyUser },
        .{ "GET /users/{id}", user },
    });
    const r: R = .init({});
    var allowed: Router.Allowed = .{};
    const hit = r.find(.get, "h", "/users/7", &allowed).?;
    try expect.equal(@as(usize, 1), hit.index);
    try testing.expectEqualStrings("7", hit.values[0]);
    const deep = r.find(.get, "h", "/users/7/repos", &allowed).?;
    try expect.equal(@as(usize, 0), deep.index);
    try expect.equal(null, r.find(.get, "h", "/other", &allowed));
    const Mixed = Routes(void, .{
        .{ "GET /users/{id}", user, .early },
        .{ "/users/{rest...}", anyUser },
    });
    var mixed: Mixed = .init({});
    var request: Request = undefined;
    request.method = .get;
    request.host = "h";
    request.path = "/users/7";
    try testing.expect(mixed.handler().takesEarly(&request));
    request.path = "/users/7/repos";
    try testing.expect(!mixed.handler().takesEarly(&request));
    const C = Captures("GET /a/{x}/b/{y...}");
    try testing.expect(@hasField(C, "x") and @hasField(C, "y"));
}
