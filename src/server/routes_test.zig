//! Handlers with a state of their own: a table of comptime routes made for
//! two contexts, and one function routed for two.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Client = @import("../client/Client.zig");
const Server = @import("Server.zig");
const Handler = @import("Handler.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Router = @import("Router.zig");
const comptime_routes = @import("routes.zig");
const Captures = comptime_routes.Captures;
const Routes = comptime_routes.Routes;

const Library = struct {
    name: []const u8,

    fn book(library: *const Library, io: Io, _: *Request, response: *Response, captures: Captures("GET /items/{id}")) anyerror!void {
        var buf: [64]u8 = undefined;
        try response.send(io, try std.mem.print(&buf, "book {s} of {s}", .{ captures.id, library.name }));
    }

    fn sign(library: *const Library, io: Io, _: *Request, response: *Response) anyerror!void {
        try response.send(io, library.name);
    }
};

/// A context of another type, handed over by value.
const Garage = struct {
    floor: u8,

    fn car(garage: Garage, io: Io, _: *Request, response: *Response, captures: Captures("GET /items/{id}")) anyerror!void {
        var buf: [64]u8 = undefined;
        try response.send(io, try std.mem.print(&buf, "car {s} on floor {d}", .{ captures.id, garage.floor }));
    }

    fn level(garage: Garage, io: Io, _: *Request, response: *Response) anyerror!void {
        var buf: [16]u8 = undefined;
        try response.send(io, try std.mem.print(&buf, "floor {d}", .{garage.floor}));
    }
};

/// What a server on `handler` answers a `GET` of `path` with is `want`.
fn answers(handler: *Handler, path: []const u8, want: []const u8) !void {
    const gpa = testing.allocator;
    const io = test_io.io();
    var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var server: Server = .init(gpa, handler, .{});
    defer server.deinit(io);
    var task = io.concurrent(Server.serve, .{ &server, io, &listener }) catch return error.SkipZigTest;
    defer {
        server.shutdown(io);
        // serve ends with the shutdown; its result is not what the test checks
        task.await(io) catch {};
    }
    var client: Client = .init(gpa, .{});
    defer client.deinit(io);
    var url_buf: [64]u8 = undefined;
    var response = try client.send(io, .{ .url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}{s}", .{ listener.socket.address.getPort(), path }) });
    defer response.deinit(io);
    try expect.equal(std.http.Status.ok, response.status);
    const body = try response.collect(gpa, io, .limited(1 << 10));
    defer gpa.free(body);
    try testing.expectEqualStrings(want, body);
}

test "two route tables with two contexts" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const Books = Routes(*const Library, .{.{ "GET /items/{id}", Library.book }});
            const Cars = Routes(Garage, .{.{ "GET /items/{id}", Garage.car }});
            const city: Library = .{ .name = "the city" };
            const school: Library = .{ .name = "the school" };
            // One table with two states of its type, and one with another's.
            var of_city: Books = .init(&city);
            var of_school: Books = .init(&school);
            var cars: Cars = .init(.{ .floor = 3 });
            try answers(of_city.handler(), "/items/7", "book 7 of the city");
            try answers(of_school.handler(), "/items/7", "book 7 of the school");
            try answers(cars.handler(), "/items/7", "car 7 on floor 3");
        }
    }.inSim, .{});
}

/// Handlers that answer with the pattern they are routed by.
fn Says(comptime pattern: []const u8) type {
    return struct {
        fn routed(io: Io, _: *Request, response: *Response) anyerror!void {
            try response.send(io, pattern);
        }

        fn typed(io: Io, _: *Request, response: *Response, _: Captures(pattern)) anyerror!void {
            try response.send(io, pattern);
        }
    };
}

test "a path that names a subtree without its slash goes to it, and not to a wider one that matches the path" {
    try test_io.simulated(struct {
        fn inSim() !void {
            @setEvalBranchQuota(20_000);
            const table = .{
                .{ "/", Says("/").typed },
                .{ "/a/", Says("/a/").typed },
                .{ "/a/b/", Says("/a/b/").typed },
                .{ "/a/b/c", Says("/a/b/c").typed },
                .{ "/a/b/c/", Says("/a/b/c/").typed },
                .{ "/end/{$}", Says("/end/{$}").typed },
                .{ "/users/{id}/{rest...}", Says("/users/{id}/{rest...}").typed },
            };
            var routes: Routes(void, table) = .init({});
            var router: Router = .init(testing.allocator);
            defer router.deinit();
            inline for (table) |route| try router.add(route[0], .of(Says(route[0]).routed));
            for ([_]*Handler{ router.handler(), routes.handler() }) |handler| {
                for ([_]struct { []const u8, []const u8 }{
                    .{ "/a", "/a/" },
                    .{ "/a/b", "/a/b/" },
                    .{ "/end", "/end/{$}" },
                    .{ "/users/7", "/users/{id}/{rest...}" },
                    // A pattern names the path itself, or none its subtree.
                    .{ "/a/b/c", "/a/b/c" },
                    .{ "/a/x", "/a/" },
                    .{ "/end/x", "/" },
                    .{ "/users", "/" },
                }) |case| {
                    errdefer std.debug.print("{s}\n", .{case[0]});
                    try answers(handler, case[0], case[1]);
                }
            }
        }
    }.inSim, .{});
}

test "one function routed for two contexts answers from each, beside one of another type" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const city: Library = .{ .name = "the city" };
            const school: Library = .{ .name = "the school" };
            const garage: Garage = .{ .floor = 3 };
            var router: Router = .init(testing.allocator);
            defer router.deinit();
            try router.addFor("GET /city", &city, Library.sign);
            try router.addFor("GET /school", &school, Library.sign);
            try router.addFor("GET /garage", garage, Garage.level);
            try expect.failure(error.Conflict, router.addFor("GET /city", &city, Library.sign));
            try answers(router.handler(), "/city", "the city");
            try answers(router.handler(), "/school", "the school");
            try answers(router.handler(), "/garage", "floor 3");
        }
    }.inSim, .{});
}
