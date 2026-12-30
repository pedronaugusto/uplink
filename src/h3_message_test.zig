//! What becomes of a message that breaks off, or is none: each end against a peer
//! made by hand, on shakedown's simulated network.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const wire = @import("uplink.wire");
const Raw = @import("testing/H3Raw.zig");
const RawServer = @import("testing/H3RawServer.zig");
const World = @import("testing/H3World.zig");
const Client = core.client.Client;
const Request = core.server.Request;
const Response = core.server.Response;
const BufferPool = core.transport.BufferPool;

/// Takes the request's body before it answers.
fn swallow(io: Io, request: *Request, response: *Response) anyerror!void {
    _ = try request.reader(io).discardRemaining();
    try response.send(io, "hello");
}

/// A DATA frame of one byte.
const one_byte = "\x00\x01x";

/// HEADERS frames whose fields are no trailers: `:status: 200`, `:method: GET`, and
/// a name in upper case.
const malformed: []const []const u8 = &.{ RawServer.ok, "\x01\x03\x00\x00\xd1", "\x01\x07\x00\x00\x22Te\x01x" };

/// A HEADERS frame of `x-pad` and 5000 bytes, whose copy takes a buffer of the
/// pool's middle size. Nothing else here takes one.
const padded = "\x01\x53\x93\x00\x00\x25x-pad\x7f\x89\x26".* ++ @as([5000]u8, @splat('a'));

/// An allocator with no memory for a buffer of the pool's middle size.
const short: Allocator = .{ .ptr = undefined, .vtable = &.{
    .alloc = Short.alloc,
    .resize = Short.resize,
    .remap = Short.remap,
    .free = Short.free,
} };

const Short = struct {
    const under = testing.allocator;

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, from: usize) ?[*]u8 {
        return if (len == BufferPool.Class.len(.record)) null else under.rawAlloc(len, alignment, from);
    }

    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, from: usize) bool {
        return under.rawResize(memory, alignment, len, from);
    }

    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, from: usize) ?[*]u8 {
        return under.rawRemap(memory, alignment, len, from);
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, from: usize) void {
        under.rawFree(memory, alignment, from);
    }
};

test "a response whose trailers are malformed fails alone, and its connection answers the next" {
    try expectRefusedByClient(testing.allocator, malformed, error.ConnectionFailed);
}

test "a response there is no memory for the trailers of fails alone, and its connection answers the next" {
    try expectRefusedByClient(short, &.{&padded}, error.OutOfMemory);
}

/// A client with its memory from `gpa` reads a byte of a body and one of
/// `trailers`, each in a response of its own, and then a response that is whole.
fn expectRefusedByClient(gpa: Allocator, comptime trailers: []const []const u8, comptime failure: anyerror) !void {
    try World.play(.{ .handler = .of(swallow), .serves = false, .client_gpa = gpa }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(answerEach, .{ world, server_io, trailers });
            // it answers until it is canceled here
            defer serving.cancel(server_io) catch {};
            for (trailers) |_| {
                var response = try client.send(io, .{ .url = World.url ++ "/" });
                defer response.deinit(io);
                try expect.equal(std.http.Status.ok, response.status);
                try expect.failure(failure, response.collect(testing.allocator, io, .limited(64)));
            }
            var response = try client.send(io, .{ .url = World.url ++ "/" });
            defer response.deinit(io);
            const body = try response.collect(testing.allocator, io, .limited(64));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("x", body);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.ask);
}

fn answerEach(world: *World, io: Io, trailers: []const []const u8) anyerror!void {
    var raw: RawServer = undefined;
    try raw.open(world, io, RawServer.plain);
    defer raw.deinit(io);
    for (trailers) |section| try raw.answer(io, &.{ RawServer.ok, one_byte, section });
    try raw.answer(io, &.{ RawServer.ok, one_byte });
    try raw.connection.closed(io);
}

test "a request whose trailers are malformed is reset alone, and its connection takes the next" {
    try expectRefusedByServer(testing.allocator, malformed, .message_error);
}

test "a request there is no memory for the trailers of is reset alone, and its connection takes the next" {
    try expectRefusedByServer(short, &.{&padded}, .internal_error);
}

/// A server with its memory from `gpa` reads a byte of a body and one of
/// `trailers`, each in a request of its own, and then a request that is whole.
fn expectRefusedByServer(gpa: Allocator, comptime trailers: []const []const u8, comptime code: wire.h3.ErrorCode) !void {
    try World.play(.{ .handler = .of(swallow), .server_gpa = gpa }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            var raw: Raw = undefined;
            try raw.open(world, io, client);
            defer raw.deinit(io);
            var some: [64]u8 = undefined;
            for (trailers) |section| {
                const stream = try raw.ask(io, .{ .ends = false });
                defer stream.deinit(io);
                try stream.write(io, one_byte);
                try stream.write(io, section);
                try stream.finish(io);
                try expect.failure(error.Reset, stream.read(io, &some));
                try expect.equal(@as(?u62, @backingInt(code)), stream.resetCode(io));
            }
            const whole = try raw.ask(io, .{});
            defer whole.deinit(io);
            try testing.expect(try whole.read(io, &some) != 0);
        }
    }.ask);
}
