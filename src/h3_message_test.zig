//! What becomes of a message that breaks off, or is none: each end against a peer
//! made by hand, on shakedown's simulated network.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const core = @import("uplink.core");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const h3 = @import("h3.zig");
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
/// `trailers`, each in a request of its own, and then a request that is whole. A
/// head goes through a buffer as long as its limit, which is none of the middle
/// size here.
fn expectRefusedByServer(gpa: Allocator, comptime trailers: []const []const u8, comptime code: wire.h3.ErrorCode) !void {
    try World.play(.{
        .handler = .of(swallow),
        .server = .{ .limits = .{ .max_head = .literal("64KiB") } },
        .server_gpa = gpa,
    }, struct {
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
                try expect.equal(jumpgate.Stream.Fate.Receiving{ .reset = @backingInt(code) }, stream.fate(io).receiving);
            }
            const whole = try raw.ask(io, .{});
            defer whole.deinit(io);
            try testing.expect(try whole.read(io, &some) != 0);
            // The head of each was taken, and its handler began.
            try expect.equal(@as(u64, trailers.len + 1), world.server.stats(io).requests);
        }
    }.ask);
}

// A tunnel whose server wants nothing of it.

/// How much of a tunnel goes in one DATA frame, below 64 bytes.
const piece = 50;

/// The bytes a tunnel has at `offset`.
fn fill(bytes: []u8, offset: usize) void {
    for (bytes, 0..) |*byte, i| byte.* = @truncate((offset + i) % 251); // safe: below 251
}

/// Take a tunnel, stop what its client sends, and send `len` bytes on it and the
/// end.
fn speakOnly(world: *World, io: Io, len: usize) anyerror!void {
    var raw: RawServer = undefined;
    try raw.open(world, io, RawServer.takes_connect);
    defer raw.deinit(io);
    const stream = try raw.connection.accept(io, .bidirectional);
    defer stream.deinit(io);
    try stream.write(io, RawServer.ok);
    // What follows comes once the client has the tunnel.
    try io.sleep(.fromMilliseconds(100), .awake);
    try stream.stop(io, @backingInt(wire.h3.ErrorCode.no_error));
    var frame: [2 + piece]u8 = undefined;
    frame[0] = 0x00;
    frame[1] = piece;
    var sent: usize = 0;
    while (sent < len) : (sent += piece) {
        fill(frame[2..], sent);
        try stream.write(io, &frame);
    }
    try stream.finish(io);
    try raw.connection.closed(io);
}

/// Run `body` on a tunnel to a server that does `speakOnly` with `len`.
fn withTunnel(comptime len: usize, comptime body: fn (io: Io, tunnel: *core.client.Upgraded) anyerror!void) !void {
    const link: shakedown.Sim.Net.Link = .{ .latency = .{ .fixed = .fromMilliseconds(5) }, .bandwidth = 1_000_000 };
    try World.play(.{ .link = link, .handler = .of(swallow), .serves = false }, struct {
        fn ask(world: *World, io: Io, client: *Client) anyerror!void {
            const server_io = world.server_node.io();
            var serving = try server_io.concurrent(speakOnly, .{ world, server_io, len });
            // it stays until it is canceled here
            defer serving.cancel(server_io) catch {};
            var response = try client.send(io, .{ .method = .connect, .url = World.url ++ "/", .protocol = "test" });
            defer response.deinit(io);
            var tunnel = try response.upgrade(io);
            defer tunnel.close(io);
            try body(io, &tunnel);
        }
    }.ask);
}

test "a write on a tunnel whose server wants no more leaves what came to the reader" {
    try withTunnel(0, struct {
        fn use(io: Io, tunnel: *core.client.Upgraded) anyerror!void {
            const stream = tunnel.carrier.stream.stream;
            try io.sleep(.fromSeconds(1), .awake);
            for (0..2) |_| {
                try expect.failure(error.ConnectionFailed, stream.send(io, "x", false, null));
                // The end is here, and nobody has read it.
                try testing.expect(!stream.recv_end);
            }
            try expect.equal(@as(usize, 0), try tunnel.reader(io).discardRemaining());
            try testing.expect(stream.recv_end);
        }
    }.use);
}

test "a tunnel's reader gets every byte in its order while another task writes to a server that wants no more" {
    try withTunnel(5000 * piece, struct {
        fn use(io: Io, tunnel: *core.client.Upgraded) anyerror!void {
            var writing = try io.concurrent(writeOn, .{ tunnel.carrier.stream.stream, io });
            // what the writes came to is the awaited result below
            defer writing.cancel(io) catch {};
            const reader = tunnel.reader(io);
            var got: usize = 0;
            var chunk: [1000]u8 = undefined;
            var wanted: [1000]u8 = undefined;
            while (true) {
                const n = try reader.readSliceShort(&chunk);
                fill(wanted[0..n], got);
                try expect.equalSlices(u8, wanted[0..n], chunk[0..n]);
                got += n;
                if (n < chunk.len) break;
            }
            try expect.equal(@as(usize, 5000 * piece), got);
            try writing.await(io);
        }

        /// Write every millisecond until a hundred writes have failed, as every one
        /// after the first that does must.
        fn writeOn(stream: *core.transport.Stream, io: Io) anyerror!void {
            var failed: u32 = 0;
            while (failed < 100) {
                if (stream.send(io, "x", false, null)) |_| {
                    if (failed != 0) return error.WrittenAfterAll;
                } else |err| {
                    if (err != error.ConnectionFailed) return err;
                    failed += 1;
                }
                try io.sleep(.fromMilliseconds(1), .awake);
            }
        }
    }.use);
}

/// Whether what a program writes on `tunnel`, whose server takes no more, says so
/// at the first flush and at each after it.
fn expectNothingTaken(io: Io, tunnel: *core.client.Upgraded) anyerror!void {
    for (0..2) |_| {
        // The buffer may take it, or say already what the flush says.
        tunnel.writer(io).writeAll("x") catch |err| switch (err) {
            error.WriteFailed => {},
        };
        try expect.failure(error.ConnectionFailed, tunnel.flush(io));
    }
}

test "a program that only writes on a tunnel is told that its server wants no more" {
    try withTunnel(0, struct {
        fn use(io: Io, tunnel: *core.client.Upgraded) anyerror!void {
            try io.sleep(.fromSeconds(1), .awake);
            try expectNothingTaken(io, tunnel);
        }
    }.use);
}

/// Takes a tunnel over, and gives it up once the client has it: over HTTP/3 a
/// reset overtakes a head that is still on its way, and `Client.send` fails.
fn giveUp(io: Io, _: *Request, response: *Response) anyerror!void {
    _ = try response.hijack(io);
    try io.sleep(.fromMilliseconds(100), .awake);
    return error.AsAsked;
}

test "a tunnel over HTTP/2 whose server gave it up takes no more, as one over HTTP/3" {
    for ([_]bool{ false, true }) |by_tcp| {
        const setup: World.Setup = if (by_tcp)
            .{ .handler = .of(giveUp), .serves = false, .web = .{}, .http3 = .{ .negotiate = &h3.engine } }
        else
            .{ .handler = .of(giveUp) };
        try World.play(setup, struct {
            fn ask(world: *World, io: Io, client: *Client) anyerror!void {
                var response = try client.send(io, .{ .method = .connect, .url = World.url ++ "/", .protocol = "test" });
                defer response.deinit(io);
                try expect.equal(if (world.setup.web == null) wire.Version.h3 else wire.Version.h2, response.version);
                var tunnel = try response.upgrade(io);
                defer tunnel.close(io);
                // Over HTTP/2 it is the reader that hears of it.
                try expect.failure(error.ReadFailed, tunnel.reader(io).discardRemaining());
                try expectNothingTaken(io, &tunnel);
            }
        }.ask);
    }
}
