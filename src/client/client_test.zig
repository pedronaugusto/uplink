//! The client against a server of the tests' own, over loopback.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const Client = @import("Client.zig");
const Credentials = @import("Credentials.zig");
const Prepare = @import("Prepare.zig");
const Response = @import("Response.zig");
const Server = @import("../testing/Server.zig");
const H2Server = @import("../testing/H2Server.zig");
const Diagnostics = @import("../transport/Diagnostics.zig");
const shakedown = @import("shakedown");
const Proxy = @import("../transport/Proxy.zig");
const url_mod = @import("uplink.wire").url;
const TestProxy = @import("../testing/Proxy.zig");
const Timeouts = @import("../transport/Context.zig").Timeouts;

const ok_answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn get(client: *Client, io: Io, url: []const u8) ![]u8 {
    var response = try client.send(io, .{ .url = url });
    defer response.deinit(io);
    return response.collect(testing.allocator, io, .limited(1 << 20));
}

test "requests to one server go over one kept connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..20) |_| {
                const body = try get(&client, io, server.url(&buf, "/"));
                defer testing.allocator.free(body);
                try testing.expectEqualStrings("ok", body);
            }
            const stats = client.stats();
            try expect.equal(@as(u64, 1), stats.connections_opened);
            try expect.equal(@as(u64, 19), stats.reused);
            try expect.equal(@as(u32, 1), stats.idle);
            try expect.equal(@as(u32, 0), stats.in_use);
            try expect.equal(@as(u64, 1), server.accepted.load(.monotonic).raw());
        }
    }.inSim, .{});
}

test "a request's head is written exactly, with nothing unchecked" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .user_agent = "uplink-test", .decompress = false });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{
                .method = .post,
                .url = server.url(&buf, "/repo.git/git-upload-pack?x=1#frag"),
                .headers = &.{.{ .name = "Git-Protocol", .value = "version=2" }},
                .body = .{ .bytes = "0000" },
            });
            response.deinit(io);
            const seen = try server.received(testing.allocator);
            defer testing.allocator.free(seen);
            var want_buf: [256]u8 = undefined;
            const want = try std.mem.print(&want_buf, "POST /repo.git/git-upload-pack?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUser-Agent: uplink-test\r\nGit-Protocol: version=2\r\nContent-Length: 4\r\n\r\n0000", .{server.port});
            try testing.expectEqualStrings(want, seen);
            for ([_][]const u8{ "X: a\r\nInjected: b", "a\x00b" }) |value| {
                try expect.failure(error.InvalidHeader, client.send(io, .{ .url = server.url(&buf, "/"), .headers = &.{.{ .name = "X", .value = value }} }));
            }
            try expect.failure(error.InvalidHeader, client.send(io, .{ .url = server.url(&buf, "/"), .headers = &.{.{ .name = "Host", .value = "evil" }} }));
            try expect.failure(error.InvalidUrl, client.send(io, .{ .url = "http://127.0.0.1/a b" }));
            // A tab is refused in the target, and in the host before IDNA reads it (its URL
            // mode passes a tab).
            for ([_][]const u8{ "http://127.0.0.1/a\tb", "http://127.0.0.1/?q=\t", "http://exa\tmple.com/" }) |text| {
                try expect.failure(error.InvalidUrl, client.send(io, .{ .url = text }));
            }
            try expect.failure(error.UnsupportedScheme, client.send(io, .{ .url = "ftp://127.0.0.1/" }));
            try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
        }
    }.inSim, .{});
}

test "a target's bytes past ASCII go on the request line percent-encoded" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .user_agent = null });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/caf\xc3\xa9?q=\xc3\xa9") });
            response.deinit(io);
            const seen = try server.received(testing.allocator);
            defer testing.allocator.free(seen);
            try testing.expect(std.mem.startsWith(u8, seen, "GET /caf%C3%A9?q=%C3%A9 HTTP/1.1\r\n"));
        }
    }.inSim, .{});
}

test "an extended CONNECT on a connection in HTTP/1.1 is refused with nothing sent, and the connection kept" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            try expect.failure(error.ExtendedConnectUnsupported, client.send(io, .{ .method = .connect, .url = server.url(&buf, "/"), .protocol = "websocket" }));
            try expect.failure(error.ExtendedConnectUnsupported, client.begin(io, .{ .method = .connect, .url = server.url(&buf, "/"), .protocol = "websocket" }));
            try expect.failure(error.InvalidHeader, client.send(io, .{ .url = server.url(&buf, "/"), .protocol = "websocket" }));
            try expect.failure(error.InvalidHeader, client.send(io, .{ .method = .connect, .url = server.url(&buf, "/"), .protocol = "web socket" }));
            const body = try get(&client, io, server.url(&buf, "/"));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("ok", body);
            try expect.equal(@as(u64, 1), server.requests.load(.monotonic).raw());
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Notes whether a request's head came, and answers none.
fn noteHead(_: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
    head_came = head_came or event == .headers;
    return true;
}
var head_came = false;

test "an extended CONNECT to an HTTP/2 server whose settings take none is refused with nothing sent" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            head_came = false;
            const server = try H2Server.start(testing.allocator, io, .{ .on = noteHead });
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const request: @import("Request.zig") = .{ .method = .connect, .url = server.url(&buf, "/"), .protocol = "websocket" };
            try expect.failure(error.ExtendedConnectUnsupported, client.send(io, request));
            try expect.failure(error.ExtendedConnectUnsupported, client.begin(io, request));
            try testing.expect(!head_came);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a 101 not taken over gives its connection to no later request" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n"));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            for (0..2) |_| {
                var response = try client.send(io, .{ .url = server.url(&buf, "/"), .headers = &.{ .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = "other" } } });
                try expect.equal(std.http.Status.switching_protocols, response.status);
                response.deinit(io);
            }
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
            try expect.equal(@as(u32, 0), client.stats().idle);
        }
    }.inSim, .{});
}

/// The body of a response to `GET /` with `answer`, read whole.
fn bodyOf(comptime answer: []const u8, options: Client.Options) ![]u8 {
    const io = test_io.io();
    // An answer framed by the connection's end ends the connection.
    const close = comptime std.mem.startsWith(u8, answer, "HTTP/1.0");
    const server = try Server.start(testing.allocator, io, Server.fixedAnswer(.{ .bytes = answer, .close = close }));
    defer server.stop();
    var client: Client = .init(testing.allocator, options);
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    return get(&client, io, server.url(&buf, "/"));
}

test "bodies are read as their framing says: length, chunks, the connection's end" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const cases = [_]struct { []const u8, []const u8 }{
                .{ "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\nT: v\r\n\r\n", "Wikipedia" },
                .{ "HTTP/1.0 200 OK\r\n\r\nto the end", "to the end" },
                .{ "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", "" },
                .{ "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nreal", "real" },
                .{ "HTTP/1.1 200 OK\nContent-Length: 3\nX-Fold: a\n b\n\nlfs", "lfs" },
            };
            inline for (cases) |case| {
                const body = try bodyOf(case[0], .{});
                defer testing.allocator.free(body);
                try testing.expectEqualStrings(case[1], body);
            }
        }
    }.inSim, .{});
}

fn compressed(gpa: std.mem.Allocator, container: std.compress.flate.Container, text: []const u8) ![]u8 {
    var out: Io.Writer.Allocating = try .initCapacity(gpa, 256);
    defer out.deinit();
    const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(window);
    const compress = try gpa.create(std.compress.flate.Compress);
    defer gpa.destroy(compress);
    compress.* = try .init(&out.writer, window, container, .level_6);
    try compress.writer.writeAll(text);
    try compress.finish();
    return out.toOwnedSlice();
}

test "gzip and deflate bodies are decoded, and other codings handed over as they came" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const text = "a body worth compressing: repeated repeated repeated repeated";
            for ([_]struct { std.compress.flate.Container, []const u8 }{ .{ .gzip, "gzip" }, .{ .zlib, "deflate" } }) |case| {
                const coded = try compressed(gpa, case[0], text);
                defer gpa.free(coded);
                const answer = try gpa.print("HTTP/1.1 200 OK\r\nContent-Encoding: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ case[1], coded.len, coded });
                defer gpa.free(answer);
                const Ctx = struct {
                    fn answerFn(context: ?*anyopaque, _: Server.Request) Server.Answer {
                        const bytes: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes a pointer to its answer
                        return .{ .bytes = bytes.* };
                    }
                };
                const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&answer)), .answer = Ctx.answerFn });
                defer server.stop();
                var buf: [64]u8 = undefined;
                var client: Client = .init(gpa, .{});
                defer client.deinit(io);
                for (0..2) |_| {
                    const body = try get(&client, io, server.url(&buf, "/"));
                    defer gpa.free(body);
                    try testing.expectEqualStrings(text, body);
                }
                try expect.equal(@as(u64, 1), client.stats().connections_opened);
                const seen = try server.received(gpa);
                defer gpa.free(seen);
                try testing.expect(std.mem.find(u8, seen, "Accept-Encoding: gzip, deflate, zstd, br\r\n") != null);
                var raw: Client = .init(gpa, .{ .decompress = false });
                defer raw.deinit(io);
                const undecoded = try get(&raw, io, server.url(&buf, "/"));
                defer gpa.free(undecoded);
                try expect.equalSlices(u8, coded, undecoded);
                // A request that names its own codings reads them as they came.
                var asked = try client.send(io, .{ .url = server.url(&buf, "/"), .headers = &.{.{ .name = "Accept-Encoding", .value = case[1] }} });
                defer asked.deinit(io);
                const kept = try asked.collect(gpa, io, .limited(1 << 20));
                defer gpa.free(kept);
                try expect.equalSlices(u8, coded, kept);
            }
            // `a` in one uncompressed meta-block, as the brotli tool writes it.
            const br = try bodyOf("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 5\r\n\r\n\x0b\x00\x80a\x03", .{});
            defer gpa.free(br);
            try testing.expectEqualStrings("a", br);
            // A coding uplink does not read is handed over as it came.
            const other = try bodyOf("HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: 4\r\n\r\n\x1f\x9d\x90\x61", .{});
            defer gpa.free(other);
            try expect.equalSlices(u8, "\x1f\x9d\x90\x61", other);
        }
    }.inSim, .{});
}

test "a Brotli window past the client's cap is refused as it is read" {
    try test_io.simulated(struct {
        fn inSim() !void {
            // WBITS 22 before an empty last meta-block: a window of 4 MiB asked for.
            const head = "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 1\r\n\r\n";
            try expect.failure(error.BadContentEncoding, bodyOf(head ++ "\x0b", .{ .max_brotli_window = .fromRaw(1 << 20) }));
        }
    }.inSim, .{});
}

/// `text` compressed by the zstd tool at level 19.
const zstd_frame = "\x28\xb5\x2f\xfd\x24\x3d\x55\x01\x00\x34\x02\x61\x20\x62\x6f\x64\x79\x20\x77\x6f\x72\x74\x68\x20\x63\x6f\x6d\x70\x72\x65\x73\x73\x69\x6e\x67\x3a\x20\x72\x65\x70\x65\x61\x74\x65\x64\x20\x01\x00\xa3\x5d\x9e\x30\xd2\x3a\x75";

/// `hello` in one raw block, in a frame declaring a window of 2^`log`.
fn rawFrame(comptime log: u5) []const u8 {
    return "\x28\xb5\x2f\xfd\x00" ++ .{@as(u8, log - 10) << 3} ++ "\x29\x00\x00hello";
}

test "zstd bodies are decoded, and one whose window passes the client's cap refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const text = "a body worth compressing: repeated repeated repeated repeated";
            for (0..2) |_| {
                const body = try bodyOf(std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {d}\r\n\r\n", .{zstd_frame.len}) ++ zstd_frame, .{});
                defer gpa.free(body);
                try testing.expectEqualStrings(text, body);
            }
            const head = "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 14\r\n\r\n";
            const megabyte = try bodyOf(head ++ comptime rawFrame(20), .{});
            defer gpa.free(megabyte);
            try testing.expectEqualStrings("hello", megabyte);
            try expect.failure(error.BadContentEncoding, bodyOf(head ++ comptime rawFrame(24), .{}));
            try expect.failure(error.BadContentEncoding, bodyOf(head ++ comptime rawFrame(20), .{ .max_zstd_window = .fromRaw(512 << 10) }));
        }
    }.inSim, .{});
}

test "a coded body whose checksum is not its data's is refused, and says why" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const text = "a body worth compressing: repeated repeated repeated repeated";
            const coded = try compressed(gpa, .gzip, text);
            defer gpa.free(coded);
            // The CRC-32 is the trailer's first four bytes.
            coded[coded.len - 8] ^= 0x10;
            const answer = try gpa.print("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n{s}", .{ coded.len, coded });
            defer gpa.free(answer);
            const Ctx = struct {
                fn answerFn(context: ?*anyopaque, _: Server.Request) Server.Answer {
                    const bytes: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes a pointer to its answer
                    return .{ .bytes = bytes.* };
                }
            };
            const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&answer)), .answer = Ctx.answerFn });
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&buf, "/") });
            defer response.deinit(io);
            try expect.failure(error.BadContentEncoding, response.collect(gpa, io, .limited(1 << 20)));
            try expect.equal(error.ChecksumMismatch, response.decodingFailure().?);
        }
    }.inSim, .{});
}

test "a body under two codings is decoded, the last applied first" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const text = "a body worth compressing: repeated repeated repeated repeated";
            const inner = try compressed(gpa, .zlib, text);
            defer gpa.free(inner);
            const outer = try compressed(gpa, .gzip, inner);
            defer gpa.free(outer);
            const answer = try gpa.print("HTTP/1.1 200 OK\r\nContent-Encoding: deflate, gzip\r\nContent-Length: {d}\r\n\r\n{s}", .{ outer.len, outer });
            defer gpa.free(answer);
            const Ctx = struct {
                fn answerFn(context: ?*anyopaque, _: Server.Request) Server.Answer {
                    const bytes: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes a pointer to its answer
                    return .{ .bytes = bytes.* };
                }
            };
            const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&answer)), .answer = Ctx.answerFn });
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, server.url(&buf, "/"));
            defer gpa.free(body);
            try testing.expectEqualStrings(text, body);
        }
    }.inSim, .{});
}

test "a body read through the caller's buffer is peeked as far as that buffer holds" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const body_len = 70_000;
            const Ctx = struct {
                fn answerFn(context: ?*anyopaque, _: Server.Request) Server.Answer {
                    const bytes: *const []const u8 = @ptrCast(@alignCast(context.?)); // safe: the test passes a pointer to its answer
                    return .{ .bytes = bytes.* };
                }
            };
            const head = std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{body_len});
            const answer = try gpa.alloc(u8, head.len + body_len);
            defer gpa.free(answer);
            @memcpy(answer[0..head.len], head);
            for (answer[head.len..], 0..) |*b, i| b.* = @truncate(i);
            const answer_slice: []const u8 = answer;
            const server = try Server.start(gpa, io, .{ .context = @ptrCast(@constCast(&answer_slice)), .answer = Ctx.answerFn });
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            var response = try client.send(io, .{ .url = server.url(&url_buf, "/") });
            defer response.deinit(io);
            const buffer = try gpa.alloc(u8, 64 << 10);
            defer gpa.free(buffer);
            const r = response.readerBuffered(io, buffer);
            // A pkt-line is up to 65520 bytes, read whole where it lies.
            const line = try r.peek(65520);
            try expect.equalSlices(u8, answer[head.len..][0..65520], line);
            try expect.equal(body_len, try r.discardRemaining());
            try expect.equal(@as(u32, 1), client.stats().in_use);
        }
    }.inSim, .{});
}

test "a response released with its body unread leaves the caller's buffer alone and keeps the connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // More than the connection's buffer holds, and under what a
            // release reads to keep the connection.
            const server = try Server.start(gpa, io, Server.fixed("HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n" ++ @as([40 << 10]u8, @splat('x'))));
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = server.url(&url_buf, "/");
            const buffer = try gpa.alloc(u8, 64 << 10);
            defer gpa.free(buffer);
            {
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                const r = response.readerBuffered(io, buffer);
                try testing.expect(std.mem.allEqual(u8, try r.take(1 << 10), 'x'));
                // The caller's again once its reads are done.
                @memset(buffer, '-');
            }
            try testing.expect(std.mem.allEqual(u8, buffer, '-'));
            const body = try get(&client, io, url);
            defer gpa.free(body);
            try expect.equal(40 << 10, body.len);
            try expect.equal(1, client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a range or a HEAD is asked for without a coding, whose bytes and length it would count instead" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var ranged = try client.send(io, .{ .url = server.url(&buf, "/object"), .headers = &.{.{ .name = "Range", .value = "bytes=10-" }} });
            ranged.deinit(io);
            var head = try client.send(io, .{ .method = .head, .url = server.url(&buf, "/object") });
            head.deinit(io);
            var plain = try client.send(io, .{ .url = server.url(&buf, "/object") });
            plain.deinit(io);
            const seen = try server.received(gpa);
            defer gpa.free(seen);
            var want_buf: [512]u8 = undefined;
            const want = try std.mem.print(&want_buf, "GET /object HTTP/1.1\r\nHost: 127.0.0.1:{0d}\r\nRange: bytes=10-\r\n\r\n" ++
                "HEAD /object HTTP/1.1\r\nHost: 127.0.0.1:{0d}\r\n\r\n" ++
                "GET /object HTTP/1.1\r\nHost: 127.0.0.1:{0d}\r\nAccept-Encoding: gzip, deflate, zstd, br\r\n\r\n", .{server.port});
            try testing.expectEqualStrings(want, seen);
        }
    }.inSim, .{});
}

test "a head longer than the connection's buffer is read, and one past the limit refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const pad: [40 << 10]u8 = @splat('b');
            const long = "HTTP/1.1 200 OK\r\nX-Pad: " ++ pad ++ "\r\nContent-Length: 2\r\n\r\nok";
            const body = try bodyOf(long, .{});
            defer gpa.free(body);
            try testing.expectEqualStrings("ok", body);
            const big: [70 << 10]u8 = @splat('b');
            const too_long = "HTTP/1.1 200 OK\r\nX-Pad: " ++ big ++ "\r\nContent-Length: 2\r\n\r\nok";
            try expect.failure(error.HttpProtocolError, bodyOf(too_long, .{}));
            try expect.failure(error.HttpProtocolError, bodyOf("HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n", .{}));
            try expect.failure(error.HttpProtocolError, bodyOf("HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\n", .{}));
        }
    }.inSim, .{});
}

/// Echo each request's body back, with its length.
fn echo(_: ?*anyopaque, request: Server.Request) Server.Answer {
    const S = struct {
        threadlocal var buf: [64 << 10]u8 = undefined;
    };
    const chunked = Server.headerValue(request.head, "transfer-encoding") != null;
    const answer = std.mem.print(&S.buf, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nX-Chunked: {}\r\n\r\n{s}", .{ request.body.len, chunked, request.body }) catch unreachable; // unreachable: the tests' bodies fit
    return .{ .bytes = answer };
}

test "a body from a reader goes with its length, or in chunks, and a short one is refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, .{ .answer = echo });
            defer server.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/upload");
            {
                var source: Io.Reader = .fixed("exactly this");
                var response = try client.send(io, .{ .method = .put, .url = url, .body = .{ .reader = .{ .reader = &source, .length = 12 } } });
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .unlimited);
                defer testing.allocator.free(body);
                try testing.expectEqualStrings("exactly this", body);
                try testing.expectEqualStrings("false", response.headers.get("x-chunked").?);
            }
            {
                var source: Io.Reader = .fixed("streamed to its end");
                var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .reader = .{ .reader = &source } } });
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .unlimited);
                defer testing.allocator.free(body);
                try testing.expect(std.mem.endsWith(u8, body, "streamed to its end\r\n0\r\n\r\n"));
                try testing.expectEqualStrings("true", response.headers.get("x-chunked").?);
            }
            var short: Io.Reader = .fixed("short");
            try expect.failure(error.BodyIncomplete, client.send(io, .{ .method = .put, .url = url, .body = .{ .reader = .{ .reader = &short, .length = 10 } } }));
            try expect.failure(error.InvalidBody, client.send(io, .{ .url = url, .body = .{ .streamed = .{} } }));
            try expect.equal(@as(u32, 0), client.stats().in_use);
        }
    }.inSim, .{});
}

test "a body the caller writes goes exactly at its length, or in chunks" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, .{ .answer = echo });
            defer server.stop();
            var client: Client = .init(testing.allocator, .{});
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/upload");
            {
                var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = 11 } } });
                defer out.deinit(io);
                try out.writer().writeAll("hello ");
                try out.writer().writeAll("world");
                var response = try out.finish(io);
                defer response.deinit(io);
                const body = try response.collect(testing.allocator, io, .unlimited);
                defer testing.allocator.free(body);
                try testing.expectEqualStrings("hello world", body);
            }
            {
                var out = try client.begin(io, .{ .method = .post, .url = url });
                defer out.deinit(io);
                for (0..100) |_| try out.writer().writeAll("0123456789");
                var response = try out.finish(io);
                defer response.deinit(io);
                try testing.expectEqualStrings("true", response.headers.get("x-chunked").?);
                try expect.failure(error.ExchangeOver, out.finish(io));
            }
            {
                var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = 3 } } });
                defer out.deinit(io);
                // Past the length: the write fails, and `finish` says why.
                try expect.failure(error.WriteFailed, writeAndFlush(out.writer(), "four"));
                try expect.failure(error.BodyTooLong, out.finish(io));
            }
            {
                var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = 3 } } });
                defer out.deinit(io);
                try out.writer().writeAll("tw");
                try expect.failure(error.BodyIncomplete, out.finish(io));
            }
            try expect.equal(@as(u32, 0), client.stats().in_use);
        }
    }.inSim, .{});
}

test "a body write a cancel stops is Canceled at finish, not a body cut short" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const server = try Server.start(gpa, test_io.io(), .{ .answer = echo });
            defer server.stop();
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/upload");
            // More than the body writer's buffer holds, so the write the cancel
            // stops is one `writeAll` makes, the head with it.
            const body = try gpa.alloc(u8, 256 << 10);
            defer gpa.free(body);
            @memset(body, 'x');
            const plan = [_]shakedown.IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .net_write, .n = 1 } }, .fault = .cancel, .times = 1 }};
            const faults = try shakedown.FaultIo.init(gpa, test_io.io(), .{ .plan = &plan });
            defer faults.deinit();
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(faults.io());
            var client: Client = .init(gpa, .{});
            defer client.deinit(io);
            var out = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = body.len } } });
            defer out.deinit(io);
            try expect.failure(error.WriteFailed, out.writer().writeAll(body));
            try expect.failure(error.Canceled, out.finish(io));
        }
    }.inSim, .{});
}

fn writeAndFlush(w: *Io.Writer, bytes: []const u8) Io.Writer.Error!void {
    try w.writeAll(bytes);
    try w.flush();
}

/// Answer the first request on a connection and close it; on the second,
/// read the request and close without a word.
fn closing(_: ?*anyopaque, request: Server.Request) Server.Answer {
    if (request.index == 0) return .{ .bytes = ok_answer, .close = std.mem.startsWith(u8, request.head, "GET /close") };
    return .{ .close = true };
}

test "a kept connection the server closed is noticed before it is used, or replaced when it fails" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, .{ .answer = closing });
            defer server.stop();
            var buf: [64]u8 = undefined;
            {
                // Closed while idle: the check before reuse sees its end.
                var client: Client = .init(testing.allocator, .{});
                defer client.deinit(io);
                for (0..3) |_| {
                    const body = try get(&client, io, server.url(&buf, "/close"));
                    testing.allocator.free(body);
                    try io.sleep(.fromMilliseconds(20), .awake);
                }
                try expect.equal(@as(u64, 3), client.stats().connections_opened);
                try expect.equal(@as(u64, 0), client.stats().reused);
            }
            {
                // Closed after the request arrived, with no answer: a GET goes
                // again on a new connection; a POST does not, with a body or
                // without.
                var client: Client = .init(testing.allocator, .{});
                defer client.deinit(io);
                const first = try get(&client, io, server.url(&buf, "/keep"));
                testing.allocator.free(first);
                const again = try get(&client, io, server.url(&buf, "/keep"));
                testing.allocator.free(again);
                try expect.equal(@as(u64, 2), client.stats().connections_opened);
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = .post, .url = server.url(&buf, "/keep"), .body = .{ .bytes = "x" } }));
                const kept = try get(&client, io, server.url(&buf, "/keep"));
                testing.allocator.free(kept);
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = .post, .url = server.url(&buf, "/keep") }));
                const seen = try server.received(testing.allocator);
                defer testing.allocator.free(seen);
                try expect.equal(@as(usize, 2), std.mem.count(u8, seen, "POST /keep"));
                try expect.equal(@as(u32, 0), client.stats().in_use);
            }
        }
    }.inSim, .{});
}

test "an answer that stops coming is given up on at the activity timeout, and its connection not kept" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixedAnswer(.{ .silent = true }));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .timeouts = .{ .activity = .fromMilliseconds(100) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            var diagnostics: Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = server.url(&buf, "/"), .diagnostics = &diagnostics }));
            try expect.equal(Diagnostics.Timeout.activity, diagnostics.timeout.?);
            try expect.equal(Diagnostics.Stage.head, diagnostics.stage);
            const stats = client.stats();
            try expect.equal(@as(u32, 0), stats.idle);
            try expect.equal(@as(u32, 0), stats.in_use);
        }
    }.inSim, .{});
}

/// An `Io` with no task to spare.
const Serial = shakedown.Layer(u8, .{
    .concurrent = struct {
        fn concurrent(_: ?*anyopaque, _: usize, _: std.mem.Alignment, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque, *anyopaque) void) Io.ConcurrentError!*Io.AnyFuture {
            return error.ConcurrencyUnavailable;
        }
    }.concurrent,
    .groupConcurrent = struct {
        fn groupConcurrent(_: ?*anyopaque, _: *Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.groupConcurrent,
});

test "with no task to spare, reads are bounded by the Io where it can" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const server = try Server.start(testing.allocator, test_io.io(), Server.fixedAnswer(.{ .silent = true }));
            defer server.stop();
            var serial: Serial = .init(test_io.io(), 0);
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(serial.io());
            var client: Client = .init(testing.allocator, .{ .timeouts = .{ .activity = .fromMilliseconds(100) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            try expect.failure(error.TimedOut, client.send(io, .{ .url = server.url(&buf, "/") }));
        }
    }.inSim, .{});
}

test "tasks sending at once through one client share the connections it keeps" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .pool = .{ .max_idle_per_route = 4 }, .timeouts = .{ .connect = .fromSeconds(10), .activity = .fromSeconds(10) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/");
            const Task = struct {
                fn run(c: *Client, u: []const u8, out: *anyerror!void) void {
                    out.* = each(c, u);
                }
                fn each(c: *Client, u: []const u8) !void {
                    for (0..5) |_| {
                        const body = try get(c, test_io.io(), u);
                        defer testing.allocator.free(body);
                        if (!std.mem.eql(u8, body, "ok")) return error.TestUnexpectedResult;
                    }
                }
            };
            var group: Io.Group = .init;
            defer group.cancel(io);
            var results: [4]anyerror!void = undefined;
            for (&results) |*out| group.concurrent(io, Task.run, .{ &client, url, out }) catch return error.SkipZigTest;
            try group.await(io);
            for (results) |r| try r;
            try testing.expect(client.stats().connections_opened <= 4);
            try testing.expect(client.stats().idle <= 4);
        }
    }.inSim, .{});
}

test "a request on a warm client allocates nothing" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try Server.start(testing.allocator, io, Server.fixed(ok_answer));
            defer server.stop();
            var counting: shakedown.alloc.Counting = .init(testing.allocator);
            var client: Client = .init(counting.allocator(), .{ .timeouts = .{ .activity = .fromSeconds(30) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = server.url(&buf, "/");
            var body: [8]u8 = undefined;
            for (0..53) |i| {
                if (i == 3) counting = .{ .child = counting.child, .live_bytes = counting.live_bytes };
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                const n = try response.reader(io).readSliceShort(&body);
                try testing.expectEqualStrings("ok", body[0..n]);
            }
            try expect.equal(@as(u64, 0), counting.allocations);
            try expect.equal(@as(u64, 0), counting.frees);
        }
    }.inSim, .{});
}

/// Counts the socket operations an `Io` is asked for.
const Counted = struct {
    reads: std.atomic.Value(u32) = .init(0),
    writes: std.atomic.Value(u32) = .init(0),
    polls: std.atomic.Value(u32) = .init(0),

    const L = shakedown.Layer(Counted, .{ .operate = operate, .batchAwaitConcurrent = batchAwaitConcurrent });

    fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const l = L.of(userdata);
        switch (op) {
            .net_read => _ = l.state.reads.fetchAdd(1, .monotonic),
            .net_write => _ = l.state.writes.fetchAdd(1, .monotonic),
            else => {},
        }
        return l.base.vtable.operate(l.base.userdata, op);
    }

    fn batchAwaitConcurrent(userdata: ?*anyopaque, b: *Io.Batch, timeout: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
        const l = L.of(userdata);
        _ = l.state.polls.fetchAdd(1, .monotonic);
        return l.base.vtable.batchAwaitConcurrent(l.base.userdata, b, timeout);
    }
};

test "a small exchange on a kept connection is one write and one read, and a look at the socket that waits for nothing" {
    // The system's peek, past the `Io`: on the system's sockets, in the conformance suite.
    const server = try Server.start(testing.allocator, test_io.io(), Server.fixed(ok_answer));
    defer server.stop();
    var counted: Counted.L = .init(test_io.io(), .{});
    const io = counted.io();
    var client: Client = .init(testing.allocator, .{});
    defer client.deinit(io);
    var buf: [64]u8 = undefined;
    const url = server.url(&buf, "/");
    for (0..11) |i| {
        if (i == 1) counted.state = .{};
        var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "a body sent with its head" } });
        defer response.deinit(io);
        var body: [8]u8 = undefined;
        _ = try response.reader(io).readSliceShort(&body);
    }
    try expect.equal(@as(u32, 10), counted.state.writes.load(.monotonic));
    try expect.equal(@as(u32, 10), counted.state.reads.load(.monotonic));
    // The look is a `recv` that peeks, past the `Io`; Windows has none, and
    // asks the `Io` instead.
    try expect.equal(@as(u32, if (builtin.target.os.tag == .windows) 10 else 0), counted.state.polls.load(.monotonic));
}

test "a request through an HTTP proxy is sent whole, and the proxy's Digest challenge answered" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixed(ok_answer));
            defer server.stop();
            const proxy = try TestProxy.start(gpa, io, .{ .credential = "user:secret", .scheme = .digest });
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var proxy_url: [64]u8 = undefined;
            var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://user:secret@127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, server.url(&buf, "/repo.git/info/refs"));
            defer gpa.free(body);
            try testing.expectEqualStrings("ok", body);
            const log = try proxy.lines(gpa);
            defer gpa.free(log);
            var want_buf: [256]u8 = undefined;
            const want = try std.mem.print(&want_buf, "GET http://127.0.0.1:{d}/repo.git/info/refs HTTP/1.1 [none]\nGET http://127.0.0.1:{d}/repo.git/info/refs HTTP/1.1 [Digest]\n", .{ server.port, server.port });
            try testing.expectEqualStrings(want, log);
        }
    }.inSim, .{});
}

/// Asks for a Digest answer, and takes one made over the target it was sent.
fn digestTarget(_: ?*anyopaque, request: Server.Request) Server.Answer {
    const given = Server.headerValue(request.head, "authorization") orelse
        return .{ .bytes = "HTTP/1.1 401 No\r\nWWW-Authenticate: Digest realm=\"r\", qop=\"auth\", nonce=\"n\"\r\nContent-Length: 0\r\n\r\n" };
    var words = std.mem.splitScalar(u8, request.head, ' ');
    _ = words.first();
    const target = words.next() orelse "";
    const name = "uri=\"";
    const at = std.mem.find(u8, given, name) orelse return .{ .bytes = "HTTP/1.1 400 No\r\nContent-Length: 0\r\n\r\n" };
    if (!std.mem.startsWith(u8, given[at + name.len ..], target)) return .{ .bytes = "HTTP/1.1 400 No\r\nContent-Length: 0\r\n\r\n" };
    return .{ .bytes = ok_answer };
}

fn fillMufasa(_: Io, _: *Credentials, _: Credentials.Query) Credentials.FillError!?Credentials.Secret {
    return .{ .password = .{ .user = "Mufasa", .password = "Circle of Life" } };
}

test "a Digest answer, a server's or a proxy's, is made over the target sent, however long it is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            // Each byte past ASCII is three as it is sent: 3 KiB.
            var path: [1 + 2 * 512]u8 = undefined;
            path[0] = '/';
            for (0..512) |i| path[1 + 2 * i ..][0..2].* = "\u{e9}".*;
            var url_buf: [64 + path.len]u8 = undefined;

            const server = try Server.start(gpa, io, .{ .answer = digestTarget });
            defer server.stop();
            var filling: Credentials = .{ .fillFn = fillMufasa };
            var direct: Client = .init(gpa, .{ .credentials = &filling });
            defer direct.deinit(io);
            const from_server = try get(&direct, io, server.url(&url_buf, &path));
            defer gpa.free(from_server);
            try testing.expectEqualStrings("ok", from_server);

            const plain = try Server.start(gpa, io, Server.fixed(ok_answer));
            defer plain.stop();
            const proxy = try TestProxy.start(gpa, io, .{ .credential = "user:secret", .scheme = .digest });
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var proxy_url: [64]u8 = undefined;
            var proxied: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://user:secret@127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
            defer proxied.deinit(io);
            const through = try get(&proxied, io, plain.url(&url_buf, &path));
            defer gpa.free(through);
            try testing.expectEqualStrings("ok", through);
        }
    }.inSim, .{});
}

/// Takes each of its proxies in turn.
const InTurn = struct {
    chooser: Proxy.Chooser = .{ .chooseFn = choose },
    proxies: [2]Proxy,
    asked: usize = 0,

    fn choose(chooser: *Proxy.Chooser, _: Io, _: url_mod.Url) ?*const Proxy {
        const t: *InTurn = @alignCast(@fieldParentPtr("chooser", chooser));
        defer t.asked += 1;
        return &t.proxies[t.asked % t.proxies.len];
    }
};

test "a chosen proxy that asks for credentials is the one they go to" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixed(ok_answer));
            defer server.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var turns: InTurn = .{ .proxies = undefined };
            var started: [2]*TestProxy = undefined;
            var running: usize = 0;
            defer for (started[0..running]) |proxy| proxy.stop();
            for (&started, &turns.proxies) |*proxy, *named| {
                proxy.* = try TestProxy.start(gpa, io, .{ .credential = "user:secret", .scheme = .digest });
                running += 1;
                var proxy_url: [64]u8 = undefined;
                named.* = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://user:secret@127.0.0.1:{d}", .{proxy.*.port}), .lowercase);
            }
            var client: Client = .init(gpa, .{ .proxy = .{ .chosen = &turns.chooser } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const body = try get(&client, io, server.url(&buf, "/"));
            defer gpa.free(body);
            try testing.expectEqualStrings("ok", body);
            for (started, [_]usize{ 2, 0 }) |proxy, requests| {
                const log = try proxy.lines(gpa);
                defer gpa.free(log);
                try expect.equal(requests, std.mem.count(u8, log, "\n"));
            }
        }
    }.inSim, .{});
}

test "a host with a forbidden domain code point is refused before it reaches an HTTP proxy" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const proxy = try TestProxy.start(gpa, io, .{});
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var proxy_url: [64]u8 = undefined;
            var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&proxy_url, "http://127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
            defer client.deinit(io);
            // Through a proxy no name is looked up here, so the host would go to it as written.
            // Each of the URL Standard's forbidden domain code points is refused, by url.parse
            // or by the check after IDNA; `/`, `?` and `#` end the authority, never in a host.
            for (0..0x80) |i| {
                const c: u8 = @intCast(i);
                if (!url_mod.forbiddenDomainCodePoint(c) or std.mem.findScalar(u8, "/?#", c) != null) continue;
                var host_url: [32]u8 = undefined;
                const text = try std.mem.print(&host_url, "http://a{c}b.example/", .{c});
                expect.failure(error.InvalidUrl, client.send(io, .{ .url = text })) catch |err| {
                    std.debug.print("host with 0x{x:0>2} taken\n", .{c});
                    return err;
                };
            }
            try expect.equal(@as(u64, 0), proxy.accepted.load(.monotonic).raw());
        }
    }.inSim, .{});
}

test "a proxy is refused by name: schemes not spoken, a refusal, credentials refused" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            var url_buf: [96]u8 = undefined;
            {
                const proxy = try TestProxy.start(gpa, io, .{ .credential = "a:b", .challenge = "Negotiate, NTLM" });
                defer proxy.stop();
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "http://a:b@127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(error.ProxyAuthMethodUnsupported, client.send(io, .{ .url = "https://git.test/", .diagnostics = &diagnostics }));
                try testing.expectEqualStrings("Negotiate, NTLM", diagnostics.proxy_offered.slice());
                try expect.equal(@as(?u16, 407), diagnostics.proxy_status);
                diagnostics = .{};
                try expect.failure(error.ProxyAuthMethodUnsupported, client.send(io, .{ .url = "http://git.test/", .diagnostics = &diagnostics }));
                try testing.expectEqualStrings("Negotiate, NTLM", diagnostics.proxy_offered.slice());
                try expect.equal(@as(u32, 0), client.stats().in_use);
            }
            {
                const proxy = try TestProxy.start(gpa, io, .{ .refuse = 403 });
                defer proxy.stop();
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(error.ProxyRefused, client.send(io, .{ .url = "https://git.test/", .diagnostics = &diagnostics }));
                try expect.equal(@as(?u16, 403), diagnostics.proxy_status);
                try expect.equal(Diagnostics.Stage.tunnel, diagnostics.stage);
            }
            {
                const proxy = try TestProxy.start(gpa, io, .{ .kind = .socks, .credential = "user:right" });
                defer proxy.stop();
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "socks5h://user:wrong@127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
                defer client.deinit(io);
                try expect.failure(error.ProxyAuthenticationRequired, client.send(io, .{ .url = "http://git.test/" }));
            }
        }
    }.inSim, .{});
}

test "SOCKS 4, 4a, 5 and 5h reach the server, looking the name up where each says" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            const server = try Server.start(gpa, io, Server.fixed(ok_answer));
            defer server.stop();
            const proxy = try TestProxy.start(gpa, io, .{ .kind = .socks });
            defer proxy.stop();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            for ([_][]const u8{ "socks4", "socks4a", "socks5", "socks5h" }) |scheme| {
                var url_buf: [96]u8 = undefined;
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "{s}://127.0.0.1:{d}", .{ scheme, proxy.port }), .lowercase) } });
                defer client.deinit(io);
                var target_buf: [64]u8 = undefined;
                const body = get(&client, io, try std.mem.print(&target_buf, "http://localhost:{d}/", .{server.port})) catch |err| {
                    if (err == error.ConcurrencyUnavailable) return error.SkipZigTest;
                    return err;
                };
                defer gpa.free(body);
                try testing.expectEqualStrings("ok", body);
            }
            const log = try proxy.lines(gpa);
            defer gpa.free(log);
            // SOCKS4 sends an IPv4 address; 4a and 5h send the name; 5 sends
            // the name's first IPv6 address, else its first.
            var lines = std.mem.splitScalar(u8, log, '\n');
            try testing.expect(std.mem.startsWith(u8, lines.next().?, "SOCKS 4 127.0.0.1:"));
            try testing.expect(std.mem.startsWith(u8, lines.next().?, "SOCKS 4 localhost:"));
            const five = lines.next().?;
            try testing.expect(std.mem.startsWith(u8, five, "SOCKS 5 127.0.0.1:") or std.mem.startsWith(u8, five, "SOCKS 5 [::1]:"));
            try testing.expect(std.mem.startsWith(u8, lines.next().?, "SOCKS 5 localhost:"));
        }
    }.inSim, .{});
}

test "a SOCKS5 refusal is named by its reply code, which the diagnostics keep" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            // RFC 1928's codes, 1 to 8: a general failure, not allowed, network and
            // host unreachable, connection refused, TTL expired, command and
            // address type not supported.
            const errors = [_]Client.SendError{ error.ProxyRefused, error.ProxyRefused, error.ProxyHostUnreachable, error.ProxyHostUnreachable, error.ProxyRefused, error.ProxyHostUnreachable, error.ProxyRefused, error.ProxyAddressUnsupported };
            for (errors, 1..) |expected, code| {
                const proxy = try TestProxy.start(gpa, io, .{ .kind = .socks, .reply = @intCast(code) });
                defer proxy.stop();
                var url_buf: [64]u8 = undefined;
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "socks5h://127.0.0.1:{d}", .{proxy.port}), .lowercase) } });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(expected, client.send(io, .{ .url = "http://git.test/", .diagnostics = &diagnostics }));
                try expect.equal(@as(?u16, @intCast(code)), diagnostics.proxy_status);
                try expect.equal(Diagnostics.Stage.tunnel, diagnostics.stage);
                try expect.equal(@as(u32, 0), client.stats().in_use);
            }
        }
    }.inSim, .{});
}

test "a SOCKS negotiation that stalls is given up on at the connect timeout, and at the handshake timeout" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const cases = [_]struct { Timeouts, Diagnostics.Timeout }{
                .{ .{ .connect = .fromMilliseconds(50) }, .connect },
                .{ .{ .handshake = .fromMilliseconds(50) }, .handshake },
            };
            for (cases) |case| {
                const proxy = try TestProxy.start(gpa, io, .{ .kind = .socks, .stall = true });
                defer proxy.stop();
                var url_buf: [64]u8 = undefined;
                var client: Client = .init(gpa, .{
                    .proxy = .{ .fixed = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "socks5h://127.0.0.1:{d}", .{proxy.port}), .lowercase) },
                    .timeouts = case[0],
                });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(error.TimedOut, client.send(io, .{ .url = "http://git.test/", .diagnostics = &diagnostics }));
                try expect.equal(@as(?Diagnostics.Timeout, case[1]), diagnostics.timeout);
            }
        }
    }.inSim, .{});
}

/// A resolver that never answers.
const Unanswering = struct {
    const Resolver = @import("../net/Resolver.zig");

    resolving: Resolver.Interface = .{ .lookupFn = lookup },

    fn lookup(io: Io, _: *Resolver.Interface, _: []const u8, _: u16, _: ?Io.net.IpAddress.Family, _: []Io.net.IpAddress) Resolver.LookupError![]Io.net.IpAddress {
        io.sleep(.fromSeconds(60), .awake) catch return error.Canceled;
        return error.UnknownHostName;
    }
};

test "a SOCKS proxy's target looked up here is given up on at the limit there is, by its name" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const gpa = testing.allocator;
            const io = test_io.io();
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const proxy = try TestProxy.start(gpa, io, .{ .kind = .socks });
            defer proxy.stop();
            var url_buf: [64]u8 = undefined;
            const through = try Proxy.parse(arena.allocator(), try std.mem.print(&url_buf, "socks5://127.0.0.1:{d}", .{proxy.port}), .lowercase);
            const limit: Io.Duration = .fromMilliseconds(50);
            const cases = [_]struct { Timeouts, Io.Timeout, Diagnostics.Timeout }{
                .{ .{ .connect = limit }, .none, .connect },
                .{ .{ .connect = null, .handshake = limit }, .none, .handshake },
                .{ .{ .connect = null, .handshake = null }, .{ .duration = .{ .raw = limit, .clock = .awake } }, .deadline },
            };
            for (cases) |case| {
                var names: Unanswering = .{};
                var client: Client = .init(gpa, .{ .proxy = .{ .fixed = through }, .resolver = .{ .interface = &names.resolving }, .timeouts = case[0] });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                try expect.failure(error.TimedOut, client.send(io, .{ .url = "http://git.test/", .timeout = case[1], .diagnostics = &diagnostics }));
                try expect.equal(@as(?Diagnostics.Timeout, case[2]), diagnostics.timeout);
            }
        }
    }.inSim, .{});
}

test "an origin that is not reached in time says which limit it was, by http and by https" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const limit: Io.Duration = .fromMilliseconds(50);
            for ([_][]const u8{ "http://git.test/", "https://git.test/" }) |url| for ([_]Diagnostics.Timeout{ .connect, .deadline }) |kind| {
                var names: Unanswering = .{};
                var client: Client = .init(testing.allocator, .{ .resolver = .{ .interface = &names.resolving }, .timeouts = .{ .connect = if (kind == .connect) limit else null } });
                defer client.deinit(io);
                var diagnostics: Diagnostics = .{};
                const timeout: Io.Timeout = if (kind == .deadline) .{ .duration = .{ .raw = limit, .clock = .awake } } else .none;
                try expect.failure(error.TimedOut, client.send(io, .{ .url = url, .timeout = timeout, .diagnostics = &diagnostics }));
                try expect.equal(@as(?Diagnostics.Timeout, kind), diagnostics.timeout);
            };
        }
    }.inSim, .{});
}

/// One HTTP/2 client's memory, for a test's raw peer.
const RawH2 = struct {
    const wire = @import("uplink.wire");
    const h2 = wire.h2;
    const hpack = wire.hpack;

    streams: [8]h2.Connection.Stream = @splat(.{}),
    block: [4096]u8 = undefined,
    field_bytes: [4096]u8 = undefined,
    fields: [32]hpack.Field = undefined,
    db: [hpack.Table.bytesFor(4096)]u8 = undefined,
    de: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,
    eb: [hpack.Table.bytesFor(4096)]u8 = undefined,
    ee: [hpack.Table.entriesFor(4096)]hpack.Table.Entry = undefined,

    fn memory(m: *RawH2) h2.Connection.Memory {
        return .{ .streams = &m.streams, .block = &m.block, .field_bytes = &m.field_bytes, .fields = &m.fields, .decoder_bytes = &m.db, .decoder_entries = &m.de, .encoder_bytes = &m.eb, .encoder_entries = &m.ee };
    }
};

const Answered = struct {
    var done: std.atomic.Value(bool) = .init(false);

    fn get(client: *Client, url: []const u8) void {
        const io = test_io.io();
        var response = client.send(io, .{ .url = url }) catch return;
        defer response.deinit(io);
        if (response.status == .ok) done.store(true, .release);
    }

    fn upload(client: *Client, url: []const u8, body: []const u8) void {
        const io = test_io.io();
        var response = client.send(io, .{ .url = url, .method = .post, .body = .{ .bytes = body } }) catch return;
        response.deinit(io);
    }
};

test "an HTTP/2 response is read while another request's body waits on a server that reads nothing" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const h2 = RawH2.h2;
            Answered.done.store(false, .release);
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var url_one: [64]u8 = undefined;
            var url_up: [64]u8 = undefined;
            const one = try std.mem.print(&url_one, "http://127.0.0.1:{d}/one", .{listener.socket.address.getPort()});
            const up = try std.mem.print(&url_up, "http://127.0.0.1:{d}/up", .{listener.socket.address.getPort()});

            // The first request opens the connection and waits for its answer.
            var getting = io.concurrent(Answered.get, .{ &client, one }) catch return error.SkipZigTest;
            defer getting.cancel(io);
            const peer = try listener.accept(io);
            defer peer.close(io);

            // A server with every window open as wide as it goes: it reads up to
            // the first request's head, then nothing more.
            var mem: RawH2 = .{};
            var proto: h2.Connection = .init(.server, .{ .initial_window_size = std.math.maxInt(u31) }, .{ .connection_window = h2.Connection.Limits.max_window }, mem.memory());
            var rbuf: [64 << 10]u8 = undefined;
            var pr = peer.reader(io, &rbuf);
            var wbuf: [4096]u8 = undefined;
            var pw = peer.writer(io, &wbuf);
            const r = &pr.interface;
            const w = &pw.interface;
            try testing.expect(proto.checkPreface(try r.peek(h2.preface.len)));
            r.toss(h2.preface.len);
            try proto.start(w);
            try w.flush();
            while (true) {
                const head = h2.Head.parse((try r.peek(h2.head_len))[0..h2.head_len]);
                const whole = h2.head_len + @as(usize, head.len);
                const event = try proto.receive(w, head, (try r.peek(whole))[h2.head_len..]);
                r.toss(whole);
                if (event) |e| if (e == .headers) break;
            }
            try w.flush();

            // The second request's body is far more than the socket buffers hold:
            // its writes wait from here on.
            const body = try testing.allocator.alloc(u8, 64 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var uploading = io.concurrent(Answered.upload, .{ &client, up, body }) catch return error.SkipZigTest;
            defer uploading.cancel(io);
            try io.sleep(.fromMilliseconds(300), .awake);

            // The first request's answer comes, and is read all the same.
            const status = [_]RawH2.hpack.Field{.{ .name = ":status", .value = "200" }};
            var scratch: [256]u8 = undefined;
            try proto.writeHeaders(w, 1, &status, true, &scratch);
            try w.flush();
            var waited: u32 = 0;
            while (!Answered.done.load(.acquire) and waited < 1000) : (waited += 1) try io.sleep(.fromMilliseconds(10), .awake);
            try testing.expect(Answered.done.load(.acquire));
        }
    }.inSim, .{});
}

/// An HTTP/2 server of raw frames: what the test says, when it says it, its
/// protocol state kept as a server's is.
const RawServer = struct {
    const h2 = RawH2.h2;
    const hpack = RawH2.hpack;

    stream: Io.net.Stream,
    proto: h2.Connection,
    reader: Io.net.Stream.Reader,
    writer: Io.net.Stream.Writer,
    /// The last frame, still in the reader: its event's bytes are the reader's.
    taken: usize = 0,
    memory: RawH2 = .{},
    read_buffer: [64 << 10]u8 = undefined,
    write_buffer: [4096]u8 = undefined,

    /// Take `listener`'s next connection and its preface, and say `settings`.
    fn accept(s: *RawServer, listener: *Io.net.Server, settings: h2.Settings) !void {
        return s.acceptWithin(listener, settings, .{});
    }

    /// `accept`, with the protocol's state kept within `limits`.
    fn acceptWithin(s: *RawServer, listener: *Io.net.Server, settings: h2.Settings, limits: h2.Connection.Limits) !void {
        const io = test_io.io();
        const stream = try listener.accept(io);
        errdefer stream.close(io);
        s.* = .{ .stream = stream, .proto = undefined, .reader = undefined, .writer = undefined };
        s.reader = stream.reader(io, &s.read_buffer);
        s.writer = stream.writer(io, &s.write_buffer);
        s.proto = .init(.server, settings, limits, s.memory.memory());
        const r = &s.reader.interface;
        try testing.expect(s.proto.checkPreface(try r.peek(h2.preface.len)));
        r.toss(h2.preface.len);
        try s.proto.start(&s.writer.interface);
        try s.writer.interface.flush();
    }

    fn close(s: *RawServer) void {
        s.stream.close(test_io.io());
    }

    /// Read a frame: what it says, or null when that is nothing. Data is
    /// left for the test to give back.
    fn next(s: *RawServer) !?h2.Connection.Event {
        const r = &s.reader.interface;
        const w = &s.writer.interface;
        r.toss(s.taken);
        s.taken = 0;
        const head = h2.Head.parse((try r.peek(h2.head_len))[0..h2.head_len]);
        const whole = h2.head_len + @as(usize, head.len);
        const event = try s.proto.receive(w, head, (try r.peek(whole))[h2.head_len..]);
        s.taken = whole;
        try w.flush();
        return event;
    }

    /// Read to the next request's head: its stream.
    fn request(s: *RawServer) !u31 {
        while (true) if (try s.next()) |event| if (event == .headers) return event.headers.stream;
    }

    /// Send a head of `fields` on `id`.
    fn respond(s: *RawServer, id: u31, fields: []const hpack.Field, last: bool) !void {
        var scratch: [1024]u8 = undefined;
        try s.proto.writeHeaders(&s.writer.interface, id, fields, last, &scratch);
        try s.writer.interface.flush();
    }

    /// Send a frame as it is, whatever the protocol says of it.
    fn frame(s: *RawServer, frame_type: h2.FrameType, flags: u8, id: u31, payload: []const u8) !void {
        try h2.writeFrame(&s.writer.interface, .{ .len = @intCast(payload.len), .type = frame_type, .flags = flags, .stream = id }, &.{payload});
        try s.writer.interface.flush();
    }
};

/// A request on a task of its own, and what came of it.
const Sending = struct {
    const Request = @import("Request.zig");

    status: ?std.http.Status = null,
    body_len: usize = 0,
    failure: ?anyerror = null,

    fn run(s: *Sending, client: *Client, request: Request) void {
        s.exchange(client, request) catch |err| {
            s.failure = err;
        };
    }

    fn exchange(s: *Sending, client: *Client, request: Request) !void {
        const io = test_io.io();
        var response = try client.send(io, request);
        defer response.deinit(io);
        s.status = response.status;
        const body = try response.collect(testing.allocator, io, .limited(16 << 20));
        defer testing.allocator.free(body);
        s.body_len = body.len;
    }
};

test "an HTTP/2 response that declares a body and ends without it fails its request alone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            // One attempt: what comes of it is what the request reports.
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const head = [_]RawH2.hpack.Field{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "5" } };
            var short: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &short, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            var server: RawServer = undefined;
            try server.accept(&listener, .{});
            defer server.close();
            try server.respond(try server.request(), &head, true);
            sending.await(io);
            try expect.equal(error.ConnectionFailed, short.failure.?);
            // A `HEAD`'s answer says the length its body would have had.
            var whole: Sending = .{};
            var asking = io.concurrent(Sending.run, .{ &whole, &client, .{ .url = url, .method = .head } }) catch return error.SkipZigTest;
            defer asking.cancel(io);
            try server.respond(try server.request(), &head, true);
            asking.await(io);
            try expect.equal(std.http.Status.ok, whole.status.?);
        }
    }.inSim, .{});
}

test "an HTTP/2 body whose bytes go slowly is not given up on as its window shuts" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none, .timeouts = .{ .activity = .fromSeconds(1) } });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const window = 512 << 10;
            const body = try testing.allocator.alloc(u8, window + (100 << 10));
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var sent: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &sent, &client, .{ .url = url, .method = .post, .body = .{ .bytes = body } } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try server.acceptWithin(&listener, .{ .initial_window_size = window }, .{});
            defer server.close();
            const id = try server.request();

            // Read by the piece from here on, forty KiB in a second: a write
            // of what the client gathers takes longer than its wait may.
            const socket_buffer = 256 << 10; // the simulated network's
            var piece: [8 << 10]u8 = undefined;
            var from = server.stream.reader(io, &.{});
            var read: usize = server.reader.interface.bufferedLen() - server.taken;
            // The rest of the window is in the buffer when this much is
            // read, and the client waits for more of it, half a second.
            while (read < window - socket_buffer + (24 << 10)) {
                try io.sleep(.fromMilliseconds(200), .awake);
                read += try from.interface.readSliceShort(&piece);
            }
            try server.frame(.window_update, 0, id, &.{ 0, 16, 0, 0 });
            while (read < body.len) read += try from.interface.readSliceShort(piece[0..@min(piece.len, body.len - read)]);
            try server.respond(id, &.{.{ .name = ":status", .value = "200" }}, true);
            sending.await(io);
            try expect.equal(@as(?anyerror, null), sent.failure);
            try expect.equal(std.http.Status.ok, sent.status.?);
        }
    }.inSim, .{});
}

test "an HTTP/2 request canceled while its body is written is Canceled alone" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});

            // The first request opens the connection, and reads it for all.
            var first: Sending = .{};
            var reading = io.concurrent(Sending.run, .{ &first, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer reading.cancel(io);
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try server.acceptWithin(&listener, .{ .initial_window_size = std.math.maxInt(u31) }, .{ .connection_window = RawServer.h2.Connection.Limits.max_window });
            defer server.close();
            const id = try server.request();

            // The server reads nothing more: a body of far more than the
            // socket's buffers hold is stopped in the middle of its write.
            const body = try testing.allocator.alloc(u8, 64 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var second: Sending = .{};
            var writing = io.concurrent(Sending.run, .{ &second, &client, .{ .url = url, .method = .post, .body = .{ .bytes = body } } }) catch return error.SkipZigTest;
            defer writing.cancel(io);
            try io.sleep(.fromMilliseconds(300), .awake);
            // The third waits for its answer.
            var third: Sending = .{};
            var waiting = io.concurrent(Sending.run, .{ &third, &client, .{ .url = url, .method = .post, .body = .{ .bytes = "small" } } }) catch return error.SkipZigTest;
            defer waiting.cancel(io);
            try io.sleep(.fromMilliseconds(300), .awake);

            writing.cancel(io);
            try expect.equal(error.Canceled, second.failure.?);
            // Part of a frame may have gone: the connection is over for the
            // request that waits, which no one canceled.
            waiting.await(io);
            try expect.equal(error.ConnectionFailed, third.failure.?);
            // What the server sends is read still, a frame that comes in two
            // reads as well.
            const head = [_]RawH2.hpack.Field{.{ .name = ":status", .value = "204" }};
            var scratch: [256]u8 = undefined;
            var frame_bytes: [256]u8 = undefined;
            var frame: Io.Writer = .fixed(&frame_bytes);
            try server.proto.writeHeaders(&frame, id, &head, true, &scratch);
            const w = &server.writer.interface;
            try w.writeAll(frame.buffered()[0..RawServer.h2.head_len]);
            try w.flush();
            try io.sleep(.fromMilliseconds(50), .awake);
            try w.writeAll(frame.buffered()[RawServer.h2.head_len..]);
            try w.flush();
            reading.await(io);
            try expect.equal(@as(?anyerror, null), first.failure);
            try expect.equal(std.http.Status.no_content, first.status.?);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Every window as wide as it goes, for a server that reads nothing more: what
/// stops a body is the socket's buffers alone.
fn acceptWide(server: *RawServer, listener: *Io.net.Server) !void {
    try server.acceptWithin(listener, .{ .initial_window_size = std.math.maxInt(u31), .enable_connect_protocol = true }, .{ .connection_window = RawServer.h2.Connection.Limits.max_window });
}

/// A wait of 300 ms from when the request is sent.
const soon: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(300), .clock = .awake } };

test "a request's timeout ends an HTTP/2 write its server does not take" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            // No timeout but the request's.
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .timeouts = .{} });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const body = try testing.allocator.alloc(u8, 8 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            const started = Io.Clock.awake.now(io);
            var diagnostics: Diagnostics = .{};
            var sent: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &sent, &client, .{ .url = url, .method = .post, .body = .{ .bytes = body }, .timeout = soon, .diagnostics = &diagnostics } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try acceptWide(server, &listener);
            defer server.close();
            sending.await(io);
            const took = started.durationTo(Io.Clock.awake.now(io));
            try expect.equal(error.TimedOut, sent.failure.?);
            try expect.equal(@as(?Diagnostics.Timeout, .deadline), diagnostics.timeout);
            try testing.expect(took.nanoseconds >= 300 * std.time.ns_per_ms);
            try testing.expect(took.nanoseconds < std.time.ns_per_s);
            try expect.equal(0, client.stats().in_use);
        }
    }.inSim, .{});
}

test "requests on an HTTP/2 connection that another's timeout ended in a write fail with it, or go again as they may" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});

            // The first request opens the connection, and reads it for all.
            var first: Sending = .{};
            var reading = io.concurrent(Sending.run, .{ &first, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer reading.cancel(io);
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try acceptWide(server, &listener);
            defer server.close();
            _ = try server.request();

            const body = try testing.allocator.alloc(u8, 8 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            var second: Sending = .{};
            var writing = io.concurrent(Sending.run, .{ &second, &client, .{ .url = url, .method = .post, .body = .{ .bytes = body }, .timeout = soon } }) catch return error.SkipZigTest;
            defer writing.cancel(io);
            try io.sleep(.fromMilliseconds(100), .awake);
            // These two wait for their answers, one that may go again among
            // them.
            var third: Sending = .{};
            var waiting = io.concurrent(Sending.run, .{ &third, &client, .{ .url = url, .method = .post, .body = .{ .bytes = "small" } } }) catch return error.SkipZigTest;
            defer waiting.cancel(io);
            var fourth: Sending = .{};
            var again = io.concurrent(Sending.run, .{ &fourth, &client, .{ .url = url, .retries = .{ .max_attempts = 1 } } }) catch return error.SkipZigTest;
            defer again.cancel(io);

            writing.await(io);
            try expect.equal(error.TimedOut, second.failure.?);
            waiting.await(io);
            try expect.equal(error.ConnectionFailed, third.failure.?);
            reading.await(io);
            try expect.equal(error.ConnectionFailed, first.failure.?);
            const other = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(other);
            try other.accept(&listener, .{});
            defer other.close();
            try other.respond(try other.request(), &.{.{ .name = ":status", .value = "204" }}, true);
            again.await(io);
            try expect.equal(@as(?anyerror, null), fourth.failure);
            try expect.equal(std.http.Status.no_content, fourth.status.?);
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Takes no write: each waits an hour, or for its cancel.
const Stalling = struct {
    const L = shakedown.Layer(u8, .{ .operate = operate });

    fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const l = L.of(userdata);
        if (op == .net_write) try l.base.sleep(.fromSeconds(3600), .awake);
        return l.base.vtable.operate(l.base.userdata, op);
    }
};

test "a request's timeout ends the write of its new connection's HTTP/2 preface, and names itself" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            var stalling: Stalling.L = .init(base, 0);
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(stalling.io());
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .timeouts = .{} });
            defer client.deinit(io);
            const started = Io.Clock.awake.now(base);
            var diagnostics: Diagnostics = .{};
            try expect.failure(error.TimedOut, client.send(io, .{ .url = url, .timeout = soon, .diagnostics = &diagnostics }));
            const took = started.durationTo(Io.Clock.awake.now(base));
            try expect.equal(@as(?Diagnostics.Timeout, .deadline), diagnostics.timeout);
            try testing.expect(took.nanoseconds < std.time.ns_per_s);
        }
    }.inSim, .{});
}

/// Takes over an extended `CONNECT`'s stream and writes `bytes` on it, no
/// write of it to wait longer than 300 ms.
const Writing = struct {
    bytes: []const u8,
    failure: ?anyerror = null,
    took: Io.Duration = .zero,

    fn run(w: *Writing, client: *Client, url: []const u8) void {
        w.write(client, url) catch |err| {
            w.failure = err;
        };
    }

    fn write(w: *Writing, client: *Client, url: []const u8) !void {
        const io = test_io.io();
        var response = try client.send(io, .{ .url = url, .method = .connect, .protocol = "websocket" });
        defer response.deinit(io);
        var up = try response.upgrade(io);
        defer up.close(io);
        up.unbind();
        up.boundWrites(.fromMilliseconds(300), null);
        const started = Io.Clock.awake.now(io);
        defer w.took = started.durationTo(Io.Clock.awake.now(io));
        up.writer(io).writeAll(w.bytes) catch return up.flush(io);
        return up.flush(io);
    }
};

test "a write on a stream taken over ends as its protocol bounds it, though the server takes nothing" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .timeouts = .{} });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const bytes = try testing.allocator.alloc(u8, 8 << 20);
            defer testing.allocator.free(bytes);
            @memset(bytes, 'x');
            var taken: Writing = .{ .bytes = bytes };
            var writing = io.concurrent(Writing.run, .{ &taken, &client, url }) catch return error.SkipZigTest;
            defer writing.cancel(io);
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try acceptWide(server, &listener);
            defer server.close();
            try server.respond(try server.request(), &.{.{ .name = ":status", .value = "200" }}, false);
            writing.await(io);
            try expect.equal(error.TimedOut, taken.failure.?);
            try testing.expect(taken.took.nanoseconds < std.time.ns_per_s);
        }
    }.inSim, .{});
}

/// Send a body of one byte repeated `count` times.
fn sendPadding(client: *Client, url: []const u8, count: usize) !std.http.Status {
    const io = test_io.io();
    var out = try client.begin(io, .{ .method = .post, .url = url });
    defer out.deinit(io);
    try out.writer().splatByteAll('x', count);
    var response = try out.finish(io);
    defer response.deinit(io);
    return response.status;
}

test "a byte repeated goes in an HTTP/2 request's body in whole frames, and not in one for each time" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const count = 100_000;
            var sending = io.concurrent(sendPadding, .{ &client, url, count }) catch return error.SkipZigTest;
            defer if (sending.cancel(io)) |_| {} else |_| {};
            const server = try testing.allocator.create(RawServer);
            defer testing.allocator.destroy(server);
            try server.accept(&listener, .{ .initial_window_size = 1 << 20 });
            defer server.close();
            const id = try server.request();
            var got: usize = 0;
            var frames: usize = 0;
            while (true) switch ((try server.next()) orelse continue) {
                .data => |d| {
                    got += d.bytes.len;
                    frames += 1;
                    if (d.end_stream) break;
                },
                else => {},
            };
            try expect.equal(@as(usize, count), got);
            try testing.expect(frames < 40);
            try server.respond(id, &.{.{ .name = ":status", .value = "204" }}, true);
            try expect.equal(std.http.Status.no_content, try sending.await(io));
        }
    }.inSim, .{});
}

/// Ask for `url` and read one byte of each answer.
fn tasteEach(client: *Client, url: []const u8, count: usize) !void {
    const io = test_io.io();
    for (0..count) |_| {
        var response = try client.send(io, .{ .url = url });
        defer response.deinit(io);
        try expect.equal(@as(u8, 'x'), try response.reader(io).takeByte());
    }
}

test "responses dropped half read leave an HTTP/2 connection its whole window" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const frame: [16 << 10]u8 = @splat('x');
            // Twice what the client's window for the connection holds, all
            // but a buffer of each frame left.
            const limits: RawServer.h2.Connection.Limits = .{};
            const count = 2 * limits.connection_window.raw() / frame.len;
            var tasting = io.concurrent(tasteEach, .{ &client, url, count }) catch return error.SkipZigTest;
            defer tasting.cancel(io) catch {};
            var server: RawServer = undefined;
            try server.accept(&listener, .{});
            defer server.close();
            for (0..count) |_| {
                const id = try server.request();
                try server.respond(id, &.{.{ .name = ":status", .value = "200" }}, false);
                try expect.equal(frame.len, try server.proto.writeData(&server.writer.interface, id, &frame, true));
                try server.writer.interface.flush();
                server.proto.release(id);
            }
            try tasting.await(io);
        }
    }.inSim, .{});
}

test "a head too large for HTTP/2 fails its request alone, and nothing of it is left on the connection" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            var first: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &first, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            var server: RawServer = undefined;
            try server.accept(&listener, .{});
            defer server.close();
            const id = try server.request();
            // The first request waits, reading for the connection; no code of
            // Huffman's makes this one's value shorter.
            const token = try testing.allocator.alloc(u8, 66 << 10);
            defer testing.allocator.free(token);
            @memset(token, '`');
            try expect.failure(error.InvalidHeader, client.send(io, .{ .url = url, .headers = &.{.{ .name = "X-Token", .value = token }} }));
            // A GOAWAY is told to every stream there is.
            try server.frame(.goaway, 0, 0, "\x7f\xff\xff\xff\x00\x00\x00\x00");
            try server.respond(id, &.{.{ .name = ":status", .value = "204" }}, true);
            sending.await(io);
            try expect.equal(std.http.Status.no_content, first.status.?);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a request's timeout ends its wait within an HTTP/2 frame too, and leaves the connection whole" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            const started = Io.Clock.awake.now(io);
            var stalled: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &stalled, &client, .{ .url = url, .timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } } } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            var server: RawServer = undefined;
            try server.accept(&listener, .{});
            defer server.close();
            const w = &server.writer.interface;
            const id = try server.request();
            try expect.equal(@as(u31, 1), id);
            try server.respond(id, &.{.{ .name = ":status", .value = "200" }}, false);
            // The head of a DATA frame, and nothing of its five bytes.
            try w.writeAll("\x00\x00\x05\x00\x00\x00\x00\x00\x01");
            try w.flush();
            sending.await(io);
            try expect.equal(error.TimedOut, stalled.failure.?);
            const took = started.durationTo(Io.Clock.awake.now(io));
            try testing.expect(took.nanoseconds < 2 * std.time.ns_per_s);
            // The next request reads on from there.
            var next: Sending = .{};
            var asking = io.concurrent(Sending.run, .{ &next, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer asking.cancel(io);
            const after = try server.request();
            try io.sleep(.fromMilliseconds(50), .awake);
            try w.writeAll("later");
            try server.respond(after, &.{.{ .name = ":status", .value = "204" }}, true);
            asking.await(io);
            try expect.equal(std.http.Status.no_content, next.status.?);
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "a request that a server wants over HTTP/1.1 instead of HTTP/2 goes so, whatever its method" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            // Not the retries': the server's word is enough.
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
            defer client.deinit(io);
            var buf: [64]u8 = undefined;
            const url = try std.mem.print(&buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            var asked: Sending = .{};
            var sending = io.concurrent(Sending.run, .{ &asked, &client, .{ .method = .post, .url = url, .body = .{ .bytes = "whole" } } }) catch return error.SkipZigTest;
            defer sending.cancel(io);
            var server: RawServer = undefined;
            try server.accept(&listener, .{});
            defer server.close();
            // HTTP_1_1_REQUIRED.
            try server.frame(.rst_stream, 0, try server.request(), "\x00\x00\x00\x0d");

            const stream = try listener.accept(io);
            defer stream.close(io);
            var read_buffer: [4096]u8 = undefined;
            var in = stream.reader(io, &read_buffer);
            while (!std.mem.endsWith(u8, in.interface.buffered(), "\r\n\r\nwhole")) try in.interface.fillMore();
            try testing.expect(std.mem.startsWith(u8, in.interface.buffered(), "POST / HTTP/1.1\r\n"));
            var write_buffer: [64]u8 = undefined;
            var out = stream.writer(io, &write_buffer);
            try out.interface.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
            try out.interface.flush();
            sending.await(io);
            try expect.equal(std.http.Status.no_content, asked.status.?);
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Refuses the first request, before its body or, with `after_data`, once
/// some of it came, and gives the next one the go-ahead: a 200 when its
/// body is as long as `body`, else a 400.
const Refusing = struct {
    const body = "the body, whole";

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event, after_data: bool) anyerror!bool {
        switch (event) {
            .headers => |hd| if (hd.stream != 1) {
                try c.answer(hd.stream, "100", false);
            } else if (!after_data) try c.proto.reset(c.w, hd.stream, .refused_stream),
            .data => |d| {
                if (d.stream == 1) {
                    try c.proto.reset(c.w, d.stream, .refused_stream);
                    return true;
                }
                c.came += d.bytes.len;
                if (d.end_stream) try c.answer(d.stream, if (c.came == body.len) "200" else "400", true);
            },
            else => {},
        }
        return true;
    }

    fn beforeBody(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, false);
    }

    fn afterData(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, true);
    }
};

test "a request an HTTP/2 server refuses goes again while its reader's body is whole" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const cases = [_]struct { on: @FieldType(H2Server.Script, "on"), expect_continue: bool, length: ?u64, answered: bool }{
                .{ .on = Refusing.beforeBody, .expect_continue = true, .length = null, .answered = true },
                .{ .on = Refusing.beforeBody, .expect_continue = true, .length = Refusing.body.len, .answered = true },
                // Some of the body went with the first try: the rest of it
                // is not the request.
                .{ .on = Refusing.afterData, .expect_continue = false, .length = null, .answered = false },
                .{ .on = Refusing.afterData, .expect_continue = false, .length = Refusing.body.len, .answered = false },
            };
            for (cases) |case| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = case.on });
                defer server.stop();
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .expect_continue_timeout = .fromSeconds(10) });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var source: Io.Reader = .fixed(Refusing.body);
                const result = client.send(io, .{
                    .method = .post,
                    .url = server.url(&url_buf, "/"),
                    .body = .{ .reader = .{ .reader = &source, .length = case.length } },
                    .expect_continue = case.expect_continue,
                });
                if (!case.answered) {
                    try expect.failure(error.ConnectionFailed, result);
                    continue;
                }
                var response = try result;
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
            }
        }
    }.inSim, .{});
}

/// Answers `/` whole, and any other path with a head that declares a body
/// and ends without it; counts those.
const Malformed = struct {
    var asked: u32 = 0;

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        const hd = event.headers;
        for (hd.fields) |f| if (std.mem.eql(u8, f.name, ":path") and std.mem.eql(u8, f.value, "/")) {
            try c.answer(hd.stream, "200", true);
            return true;
        };
        asked += 1;
        var scratch: [256]u8 = undefined;
        const head = [_]RawH2.hpack.Field{ .{ .name = ":status", .value = "200" }, .{ .name = "content-length", .value = "5" } };
        try c.proto.writeHeaders(c.w, hd.stream, &head, true, &scratch);
        return true;
    }
};

test "a request whose HTTP/2 response came malformed is not sent again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Request = @import("Request.zig");
            const Case = struct { method: @FieldType(Request, "method"), body: Request.Body = .none };
            for ([_]Case{ .{ .method = .get }, .{ .method = .put, .body = .{ .bytes = "whole" } } }) |case| for ([_]bool{ false, true }) |kept| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = Malformed.on });
                defer server.stop();
                Malformed.asked = 0;
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                if (kept) {
                    var response = try client.send(io, .{ .url = server.url(&url_buf, "/") });
                    response.deinit(io);
                }
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = case.method, .url = server.url(&url_buf, "/x"), .body = case.body }));
                try expect.equal(@as(u32, 1), Malformed.asked);
            };
        }
    }.inSim, .{});
}

/// Answers the first request with a head whose body is still to come, and
/// sends that body a second after the next request came: more of it than any
/// buffer the client keeps holds, unread as it is.
const Unread = struct {
    const body: [100 << 10]u8 = @splat('x');

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        const stream = event.headers.stream;
        if (stream == 1) {
            try c.answer(stream, "200", false);
            return true;
        }
        try test_io.io().sleep(.fromSeconds(1), .awake);
        // The client's windows, a stream's and the connection's, are wider.
        var sent: usize = 0;
        while (sent < body.len) sent += try c.proto.writeData(c.w, 1, body[sent..], false);
        try c.answer(stream, "200", true);
        return true;
    }
};

test "with no memory for an HTTP/2 response's data, each request on the connection hears OutOfMemory" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try H2Server.start(testing.allocator, io, .{ .on = Unread.on });
            defer server.stop();
            var failing: testing.FailingAllocator = .init(testing.allocator, .{});
            var client: Client = .init(failing.allocator(), .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = server.url(&url_buf, "/");
            var first = try client.send(io, .{ .url = url });
            defer first.deinit(io);
            // The second reads the connection while it waits, and is given the
            // data of the first, which no one reads.
            var second: Sending = .{};
            var waiting = io.concurrent(Sending.run, .{ &second, &client, .{ .url = url } }) catch return error.SkipZigTest;
            defer waiting.cancel(io);
            try io.sleep(.fromMilliseconds(500), .awake);
            failing.fail_index = failing.alloc_index;
            failing.resize_fail_index = failing.resize_index;
            waiting.await(io);
            try expect.equal(error.OutOfMemory, second.failure.?);
            // What came before is the first's still; then it hears why.
            try expect.failure(error.OutOfMemory, first.collect(testing.allocator, io, .limited(1 << 20)));
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Allows its first connection no request after the one it answers there:
/// `/` whole, any other path with a body that never ends.
const LastRequest = struct {
    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        if (c.number == 0) {
            var none: [6]u8 = undefined;
            std.mem.writeInt(u16, none[0..2], 3, .big); // SETTINGS_MAX_CONCURRENT_STREAMS
            std.mem.writeInt(u32, none[2..6], 0, .big);
            try RawH2.h2.writeFrame(c.w, .{ .len = none.len, .type = .settings, .flags = 0, .stream = 0 }, &.{&none});
        }
        const root = for (event.headers.fields) |f| {
            if (std.mem.eql(u8, f.name, ":path")) break std.mem.eql(u8, f.value, "/");
        } else false;
        try c.answer(event.headers.stream, "200", root);
        return true;
    }
};

test "on a full route, a connection whose server allows no more requests makes room for the next, come or waiting" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const limit: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
            for ([_]bool{ false, true }) |waits| {
                errdefer std.debug.print("the second waits: {}\n", .{waits});
                const server = try H2Server.start(testing.allocator, io, .{ .on = LastRequest.on });
                defer server.stop();
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .pool = .{ .max_per_route = 1 } });
                defer client.deinit(io);
                var first_buf: [64]u8 = undefined;
                var second_buf: [64]u8 = undefined;
                var first = try client.send(io, .{ .url = server.url(&first_buf, if (waits) "/unended" else "/") });
                var second: Sending = .{};
                const request: Sending.Request = .{ .url = server.url(&second_buf, "/"), .timeout = limit };
                if (waits) {
                    errdefer first.deinit(io);
                    var waiting = io.concurrent(Sending.run, .{ &second, &client, request }) catch return error.SkipZigTest;
                    defer waiting.cancel(io);
                    try io.sleep(.fromMilliseconds(100), .awake);
                    first.deinit(io);
                    waiting.await(io);
                } else {
                    first.deinit(io);
                    second.run(&client, request);
                }
                try expect.equal(null, second.failure);
                try expect.equal(.ok, second.status.?);
                try expect.equal(@as(u64, 2), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// Answers `/`, says of the first request for any other path that it was not
/// processed, by a reset or with `leaving` by a GOAWAY, and answers the next.
const Unprocessed = struct {
    var asked: u32 = 0;

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event, leaving: bool) anyerror!bool {
        if (event != .headers) return true;
        const id = event.headers.stream;
        const root = for (event.headers.fields) |f| {
            if (std.mem.eql(u8, f.name, ":path")) break std.mem.eql(u8, f.value, "/");
        } else false;
        if (!root) asked += 1;
        if (root or asked != 1) {
            try c.answer(id, "200", true);
        } else if (leaving) {
            // The last stream it processed is the one before.
            var said: [8]u8 = @splat(0);
            std.mem.writeInt(u32, said[0..4], id -| 2, .big);
            try RawH2.h2.writeFrame(c.w, .{ .len = said.len, .type = .goaway, .flags = 0, .stream = 0 }, &.{&said});
        } else try c.proto.reset(c.w, id, .refused_stream);
        return true;
    }

    fn refuses(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, false);
    }

    fn leaves(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, true);
    }
};

test "a request an HTTP/2 server says it did not process goes again, whatever its method" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Request = @import("Request.zig");
            const Case = struct { method: @FieldType(Request, "method"), body: Request.Body = .none };
            for ([_]@FieldType(H2Server.Script, "on"){ Unprocessed.refuses, Unprocessed.leaves }) |on| for ([_]Case{
                .{ .method = .get },
                .{ .method = .put, .body = .{ .bytes = "whole" } },
                .{ .method = .post, .body = .{ .bytes = "whole" } },
            }) |case| for ([_]bool{ false, true }) |kept| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = on });
                defer server.stop();
                Unprocessed.asked = 0;
                // Not the retries': the server's word is enough.
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                if (kept) {
                    var response = try client.send(io, .{ .url = server.url(&url_buf, "/") });
                    response.deinit(io);
                }
                var response = try client.send(io, .{ .method = case.method, .url = server.url(&url_buf, "/x"), .body = case.body });
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try expect.equal(@as(u32, 2), Unprocessed.asked);
            };
        }
    }.inSim, .{});
}

/// Answers every request with a head of more fields than the client takes;
/// counts them.
const ManyFields = struct {
    var asked: u32 = 0;

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        asked += 1;
        var head: [300]RawH2.hpack.Field = @splat(.{ .name = "x-one", .value = "1" });
        head[0] = .{ .name = ":status", .value = "200" };
        var scratch: [8 << 10]u8 = undefined;
        try c.proto.writeHeaders(c.w, event.headers.stream, &head, true, &scratch);
        return true;
    }
};

/// A response of `count` fields beside its status, each of the value `value`,
/// by HTTP/1.1 and by HTTP/2.
const Headed = struct {
    var count: usize = 0;
    var value: []const u8 = "1";
    threadlocal var text: [16 << 10]u8 = undefined;

    fn answer(_: ?*anyopaque, _: Server.Request) Server.Answer {
        var w: Io.Writer = .fixed(&text);
        w.writeAll("HTTP/1.1 204 No Content\r\n") catch unreachable; // unreachable: the tests' heads fit
        for (0..count) |_| w.print("x-one: {s}\r\n", .{value}) catch unreachable; // unreachable: as above
        w.writeAll("\r\n") catch unreachable; // unreachable: as above
        return .{ .bytes = w.buffered() };
    }

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        var head: [128]RawH2.hpack.Field = @splat(.{ .name = "x-one", .value = value });
        head[0] = .{ .name = ":status", .value = "204" };
        var scratch: [16 << 10]u8 = undefined;
        try c.proto.writeHeaders(c.w, event.headers.stream, head[0 .. count + 1], true, &scratch);
        return true;
    }
};

test "a response head past the client's limits is refused over HTTP/2 as over HTTP/1.1" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const long = shakedown.corpus.repeat("b", 2 << 10);
            const Case = struct { count: usize, value: []const u8 = "1", limits: @FieldType(Client.Options, "limits") = .{}, taken: bool };
            for ([_]Case{
                .{ .count = 100, .taken = true },
                .{ .count = 101, .taken = false },
                .{ .count = 5, .limits = .{ .max_fields = 5 }, .taken = true },
                .{ .count = 6, .limits = .{ .max_fields = 5 }, .taken = false },
                .{ .count = 1, .value = long, .limits = .{ .max_head = .literal("4KiB") }, .taken = true },
                .{ .count = 1, .value = long, .limits = .{ .max_head = .literal("1KiB") }, .taken = false },
            }) |case| {
                errdefer std.debug.print("{d} fields of {d} bytes\n", .{ case.count, case.value.len });
                Headed.count = case.count;
                Headed.value = case.value;
                const plain = try Server.start(testing.allocator, io, .{ .answer = Headed.answer });
                defer plain.stop();
                const framed = try H2Server.start(testing.allocator, io, .{ .on = Headed.on });
                defer framed.stop();
                var client: Client = .init(testing.allocator, .{ .limits = case.limits, .retries = .none });
                defer client.deinit(io);
                var client2: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .limits = case.limits, .retries = .none });
                defer client2.deinit(io);
                var buf: [64]u8 = undefined;
                var buf2: [64]u8 = undefined;
                const url = plain.url(&buf, "/");
                const url2 = framed.url(&buf2, "/");
                if (!case.taken) {
                    try expect.failure(error.HttpProtocolError, client.send(io, .{ .url = url }));
                    try expect.failure(error.ConnectionFailed, client2.send(io, .{ .url = url2 }));
                    continue;
                }
                var response = try client.send(io, .{ .url = url });
                defer response.deinit(io);
                var response2 = try client2.send(io, .{ .url = url2 });
                defer response2.deinit(io);
                try expect.equal(case.count, response.headers.fields.len);
                try expect.equal(case.count, response2.headers.fields.len);
            }
        }
    }.inSim, .{});
}

test "a request whose HTTP/2 response has too many fields to take is not sent again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Request = @import("Request.zig");
            const Case = struct { method: @FieldType(Request, "method"), body: Request.Body = .none };
            for ([_]Case{ .{ .method = .post, .body = .{ .bytes = "whole" } }, .{ .method = .get } }) |case| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = ManyFields.on });
                defer server.stop();
                ManyFields.asked = 0;
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = case.method, .url = server.url(&url_buf, "/"), .body = case.body }));
                try expect.equal(@as(u32, 1), ManyFields.asked);
            }
        }
    }.inSim, .{});
}

/// Answers every request with a GOAWAY for an error of its own that counts
/// the request among those it may have processed; counts them.
const FailedOver = struct {
    var asked: u32 = 0;

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        asked += 1;
        var said: [8]u8 = undefined;
        std.mem.writeInt(u32, said[0..4], event.headers.stream, .big);
        std.mem.writeInt(u32, said[4..8], @backingInt(RawH2.h2.ErrorCode.internal_error), .big);
        try RawH2.h2.writeFrame(c.w, .{ .len = said.len, .type = .goaway, .flags = 0, .stream = 0 }, &.{&said});
        return true;
    }
};

test "a request an HTTP/2 server may have processed before it failed is not sent again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Request = @import("Request.zig");
            const Case = struct { method: @FieldType(Request, "method"), body: Request.Body = .none };
            for ([_]Case{ .{ .method = .post, .body = .{ .bytes = "whole" } }, .{ .method = .get } }) |case| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = FailedOver.on });
                defer server.stop();
                FailedOver.asked = 0;
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                try expect.failure(error.ConnectionFailed, client.send(io, .{ .method = case.method, .url = server.url(&url_buf, "/"), .body = case.body }));
                try expect.equal(@as(u32, 1), FailedOver.asked);
            }
        }
    }.inSim, .{});
}

/// Fails the first connection 100 ms after its first request, and answers what
/// comes on another.
const FailedLater = struct {
    preparing: Prepare = .{ .prepareFn = prepare },
    var asked: u32 = 0;

    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event != .headers) return true;
        asked += 1;
        if (c.number != 0) {
            try c.answer(event.headers.stream, "200", true);
            return true;
        }
        try test_io.io().sleep(.fromMilliseconds(100), .awake);
        return FailedOver.on(c, event);
    }

    /// A POST has its connection, and nothing of it is sent before that is over.
    fn prepare(io: Io, _: *Prepare, attempt: *Prepare.Attempt) Prepare.Error!void {
        if (attempt.method.eql(.post)) try io.sleep(.fromMilliseconds(100), .awake);
    }

    fn hang(client: *Client, io: Io, url: []const u8, result: *?anyerror) void {
        var response = client.send(io, .{ .url = url }) catch |err| {
            result.* = err;
            return;
        };
        response.deinit(io);
    }
};

test "a request whose HTTP/2 connection is over before anything of it was sent goes on another, whatever its method" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try H2Server.start(testing.allocator, io, .{ .on = FailedLater.on });
            defer server.stop();
            FailedLater.asked = 0;
            var failing: FailedLater = .{};
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .retries = .none, .prepare = &failing.preparing });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = server.url(&url_buf, "/");
            // The one that reads the connection, and so hears that it is over.
            var result: ?anyerror = null;
            var first = io.concurrent(FailedLater.hang, .{ &client, io, url, &result }) catch return error.SkipZigTest;
            defer first.cancel(io);
            try io.sleep(.fromMilliseconds(50), .awake);
            var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = "whole" } });
            defer response.deinit(io);
            try expect.equal(.ok, response.status);
            first.await(io);
            try expect.equal(@as(?anyerror, error.ConnectionFailed), result);
            try expect.equal(@as(u32, 2), FailedLater.asked);
            try expect.equal(@as(u64, 2), client.stats().connections_opened);
        }
    }.inSim, .{});
}

/// Answers a request with a 413 at its head and takes no more of its body
/// than the window the stream began with.
const TooLarge = struct {
    fn left(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event == .headers) try c.answer(event.headers.stream, "413", true);
        return true;
    }

    /// As RFC 9113 §8.1 has it: the response whole, then a reset that says
    /// the rest of the body is not wanted.
    fn stopped(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        if (event == .headers) {
            try c.answer(event.headers.stream, "413", true);
            try c.proto.reset(c.w, event.headers.stream, .no_error);
        }
        return true;
    }
};

test "an HTTP/2 answer that comes before the request's body went is the response" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            for ([_]@FieldType(H2Server.Script, "on"){ TooLarge.left, TooLarge.stopped }) |on| {
                const server = try H2Server.start(gpa, io, .{ .on = on });
                defer server.stop();
                // A body that waits for a window nobody opens fails here.
                var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .timeouts = .{ .activity = .fromSeconds(10) } });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = server.url(&url_buf, "/");
                {
                    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = body } });
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                {
                    var source: Io.Reader = .fixed(body);
                    var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .reader = .{ .reader = &source } } });
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                {
                    var outgoing = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = body.len } } });
                    defer outgoing.deinit(io);
                    try expect.equal(false, outgoing.answered());
                    // A caller that stops once it is answered, short of the
                    // length it declared.
                    var written: usize = 0;
                    while (written < body.len and !outgoing.answered()) : (written += 16 << 10) try outgoing.writer().writeAll(body[written..][0 .. 16 << 10]);
                    try expect.equal(true, outgoing.answered());
                    try std.testing.expect(written < body.len);
                    var response = try outgoing.finish(io);
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                // The connection carried all three.
                try expect.equal(1, client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// A server of HTTP/1.1 that answers a request once it has its head, reads
/// nothing more, and closes the connection a second later.
const HeadOnly = struct {
    requests: u32 = 0,

    fn serve(s: *HeadOnly, listener: *Io.net.Server) void {
        // Ended by the test's cancel.
        while (true) s.one(listener) catch return;
    }

    fn one(s: *HeadOnly, listener: *Io.net.Server) !void {
        const io = test_io.io();
        const stream = try listener.accept(io);
        defer stream.close(io);
        var read_buffer: [4096]u8 = undefined;
        var in = stream.reader(io, &read_buffer);
        while (std.mem.find(u8, in.interface.buffered(), "\r\n\r\n") == null) try in.interface.fillMore();
        s.requests += 1;
        try io.sleep(.fromMilliseconds(20), .awake);
        var write_buffer: [256]u8 = undefined;
        var out = stream.writer(io, &write_buffer);
        try out.interface.writeAll("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
        try out.interface.flush();
        try io.sleep(.fromSeconds(1), .awake);
    }
};

/// Fails the second write after `state` was set, as a connection does whose
/// server has answered and gone.
const Breaking = struct {
    writes: ?u32 = null,

    const L = shakedown.Layer(Breaking, .{ .operate = operate });

    fn operate(userdata: ?*anyopaque, op: Io.Operation) Io.Cancelable!Io.Operation.Result {
        const l = L.of(userdata);
        if (op == .net_write) if (l.state.writes) |*n| {
            n.* += 1;
            if (n.* == 2) {
                try l.base.sleep(.fromMilliseconds(50), .awake);
                return .{ .net_write = error.ConnectionResetByPeer };
            }
        };
        return l.base.vtable.operate(l.base.userdata, op);
    }
};

test "an HTTP/1.1 answer that comes before the request's body went is the response" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 4 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
            defer listener.deinit(base);
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            // The writes wait on a server that reads nothing, or one fails.
            for ([_]?u32{ null, 0 }) |writes| {
                var server: HeadOnly = .{};
                var serving = base.concurrent(HeadOnly.serve, .{ &server, &listener }) catch return error.SkipZigTest;
                defer serving.cancel(base);
                var breaking: Breaking.L = .init(base, .{});
                var seamed: test_io.Seamed = .{};
                const io = seamed.over(breaking.io());
                // A body that waits for a server that reads no more fails here.
                var client: Client = .init(gpa, .{ .timeouts = .{ .activity = .fromSeconds(10) } });
                defer client.deinit(io);
                {
                    // One that could go again, and must not.
                    // The server is done with the connection before.
                    try base.sleep(.fromMilliseconds(1_100), .awake);
                    breaking.state = .{ .writes = writes };
                    var response = try client.send(io, .{ .method = .put, .url = url, .body = .{ .bytes = body } });
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                for ([_]?u64{ null, body.len }) |length| {
                    // The server is done with the connection before.
                    try base.sleep(.fromMilliseconds(1_100), .awake);
                    breaking.state = .{ .writes = writes };
                    var source: Io.Reader = .fixed(body);
                    var response = try client.send(io, .{ .method = .put, .url = url, .body = .{ .reader = .{ .reader = &source, .length = length } } });
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                {
                    // The server is done with the connection before.
                    try base.sleep(.fromMilliseconds(1_100), .awake);
                    breaking.state = .{ .writes = writes };
                    var outgoing = try client.begin(io, .{ .method = .put, .url = url, .body = .{ .streamed = .{ .length = body.len } } });
                    defer outgoing.deinit(io);
                    try expect.equal(false, outgoing.answered());
                    // A caller that stops once it is answered, short of the
                    // length it declared.
                    var written: usize = 0;
                    while (written < body.len and !outgoing.answered()) : (written += 16 << 10) try outgoing.writer().writeAll(body[written..][0 .. 16 << 10]);
                    try expect.equal(true, outgoing.answered());
                    try std.testing.expect(written < body.len);
                    var response = try outgoing.finish(io);
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                }
                try expect.equal(@as(u32, 4), server.requests);
                // None of the connections is kept: part of a body is on each.
                try expect.equal(@as(u64, 4), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// A server of HTTP/1.1 that hints in the middle of a request's body, reads
/// no more of it for half a second, then reads the rest and answers.
const Hinting = struct {
    hints: usize,

    const hint = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";

    fn serve(s: *Hinting, listener: *Io.net.Server, length: usize) void {
        // Ended by the client's close, or by the test's cancel.
        s.answer(listener, length) catch return;
    }

    fn answer(s: *Hinting, listener: *Io.net.Server, length: usize) !void {
        const io = test_io.io();
        const stream = try listener.accept(io);
        defer stream.close(io);
        var read_buffer: [4096]u8 = undefined;
        var in = stream.reader(io, &read_buffer);
        var write_buffer: [4096]u8 = undefined;
        var out = stream.writer(io, &write_buffer);
        const r = &in.interface;
        while (std.mem.find(u8, r.buffered(), "\r\n\r\n") == null) try r.fillMore();
        r.toss(std.mem.find(u8, r.buffered(), "\r\n\r\n").? + 4);
        const first = 100 << 10;
        try r.discardAll(first);
        for (0..s.hints) |_| try out.interface.writeAll(hint);
        try out.interface.flush();
        try io.sleep(.fromMilliseconds(500), .awake);
        try r.discardAll(length - first);
        try out.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        try out.interface.flush();
    }
};

/// Counts the hints it hears, each with its `Link`.
const Hints = struct {
    interim: @import("Request.zig").Interim = .{ .headFn = head },
    heard: usize = 0,

    fn head(i: *@import("Request.zig").Interim, _: Io, status: std.http.Status, headers: *const @import("uplink.wire").fields.Headers) void {
        const h: *Hints = @alignCast(@fieldParentPtr("interim", i));
        const link = headers.get("link") orelse return;
        if (status == .early_hints and std.mem.eql(u8, link, "</a.css>")) h.heard += 1;
    }
};

test "a hint that comes over HTTP/1.1 while the body is written is heard, once, and the response after it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const body = try testing.allocator.alloc(u8, 1 << 20);
            defer testing.allocator.free(body);
            @memset(body, 'x');
            // One, and more than a connection's buffer holds.
            for ([_]usize{ 1, 4000 }) |hints| {
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
                defer listener.deinit(io);
                var server: Hinting = .{ .hints = hints };
                var serving = io.concurrent(Hinting.serve, .{ &server, &listener, body.len }) catch return error.SkipZigTest;
                defer serving.cancel(io);
                var client: Client = .init(testing.allocator, .{});
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
                var heard: Hints = .{};
                var response = try client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = body }, .interim = &heard.interim });
                defer response.deinit(io);
                try expect.equal(200, @backingInt(response.status));
                const text = try response.collect(testing.allocator, io, .limited(16));
                defer testing.allocator.free(text);
                try testing.expectEqualStrings("ok", text);
                // Of many the oldest may be left out.
                try testing.expect(heard.heard >= 1);
                try testing.expect(heard.heard <= hints);
            }
        }
    }.inSim, .{});
}

/// A server of HTTP/1.1 that answers a `GET` whole, and any other request from
/// its head alone, a piece at a time with a wait before each. Then it reads
/// nothing more, and the connection stays open.
const Deaf = struct {
    pieces: []const []const u8,
    wait: Io.Duration,
    /// Requests other than a `GET`.
    asked: u32 = 0,
    group: Io.Group = .init,

    fn serve(s: *Deaf, listener: *Io.net.Server) void {
        const io = test_io.io();
        defer s.group.cancel(io);
        while (true) {
            const stream = listener.accept(io) catch return;
            s.group.concurrent(io, converse, .{ s, stream }) catch stream.close(io);
        }
    }

    fn converse(s: *Deaf, stream: Io.net.Stream) void {
        defer stream.close(test_io.io());
        // Ended by the client's close, or by the test's cancel.
        s.answer(stream) catch return;
    }

    fn answer(s: *Deaf, stream: Io.net.Stream) !void {
        const io = test_io.io();
        var read_buffer: [4096]u8 = undefined;
        var in = stream.reader(io, &read_buffer);
        var write_buffer: [256]u8 = undefined;
        var out = stream.writer(io, &write_buffer);
        const r = &in.interface;
        const w = &out.interface;
        while (true) {
            const end = while (true) {
                if (std.mem.find(u8, r.buffered(), "\r\n\r\n")) |at| break at + 4;
                try r.fillMore();
            };
            if (!std.mem.startsWith(u8, r.buffered(), "GET ")) break;
            r.toss(end);
            try w.writeAll(ok_answer);
            try w.flush();
        }
        s.asked += 1;
        for (s.pieces) |piece| {
            try io.sleep(s.wait, .awake);
            try w.writeAll(piece);
            try w.flush();
        }
        try io.sleep(.fromSeconds(60 * 60), .awake);
    }
};

/// How a request's body is given to the client.
const Given = enum {
    bytes,
    /// Written by the caller, in chunks.
    chunked,
    /// Written by the caller, with its length.
    length,

    /// A `PUT` of `body` to `url`. A write that fails is `finish`'s to name.
    fn put(given: Given, client: *Client, io: Io, url: []const u8, body: []const u8) !Response {
        const length: ?u64 = switch (given) {
            .bytes => return client.send(io, .{ .method = .put, .url = url, .body = .{ .bytes = body } }),
            .chunked => null,
            .length => body.len,
        };
        var outgoing = try client.begin(io, .{ .method = .put, .url = url, .body = .{ .streamed = .{ .length = length } } });
        defer outgoing.deinit(io);
        outgoing.writer().writeAll(body) catch |err| switch (err) {
            error.WriteFailed => {},
        };
        return outgoing.finish(io);
    }
};

test "an HTTP/1.1 answer that comes in pieces ends the body it did not wait for" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 4 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
            defer listener.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
            // Each piece is there for a look or two before the next.
            var server: Deaf = .{ .wait = .fromMilliseconds(250), .pieces = &.{
                "HTTP/1.1 103 Early Hints\r\nLink: </a>",
                "\r\n\r\nHTTP/1.1 4",
                "13 Content Too Large\r\nContent-Length: 4\r\n",
                "\r\nmuch",
            } };
            var serving = io.concurrent(Deaf.serve, .{ &server, &listener }) catch return error.SkipZigTest;
            defer serving.cancel(io);
            // A body that waits for a server that reads no more fails here.
            var client: Client = .init(gpa, .{ .timeouts = .{ .activity = .fromSeconds(10) } });
            defer client.deinit(io);
            for (std.enums.values(Given), 1..) |given, n| {
                errdefer std.debug.print("a body given as {t}\n", .{given});
                {
                    var response = try given.put(&client, io, url, body);
                    defer response.deinit(io);
                    try expect.equal(413, @backingInt(response.status));
                    const said = try response.collect(gpa, io, .limited(16));
                    defer gpa.free(said);
                    try testing.expectEqualStrings("much", said);
                }
                try expect.equal(@as(u32, @intCast(n)), server.asked);
                // Part of a body is on that connection: the next request has another.
                gpa.free(try get(&client, io, url));
                try expect.equal(@as(u64, n + 1), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

test "a final HTTP/1.1 answer is the response though a write of the body failed, and with none the write's failure stands" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            // The write fails 50 ms after the request's start.
            const Case = struct { pieces: []const []const u8, wait: Io.Duration, status: ?u10 };
            for ([_]Case{
                .{ .pieces = &.{"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n"}, .wait = .fromMilliseconds(20), .status = 413 },
                // A success is final too.
                .{ .pieces = &.{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}, .wait = .fromMilliseconds(20), .status = 200 },
                // Begun before the failure, and whole after it.
                .{ .pieces = &.{ "HTTP/1.1 4", "13 Content Too Large\r\nContent-Length: 0\r\n\r\n" }, .wait = .fromMilliseconds(40), .status = 413 },
                // On its way when the write failed.
                .{ .pieces = &.{"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n"}, .wait = .fromMilliseconds(90), .status = 413 },
                // Never there.
                .{ .pieces = &.{}, .wait = .zero, .status = null },
                // Later than an answer is waited for.
                .{ .pieces = &.{"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n"}, .wait = .fromSeconds(5), .status = null },
            }, 0..) |case, number| for (std.enums.values(Given)) |given| {
                errdefer std.debug.print("case {d}, a body given as {t}\n", .{ number, given });
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
                var server: Deaf = .{ .pieces = case.pieces, .wait = case.wait };
                var serving = base.concurrent(Deaf.serve, .{ &server, &listener }) catch return error.SkipZigTest;
                defer serving.cancel(base);
                var breaking: Breaking.L = .init(base, .{});
                var seamed: test_io.Seamed = .{};
                const io = seamed.over(breaking.io());
                // No timeout is set: nothing but the client's own bound ends the wait.
                // The request goes once, so that what it came to is one write's.
                var client: Client = .init(gpa, .{ .retries = .none });
                defer client.deinit(io);
                breaking.state = .{ .writes = 0 };
                const started = Io.Clock.awake.now(base);
                const result = given.put(&client, io, url, body);
                const took = started.durationTo(Io.Clock.awake.now(base));
                breaking.state = .{};
                if (case.status) |status| {
                    var response = try result;
                    defer response.deinit(io);
                    try expect.equal(status, @backingInt(response.status));
                } else {
                    try expect.failure(error.ConnectionFailed, result);
                    try testing.expect(took.nanoseconds < Io.Duration.fromSeconds(1).nanoseconds);
                }
                try expect.equal(@as(u32, 1), server.asked);
                // Part of a body is on that connection: the next request has another.
                gpa.free(try get(&client, io, url));
                try expect.equal(@as(u64, 2), client.stats().connections_opened);
            };
        }
    }.inSim, .{});
}

test "a request whose HTTP/1.1 answer began is not sent again when the connection breaks, and one with no answer is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            for ([_]bool{ true, false }) |began| {
                errdefer std.debug.print("an answer began: {}\n", .{began});
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
                var server: Deaf = .{ .pieces = if (began) &.{"HTTP/1.1 4"} else &.{}, .wait = .fromMilliseconds(20) };
                var serving = base.concurrent(Deaf.serve, .{ &server, &listener }) catch return error.SkipZigTest;
                defer serving.cancel(base);
                var breaking: Breaking.L = .init(base, .{});
                var seamed: test_io.Seamed = .{};
                const io = seamed.over(breaking.io());
                var client: Client = .init(gpa, .{ .timeouts = .{ .activity = .fromSeconds(2) }, .retries = .{ .max_attempts = 1 } });
                defer client.deinit(io);
                gpa.free(try get(&client, io, url));
                breaking.state = .{ .writes = 0 };
                const result = client.send(io, .{ .method = .put, .url = url, .body = .{ .bytes = body } });
                breaking.state = .{};
                // The second connection's write is not broken: the server reads nothing there either.
                try expect.failure(if (began) error.ConnectionFailed else error.TimedOut, result);
                try expect.equal(@as(u32, if (began) 1 else 2), server.asked);
                gpa.free(try get(&client, io, url));
                try expect.equal(@as(u64, if (began) 2 else 3), client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// An HTTP/2 server that answers the first request, says `last` to the second
/// from its head alone and then reads nothing more of its connection, which
/// stays open, and answers the third on a connection of its own.
const Parting = struct {
    last: Last,
    asked: u32 = 0,
    failure: ?anyerror = null,

    const Last = enum {
        /// A 413 whole.
        refusal,
        /// A 413 whole, and a reset that says the rest is not wanted (RFC 9113 §8.1).
        refusal_reset,
        /// A 413 whole, and a GOAWAY.
        refusal_goaway,
        /// A 200 whole.
        success,
        /// The head of a 200, and the stream's end never.
        success_begun,
        nothing,

        fn status(last: Last) ?u10 {
            return switch (last) {
                .refusal, .refusal_reset, .refusal_goaway => 413,
                .success, .success_begun => 200,
                .nothing => null,
            };
        }
    };

    fn serve(s: *Parting, listener: *Io.net.Server) void {
        s.converse(listener) catch |err| {
            // The test's cancel ends it.
            if (err != error.Canceled) s.failure = err;
        };
    }

    fn converse(s: *Parting, listener: *Io.net.Server) !void {
        // Windows that hold the whole body: the client has no reason to read.
        const settings: RawServer.h2.Settings = .{ .initial_window_size = 4 << 20 };
        var first: RawServer = undefined;
        try first.accept(listener, settings);
        defer first.close();
        try first.respond(try first.request(), &.{.{ .name = ":status", .value = "200" }}, true);
        const id = try first.request();
        s.asked += 1;
        switch (s.last) {
            .refusal, .refusal_reset, .refusal_goaway => try first.respond(id, &.{.{ .name = ":status", .value = "413" }}, true),
            .success, .success_begun => try first.respond(id, &.{.{ .name = ":status", .value = "200" }}, s.last == .success),
            .nothing => {},
        }
        if (s.last == .refusal_reset) try first.proto.reset(&first.writer.interface, id, .no_error);
        if (s.last == .refusal_goaway) try first.proto.goaway(&first.writer.interface, .no_error);
        try first.writer.interface.flush();
        var second: RawServer = undefined;
        try second.accept(listener, settings);
        defer second.close();
        try second.respond(try second.request(), &.{.{ .name = ":status", .value = "200" }}, true);
        try test_io.io().sleep(.fromSeconds(60 * 60), .awake);
    }
};

test "an HTTP/2 answer that came before a write failed is the response, and with none the write's failure stands" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const base = test_io.io();
            const gpa = testing.allocator;
            const body = try gpa.alloc(u8, 1 << 20);
            defer gpa.free(body);
            @memset(body, 'x');
            for (std.enums.values(Parting.Last)) |last| for ([_]bool{ false, true }) |streamed| {
                errdefer std.debug.print("the server's last word: {t}, a body the caller writes: {}\n", .{ last, streamed });
                var listener = try (try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(base, .{ .reuse_address = true });
                defer listener.deinit(base);
                var url_buf: [64]u8 = undefined;
                const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{listener.socket.address.getPort()});
                var server: Parting = .{ .last = last };
                var serving = base.concurrent(Parting.serve, .{ &server, &listener }) catch return error.SkipZigTest;
                defer serving.cancel(base);
                var breaking: Breaking.L = .init(base, .{});
                var seamed: test_io.Seamed = .{};
                const io = seamed.over(breaking.io());
                // No timeout is set: nothing but the client's own bound ends the wait.
                var client: Client = .init(gpa, .{ .http2 = .prior_knowledge, .retries = .none });
                defer client.deinit(io);
                {
                    // The server's windows are known from here on.
                    var response = try client.send(io, .{ .url = url });
                    defer response.deinit(io);
                    try expect.equal(.ok, response.status);
                }
                // The head goes, and the write of the body's first frames fails.
                breaking.state = .{ .writes = 0 };
                const result = if (streamed) written: {
                    var outgoing = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{} } });
                    defer outgoing.deinit(io);
                    outgoing.writer().writeAll(body) catch |err| switch (err) {
                        error.WriteFailed => {},
                    };
                    break :written outgoing.finish(io);
                } else client.send(io, .{ .method = .post, .url = url, .body = .{ .bytes = body } });
                breaking.state = .{};
                if (last.status()) |status| {
                    var response = try result;
                    defer response.deinit(io);
                    try expect.equal(status, @backingInt(response.status));
                    if (last == .success_begun) {
                        try expect.failure(error.ConnectionFailed, response.collect(gpa, io, .limited(16)));
                    } else gpa.free(try response.collect(gpa, io, .limited(16)));
                } else try expect.failure(error.ConnectionFailed, result);
                {
                    var response = try client.send(io, .{ .url = url });
                    defer response.deinit(io);
                    try expect.equal(.ok, response.status);
                }
                try expect.equal(@as(u32, 1), server.asked);
                try expect.equal(@as(u64, 2), client.stats().connections_opened);
                if (server.failure) |err| return err;
            };
        }
    }.inSim, .{});
}

/// Answers the first connection's one request and closes it, with a GOAWAY
/// before or without; answers the others' requests at their end.
const Leaving = struct {
    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event, goodbye: bool) anyerror!bool {
        switch (event) {
            .headers => |hd| if (hd.end_stream) try c.answer(hd.stream, "200", true),
            .data => |d| if (d.end_stream) try c.answer(d.stream, "200", true),
            else => {},
        }
        // Closed only once the client wrote all it will: bytes still on
        // their way to a closed socket reset it, and the answer is lost.
        if (c.number != 0 or !c.answered or !c.settled()) return true;
        if (goodbye) try c.proto.goaway(c.w, .no_error);
        return false;
    }

    fn saying(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, true);
    }

    /// Leaves never.
    fn answering(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        _ = try on(c, event, false);
        return true;
    }

    fn silently(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, false);
    }
};

test "a request goes on a new HTTP/2 connection once the server left the one before" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]@FieldType(H2Server.Script, "on"){ Leaving.saying, Leaving.silently }) |on| {
                const server = try H2Server.start(testing.allocator, io, .{ .on = on });
                defer server.stop();
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = server.url(&url_buf, "/");
                var first = try client.send(io, .{ .url = url });
                first.deinit(io);
                // What the server sent after its answer is there by now.
                try io.sleep(.fromMilliseconds(100), .awake);
                // A body the caller streams cannot go again.
                var outgoing = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{} } });
                defer outgoing.deinit(io);
                try outgoing.writer().writeAll("once");
                var response = try outgoing.finish(io);
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try expect.equal(2, client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// Reads no more and says nothing on its first connection, from its first
/// request on or once that is answered; answers the others' requests at their
/// end.
const Gone = struct {
    fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event, answers: bool) anyerror!bool {
        const id, const ends = switch (event) {
            .headers => |hd| .{ hd.stream, hd.end_stream },
            .data => |d| .{ d.stream, d.end_stream },
            else => return true,
        };
        if (!ends) return true;
        if (c.number != 0 or answers) try c.answer(id, "200", true);
        if (c.number != 0) return true;
        try c.w.flush();
        try test_io.io().sleep(.fromSeconds(3600), .awake);
        return false;
    }

    fn atOnce(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, false);
    }

    fn afterwards(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
        return on(c, event, true);
    }
};

test "a server that is gone without a word is asked, and a request that waits for it ends or goes again" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]bool{ false, true }) |again| {
                errdefer std.debug.print("goes again: {}\n", .{again});
                const server = try H2Server.start(testing.allocator, io, .{ .on = Gone.atOnce });
                defer server.stop();
                var client: Client = .init(testing.allocator, .{
                    .http2 = .prior_knowledge,
                    .http2_settings = .{ .ping = .{ .after = .fromSeconds(2), .timeout = .fromSeconds(1) } },
                    .retries = if (again) .{} else .none,
                });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const from = Io.Clock.awake.now(io);
                const sent = client.send(io, .{ .url = server.url(&url_buf, "/") });
                const took = from.durationTo(Io.Clock.awake.now(io));
                if (again) {
                    var response = try sent;
                    defer response.deinit(io);
                    try expect.equal(.ok, response.status);
                } else try expect.failure(error.ConnectionFailed, sent);
                try testing.expect(took.nanoseconds >= 3 * std.time.ns_per_s);
                try testing.expect(took.nanoseconds < 5 * std.time.ns_per_s);
            }
        }
    }.inSim, .{});
}

test "a connection long silent is asked before a request goes on it" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]@FieldType(H2Server.Script, "on"){ Gone.afterwards, Leaving.answering }, [_]u64{ 2, 1 }) |on, opened| {
                errdefer std.debug.print("connections: {d}\n", .{opened});
                const server = try H2Server.start(testing.allocator, io, .{ .on = on });
                defer server.stop();
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .http2_settings = .{ .ping = .{ .after = .fromSeconds(2), .timeout = .fromSeconds(1) } } });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                const url = server.url(&url_buf, "/");
                var first = try client.send(io, .{ .url = url });
                first.deinit(io);
                try io.sleep(.fromSeconds(10), .awake);
                // A body the caller streams cannot go again.
                var outgoing = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{} } });
                defer outgoing.deinit(io);
                try outgoing.writer().writeAll("once");
                var response = try outgoing.finish(io);
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try expect.equal(opened, client.stats().connections_opened);
            }
        }
    }.inSim, .{});
}

/// Answers 200 to a client that allows what the test set, else 500.
fn weighed(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
    if (event != .headers) return true;
    const as_set = c.proto.remote.initial_window_size == 128 << 10 and c.proto.send_window == 256 << 10;
    try c.answer(event.headers.stream, if (as_set) "200" else "500", true);
    return true;
}

test "a client's HTTP/2 windows are those it was set" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try H2Server.start(testing.allocator, io, .{ .on = weighed });
            defer server.stop();
            for ([_]@import("Shared.zig").Http2Settings{ .{ .window = .literal("128KiB"), .connection_window = .literal("256KiB") }, .{} }, [_]std.http.Status{ .ok, .internal_server_error }) |settings, status| {
                var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .http2_settings = settings });
                defer client.deinit(io);
                var url_buf: [64]u8 = undefined;
                var response = try client.send(io, .{ .url = server.url(&url_buf, "/") });
                defer response.deinit(io);
                try expect.equal(status, response.status);
            }
        }
    }.inSim, .{});
}

/// Answers each request with `held_body`, as far as the windows let it go.
fn pours(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
    if (event == .headers) {
        const id = event.headers.stream;
        try c.answer(id, "200", false);
        c.proto.stream(id).?.user = held_body.len;
    }
    // A frame at a time.
    for (&c.streams) |*s| while (s.user != 0) {
        const n = try c.proto.writeData(c.w, s.id, held_body[0..s.user], true);
        if (n == 0) break;
        s.user -= n;
    };
    return true;
}
const held_body: [64 << 10]u8 = @splat('x');

test "responses no one reads stop no other on their HTTP/2 connection, however many they are" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const server = try H2Server.start(testing.allocator, io, .{ .on = pours });
            defer server.stop();
            // The connection's window has room for four of them.
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge, .http2_settings = .{ .window = .literal("64KiB"), .connection_window = .literal("256KiB") } });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            const url = server.url(&url_buf, "/");
            var held: [7]Response = undefined;
            var count: usize = 0;
            defer for (held[0..count]) |*one| one.deinit(io);
            for (&held) |*one| {
                one.* = try client.send(io, .{ .url = url });
                count += 1;
            }
            // The last one asked for is read whole first, and then the others.
            while (count != 0) {
                const last = &held[count - 1];
                try expect.equal(held_body.len, try last.reader(io).discardRemaining());
                last.deinit(io);
                count -= 1;
            }
            try expect.equal(@as(u64, 1), client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "an HTTP/2 connection with nothing but pings and settings waiting carries the next request" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Pinging = struct {
                fn on(c: *H2Server.Conn, event: RawH2.h2.Connection.Event) anyerror!bool {
                    if (event != .headers) return true;
                    try c.answer(event.headers.stream, "200", true);
                    try RawH2.h2.writeFrame(c.w, .{ .len = 8, .type = .ping, .flags = 0, .stream = 0 }, &.{"are you?"});
                    return true;
                }
            };
            const server = try H2Server.start(testing.allocator, io, .{ .on = Pinging.on });
            defer server.stop();
            var client: Client = .init(testing.allocator, .{ .http2 = .prior_knowledge });
            defer client.deinit(io);
            var url_buf: [64]u8 = undefined;
            for (0..3) |_| {
                var response = try client.send(io, .{ .url = server.url(&url_buf, "/") });
                defer response.deinit(io);
                try expect.equal(.ok, response.status);
                try io.sleep(.fromMilliseconds(100), .awake);
            }
            try expect.equal(1, client.stats().connections_opened);
        }
    }.inSim, .{});
}

test "an upgraded request whose response never comes ends at its timeout, its stream finished" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            const Silent = struct {
                /// Switches to HTTP/2, then says nothing in it.
                fn answer(_: ?*anyopaque, request: Server.Request) Server.Answer {
                    if (request.index != 0) return .{ .silent = true };
                    return .{ .bytes = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n" };
                }
            };
            const server = try Server.start(testing.allocator, io, .{ .answer = Silent.answer });
            defer server.stop();
            var url_buf: [64]u8 = undefined;
            const url = server.url(&url_buf, "/");
            const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
            {
                var client: Client = .init(testing.allocator, .{ .http2 = .upgrade });
                defer client.deinit(io);
                try expect.failure(error.TimedOut, client.send(io, .{ .url = url, .timeout = timeout }));
                try expect.equal(0, client.stats().in_use);
            }
            {
                // A client of its own: its first request is the one that asks.
                var client: Client = .init(testing.allocator, .{ .http2 = .upgrade });
                defer client.deinit(io);
                var outgoing = try client.begin(io, .{ .method = .post, .url = url, .body = .{ .streamed = .{ .length = 4 } }, .timeout = timeout });
                defer outgoing.deinit(io);
                try outgoing.writer().writeAll("body");
                try expect.failure(error.TimedOut, outgoing.finish(io));
                try expect.equal(0, client.stats().in_use);
            }
        }
    }.inSim, .{});
}
