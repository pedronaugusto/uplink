//! Test-only: a proxy on 127.0.0.1 (or the address it is given: a node of a
//! simulated network), as a company runs one. Over HTTP,
//! `CONNECT host:port` opens a tunnel and a request with an absolute URL is
//! passed on to its host; over SOCKS 4, 4a, 5 and 5h, the CONNECT command
//! opens a tunnel. It can require credentials, Basic or Digest for HTTP,
//! RFC 1929's for SOCKS5, and records each request's first line and how it
//! was answered for.

const std = @import("std");
const aegis = @import("aegis");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Server = @import("Server.zig");

const Proxy = @This();

io: Io,
gpa: Allocator,
listener: Io.net.Server,
/// Where it listens; `port` is its port.
address: Io.net.IpAddress,
port: u16,
options: Options,
task: Io.Future(void) = undefined,
group: Io.Group = .init,
stopping: sync.Latch = .init(.clear),
/// Each request's first line, one to a line; SOCKS requests as `SOCKS <v>
/// <host>:<port>`.
log: aegis.BlockingGuarded(std.ArrayList(u8)),
/// Connections accepted.
accepted: sync.Counter = .init(.fromRaw(0)),
/// Requests refused for want of credentials.
challenges: sync.Counter = .init(.fromRaw(0)),

pub const Options = struct {
    kind: Kind = .http,
    /// `user:password` the proxy requires; null takes anyone.
    credential: ?[]const u8 = null,
    /// How an HTTP proxy asks for the credential.
    scheme: enum { basic, digest } = .basic,
    /// What an HTTP proxy asks with, overriding `scheme`: `Negotiate`, say.
    challenge: ?[]const u8 = null,
    /// Refuse every tunnel with this status.
    refuse: ?u16 = null,
    /// Answer every SOCKS5 request with this reply code (RFC 1928 §6).
    reply: u8 = 0,
    /// Read what a client sends and never answer.
    stall: bool = false,
    /// Where to listen; 127.0.0.1 on a port of the system's choosing when null.
    listen: ?Io.net.IpAddress = null,
    /// How a target's name is found: every name the tests make up stands for
    /// this machine (`loopback`), or the `Io`'s own lookup finds it (`lookup`:
    /// a simulated network's DNS).
    names: enum { loopback, lookup } = .loopback,
};

pub const Kind = enum { http, socks };

pub fn start(gpa: Allocator, io: Io, options: Options) !*Proxy {
    const p = try gpa.create(Proxy);
    errdefer gpa.destroy(p);
    var listener = try (options.listen orelse try Io.net.IpAddress.parse("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    errdefer listener.deinit(io);
    const address = listener.socket.address;
    p.* = .{ .io = io, .gpa = gpa, .listener = listener, .address = address, .port = address.getPort(), .options = options, .log = .init(.empty) };
    p.task = io.concurrent(serve, .{p}) catch return error.SkipZigTest;
    return p;
}

pub fn stop(p: *Proxy) void {
    const io = p.io;
    p.stopping.store(.set, .release);
    // a wake that cannot connect finds the proxy already gone, which is what the stop waits for
    if (p.address.connect(io, .{ .mode = .stream })) |stream| stream.close(io) else |_| {}
    p.task.await(io);
    p.group.cancel(io);
    p.listener.deinit(io);
    var held = p.log.acquireUncancelable(io);
    held.value().deinit(p.gpa);
    held.deinit(io);
    p.gpa.destroy(p);
}

/// A copy of the log, in `gpa`.
pub fn lines(p: *Proxy, gpa: Allocator) ![]u8 {
    var held = p.log.acquireUncancelable(p.io);
    defer held.deinit(p.io);
    return gpa.dupe(u8, held.value().items);
}

fn note(p: *Proxy, comptime format: []const u8, args: anytype) void {
    var held = p.log.acquireUncancelable(p.io);
    defer held.deinit(p.io);
    held.value().print(p.gpa, format ++ "\n", args) catch return;
}

fn serve(p: *Proxy) void {
    while (true) {
        const stream = p.listener.accept(p.io) catch return;
        if (p.stopping.load(.acquire) == .set) return stream.close(p.io);
        sync.bump(&p.accepted);
        p.group.concurrent(p.io, handle, .{ p, stream }) catch stream.close(p.io);
    }
}

fn handle(p: *Proxy, stream: Io.net.Stream) void {
    defer stream.close(p.io);
    var read_buffer: [16 << 10]u8 = undefined;
    var write_buffer: [1024]u8 = undefined;
    var r = stream.reader(p.io, &read_buffer);
    var w = stream.writer(p.io, &write_buffer);
    switch (p.options.kind) {
        .http => p.handleHttp(&r.interface, &w.interface, stream) catch return,
        .socks => p.handleSocks(&r.interface, &w.interface, stream) catch return,
    }
}

fn handleHttp(p: *Proxy, r: *Io.Reader, w: *Io.Writer, client: Io.net.Stream) !void {
    while (true) {
        while (std.mem.find(u8, r.buffered(), "\r\n\r\n") == null) try r.fillMore();
        const head_len = std.mem.find(u8, r.buffered(), "\r\n\r\n").? + 4;
        const head = r.buffered()[0..head_len];
        const line = head[0 .. std.mem.find(u8, head, "\r\n") orelse head.len];
        const answered = Server.headerValue(head, "proxy-authorization");
        p.note("{s} [{s}]", .{ line, if (answered) |a| a[0..@min(a.len, 6)] else "none" });
        if (!p.authorized(line, answered)) {
            sync.bump(&p.challenges);
            r.toss(head_len);
            try p.challenge(w);
            continue;
        }
        if (p.options.refuse) |status| {
            try w.print("HTTP/1.1 {d} Refused\r\nContent-Length: 0\r\n\r\n", .{status});
            return w.flush();
        }
        const target = line[std.mem.findScalar(u8, line, ' ').? + 1 .. std.mem.findScalarPos(u8, line, std.mem.findScalar(u8, line, ' ').? + 1, ' ').?];
        if (std.mem.startsWith(u8, line, "CONNECT ")) {
            const upstream = try p.dialAuthority(target);
            defer upstream.close(p.io);
            r.toss(head_len);
            try w.writeAll("HTTP/1.1 200 Connection established\r\n\r\n");
            try w.flush();
            return relay(p.io, client, r, upstream);
        }
        // Absolute form: the request goes to its host as it came, and the
        // connection becomes a tunnel to that host.
        const after_scheme = (std.mem.find(u8, target, "://") orelse return error.BadRequest) + 3;
        const authority_end = std.mem.findScalarPos(u8, target, after_scheme, '/') orelse target.len;
        const upstream = try p.dialAuthority(target[after_scheme..authority_end]);
        defer upstream.close(p.io);
        return relay(p.io, client, r, upstream);
    }
}

/// The path and query a request line sends an HTTP proxy, or a `CONNECT`'s
/// authority: what a Digest answer names as its `uri`.
fn targetOf(line: []const u8) []const u8 {
    var words = std.mem.splitScalar(u8, line, ' ');
    _ = words.first();
    const target = words.next() orelse return "";
    const authority = (std.mem.find(u8, target, "://") orelse return target) + 3;
    return target[std.mem.findScalarPos(u8, target, authority, '/') orelse target.len ..];
}

fn authorized(p: *Proxy, line: []const u8, answered: ?[]const u8) bool {
    const want = p.options.credential orelse return true;
    if (p.options.challenge != null) return false;
    const answer = answered orelse return false;
    switch (p.options.scheme) {
        .basic => {
            var expect_buf: [256]u8 = undefined;
            const encoded = std.base64.standard.Encoder.encode(&expect_buf, want);
            return std.mem.startsWith(u8, answer, "Basic ") and std.mem.eql(u8, answer["Basic ".len..], encoded);
        },
        // The test checks the Digest answer's shape and the target it is
        // made over; RFC 7616's arithmetic is proved against its own
        // examples in `wire.auth`.
        .digest => {
            const name = "uri=\"";
            const at = (std.mem.find(u8, answer, name) orelse return false) + name.len;
            const uri = answer[at .. std.mem.findScalarPos(u8, answer, at, '"') orelse return false];
            return std.mem.startsWith(u8, answer, "Digest ") and std.mem.eql(u8, uri, targetOf(line)) and std.mem.find(u8, answer, "nonce=\"proxy-nonce\"") != null;
        },
    }
}

fn challenge(p: *Proxy, w: *Io.Writer) !void {
    const value = p.options.challenge orelse switch (p.options.scheme) {
        .basic => "Basic realm=\"proxy\"",
        .digest => "Digest realm=\"proxy\", nonce=\"proxy-nonce\", qop=\"auth\", algorithm=SHA-256",
    };
    try w.print("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: {s}\r\nContent-Length: 0\r\n\r\n", .{value});
    try w.flush();
}

fn handleSocks(p: *Proxy, r: *Io.Reader, w: *Io.Writer, client: Io.net.Stream) !void {
    const version = try r.takeByte();
    // Ends when the client closes, or stop cancels the task.
    if (p.options.stall) while (true) {
        _ = try r.takeByte();
    };
    var host_buf: [256]u8 = undefined;
    var host: []const u8 = undefined;
    var port: u16 = undefined;
    if (version == 4) {
        _ = try r.takeByte(); // CONNECT
        port = try r.takeInt(u16, .big);
        const ip = (try r.takeArray(4)).*;
        _ = try r.takeDelimiterInclusive(0); // user
        if (ip[0] == 0 and ip[1] == 0 and ip[2] == 0 and ip[3] != 0) {
            const name = try r.takeDelimiterExclusive(0);
            r.toss(1);
            host = try std.mem.print(&host_buf, "{s}", .{name});
        } else host = try std.mem.print(&host_buf, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] });
        p.note("SOCKS 4 {s}:{d}", .{ host, port });
        try w.writeAll(&.{ 0, 90, 0, 0, 0, 0, 0, 0 });
        try w.flush();
    } else {
        const methods = try r.take(try r.takeByte());
        const want_auth = p.options.credential != null;
        if (want_auth and std.mem.findScalar(u8, methods, 2) == null) {
            try w.writeAll(&.{ 5, 255 });
            return w.flush();
        }
        try w.writeAll(&.{ 5, if (want_auth) 2 else 0 });
        try w.flush();
        if (want_auth) {
            _ = try r.takeByte();
            const user = try r.take(try r.takeByte());
            var given_buf: [512]u8 = undefined;
            var given: std.ArrayList(u8) = .initBuffer(&given_buf);
            given.appendSliceAssumeCapacity(user);
            given.appendAssumeCapacity(':');
            given.appendSliceAssumeCapacity(try r.take(try r.takeByte()));
            const ok = std.mem.eql(u8, given.items, p.options.credential.?);
            try w.writeAll(&.{ 1, if (ok) 0 else 1 });
            try w.flush();
            if (!ok) return;
        }
        _ = try r.takeArray(3); // version, CONNECT, reserved
        switch (try r.takeByte()) {
            1 => {
                const ip = (try r.takeArray(4)).*;
                host = try std.mem.print(&host_buf, "{d}.{d}.{d}.{d}", .{ ip[0], ip[1], ip[2], ip[3] });
            },
            3 => host = try std.mem.print(&host_buf, "{s}", .{try r.take(try r.takeByte())}),
            4 => {
                const ip = (try r.takeArray(16)).*;
                // The tests' IPv6 targets are all loopback.
                if (!std.mem.eql(u8, &ip, &(@as([15]u8, @splat(0)) ++ .{1}))) return error.BadRequest;
                host = try std.mem.print(&host_buf, "[::1]", .{});
            },
            else => return error.BadRequest,
        }
        port = try r.takeInt(u16, .big);
        p.note("SOCKS 5 {s}:{d}", .{ host, port });
        try w.writeAll(&.{ 5, p.options.reply, 0, 1, 127, 0, 0, 1, 0, 0 });
        try w.flush();
        if (p.options.reply != 0) return;
    }
    var authority_buf: [300]u8 = undefined;
    const upstream = try p.dialAuthority(try std.mem.print(&authority_buf, "{s}:{d}", .{ host, port }));
    defer upstream.close(p.io);
    return relay(p.io, client, r, upstream);
}

fn dialAuthority(p: *Proxy, authority: []const u8) !Io.net.Stream {
    const io = p.io;
    const colon = std.mem.findScalarLast(u8, authority, ':') orelse return error.BadRequest;
    const port = try std.fmt.parseUnsigned(u16, authority[colon + 1 ..], 10);
    var host = authority[0..colon];
    if (host.len >= 2 and host[0] == '[') host = host[1 .. host.len - 1];
    if (p.options.names == .lookup) {
        if (Io.net.IpAddress.parse(host, port)) |address| return address.connect(io, .{ .mode = .stream }) else |_| {}
        return (try Io.net.HostName.init(host)).connect(io, port, .{ .mode = .stream });
    }
    // Names the tests make up all stand for this machine.
    if (std.mem.eql(u8, host, "localhost") or std.mem.eql(u8, host, "::1") or std.mem.endsWith(u8, host, ".test")) host = "127.0.0.1";
    const address = try Io.net.IpAddress.parse(host, port);
    return address.connect(io, .{ .mode = .stream });
}

/// Copy both ways between `client`, whose bytes already read wait in
/// `pending`, and `upstream`, until either side ends.
fn relay(io: Io, client: Io.net.Stream, pending: *Io.Reader, upstream: Io.net.Stream) !void {
    var back = try io.concurrent(copy, .{ io, upstream, client });
    defer back.cancel(io);
    pump(io, pending, upstream);
    back.await(io);
}

fn copy(io: Io, from: Io.net.Stream, to: Io.net.Stream) void {
    var in_buffer: [16 << 10]u8 = undefined;
    var r = from.reader(io, &in_buffer);
    pump(io, &r.interface, to);
}

/// Pass on what `r` gives, each piece as it comes, until it ends; then end
/// `to`'s sending side.
fn pump(io: Io, r: *Io.Reader, to: Io.net.Stream) void {
    var out_buffer: [16 << 10]u8 = undefined;
    var w = to.writer(io, &out_buffer);
    while (true) {
        if (r.bufferedLen() == 0) r.fillMore() catch break;
        w.interface.writeAll(r.buffered()) catch break;
        r.tossBuffered();
        w.interface.flush() catch break;
    }
    // The end goes on even when the proxy is stopping: a cancelation that
    // skipped it left the other direction waiting on a peer that waits for
    // more, and `stop` waiting on both.
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    // either side ending ends the tunnel; there is nothing to report
    to.shutdown(io, .send) catch {};
}
