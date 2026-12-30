//! Datagrams and capsules (RFC 9297) on uplink's client and server: what
//! protocols that carry packets over HTTP are made of, as CONNECT-UDP (RFC 9298)
//! is. `connect` asks for such a protocol through a `Client`, `accept` takes it in
//! a handler, and both leave a `Conn` over the stream.
//!
//! It is an extended `CONNECT` over HTTP/2 and HTTP/3, and an `Upgrade` over
//! HTTP/1.1. As `ws`, it stands on the stream that `Client` and `Server` hand over.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const Client = @import("client/Client.zig");
const Upgraded = @import("client/Upgraded.zig");
const ServerRequest = @import("server/Request.zig");
const ServerResponse = @import("server/Response.zig");

/// The datagrams and capsules of one stream.
pub const Conn = @import("capsules/Conn.zig");

/// The fields no message has whose stream carries capsules (RFC 9297 §3).
const never_there = [_][]const u8{ "content-length", "content-type", "transfer-encoding" };

fn describesContent(headers: *const wire.fields.Headers) bool {
    for (headers.fields) |f| if (isOfContent(f.name)) return true;
    return false;
}

fn isOfContent(name: []const u8) bool {
    for (never_there) |other| if (std.ascii.eqlIgnoreCase(name, other)) return true;
    return false;
}

/// That a stream carries capsules (RFC 9297 §3.4), which both ends say for whoever
/// is between them.
const declaration: std.http.Header = .{ .name = "Capsule-Protocol", .value = "?1" };

/// Why a request was not accepted.
pub const AcceptError = error{
    /// It asks for no such protocol, or has a body or a field that describes one.
    /// The answer, a 400, went out.
    OtherProtocol,
    /// Writing the answer failed.
    WriteFailed,
    Canceled,
    OutOfMemory,
};

/// Take `request` over where it asks for `protocol`, the token of an `Upgrade` or
/// of an extended `CONNECT`, and answer with what fields `response` has besides,
/// no `Content-Type` among them, as there is no content (RFC 9297 §3).
/// What else the request says, its path among it, is for the caller to judge
/// first. The connection lasts until the handler returns, which ends the stream.
pub fn accept(io: Io, request: *ServerRequest, response: *ServerResponse, protocol: []const u8) AcceptError!Conn {
    const h = &request.headers;
    const by_connect = request.protocol != null;
    const is_asked = if (request.protocol) |asked|
        request.method.eql(.connect) and std.ascii.eqlIgnoreCase(asked, protocol)
    else
        request.method.eql(.get) and request.version == .http1_1 and
            h.hasToken("upgrade", protocol) and h.hasToken("connection", "upgrade");
    if (!is_asked or describesContent(h)) {
        response.status = .bad_request;
        response.closeAfter();
        response.send(io, "") catch |err| return failed(err);
        return error.OtherProtocol;
    }
    // As much as a stream's reader holds, so that a capsule read whole over one
    // version is over every other.
    switch (request.carrier) {
        .socket => |socket| try socket.holdRecord(),
        .stream => {},
    }
    response.status = if (by_connect) .ok else .switching_protocols;
    if (!by_connect) {
        response.header("Upgrade", protocol) catch |err| return failed(err);
        response.header("Connection", "Upgrade") catch |err| return failed(err);
    }
    response.header(declaration.name, declaration.value) catch |err| return failed(err);
    const stream = response.hijack(io) catch |err| return failed(err);
    return Conn.init(io, .{ .accepted = stream });
}

/// The answer did not go.
fn failed(err: ServerResponse.HijackError) AcceptError {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.WriteFailed,
    };
}

/// A stream a client opened. It must not move.
pub const Opened = struct {
    conn: Conn,
    stream: Upgraded,

    /// End the stream and let go of it. What was sent on it still arrives.
    pub fn deinit(o: *Opened, io: Io) void {
        o.stream.close(io);
        o.* = undefined;
    }
};

/// Why no stream was opened.
pub const ConnectError = Client.SendError || error{
    /// The server answered with something other than a 101, or a 2xx to an
    /// extended `CONNECT`.
    HandshakeRefused,
    /// A 101 to another protocol than the one asked for, or an answer that says it
    /// has content, or has none, where it is to have capsules.
    InvalidHandshake,
};

/// Ask `url`, an `http` or `https` one, for `protocol` through `client`, with
/// `headers` besides, into `out`; one that describes content is `InvalidHeader`. A
/// client that speaks HTTP/2 or HTTP/3 asks by an extended `CONNECT`, on a stream of
/// a shared connection; one in HTTP/1.1, or whose server's settings take none, asks
/// by `Upgrade`. `gpa` is for the call alone.
pub fn connect(out: *Opened, client: *Client, gpa: Allocator, io: Io, url: []const u8, protocol: []const u8, headers: []const std.http.Header) ConnectError!void {
    for (headers) |header| if (isOfContent(header.name)) return error.InvalidHeader;
    if (client.shared.options.hasStreams()) {
        if (open(out, client, gpa, io, url, protocol, headers, .connect)) return else |err| switch (err) {
            error.ExtendedConnectUnsupported => {},
            else => |e| return e,
        }
    }
    return open(out, client, gpa, io, url, protocol, headers, .upgrade);
}

/// HTTP/1.1's way to ask, and that of a stream.
const Form = enum { upgrade, connect };

fn open(out: *Opened, client: *Client, gpa: Allocator, io: Io, url: []const u8, protocol: []const u8, headers: []const std.http.Header, form: Form) ConnectError!void {
    const own = [_]std.http.Header{ declaration, .{ .name = "Connection", .value = "Upgrade" }, .{ .name = "Upgrade", .value = protocol } };
    const all = try std.mem.concat(gpa, std.http.Header, &.{ own[0..if (form == .connect) 1 else own.len], headers });
    defer gpa.free(all);
    var response = try client.send(io, .{
        .method = if (form == .connect) .connect else .get,
        .url = url,
        .headers = all,
        .protocol = if (form == .connect) protocol else null,
    });
    defer response.deinit(io);
    const h = &response.headers;
    switch (form) {
        .connect => if (@backingInt(response.status) / 100 != 2) return error.HandshakeRefused,
        .upgrade => {
            if (response.status != .switching_protocols) return error.HandshakeRefused;
            if (!h.hasToken("upgrade", protocol) or !h.hasToken("connection", "upgrade")) return error.InvalidHandshake;
        },
    }
    switch (response.status) {
        .no_content, .reset_content, .partial_content => return error.InvalidHandshake,
        else => if (describesContent(h)) return error.InvalidHandshake,
    }
    out.stream = response.upgrade(io) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.NotUpgraded => error.InvalidHandshake,
    };
    errdefer out.stream.close(io);
    out.stream.unbind();
    out.conn = try Conn.init(io, .{ .opened = &out.stream });
}

test {
    _ = Conn;
}
