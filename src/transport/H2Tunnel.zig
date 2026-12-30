//! A tunnel through an HTTP/2 proxy (RFC 9113 §8.5): a connection to the proxy
//! that speaks HTTP/2 (`H2`), one `CONNECT` stream on it, and the target's
//! connection going over that stream as another's goes over a socket.
//!
//! One stream to one proxy connection, as curl's HTTP/2 proxy filter holds: the
//! tunnel owns what it runs on, and the target's connection closes it all. A
//! proxy that will not speak HTTP/2 is refused rather than asked again over
//! HTTP/1.1: a caller who named `Proxy.http2` gets it or hears why not.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const message = wire.message;
const hpack = wire.hpack;
const h1 = wire.h1;
const fields = wire.fields;
const span = @import("../span.zig");
const Connection = @import("Connection.zig");
const Context = @import("Context.zig");
const Diagnostics = @import("Diagnostics.zig");
const H2 = @import("H2.zig");
const Multiplexed = @import("Multiplexed.zig");
const Outbox = @import("Outbox.zig");
const ProxyAuth = @import("ProxyAuth.zig");
const Stream = @import("Stream.zig");
const Timed = @import("../net/Timed.zig");

const H2Tunnel = @This();

gpa: Allocator,
shared: *Multiplexed,
stream: *Stream,
carrier: Connection.Carrier = .{ .vtable = &.{
    .read = read,
    .write = write,
    .awaitReadable = awaitReadable,
    .look = look,
    .close = close,
} },

/// Whether `route` goes through a tunnel of this kind: an `http` target goes
/// through such a proxy as through any other, in HTTP/1.1's absolute form.
pub fn serves(route: Context.Route) bool {
    const slot = route.proxy orelse return false;
    return route.secure and slot.proxy.http2;
}

/// The connection to `route`, which `serves` it, through a new stream to its
/// proxy. A proxy that asks for an answer is asked again on a new connection,
/// with the answer, and once more for a Digest nonce gone stale.
pub fn open(ctx: *Context, io: Io, route: Context.Route, options: Connection.OpenOptions) Connection.OpenError!*Connection {
    var attempts: u8 = 0;
    while (true) : (attempts += 1) {
        var again = false;
        return openOnce(ctx, io, route, options, &again) catch |err| switch (err) {
            error.ProxyAuthenticationRequired => if (attempts < 2 and again) continue else error.ProxyAuthenticationRequired,
            else => |e| e,
        };
    }
}

fn openOnce(ctx: *Context, io: Io, route: Context.Route, options: Connection.OpenOptions, again: *bool) Connection.OpenError!*Connection {
    const slot = route.proxy.?;
    // The proxy as a target of its own: its TLS, if it has any, offers `h2`;
    // nothing is tunneled on it but by the stream below.
    var to_proxy = route;
    to_proxy.secure = false;
    to_proxy.protocol = .h2_prior_knowledge;
    const below = try Connection.open(ctx, io, to_proxy, options);
    if (!below.proxySpeaksH2()) {
        below.close(io);
        return error.ProxyProtocolError;
    }
    const h = H2.create(ctx, io, below) catch |err| {
        below.close(io);
        return err;
    };

    if (options.diagnostics) |d| d.stage = .tunnel;
    const started = if (ctx.observer != null) Io.Clock.awake.now(io) else null;
    const st = connect(ctx, io, h, route, slot, options, again) catch |err| {
        h.close(io);
        return err;
    };
    if (ctx.observer) |o| o.emit(.{ .tunnel = .{ .took = span.since(io, started.?) } });

    const tunnel = ctx.gpa.create(H2Tunnel) catch {
        st.finish(io);
        h.close(io);
        return error.OutOfMemory;
    };
    tunnel.* = .{ .gpa = ctx.gpa, .shared = h, .stream = st };
    // From here the target's connection owns the tunnel, and closes it on failing.
    const conn = try Connection.openOver(ctx, io, route, &tunnel.carrier, below.endpoint(), options);
    conn.peer = below.peer;
    return conn;
}

/// Ask the proxy for the route with `CONNECT`, and wait for its answer: the
/// stream, once a 2xx opened it.
fn connect(ctx: *Context, io: Io, h: *Multiplexed, route: Context.Route, slot: *Context.Proxies.Slot, options: Connection.OpenOptions, again: *bool) Connection.OpenError!*Stream {
    const proxy = slot.proxy;
    var authority_buf: [Io.net.HostName.max_len + 8]u8 = undefined;
    var aw: Io.Writer = .fixed(&authority_buf);
    Connection.writeAuthority(&aw, route.host(), route.port) catch return error.InvalidHostName;
    const authority = aw.buffered();

    // The lines of a `CONNECT` as HTTP/1.1 writes them, then as fields: what a
    // connection's own they name stays behind.
    var lines_buf: [4096]u8 = undefined;
    var lw: Io.Writer = .fixed(&lines_buf);
    const default_lines = [_]std.http.Header{.{ .name = "Proxy-Authorization", .value = "" }};
    const lines = proxy.connect_headers orelse &default_lines;
    // The answer this CONNECT carries; null when its lines have no place for one.
    var given: ?ProxyAuth.Given = null;
    for (lines) |line| {
        h1.checkHeader(line) catch return error.ProxyProtocolError;
        if (std.ascii.eqlIgnoreCase(line.name, "proxy-authorization") and line.value.len == 0) {
            given = slot.auth.writeField(io, &lw, proxy.credential, "CONNECT", authority) catch return error.ProxyProtocolError;
        } else h1.writeField(&lw, line) catch return error.ProxyProtocolError;
    }
    var list: [32]hpack.Field = undefined;
    const pseudo = (message.Pseudo{ .method = "CONNECT", .authority = authority }).put(&list) catch return error.ProxyProtocolError;
    const n = message.appendLines(&list, pseudo, lines_buf[0..lw.end]) catch return error.ProxyProtocolError;

    var until = options.deadline;
    var bound: Diagnostics.Timeout = .deadline;
    if (ctx.timeouts.handshake) |limit| {
        const handshake = span.after(Io.Clock.awake.now(io), limit);
        if (until == null or span.before(handshake, until.?)) {
            until = handshake;
            bound = .handshake;
        }
    }
    const st = h.open(io, list[0..n], .{ .deadline = until }) catch |err| switch (err) {
        error.HeadTooLarge => return error.ProxyProtocolError,
        // Its connection was over before the proxy was asked.
        error.Refused => return error.ConnectionFailed,
        else => |e| {
            if (e == error.TimedOut) nameLimit(io, options.diagnostics, until, bound);
            return streamError(e);
        },
    };
    errdefer st.finish(io);
    st.awaitHead(io, until) catch |err| {
        if (err == error.TimedOut) nameLimit(io, options.diagnostics, until, bound);
        return streamError(err);
    };
    const status = st.status.?;
    if (status / 100 == 2) {
        // What the stream carries keeps its own time, as the connection over it says.
        st.unbound = true;
        st.write_patience = .{};
        return st;
    }
    if (options.diagnostics) |d| d.proxy_status = status;
    if (status != 407) return error.ProxyRefused;
    const headers: fields.Headers = .init(st.fields);
    var offered_buf: [256]u8 = undefined;
    var offered: Io.Writer = .fixed(&offered_buf);
    const answered = slot.auth.challenged(ctx.gpa, io, proxy.credential, given orelse .none, &headers, &offered) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ProxyAuthMethodUnsupported => {
            if (options.diagnostics) |d| d.proxy_offered.set(offered.buffered(), offered.end == offered_buf.len);
            return error.ProxyAuthMethodUnsupported;
        },
    };
    if (answered and given != null) again.* = true;
    return error.ProxyAuthenticationRequired;
}

/// Say which limit ran out on a `CONNECT` that has until `until`, `bound`'s:
/// the connection it goes on is shared, and tells no one request.
fn nameLimit(io: Io, diagnostics: ?*Diagnostics, until: ?Io.Timestamp, bound: Diagnostics.Timeout) void {
    const d = diagnostics orelse return;
    const spent = until != null and !span.before(Io.Clock.awake.now(io), until.?);
    d.timeout = if (spent) bound else .activity;
}

fn streamError(err: Stream.Error) Connection.OpenError {
    return switch (err) {
        error.ConnectionFailed => error.ConnectionFailed,
        error.TlsFailed => error.TlsFailed,
        error.ClientCertificateRejected => error.ClientCertificateRejected,
        // The proxy went away before it took the stream.
        error.Refused => error.ProxyRefused,
        error.TimedOut => error.TimedOut,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn of(carrier: *Connection.Carrier) *H2Tunnel {
    return @alignCast(@fieldParentPtr("carrier", carrier));
}

fn carried(err: Stream.Error) Connection.Carrier.Error {
    return switch (err) {
        error.TimedOut => error.TimedOut,
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.ConnectionFailed, error.TlsFailed, error.ClientCertificateRejected, error.Refused, error.ConcurrencyUnavailable => error.Broken,
    };
}

fn read(carrier: *Connection.Carrier, io: Io, dest: []u8, deadline: ?Io.Timestamp) Connection.Carrier.Error!usize {
    const st = of(carrier).stream;
    st.read_deadline = deadline;
    var w: Io.Writer = .fixed(dest);
    return st.reader(io).stream(&w, .limited(dest.len)) catch |err| switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.WriteFailed => aegis.assert.never("`.limited` keeps a read to the room `dest` has"),
        error.ReadFailed => carried(st.read_failure.?),
    };
}

fn write(carrier: *Connection.Carrier, io: Io, header: []const u8, data: []const []const u8, splat: usize, deadline: ?Io.Timestamp) Connection.Carrier.Error!usize {
    const t = of(carrier);
    t.stream.send(io, header, false, deadline) catch |err| return carried(err);
    var room: [1024]u8 = undefined;
    var pieces: Outbox.Pieces = .init(data, splat, &room);
    while (pieces.next()) |piece| t.stream.send(io, piece, false, deadline) catch |err| return carried(err);
    return header.len + Io.Writer.countSplat(data, splat);
}

fn awaitReadable(carrier: *Connection.Carrier, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    const st = of(carrier).stream;
    // The last read's is over with it, and the wait ends nothing.
    st.read_deadline = null;
    return st.awaitReadable(io, timeout);
}

fn look(carrier: *Connection.Carrier, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!Connection.Look {
    const t = of(carrier);
    // The look at the proxy's connection takes the stream's frames too. A
    // proxy that is leaving takes the tunnel with it.
    _ = try t.shared.alive(io, deadline);
    // What came before the proxy's connection ended is there to read still.
    if (t.stream.waits(io)) return .waiting;
    if (!t.shared.usable(io)) return .ended;
    return if (try t.stream.arrived(io)) .waiting else .idle;
}

fn close(carrier: *Connection.Carrier, io: Io) void {
    const t = of(carrier);
    const gpa = t.gpa;
    // The reset is a courtesy: the proxy's connection closes next.
    t.stream.write_patience = .{ .until = span.after(Io.Clock.awake.now(io), Connection.last_word) };
    t.stream.finish(io);
    t.shared.close(io);
    gpa.destroy(t);
}

test "a tunnel's lack of memory reaches the connection over it by name, and a failure of the proxy's as a broken one" {
    const expect = @import("shakedown").expect;
    try expect.equal(error.OutOfMemory, carried(error.OutOfMemory));
    try expect.equal(error.Broken, carried(error.ConnectionFailed));
    try expect.equal(error.Broken, carried(error.Refused));
}
