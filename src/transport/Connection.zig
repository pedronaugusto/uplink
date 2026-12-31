//! One connection: a TCP socket, and the layers a route needs on it. TLS
//! to an `https` proxy, a `CONNECT` or SOCKS tunnel through the proxy, and
//! TLS to the target inside whatever came before: every layer is an
//! `Io.Reader` and `Io.Writer` over the one below, so a tunnel inside TLS
//! inside TCP is the same code as TLS alone.
//!
//! Every read and write on the socket goes through one place, which keeps
//! the connection's deadlines: the activity timeout of the operation, the
//! handshake's while one is under way, the request's own deadline, and the
//! low-speed window's end. The nearest is kept by reactor's `Deadlines`:
//! in the kernel on a reactor runtime, by a task of its own that the
//! deadline cancels on any other `Io`. Where no task can be had for that,
//! the operation is bounded by the `Io` itself where it can be
//! (`operateTimeout`), and refused with `ConcurrencyUnavailable` where it
//! cannot: it never runs unbounded. An operation with no deadline to keep
//! reads no clock. A connection whose deadline fired is never used again.
//!
//! The socket's buffers come from the client's pool. A connection put away
//! idle gives them back, keeping only what its TLS sessions need.

const std = @import("std");
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const reactor = @import("reactor");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const cloak = @import("cloak");
const tls = @import("../tls.zig");
const wire = @import("uplink.wire");
const h1 = wire.h1;
const fields = wire.fields;
const socks = wire.socks;
const dial = @import("../net/dial.zig");
const Resolver = @import("../net/Resolver.zig");
const stream_owner = @import("../net/stream.zig");
const Context = @import("Context.zig");
const BufferPool = @import("BufferPool.zig");
const span = @import("../span.zig");
const awake = @import("awake.zig");
const Diagnostics = @import("Diagnostics.zig");
const Proxy = @import("Proxy.zig");
const ProxyAuth = @import("ProxyAuth.zig");
const Timed = @import("../net/Timed.zig");
const watching = @import("../net/watching.zig");
const Duplex = @import("Duplex.zig");

const Connection = @This();

/// Private: the client's shared state.
ctx: *Context,
/// Private: the current exchange's `Io`, for the reader and writer
/// adapters, which cannot take one per call. A shared connection's stays
/// the one it was made shared with.
io: Io,
/// Private: what the bottom layer goes over.
bottom: Bottom,
/// Where the connection goes.
route: Context.Route,
/// The address at the other end, the server's or its proxy's; null for one
/// that has none.
peer: ?Io.net.IpAddress = null,
/// When it was opened, for the pool (`Pool.Options.max_lifetime`).
opened: awake.Instant,
/// Private: the socket's reader and writer.
input: SocketReader,
output: SocketWriter,
/// Private: TLS to the proxy (0) and to the target (1), as there are.
sessions: [2]cloak.tls.Session = undefined,
session_on: [2]bool = .{ false, false },
session_buffers: [2][2]BufferPool.Buffer = undefined,
/// Each session's client credential, which it borrows.
credentials: [2]cloak.tls.ClientCredential = undefined,
/// Requests name the whole URL: through a proxy, to an `http` target.
absolute_form: bool = false,
/// Private: the socket's operations, each ended at its deadline.
timed: Timed,
/// Private: when the handshake under way must be done, on the awake clock.
handshake_until: ?Io.Timestamp = null,
/// Private: the timeout `handshake_until` keeps, which for a SOCKS
/// negotiation may be `connect`'s.
handshake_bound: Diagnostics.Timeout = .handshake,
/// Private: the exchange's own deadline, on the awake clock.
deadline: ?Io.Timestamp = null,
/// Private: the low-speed window.
speed: Speed = .{},
/// Private: which limit the deadline last armed is, a read's and a write's.
armed: Armed = .{},
/// Why the first operation that failed did; `failed` reads it.
failure: aegis.Atomic(Failure) = .init(.none),
/// Private: HTTP/2: exchanges read and write it at once, one reading
/// while others write. A read's deadline is the reading exchange's to give
/// up at (`patience`), and ends nothing; a write has the activity timeout and
/// the time of the task that writes (`write_patience`), and one that runs out
/// ends the connection. The low-speed window counts what is read.
shared: bool = false,
/// How long the exchange reading a shared connection waits for its reads.
patience: span.Patience = .{},
/// Private: why the last read of a shared connection was given up, the
/// connection as it was (`gaveUp`).
gave_up: ?GaveUp = null,
/// When a byte last came on a shared connection that asks after a silent
/// server; null for one that does not. The reading task's.
last_byte: ?Io.Timestamp = null,
/// Private: a read was given up before now, which a session keeps as its
/// first failure.
given_up: bool = false,
/// Private: whether the task that wrote ended a write of a shared
/// connection, by a cancel or out of time. The one task that writes at a time
/// has it.
cut: Cut = .none,
/// Private: how the request's body stands (`heedAnswer`).
upload: Upload = .none,
/// Private: the bytes written since `heedAnswer`.
uploaded: usize = 0,
/// Whether any of an answer was seen while the request's body was written.
heard: bool = false,
/// The request's body and its answer go at the same time, each a task's (`goBothWays`).
duplex: Duplex = .{},
/// Private: the bytes written since the reading task looked, for the low-speed window.
sent_beside: aegis.Atomic(aegis.units.Bytes(u64)) = .init(.fromRaw(0)),
/// Private: the task that writes gave the exchange up (`giveUpBeside`).
is_given_up: sync.Latch = .init(.clear),
/// The exchange this connection serves, for its failure details; null
/// between exchanges.
diagnostics: ?*Diagnostics = null,
/// Private: no timeout bounds its operations any more (`unbind`).
unbound: bool = false,
/// When an unbound connection's reads end, on the awake clock; null for
/// none. The reading task's own.
read_until: ?Io.Timestamp = null,
/// What bounds each write of an unbound connection, and on a shared one those
/// of the task that writes now; one that runs out ends the connection. The
/// writing task's own.
write_patience: span.Patience = .{},

/// Why a read of a shared connection was given up, or a write of it ended:
/// its exchange's time ran out, or its task was canceled.
pub const GaveUp = error{ TimedOut, Canceled };

/// What the task that wrote did to a shared connection's writes.
const Cut = enum {
    none,
    /// A cancel of its own ended one, which may have sent part of a frame:
    /// nothing more is written. The task has yet to hear of it.
    canceled,
    /// Its time ended one, as a cancel does.
    timed_out,
    /// The task has heard (`writeCut`).
    told,
};

/// The limits last armed. A read and a write may be under way at once.
const Armed = struct {
    read: aegis.Atomic(Diagnostics.Timeout) = .init(.activity),
    write: aegis.Atomic(Diagnostics.Timeout) = .init(.activity),

    fn set(a: *Armed, kind: Diagnostics.Timeout, reading: bool) void {
        (if (reading) &a.read else &a.write).store(kind, .monotonic);
    }

    fn get(a: *const Armed, reading: bool) Diagnostics.Timeout {
        return (if (reading) &a.read else &a.write).load(.monotonic);
    }
};

/// How the request's body stands, over HTTP/1.1.
const Upload = enum {
    /// None is written.
    none,
    /// It is written, with an eye to an answer that comes first.
    body,
    /// The server answered without the rest of it, which goes nowhere.
    answered,
};

/// Why an operation failed.
pub const Failure = enum(u8) {
    none,
    timed_out,
    canceled,
    broken,
    /// No task and no bound of the `Io`'s own could keep the operation's
    /// deadline: it did not run.
    unbounded,
    /// The connection it goes over, an HTTP/2 proxy's, had no memory for it.
    out_of_memory,
};

/// Errors from `open`: a lookup's failure as `Resolver.lookup` names it
/// (`UnknownHostName`, `NoAddressReturned`, `NameServerFailure`, ...), or the
/// connection's.
pub const OpenError = Resolver.LookupError || error{
    /// A Unix socket's or a named pipe's path names no file.
    FileNotFound,
    ConnectionFailed,
    /// A socket option `Dial.socket` asked for is one the system has none
    /// of, or refuses.
    OptionUnsupported,
    /// Every address was refused to this process.
    AccessDenied,
    /// The name has no address of `Dial.local_address`'s family.
    AddressFamilyMismatch,
    /// `Dial.named_pipe` on a system with no named pipes: Windows' alone.
    NamedPipeUnsupported,
    TimedOut,
    TlsFailed,
    ClientCertificateRejected,
    ClientCertificateSchemeUnsupported,
    CertificateBundleUnreadable,
    ProxyRefused,
    ProxyAuthenticationRequired,
    ProxyAuthMethodUnsupported,
    ProxyAddressUnsupported,
    ProxyHostUnreachable,
    ProxyProtocolError,
    ConcurrencyUnavailable,
    OutOfMemory,
    Canceled,
};

/// Errors from a read or write on an open connection.
pub const IoError = error{
    ConnectionFailed,
    TimedOut,
    /// No task and no bound of the `Io`'s own could keep an operation's
    /// deadline: it did not run.
    ConcurrencyUnavailable,
    TlsFailed,
    ClientCertificateRejected,
    Canceled,
    /// No memory for a frame of an HTTP/2 connection, which ended with it: of
    /// this one's own, or of the one to the proxy that carries it.
    OutOfMemory,
};

/// What a connection's bottom layer goes over.
const Bottom = union(enum) {
    /// A socket or pipe, and its one owner.
    endpoint: stream_owner.Owned,
    /// A tunnel an upper layer made, which the connection closes with itself.
    carrier: *Carrier,
};

/// What a connection goes over instead of a socket: its bytes both ways, each
/// operation ended at the deadline the connection gives it. One read and one
/// write may be under way at once, as on a socket.
pub const Carrier = struct {
    vtable: *const VTable,

    pub const Error = error{ EndOfStream, TimedOut, Canceled, OutOfMemory, Broken };

    pub const VTable = struct {
        read: *const fn (c: *Carrier, io: Io, dest: []u8, deadline: ?Io.Timestamp) Error!usize,
        /// `header`, every slice of `data` but the last, and the last
        /// `splat` times, whole: the bytes moved.
        write: *const fn (c: *Carrier, io: Io, header: []const u8, data: []const []const u8, splat: usize, deadline: ?Io.Timestamp) Error!usize,
        awaitReadable: *const fn (c: *Carrier, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness,
        /// As `Connection.look`: what came for the stream while nobody read it.
        /// What the look itself has to write or wait for ends at `deadline`.
        look: *const fn (c: *Carrier, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!Look,
        close: *const fn (c: *Carrier, io: Io) void,
    };

    fn write(c: *Carrier, io: Io, header: []const u8, data: []const []const u8, splat: usize, deadline: ?Io.Timestamp) Error!usize {
        return c.vtable.write(c, io, header, data, splat, deadline);
    }
};

/// What `open` needs besides the route.
pub const OpenOptions = struct {
    /// Where a failure's details go.
    diagnostics: ?*Diagnostics = null,
    /// The exchange's own deadline, on the awake clock: the connection and
    /// every layer must be done by then.
    deadline: ?Io.Timestamp = null,
    /// The HTTPS records of an `https` origin that no proxy is between.
    records: dial.Https.Records = .asked_for,
    /// How long the lookup of `records` took, where they are given: the connect
    /// timeout covers both.
    records_took: Io.Duration = .zero,
};

/// A connection to `route`, through its proxy, with every layer started.
pub fn open(ctx: *Context, io: Io, route: Context.Route, options: OpenOptions) OpenError!*Connection {
    // A proxy that asks for an answer to a tunnel is asked again on a new
    // connection, with the answer; and once more for a Digest nonce gone
    // stale.
    var attempts: u8 = 0;
    var ech: Ech = .published;
    // After a refused ECH: what the server gave for a retry, which cloak
    // writes over `untouched` only when the server authenticated as the
    // config's public name (RFC 9849 §6.1.6).
    var untouched: [1]u8 = undefined;
    // `untouched` is only an address that says cloak wrote no retry configs; its byte is never read
    var retry: []u8 = &untouched;
    defer if (retry.ptr != &untouched) ctx.gpa.free(retry);
    var once = options;
    while (true) : (attempts += 1) {
        // Each connection has a connect timeout of its own.
        if (attempts != 0) once.records_took = .zero;
        var again = false;
        return openOnce(ctx, io, route, once, &again, ech, if (ech == .published) &retry else null) catch |err| switch (err) {
            error.ProxyAuthenticationRequired => if (attempts < 2 and again) continue else error.ProxyAuthenticationRequired,
            // Tried once more on a new connection: with the configs the
            // server gave, or with ECH off when it gave none.
            error.EchRejected => if (ech == .published and retry.ptr != &untouched) {
                ech = if (retry.len == 0) .off else .{ .retry = retry };
                continue;
            } else error.TlsFailed,
            else => |e| e,
        };
    }
}

/// Where a target's ECH config comes from.
const Ech = union(enum) {
    /// The endpoint's HTTPS record, as the client's options say.
    published,
    /// A server's retry configs.
    retry: []const u8,
    /// None: the server turned ECH off.
    off,
};

/// What the target's handshake offers.
const Offer = struct {
    alpn: []const []const u8,
    ech: cloak.tls.ech.Mode = .off,
    /// Where cloak writes a refusing server's retry configs.
    ech_retry: ?*[]u8 = null,
};

fn openOnce(ctx: *Context, io: Io, route: Context.Route, options: OpenOptions, again: *bool, ech: Ech, ech_retry: ?*[]u8) (OpenError || error{EchRejected})!*Connection {
    const diagnostics = options.diagnostics;
    const proxy: ?Proxy = if (route.proxy) |slot| slot.proxy else null;
    const first_host = if (proxy) |p| p.host else route.host();
    const first_port = if (proxy) |p| p.port else route.port;
    if (diagnostics) |d| d.stage = .connect;
    const started = Io.Clock.awake.now(io);
    // What is left of the connect timeout, or of the exchange's, whichever is
    // shorter.
    var limit: ?Io.Duration = if (ctx.timeouts.connect) |whole| span.after(.zero, options.records_took).durationTo(span.after(.zero, whole)) else null;
    var limit_kind: Diagnostics.Timeout = .connect;
    if (options.deadline) |d| {
        const left = started.durationTo(d);
        if (span.spent(left)) return timedOutBeforeOpen(diagnostics);
        if (limit == null or span.shorter(left, limit.?)) {
            limit = left;
            limit_kind = .deadline;
        }
    }
    const dial_options: dial.Options = .{
        .socket = ctx.dial.socket,
        .local_address = ctx.dial.local_address,
        .interface = ctx.dial.interface,
        .timeout = limit,
        .resolver = ctx.resolve(),
        .attempt_delay = ctx.dial.attempt_delay,
    };
    const protocols = if (route.protocol == .negotiate) tls.client_protocols else tls.client_protocols_h1;
    const https: dial.Https = .{ .protocols = protocols, .ech = ctx.tls.ech != .off and ech == .published, .records = options.records };
    var reached = dialFirst(ctx, io, &route, https, dial_options) catch |err| {
        if (err == error.TimedOut) if (diagnostics) |d| {
            d.timeout = limit_kind;
        };
        return switch (err) {
            error.InvalidHostName => if (proxy != null) error.ProxyHostUnreachable else error.InvalidHostName,
            else => |e| e,
        };
    };
    defer if (reached.binding) |*b| b.deinit(ctx.gpa);
    const record = reached.record;
    const dialed = &reached.dialed;
    sync.bump(&ctx.counters.opened);
    if (diagnostics) |d| d.peer = dialed.peer;
    if (ctx.observer) |o| o.emit(.{ .connected = .{
        .host = first_host,
        .port = first_port,
        .peer = dialed.peer,
        .lookup = dialed.lookup,
        .took = span.since(io, started),
    } });
    const conn = create(ctx, io, route, .{ .endpoint = &dialed.stream }, diagnostics) catch |err| {
        dialed.stream.deinit(io);
        return err;
    };
    conn.deadline = options.deadline;
    conn.peer = dialed.peer;
    const offer: Offer = .{
        .alpn = if (record) |r| meet(protocols, r.service) else protocols,
        .ech = switch (ech) {
            .published => if (ctx.tls.ech == .off) .off else if (record) |r| (if (r.service.ech()) |list| .{ .config_list = list } else ctx.greaseOr()) else ctx.greaseOr(),
            .retry => |list| .{ .config_list = list },
            .off => .off,
        },
        .ech_retry = ech_retry,
    };
    conn.establish(proxy, started, again, offer) catch |err| {
        conn.teardown(io, false);
        return err;
    };
    return conn;
}

/// Connect to the first there is on the way: the pipe or the socket every
/// request goes over, the proxy, or the origin. A direct `https` one is dialed as
/// its HTTPS records say; a proxy looks the target up itself, so its records are
/// not asked for here.
fn dialFirst(ctx: *const Context, io: Io, route: *const Context.Route, https: dial.Https, options: dial.Options) dial.HttpsError!dial.DialedHttps {
    const dialed = if (ctx.dial.named_pipe) |path|
        try dial.dialPipe(io, path, options)
    else if (ctx.dial.unix_socket) |path|
        try dial.dialUnix(io, path, options)
    else if (route.proxy) |slot|
        try dial.dial(io, slot.proxy.host, slot.proxy.port, options)
    else if (route.secure)
        return dial.dialHttps(ctx.gpa, io, route.host(), route.port, https, options)
    else
        try dial.dial(io, route.host(), route.port, options);
    return .{ .dialed = dialed, .binding = null, .record = null };
}

fn timedOutBeforeOpen(diagnostics: ?*Diagnostics) OpenError {
    if (diagnostics) |d| d.timeout = .deadline;
    return error.TimedOut;
}

/// A connection to `route` over `carrier`, which it now owns and closes on
/// failing: its TLS to the target started. `watched` is the endpoint under the
/// carrier, whose deadlines the connection never arms: the carrier keeps them.
pub fn openOver(ctx: *Context, io: Io, route: Context.Route, carrier: *Carrier, watched: stream_owner.Endpoint, options: OpenOptions) OpenError!*Connection {
    const conn = create(ctx, io, route, .{ .carrier = .{ .carrier = carrier, .watched = watched } }, options.diagnostics) catch |err| {
        carrier.vtable.close(carrier, io);
        return err;
    };
    conn.deadline = options.deadline;
    conn.startTls(1, route.host(), .{ .alpn = if (route.protocol == .negotiate) tls.client_protocols else tls.client_protocols_h1 }) catch |err| {
        conn.teardown(io, false);
        return switch (err) {
            // No ECH is offered through a tunnel, so none is refused.
            error.EchRejected => error.TlsFailed,
            else => |e| e,
        };
    };
    return conn;
}

/// What the connection's socket is: what `openOver` watches.
pub fn endpoint(conn: *Connection) stream_owner.Endpoint {
    return conn.bottom.endpoint.borrow().*;
}

/// The machine's own address on the connection; null for one over no TCP socket
/// of its own.
pub fn ownAddress(conn: *Connection) ?Io.net.IpAddress {
    // Only a socket made to an address has two.
    if (conn.peer == null or conn.bottom != .endpoint) return null;
    const stream = conn.endpoint().socketStream() orelse return null;
    return stream.socket.address;
}

/// Whether a connection opened to its proxy may speak HTTP/2 there: TLS agreed
/// `h2`, or there is no TLS and the proxy is spoken to by prior knowledge.
pub fn proxySpeaksH2(conn: *const Connection) bool {
    if (!conn.session_on[0]) return true;
    const info = conn.sessions[0].info() orelse return false;
    return std.mem.eql(u8, info.alpn, "h2");
}

/// A connection over `over`, with nothing on it yet. An endpoint's owner moves
/// into the connection only once nothing can fail.
fn create(ctx: *Context, io: Io, route: Context.Route, over: union(enum) {
    endpoint: *stream_owner.Owned,
    carrier: struct { carrier: *Carrier, watched: stream_owner.Endpoint },
}, diagnostics: ?*Diagnostics) Allocator.Error!*Connection {
    const conn = try ctx.gpa.create(Connection);
    errdefer ctx.gpa.destroy(conn);
    const read_buffer = try ctx.buffers.acquire(io, .record);
    errdefer ctx.buffers.release(io, read_buffer);
    const write_buffer = try ctx.buffers.acquire(io, .record);
    conn.* = .{
        .ctx = ctx,
        .io = io,
        .bottom = switch (over) {
            .endpoint => |owned| .{ .endpoint = owned.move() },
            .carrier => |c| .{ .carrier = c.carrier },
        },
        .route = route,
        .opened = awake.now(io),
        .input = .init(read_buffer),
        .output = .init(write_buffer),
        .timed = undefined,
        .diagnostics = diagnostics,
    };
    // The owner is used first where it stays.
    conn.timed = .init(switch (over) {
        .endpoint => conn.bottom.endpoint.borrow().*,
        .carrier => |c| c.watched,
    });
    return conn;
}

/// The protocols of `protocols` an endpoint speaks, the client's order
/// kept; the dial took only an endpoint that speaks one.
fn meet(protocols: []const []const u8, s: wire.dns.Service) []const []const u8 {
    const two = protocols.len == 2 and s.speaks("h2");
    const one = s.speaks("http/1.1");
    if (two and one) return tls.client_protocols;
    if (two) return tls.client_protocols_h2;
    return tls.client_protocols_h1;
}

/// Start the proxy's layers and the target's TLS.
fn establish(conn: *Connection, proxy: ?Proxy, started: Io.Timestamp, again: *bool, offer: Offer) (OpenError || error{EchRejected})!void {
    if (proxy) |p| {
        if (p.kind.socks()) {
            const at = conn.observeStart();
            try conn.socksTunnel(p, started);
            conn.observeTunnel(at);
        } else {
            // A connection H2Tunnel opened, to the proxy itself, offers `h2`.
            if (p.kind == .https) try conn.startTls(0, p.host, .{ .alpn = if (conn.route.protocol == .h2_prior_knowledge) tls.client_protocols_h2 else tls.client_protocols_h1, .ech = conn.ctx.greaseOr() });
            if (conn.route.secure) {
                const at = conn.observeStart();
                try conn.tunnel(p, again);
                conn.observeTunnel(at);
            } else conn.absolute_form = true;
        }
    }
    if (conn.route.secure) try conn.startTls(1, conn.route.host(), offer);
}

/// The time now, when an observer will want a step's duration.
fn observeStart(conn: *Connection) ?Io.Timestamp {
    if (conn.ctx.observer == null) return null;
    return Io.Clock.awake.now(conn.io);
}

fn observeTunnel(conn: *Connection, at: ?Io.Timestamp) void {
    const o = conn.ctx.observer orelse return;
    o.emit(.{ .tunnel = .{ .took = span.since(conn.io, at.?) } });
}

/// Close politely: TLS close_notify, within `last_word`, unless an operation
/// already failed; then the socket. Everything is released. A cancel waits
/// until it is, and is the task's next cancelation point's to give: this has
/// no error to give it by.
pub fn close(conn: *Connection, io: Io) void {
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    // A shared connection's writes have the time `H2.close` gave them.
    if (!conn.shared) conn.deadline = span.after(Io.Clock.awake.now(io), last_word);
    conn.teardown(io, conn.failed() == .none);
}

fn teardown(conn: *Connection, io: Io, polite_at_first: bool) void {
    conn.io = io;
    // A layer whose close_notify cannot be sent has failed under it: the
    // layers below close without theirs, as a failed connection does.
    var polite = polite_at_first;
    var i: usize = conn.sessions.len;
    while (i > 0) {
        i -= 1;
        if (!conn.session_on[i]) continue;
        if (polite) {
            // The close_notify is a courtesy: the socket is closed below
            // whether or not the peer heard it.
            conn.sessions[i].finish() catch {
                polite = false;
            };
            if (polite) conn.flushFrom(i) catch {
                polite = false;
            };
        }
        conn.sessions[i].deinit();
        for (conn.session_buffers[i]) |b| conn.ctx.buffers.release(io, b);
        conn.session_on[i] = false;
    }
    switch (conn.bottom) {
        .endpoint => |*owned| owned.deinit(io),
        .carrier => |carrier| carrier.vtable.close(carrier, io),
    }
    conn.releaseSocketBuffers(io);
    conn.ctx.gpa.destroy(conn);
}

fn releaseSocketBuffers(conn: *Connection, io: Io) void {
    for ([_]BufferPool.Buffer{ conn.input.reclaim(), conn.output.reclaim() }) |b| if (b.len != 0) conn.ctx.buffers.release(io, b);
}

/// Put the connection away idle: the socket's buffers go back to the pool
/// when they hold nothing. Only TLS sessions keep theirs.
pub fn park(conn: *Connection, io: Io) void {
    conn.diagnostics = null;
    conn.deadline = null;
    conn.duplex = .{};
    const r = &conn.input.interface;
    if (r.buffer.len != 0 and r.seek == r.end) conn.ctx.buffers.release(io, conn.input.reclaim());
    const w = &conn.output.interface;
    if (w.buffer.len != 0 and w.end == 0) conn.ctx.buffers.release(io, conn.output.reclaim());
}

/// Take a parked connection out for an exchange that must be done by
/// `deadline`.
pub fn unpark(conn: *Connection, io: Io, diagnostics: ?*Diagnostics, deadline: ?Io.Timestamp) Allocator.Error!void {
    conn.io = io;
    conn.diagnostics = diagnostics;
    conn.deadline = deadline;
    conn.speed = .{};
    if (conn.input.pooled.len == 0) conn.input.give(try conn.ctx.buffers.acquire(io, .record));
    if (conn.output.pooled.len == 0) conn.output.give(try conn.ctx.buffers.acquire(io, .record));
}

/// Whether a kept HTTP/1.1 connection still looks usable. Its end, an error
/// or bytes nobody asked for is dead. Over TLS the sessions take in what
/// came (`takeArrived`), so a ticket or a key update leaves it usable and a
/// close behind one is seen. What this cannot see is a close still on its
/// way, which the peer may have made and the system not yet handed on, and
/// any close of a named pipe outside a runtime: a request that crosses one
/// fails, and goes again only as a stale connection's may.
pub fn alive(conn: *Connection, io: Io) Io.Cancelable!bool {
    const found = if (conn.topSession() == null) try conn.look(io) else try conn.takeArrived(io);
    return found == .idle;
}

/// What a look found on a connection nobody reads.
pub const Look = enum {
    /// Nothing to read, or an `Io` that cannot say without waiting.
    idle,
    /// Bytes, on the socket or in the reader over it.
    waiting,
    /// The end of the stream, or its failure.
    ended,
};

/// The most reads one look makes of the bottom layer: a server that never
/// stops sending holds no request back.
const look_reads = 16;

/// Take in what came while nobody read the connection, waiting for nothing:
/// `idle` when no byte of it is for the top layer's reader, `waiting` with
/// bytes in that reader's buffer, `ended` when a layer was closed or
/// failed. With the reading token on a shared connection.
pub fn takeArrived(conn: *Connection, io: Io) Io.Cancelable!Look {
    conn.adopt(io);
    for (0..look_reads) |_| {
        // Before the socket: a read may have left something in a session.
        const above = try conn.takeUp(0);
        if (above != .idle) return above;
        const below = try conn.fillArrived(io);
        if (below == .waiting) conn.noteByte(io);
        if (below != .waiting or conn.topSession() == null) return below;
    }
    return conn.takeUp(0);
}

/// The sessions from `slot` up take in what the layer below holds, each
/// one's plaintext going to the next.
fn takeUp(conn: *Connection, slot: usize) Io.Cancelable!Look {
    if (slot == conn.sessions.len) return .idle;
    if (!conn.session_on[slot]) return conn.takeUp(slot + 1);
    const session = &conn.sessions[slot];
    const r = session.reader();
    while (true) {
        const found = try session.takeArrived();
        switch (found) {
            .closed, .failed => return .ended,
            // The session has the plaintext already: this read does not wait.
            .plaintext => if (r.bufferedLen() == 0) r.fillMore() catch return .ended,
            .open => {},
        }
        if (session == conn.topSession().?) return if (found == .plaintext) .waiting else .idle;
        const above = try conn.takeUp(slot + 1);
        if (above != .idle or found == .open) return above;
        // Not taken, it waits on an answer the next read above asks for.
        if (r.bufferedLen() != 0) return .idle;
    }
}

/// `look`, with what it saw in the bottom reader's buffer.
fn fillArrived(conn: *Connection, io: Io) Io.Cancelable!Look {
    const found = try conn.look(io);
    const r = &conn.input.interface;
    if (found != .waiting or r.bufferedLen() != 0) return found;
    switch (conn.bottom) {
        .endpoint => |*owned| return switch (try Timed.look(io, owned.borrow().*, r)) {
            .timed_out, .unbounded => .idle,
            .ready => if (r.end != 0) .waiting else .ended,
        },
        .carrier => {
            r.fillMore() catch {
                if (conn.failed() == .canceled) return error.Canceled;
                if (conn.gaveUp()) |why| if (why == error.Canceled) return error.Canceled;
                return .ended;
            };
            return .waiting;
        },
    }
}

/// One look at the socket that neither waits nor takes anything, or where
/// reactor's `peek` has no answer (Windows), a look that keeps what it read
/// for the reader.
pub fn look(conn: *Connection, io: Io) Io.Cancelable!Look {
    const r = &conn.input.interface;
    if (r.seek != r.end) return .waiting;
    const stream_end = switch (conn.bottom) {
        .endpoint => |*owned| owned,
        .carrier => |carrier| return carrier.vtable.look(carrier, io, if (conn.shared) conn.patience.until else conn.deadline),
    };
    if (stream_end.borrow().socketStream()) |stream| if (reactor.net.peek(io, stream.socket.handle)) |seen| return switch (seen) {
        .idle => .idle,
        .readable => .waiting,
        .closed => .ended,
    };
    return switch (try Timed.look(io, stream_end.borrow().*, r)) {
        .timed_out, .unbounded => .idle,
        // Nothing read is the stream's end, or its failure.
        .ready => if (r.end != 0) .waiting else .ended,
    };
}

/// Wait up to `timeout` for the server to send something, keeping what it
/// sends for the reader: whether something came, or the connection ended.
/// False when the time ran out, or when the `Io` cannot wait for a bounded
/// time, which `Expect: 100-continue` then reads as the time run out.
pub fn readable(conn: *Connection, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
    return try conn.awaitReadable(io, timeout) == .ready;
}

/// Wait up to `timeout` for the peer to send something, keeping it for
/// the reader, and say what the wait found; it ends nothing.
pub fn awaitReadable(conn: *Connection, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    conn.adopt(io);
    if (conn.reader().bufferedLen() != 0) return .ready;
    // What a read left in the bottom reader may be all there is to come: a
    // record read whole, and not yet taken by the session above.
    if (conn.input.interface.bufferedLen() != 0) return .ready;
    const found = try switch (conn.bottom) {
        .endpoint => |*owned| Timed.awaitReadable(io, owned.borrow().*, &conn.input.interface, timeout),
        .carrier => |carrier| carrier.vtable.awaitReadable(carrier, io, timeout),
    };
    if (found == .ready) conn.noteByte(io);
    return found;
}

/// Run the connection's adapters on `io` from here on. One that two tasks have stays
/// on the `Io` it had when the second one came.
pub fn adopt(conn: *Connection, io: Io) void {
    if (!conn.shared and !conn.duplex.on) conn.io = io;
}

/// The exchange is over, and what is left of its body must end by `until`
/// for the connection to be kept, as a drain's must: every operation from
/// here ends at the nearer of `until` and the exchange's own deadline. What
/// the drain meets is no longer the exchange's to hear of.
pub fn drainBy(conn: *Connection, until: Io.Timestamp) void {
    conn.diagnostics = null;
    if (conn.deadline == null or span.before(until, conn.deadline.?)) conn.deadline = until;
}

/// Bound no read or write by a timeout any more: what the connection
/// carries now, after an upgrade, keeps its own.
pub fn unbind(conn: *Connection) void {
    conn.unbound = true;
    conn.deadline = null;
}

/// Whether the connection speaks HTTP/2: TLS to the target agreed `h2`,
/// or the route goes by prior knowledge.
pub fn speaksH2(conn: *const Connection) bool {
    if (conn.route.protocol == .h2_prior_knowledge) return true;
    if (!conn.session_on[1]) return false;
    const info = conn.sessions[1].info() orelse return false;
    return std.mem.eql(u8, info.alpn, "h2");
}

/// Whether the connection may carry another exchange: no operation failed,
/// no deadline fired and no body was left unsent.
pub fn reusable(conn: *const Connection) bool {
    if (conn.duplex.on and conn.upload != .none) return false;
    return conn.failed() == .none and !conn.timed.fired() and !conn.answeredEarly();
}

/// A request's body is written from here on, over HTTP/1.1. The server may
/// answer without it and read no more (RFC 9112 §9.5): once a final head
/// that is no success is seen, the rest of the body is dropped as it is
/// written, and the answer is there to read. It is looked for past the first
/// of the body, before each write and while one waits. When a write fails any
/// final head will do, a success too, and one still on its way has
/// `last_word` to come.
pub fn heedAnswer(conn: *Connection) void {
    conn.upload = .body;
    conn.uploaded = 0;
    conn.heard = false;
}

/// `heedAnswer`, for a body that one task writes while another reads the answer: that
/// one finds the answer, and says whether the body is still wanted (`Duplex.leave`).
/// Neither way ends the other: a read whose time is over ends nothing by itself, and a
/// write past the first of the body is made in a task of its own, which is given up
/// where the body is left or both ways are silent (`sendBeside`).
pub fn goBothWays(conn: *Connection) void {
    conn.heedAnswer();
    conn.duplex = .{ .on = true };
    conn.sent_beside = .init(.fromRaw(0));
}

/// The task that writes gives the exchange up: the server is not to take what went for
/// the whole of it, and the task that reads hears of a failed connection. One that broke
/// already is left to that one, which may read what the server said last.
pub fn giveUpBeside(conn: *Connection, io: Io) void {
    if (conn.failed() == .broken) return;
    conn.is_given_up.store(.set, .release);
    _ = conn.duplex.leave();
    conn.sever(io);
}

/// The body has been written, or dropped.
pub fn bodyOver(conn: *Connection) void {
    if (conn.upload == .body) conn.upload = .none;
}

/// Whether the server answered without the whole body.
pub fn answeredEarly(conn: *const Connection) bool {
    return conn.upload == .answered or conn.duplex.isLeft();
}

/// What the server has said while a request's body is written.
const Said = enum {
    /// Nothing yet that tells: no bytes, or the start of a head.
    little,
    /// A final head of 300 or above.
    refusal,
    /// A final head of a success, which may be made of the body as it goes.
    success,
    /// What is no final answer: a 101, or no HTTP/1.
    other,
};

/// What the bytes that came say, looked at where they are. Interim heads
/// before the final one are stepped over and left for whoever reads the
/// response, who tells the request of them; where they fill the buffer the
/// oldest goes, as a client may drop any, to make room for what comes after.
fn said(conn: *Connection) Said {
    const r = conn.reader();
    var rest = r.buffered();
    if (rest.len != 0) conn.heard = true;
    var oldest: usize = 0;
    while (interimEnd(rest)) |end| {
        if (oldest == 0) oldest = end;
        rest = rest[end..];
    }
    const word = finalWord(rest);
    if (word == .little and r.bufferedLen() == r.buffer.len) r.toss(oldest);
    return word;
}

/// The status of the head `bytes` start with: null when they are too few to
/// tell, 0 when they start none.
fn statusOf(bytes: []const u8) ?u10 {
    const version = "HTTP/1.";
    const line = version ++ "1 ";
    if (!std.mem.startsWith(u8, bytes, version[0..@min(bytes.len, version.len)])) return 0;
    if (bytes.len < line.len + 3) return null;
    return std.fmt.parseInt(u10, bytes[line.len..][0..3], 10) catch 0;
}

/// Where the interim head that `bytes` start with ends; null when they start
/// with another, or not with all of one. A 101 is none: what follows it is no
/// HTTP/1.
fn interimEnd(bytes: []const u8) ?usize {
    const status = statusOf(bytes) orelse return null;
    if (status < 100 or status >= 200 or status == 101) return null;
    return (std.mem.find(u8, bytes, "\r\n\r\n") orelse return null) + 4;
}

/// What `bytes`, past every whole interim head, say of the body.
fn finalWord(bytes: []const u8) Said {
    const status = statusOf(bytes) orelse return .little;
    if (status >= 300) return .refusal;
    if (status >= 200) return .success;
    // Any other from 100 on is an interim head still to come whole.
    return if (status < 100 or status == 101) .other else .little;
}

/// Whether the server's answer is there in place of the rest of the body. While
/// the body goes, `until` is null: what came is looked at without waiting, and
/// a refusal alone will do. Once a write has failed any final answer will, and
/// one not there yet is waited for until `until`.
fn answerCame(conn: *Connection, until: ?Io.Timestamp) Io.Cancelable!bool {
    while (true) switch (conn.said()) {
        .refusal => return true,
        .success => return until != null,
        .other => return false,
        .little => if (!try conn.takeMore(until)) return false,
    };
}

/// Take in what came behind the bytes the top layer's reader holds, waiting
/// for it until `until` when there is one: whether anything did. It ends
/// nothing, and no layer is asked to write.
fn takeMore(conn: *Connection, until: ?Io.Timestamp) Io.Cancelable!bool {
    const r = conn.reader();
    const buffer = r.buffer;
    const held = r.bufferedLen();
    if (held == buffer.len) return false;
    // Every look fills an empty reader: this one is lent the room behind what
    // it holds.
    @memmove(buffer[0..held], r.buffered());
    r.buffer = buffer[held..];
    r.seek = 0;
    r.end = 0;
    defer {
        aegis.assert.invariant(r.seek == 0, "r.seek == 0");
        r.buffer = buffer;
        r.end += held;
    }
    while (true) {
        if (until) |at| if (!span.before(Io.Clock.awake.now(conn.io), at)) return false;
        switch (try conn.takeArrived(conn.io)) {
            .waiting => return true,
            .ended => return false,
            .idle => {},
        }
        const at = until orelse return false;
        // Bytes a session leaves where they are wait on more than the socket.
        if (conn.input.interface.bufferedLen() != 0) return false;
        if (try conn.awaitReadable(conn.io, .{ .deadline = .{ .raw = at, .clock = .awake } }) != .ready) return false;
    }
}

/// How long an answer has to come once a write has failed. One the server sent
/// before it broke the connection is there already, for a connection that ended
/// brings nothing more and ends the wait at once; only a write that failed on a
/// connection still open waits, for what was on its way.
pub const last_word = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();

/// When the wait for an answer ends that starts now: after `last_word`, or at
/// the exchange's own deadline.
fn lastWordBy(conn: *const Connection) Io.Timestamp {
    const soon = span.after(Io.Clock.awake.now(conn.io), last_word);
    const deadline = conn.deadline orelse return soon;
    return if (span.before(deadline, soon)) deadline else soon;
}

/// The reader of the top layer.
pub fn reader(conn: *Connection) *Io.Reader {
    return conn.readerBelow(conn.sessions.len);
}

/// The writer of the top layer.
pub fn writer(conn: *Connection) *Io.Writer {
    return conn.writerBelow(conn.sessions.len);
}

/// The TLS session of the top layer, the one `reader` reads from; null
/// when that is the socket.
pub fn topSession(conn: *const Connection) ?*const cloak.tls.Session {
    var i: usize = conn.sessions.len;
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) return &conn.sessions[i];
    }
    return null;
}

/// The reader below `slot` as an end that says why a read failed: the session's own, or the
/// socket's, its cause the connection's record (`failed`).
fn readEndBelow(conn: *Connection, slot: usize) aegis.io.ReadEnd {
    var i = slot;
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) return conn.sessions[i].readEnd();
    }
    return .init(&conn.input.interface, conn, recordedCause);
}

/// The writer below `slot` as an end that says why a write failed.
fn writeEndBelow(conn: *Connection, slot: usize) aegis.io.WriteEnd {
    var i = slot;
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) return conn.sessions[i].writeEnd();
    }
    return .init(&conn.output.interface, conn, recordedCause);
}

/// The top layer's reader and writer as ends (`readEndBelow`).
pub fn readEnd(conn: *Connection) aegis.io.ReadEnd {
    return conn.readEndBelow(conn.sessions.len);
}
pub fn writeEnd(conn: *Connection) aegis.io.WriteEnd {
    return conn.writeEndBelow(conn.sessions.len);
}

/// Why the socket's last read or write failed, as the connection recorded it: a cancel, a
/// timeout or a lack of memory; null for a failure it names no cause for.
fn recordedCause(context: *const anyopaque) ?anyerror {
    const conn: *const Connection = @ptrCast(@alignCast(context));
    return switch (conn.failed()) {
        .canceled => error.Canceled,
        .timed_out => error.TimedOut,
        .unbounded => error.ConcurrencyUnavailable,
        .out_of_memory => error.OutOfMemory,
        .none, .broken => null,
    };
}

fn readerBelow(conn: *Connection, slot: usize) *Io.Reader {
    var i = slot;
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) return conn.sessions[i].reader();
    }
    return &conn.input.interface;
}

fn writerBelow(conn: *Connection, slot: usize) *Io.Writer {
    var i = slot;
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) return conn.sessions[i].writer();
    }
    return &conn.output.interface;
}

/// What TLS agreed with the server; null without it.
pub fn tlsInfo(conn: *const Connection) ?tls.Info {
    // The server's session is the second; the first is a proxy's.
    return if (conn.session_on[1]) .of(&conn.sessions[1]) else null;
}

/// Push everything written down through every layer to the socket.
pub fn flush(conn: *Connection) Io.Writer.Error!void {
    return conn.flushFrom(conn.sessions.len);
}

fn flushFrom(conn: *Connection, top: usize) Io.Writer.Error!void {
    var i: usize = @min(top + 1, conn.sessions.len);
    while (i > 0) {
        i -= 1;
        if (conn.session_on[i]) try conn.sessions[i].writer().flush();
    }
    try conn.output.interface.flush();
}

/// Why a read failed, by name.
pub fn readError(conn: *Connection) IoError {
    if (conn.recorded()) |err| return err;
    for (&conn.sessions, conn.session_on) |*s, on| {
        if (!on) continue;
        const err = s.failure() orelse continue;
        const seen = s.diagnostics();
        // TLS 1.3 finishes the handshake before the server has read the
        // client's certificate: its refusal is the first thing read.
        if (seen.alert_received) |alert| if (seen.certificate_requested and tls.refusesCertificate(alert)) {
            if (conn.diagnostics) |d| {
                d.tls_error = err;
                d.tls_alert = alert;
                d.tls_verification = seen.verification;
            }
            return error.ClientCertificateRejected;
        };
        // The socket broke beneath the session, no alert read: the failure
        // the session kept is the transport's, not TLS's.
        if (conn.failed() == .broken and seen.alert_received == null) break;
        // What it kept is a read given up, and no alert says TLS failed since.
        if (conn.given_up and seen.alert_received == null and seen.alert_sent == null) break;
        if (conn.diagnostics) |d| {
            d.tls_error = err;
            d.tls_alert = seen.alert_received orelse seen.alert_sent;
            d.tls_verification = seen.verification;
        }
        return error.TlsFailed;
    }
    if (conn.missingCertificateReset()) return error.ClientCertificateRejected;
    return error.ConnectionFailed;
}

/// Why a write failed, by name, for the task whose turn it is to read: it
/// may read what the server said last, for `last_word`; beside a task that reads,
/// `writeErrorUnread`.
pub fn writeError(conn: *Connection) IoError {
    if (conn.duplex.on) return conn.writeErrorUnread();
    if (conn.recorded()) |err| return err;
    // A server that refused the client's certificate after a TLS 1.3
    // handshake the client thinks is done has sent its alert and closed:
    // the write that failed is the request, and the alert is there to read.
    for (&conn.sessions, conn.session_on) |*s, on| {
        if (!on or !s.diagnostics().certificate_requested) continue;
        // An alert taken in is the session's failure.
        _ = conn.takeMore(conn.lastWordBy()) catch return error.Canceled;
        if (s.failure() != null) return conn.readError();
    }
    if (conn.missingCertificateReset()) return error.ClientCertificateRejected;
    return error.ConnectionFailed;
}

/// `writeError` where another task reads the connection: what the server said last is
/// for that one to find.
pub fn writeErrorUnread(conn: *Connection) IoError {
    if (conn.recorded()) |err| return err;
    if (conn.missingCertificateReset()) return error.ClientCertificateRejected;
    return error.ConnectionFailed;
}

/// What the connection itself keeps of why an operation failed; null when
/// that is only that it broke.
fn recorded(conn: *Connection) ?IoError {
    switch (conn.failed()) {
        .timed_out => return error.TimedOut,
        .canceled => return error.Canceled,
        .unbounded => return error.ConcurrencyUnavailable,
        .out_of_memory => return error.OutOfMemory,
        .none, .broken => {},
    }
    const limit = conn.firedLimit() orelse return null;
    // The time of the task that wrote, which hears of it from its own write
    // (`writeCut`): for every other exchange the connection broke.
    if (conn.shared and limit == .deadline) return error.ConnectionFailed;
    return conn.timedOut(limit);
}

/// Which limit's deadline fired on the socket; null when none did.
fn firedLimit(conn: *const Connection) ?Diagnostics.Timeout {
    if (conn.timed.firedOn(.writes)) return conn.armed.get(false);
    return if (conn.timed.firedOn(.reads)) conn.armed.get(true) else null;
}

fn timedOut(conn: *Connection, kind: Diagnostics.Timeout) IoError {
    conn.noteWriteTimedOut(kind);
    return error.TimedOut;
}

/// Why the first operation that failed did.
pub fn failed(conn: *const Connection) Failure {
    return conn.failure.load(.monotonic);
}

/// Carry exchanges at once from here on (HTTP/2). Called before a second
/// task has the connection.
pub fn share(conn: *Connection) void {
    conn.shared = true;
    conn.deadline = null;
    conn.diagnostics = null;
}

/// The peer of a shared connection is gone without a word: a write of it that
/// another task is at ends, and no layer says goodbye. A tunnel's own
/// connection is left to who shares that.
pub fn sever(conn: *Connection, io: Io) void {
    conn.note(.broken);
    switch (conn.bottom) {
        .endpoint => |*owned| switch (owned.borrow().*) {
            .socket, .unix => |stream| reactor.net.abort(io, stream.get().socket.handle),
            .pipe => |file| reactor.net.pipe.disconnect(io, file.get()),
        },
        .carrier => {},
    }
}

fn noteTimedOut(conn: *Connection, kind: Diagnostics.Timeout) void {
    conn.failure.store(.timed_out, .monotonic);
    if (conn.diagnostics) |d| d.timeout = kind;
}

/// `noteTimedOut`, by the task that writes where another reads: the exchange's details
/// are that one's.
fn noteWriteTimedOut(conn: *Connection, kind: Diagnostics.Timeout) void {
    if (!conn.duplex.on) return conn.noteTimedOut(kind);
    conn.note(.timed_out);
}

/// Windows can report a server's refusal of a TLS client certificate as a
/// socket reset before the alert reaches the reader.
fn missingCertificateReset(conn: *Connection) bool {
    if (builtin.target.os.tag != .windows or conn.ctx.tls.client_auth != null) return false;
    for (&conn.sessions, conn.session_on) |*s, on| {
        if (on and s.diagnostics().certificate_requested) return true;
    }
    return false;
}

/// A deadline, and which limit it is.
const Limit = struct { at: Io.Timestamp, kind: Diagnostics.Timeout };

/// Whether the low-speed window counts an operation: every one, but on a
/// shared connection only reads, which one task does at a time.
fn paced(conn: *const Connection, reading: bool) bool {
    return reading or !(conn.shared or conn.duplex.on);
}

/// The deadline of an operation starting now, or null when none applies,
/// found without reading the clock. A write of a shared connection has the
/// time of the task that writes for the exchange's own deadline.
fn operationLimit(conn: *Connection, io: Io, reading: bool) ?Limit {
    if (conn.unbound) {
        // A write, which another task may be making, has its own.
        const at = if (reading) conn.read_until else conn.write_patience.end(io);
        return .{ .at = at orelse return null, .kind = .deadline };
    }
    var t = conn.ctx.timeouts;
    if (!conn.paced(reading)) t.low_speed = null;
    const own = if (conn.shared and !reading) conn.write_patience.end(io) else conn.deadline;
    if (conn.handshake_until == null and t.activity == null and own == null and t.low_speed == null) return null;
    const now = Io.Clock.awake.now(io);
    var best: ?Limit = null;
    if (conn.handshake_until) |h| nearer(&best, .{ .at = h, .kind = conn.handshake_bound });
    if (t.activity) |a| nearer(&best, .{ .at = span.after(now, a), .kind = if (conn.handshake_until != null) .handshake else .activity });
    if (own) |d| nearer(&best, .{ .at = d, .kind = .deadline });
    if (t.low_speed) |l| nearer(&best, .{ .at = conn.speed.deadline(now, l), .kind = .low_speed });
    return best;
}

fn nearer(best: *?Limit, candidate: Limit) void {
    if (best.* == null or span.before(candidate.at, best.*.?.at)) best.* = candidate;
}

/// Perform one socket operation within the connection's deadline. A failure
/// is recorded in `failure`, and `error.Failed` returned. None after a
/// cancelation: the task was asked to stop, and a second cancelation point
/// would not say so again.
fn perform(conn: *Connection, op: Io.Operation) error{Failed}!Io.Operation.Result {
    if (conn.failed() == .canceled) return error.Failed;
    const io = conn.io;
    const reading = stream_owner.Endpoint.isRead(op);
    const limit = conn.operationLimit(io, reading);
    if (limit) |l| conn.armed.set(l.kind, reading);
    return conn.timed.perform(io, op, if (limit) |l| l.at else null) catch |err| conn.settled(err, limit, reading);
}

/// The most of a body that is written with nothing watched: about what the
/// buffers take from a server that reads nothing, which a Unix socket or a
/// named pipe has far less of than TCP, 8 KiB on macOS.
fn unwatched(conn: *const Connection) usize {
    const dial_options = &conn.ctx.dial;
    return if (dial_options.unix_socket != null or dial_options.named_pipe != null) 4 << 10 else 64 << 10;
}

/// `perform` for a write of a body whose server may answer without reading
/// it: null once the answer is there (`answeredBefore`).
fn performWatched(conn: *Connection, op: Io.Operation) error{Failed}!?Io.Operation.Result {
    if (conn.failed() == .canceled) return error.Failed;
    const io = conn.io;
    const limit = conn.operationLimit(io, false);
    if (limit) |l| conn.armed.set(l.kind, false);
    const at: ?Io.Timestamp = if (limit) |l| l.at else null;
    var result: Timed.Error!Io.Operation.Result = undefined;
    if (conn.answeredBefore(Timed.perform, .{ &conn.timed, io, op, at }, &result) catch return conn.fail(.canceled)) return null;
    return result catch |err| conn.settled(err, limit, false);
}

/// `write` called with `args` in a task of its own, while this one looks for
/// the server's answer: whether that came first, the write given up. `result`
/// is what the write returned, of one given up how it ended, which is no matter
/// once the answer is there. With no task to spare it is called as any other. A
/// cancel gives the write up too.
fn answeredBefore(conn: *Connection, comptime write: anytype, args: anytype, result: anytype) Io.Cancelable!bool {
    if (try conn.answerCame(null)) return true;
    return watching.call(conn.io, write, args, result, Answer{ .conn = conn }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => {
            result.* = @call(.auto, write, args);
            return false;
        },
    };
}

/// What ends a write in favour of the answer.
const Answer = struct {
    conn: *Connection,

    pub fn isOver(a: Answer, _: Io) Io.Cancelable!bool {
        return a.conn.answerCame(null);
    }
};

/// A write of a body beside the task that reads the answer: how much of it went, and
/// null once nobody wants it. What the buffers take is written as any other; past that
/// it may wait for as long as the other way moves.
fn sendBeside(conn: *Connection, header: []const u8, data: []const []const u8, splat: usize, all: usize) error{Failed}!?usize {
    const io = conn.io;
    const watch = conn.uploaded +| all > conn.unwatched();
    const beside: Beside = .{ .conn = conn, .since = if (watch) Io.Clock.awake.now(io) else .zero };
    switch (conn.bottom) {
        .endpoint => |*owned| {
            const op = owned.borrow().writeOp(header, data, splat);
            if (!watch) return try conn.written(try conn.perform(op));
            var result: Timed.Error!Io.Operation.Result = undefined;
            const left = watching.call(io, Timed.perform, .{ &conn.timed, io, op, conn.deadline }, &result, beside) catch |err| switch (err) {
                // With no task to spare the write has a time of its own.
                error.ConcurrencyUnavailable => return try conn.written(try conn.perform(op)),
                else => |e| return conn.settled(e, .{ .at = .zero, .kind = .activity }, false),
            };
            if (left) return null;
            return try conn.written(result catch |err| return conn.settled(err, .{ .at = .zero, .kind = .deadline }, false));
        },
        .carrier => |carrier| {
            if (!watch) return try conn.carriedAll(carrier.write(io, header, data, splat, conn.limitAt(false)));
            var result: Carrier.Error!usize = undefined;
            const left = watching.call(io, Carrier.write, .{ carrier, io, header, data, splat, conn.deadline }, &result, beside) catch |err| switch (err) {
                error.ConcurrencyUnavailable => return try conn.carriedAll(carrier.write(io, header, data, splat, conn.limitAt(false))),
                else => |e| return conn.settled(e, .{ .at = .zero, .kind = .activity }, false),
            };
            if (left) return null;
            conn.armed.set(.deadline, false);
            return try conn.carriedAll(result);
        },
    }
}

fn written(conn: *Connection, result: Io.Operation.Result) error{Failed}!usize {
    return stream_owner.Endpoint.writeCount(result) catch return conn.fail(.broken);
}

/// `carried`, of a write, which has no end to come to.
fn carriedAll(conn: *Connection, result: Carrier.Error!usize) error{Failed}!usize {
    return conn.carried(result, false) catch |err| switch (err) {
        error.EndOfStream => conn.fail(.broken),
        error.Failed => error.Failed,
    };
}

/// What ends a write beside the task that reads the answer.
const Beside = struct {
    conn: *Connection,
    since: Io.Timestamp,

    pub fn isOver(b: Beside, io: Io) error{TimedOut}!bool {
        const conn = b.conn;
        // The reader's failure is the exchange's end.
        if (conn.duplex.isOver(io) or conn.failed() != .none) return true;
        const silence = conn.ctx.timeouts.activity orelse return false;
        if (!span.before(Io.Clock.awake.now(io), conn.duplex.endsAt(b.since, silence))) return error.TimedOut;
        return false;
    }
};

/// A read beside the task that writes the request's body, which its time does not end
/// before the silence of both is over.
fn readBeside(conn: *Connection, data: [][]u8) error{ EndOfStream, Failed }!usize {
    const io = conn.io;
    const since = Io.Clock.awake.now(io);
    while (true) {
        if (conn.failed() == .canceled or conn.is_given_up.load(.acquire) == .set) return error.Failed;
        const limit = conn.besideLimit(io, since);
        if (limit) |l| if (!span.before(Io.Clock.awake.now(io), l.at)) {
            conn.noteTimedOut(l.kind);
            return error.Failed;
        };
        const until: ?Io.Timestamp = if (limit) |l| l.at else null;
        const n = switch (conn.bottom) {
            .endpoint => |*owned| switch (Timed.readWithin(io, owned.borrow().*, data, until) catch return conn.fail(.canceled)) {
                .read => |n| n,
                .failed => return conn.fail(.broken),
                .timed_out => continue,
                // Bounded by a deadline that ends the socket, or by none.
                .unbounded => try conn.readOnce(data),
            },
            // A tunnel's stream is not ended from outside (`giveUpBeside`): it is
            // looked up from.
            .carrier => |carrier| carrier.vtable.read(carrier, io, data[0], span.nearer(until, span.after(Io.Clock.awake.now(io), watching.look_every))) catch |err| switch (err) {
                error.TimedOut => continue,
                else => |e| try conn.carried(e, true),
            },
        };
        conn.duplex.mark(io);
        return n;
    }
}

/// `operationLimit`, of a read that began `since` beside a task that writes. The
/// low-speed window counts what both moved.
fn besideLimit(conn: *Connection, io: Io, since: Io.Timestamp) ?Limit {
    const t = conn.ctx.timeouts;
    var best: ?Limit = null;
    if (t.activity) |silence| nearer(&best, .{ .at = conn.duplex.endsAt(since, silence), .kind = .activity });
    if (conn.deadline) |d| nearer(&best, .{ .at = d, .kind = .deadline });
    if (t.low_speed) |l| {
        conn.moved(aegis.int.cast(usize, conn.sent_beside.swap(.fromRaw(0), .monotonic).raw()) catch std.math.maxInt(usize), true);
        nearer(&best, .{ .at = conn.speed.deadline(Io.Clock.awake.now(io), l), .kind = .low_speed });
    }
    return best;
}

/// Why an operation did not complete, recorded as `perform` says.
fn settled(conn: *Connection, why: Timed.Error, limit: ?Limit, reading: bool) error{Failed} {
    return switch (why) {
        error.TimedOut => conn.ranOut(limit.?.kind, reading),
        error.Canceled => conn.canceled(reading),
        error.ConcurrencyUnavailable => conn.fail(.unbounded),
    };
}

/// A read or a write ran out of `kind`, which is the connection's end. On a
/// shared one the deadline a write has is that of the task that writes: the
/// others hear of a broken connection, as after that task's cancel. A read's
/// limit that ended the socket under the write is the connection's own.
fn ranOut(conn: *Connection, kind: Diagnostics.Timeout, reading: bool) error{Failed} {
    if (conn.shared and !reading and kind == .deadline and !conn.timed.firedOn(.reads)) return conn.cutOff(.timed_out);
    if (reading) conn.noteTimedOut(kind) else conn.noteWriteTimedOut(kind);
    return error.Failed;
}

/// A cancel ended a read or a write. It is the connection's end when one
/// exchange has it. On a shared one it is that task's alone: its read is
/// given up, and its write, which may have sent part of a frame, ends the
/// connection for the others as any broken write does.
fn canceled(conn: *Connection, reading: bool) error{Failed} {
    if (!conn.shared) return conn.fail(.canceled);
    if (reading) return conn.giveUp(error.Canceled);
    return conn.cutOff(.canceled);
}

/// The task that writes a shared connection ended its own write, part of a
/// frame perhaps sent: nothing more is written, and the connection broke.
fn cutOff(conn: *Connection, how: Cut) error{Failed} {
    conn.cut = how;
    return conn.fail(.broken);
}

/// Why the task that calls ended the shared connection's write that just
/// failed, by its own cancel or out of its own time; null for any other
/// failure. Said once, to the task that wrote.
pub fn writeCut(conn: *Connection) ?GaveUp {
    const why: GaveUp = switch (conn.cut) {
        .none, .told => return null,
        .canceled => error.Canceled,
        .timed_out => error.TimedOut,
    };
    conn.cut = .told;
    return why;
}

/// A read of a shared connection, by the one task whose turn it is: how
/// many bytes came, 0 at the stream's end. It is given up as the exchange's
/// `patience` says, and by a cancelation, with the connection as it was for
/// the others; only the low-speed limit, the connection's own, ends it.
fn readShared(conn: *Connection, data: [][]u8) error{ EndOfStream, Failed }!usize {
    const n = try conn.readTurn(data);
    conn.noteByte(conn.io);
    return n;
}

/// Something came on a shared connection: by a read, a wait or a look, each
/// of which takes bytes off the socket.
fn noteByte(conn: *Connection, io: Io) void {
    if (conn.last_byte != null) conn.last_byte = Io.Clock.awake.now(io);
}

fn readTurn(conn: *Connection, data: [][]u8) error{ EndOfStream, Failed }!usize {
    if (conn.failed() == .canceled) return error.Failed;
    const io = conn.io;
    const until = conn.patience.end(io);
    if (conn.ctx.timeouts.low_speed) |l| if (!conn.unbound) {
        const at = conn.speed.deadline(Io.Clock.awake.now(io), l);
        if (until == null or span.before(at, until.?)) return conn.readOnce(data);
    };
    const n = switch (conn.bottom) {
        .endpoint => |*owned| switch (Timed.readWithin(io, owned.borrow().*, data, until) catch |err| return conn.giveUp(err)) {
            .read => |n| n,
            .failed => return conn.fail(.broken),
            .timed_out => return conn.giveUp(error.TimedOut),
            // Bounded by a deadline that ends the socket, or by none.
            .unbounded => return conn.readOnce(data),
        },
        .carrier => |carrier| carrier.vtable.read(carrier, io, data[0], until) catch |err| return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.TimedOut => conn.giveUp(error.TimedOut),
            error.Canceled => conn.giveUp(error.Canceled),
            error.OutOfMemory => conn.fail(.out_of_memory),
            error.Broken => conn.fail(.broken),
        },
    };
    return n;
}

fn giveUp(conn: *Connection, why: GaveUp) error{Failed} {
    conn.gave_up = why;
    conn.given_up = true;
    return error.Failed;
}

/// Why the read that just failed was given up, when that is all that
/// happened: the connection is whole, and the next read goes on from what
/// came. Asked once for a read.
pub fn gaveUp(conn: *Connection) ?GaveUp {
    defer conn.gave_up = null;
    return conn.gave_up;
}

/// One read of the bottom layer within the connection's deadline, which ends
/// the connection: how many bytes came, 0 at the stream's end.
fn readOnce(conn: *Connection, data: [][]u8) error{ EndOfStream, Failed }!usize {
    switch (conn.bottom) {
        .endpoint => |*owned| {
            if (conn.failed() == .canceled) return error.Failed;
            const limit = conn.operationLimit(conn.io, true);
            if (limit) |l| conn.armed.set(l.kind, true);
            return conn.timed.read(conn.io, owned.borrow().*, data, if (limit) |l| l.at else null) catch |err| switch (err) {
                error.Failed => conn.fail(.broken),
                else => |e| conn.settled(e, limit, true),
            };
        },
        .carrier => |carrier| return conn.carried(carrier.vtable.read(carrier, conn.io, data[0], conn.limitAt(true)), true),
    }
}

/// The deadline the next read or write over a carrier ends at, armed as a
/// socket operation's is.
fn limitAt(conn: *Connection, reading: bool) ?Io.Timestamp {
    const limit = conn.operationLimit(conn.io, reading) orelse return null;
    conn.armed.set(limit.kind, reading);
    return limit.at;
}

/// A carrier's answer, a failure recorded as a socket operation's is.
fn carried(conn: *Connection, result: Carrier.Error!usize, reading: bool) error{ EndOfStream, Failed }!usize {
    return result catch |err| switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.TimedOut => conn.ranOut(conn.armed.get(reading), reading),
        error.Canceled => conn.canceled(reading),
        error.OutOfMemory => conn.fail(.out_of_memory),
        error.Broken => conn.fail(.broken),
    };
}

/// `n` bytes moved, for the low-speed window.
fn moved(conn: *Connection, n: usize, reading: bool) void {
    if (conn.ctx.timeouts.low_speed != null and conn.paced(reading)) conn.speed.bytes = conn.speed.bytes.add(.fromRaw(n)) catch .fromRaw(std.math.maxInt(u64));
}

/// The low-speed window: bytes moved since it started. A window counts
/// only time spent waiting on the network: one that ended while nothing
/// waited, the program busy elsewhere, starts over at the next operation.
const Speed = struct {
    /// On the awake clock; null before the first operation.
    start: ?Io.Timestamp = null,
    bytes: aegis.units.Bytes(u64) = .fromRaw(0),

    /// When an operation starting `now` gives up for want of speed.
    fn deadline(s: *Speed, now: Io.Timestamp, l: Context.Timeouts.LowSpeed) Io.Timestamp {
        const over = if (s.start) |start| !span.before(now, span.after(start, l.window)) else true;
        if (over) {
            s.start = now;
            s.bytes = .fromRaw(0);
        }
        const end = span.after(s.start.?, l.window);
        // This window has moved enough: the operation may run into the
        // next, which must move enough by its own end.
        return if (s.bytes.sub(Context.Timeouts.lowSpeedNeed(l))) |_| span.after(end, l.window) else |_| end;
    }
};

fn fail(conn: *Connection, failure: Failure) error{Failed} {
    conn.note(failure);
    return error.Failed;
}

fn note(conn: *Connection, failure: Failure) void {
    _ = conn.failure.cmpxchgStrong(.none, failure, .monotonic, .monotonic);
}

const SocketReader = struct {
    interface: Io.Reader,
    /// The pool buffer the interface reads into, as the pool gave it.
    pooled: BufferPool.Buffer,

    fn init(buffer: BufferPool.Buffer) SocketReader {
        return .{ .interface = .{ .vtable = &.{ .stream = streamImpl, .readVec = readVec }, .buffer = buffer, .seek = 0, .end = 0 }, .pooled = buffer };
    }

    /// Read into `buffer` from now on, the reader having none.
    fn give(sr: *SocketReader, buffer: BufferPool.Buffer) void {
        aegis.assert.invariant(sr.pooled.len == 0, "sr.pooled.len == 0");
        sr.pooled = buffer;
        sr.interface.buffer = buffer;
    }

    /// The reader's buffer, for the pool: the reader is left with none,
    /// and what it held unread is dropped.
    fn reclaim(sr: *SocketReader) BufferPool.Buffer {
        const buffer = sr.pooled;
        sr.pooled = &.{};
        sr.interface.buffer = &.{};
        sr.interface.seek = 0;
        sr.interface.end = 0;
        return buffer;
    }

    fn connection(r: *Io.Reader) *Connection {
        const sr: *SocketReader = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a SocketReader's interface
        return @alignCast(@fieldParentPtr("input", sr)); // safe: a SocketReader lives only in a Connection's `input`
    }

    fn streamImpl(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(r, &data);
        w.advance(n);
        return n;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const conn = connection(r);
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try r.writableVector(&iovecs, data);
        const into = iovecs[0..dest_n];
        const read = if (conn.shared) conn.readShared(into) else if (conn.duplex.on) conn.readBeside(into) else conn.readOnce(into);
        const n = read catch |err| return switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.Failed => error.ReadFailed,
        };
        if (n == 0) return error.EndOfStream;
        conn.moved(n, true);
        if (n > data_size) {
            r.end += n - data_size;
            return data_size;
        }
        return n;
    }
};

const SocketWriter = struct {
    interface: Io.Writer,
    /// The pool buffer the interface writes through, as the pool gave it.
    pooled: BufferPool.Buffer,

    fn init(buffer: BufferPool.Buffer) SocketWriter {
        return .{ .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer }, .pooled = buffer };
    }

    /// Write through `buffer` from now on, the writer having none.
    fn give(sw: *SocketWriter, buffer: BufferPool.Buffer) void {
        aegis.assert.invariant(sw.pooled.len == 0, "sw.pooled.len == 0");
        sw.pooled = buffer;
        sw.interface.buffer = buffer;
    }

    /// The writer's buffer, for the pool: the writer is left with none,
    /// and what it held unsent is dropped.
    fn reclaim(sw: *SocketWriter) BufferPool.Buffer {
        const buffer = sw.pooled;
        sw.pooled = &.{};
        sw.interface.buffer = &.{};
        sw.interface.end = 0;
        return buffer;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const sw: *SocketWriter = @alignCast(@fieldParentPtr("interface", w)); // safe: this vtable is installed only on a SocketWriter's interface
        const conn: *Connection = @alignCast(@fieldParentPtr("output", sw)); // safe: a SocketWriter lives only in a Connection's `output`
        if (conn.cut != .none) return error.WriteFailed;
        const all = w.end + Io.Writer.countSplat(data, splat);
        if (conn.duplex.on) return drainBeside(conn, w, data, splat, all);
        if (conn.answeredEarly()) return w.consume(all);
        // What comes after a write that failed partway is no part of a message.
        switch (conn.failed()) {
            .broken, .out_of_memory => return error.WriteFailed,
            .none, .timed_out, .canceled, .unbounded => {},
        }
        const sent = send(conn, w.buffered(), data, splat, all) catch failed: {
            // A server that answered and closed breaks the write; its answer
            // came before that.
            if (conn.upload != .body or conn.failed() != .broken) return error.WriteFailed;
            const came = conn.answerCame(conn.lastWordBy()) catch {
                // The cancel stays asked for at the task's next cancelation point.
                conn.io.recancel();
                return error.WriteFailed;
            };
            if (!came) return error.WriteFailed;
            break :failed null;
        };
        const n = sent orelse {
            conn.upload = .answered;
            return w.consume(all);
        };
        if (conn.upload == .body) conn.uploaded +|= n;
        conn.moved(n, false);
        return w.consume(n);
    }

    /// `drain` beside the task that reads the answer: once nobody wants the body, what
    /// is written goes nowhere.
    fn drainBeside(conn: *Connection, w: *Io.Writer, data: []const []const u8, splat: usize, all: usize) Io.Writer.Error!usize {
        if (conn.duplex.isLeft()) return w.consume(all);
        if (conn.failed() != .none) return error.WriteFailed;
        const n = (conn.sendBeside(w.buffered(), data, splat, all) catch return error.WriteFailed) orelse return w.consume(all);
        conn.uploaded +|= n;
        conn.duplex.mark(conn.io);
        if (conn.ctx.timeouts.low_speed != null) _ = conn.sent_beside.fetchAddWrapping(.fromRaw(n), .monotonic);
        return w.consume(n);
    }

    /// Write some of the `all` bytes there are; null once the server answered
    /// without them.
    fn send(conn: *Connection, header: []const u8, data: []const []const u8, splat: usize, all: usize) error{ EndOfStream, Failed }!?usize {
        const watch = conn.upload == .body and conn.uploaded +| all > conn.unwatched();
        switch (conn.bottom) {
            .endpoint => |*owned| {
                const op = owned.borrow().writeOp(header, data, splat);
                const result = if (watch) (try conn.performWatched(op)) orelse return null else try conn.perform(op);
                return stream_owner.Endpoint.writeCount(result) catch return conn.fail(.broken);
            },
            .carrier => |carrier| {
                const args = .{ carrier, conn.io, header, data, splat, conn.limitAt(false) };
                if (!watch) return try conn.carried(@call(.auto, Carrier.write, args), false);
                var wrote: Carrier.Error!usize = undefined;
                if (conn.answeredBefore(Carrier.write, args, &wrote) catch return conn.fail(.canceled)) return null;
                return try conn.carried(wrote, false);
            },
        }
    }
};

fn startTls(conn: *Connection, slot: usize, host: []const u8, offer: Offer) (OpenError || error{EchRejected})!void {
    const ctx = conn.ctx;
    const io = conn.io;
    if (conn.diagnostics) |d| d.stage = if (slot == 0) .proxy_tls else .tls;
    const trust = try conn.trustFor(slot);
    // The server's own versions and pins; a proxy's TLS keeps cloak's.
    const target = slot != 0;
    // Pins with nothing else checked: the leaf's key against them alone.
    const leaf_keys = target and ctx.tls.pins.len != 0 and trust == null;
    const auth = if (slot == 0) conn.route.proxy.?.proxy.tls.client_auth else ctx.tls.client_auth;
    // Borrowed by the session for its life.
    if (auth) |a| conn.credentials[slot] = .{ .auth = a };
    const read_buffer = try ctx.buffers.acquire(io, .record);
    errdefer ctx.buffers.release(io, read_buffer);
    const write_buffer = try ctx.buffers.acquire(io, .record);
    errdefer ctx.buffers.release(io, write_buffer);
    const started = conn.observeStart();
    if (ctx.timeouts.handshake) |limit| conn.handshake_until = span.after(Io.Clock.awake.now(io), limit);
    defer conn.handshake_until = null;
    const session = &conn.sessions[slot];
    var report: cloak.tls.Session.Diagnostics = .{};
    var decoders = [_]tls.Decoder{ .init(.zstd, ctx.gpa), .init(.zlib, ctx.gpa) };
    var codecs = [_]*tls.Codec{ &decoders[0].codec, &decoders[1].codec };
    var namespace_buf: [Io.net.HostName.max_len + 32]u8 = undefined;
    session.open(ctx.gpa, io, conn.readEndBelow(slot), conn.writeEndBelow(slot), read_buffer, write_buffer, .{
        .identity = tls.reference(host),
        .trust = if (trust) |snapshot| .{ .snapshot = snapshot } else if (leaf_keys) .{ .leaf_keys = ctx.tls.pins } else .none,
        .pins = if (target and !leaf_keys) ctx.tls.pins else &.{},
        .min_version = if (target) ctx.tls.min_version else .tls12,
        .max_version = if (target) ctx.tls.max_version else .tls13,
        .suites = if (target) ctx.tls.suites else cloak.tls.Suite.default,
        .groups = if (target) ctx.tls.groups else cloak.tls.Group.default,
        .evidence = .{ .crls = if (target) ctx.tls.crls else &.{} },
        .credentials = if (auth != null) conn.credentials[slot .. slot + 1] else &.{},
        .key_log = if (ctx.key_log) |*sink| &sink.key_log else null,
        .alpn = offer.alpn,
        .resumption = if (ctx.tls.resumption) |r| .{
            .cache = try ctx.sessions.get(ctx.gpa, io, r),
            .namespace = conn.ticketNamespace(slot, &namespace_buf),
            .max_age = r.max_age,
            .tls12 = r.tls12,
        } else null,
        .certificate_compression = switch (ctx.tls.certificate_compression) {
            .zstd_zlib => &codecs,
            .none => &.{},
            .codecs => |c| c,
        },
        .ech = offer.ech,
        .ech_retry = offer.ech_retry,
        // HTTP says where a body ends by its length or its chunks, which see
        // a truncation; a body to the connection's end asks `closeNotified`.
        .eof = .allow,
        .diagnostics = &report,
    }) catch |err| return conn.handshakeFailed(err, report);
    conn.session_buffers[slot] = .{ read_buffer, write_buffer };
    conn.session_on[slot] = true;
    if (ctx.observer) |o| {
        const info = session.info().?;
        o.emit(.{ .tls = .{ .host = host, .proxy = slot == 0, .took = span.since(io, started.?), .resumed = info.resumed, .ech = info.ech_accepted } });
    }
}

/// What keeps a session's tickets apart from others with the same name:
/// the proxy a target is reached through, so a server cannot link a
/// client's connections through a proxy to its direct ones by a ticket.
fn ticketNamespace(conn: *const Connection, slot: usize, buf: []u8) []const u8 {
    if (slot == 0) return "";
    const p = (conn.route.proxy orelse return "").proxy;
    return std.mem.print(buf, "via {t} {s}:{d}", .{ p.kind, p.host, p.port }) catch aegis.assert.never("the buffer holds a host name and 32 bytes more, past the longest kind and port");
}

/// The authorities a session in `slot` checks its server against, or null
/// for none. An `https` proxy of its own trust is always checked, whatever
/// `verify` says.
fn trustFor(conn: *Connection, slot: usize) OpenError!?cloak.Trust.Snapshot {
    const ctx = conn.ctx;
    if (slot == 0) switch (conn.route.proxy.?.proxy.tls.trust) {
        .as_target => {},
        .own => |own| return own orelse try ctx.systemTrust(conn.io),
    };
    return ctx.targetTrust(conn.io);
}

fn handshakeFailed(conn: *Connection, err: cloak.tls.Session.OpenError, report: cloak.tls.Session.Diagnostics) (OpenError || error{EchRejected}) {
    if (conn.failed() == .timed_out) return error.TimedOut;
    if (conn.firedLimit()) |limit| {
        conn.noteTimedOut(limit);
        return error.TimedOut;
    }
    // A cancel on a socket operation, or on one the session made itself (an
    // entropy draw, a signature, a key-log line): the caller's, not TLS's.
    if (conn.failed() == .canceled or err == error.Canceled) return error.Canceled;
    const alert = report.alert_received orelse report.alert_sent;
    if (conn.diagnostics) |d| {
        d.tls_error = err;
        d.tls_alert = alert;
        d.tls_verification = report.verification;
    }
    if (report.alert_received) |received| if (report.certificate_requested and tls.refusesCertificate(received)) return error.ClientCertificateRejected;
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        // A client key cloak does not sign with yet.
        error.SignerRequired => error.ClientCertificateSchemeUnsupported,
        error.EchRejected => error.EchRejected,
        error.ReadFailed => conn.readError(),
        error.WriteFailed => conn.writeError(),
        else => if (conn.missingCertificateReset()) error.ClientCertificateRejected else error.TlsFailed,
    };
}

/// Ask the proxy for a tunnel to the route with `CONNECT`.
fn tunnel(conn: *Connection, proxy: Proxy, again: *bool) OpenError!void {
    const ctx = conn.ctx;
    const io = conn.io;
    if (conn.diagnostics) |d| d.stage = .tunnel;
    if (ctx.timeouts.handshake) |limit| conn.handshake_until = span.after(Io.Clock.awake.now(io), limit);
    defer conn.handshake_until = null;
    var authority_buf: [Io.net.HostName.max_len + 8]u8 = undefined;
    var aw: Io.Writer = .fixed(&authority_buf);
    writeAuthority(&aw, conn.route.host(), conn.route.port) catch return error.InvalidHostName;
    const authority = aw.buffered();
    const default_lines = [_]std.http.Header{
        .{ .name = "Proxy-Authorization", .value = "" },
        .{ .name = "Proxy-Connection", .value = "Keep-Alive" },
    };
    const lines = proxy.connect_headers orelse &default_lines;
    for (lines) |h| h1.checkHeader(h) catch return error.ProxyProtocolError;
    const w = conn.writer();
    // The answer this CONNECT carries; null when its lines have no place for one.
    var given: ?ProxyAuth.Given = null;
    (write: {
        w.print("CONNECT {s} HTTP/1.1\r\nHost: {s}\r\n", .{ authority, authority }) catch |e| break :write e;
        for (lines) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "proxy-authorization") and h.value.len == 0) {
                given = conn.route.proxy.?.auth.writeField(io, w, proxy.credential, "CONNECT", authority) catch |e| break :write e;
            } else h1.writeField(w, h) catch |e| break :write e;
        }
        w.writeAll("\r\n") catch |e| break :write e;
        conn.flush() catch |e| break :write e;
    }) catch return conn.writeError();
    var field_buf: [64]fields.Field = undefined;
    const parsed = readHeadInPlace(conn.reader(), &field_buf, 16 << 10) catch |err| return switch (err) {
        error.ReadFailed => conn.readError(),
        error.EndOfStream => error.ConnectionFailed,
        else => error.ProxyProtocolError,
    };
    const status = @backingInt(parsed.head.status);
    if (status / 100 == 2) {
        conn.reader().toss(parsed.len);
        return;
    }
    if (conn.diagnostics) |d| d.proxy_status = status;
    if (status != 407) return error.ProxyRefused;
    var offered_buf: [256]u8 = undefined;
    var offered: Io.Writer = .fixed(&offered_buf);
    const answered = conn.route.proxy.?.auth.challenged(ctx.gpa, io, proxy.credential, given orelse .none, &parsed.head.headers, &offered) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ProxyAuthMethodUnsupported => {
            if (conn.diagnostics) |d| d.proxy_offered.set(offered.buffered(), offered.end == offered_buf.len);
            return error.ProxyAuthMethodUnsupported;
        },
    };
    if (answered and given != null) again.* = true;
    return error.ProxyAuthenticationRequired;
}

/// `host:port` as an authority has it, IPv6 bracketed.
pub fn writeAuthority(w: *Io.Writer, host: []const u8, port: u16) Io.Writer.Error!void {
    if (std.mem.findScalar(u8, host, ':') != null) try w.print("[{s}]:{d}", .{ host, port }) else try w.print("{s}:{d}", .{ host, port });
}

/// A response head parsed in `r`'s buffer, not taken from it: a head no
/// longer than `max` or the buffer.
fn readHeadInPlace(r: *Io.Reader, field_buf: []fields.Field, max: u32) (h1.ParseError || Io.Reader.Error)!h1.Parsed(h1.ResponseHead) {
    const limits: h1.Limits = .{ .max_head = .fromRaw(@intCast(@min(max, r.buffer.len))), .max_fields = @intCast(field_buf.len) };
    while (true) {
        if (try h1.parseResponse(r.buffer[r.seek..r.end], field_buf, limits)) |parsed| return parsed;
        if (limits.headFull(r.end - r.seek)) return error.HeadTooLarge;
        try r.fillMore();
    }
}

/// SOCKS negotiation, local lookup included, counts as connecting: it runs
/// within what is left of the connect timeout, and each step within the
/// handshake timeout too.
fn socksTunnel(conn: *Connection, proxy: Proxy, started: Io.Timestamp) OpenError!void {
    const ctx = conn.ctx;
    const io = conn.io;
    if (conn.diagnostics) |d| d.stage = .tunnel;
    var until: ?Io.Timestamp = null;
    var bound: Diagnostics.Timeout = .connect;
    if (ctx.timeouts.connect) |limit| until = span.after(started, limit);
    if (ctx.timeouts.handshake) |limit| {
        const h = span.after(Io.Clock.awake.now(io), limit);
        if (until == null or span.before(h, until.?)) {
            until = h;
            bound = .handshake;
        }
    }
    if (conn.deadline) |d| if (until == null or span.before(d, until.?)) {
        until = d;
        bound = .deadline;
    };
    conn.handshake_until = until;
    conn.handshake_bound = bound;
    defer {
        conn.handshake_until = null;
        conn.handshake_bound = .handshake;
    }
    const version: socks.Version = switch (proxy.kind) {
        .socks4 => .socks4,
        .socks4a => .socks4a,
        .socks5 => .socks5,
        .socks5h => .socks5h,
        .http, .https => unreachable, // unreachable: only SOCKS proxies tunnel this way
    };
    const credential: ?socks.Credential = if (proxy.credential) |c| .{ .user = c.user, .password = c.password } else null;
    const host = conn.route.host();
    if ((version == .socks4 or version == .socks4a) and std.mem.findScalar(u8, host, ':') != null) return error.ProxyAddressUnsupported;
    if (version == .socks5 or version == .socks5h) socks.authenticate(conn.readEnd(), conn.writeEnd(), credential) catch |err| return conn.socksFailed(err);
    const literal = reactor.net.literal(host, conn.route.port);
    const address: ?Io.net.IpAddress = switch (version) {
        .socks4a => null,
        .socks5h => literal,
        .socks4, .socks5 => literal orelse try conn.socksLookup(version == .socks4, until),
    };
    socks.request(conn.writeEnd(), version, host, conn.route.port, address, credential) catch |err| return conn.socksFailed(err);
    var status: u16 = 0;
    socks.reply(conn.readEnd(), version, &status) catch |err| {
        if (conn.diagnostics) |d| d.proxy_status = status;
        return conn.socksFailed(err);
    };
}

/// The target's address, looked up here for SOCKS4 and SOCKS5: the first
/// IPv4 one for SOCKS4, which carries no other, and otherwise the first
/// IPv6 one, else the first.
fn socksLookup(conn: *Connection, ipv4: bool, until: ?Io.Timestamp) OpenError!Io.net.IpAddress {
    const io = conn.io;
    var storage: [reactor.net.max_addresses]Io.net.IpAddress = undefined;
    if (until) |u| if (span.spent(Io.Clock.awake.now(io).durationTo(u))) return conn.timedOutOpen();
    const timeout: Io.Timeout = if (until) |u| .{ .deadline = .{ .raw = u, .clock = .awake } } else .none;
    // Resolver.lookup's contract returns the part of `out` it wrote; a resolver is any implementor's, behind a function pointer
    const addresses = conn.ctx.resolve().lookup(io, conn.route.host(), conn.route.port, if (ipv4) .ip4 else null, &storage, timeout) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.TimedOut => conn.timedOutOpen(),
        // The proxy's target has no address; a server that failed, a
        // configuration unread or a cancel is no fault of the target's.
        error.InvalidHostName, error.UnknownHostName, error.NoAddressReturned => error.ProxyHostUnreachable,
        error.NameServerFailure => error.NameServerFailure,
        error.DetectingNetworkConfigurationFailed => error.DetectingNetworkConfigurationFailed,
        error.ResolvConfParseFailed => error.ResolvConfParseFailed,
        error.SystemResources => error.SystemResources,
    };
    var address: ?Io.net.IpAddress = null;
    for (addresses) |a| {
        if (address == null or (!ipv4 and address.? == .ip4 and a == .ip6)) address = a;
    }
    return address orelse error.ProxyHostUnreachable;
}

/// The proxy's negotiation ran out of time: the bound it had is named.
fn timedOutOpen(conn: *Connection) OpenError {
    conn.noteTimedOut(conn.handshake_bound);
    return error.TimedOut;
}

fn socksFailed(conn: *Connection, err: anyerror) OpenError {
    return switch (err) {
        error.ReadFailed => conn.readError(),
        error.Canceled => error.Canceled,
        error.EndOfStream => error.ConnectionFailed,
        error.WriteFailed => conn.writeError(),
        error.ProxyRefused, error.ProxyCommandUnsupported => error.ProxyRefused,
        error.ProxyAuthenticationRequired => error.ProxyAuthenticationRequired,
        error.ProxyAuthMethodUnsupported => error.ProxyAuthMethodUnsupported,
        error.ProxyHostUnreachable, error.ProxyNetworkUnreachable, error.ProxyTtlExpired => error.ProxyHostUnreachable,
        error.ProxyAddressUnsupported => error.ProxyAddressUnsupported,
        else => error.ProxyProtocolError,
    };
}
