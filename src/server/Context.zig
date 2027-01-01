//! What every connection of a server shares: its options, the buffers and
//! encoders requests borrow, the deadlines of its sockets, its counters,
//! and the list of connections being served, which `shutdown` walks.

const std = @import("std");
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const reactor = @import("reactor");
const Endpoint = @import("../net/stream.zig").Endpoint;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const cloak = @import("cloak");
const wire = @import("uplink.wire");
const h1 = wire.h1;
const tls = @import("../tls.zig");
const Networks = @import("../net/Networks.zig");
const span = @import("../span.zig");
const Body = @import("../transport/Body.zig");
const BufferPool = @import("../transport/BufferPool.zig");
const Head = @import("../transport/Head.zig");
const Windows = @import("../coding/windows.zig").Windows;
const Encoder = @import("../coding/Encoder.zig");
const Compressor = @import("../ws/Compressor.zig");
const ReplayGuard = cloak.tls.quic.ReplayGuard;

const Context = @This();

gpa: Allocator,
options: Options,
/// The buffers connections and requests borrow.
buffers: BufferPool,
/// The buffers a zstd or Brotli request body is decoded in.
windows: Windows,
/// The encoders compressed responses are written through, when
/// compression is on.
encoders: ?Encoder.Pool,
/// The compressors WebSocket messages are written through.
compressors: Compressor.Pool,
/// Private: the server's own ticket keys, when its TLS options ask for
/// them.
tickets: ?cloak.tls.TicketKeys,
/// Private: those for clients that come in version 2 of QUIC.
quic2_tickets: ?cloak.tls.TicketKeys = null,
/// Private: what `Options.http3_early` remembers clients by (`replayGuard`).
replays: aegis.BlockingGuarded(?*ReplayGuard) = .init(null),
/// Private: the sink every session writes its secrets to, when the TLS
/// options name a writer for them.
key_log: ?tls.KeyLogWriter,
/// Private: the connections being served.
live: aegis.BlockingGuarded(Live),
/// Private: set by `stop`, and before it by the server under the lock its
/// accept loop starts connections under.
stopping: sync.Latch = .init(.clear),
/// Private: signaled when a connection leaves the live list or ends, for
/// the accept loop's wait for room and `stop`'s wait for the last one.
changed: aegis.Condition = .initLimit(std.math.maxInt(usize)),
/// Private: no handler was at work when `lookAround` last asked, so it waits for
/// one that is (`works`).
asleep: sync.Latch = .init(.clear),
/// Private: signaled when `lookAround` is to go on.
woken: aegis.Condition = .init(),
counters: Counters = .{},

/// How plain connections may speak HTTP/2.
pub const H2c = enum {
    off,
    /// A connection that starts with HTTP/2's preface is HTTP/2, any other
    /// HTTP/1.1.
    alongside_http1,
    /// Every plain connection is HTTP/2: one that does not start with the
    /// preface gets a GOAWAY.
    only,
};

/// How a server reads, limits and answers.
pub const Options = struct {
    /// The largest request head, its blank line included, at most 64 KiB:
    /// past it, a 431. And the most fields in one, at most 256.
    limits: h1.Limits = .{ .max_head = .literal("16KiB"), .max_fields = 100 },
    /// The largest request body: past it a 413, or, for a body whose
    /// length was not declared, a failed read. Null is no limit.
    max_body: ?aegis.units.Bytes(u64) = null,
    timeouts: Timeouts = .{},
    /// Connections served at once; past it, `serve` accepts no more until
    /// one ends. Null is no limit.
    max_connections: ?u32 = null,
    /// TLS on every connection; null serves plain HTTP.
    tls: ?tls.ServerOptions = null,
    /// The load balancers that begin each connection with the PROXY protocol,
    /// version 1 or 2: `Request.remote` is then who they connect for. A
    /// connection from there that does not begin so is closed, and so is one
    /// from anywhere else: no request could say which it was. Read before
    /// TLS, within `Timeouts.head`. Null reads none.
    proxy_protocol: ?Networks = null,
    /// HTTP/2 to a client that asks for it by ALPN, over TLS.
    http2: bool = true,
    /// HTTP/2 over plain TCP, by prior knowledge (RFC 9113 §3.3), and beside
    /// HTTP/1.1 also for a request's `Upgrade: h2c`: off by default, as plain
    /// HTTP/2 is for clients that know the server, such as a proxy in front
    /// of it.
    h2c: H2c = .off,
    /// The windows and the requests at once of an HTTP/2 connection, and
    /// whether a silent client is asked if it is there.
    http2_settings: Http2Settings = .{},
    /// Whether datagrams of `capsules` go beside their stream over HTTP/3 (RFC
    /// 9297), where the client takes them so too. Off, they go on the stream, as
    /// over the other versions. On, a client may have 128 of them kept for each
    /// connection, 1.5 KB each at most, until a handler takes them; and a handler
    /// that takes a stream over without `capsules`, as `ReverseProxy` does, is
    /// not told of them.
    http3_datagrams: bool = false,
    /// Whether HTTP/3 takes requests in the first packets of a client that was here
    /// before, a round trip sooner (0-RTT, RFC 8470). Whoever saw such packets go by
    /// can send them again, so a request that came so waits for the client's
    /// handshake, unless its handler takes such ones (`Request.early`). Null takes
    /// none. It needs tickets (`tls.ServerOptions.tickets`), and a client that kept
    /// one of this server's.
    ///
    /// They are taken only from an address whose client proves with its first packets
    /// that it was there before, by what the server gave it then (an address token, RFC
    /// 9000 §8.1.3), or by the answer to a server that was crowded and asked it to come
    /// again: nobody has a handler work under an address they made up. A client
    /// that changed networks since, or opens more connections at once than it was given
    /// tokens, waits a round trip.
    http3_early: ?EarlyRequests = null,
    /// Decode a request body under gzip, deflate, zstd or Brotli, as the client
    /// decodes a response's, its checksums verified. Reading a body under any
    /// other coding fails, and its client is told 415; `Request.rawReader`
    /// gives any body as it came. Off, every body is handed over so.
    decompress: bool = true,
    /// The largest zstd window a request body may ask for.
    max_zstd_window: aegis.units.Bytes(u32) = .literal("8MiB"),
    /// The largest window a Brotli request body may ask for: RFC 7932's largest.
    max_brotli_window: aegis.units.Bytes(u32) = .literal("16MiB"),
    /// Every accepted socket's options (reactor's `setOptions`): Nagle's
    /// algorithm off unless asked otherwise. A Unix socket is given its
    /// buffers alone, as the rest is TCP's and IP's. One the system refuses
    /// is the observer's `option_refused`, and the connection is served
    /// without it. Buffers that should fix the window scale are set on the
    /// listener, before it listens (`reactor.net.listen`).
    socket: reactor.net.SocketOptions = .{ .nodelay = true },
    /// Cancel the handler of a request whose client has gone before it was answered: one
    /// without a body, or whose body came whole, as a handler hears of the rest where it
    /// reads. The client ended the connection, or the connection failed, or over HTTP/2
    /// and HTTP/3 it reset the request's stream. Over HTTP/2 that is at once. Over
    /// HTTP/1.1 and HTTP/3 the server asks after the client of a handler that has worked
    /// for a while, about a tenth of a second, with one task for all connections; and over
    /// HTTP/1.1 once the handler has read the body, and not past requests the client sent
    /// behind this one where they fill the connection's buffer. There a client that closes
    /// its sending side and waits for the answer counts as gone too. A connection or stream
    /// that a handler took over is its own. A handler that waits in `Request.gone` as its
    /// client leaves is told so, and not canceled for it; one at work then is canceled, and
    /// may be told as well where it asks.
    ///
    /// Turn it off for handlers that are all to finish whoever waits, and for clients that
    /// close their sending side and wait. One handler, or a part of one, finishes by
    /// `io.swapCancelProtection(.blocked)`. A connection with no task of its own, on an `Io`
    /// with none to spare or by `serveConnection`, has nobody to cancel its handler over
    /// HTTP/1.1. A named pipe's client is seen to leave over HTTP/1.1 on reactor's runtime
    /// alone: no other `Io` reads a pipe without waiting.
    cancel_gone: bool = true,
    /// What the server reads of a request body left unread, after the
    /// handler, to keep the connection: a body that does not end within it
    /// closes the connection instead.
    drain: Body.Drain = .{},
    /// Compress responses the client accepts a coding for; null sends every
    /// body as the handler wrote it. A body that holds a secret beside text a
    /// stranger chose tells the stranger the secret by its compressed length,
    /// guess by guess (BREACH): send such a one from a server without this, or
    /// leave its type out of `Compression.types`.
    compression: ?Compression = null,
    /// Told every request, with its status and timing.
    observer: ?*Observer = null,
    /// The most free buffers of each size kept, and the most free
    /// compressors of WebSocket messages, of over 200 KiB each.
    max_free_buffers: u32 = 64,
};

/// By what a server that takes early requests tells a copy of a client's first
/// packets from the first of them: it remembers each for a while, and takes none
/// it cannot remember. A server made anew takes none for a `window`, and servers
/// that share their ticket keys each remember their own alone, and take none of a
/// client that has its ticket from another.
pub const EarlyRequests = struct {
    /// How many are remembered at once, 24 bytes each, 1 to 2^24, all taken when
    /// the server starts. Past it a client's requests come after its handshake.
    max_remembered: u32 = 1 << 16,
    /// How far a client's clock and the way its packets took may put them off, a
    /// millisecond to a minute: each is remembered for up to twice that.
    window: Io.Duration = .fromSeconds(10),
};

pub const Http2Settings = @import("../transport/http2.zig").Server;

/// Which responses go compressed, and how.
pub const Compression = struct {
    /// The codings offered and their codecs, the server's preference first; the
    /// client's weights decide between them. Made by `Server.offer` from codings
    /// named at compile time (`Server.offer(&.{ .zstd, .gzip })`), so a program
    /// compiles the codecs it offers and no others: no default, as a default
    /// would compile its codecs into every server.
    codecs: *const Encoder.Codecs,
    settings: Encoder.Settings = .{},
    /// The most bodies compressed at once, in all codings together. One more, or
    /// one there is no memory for, goes as it is, decided before its head says so.
    ///
    /// Each holds its compressor until it ends: with `settings` as they are 310 KiB
    /// under gzip or deflate, 3.4 MiB under zstd, and under Brotli 4 MiB, or up to
    /// 9 MiB for a long body that is not flushed. Brotli alone asks for some of it on
    /// the way, and a body it then has none for ends cut. A body given whole
    /// (`Response.send`) is done with it as soon as its client has the answer; one
    /// that is streamed has it for as long as it is made.
    ///
    /// 64 of them are about 220 MiB under zstd, and as many as
    /// `Options.max_free_buffers` keeps for the next bodies, so that a busy server
    /// holds no more than it goes on to keep.
    max_open: u32 = 64,
    /// A shorter body goes as it is: a coding's framing costs more than it
    /// saves on a few hundred bytes.
    min_size: aegis.units.Bytes(u32) = .literal("1KiB"),
    /// The media types compressed: a `Content-Type` that starts with one
    /// (`text/` covers `text/html; charset=utf-8`). Images, audio, video
    /// and archives are compressed already. A response whose `Cache-Control`
    /// says `no-transform` goes as it is, whatever its type.
    /// `text/event-stream` is covered where it is named itself, and not by `text/`:
    /// an event stream is open for hours, and one of `max_open` all that time.
    types: []const []const u8 = &.{
        "text/",                 "application/json",              "application/javascript",    "application/xml",
        "application/xhtml+xml", "application/wasm",              "application/manifest+json", "application/ld+json",
        "application/rss+xml",   "application/atom+xml",          "image/svg+xml",             "font/ttf",
        "font/otf",              "application/vnd.ms-fontobject",
    },

    /// Whether a body of `content_type` is compressed.
    pub fn covers(c: Compression, content_type: []const u8) bool {
        const least = if (std.ascii.startsWithIgnoreCase(content_type, event_stream)) event_stream.len else 0;
        for (c.types) |t| if (t.len >= least and std.ascii.startsWithIgnoreCase(content_type, t)) return true;
        return false;
    }

    const event_stream = "text/event-stream";
};

/// How long each wait may take; null is no limit.
pub const Timeouts = struct {
    /// A whole request head, from its first byte (from the accept, for a
    /// connection's first): a client that sends a head a byte at a time is
    /// cut off here, whatever its pace.
    head: ?Io.Duration = .fromSeconds(10),
    /// Between requests on a kept connection.
    idle: ?Io.Duration = .fromSeconds(60),
    /// Any single read or write, while a request is answered, that moves
    /// nothing. Over HTTP/3 also what follows the last answer's end: a
    /// connection whose client takes no more of what is on its way to it, or
    /// does not end a request it was told to stop, ends within twice the time.
    /// With null nothing ends it there but `shutdown`.
    activity: ?Io.Duration = .fromSeconds(30),
    /// A whole request, from its head's arrival to its answer's end, however
    /// steadily it moves: past it a read of the request or a write of the
    /// answer fails with `error.TimedOut`, and the client loses the
    /// connection or, on HTTP/2, the stream: the connection there too where
    /// the `Io` has no task to spare and the time ends the socket's own
    /// write. A handler that waits for
    /// something else passes `Request.deadline` on to it, and one that fails
    /// then with nothing sent is answered for with a 503. `Request.limit`
    /// says otherwise for one request; one taken over (`Response.hijack`)
    /// has none.
    request: ?Io.Duration = null,
    /// A TLS handshake.
    handshake: ?Io.Duration = .fromSeconds(10),
    /// How long `shutdown` lets requests under way finish before it ends
    /// their connections.
    shutdown: Io.Duration = .fromSeconds(10),
    /// How long a connection the server ends waits for its client to end
    /// it too, reading and dropping what still comes (RFC 9112 §9.6):
    /// closed with bytes unread, a connection is reset, and a reset can
    /// take the server's last bytes (a refusal, a TLS alert) from the
    /// client before it reads them. Null closes at once.
    linger: ?Io.Duration = .fromSeconds(2),
};

/// Every request as it is answered, with its timing, in one callback,
/// which must be quick and may be called from several tasks at once.
/// A field of the type that observes, which `eventFn` finds by
/// `@fieldParentPtr`; a server holds a pointer to it.
pub const Observer = struct {
    eventFn: *const fn (o: *Observer, event: Event) void,

    pub fn emit(o: *Observer, event: Event) void {
        o.eventFn(o, event);
    }

    pub const Event = union(enum) {
        /// A connection was accepted.
        accepted: struct { remote: ?Io.net.IpAddress },
        /// A request was answered: its response's status, and how long
        /// from its head's arrival to the response's end.
        answered: struct { method: []const u8, path: []const u8, status: u16, took: Io.Duration },
        /// A request was refused before a handler saw it.
        refused: struct { status: u16, reason: []const u8 },
        /// A handler failed, or left a response that cannot be ended: a
        /// body its status has none of, or short of its declared length.
        failed: struct { method: []const u8, path: []const u8, error_name: []const u8, head_sent: bool },
        /// A connection waited past a timeout and was closed.
        timed_out: struct { phase: Timeout },
        /// A connection was closed for what `Options.proxy_protocol` asks:
        /// `NotTrusted` for one from elsewhere, `InvalidProxyHeader` for one
        /// that began otherwise, or why its header could not be read.
        proxy_refused: struct { remote: ?Io.net.IpAddress, error_name: []const u8 },
        /// A TLS handshake failed.
        handshake_failed: struct { error_name: []const u8 },
        /// An accepted socket refused an option it was given, a field of
        /// `Options.socket`, and is served without it.
        option_refused: struct { option: []const u8, error_name: []const u8 },
    };
};

/// Which limit a connection ran past.
pub const Timeout = enum { head, idle, activity, handshake };

/// What a server has done, counted as it went.
pub const Counters = struct {
    accepted: sync.Counter = .init(.fromRaw(0)),
    requests: sync.Counter = .init(.fromRaw(0)),
    /// Connections closed unserved for want of memory.
    dropped: sync.Counter = .init(.fromRaw(0)),
};

/// The connections being served: each is on the list while it lives, and
/// marked idle while it waits for a request, when `shutdown` may end it.
const Live = struct {
    list: std.DoublyLinkedList = .{},
    count: u32 = 0,
    /// Connections open: counted from their accept, before their task
    /// starts and their entry joins the list, until they end.
    open: u32 = 0,
    /// Where `lookAround` goes on.
    next: ?*std.DoublyLinkedList.Node = null,
};

/// One connection on the live list: what `stop` needs of it.
pub const Entry = struct {
    node: std.DoublyLinkedList.Node = .{},
    /// Waiting for a request; read and written under the list's lock.
    idle: bool = false,
    /// Its socket is closed, or about to be, before it leaves the list:
    /// `stop` leaves the handle alone, which may already name another
    /// socket. Under the list's lock.
    closed: bool = false,
    ends: Ends,
    /// Asks whether the clients that handlers work for are still there, and cancels
    /// the handler of one that is not: whether any handler is at work. Called by
    /// `lookAround`, under the list's lock: it waits for nothing, and does not come
    /// back here.
    look: ?*const fn (entry: *Entry, io: Io) bool = null,

    /// How `stop` ends it.
    pub const Ends = union(enum) {
        /// It has a socket or a pipe of its own, which is ended under it.
        endpoint: Endpoint,
        /// It has none, as a connection over QUIC, and is told. The function
        /// holds the list's lock: it waits for nothing, and does not come back
        /// here.
        told: *const fn (entry: *Entry, io: Io, stop: Stop) void,
    };

    /// What one that is told is to do.
    pub const Stop = enum {
        /// Finish what has begun, and begin nothing more.
        leave,
        /// End now.
        cut,
    };
};

/// A context for a server with `options`.
pub fn init(gpa: Allocator, options: Options) Context {
    aegis.assert.invariant(options.limits.max_head.compare(.literal("64KiB")) != .gt, "a request head is at most 64 KiB");
    aegis.assert.invariant(options.limits.max_fields <= Head.field_limit, "a request head has at most 256 fields");
    options.http2_settings.check();
    if (options.http3_early) |early| {
        aegis.assert.invariant(early.max_remembered >= 1 and early.max_remembered <= 1 << 24, "a server remembers 1 to 2^24 clients that ask early");
        const window: aegis.units.Duration(.millisecond, u32) = .fromIoDurationClamped(early.window, .down);
        aegis.assert.invariant(window.compare(.literal("1ms")) != .lt and window.compare(.literal("1m")) != .gt, "early requests have a window of a millisecond to a minute");
    }
    const own: ?tls.ServerOptions.Rotation = if (options.tls) |t| switch (t.tickets) {
        .own => |r| r,
        .none, .keys => null,
    } else null;
    return .{
        .gpa = gpa,
        .options = options,
        .buffers = .init(gpa, options.max_free_buffers),
        .windows = .init(options.max_zstd_window, options.max_brotli_window),
        .encoders = if (options.compression) |c| .init(gpa, c.codecs, c.settings, options.max_free_buffers, c.max_open) else null,
        .compressors = .init(gpa, options.max_free_buffers),
        .tickets = if (own) |r| ringOf(gpa, r) else null,
        .quic2_tickets = if (own) |r| ringOf(gpa, r) else null,
        .key_log = if (options.tls) |t| if (t.key_log) |w| .init(w) else null else null,
        .live = .init(.{}),
    };
}

fn ringOf(gpa: std.mem.Allocator, r: tls.ServerOptions.Rotation) cloak.tls.TicketKeys {
    return cloak.tls.TicketKeys.init(gpa, .{ .lifetime = r.lifetime, .rotation = r.rotation }) catch aegis.assert.never("a ticket lives one second to seven days, its key issues as long, and the two need at most 32 keys");
}

/// The ticket keys a handshake issues and resumes with: the server's own,
/// a fresh key drawn when none issues now; the caller's; or none.
pub fn ticketKeys(c: *Context, io: Io) error{ OutOfMemory, EntropyUnavailable, Canceled }!?*cloak.tls.TicketKeys {
    const options = c.options.tls orelse return null;
    switch (options.tickets) {
        .none => return null,
        .keys => |keys| return keys,
        .own => return try issuing(&c.tickets.?, io),
    }
}

/// The same for a client that comes in version 2 of QUIC, whose tickets open in
/// no other (RFC 9369 §5): a ring of the server's own beside the other. The
/// caller's ring is for the others, and seals none of these.
pub fn quic2TicketKeys(c: *Context, io: Io) error{ OutOfMemory, EntropyUnavailable, Canceled }!?*cloak.tls.TicketKeys {
    return if (c.quic2_tickets) |*keys| try issuing(keys, io) else null;
}

/// `keys`, with one among them that issues now.
fn issuing(keys: *cloak.tls.TicketKeys, io: Io) error{ OutOfMemory, EntropyUnavailable, Canceled }!*cloak.tls.TicketKeys {
    const now = Io.Clock.real.now(io);
    var snapshot = keys.acquire();
    const has_one = if (snapshot) |*s| s.ring().issuing(span.calendar(io).raw()) != null else false;
    if (snapshot) |*s| s.release();
    if (has_one) return keys;
    // Two handshakes that both find no key draw one each: the first is
    // replaced at once and opens the tickets it issued until they expire.
    var material: aegis.Secret([32]u8) = .init(@splat(0));
    defer material.deinit();
    try io.randomSecure(material.exposeMut());
    keys.rotate(material.expose(), now) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        // 32 fresh bytes are neither all zeros nor a key the ring holds.
        error.InvalidKey, error.DuplicateKey => error.EntropyUnavailable,
    };
    return keys;
}

/// What early requests are taken by, one for the server, made at the first call;
/// null where it takes none.
pub fn replayGuard(c: *Context, io: Io) error{ OutOfMemory, EntropyUnavailable, Canceled }!?*ReplayGuard {
    const early = c.options.http3_early orelse return null;
    const options = c.options.tls orelse return null;
    if (options.tickets == .none) return null;
    var held = try c.replays.acquire(io);
    defer held.deinit(io);
    if (held.value().*) |guard| return guard;
    var random: [32]u8 = undefined;
    try io.randomSecure(&random);
    const guard = try c.gpa.create(ReplayGuard);
    errdefer c.gpa.destroy(guard);
    guard.* = ReplayGuard.init(c.gpa, .{ .max_entries = .fromRaw(early.max_remembered), .window = early.window }, &random, Io.Clock.real.now(io)) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidOptions => aegis.assert.never("`init` checked them, and 32 fresh bytes are not all zeros"),
    };
    held.value().* = guard;
    return guard;
}

/// Release what the connections shared; every one must have ended.
pub fn deinit(c: *Context, io: Io) void {
    c.windows.deinit(c.gpa);
    if (c.encoders) |*e| e.deinit(io);
    c.compressors.deinit(io);
    if (c.tickets) |*t| t.deinit();
    if (c.quic2_tickets) |*t| t.deinit();
    if (c.replays.teardown().*) |guard| {
        guard.deinit();
        c.gpa.destroy(guard);
    }
    c.buffers.deinit(io);
    c.* = undefined;
}

/// Whether the server is stopping.
pub fn isStopping(c: *const Context) bool {
    return c.stopping.load(.acquire) == .set;
}

/// Count a connection open, from its accept.
pub fn opened(c: *Context, io: Io) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    held.value().open += 1;
}

/// Count a connection ended, and wake a wait for room.
pub fn ended(c: *Context, io: Io) void {
    {
        var held = c.live.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().open -= 1;
    }
    c.changed.broadcast(io);
}

/// The connections open now.
pub fn openNow(c: *Context, io: Io) u32 {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().open;
}

/// Wait while `max` connections are open.
pub fn waitForRoom(c: *Context, io: Io, max: u32) Io.Cancelable!void {
    var held = try c.live.acquire(io);
    defer held.deinit(io);
    while (held.value().open >= max) held.wait(&c.changed, io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        // No deadline, and no limit on the waiters.
        error.Timeout, error.WaiterLimit => unreachable,
    };
}

/// Wait up to `time`, or until a connection ends.
pub fn waitForEnd(c: *Context, io: Io, time: Io.Duration) Io.Cancelable!void {
    var held = try c.live.acquire(io);
    defer held.deinit(io);
    held.wait(&c.changed, io, .{ .duration = .{ .raw = time, .clock = .awake } }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => {},
        error.WaiterLimit => unreachable, // unreachable: no limit on the waiters
    };
}

/// Put `entry` on the live list.
pub fn enter(c: *Context, io: Io, entry: *Entry) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    const live = held.value();
    live.list.append(&entry.node);
    live.count += 1;
}

/// Take `entry` off the live list.
pub fn leave(c: *Context, io: Io, entry: *Entry) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    const live = held.value();
    if (live.next == &entry.node) live.next = entry.node.next;
    live.list.remove(&entry.node);
    live.count -= 1;
    if (live.count == 0 and c.isStopping()) c.changed.broadcast(io);
}

/// A handler begins to work on a connection that `lookAround` asks: it wakes up for
/// it. What `Entry.look` reads is written before, `.seq_cst` or under its lock.
pub fn works(c: *Context, io: Io) void {
    if (c.asleep.load(.seq_cst) == .clear) return;
    {
        var held = c.live.acquireUncancelable(io);
        defer held.deinit(io);
        c.asleep.store(.clear, .seq_cst);
    }
    c.woken.signal(io);
}

/// How long a handler works, and up to as long again, before its client is asked
/// after: most are done by then, and cost no call of the system's. A client that left
/// is not missed by anybody for so long.
const look_every = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();

/// How many times as long as it took to ask all clients passes before the next time, at
/// least: one part in so many of a processor at most.
const look_share = 20;

/// How many connections are asked before the others have the list again.
const look_batch = 64;

/// Ask all over again whether the clients that handlers work for are still there, until
/// canceled: on one task for the whole server, which sleeps while no handler works.
pub fn lookAround(c: *Context, io: Io) Io.Cancelable!void {
    var pause = look_every;
    while (true) {
        try io.sleep(pause, .awake);
        pause = look_every;
        // Before it asks: who begins to work after that sees it.
        c.asleep.store(.set, .seq_cst);
        const began = Io.Clock.awake.now(io);
        if (c.lookOnce(io)) {
            c.asleep.store(.clear, .seq_cst);
            const share = span.times(span.since(io, began), look_share);
            if (span.shorter(pause, share)) pause = share;
        } else try c.awaitWork(io);
    }
}

/// Ask every connection once: whether any handler is at work.
fn lookOnce(c: *Context, io: Io) bool {
    var at_work = false;
    var is_first = true;
    while (true) {
        var held = c.live.acquireUncancelable(io);
        defer held.deinit(io);
        const live = held.value();
        if (is_first) live.next = live.list.first;
        is_first = false;
        for (0..look_batch) |_| {
            const node = live.next orelse return at_work;
            live.next = node.next;
            const entry: *Entry = @alignCast(@fieldParentPtr("node", node)); // safe: the list holds Entries' nodes alone
            if (entry.look) |look| {
                if (look(entry, io)) at_work = true;
            }
        }
    }
}

/// Wait until a handler begins to work.
fn awaitWork(c: *Context, io: Io) Io.Cancelable!void {
    var held = try c.live.acquire(io);
    defer held.deinit(io);
    while (c.asleep.load(.seq_cst) == .set) held.wait(&c.woken, io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and one task waits"),
    };
}

/// Wait for a look that is going on, which the caller's connection is no longer part of.
pub fn awaitLook(c: *Context, io: Io) void {
    var held = c.live.acquireUncancelable(io);
    held.deinit(io);
}

/// `entry`'s socket is closing: nothing ends it from here on.
pub fn closing(c: *Context, io: Io, entry: *Entry) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    entry.closed = true;
}

/// Mark `entry` waiting for a request, or not: an idle connection is the
/// one `stop` ends at once. False when the server is stopping, and the
/// connection should not wait.
pub fn setIdle(c: *Context, io: Io, entry: *Entry, idle: bool) bool {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    entry.idle = idle;
    return !c.isStopping();
}

/// Stop: end the connections waiting for a request at once, let the rest
/// finish for up to `Timeouts.shutdown`, then end their sockets under them.
pub fn stop(c: *Context, io: Io) void {
    c.stopping.store(.set, .release);
    c.abort(io, .idle);
    c.drain(io, .{ .deadline = .{ .raw = span.after(Io.Clock.awake.now(io), c.options.timeouts.shutdown), .clock = .awake } });
    c.abort(io, .all);
}

/// Wait for the live list to empty, until `grace` ends. A cancel of the
/// caller ends it too: what is left ends now.
fn drain(c: *Context, io: Io, grace: Io.Timeout) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    while (held.value().count != 0) held.wait(&c.changed, io, grace) catch |err| switch (err) {
        // The grace ended: what is left ends now.
        error.Timeout, error.WaiterLimit => return,
        // So does a cancel of the caller, which stays asked for at its next
        // cancelation point.
        error.Canceled => return io.recancel(),
    };
}

/// End the sockets of the idle connections, or of all of them, and tell those
/// that have none.
fn abort(c: *Context, io: Io, which: enum { idle, all }) void {
    var held = c.live.acquireUncancelable(io);
    defer held.deinit(io);
    const live = held.value();
    var it = live.list.first;
    while (it) |node| : (it = node.next) {
        const entry: *Entry = @fieldParentPtr("node", node);
        if (entry.closed) continue;
        switch (entry.ends) {
            .told => |tell| tell(entry, io, if (which == .all) .cut else .leave),
            .endpoint => |endpoint| if (which == .all or entry.idle) switch (endpoint) {
                .socket, .unix => |stream| reactor.net.abort(io, stream.get().socket.handle),
                .pipe => |file| reactor.net.pipe.disconnect(io, file.get()),
            },
        }
    }
}
