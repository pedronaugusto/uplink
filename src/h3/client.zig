//! A client's HTTP/3: the connections it opens over QUIC, and the requests on
//! them, behind the same calls as HTTP/2's (`Multiplexed`, `Stream`), so what
//! sends a request knows no difference.
//!
//! The addresses of a name are tried as a dial over TCP tries them, in its order
//! and each `attempt_delay` after the one before. The handshake is QUIC's and
//! TLS's in one, so the client's `connect` timeout bounds the attempts together,
//! and `handshake` each.

const std = @import("std");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const aegis = @import("aegis");
const cloak = @import("cloak");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const Exchange = @import("Exchange.zig");
const Session = @import("Session.zig");
const Sockets = @import("Sockets.zig");
const shake = @import("shake.zig");
const tuning = @import("tuning.zig");
const span = core.span;
const sync = core.sync;
const tls = core.tls;
const dial = core.net.dial;
const Timed = core.net.Timed;
const transport = core.transport;
const Context = transport.Context;
const Diagnostics = transport.Diagnostics;
const Engine = transport.Engine;
const Multiplexed = transport.Multiplexed;
const Base = transport.Stream;
const Error = Base.Error;
const OpenError = Engine.Error;
const hpack = wire.hpack;
const ErrorCode = wire.h3.ErrorCode;

/// `Client.Options.http3` names it.
pub const engine: Engine = .{ .connectFn = connect, .endFn = end };

fn end(kept: *Engine.Kept, _: *Context, io: Io) void {
    Sockets.end(kept, io);
}

/// One connection.
const Conn = struct {
    /// What the pool and an exchange know of it.
    base: Multiplexed,
    ctx: *Context,
    kept: *Engine.Kept,
    socket: *Sockets.Socket,
    route: Context.Route,
    /// What the handshake refers to, for as long as the connection is there.
    shaking: shake.Client,
    /// Why the handshake failed, which is written until the connection is let go of.
    failure: jumpgate.endpoint.Failure,
    session: Session,
    /// When the server's settings are waited for no longer.
    settled_by: Io.Timestamp,
    /// The requests it carries at once: as many as the client's options say,
    /// and no more than the server allowed at first.
    most: usize,

    const calls: Multiplexed.VTable = .{
        .canOpen = canOpen,
        .usable = usable,
        .alive = alive,
        .open = open,
        .takesConnect = takesConnect,
        .close = close,
    };

    fn of(m: *Multiplexed) *Conn {
        return @alignCast(@fieldParentPtr("base", m)); // safe: these calls are installed only on a Conn's base
    }

    /// Why the connection is over, as a request on `stream` is told.
    fn ended(conn: *Conn, io: Io, stream: u62) Error {
        return if (conn.session.unprocessed(io, stream)) error.Refused else conn.over(io);
    }

    /// `ended`, for a request that has no stream yet: with none of it sent it may
    /// go on another connection, unless TLS would end that as it did this.
    fn endedBefore(conn: *Conn, io: Io) Error {
        const err = conn.over(io);
        return if (err == error.ConnectionFailed) error.Refused else err;
    }

    fn over(conn: *Conn, io: Io) Error {
        const ending = conn.session.quic.ending(io) orelse return error.ConnectionFailed;
        // In TLS 1.3 a server says what it thinks of a client's certificate
        // after the client's handshake is done.
        const alert = received(ending) orelse return error.ConnectionFailed;
        return if (conn.session.quic.certificateRequested(io) and tls.refusesCertificate(alert)) error.ClientCertificateRejected else error.TlsFailed;
    }

    /// Take the handshake's end down and send the settings; the end is waited for
    /// until `by`, where requests go ahead of it.
    fn begin(conn: *Conn, io: Io, by: ?Io.Timestamp) (error{ ConnectionFailed, EarlyFailed } || std.mem.Allocator.Error || Io.Cancelable)!void {
        const quic = conn.session.quic;
        if (by) |end_at| {
            // A server that speaks HTTP/3 takes three streams beside the requests,
            // which may be opened from the handshake's end on.
            _ = quic.wait(io, &.{.{ .more_streams = .unidirectional }}, core.serving.Stream.awake(end_at)) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.ConnectionClosed, error.Timeout => error.EarlyFailed,
            };
            if (quic.early(io) == .going) return error.EarlyFailed;
        }
        conn.settled_by = span.after(Io.Clock.awake.now(io), longest_unsettled);
        conn.most = @intCast(std.math.clamp(quic.openable(io, .bidirectional), 1, conn.ctx.http2.streams)); // safe: no more than the option, 250 at most
        conn.base.tls = .agreed(quic.info(io));
        conn.session.begin(io) catch |err| return switch (err) {
            error.ConnectionClosed => error.ConnectionFailed,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    fn free(m: *Multiplexed, io: Io) void {
        const conn = of(m);
        const gpa = conn.ctx.gpa;
        conn.session.deinit(io);
        conn.failure.deinit(gpa);
        conn.shaking.deinit();
        Sockets.release(conn.kept, io, conn.socket, .sound);
        gpa.destroy(conn);
    }
};

/// The TLS alert the peer ended a connection with.
fn received(ending: jumpgate.connection.Ending) ?cloak.tls.Alert {
    const cause = if (ending == .peer) ending.peer else return null;
    const said = if (cause == .transport) cause.transport.code else return null;
    return @fromBackingInt(said.alert() orelse return null);
}

// Connecting.

/// How long an attempt lasts that no timeout of the client's bounds: at an
/// address that others wait for, without a task for them, and at any other.
const unbounded_attempt = aegis.units.Duration(.second, u32).literal("3s").toIoDuration();
const unbounded_last = aegis.units.Duration(.second, u32).literal("30s").toIoDuration();

/// How long after the handshake a server's settings are waited for.
const longest_unsettled = aegis.units.Duration(.second, u32).literal("5s").toIoDuration();

/// How long a server may take nothing of what is on its way to it at a
/// connection's end, where the client has no activity timeout.
const unbounded_silence = aegis.units.Duration(.second, u32).literal("30s").toIoDuration();
/// How long a connection's end lasts in all, however much the server takes.
const longest_end = aegis.units.Duration(.second, u32).literal("2m").toIoDuration();

fn connect(kept: *Engine.Kept, ctx: *Context, io: Io, route: *const Context.Route, options: Engine.Options) OpenError!*Multiplexed {
    const diagnostics = options.diagnostics;
    if (diagnostics) |d| d.stage = .connect;
    const started = Io.Clock.awake.now(io);
    // The connect timeout, or the exchange's own time, whichever ends first.
    const connect_by: ?Io.Timestamp = if (ctx.timeouts.connect) |limit| span.after(started, limit) else null;
    const by = span.nearer(connect_by, options.deadline);
    const kind: Diagnostics.Timeout = if (connect_by != null and (options.deadline == null or span.before(connect_by.?, options.deadline.?))) .connect else .deadline;
    var ordered: [dial.max_addresses]IpAddress = undefined;
    const found = dial.candidates(io, options.to orelse .{ .host = route.host(), .port = route.port }, .{
        .local_address = ctx.dial.local_address,
        .resolver = ctx.resolve(),
    }, core.serving.Stream.awake(by), &ordered) catch |err| {
        if (err == error.TimedOut) if (diagnostics) |d| {
            d.timeout = kind;
        };
        return err;
    };
    // They are `ordered`'s first.
    var count: usize = 0;
    for (found.addresses) |address| if (!options.passes_over.contains(address)) {
        ordered[count] = address;
        count += 1;
    };
    if (count == 0) return error.ConnectionFailed;
    var race: Race = .{
        .kept = kept,
        .ctx = ctx,
        .io = io,
        .route = route,
        .ech = if (options.ech) |configs| .{ .configs = configs } else .unpublished,
        .early = options.early,
        .addresses = ordered[0..count],
        .by = by,
        .kind = if (by == null) .connect else kind,
        .diagnostics = diagnostics,
    };
    const conn, const tried = try race.run();
    if (diagnostics) |d| d.peer = tried.address.*;
    sync.bump(&ctx.counters.opened);
    if (ctx.observer) |o| {
        const agreed = conn.base.tls.?; // QUIC goes by TLS alone
        o.emit(.{ .connected = .{ .host = route.host(), .port = route.port, .peer = tried.address.*, .lookup = found.lookup, .took = span.since(io, started) } });
        o.emit(.{ .tls = .{ .host = route.host(), .proxy = false, .took = span.since(io, tried.began), .resumed = agreed.resumed, .ech = agreed.ech } });
    }
    return &conn.base;
}

/// One address, and what came of it.
const Try = struct {
    address: *const IpAddress,
    began: Io.Timestamp,
    limit: Io.Duration,
    /// What it is that ends it at its limit.
    kind: Diagnostics.Timeout,
    said: Said = .{},
    /// Who has requests on its connection that went ahead of the handshake.
    ahead: ?*Engine.Early = null,
};

/// Why TLS refused a server, or was refused, for `Diagnostics`.
const Said = struct {
    err: ?anyerror = null,
    alert: ?cloak.tls.Alert = null,
    verification: ?anyerror = null,
};

/// The addresses of one `connect`, tried as a dial over TCP tries them
/// (`net/dial.zig`): each `attempt_delay` after the one before, or at once when
/// one fails. The first that shakes hands wins, and the others are let go.
const Race = struct {
    kept: *Engine.Kept,
    ctx: *Context,
    io: Io,
    route: *const Context.Route,
    ech: shake.Ech,
    /// Who has requests that may go ahead of the first address's handshake: of that
    /// one alone, so that a server has them once before it is proven.
    early: ?*Engine.Early,
    addresses: []const IpAddress,
    /// When all are over, and what that is.
    by: ?Io.Timestamp,
    kind: Diagnostics.Timeout,
    diagnostics: ?*Diagnostics,
    tries: [dial.max_addresses]Try = undefined,
    started: usize = 0,
    running: usize = 0,
    /// False once a task could not be had: the rest go in turn.
    spare: bool = true,
    failure: ?OpenError = null,

    const Event = union(enum) {
        tried: Tried,
        /// The delay armed when this many had started.
        waited: Io.Cancelable!usize,
    };
    const Tried = struct { at: usize, conn: OpenError!*Conn };
    const Events = Io.Select(Event);
    const Won = struct { *Conn, *const Try };

    fn run(r: *Race) OpenError!Won {
        // One address needs no task.
        if (r.addresses.len != 1) if (try r.atOnce()) |won| return won;
        while (r.started != r.addresses.len) {
            const at = r.started;
            r.begin(at, r.addresses.len - at - 1);
            r.started += 1;
            if (r.attemptAt(at).conn) |conn| return .{ conn, &r.tries[at] } else |err| try r.failed(at, err);
        }
        return r.failure orelse aegis.assert.never("a name that was found has an address");
    }

    /// Those there is a task for, one beside the other; null where none of them
    /// is a connection.
    fn atOnce(r: *Race) OpenError!?Won {
        // Every try arms at most one delay.
        var buffer: [2 * dial.max_addresses]Event = undefined;
        var events: Events = .init(r.io, &buffer);
        defer while (events.cancel()) |late| switch (late) {
            .tried => |tried| if (tried.conn catch null) |conn| r.letGo(&r.tries[tried.at], conn),
            .waited => {},
        };
        r.startNext(&events);
        while (r.running != 0) switch (try events.await()) {
            .tried => |tried| {
                r.running -= 1;
                if (tried.conn) |conn| return .{ conn, &r.tries[tried.at] } else |err| try r.failed(tried.at, err);
                r.startNext(&events);
            },
            // One that a failure outran is stale: the start that followed the
            // failure armed its own.
            .waited => |armed| if (try armed == r.started) r.startNext(&events),
        };
        return null;
    }

    fn startNext(r: *Race, events: *Events) void {
        if (!r.spare or r.started == r.addresses.len) return;
        r.begin(r.started, 0);
        events.concurrent(.tried, attemptAt, .{ r, r.started }) catch {
            r.spare = false;
            return;
        };
        r.started += 1;
        r.running += 1;
        if (r.started == r.addresses.len) return;
        events.concurrent(.waited, delayed, .{ r.io, aegis.units.clampSpan(r.ctx.dial.attempt_delay), r.started }) catch {
            r.spare = false;
        };
    }

    fn delayed(io: Io, delay: Io.Duration, armed_at: usize) Io.Cancelable!usize {
        try io.sleep(delay, .awake);
        return armed_at;
    }

    /// The try at `at`, which has all the time there is, or a part of it where
    /// `after` others wait for its end.
    fn begin(r: *Race, at: usize, after: usize) void {
        const now = Io.Clock.awake.now(r.io);
        const share = if (r.by) |t| share: {
            const left = now.durationTo(t);
            break :share if (after == 0) left else shorter(unbounded_attempt, portion(left, after + 1));
        } else if (after == 0) unbounded_last else unbounded_attempt;
        const handshake = r.ctx.timeouts.handshake;
        const is_shorter = handshake != null and span.shorter(handshake.?, share);
        r.tries[at] = .{
            .address = &r.addresses[at],
            .began = now,
            .limit = if (is_shorter) handshake.? else share,
            .kind = if (is_shorter) .handshake else if (after == 0) r.kind else .connect,
        };
    }

    fn attemptAt(r: *Race, at: usize) Tried {
        const t = &r.tries[at];
        var hiding: Hiding = .{ .ech = r.ech };
        defer hiding.deinit(r.ctx.gpa);
        return .{ .at = at, .conn = attemptAgain(r, t, &hiding, if (at == 0) r.early else null) };
    }

    /// Another is taken instead of `conn`, or it came to nothing: the last who has
    /// a use for it closes it, and only a request that went ahead has one.
    fn letGo(r: *Race, t: *Try, conn: *Conn) void {
        if (t.ahead) |requests| {
            t.ahead = null;
            requests.takenBack(r.io, &conn.base);
            conn.session.close(r.io, .no_error);
        }
        if (conn.base.users.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(1))) conn.base.free(r.io, Conn.free);
    }

    /// The try at `at` came to nothing: an error where the other addresses would
    /// not do either.
    fn failed(r: *Race, at: usize, err: OpenError) OpenError!void {
        // What came of an address says more than this machine's socket.
        if (err == error.SocketFailed and r.failure != null) return;
        r.failure = err;
        const t = &r.tries[at];
        if (r.diagnostics) |d| {
            d.peer = t.address.*;
            d.timeout = if (err == error.TimedOut) t.kind else null;
            if (t.said.err) |said| {
                d.stage = .tls;
                d.tls_error = said;
                d.tls_alert = t.said.alert;
                d.tls_verification = t.said.verification;
            }
        }
        return switch (err) {
            // The next may be another server's, or another way there.
            error.TimedOut, error.ConnectionFailed, error.AccessDenied, error.SocketFailed => {},
            else => err,
        };
    }
};

fn shorter(a: Io.Duration, b: Io.Duration) Io.Duration {
    return if (span.shorter(a, b)) a else b;
}

/// One of `among` parts of `whole`.
fn portion(whole: Io.Duration, among: usize) Io.Duration {
    const counted: aegis.units.Duration(.nanosecond, u64) = .fromIoDurationClamped(whole, .exact);
    const part = counted.divTrunc(among) catch aegis.assert.never("there is an address to share the time");
    return part.toIoDuration();
}

/// How the attempts at one address hide the server's name.
const Hiding = struct {
    ech: shake.Ech,
    /// What a server gave to try again with.
    given: ?[]u8 = null,

    fn deinit(h: *Hiding, gpa: std.mem.Allocator) void {
        if (h.given) |configs| gpa.free(configs);
        h.* = undefined;
    }

    /// Whether the server that refused is to be asked once more, with what it
    /// gave: its own configs, or none where it uses ECH no more. It proved that
    /// it speaks for the config it was asked with (RFC 9849 §6.1.6).
    fn takes(h: *Hiding, failure: *jumpgate.endpoint.Failure) bool {
        if (h.ech != .configs or h.given != null) return false;
        const configs = failure.ech_retry orelse return false;
        failure.ech_retry = null;
        h.given = configs;
        h.ech = if (configs.len == 0) .off else .{ .configs = configs };
        return true;
    }
};

/// `attempt`, made once more where the server does not take the client's ECH, and
/// where one with requests ahead of its handshake came to nothing: those may be on
/// it still, and only a connection that is let go of says why.
fn attemptAgain(r: *Race, t: *Try, hiding: *Hiding, early: ?*Engine.Early) OpenError!*Conn {
    const by = span.after(t.began, t.limit);
    var requests = early;
    while (true) {
        const left = Io.Clock.awake.now(r.io).durationTo(by);
        if (span.spent(left)) return error.TimedOut;
        return attempt(r, t, left, hiding, requests) catch |err| switch (err) {
            // Once each: `Hiding.takes` says so of one refusal alone, and requests
            // go ahead of the first handshake alone.
            error.EchRejected, error.EarlyFailed => {
                requests = null;
                continue;
            },
            else => |e| e,
        };
    }
}

/// A connection to one address: its handshake done, and its settings sent. Where
/// the server was here before, requests of `early` go ahead of that.
fn attempt(r: *Race, t: *Try, limit: Io.Duration, hiding: *Hiding, early: ?*Engine.Early) (OpenError || error{ EchRejected, EarlyFailed })!*Conn {
    const by = span.after(Io.Clock.awake.now(r.io), limit);
    const conn = try shakeHands(r, t, limit, hiding, early != null);
    if (conn.session.quic.early(r.io) == .going) if (early) |requests| {
        t.ahead = requests;
        requests.given(r.io, &conn.base);
    };
    conn.begin(r.io, if (t.ahead == null) null else by) catch |err| {
        r.letGo(t, conn);
        return err;
    };
    return conn;
}

/// A connection to one address, its handshake done, or under way still with leave
/// for requests to go ahead of it, where it `may_be_early`.
fn shakeHands(r: *Race, t: *Try, limit: Io.Duration, hiding: *Hiding, may_be_early: bool) (OpenError || error{EchRejected})!*Conn {
    const kept = r.kept;
    const ctx = r.ctx;
    const io = r.io;
    const address = t.address;
    const socket = try Sockets.acquire(kept, ctx, io, address);
    var is_broken = false;
    errdefer Sockets.release(kept, io, socket, if (is_broken) .broken else .sound);
    const conn = try ctx.gpa.create(Conn);
    errdefer ctx.gpa.destroy(conn);
    conn.failure = .{};
    errdefer conn.failure.deinit(ctx.gpa);
    errdefer conn.shaking.deinit();
    const offered = try conn.shaking.options(ctx, io, r.route.host(), hiding.ech);
    const resumes = offered.resumption != null;
    const quic = socket.endpoint.connect(io, address, .{
        .tls = offered,
        .tuning = tuning.client(&ctx.http2, ctx.http3_datagrams),
        .handshake = .{
            .timeout = tuning.spanOf(limit),
            .answerer = conn.shaking.answerer.calls(),
            .failure = &conn.failure,
        },
        .early = may_be_early and resumes,
        // A client that is to be known by no session is known by no token either.
        .tokens = if (resumes) try Sockets.tokens(kept, io) else null,
    }) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        error.HandshakeTimedOut => error.TimedOut,
        error.HandshakeFailed => if (hiding.takes(&conn.failure)) error.EchRejected else refused(&conn.shaking.answerer, &conn.failure, &t.said),
        error.EndpointClosed, error.SocketFailed => {
            is_broken = true;
            return error.SocketFailed;
        },
        error.InvalidAddress, error.HandshakeDisplaced, error.NetworkUnreachable => error.ConnectionFailed,
        // The options are none a handshake can be made with, or there is no
        // randomness for one.
        else => |e| {
            t.said.err = e;
            return error.TlsFailed;
        },
    };
    conn.session = Session.init(ctx.gpa, &ctx.buffers, .client, quic, ctx.limits, ctx.http3_datagrams, tuning.silence(ctx.http2.ping)) catch |err| {
        quic.deinitWith(io, @backingInt(ErrorCode.internal_error), "");
        return err;
    };
    conn.ctx = ctx;
    conn.kept = kept;
    conn.socket = socket;
    conn.route = r.route.*;
    conn.settled_by = .zero;
    conn.most = 1;
    conn.base = .{
        .vtable = &Conn.calls,
        .version = .h3,
        .route = &conn.route,
        .opened = transport.awake.now(io),
        .peer = address.*,
        .tls = null,
        .users = .init(.fromRaw(1)),
    };
    return conn;
}

/// Why no connection came of a handshake, told as TLS over TCP tells it: the
/// same server refuses at its other addresses what TLS refused here.
fn refused(answerer: *const shake.Answerer, failure: *const jumpgate.endpoint.Failure, said: *Said) OpenError {
    if (answerer.is_short) return error.OutOfMemory;
    const came: ?cloak.tls.Alert = if (failure.ending) |ending| received(ending) else null;
    const alert: ?cloak.tls.Alert = came orelse if (failure.alert) |sent| @as(cloak.tls.Alert, @fromBackingInt(sent)) else null;
    if (alert == null and answerer.refusal == null) return error.ConnectionFailed;
    said.* = .{
        .err = if (answerer.refusal != null) error.VerificationRejected else if (came != null) error.PeerAlert else error.HandshakeFailed,
        .alert = alert,
        .verification = answerer.refusal,
    };
    if (came) |theirs| if (failure.is_certificate_requested and tls.refusesCertificate(theirs)) return error.ClientCertificateRejected;
    return error.TlsFailed;
}

// The connection's calls.

/// What was sent goes on its way first: a request answered before all of it
/// arrived, or the last bytes of a tunnel. TCP does that by itself once a
/// program has closed; here a task of the client's own sees to it, so that the
/// one that closes, which may be another request's, waits for nothing.
fn close(m: *Multiplexed, io: Io) void {
    const conn = Conn.of(m);
    if (conn.session.quic.isSettled(io) or conn.session.quic.ending(io) != null) return m.free(io, Conn.free);
    if (!Sockets.beside(conn.kept, io, finishAndFree, .{ conn, io })) finishAndFree(conn, io);
}

fn finishAndFree(conn: *Conn, io: Io) void {
    deliver(conn, io) catch |err| switch (err) {
        // The connection goes at once then.
        error.Canceled => io.recancel(),
    };
    conn.base.free(io, Conn.free);
}

/// Wait until the server has what was sent, for as long as it takes some of it,
/// and no longer than `longest_end`: one that takes nothing for the activity
/// timeout is gone.
fn deliver(conn: *Conn, io: Io) Io.Cancelable!void {
    const quic = conn.session.quic;
    const silence = conn.ctx.timeouts.activity orelse unbounded_silence;
    const until = span.after(Io.Clock.awake.now(io), longest_end);
    var lacked = conn.session.lacks(io);
    while (lacked != 0) {
        const left = Io.Clock.awake.now(io).durationTo(until);
        if (span.spent(left)) return;
        _ = quic.wait(io, &.{.settled}, span.within(shorter(silence, left))) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.ConnectionClosed => return,
            error.Timeout => {
                const lacks = conn.session.lacks(io);
                if (lacks >= lacked) return;
                lacked = lacks;
                continue;
            },
        };
        break;
    }
    // Of a stream the end alone may be on its way.
    const left = Io.Clock.awake.now(io).durationTo(until);
    return quic.finish(io, @backingInt(ErrorCode.no_error), "", tuning.spanOf(shorter(silence, left)));
}

fn canOpen(m: *Multiplexed, io: Io) bool {
    const conn = Conn.of(m);
    return @as(usize, m.users.load(.acquire).raw()) < conn.most and conn.session.opens(io);
}

fn usable(m: *Multiplexed, io: Io) bool {
    return Conn.of(m).session.opens(io);
}

/// QUIC asks after a server that says nothing, and `opens` knows since when: there
/// is nothing to wait for here.
fn alive(m: *Multiplexed, io: Io, _: ?Io.Timestamp) Io.Cancelable!bool {
    const conn = Conn.of(m);
    try io.checkCancel();
    conn.session.tend(io);
    return @as(usize, m.users.load(.acquire).raw()) <= conn.most and conn.session.opens(io);
}

/// The server's settings come with its first bytes after the handshake, and are
/// waited for. One that has not sent them by `settled_by` takes none, as far as
/// is known.
fn takesConnect(m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Error!bool {
    const conn = Conn.of(m);
    // They may be here with nobody having looked.
    conn.session.tend(io);
    const is_deadline_first = deadline != null and span.before(deadline.?, conn.settled_by);
    var bound: Exchange.Bound = .{ .patience = .{ .until = if (is_deadline_first) deadline else conn.settled_by } };
    var news = conn.session.heardNow();
    while (true) {
        if (conn.session.takesConnect(io)) |takes| return takes;
        waitFor(conn, io, &.{}, &news, &bound) catch |err| return if (err == error.TimedOut and !is_deadline_first) false else err;
    }
}

fn open(m: *Multiplexed, io: Io, fields: []const hpack.Field, opens: Base.Opens) (Error || error{HeadTooLarge})!*Base {
    const conn = Conn.of(m);
    const ctx = conn.ctx;
    try io.checkCancel();
    const patience: span.Patience = .{ .until = opens.deadline, .silence = ctx.timeouts.activity };
    if (Exchange.isLate(patience, io)) return error.TimedOut;
    var bound: Exchange.Bound = .{ .patience = patience };
    const quic = if (opens.early != null) try openAhead(conn, io) else try openStream(conn, io, &bound);
    const st = ctx.gpa.create(Stream) catch |err| {
        quic.deinitWith(io, @backingInt(ErrorCode.request_cancelled));
        return err;
    };
    st.* = .{
        .base = .init(&Stream.calls, &.{ .stream = Stream.streamRead }, opens),
        .conn = conn,
        .ex = .init(&conn.session, quic, .{ .response = .{ .head = opens.head } }, ctx.limits),
        .asked = jumpgate.Endpoint.now(io),
    };
    errdefer finish(&st.base, io);
    if (!conn.session.takes(io, quic.id.int())) return error.Refused;
    try st.ex.heedProtocol(io, for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":protocol")) break f.value;
    } else null);
    const framed = st.ex.frameHead(io, fields) catch |err| return switch (err) {
        error.ConnectionClosed => conn.ended(io, quic.id.int()),
        else => |e| e,
    };
    defer ctx.buffers.release(io, framed.buffer);
    var front: [wire.h3.Head.max_len]u8 = undefined;
    const body = opens.early orelse "";
    var out: Exchange.Outgoing = .{ .parts = .{ framed.bytes, Exchange.dataHead(&front, body), body }, .end = if (opens.end_stream) .due else .none };
    // One that is answered before its head went has its answer to give.
    if (opens.early != null) try st.sendAhead(io, &out) else _ = try st.send(io, &out, &bound, .body);
    return &st.base;
}

/// A stream that goes ahead of the handshake, where the server allowed one more
/// the last time.
fn openAhead(conn: *Conn, io: Io) Error!jumpgate.Stream {
    const opened = conn.session.quic.tryOpen(io, .{ .early = true }) catch |err| return switch (err) {
        error.ConnectionClosed => error.ConnectionFailed,
        error.OutOfMemory => error.OutOfMemory,
    };
    return opened orelse error.Refused;
}

/// A stream of the connection's, waited for where the server allows no more
/// now.
fn openStream(conn: *Conn, io: Io, bound: *Exchange.Bound) Error!jumpgate.Stream {
    const quic = conn.session.quic;
    var news = conn.session.heardNow();
    while (true) {
        if (quic.tryOpen(io, .{})) |opened| {
            if (opened) |stream| {
                bound.moved();
                return stream;
            }
        } else |err| return switch (err) {
            error.ConnectionClosed => conn.endedBefore(io),
            error.OutOfMemory => error.OutOfMemory,
        };
        try waitFor(conn, io, &.{.{ .more_streams = .bidirectional }}, &news, bound);
    }
}

/// Wait for `own`, or for what the server says beside the requests, before there
/// is a stream for one: with none of it sent, it may go on another connection.
fn waitFor(conn: *Conn, io: Io, own: []const jumpgate.Connection.Wanted, news: *u32, bound: *Exchange.Bound) Error!void {
    if (!conn.session.opens(io)) return error.Refused;
    conn.session.wait(io, own, news, .{ .tends = true, .asks = true }, bound.at(io)) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.Timeout => error.TimedOut,
        error.ConnectionClosed => conn.endedBefore(io),
    };
}

/// One request's stream: what every version knows of one, and what HTTP/3
/// does.
const Stream = struct {
    base: Base,
    conn: *Conn,
    ex: Exchange,
    /// When its first byte was to go.
    asked: jumpgate.connection.Instant,
    /// Why the response will not come to its end, once that is known.
    failure: ?Error = null,
    /// What the server is told where the stream ends before its time.
    code: ErrorCode = .request_cancelled,

    const calls: Base.VTable = .{
        .write = write,
        .sendTrailers = sendTrailers,
        .awaitHead = awaitHead,
        .awaitInterim = awaitInterim,
        .takeInterim = takeInterim,
        .heard = heard,
        .unheard = unheard,
        .arrived = arrived,
        .waits = waits,
        .awaitReadable = awaitReadable,
        .goBothWays = goBothWays,
        .leave = leave,
        .giveUp = giveUp,
        .endAndFinish = endAndFinish,
        .finish = finish,
        .datagrams = datagrams,
    };

    fn of(base: *Base) *Stream {
        return @alignCast(@fieldParentPtr("base", base)); // safe: these calls are installed only on a Stream's base
    }

    fn id(st: *const Stream) u62 {
        return st.ex.quic.id.int();
    }

    /// What is next of the response, once every head that is here was taken.
    const Next = enum { nothing, body, end };

    fn step(st: *Stream, io: Io) Error!Next {
        if (st.failure) |err| return err;
        const next = st.stepOn(io) catch |err| {
            st.failure = err;
            return err;
        };
        // The task that writes beside this one hears of it so.
        if (st.base.duplex.on and st.base.answered()) st.leaveBody(io);
        return next;
    }

    /// The rest of the request's body goes nowhere: the task that writes it finds its
    /// side given up, and what waits of it is dropped.
    fn leaveBody(st: *Stream, io: Io) void {
        if (st.base.duplex.leave()) st.ex.reset(io, .request_cancelled);
    }

    /// Whether the task that calls writes a body beside another that reads: what came is
    /// that one's to look at, and tells this one by `leaveBody`.
    fn isBeside(st: *const Stream, carries: Base.Carries) bool {
        return carries == .body and st.base.duplex.on;
    }

    fn stepOn(st: *Stream, io: Io) Error!Next {
        while (!st.base.recv_end) {
            const found = st.ex.look(io) catch |err| return st.faulty(io, err);
            switch (found) {
                .nothing => return .nothing,
                .body => return .body,
                .end => st.base.recv_end = true,
                .reset => |code| {
                    st.base.falls_back = code == @backingInt(ErrorCode.version_fallback);
                    return if (code == @backingInt(ErrorCode.request_rejected) or st.base.falls_back) error.Refused else error.ConnectionFailed;
                },
                .section_too_large => {
                    st.base.began = true;
                    return error.ConnectionFailed;
                },
                .section => |section| {
                    st.base.began = true;
                    const decoded = st.conn.session.decode(io, &st.ex.waiting, section) catch |err| return st.faulty(io, err);
                    switch (decoded) {
                        .blocked => return .nothing,
                        .too_large => return error.ConnectionFailed,
                        .fields => |lent| {
                            var fields = lent;
                            defer fields.deinit(io);
                            st.takeHead(io, fields.items) catch |err| {
                                st.ex.refuse();
                                st.code = if (err == error.ExcessiveLoad) .excessive_load else .message_error;
                                return if (err == error.OutOfMemory) error.OutOfMemory else error.ConnectionFailed;
                            };
                        },
                    }
                    st.ex.took();
                },
            }
        }
        return .end;
    }

    fn takeHead(st: *Stream, io: Io, fields: []const hpack.Field) error{ OutOfMemory, MessageError, ExcessiveLoad }!void {
        const in = &st.ex.in;
        switch (try st.base.takeHead(io, st.conn.ctx, fields, in.expects() == .trailers)) {
            .malformed => return error.MessageError,
            // Which of the 1xx it was makes no difference to what may follow.
            .interim => try in.answered(100, null),
            .final => try in.answered(st.base.status.?, st.base.content_length), // the head that came is the final one
            .trailers => try in.trailed(),
        }
    }

    /// What a fault in what came is to the request; one that is the
    /// connection's ends that too.
    fn faulty(st: *Stream, io: Io, err: Exchange.Error) Error {
        st.code = st.ex.blame(io, err);
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.ConnectionClosed => st.conn.ended(io, st.id()),
            error.EarlyRejected => error.Refused,
            else => error.ConnectionFailed,
        };
    }

    /// Wait for `on`, and find out whether the server said meanwhile that it
    /// does nothing with the request.
    fn wait(st: *Stream, io: Io, on: Exchange.On, bound: *Exchange.Bound) Error!void {
        st.ex.wait(io, on, true, bound) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.Timeout => error.TimedOut,
            error.ConnectionClosed => st.conn.ended(io, st.id()),
        };
        // Beside a task that reads, that one finds it out.
        if (st.base.duplex.on and on == .writable) return;
        if (!st.base.began and st.conn.session.unprocessed(io, st.id())) return error.Refused;
    }

    /// How long a wait of the reads lasts.
    fn readBound(st: *const Stream, deadline: ?Io.Timestamp) Exchange.Bound {
        return .{ .patience = .{ .until = deadline, .silence = if (st.base.unbound) null else st.conn.ctx.timeouts.activity } };
    }

    fn streamRead(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const base: *Base = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Stream's interface
        return Stream.of(base).take(w, limit) catch |err| switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.WriteFailed => error.WriteFailed,
            else => |e| {
                base.read_failure = e;
                return error.ReadFailed;
            },
        };
    }

    fn take(st: *Stream, w: *Io.Writer, limit: Io.Limit) (Error || error{ EndOfStream, WriteFailed })!usize {
        const io = st.base.read_io;
        try io.checkCancel();
        var bound = st.readBound(st.base.read_deadline);
        while (true) {
            // Trailers that are malformed end what they end with a failure.
            if (st.failure) |err| return err;
            if (st.base.recv_end) return error.EndOfStream;
            const given = st.ex.give(io, w, limit) catch |err| switch (err) {
                error.WriteFailed => |e| return e,
                else => |e| {
                    st.failure = st.faulty(io, e);
                    return st.failure.?;
                },
            };
            switch (given) {
                .bytes => |n| return n,
                .found => |found| if (found == .nothing or try st.step(io) == .nothing) try st.wait(io, .readable, &bound),
            }
        }
    }

    /// Send all of `out`, waiting for the server to take it. A body stops once
    /// the server answered and wants no more of it; nothing follows what is cut
    /// short.
    fn send(st: *Stream, io: Io, out: *Exchange.Outgoing, bound: *Exchange.Bound, carries: Base.Carries) Error!Base.Sent {
        errdefer st.ex.cut();
        const sent = try st.sendOn(io, out, bound, carries);
        if (sent == .answered) st.ex.cut();
        if (out.end == .gone) st.base.sent_end = true;
        return sent;
    }

    /// Send all of `out` ahead of the handshake, or refuse it where the server left too
    /// little room the last time. Another request may take some of the room meanwhile:
    /// what went of this one is reset then.
    fn sendAhead(st: *Stream, io: Io, out: *Exchange.Outgoing) Error!void {
        const room = st.ex.quic.credit(io) catch 0; // what it is that ended, `push` tells
        if (room < out.left()) return error.Refused;
        _ = st.ex.push(io, out) catch |err| return switch (err) {
            error.Stopped => error.Refused,
            error.ConnectionClosed => st.conn.ended(io, st.id()),
            error.OutOfMemory => error.OutOfMemory,
        };
        if (!out.isDone()) return error.Refused;
    }

    fn sendOn(st: *Stream, io: Io, out: *Exchange.Outgoing, bound: *Exchange.Bound, carries: Base.Carries) Error!Base.Sent {
        const is_beside = st.isBeside(carries);
        while (!out.isDone()) {
            if (is_beside and st.base.duplex.isLeft()) return .answered;
            const n = st.ex.push(io, out) catch |err| return switch (err) {
                // No answer is to come on a stream that carries bytes both ways,
                // and what does come is its reader's.
                error.Stopped => if (carries == .tunnel) error.ConnectionFailed else if (is_beside) .answered else st.stopped(io, bound),
                error.ConnectionClosed => st.conn.ended(io, st.id()),
                error.OutOfMemory => error.OutOfMemory,
            };
            if (out.isDone()) break;
            if (n != 0) {
                bound.moved();
                continue;
            }
            var on: Exchange.On = .writable;
            if (carries == .body and !is_beside) {
                if (try st.step(io) == .nothing) on = .either;
                if (st.base.answered()) return .answered;
            }
            try st.wait(io, on, bound);
        }
        return .whole;
    }

    /// The server asked this end to stop a body: its answer says why (§4.1).
    fn stopped(st: *Stream, io: Io, bound: *Exchange.Bound) Error!Base.Sent {
        while (true) {
            const next = try st.step(io);
            if (st.base.status != null) return .answered;
            if (next == .nothing) try st.wait(io, .readable, bound);
        }
    }

    /// End this end's side; one the server wants no more of is over already.
    fn endSide(st: *Stream, io: Io) Error!void {
        var nothing: Exchange.Outgoing = .{ .end = .due };
        _ = st.ex.push(io, &nothing) catch |err| switch (err) {
            error.Stopped => 0,
            error.ConnectionClosed => return st.conn.ended(io, st.id()),
            error.OutOfMemory => return error.OutOfMemory,
        };
        st.base.sent_end = true;
    }

    fn sendData(st: *Stream, io: Io, bytes: []const u8, end_stream: bool, bound: *Exchange.Bound, carries: Base.Carries) Error!Base.Sent {
        if (st.isBeside(carries)) {
            if (st.base.duplex.isLeft()) return .answered;
        } else if (carries == .body) {
            _ = try st.step(io);
            if (st.base.answered()) return .answered;
        }
        if (bytes.len == 0) {
            if (end_stream) try st.endSide(io);
            return .whole;
        }
        var front: [wire.h3.Head.max_len]u8 = undefined;
        var out: Exchange.Outgoing = .{ .parts = .{ Exchange.dataHead(&front, bytes), bytes, "" }, .end = if (end_stream) .due else .none };
        return st.send(io, &out, bound, carries);
    }
};

fn write(base: *Base, io: Io, bytes: []const u8, end_stream: bool, deadline: ?Io.Timestamp, carries: Base.Carries) Error!Base.Sent {
    const st = Stream.of(base);
    try io.checkCancel();
    var patience = base.writesBy(deadline);
    if (Exchange.isLate(patience, io)) return error.TimedOut;
    if (!base.unbound) patience.silence = st.conn.ctx.timeouts.activity;
    var bound: Exchange.Bound = .{ .patience = patience };
    return st.sendData(io, bytes, end_stream, &bound, carries) catch |err| {
        // The answer that came goes before what became of the rest; a time that
        // ran out, or a cancel, is the writer's own.
        if (carries == .tunnel or base.duplex.on or base.status == null) return err;
        return switch (err) {
            error.TimedOut, error.Canceled => err,
            else => .answered,
        };
    };
}

fn sendTrailers(base: *Base, io: Io, fields: []const hpack.Field) (Error || error{HeadTooLarge})!void {
    const st = Stream.of(base);
    try io.checkCancel();
    if (base.duplex.on) {
        if (base.duplex.isLeft()) return;
    } else {
        _ = try st.step(io);
        if (base.answered()) return;
    }
    if (Exchange.isLate(base.write_patience, io)) return error.TimedOut;
    const framed = st.ex.frameHead(io, fields) catch |err| return switch (err) {
        error.ConnectionClosed => st.conn.ended(io, st.id()),
        else => |e| e,
    };
    defer st.conn.ctx.buffers.release(io, framed.buffer);
    var bound: Exchange.Bound = .{ .patience = .{ .until = base.write_patience.until, .silence = st.conn.ctx.timeouts.activity } };
    var trailers: Exchange.Outgoing = .{ .parts = .{ framed.bytes, "", "" }, .end = .due };
    _ = try st.send(io, &trailers, &bound, .body);
}

fn awaitHead(base: *Base, io: Io, deadline: ?Io.Timestamp) Error!void {
    const st = Stream.of(base);
    try io.checkCancel();
    var bound = st.readBound(deadline);
    while (base.status == null and base.interims.items.len == 0) {
        // A head that is here goes before why the rest will not come.
        const next = st.step(io) catch |err| if (base.status != null or base.interims.items.len != 0) return else return err;
        if (next == .nothing and base.status == null and base.interims.items.len == 0) try st.wait(io, .readable, &bound);
    }
}

fn awaitInterim(base: *Base, io: Io, until: Io.Timestamp) Error!void {
    const st = Stream.of(base);
    try io.checkCancel();
    var bound: Exchange.Bound = .{ .patience = .{ .until = span.nearer(until, base.write_patience.until) } };
    while (base.status == null and !base.go_ahead) {
        if (try st.step(io) != .nothing or base.status != null or base.go_ahead) continue;
        st.wait(io, .readable, &bound) catch |err| return if (err == error.TimedOut) {} else err;
    }
}

fn takeInterim(base: *Base, _: Io) ?Base.Interim {
    return if (base.interims.items.len == 0) null else base.interims.orderedRemove(0);
}

fn heard(base: *Base, io: Io) bool {
    // What has come and was not looked at counts too.
    if (base.began) return true;
    return if (Stream.of(base).step(io)) |_| base.began else |_| base.began;
}

fn unheard(base: *Base, io: Io) bool {
    const st = Stream.of(base);
    if (base.began) return false;
    // What was heard at that very moment came before: an answer takes a while.
    if (st.conn.session.quic.heardAt(io).compare(st.asked) == .gt) return false;
    if (st.conn.session.fellSilent(io)) return true;
    // One that is there says at once that a packet came.
    const longest = st.conn.ctx.timeouts.activity orelse return false;
    return jumpgate.Endpoint.now(io).compare(st.asked.saturatingAdd(tuning.spanOf(longest))) != .lt;
}

fn arrived(base: *Base, io: Io) Io.Cancelable!bool {
    try io.checkCancel();
    if (base.interface.bufferedLen() != 0) return true;
    return if (Stream.of(base).step(io)) |next| next != .nothing else |_| true;
}

fn waits(base: *Base, io: Io) bool {
    if (base.interface.bufferedLen() != 0) return true;
    return if (Stream.of(base).step(io)) |next| next != .nothing else |_| false;
}

fn awaitReadable(base: *Base, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
    const st = Stream.of(base);
    var bound: Exchange.Bound = .{ .patience = .{ .until = span.ending(io, timeout) } };
    while (!try arrived(base, io)) st.wait(io, .readable, &bound) catch |err| return switch (err) {
        error.TimedOut => .timed_out,
        error.Canceled => error.Canceled,
        // The next read says what it is.
        else => .ready,
    };
    return .ready;
}

fn goBothWays(base: *Base) void {
    const st = Stream.of(base);
    base.duplex = .{ .on = true };
    st.ex.duplex = &base.duplex;
}

/// What is written waits in QUIC's hands, not on a socket: no write is cut short.
fn leave(base: *Base, io: Io) void {
    Stream.of(base).leaveBody(io);
}

fn giveUp(base: *Base, io: Io) void {
    const st = Stream.of(base);
    _ = base.duplex.leave();
    st.ex.abandon(io, .request_cancelled);
    st.ex.stop(io, .request_cancelled);
    // The task that reads may wait for what `stop` drops.
    st.conn.session.raise(io);
}

fn datagrams(base: *Base, io: Io) error{OutOfMemory}!?*transport.Datagrams {
    return Stream.of(base).ex.listen(io, true);
}

fn endAndFinish(base: *Base, io: Io) void {
    const st = Stream.of(base);
    // One that does not end is given up, which `finish` tells the server.
    if (!base.sent_end) st.endSide(io) catch st.ex.cut();
    letGo(st, io);
}

fn finish(base: *Base, io: Io) void {
    const st = Stream.of(base);
    // Nobody waits for a request that has no answer: what is on its way of it
    // goes. One that was answered arrives, as over TCP, though its answer is
    // not read.
    if (base.status == null) st.ex.abandon(io, st.code);
    letGo(st, io);
}

fn letGo(st: *Stream, io: Io) void {
    const ctx = st.conn.ctx;
    st.ex.deinit(io, st.code);
    st.base.release(io, ctx);
    ctx.gpa.destroy(st);
}
