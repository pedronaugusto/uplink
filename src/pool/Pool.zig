//! Which connection serves which exchange: the idle ones, kept per route
//! for the next exchange that goes there, and, when routes are limited, how
//! many each has open and who waits for one. The pool is the only owner of
//! those choices. It holds connections only while they are idle; an
//! exchange holds its own.
//!
//! The idle list is allocated once, at its cap, the first time a connection
//! is kept, so keeping and taking one allocate nothing after that. The most
//! recently used connection is taken first: it is the one most likely still
//! open at the server. One idle longer than `idle_timeout` is closed rather
//! than used, and so is one open longer than `max_lifetime`.
//!
//! With `max_per_route` set, an exchange that finds its route full waits,
//! first come first served, for a connection to come back or close; the
//! wait ends at the exchange's deadline or when its task is canceled. A
//! connection given back is handed straight to the first waiter, and an
//! HTTP/2 one with room for more streams to as many as it has room for.
//!
//! What is said of HTTP/2 here is so of HTTP/3.
//!
//! On a route known to speak HTTP/2 one exchange dials at a time, limit or
//! none: the others wait for its connection, which they are lent as far as it
//! has room. When the dial fails, or the server turns out to speak HTTP/1.1,
//! each dials for itself.

const std = @import("std");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const awake = @import("../transport/awake.zig");
const Connection = @import("../transport/Connection.zig");
const Body = @import("../transport/Body.zig");
const Multiplexed = @import("../transport/Multiplexed.zig");
const Route = @import("../transport/Context.zig").Route;

const Pool = @This();

gpa: Allocator,
/// Private: the idle connections and the limited routes, reached only
/// through the lock beside them.
state: aegis.BlockingGuarded(State),
/// `State.len`, readable without the lock: `Client.stats` reads it on its
/// own, and a counter beside the lock is the design, not a second owner.
idle_count: sync.Gauge = .init(.fromRaw(0)),
options: Options,

/// What the lock guards.
const State = struct {
    /// Idle connections, the most recently kept last.
    idle: []Idle = &.{},
    /// How many of `idle` are in use.
    len: usize = 0,
    /// The routes that are limited, and those an HTTP/2 dial is under way
    /// on.
    routes: std.ArrayList(*RouteState) = .empty,
    /// Hashes of the routes last seen to agree HTTP/2 by ALPN, zero for none,
    /// and where the next goes. Two routes of one hash cost a wait at most.
    agreed: [32]u64 = @splat(0),
    agreed_next: usize = 0,
    /// HTTP/2 connections, shared by every exchange on their route. One that
    /// none uses is idle too, and counts against `max_idle` with `idle`.
    multiplexed: std.ArrayList(Shared) = .empty,
    /// The turn of the next connection to become idle.
    next_turn: u64 = 0,

    /// A turn later than every one before it.
    fn takeTurn(s: *State) u64 {
        defer s.next_turn += 1;
        return s.next_turn;
    }

    /// Whether a new connection of `route` will carry several exchanges, as
    /// far as is known.
    fn shares(s: *const State, route: *const Route) bool {
        return switch (route.protocol) {
            .h2_prior_knowledge, .h3 => true,
            .negotiate => std.mem.findScalar(u64, &s.agreed, hashOf(route)) != null,
            .http1, .h2c_upgrade => false,
        };
    }

    /// Note what a new connection of `route` agreed.
    fn learn(s: *State, route: *const Route, h2: bool) void {
        if (route.protocol != .negotiate) return;
        const hash = hashOf(route);
        const at = std.mem.findScalar(u64, &s.agreed, hash);
        if (!h2) {
            if (at) |i| s.agreed[i] = 0;
        } else if (at == null) {
            s.agreed[s.agreed_next] = hash;
            s.agreed_next = (s.agreed_next + 1) % s.agreed.len;
        }
    }

    fn hashOf(route: *const Route) u64 {
        var h: std.hash.Wyhash = .init(route.port);
        for (route.host()) |c| h.update(&.{std.ascii.toLower(c)});
        h.update(&.{@intFromBool(route.secure)});
        h.update(std.mem.asBytes(&@as(usize, if (route.proxy) |p| @intFromPtr(p) else 0)));
        return @max(1, h.final());
    }
};

/// How many connections are kept, and opened.
pub const Options = struct {
    /// Idle HTTP/1.1 connections kept for one route; more are closed. It
    /// keeps one route from taking all of `max_idle`, which with
    /// `idle_timeout` bounds what is kept. A client that sends more requests
    /// than this at once to one server should raise both to their number, or
    /// each burst opens the rest again, with a handshake each.
    max_idle_per_route: u16 = 32,
    /// Idle connections kept in all, HTTP/2 ones that no request uses among
    /// them; the one idle longest is closed for a new one.
    max_idle: u16 = 64,
    /// Connections open to one route at once, idle ones included, at least
    /// one; null is no limit. Past it, an exchange waits for one. A route is an
    /// origin with its proxy and the HTTP its connections speak: those over HTTP/3
    /// are counted apart from those over TCP, so an origin reached both ways may have
    /// this many of each. One over HTTP/3 that closes counts until it is gone, two
    /// minutes at most.
    max_per_route: ?u16 = null,
    /// A connection idle longer is closed instead of used; null keeps it
    /// until the server closes it.
    idle_timeout: ?Io.Duration = .fromSeconds(90),
    /// A connection open longer takes no new exchange, and closes once those
    /// under way are done: a client that never rests then still finds a name's
    /// new addresses. Null keeps one for as long as it is used.
    max_lifetime: ?Io.Duration = null,
    /// What a finished response reads of a body left unread to keep its
    /// connection: a body that does not end within it closes the connection
    /// instead.
    drain: Body.Drain = .{},
};

/// A connection of whichever protocol it speaks: HTTP/1.1, held by one
/// exchange at a time, or HTTP/2, shared.
pub const Kind = union(enum) {
    h1: *Connection,
    shared: *Multiplexed,

    pub fn route(k: Kind) *const Route {
        return switch (k) {
            .h1 => |c| &c.route,
            .shared => |h| h.route,
        };
    }

    fn opened(k: Kind) awake.Instant {
        return switch (k) {
            .h1 => |c| c.opened,
            .shared => |h| h.opened,
        };
    }
};

const Idle = struct {
    kind: Kind,
    /// When it was kept; null when idle connections do not expire.
    since: ?awake.Instant,
    /// `State.takeTurn` when it was kept.
    turn: u64,
};

/// An HTTP/2 connection the route's exchanges share.
const Shared = struct {
    h: *Multiplexed,
    /// When its last exchange ended; null while one uses it, or when idle
    /// connections do not expire.
    since: ?awake.Instant = null,
    /// `State.takeTurn` when its last exchange ended; of no meaning while one
    /// uses it.
    turn: u64 = 0,

    fn unused(m: *const Shared) bool {
        return m.h.users.load(.acquire).eql(.fromRaw(0));
    }
};

/// A route exchanges may wait for: its connections open, counted when routes
/// are limited, and its waiters.
const RouteState = struct {
    route: Route,
    open: u32 = 0,
    /// An exchange was given `.dial` and has not told `dialed` yet.
    dialing: bool = false,
    waiters: std.DoublyLinkedList = .{},
};

/// An exchange waiting for its route.
const Waiter = struct {
    node: std.DoublyLinkedList.Node = .{},
    granted: Grant = .none,
    /// Signaled once `granted` is set, under the pool's lock.
    wake: aegis.Condition = .init(),

    const Grant = union(enum) { none, open, dial, idle: Kind, shared: *Multiplexed };

    /// Give `w`, just taken off its route's list, what it waited for. The
    /// waiter's frame is there until the lock is let go.
    fn grant(w: *Waiter, io: Io, what: Grant) void {
        w.granted = what;
        w.wake.signal(io);
    }

    fn of(node: *std.DoublyLinkedList.Node) *Waiter {
        return @fieldParentPtr("node", node);
    }
};

/// An empty pool.
pub fn init(gpa: Allocator, options: Options) Pool {
    aegis.assert.invariant((options.max_per_route orelse 1) != 0, "a route limit allows at least one connection");
    return .{ .gpa = gpa, .state = .init(.{}), .options = options };
}

/// Free what the pool holds; every connection must have been taken out
/// first, as `drain` takes them, and no exchange may wait.
pub fn deinit(p: *Pool, io: Io) void {
    var held = p.state.acquireUncancelable(io);
    const s = held.value();
    aegis.assert.invariant(s.len == 0, "every idle connection was drained");
    for (s.routes.items) |r| {
        aegis.assert.invariant(r.waiters.first == null, "no exchange waits on a pool being freed");
        p.gpa.destroy(r);
    }
    s.routes.deinit(p.gpa);
    aegis.assert.invariant(s.multiplexed.items.len == 0, "every shared connection was drained");
    s.multiplexed.deinit(p.gpa);
    p.gpa.free(s.idle);
    held.deinit(io);
    p.* = undefined;
}

/// What `acquire` found.
pub const Acquired = union(enum) {
    /// An idle connection, now the caller's.
    idle: Kind,
    /// A connection idle past its time, or one no one uses that takes no
    /// exchange and has the room this one needs: the caller closes it, tells
    /// `closed`, and asks again.
    expired: Kind,
    /// Room for a new connection, which the caller opens; when it cannot,
    /// it tells `closed` with the route.
    open,
    /// `open`, on a route that speaks HTTP/2: others wait for the
    /// connection, and the caller owes them `dialed` however it went.
    dial,
    /// An HTTP/2 connection with room for another stream, shared: the
    /// caller gives its use back with `unshare`.
    shared: *Multiplexed,
};

/// Errors from `acquire`.
pub const AcquireError = error{
    /// The deadline passed while waiting for the route.
    TimedOut,
    Canceled,
    OutOfMemory,
};

/// A connection for `route`: the idle one last kept, else room for a new
/// one, waiting for either while the route is full, until `deadline` on
/// the awake clock. `waited` is set when it had to wait.
pub fn acquire(p: *Pool, io: Io, route: *const Route, deadline: ?Io.Timestamp, waited: *bool) AcquireError!Acquired {
    waited.* = false;
    var w: Waiter = .{};
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const state = enlist: {
        const s = held.value();
        if (p.findLocked(io, s, route)) |found| return found;
        const h2 = s.shares(route);
        if (p.options.max_per_route == null and !h2) return .open;
        const state = try p.stateOf(s, route);
        if (!state.dialing and p.hasRoom(state)) {
            if (p.options.max_per_route != null) state.open += 1;
            state.dialing = h2;
            return if (h2) .dial else .open;
        }
        if (!state.dialing) if (p.takeRefusing(io, s, route)) |h| return .{ .expired = .{ .shared = h } };
        state.waiters.append(&w.node);
        break :enlist state;
    };
    waited.* = true;
    const timeout: Io.Timeout = if (deadline) |d| .{ .deadline = .{ .raw = d, .clock = .awake } } else .none;
    while (w.granted == .none) held.wait(&w.wake, io, timeout) catch |err| {
        // Granted as the wait gave up: the grant is taken all the same. A
        // cancel stays asked for at the task's next cancelation point, and
        // the caller's cleanup gives the grant back.
        if (w.granted != .none) {
            if (err == error.Canceled) io.recancel();
            break;
        }
        state.waiters.remove(&w.node);
        p.forget(held.value(), state);
        return switch (err) {
            error.Timeout => error.TimedOut,
            error.Canceled => error.Canceled,
            error.WaiterLimit => unreachable, // unreachable: a waiter is alone on its wake
        };
    };
    return switch (w.granted) {
        .none => unreachable, // unreachable: the wait ends granted, or returned above
        .open => .open,
        .dial => .dial,
        .idle => |k| .{ .idle = k },
        .shared => |h| .{ .shared = h },
    };
}

/// A connection of `route` that is there, as `acquire` finds it: `shared`,
/// `idle` or `expired`; null where a new one is to be made. It waits for nothing.
pub fn look(p: *Pool, io: Io, route: *const Route) ?Acquired {
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    return p.findLocked(io, held.value(), route);
}

/// Take the room of a new connection to `route`, for a dial beside the
/// exchanges: whether there is any. It waits for nothing. What the dial makes is
/// given to `share`; one that fails is told as `closed`.
pub fn reserve(p: *Pool, io: Io, route: *const Route) Allocator.Error!bool {
    if (p.options.max_per_route == null) return true;
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const state = try p.stateOf(held.value(), route);
    if (!p.hasRoom(state)) return false;
    state.open += 1;
    return true;
}

/// A shared connection of `route` with room for another exchange, else the idle
/// one last kept, under the lock.
fn findLocked(p: *Pool, io: Io, s: *State, route: *const Route) ?Acquired {
    for (s.multiplexed.items, 0..) |*m, i| {
        const h = m.h;
        if (!h.route.eql(route)) continue;
        // One idle past its time, or that can carry nothing more, goes.
        if (m.unused() and (!h.usable(io) or p.aged(io, h.opened) or p.expiredAt(m.since, awake.now(io)))) {
            _ = s.multiplexed.swapRemove(i);
            return .{ .expired = .{ .shared = h } };
        }
        if (!p.takes(io, h)) continue;
        _ = h.users.fetchAddWrapping(.fromRaw(1), .monotonic);
        m.since = null;
        return .{ .shared = h };
    }
    return p.takeLocked(io, s, route);
}

/// The idle connection last kept for `route`, under the lock.
fn takeLocked(p: *Pool, io: Io, s: *State, route: *const Route) ?Acquired {
    var i = s.len;
    while (i > 0) {
        i -= 1;
        if (!s.idle[i].kind.route().eql(route)) continue;
        const entry = p.removeAt(s, i);
        if (p.expired(io, entry) or p.aged(io, entry.kind.opened())) return .{ .expired = entry.kind };
        return .{ .idle = entry.kind };
    }
    return null;
}

fn expired(p: *Pool, io: Io, entry: Idle) bool {
    if (p.options.idle_timeout == null) return false;
    return p.expiredAt(entry.since, awake.now(io));
}

/// Whether a connection idle since `kept` is past its time.
fn expiredAt(p: *Pool, kept: ?awake.Instant, now: awake.Instant) bool {
    const limit = p.options.idle_timeout orelse return false;
    const since = kept orelse return false;
    // A span too long to hold is far past any timeout, if it is forward.
    const idle = since.durationTo(now) catch |err| return err == error.Overflow;
    return !span.shorter(idle.toIoDuration(), aegis.units.clampSpan(limit));
}

/// Whether a connection opened at `since` has been open past `max_lifetime`.
fn aged(p: *const Pool, io: Io, since: awake.Instant) bool {
    const limit = p.options.max_lifetime orelse return false;
    const open = since.durationTo(awake.now(io)) catch |err| return err == error.Overflow;
    return !span.shorter(open.toIoDuration(), aegis.units.clampSpan(limit));
}

/// Whether `h` takes another exchange now.
fn takes(p: *const Pool, io: Io, h: *Multiplexed) bool {
    return !p.aged(io, h.opened) and h.canOpen(io);
}

/// An HTTP/2 connection of `route` that no one uses and whose server allows
/// it no exchange, taken out for the caller to close, under the lock: on a
/// full route it holds the room of one that would carry some.
fn takeRefusing(p: *const Pool, io: Io, s: *State, route: *const Route) ?*Multiplexed {
    for (s.multiplexed.items, 0..) |*m, i| {
        if (!m.h.route.eql(route) or !m.unused() or p.takes(io, m.h)) continue;
        return s.multiplexed.swapRemove(i).h;
    }
    return null;
}

/// The state of a limited route, made when it is first asked for.
fn stateOf(p: *Pool, s: *State, route: *const Route) Allocator.Error!*RouteState {
    for (s.routes.items) |r| if (r.route.eql(route)) return r;
    const r = try p.gpa.create(RouteState);
    errdefer p.gpa.destroy(r);
    r.* = .{ .route = route.* };
    try s.routes.append(p.gpa, r);
    return r;
}

/// Whether another connection may be opened on the route.
fn hasRoom(p: *const Pool, state: *const RouteState) bool {
    const max = p.options.max_per_route orelse return true;
    return state.open < max;
}

/// Drop a route's state once nothing is open on it and nobody waits.
fn forget(p: *Pool, s: *State, state: *RouteState) void {
    if (state.open != 0 or state.dialing or state.waiters.first != null) return;
    for (s.routes.items, 0..) |r, i| if (r == state) {
        _ = s.routes.swapRemove(i);
        break;
    };
    p.gpa.destroy(state);
}

/// What `keep` puts out, for the caller to close and tell `closed`.
pub const Kept = struct {
    /// To make room: the oldest of the route past its cap, else the oldest
    /// of all past the pool's, an HTTP/2 one no one uses among them, or the
    /// connection itself when none may be kept.
    evicted: ?Kind = null,
    /// The connection itself when it is past its lifetime, else an idle one
    /// past its time, the oldest or an HTTP/2 one no one
    /// uses: one per keep, so a pool in use never holds an expired one for
    /// long.
    expired: ?Kind = null,
};

/// Keep `k` idle, or hand it to an exchange waiting for its route.
pub fn keep(p: *Pool, io: Io, k: Kind) Kept {
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    if (p.aged(io, k.opened())) return .{ .expired = k };
    if (findState(s, k.route())) |state| if (state.waiters.popFirst()) |node| {
        Waiter.of(node).grant(io, .{ .idle = k });
        return .{};
    };
    if (p.options.max_idle == 0 or p.options.max_idle_per_route == 0) return .{ .evicted = k };
    if (s.idle.len == 0) s.idle = p.gpa.alloc(Idle, p.options.max_idle) catch return .{ .evicted = k };
    var kept: Kept = .{};
    const now: ?awake.Instant = if (p.options.idle_timeout != null) awake.now(io) else null;
    if (s.len != 0) if (now) |t| if (p.expiredAt(s.idle[0].since, t)) {
        kept.expired = p.removeAt(s, 0).kind;
    };
    if (kept.expired == null) if (now) |t| if (p.expiredShared(s, t)) |h| {
        kept.expired = .{ .shared = h };
    };
    var same: usize = 0;
    var oldest_same: ?usize = null;
    for (s.idle[0..s.len], 0..) |other, i| {
        if (!other.kind.route().eql(k.route())) continue;
        same += 1;
        if (oldest_same == null) oldest_same = i;
    }
    if (same >= p.options.max_idle_per_route) {
        kept.evicted = p.removeAt(s, oldest_same.?).kind;
    } else {
        kept.evicted = p.crowdedOut(s, p.options.max_idle - 1); // safe: a pool that keeps none returned above
    }
    s.idle[s.len] = .{ .kind = k, .since = now, .turn = s.takeTurn() };
    s.len += 1;
    p.idle_count.store(.fromRaw(@intCast(s.len)), .monotonic); // safe: `len` is at most `max_idle`, a u16
    return kept;
}

/// The connection idle longest, taken out for the caller to close, where more
/// than `most` are idle; under the lock. One becomes idle at a time, so there
/// is one too many at most.
fn crowdedOut(p: *Pool, s: *State, most: usize) ?Kind {
    var idle = s.len;
    var oldest: ?usize = null;
    for (s.multiplexed.items, 0..) |*m, i| {
        if (!m.unused()) continue;
        idle += 1;
        if (oldest == null or m.turn < s.multiplexed.items[oldest.?].turn) oldest = i;
    }
    if (idle <= most) return null;
    // `idle` is in the order it was kept in.
    if (oldest) |i| if (s.len == 0 or s.multiplexed.items[i].turn < s.idle[0].turn) return .{ .shared = s.multiplexed.swapRemove(i).h };
    return p.removeAt(s, 0).kind;
}

/// An HTTP/2 connection no one uses and past its time, taken out for the
/// caller to close, under the lock. `acquire` looks no further than the first
/// with room, so those behind it are found here.
fn expiredShared(p: *Pool, s: *State, now: awake.Instant) ?*Multiplexed {
    for (s.multiplexed.items, 0..) |*m, i| {
        if (!m.unused() or !p.expiredAt(m.since, now)) continue;
        return s.multiplexed.swapRemove(i).h;
    }
    return null;
}

/// `share`, unless a connection of the route with room for another stream is
/// there already, as after a burst of first exchanges, each of which dialed:
/// then that one, a use of it taken for the caller, who closes `h`.
pub fn offer(p: *Pool, io: Io, h: *Multiplexed) Allocator.Error!?*Multiplexed {
    {
        var held = p.state.acquireUncancelable(io);
        defer held.deinit(io);
        for (held.value().multiplexed.items) |*m| {
            if (!m.h.route.eql(h.route) or !p.takes(io, m.h)) continue;
            _ = m.h.users.fetchAddWrapping(.fromRaw(1), .monotonic);
            m.since = null;
            return m.h;
        }
        try p.shareLocked(io, held.value(), h);
    }
    return null;
}

/// Share `h`, just opened by an exchange that uses it, with every exchange
/// on its route, those waiting for the route first.
pub fn share(p: *Pool, io: Io, h: *Multiplexed) Allocator.Error!void {
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    try p.shareLocked(io, held.value(), h);
}

fn shareLocked(p: *Pool, io: Io, s: *State, h: *Multiplexed) Allocator.Error!void {
    try s.multiplexed.append(p.gpa, .{ .h = h });
    s.learn(h.route, true);
    p.lend(io, s, &s.multiplexed.items[s.multiplexed.items.len - 1]);
}

/// How the dial an exchange was given as `Acquired.dial` went, told after
/// `offer`, or `closed`: to a connection several share, or to one that is its
/// exchange's alone.
pub const Dialed = enum { shared, alone, failed };

/// The dial `acquire` gave out as `Acquired.dial` is over. Those who waited
/// for it share what there is; with HTTP/2 and no room left the first of them
/// dials the next, and without it each dials for itself.
pub fn dialed(p: *Pool, io: Io, route: *const Route, how: Dialed) void {
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    if (how == .alone) s.learn(route, false);
    const found = findState(s, route);
    aegis.assert.invariant(found != null and found.?.dialing, "a route keeps its state while its dial is under way");
    const state = found.?;
    for (s.multiplexed.items) |*m| if (m.h.route.eql(route)) p.lend(io, s, m);
    state.dialing = false;
    while (p.hasRoom(state) and !state.dialing) {
        const node = state.waiters.popFirst() orelse break;
        if (p.options.max_per_route != null) state.open += 1;
        state.dialing = how == .shared;
        Waiter.of(node).grant(io, if (state.dialing) .dial else .open);
    }
    p.forget(s, state);
}

/// Hand a shared connection to the exchanges waiting for its route, first
/// come first served, while it has room for another; under the lock.
fn lend(p: *const Pool, io: Io, s: *State, m: *Shared) void {
    const state = findState(s, m.h.route) orelse return;
    while (state.waiters.first != null and p.takes(io, m.h)) {
        const w: *Waiter = .of(state.waiters.popFirst().?);
        _ = m.h.users.fetchAddWrapping(.fromRaw(1), .monotonic);
        m.since = null;
        w.grant(io, .{ .shared = m.h });
    }
}

/// An exchange is done with `h`: its place goes to the first exchange
/// waiting for the route, `h` is kept for the next while it can carry one,
/// and the last user closes it once it cannot, or where it takes none of
/// those who wait. One that no one uses and is
/// past its time is closed too, or the one idle longest where `h`, idle now,
/// is one too many. One that was never shared is closed with its last.
pub fn unshare(p: *Pool, io: Io, h: *Multiplexed) void {
    var out: ?Kind = null;
    const close_it = blk: {
        var held = p.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        const last = h.users.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(1));
        for (s.multiplexed.items, 0..) |*m, i| if (m.h == h) {
            if (last and (p.aged(io, h.opened) or !h.usable(io))) {
                _ = s.multiplexed.swapRemove(i);
                break :blk true;
            }
            p.lend(io, s, m);
            if (!m.unused()) break :blk false;
            // Those who wait still are allowed no exchange on it: its room
            // is theirs.
            if (findState(s, h.route)) |state| if (state.waiters.first != null) {
                _ = s.multiplexed.swapRemove(i);
                break :blk true;
            };
            m.turn = s.takeTurn();
            if (p.options.idle_timeout != null) {
                const now = awake.now(io);
                m.since = now;
                if (p.expiredShared(s, now)) |past| out = .{ .shared = past };
            }
            if (out == null) out = p.crowdedOut(s, p.options.max_idle);
            // With a timeout of nothing, or a pool that keeps nothing, it is
            // this one.
            if (out) |k| if (k == .shared and k.shared == h) {
                out = null;
                break :blk true;
            };
            break :blk false;
        };
        break :blk last;
    };
    if (close_it) p.close(io, .{ .shared = h });
    if (out) |other| p.close(io, other);
}

/// Close `k` and give its room on its route to the first exchange waiting
/// for the route, whose copy is taken before the connection is freed. A shared
/// one that sees to what is on its way has its room until that is done.
pub fn close(p: *Pool, io: Io, k: Kind) void {
    switch (k) {
        .h1 => |conn| {
            const route = conn.route;
            conn.close(io);
            p.closed(io, &route);
        },
        .shared => |h| {
            h.gone = .{ .context = p, .toldFn = gone };
            h.close(io);
        },
    }
}

fn gone(context: *anyopaque, io: Io, route: *const Route) void {
    const p: *Pool = @ptrCast(@alignCast(context)); // safe: `close` installs this function with its pool
    p.closed(io, route);
}

/// A connection of `route` was closed, or one the pool made room for could
/// not be opened: its room goes to the first exchange waiting for the
/// route.
pub fn closed(p: *Pool, io: Io, route: *const Route) void {
    if (p.options.max_per_route == null) return;
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    const state = findState(s, route);
    aegis.assert.invariant(state != null, "a limited route keeps its state while anything is open on it");
    const limited = state.?;
    // While a dial is under way they wait for its connection, and `dialed`
    // gives them the room there is.
    if (!limited.dialing) if (limited.waiters.popFirst()) |node| {
        limited.dialing = s.shares(route);
        Waiter.of(node).grant(io, if (limited.dialing) .dial else .open);
        return;
    };
    limited.open -= 1;
    p.forget(s, limited);
}

fn findState(s: *State, route: *const Route) ?*RouteState {
    for (s.routes.items) |r| if (r.route.eql(route)) return r;
    return null;
}

fn removeAt(p: *Pool, s: *State, i: usize) Idle {
    const entry = s.idle[i];
    @memmove(s.idle[i .. s.len - 1], s.idle[i + 1 .. s.len]);
    s.len -= 1;
    p.idle_count.store(.fromRaw(@intCast(s.len)), .monotonic); // safe: `len` is at most `max_idle`, a u16
    return entry;
}

/// Take every idle connection out, for the caller to close.
pub fn drain(p: *Pool, io: Io) ?Kind {
    var held = p.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    if (s.multiplexed.pop()) |m| return .{ .shared = m.h };
    if (s.len == 0) return null;
    return p.removeAt(s, s.len - 1).kind;
}

/// How many connections are idle, without the lock.
pub fn count(p: *const Pool) u32 {
    return p.idle_count.load(.monotonic).raw();
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const shakedown = @import("shakedown");

test "the last kept is taken first, a route keeps its cap, and the pool its own" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{ .max_idle_per_route = 2, .max_idle = 3 });
            defer pool.deinit(io);
            var conns: [5]Connection = undefined;
            const routes = [_]Route{
                try Route.init(false, "a", 80, null),
                try Route.init(false, "a", 80, null),
                try Route.init(false, "A", 80, null),
                try Route.init(true, "b", 443, null),
                try Route.init(false, "c", 80, null),
            };
            for (&conns, routes) |*c, r| c.route = r;
            try expect.equal(null, pool.keep(io, .{ .h1 = &conns[0] }).evicted);
            try expect.equal(null, pool.keep(io, .{ .h1 = &conns[1] }).evicted);
            // A third for route `a` puts out its oldest.
            try expect.equal(&conns[0], pool.keep(io, .{ .h1 = &conns[2] }).evicted.?.h1);
            try expect.equal(null, pool.keep(io, .{ .h1 = &conns[3] }).evicted);
            // The pool is full: its oldest of all goes.
            try expect.equal(&conns[1], pool.keep(io, .{ .h1 = &conns[4] }).evicted.?.h1);
            var waited = false;
            try expect.equal(&conns[2], (try pool.acquire(io, &routes[0], null, &waited)).idle.h1);
            try expect.equal(Acquired.open, try pool.acquire(io, &routes[0], null, &waited));
            try expect.equal(@as(u32, 2), pool.count());
            while (pool.drain(io)) |_| {}
            try expect.equal(@as(u32, 0), pool.count());
        }
    }.inSim, .{});
}

test "a burst's connections to one route are kept for the next, up to half the pool" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{});
            defer pool.deinit(io);
            var conns: [33]Connection = undefined;
            for (&conns) |*c| c.route = try Route.init(false, "a", 80, null);
            for (conns[0..32]) |*c| try expect.equal(Kept{}, pool.keep(io, .{ .h1 = c }));
            try expect.equal(@as(u32, 32), pool.count());
            try expect.equal(&conns[0], pool.keep(io, .{ .h1 = &conns[32] }).evicted.?.h1);
            while (pool.drain(io)) |_| {}
        }
    }.inSim, .{});
}

test "a look finds what is kept and makes no room, and a dial beside takes the room there is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{ .max_per_route = 1 });
            defer pool.deinit(io);
            const route: Route = try .init(true, "a", 443, null);
            try expect.equal(null, pool.look(io, &route));
            // The look took no room of the one there is.
            try expect.equal(true, try pool.reserve(io, &route));
            try expect.equal(false, try pool.reserve(io, &route));
            var conn: Connection = undefined;
            conn.route = route;
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &conn }));
            const found = pool.look(io, &route) orelse return error.NothingFound;
            try expect.equal(&conn, found.idle.h1);
            try expect.equal(null, pool.look(io, &route));
            pool.closed(io, &route);
            try expect.equal(true, try pool.reserve(io, &route));
            pool.closed(io, &route);
        }
    }.inSim, .{});
}

test "a pool that keeps nothing hands every connection back" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{ .max_idle = 0 });
            defer pool.deinit(io);
            var conn: Connection = undefined;
            conn.route = try Route.init(false, "a", 80, null);
            try expect.equal(&conn, pool.keep(io, .{ .h1 = &conn }).evicted.?.h1);
        }
    }.inSim, .{});
}

test "an HTTP/2 connection no one uses is one of the pool's idle ones, and one in use is not" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            // Without a timeout nothing but the order tells them apart.
            var pool: Pool = .init(testing.allocator, .{ .max_idle = 2, .idle_timeout = null });
            defer pool.deinit(io);
            var in_use: Multiplexed = undefined;
            in_use.users = .init(.fromRaw(1));
            var unused: Multiplexed = undefined;
            unused.users = .init(.fromRaw(0));
            {
                var held = pool.state.acquireUncancelable(io);
                defer held.deinit(io);
                const s = held.value();
                try s.multiplexed.append(pool.gpa, .{ .h = &in_use, .turn = s.takeTurn() });
                try s.multiplexed.append(pool.gpa, .{ .h = &unused, .turn = s.takeTurn() });
            }
            var conns: [3]Connection = undefined;
            for (&conns, [_][]const u8{ "a", "b", "c" }) |*c, name| c.route = try Route.init(false, name, 80, null);
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &conns[0] }));
            try expect.equal(&unused, pool.keep(io, .{ .h1 = &conns[1] }).evicted.?.shared);
            try expect.equal(&conns[0], pool.keep(io, .{ .h1 = &conns[2] }).evicted.?.h1);
            try expect.equal(&in_use, pool.drain(io).?.shared);
            while (pool.drain(io)) |_| {}
        }
    }.inSim, .{});
}

test "a connection idle past its time is handed out to be closed, not used" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var clock: shakedown.Clock = .init(test_io.io(), .{});
            const io = clock.io();
            var pool: Pool = .init(testing.allocator, .{ .idle_timeout = .fromSeconds(90) });
            defer pool.deinit(io);
            const route: Route = try .init(false, "a", 80, null);
            var a: Connection = undefined;
            a.route = route;
            var b: Connection = undefined;
            b.route = try Route.init(false, "b", 80, null);
            var c: Connection = undefined;
            c.route = try Route.init(false, "c", 80, null);
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &a }));
            clock.advance(.fromSeconds(60));
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &b }));
            clock.advance(.fromSeconds(30));
            // Keeping another puts the expired oldest out.
            try expect.equal(&a, pool.keep(io, .{ .h1 = &c }).expired.?.h1);
            clock.advance(.fromSeconds(60));
            var waited = false;
            try expect.equal(&b, (try pool.acquire(io, &b.route, null, &waited)).expired.h1);
            try expect.equal(&c, (try pool.acquire(io, &c.route, null, &waited)).idle.h1);
        }
    }.inSim, .{});
}

test "a connection open past its lifetime takes no more exchanges, however busy it is" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var clock: shakedown.Clock = .init(test_io.io(), .{});
            const io = clock.io();
            var pool: Pool = .init(testing.allocator, .{ .max_lifetime = .fromSeconds(60) });
            defer pool.deinit(io);
            var a: Connection = undefined;
            a.route = try .init(false, "a", 80, null);
            a.opened = awake.now(io);
            var waited = false;
            // Used every 20 seconds, never idle for long.
            for (0..2) |_| {
                clock.advance(.fromSeconds(20));
                try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &a }));
                try expect.equal(&a, (try pool.acquire(io, &a.route, null, &waited)).idle.h1);
            }
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &a }));
            clock.advance(.fromSeconds(20));
            try expect.equal(&a, (try pool.acquire(io, &a.route, null, &waited)).expired.h1);
            try expect.equal(&a, pool.keep(io, .{ .h1 = &a }).expired.?.h1);
        }
    }.inSim, .{});
}

test "a full route makes exchanges wait in order, for a kept connection or for room" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{ .max_per_route = 1 });
            defer pool.deinit(io);
            const route: Route = try .init(false, "a", 80, null);
            var waited = false;
            try expect.equal(Acquired.open, try pool.acquire(io, &route, null, &waited));
            try testing.expect(!waited);
            const Wait = struct {
                fn run(pl: *Pool, r: Route, out: *AcquireError!Acquired, flag: *bool) void {
                    out.* = pl.acquire(test_io.io(), &r, null, flag);
                }
            };
            var first: AcquireError!Acquired = undefined;
            var second: AcquireError!Acquired = undefined;
            var first_waited = false;
            var second_waited = false;
            var group: Io.Group = .init;
            defer group.cancel(io);
            group.concurrent(io, Wait.run, .{ &pool, route, &first, &first_waited }) catch return error.SkipZigTest;
            try waitForWaiters(&pool, &route, 1);
            group.concurrent(io, Wait.run, .{ &pool, route, &second, &second_waited }) catch return error.SkipZigTest;
            try waitForWaiters(&pool, &route, 2);
            // The connection comes back: the first waiter has it. Then it closes:
            // the second gets room for a new one.
            var conn: Connection = undefined;
            conn.route = route;
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &conn }));
            pool.closed(io, &route);
            try group.await(io);
            try expect.equal(&conn, (try first).idle.h1);
            try expect.equal(Acquired.open, try second);
            try testing.expect(first_waited and second_waited);
            pool.closed(io, &route);
            try expect.equal(@as(usize, 0), routeCount(&pool));
        }
    }.inSim, .{});
}

test "a wait for a full route ends at its deadline and leaves nothing behind" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var clock: shakedown.Clock = .init(test_io.io(), .{});
            const io = clock.io();
            var pool: Pool = .init(testing.allocator, .{ .max_per_route = 1 });
            defer pool.deinit(io);
            const route: Route = try .init(false, "a", 80, null);
            var waited = false;
            try expect.equal(Acquired.open, try pool.acquire(io, &route, null, &waited));
            const Wait = struct {
                fn run(pl: *Pool, wio: Io, r: Route, deadline: Io.Timestamp, out: *AcquireError!Acquired) void {
                    var w = false;
                    out.* = pl.acquire(wio, &r, deadline, &w);
                }
            };
            var result: AcquireError!Acquired = undefined;
            const deadline = Io.Clock.awake.now(io).addDuration(.fromSeconds(5));
            var task = test_io.io().concurrent(Wait.run, .{ &pool, io, route, deadline, &result }) catch return error.SkipZigTest;
            defer task.cancel(test_io.io());
            try clock.awaitArmed(1, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
            clock.advance(.fromSeconds(5));
            task.await(test_io.io());
            try expect.failure(error.TimedOut, result);
            pool.closed(io, &route);
            try expect.equal(@as(usize, 0), routeCount(&pool));
        }
    }.inSim, .{});
}

test "a cancel that meets a route's grant is still asked for once the grant is taken" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var pool: Pool = .init(testing.allocator, .{ .max_per_route = 1 });
            defer pool.deinit(io);
            const route: Route = try .init(false, "a", 80, null);
            const Wait = struct {
                fn run(pl: *Pool, r: Route, out: *AcquireError!Acquired, canceled: *bool) void {
                    var w = false;
                    out.* = pl.acquire(test_io.io(), &r, null, &w);
                    // Only the cancel ends this before its time.
                    canceled.* = if (test_io.io().sleep(.fromSeconds(60), .awake)) |_| false else |_| true;
                }
            };
            // The schedule decides whether the waiter runs between its grant and
            // the cancel; over so many turns the two meet.
            for (0..32) |_| {
                var waited = false;
                try expect.equal(Acquired.open, try pool.acquire(io, &route, null, &waited));
                var result: AcquireError!Acquired = undefined;
                var canceled = false;
                var task = io.concurrent(Wait.run, .{ &pool, route, &result, &canceled }) catch return error.SkipZigTest;
                defer task.cancel(io);
                try waitForWaiters(&pool, &route, 1);
                var conn: Connection = undefined;
                conn.route = route;
                try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &conn }));
                task.cancel(io);
                try expect.equal(&conn, (try result).idle.h1);
                try testing.expect(canceled);
                pool.closed(io, &route);
                try expect.equal(@as(usize, 0), routeCount(&pool));
            }
        }
    }.inSim, .{});
}

/// Counts the tasks an `Io` is asked to wake.
const Wakes = shakedown.Layer(aegis.Atomic(aegis.units.Count(enum { wakes }, u32)), .{
    .futexWake = struct {
        fn futexWake(userdata: ?*anyopaque, ptr: *const u32, max: u32) void {
            const layer = Wakes.of(userdata);
            _ = layer.state.fetchAddWrapping(.fromRaw(1), .monotonic);
            layer.base.vtable.futexWake(layer.base.userdata, ptr, max);
        }
    }.futexWake,
});

test "a route's grant wakes the exchange it goes to, and none of the others waiting" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const count_of = 64;
            var wakes: Wakes = .init(test_io.io(), .init(.fromRaw(0)));
            var seamed: test_io.Seamed = .{};
            const io = seamed.over(wakes.io());
            var pool: Pool = .init(testing.allocator, .{ .max_per_route = 1 });
            defer pool.deinit(io);
            const route: Route = try .init(false, "a", 80, null);
            var conn: Connection = undefined;
            conn.route = route;
            const Turn = struct {
                fn run(pl: *Pool, tio: Io, r: Route, served: *std.atomic.Value(u32)) void {
                    var w = false;
                    const got = pl.acquire(tio, &r, null, &w) catch return;
                    _ = served.fetchAdd(1, .monotonic);
                    _ = pl.keep(tio, got.idle);
                }
            };
            var waited = false;
            try expect.equal(Acquired.open, try pool.acquire(io, &route, null, &waited));
            var served: std.atomic.Value(u32) = .init(0);
            var group: Io.Group = .init;
            defer group.cancel(io);
            for (0..count_of) |_| group.concurrent(io, Turn.run, .{ &pool, io, route, &served }) catch return error.SkipZigTest;
            try waitForWaiters(&pool, &route, count_of);
            wakes.state.store(.fromRaw(0), .monotonic);
            try expect.equal(Kept{}, pool.keep(io, .{ .h1 = &conn }));
            try group.await(io);
            try expect.equal(@as(u32, count_of), served.load(.monotonic));
            // A grant each, and the lock's and the group's own beside them;
            // some two thousand when every waiter wakes for each.
            try testing.expect(wakes.state.load(.monotonic).compare(.fromRaw(4 * count_of)) != .gt);
            while (pool.drain(io)) |_| {}
            pool.closed(io, &route);
        }
    }.inSim, .{});
}

test "a dial that fails lets those who waited for its connection dial for themselves" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            for ([_]Dialed{ .failed, .alone }) |how| {
                var pool: Pool = .init(testing.allocator, .{});
                defer pool.deinit(io);
                var route: Route = try .init(false, "a", 80, null);
                route.protocol = .h2_prior_knowledge;
                var waited = false;
                try expect.equal(Acquired.dial, try pool.acquire(io, &route, null, &waited));
                const Wait = struct {
                    fn run(pl: *Pool, r: Route, out: *AcquireError!Acquired) void {
                        var w = false;
                        out.* = pl.acquire(test_io.io(), &r, null, &w);
                    }
                };
                var got: [3]AcquireError!Acquired = undefined;
                var group: Io.Group = .init;
                defer group.cancel(io);
                for (&got) |*out| group.concurrent(io, Wait.run, .{ &pool, route, out }) catch return error.SkipZigTest;
                try waitForWaiters(&pool, &route, got.len);
                pool.dialed(io, &route, how);
                try group.await(io);
                for (got) |g| try expect.equal(Acquired.open, try g);
                try expect.equal(@as(usize, 0), routeCount(&pool));
            }
        }
    }.inSim, .{});
}

test "a route that agreed HTTP/2 is known to speak it, until it agrees HTTP/1.1 or many others came" {
    var state: State = .{};
    var route: Route = try .init(true, "a.example", 443, null);
    route.protocol = .negotiate;
    try testing.expect(!state.shares(&route));
    state.learn(&route, true);
    state.learn(&route, true);
    try testing.expect(state.shares(&route));
    var same: Route = try .init(true, "A.Example", 443, null);
    same.protocol = .negotiate;
    try testing.expect(state.shares(&same));
    var other: Route = try .init(true, "a.example", 8443, null);
    other.protocol = .negotiate;
    try testing.expect(!state.shares(&other));
    state.learn(&route, false);
    try testing.expect(!state.shares(&route));

    state.learn(&route, true);
    for (0..state.agreed.len) |i| {
        other.port = @intCast(1000 + i);
        state.learn(&other, true);
    }
    try testing.expect(!state.shares(&route));
    try testing.expect(state.shares(&other));
}

/// How many routes the pool keeps state for.
fn routeCount(p: *Pool) usize {
    var held = p.state.acquireUncancelable(test_io.io());
    defer held.deinit(test_io.io());
    return held.value().routes.items.len;
}

/// Wait, briefly, until `n` exchanges wait for `route`.
fn waitForWaiters(p: *Pool, route: *const Route, n: usize) !void {
    for (0..2000) |_| {
        var held = p.state.acquireUncancelable(test_io.io());
        const have = if (findState(held.value(), route)) |state| state.waiters.len() else 0;
        held.deinit(test_io.io());
        if (have == n) return;
        try test_io.io().sleep(aegis.units.Duration(.millisecond, u32).literal("1ms").toIoDuration(), .awake);
    }
    return error.TestUnexpectedResult;
}
