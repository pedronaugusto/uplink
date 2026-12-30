//! The HTTP/3 connections a client makes beside its requests: at most one is
//! being made to an origin at a time, on a task of the client's own, so that a
//! request waits for it as long as it likes, or not at all, and one that TCP
//! serves meanwhile leaves the next an HTTP/3 connection. What became of it goes
//! to the store of what is known (`Alternatives`).
//!
//! A connection that is made is the pool's, as every other. Here is only which
//! is under way, who waits for it, and how it went.

const std = @import("std");
const aegis = @import("aegis");
const span = @import("../span.zig");
const dial = @import("../net/dial.zig");
const Resolver = @import("../net/Resolver.zig");
const Context = @import("../transport/Context.zig");
const Engine = @import("../transport/Engine.zig");
const Multiplexed = @import("../transport/Multiplexed.zig");
const Pool = @import("../pool/Pool.zig");
const Alternatives = @import("Alternatives.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Route = Context.Route;

const Ways = @This();

/// How long HTTP/3 is tried alone before TCP is tried beside it.
const head_start = aegis.units.Duration(.millisecond, u32).literal("100ms").toIoDuration();
/// How long it is tried at all.
const longest = aegis.units.Duration(.second, u32).literal("3s").toIoDuration();

/// What is known of the origins.
known: Alternatives,
/// Private: those under way.
state: aegis.BlockingGuarded(State) = .init(.{}),
/// Private: their tasks.
tasks: Io.Group = .init,

const State = struct {
    dials: std.ArrayList(*Dial) = .empty,
};

/// What of the client a connection is made with.
pub const Means = struct {
    engine: *const Engine,
    kept: *Engine.Kept,
    context: *Context,
    pool: *Pool,
};

/// What leads to an origin over HTTP/3.
pub const Leads = struct {
    /// Where it said that it answers.
    said: ?Alternatives.Place = null,
    /// Its HTTPS records, which go before that.
    records: dial.Https.Records = .asked_for,
};

/// How a dial went.
const Outcome = union(enum) {
    under_way,
    /// There is a connection: the pool's, in use for as long as the dial is held.
    shared: *Multiplexed,
    /// It did not work, for a reason of the server's or of the way there.
    failed,
    /// It came to nothing for a reason of this machine's.
    nothing,
};

/// One connection being made, held by its task and by each request that has a
/// use for how it goes.
pub const Dial = struct {
    /// Private: the origin, `.h3` its protocol.
    route: Route,
    /// Private: where it goes; null where its task is to find that out. The
    /// task's.
    goal: ?Goal,
    /// When TCP is tried beside it, on the awake clock.
    tcp_at: Io.Timestamp,
    /// Private: who holds it, under the lock as all that follows.
    holders: u32,
    /// Private: how it went, and told when that is known.
    outcome: Outcome = .under_way,
    settled: aegis.Condition = .init(),
    /// Private: the origin was reached without it.
    without: ?struct { from: ?IpAddress } = null,

    fn destroy(d: *Dial, gpa: Allocator) void {
        if (d.goal) |*goal| goal.deinit(gpa);
        gpa.destroy(d);
    }
};

/// Where a connection goes, whole on its own: a dial may outlive the request
/// that began it.
const Goal = struct {
    host: Route.Host,
    port: u16,
    hints: [dial.max_addresses]IpAddress = undefined,
    hint_count: usize = 0,
    /// Owned.
    ech: ?[]u8 = null,
    /// It is the place the origin named in `Alt-Svc`.
    is_alternative: bool = false,

    /// Where `leads` lead; null for nowhere. `records` are the origin's, had by
    /// now.
    fn of(context: *const Context, route: *const Route, leads: Leads, records: ?*const Resolver.Binding) Allocator.Error!?Goal {
        const hides = context.tls.ech != .off;
        var shows = false;
        if (records) |binding| for (binding.records) |*record| {
            const configs = if (hides) record.service.ech() else null;
            if (configs != null) shows = true;
            if (!record.service.speaks("h3")) continue;
            var goal: Goal = .{ .host = Route.Host.fromSlice(record.target) catch continue, .port = route.port };
            const to: dial.Target = .of(record, route.port, &goal.hints);
            goal.port = to.port;
            goal.hint_count = to.hints.len;
            if (configs) |list| goal.ech = try context.gpa.dupe(u8, list);
            return goal;
        };
        // `Alt-Svc` brings no config, so the name the record hides would show.
        if (shows) return null;
        const place = if (leads.said) |*said| said else return null;
        const host = Route.Host.fromSlice(if (place.host().len == 0) route.host() else place.host()) catch return null;
        return .{ .host = host, .port = place.port, .is_alternative = true };
    }

    fn target(goal: *const Goal) dial.Target {
        return .{ .host = goal.host.constItems(), .port = goal.port, .hints = goal.hints[0..goal.hint_count] };
    }

    fn deinit(goal: *Goal, gpa: Allocator) void {
        if (goal.ech) |list| gpa.free(list);
        goal.* = undefined;
    }
};

pub fn init(gpa: Allocator) Ways {
    return .{ .known = .init(gpa) };
}

/// End what is under way. No request may be running. The pool may be drained
/// only after it.
pub fn deinit(w: *Ways, io: Io) void {
    w.tasks.cancel(io);
    const state = w.state.teardown();
    aegis.assert.invariant(state.dials.items.len == 0, "a dial is off the list before its task ends");
    state.dials.deinit(w.known.gpa);
    w.known.deinit();
    w.* = undefined;
}

/// The connection being made to `route`, if one is; `leave` gives it back.
pub fn join(w: *Ways, io: Io, route: *const Route) ?*Dial {
    var held = w.state.acquireUncancelable(io);
    defer held.deinit(io);
    return joinLocked(held.value(), route);
}

fn joinLocked(s: *State, route: *const Route) ?*Dial {
    for (s.dials.items) |d| if (d.route.eql(route)) {
        d.holders += 1;
        return d;
    };
    return null;
}

/// Begin to make a connection to `route`, or join the one being made; `leave`
/// gives it back. Null where `leads` lead nowhere, and without memory or a task
/// for it: requests go as they would without HTTP/3.
pub fn begin(w: *Ways, io: Io, means: Means, route: *const Route, leads: Leads) ?*Dial {
    if (w.join(io, route)) |d| return d;
    const context = means.context;
    var goal: ?Goal = switch (leads.records) {
        .asked_for => null,
        .given => |records| (Goal.of(context, route, leads, records) catch return null) orelse return null,
    };
    const d = context.gpa.create(Dial) catch {
        if (goal) |*g| g.deinit(context.gpa);
        return null;
    };
    d.* = .{ .route = route.*, .goal = goal, .tcp_at = span.after(Io.Clock.awake.now(io), head_start), .holders = 2 };
    if (w.enlist(io, means, d, leads)) |under_way| {
        if (under_way != d) d.destroy(context.gpa);
        return under_way;
    }
    d.destroy(context.gpa);
    return null;
}

/// Put `d` on the list and give it its task; or the dial that got there first.
/// Null without room or a task for it.
fn enlist(w: *Ways, io: Io, means: Means, d: *Dial, leads: Leads) ?*Dial {
    var held = w.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    if (joinLocked(s, &d.route)) |first| return first;
    s.dials.append(w.known.gpa, d) catch return null;
    w.tasks.concurrent(io, run, .{ w, io, means, d, leads }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => {
            _ = s.dials.pop();
            return null;
        },
    };
    return d;
}

/// Wait until `d` is over, no longer than `until`, for good with null: whether
/// it is.
pub fn wait(w: *Ways, io: Io, d: *Dial, until: ?Io.Timestamp) Io.Cancelable!bool {
    const timeout: Io.Timeout = if (until) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else .none;
    var held = try w.state.acquire(io);
    defer held.deinit(io);
    while (d.outcome == .under_way) held.wait(&d.settled, io, timeout) catch |err| switch (err) {
        error.Canceled => |e| return e,
        // More wait for it than there is room for: this one does without.
        error.Timeout, error.WaiterLimit => break,
    };
    return d.outcome != .under_way;
}

/// The origin was reached without `d`, from the machine's address `from`, where
/// that is known. That HTTP/3 failed is remembered only with this: a machine
/// with no network at all knows nothing of the origin.
pub fn wentWithout(w: *Ways, io: Io, d: *Dial, from: ?IpAddress) void {
    {
        var held = w.state.acquireUncancelable(io);
        defer held.deinit(io);
        if (d.without != null) return;
        d.without = .{ .from = from };
        if (d.outcome != .failed) return;
    }
    w.known.failed(io, d.route.host(), d.route.port, from);
}

/// `d` is of no more use to the one who joined or began it.
pub fn leave(w: *Ways, io: Io, pool: *Pool, d: *Dial) void {
    const is_last = last: {
        var held = w.state.acquireUncancelable(io);
        defer held.deinit(io);
        d.holders -= 1;
        break :last d.holders == 0;
    };
    if (!is_last) return;
    if (d.outcome == .shared) pool.unshare(io, d.outcome.shared);
    d.destroy(w.known.gpa);
}

/// The task of a dial.
fn run(w: *Ways, io: Io, means: Means, d: *Dial, leads: Leads) void {
    w.settle(io, d, connect(io, means, d, leads));
    w.leave(io, means.pool, d);
}

fn settle(w: *Ways, io: Io, d: *Dial, outcome: Outcome) void {
    const without = without: {
        var held = w.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        d.outcome = outcome;
        _ = s.dials.swapRemove(std.mem.findScalar(*Dial, s.dials.items, d).?); // `enlist` put it there
        d.settled.broadcast(io);
        break :without d.without;
    };
    switch (outcome) {
        .shared => w.known.worked(io, d.route.host(), d.route.port),
        .failed => if (without) |it| w.known.failed(io, d.route.host(), d.route.port, it.from),
        .under_way, .nothing => {},
    }
}

fn connect(io: Io, means: Means, d: *Dial, leads: Leads) Outcome {
    const context = means.context;
    const by = span.after(Io.Clock.awake.now(io), longest);
    if (d.goal == null) {
        var records = dial.records(context.gpa, io, d.route.host(), d.route.port, .{ .resolver = context.resolve(), .timeout = longest }) catch |err| {
            // That is no word on HTTP/3.
            if (err == error.Canceled) io.recancel();
            return .nothing;
        };
        defer if (records) |*binding| binding.deinit(context.gpa);
        d.goal = Goal.of(context, &d.route, leads, if (records) |*binding| binding else null) catch return .nothing;
    }
    const goal = if (d.goal) |*g| g else return .nothing;
    if (!(means.pool.reserve(io, &d.route) catch false)) return .nothing;
    const h = means.engine.connect(means.kept, context, io, &d.route, .{ .deadline = by, .to = goal.target(), .ech = goal.ech }) catch |err| {
        means.pool.closed(io, &d.route);
        if (err == error.Canceled) {
            io.recancel();
            return .nothing;
        }
        if (context.observer) |o| o.emit(.{ .http3_failed = .{ .host = d.route.host(), .port = d.route.port, .error_name = @errorName(err) } });
        return switch (err) {
            // None of these says anything of the server or of the way there.
            error.OutOfMemory, error.ConcurrencyUnavailable, error.SocketFailed => .nothing,
            else => .failed,
        };
    };
    if (goal.is_alternative) h.alternative = .of(goal.host.constItems(), goal.port);
    // The dial's own use, until nobody holds it: a pool that keeps nothing idle
    // would close the connection before the request it was made for has it.
    h.users.store(.fromRaw(1), .monotonic);
    means.pool.share(io, h) catch {
        h.users.store(.fromRaw(0), .monotonic);
        means.pool.close(io, .{ .shared = h });
        return .nothing;
    };
    return .{ .shared = h };
}
