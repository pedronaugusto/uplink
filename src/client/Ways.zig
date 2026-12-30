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
const Networks = @import("../net/Networks.zig");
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
    /// Where neither names a place, the origin itself is tried.
    is_guessed: bool = false,
    /// Requests may go ahead of its handshake (`Ways.goesAhead`).
    is_early: bool = false,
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
    /// Private: whether requests may go ahead of its handshake, and the connection
    /// they go on, from when they may until it is over or came to nothing.
    is_early: bool,
    ahead: ?*Multiplexed = null,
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
    /// The addresses of its name it does not go to.
    passes_over: Networks = .none,

    /// Where the origin's `records` lead, or else the place it `said`, or the
    /// origin itself where it `is_guessed`; null for nowhere.
    fn of(context: *const Context, route: *const Route, said: ?Alternatives.Place, is_guessed: bool, records: ?*const Resolver.Binding) Allocator.Error!?Goal {
        const hides = context.tls.ech != .off;
        var shows = false;
        if (records) |binding| for (binding.records) |*record| {
            const configs = if (hides) record.service.ech() else null;
            if (configs != null) shows = true;
            if (!record.service.speaks("h3")) continue;
            var goal: Goal = .{ .host = (Route.Host.fromSlice(record.target) catch null) orelse continue, .port = route.port };
            const to: dial.Target = .of(record, route.port, &goal.hints);
            goal.port = to.port;
            goal.hint_count = to.hints.len;
            if (configs) |list| goal.ech = try context.gpa.dupe(u8, list);
            return goal;
        };
        // `Alt-Svc` brings no config, so the name the record hides would show.
        if (shows) return null;
        const place = if (said) |*named| named else return if (is_guessed) .{ .host = route.host_name, .port = route.port } else null;
        const host = Route.Host.fromSlice(if (place.host().len == 0) route.host() else place.host()) catch return null;
        return .{ .host = host, .port = place.port, .is_alternative = true, .passes_over = if (place.may_be_near) .none else Alternatives.near };
    }

    fn target(goal: *const Goal) dial.Target {
        return .{ .host = goal.host.constItems(), .port = goal.port, .hints = goal.hints[0..goal.hint_count] };
    }

    /// Have the requests on `h`, which is made to here, say where they go.
    fn names(goal: *const Goal, h: *Multiplexed) void {
        if (goal.is_alternative) h.alternative = .of(goal.host.constItems(), goal.port);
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
        .given => |records| (Goal.of(context, route, leads.said, leads.is_guessed, records) catch return null) orelse return null,
    };
    const d = context.gpa.create(Dial) catch {
        if (goal) |*g| g.deinit(context.gpa);
        return null;
    };
    d.* = .{ .route = route.*, .goal = goal, .tcp_at = span.after(Io.Clock.awake.now(io), head_start), .holders = 2, .is_early = leads.is_early };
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

/// The connection of `d` for a request to go on ahead of its handshake, with
/// `Stream.Opens.early`, waited for no longer than `until`: its own use of it,
/// which `takeOver` or `giveBack` ends. Null where there is none.
pub fn goesAhead(w: *Ways, io: Io, d: *Dial, until: ?Io.Timestamp) Io.Cancelable!?*Multiplexed {
    const timeout: Io.Timeout = if (until) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else .none;
    var held = try w.state.acquire(io);
    defer held.deinit(io);
    while (d.is_early and d.outcome == .under_way and d.ahead == null) held.wait(&d.settled, io, timeout) catch |err| switch (err) {
        error.Canceled => |e| return e,
        error.Timeout, error.WaiterLimit => break,
    };
    const h = d.ahead orelse return null;
    _ = h.users.fetchAddWrapping(.fromRaw(1), .monotonic);
    return h;
}

/// Whether `h`, which `goesAhead` gave, is the pool's now: the use of it is then
/// one as `Pool.look` gives.
pub fn takeOver(w: *Ways, io: Io, d: *Dial, h: *Multiplexed) bool {
    var held = w.state.acquireUncancelable(io);
    defer held.deinit(io);
    return d.outcome == .shared and d.outcome.shared == h;
}

/// End the use of `h` that `goesAhead` gave.
pub fn giveBack(w: *Ways, io: Io, pool: *Pool, d: *Dial, h: *Multiplexed) void {
    const is_last: ?bool = last: {
        var held = w.state.acquireUncancelable(io);
        defer held.deinit(io);
        if (d.outcome == .shared and d.outcome.shared == h) break :last null;
        break :last h.users.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(1));
    };
    // One its dial is done with is the pool's no more.
    if (is_last) |last| {
        if (last) h.close(io);
    } else pool.unshare(io, h);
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
    w.settle(io, d, w.connect(io, means, d, leads));
    w.leave(io, means.pool, d);
}

fn settle(w: *Ways, io: Io, d: *Dial, outcome: Outcome) void {
    const without = without: {
        var held = w.state.acquireUncancelable(io);
        defer held.deinit(io);
        const s = held.value();
        d.outcome = outcome;
        d.ahead = null;
        _ = s.dials.swapRemove(std.mem.findScalar(*Dial, s.dials.items, d).?); // `enlist` put it there
        d.settled.broadcast(io);
        break :without d.without;
    };
    switch (outcome) {
        // That it works a response says, and no handshake.
        .shared, .under_way => {},
        .nothing => w.known.cameToNothing(io, d.route.host(), d.route.port),
        .failed => if (without) |it| w.known.failed(io, d.route.host(), d.route.port, it.from),
    }
}

/// What the engine tells of the connection it makes for a dial.
const Ahead = struct {
    early: Engine.Early = .{ .givenFn = given, .takenBackFn = takenBack },
    ways: *Ways,
    dial: *Dial,

    fn given(e: *Engine.Early, io: Io, h: *Multiplexed) void {
        const a: *Ahead = @alignCast(@fieldParentPtr("early", e)); // safe: this function is installed only on an Ahead's field
        // The requests that go on it now name it.
        a.dial.goal.?.names(h); // the connection was made to it
        a.tell(io, h);
    }

    fn takenBack(e: *Engine.Early, io: Io, _: *Multiplexed) void {
        const a: *Ahead = @alignCast(@fieldParentPtr("early", e)); // safe: as above
        a.tell(io, null);
    }

    fn tell(a: *Ahead, io: Io, h: ?*Multiplexed) void {
        var held = a.ways.state.acquireUncancelable(io);
        defer held.deinit(io);
        a.dial.ahead = h;
        // One that came to nothing is given once: nobody waits for another.
        if (h == null) a.dial.is_early = false;
        a.dial.settled.broadcast(io);
    }
};

fn connect(w: *Ways, io: Io, means: Means, d: *Dial, leads: Leads) Outcome {
    const context = means.context;
    const by = span.after(Io.Clock.awake.now(io), longest);
    if (d.goal == null) {
        var records = dial.records(context.gpa, io, d.route.host(), d.route.port, .{ .resolver = context.resolve(), .timeout = longest }) catch |err| {
            // That is no word on HTTP/3.
            if (err == error.Canceled) io.recancel();
            return .nothing;
        };
        defer if (records) |*binding| binding.deinit(context.gpa);
        d.goal = Goal.of(context, &d.route, leads.said, leads.is_guessed, if (records) |*binding| binding else null) catch return .nothing;
    }
    const goal = if (d.goal) |*g| g else return .nothing;
    if (!(means.pool.reserve(io, &d.route) catch false)) return .nothing;
    var ahead: Ahead = .{ .ways = w, .dial = d };
    const h = means.engine.connect(means.kept, context, io, &d.route, .{ .deadline = by, .to = goal.target(), .ech = goal.ech, .passes_over = goal.passes_over, .early = if (leads.is_early) &ahead.early else null }) catch |err| {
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
    // Not again: the requests that went ahead read it.
    if (h.alternative.slice().len == 0) goal.names(h);
    // The one use it comes with is the dial's own, until nobody holds that: a pool
    // that keeps nothing idle would close the connection before the request it was
    // made for has it.
    means.pool.share(io, h) catch {
        if (h.users.fetchSubWrapping(.fromRaw(1), .acq_rel).eql(.fromRaw(1))) h.close(io);
        means.pool.closed(io, &d.route);
        return .nothing;
    };
    return .{ .shared = h };
}

const testing = std.testing;
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("uplink.wire");
const test_io = @import("../testing/io.zig");

/// The ways of a client whose HTTP/3 connections go as `engine` has it.
const Try = struct {
    io: Io,
    ways: Ways,
    context: Context,
    pool: Pool,
    kept: Engine.Kept,
    route: Route,
    engine: *const Engine,

    fn start(t: *Try, io: Io, engine: *const Engine) !void {
        t.* = .{
            .io = io,
            .ways = .init(testing.allocator),
            .context = .init(testing.allocator, .{ .max_free_buffers = 4 }),
            .pool = .init(testing.allocator, .{}),
            .kept = .init(null),
            .route = try .init(true, "a.example", 443, null),
            .engine = engine,
        };
        t.route.protocol = .h3;
        t.says("a.example", "h3=\":1\"");
    }

    fn stop(t: *Try) void {
        t.ways.deinit(t.io);
        t.pool.deinit(t.io);
        t.context.deinit(t.io);
    }

    fn says(t: *Try, host: []const u8, value: []const u8) void {
        const headers: wire.fields.Headers = .init(&.{.{ .name = "Alt-Svc", .value = value }});
        t.ways.known.learn(t.io, host, 443, &headers, null);
    }

    fn known(t: *Try) Alternatives.Answer {
        return t.ways.known.of(t.io, "a.example", 443);
    }

    fn dialOn(t: *Try, io: Io) ?*Dial {
        const means: Means = .{ .engine = t.engine, .kept = &t.kept, .context = &t.context, .pool = &t.pool };
        return t.ways.begin(io, means, &t.route, .{ .said = t.known().said, .records = .{ .given = null } });
    }
};

/// An engine that makes none, for `err`; for a cancel, once it is canceled.
fn failing(comptime err: Engine.Error) *const Engine {
    return &struct {
        const engine: Engine = .{ .connectFn = refuse, .endFn = nothingKept };

        fn refuse(_: *Engine.Kept, _: *Context, io: Io, _: *const Route, _: Engine.Options) Engine.Error!*Multiplexed {
            if (err == error.Canceled) try io.sleep(aegis.units.Duration(.second, u32).literal("1h").toIoDuration(), .awake);
            return err;
        }

        fn nothingKept(_: *Engine.Kept, _: *Context, _: Io) void {}
    }.engine;
}

test "only what tells of the server or of the way there counts against HTTP/3, and only once TCP reached the origin" {
    try test_io.simulated(struct {
        const Case = struct { err: Engine.Error, counts: bool };

        fn inSim() !void {
            inline for ([_]Case{
                .{ .err = error.TimedOut, .counts = true },
                .{ .err = error.ConnectionFailed, .counts = true },
                .{ .err = error.TlsFailed, .counts = true },
                .{ .err = error.UnknownHostName, .counts = true },
                .{ .err = error.OutOfMemory, .counts = false },
                .{ .err = error.ConcurrencyUnavailable, .counts = false },
                .{ .err = error.SocketFailed, .counts = false },
            }) |case| {
                errdefer std.debug.print("{t}\n", .{case.err});
                var t: Try = undefined;
                try t.start(test_io.io(), failing(case.err));
                defer t.stop();
                const d = t.dialOn(t.io) orelse return error.NothingBegun;
                defer t.ways.leave(t.io, &t.pool, d);
                try testing.expect(try t.ways.wait(t.io, d, null));
                try expect.equal(false, t.known().rests);
                t.ways.wentWithout(t.io, d, null);
                try expect.equal(case.counts, t.known().rests);
                try expect.equal(!case.counts, t.known().came_to_nothing);
            }
        }
    }.inSim, .{});
}

test "a dial that is canceled counts for nothing, and requests share the one under way" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            try t.start(test_io.io(), failing(error.Canceled));
            defer t.stop();
            const d = t.dialOn(t.io) orelse return error.NothingBegun;
            defer t.ways.leave(t.io, &t.pool, d);
            const same = t.dialOn(t.io) orelse return error.NothingBegun;
            defer t.ways.leave(t.io, &t.pool, same);
            try testing.expect(d == same);
            try expect.equal(false, try t.ways.wait(t.io, d, d.tcp_at));
            t.ways.wentWithout(t.io, d, null);
            t.ways.tasks.cancel(t.io);
            try testing.expect(try t.ways.wait(t.io, d, null));
            try expect.equal(false, t.known().rests);
        }
    }.inSim, .{});
}

test "without a task for it no dial begins, and nothing is remembered" {
    try test_io.simulated(struct {
        const Taskless = shakedown.Layer(u8, .{ .groupConcurrent = refuse });

        fn refuse(_: ?*anyopaque, _: *Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }

        fn inSim() !void {
            var t: Try = undefined;
            try t.start(test_io.io(), failing(error.ConnectionFailed));
            defer t.stop();
            var taskless: Taskless = .init(t.io, 0);
            try testing.expect(t.dialOn(taskless.io()) == null);
            try testing.expect(t.ways.join(t.io, &t.route) == null);
            try expect.equal(false, t.known().rests);
        }
    }.inSim, .{});
}

test "a record goes before Alt-Svc, and a hidden name is shown to no place without a config" {
    try test_io.simulated(struct {
        fn inSim() !void {
            var t: Try = undefined;
            try t.start(test_io.io(), failing(error.ConnectionFailed));
            defer t.stop();
            const ech = "\x00\x05\x00\x02hi";
            const h3 = "\x00\x01\x00\x03\x02h3";
            const Case = struct { params: ?[]const u8, hides: bool = true, is_guessed: bool = false, host: ?[]const u8, port: u16 = 0, ech: ?[]const u8 = null };
            for ([_]Case{
                .{ .params = null, .host = "a.example", .port = 1 },
                .{ .params = h3, .host = "b.example", .port = 443 },
                .{ .params = h3 ++ "\x00\x03\x00\x02\x00\x07", .host = "b.example", .port = 7 },
                .{ .params = h3 ++ ech, .host = "b.example", .port = 443, .ech = "hi" },
                .{ .params = h3 ++ ech, .hides = false, .host = "b.example", .port = 443 },
                .{ .params = ech, .host = null },
                .{ .params = ech, .hides = false, .host = "a.example", .port = 1 },
                // What the origin said goes before a guess, and a guess shows no
                // hidden name either.
                .{ .params = null, .is_guessed = true, .host = "a.example", .port = 1 },
                .{ .params = ech, .is_guessed = true, .host = null },
            }) |case| {
                errdefer std.debug.print("{any}\n", .{case});
                t.context.tls.ech = if (case.hides) .published else .off;
                var binding: ?Resolver.Binding = if (case.params) |params| try Resolver.Binding.init(testing.allocator, &.{.{ .target = "b.example", .service = .{ .priority = 1, .target = "b.example", .params = params } }}) else null;
                defer if (binding) |*b| b.deinit(testing.allocator);
                var found = try Goal.of(&t.context, &t.route, t.known().said, case.is_guessed, if (binding) |*b| b else null);
                defer if (found) |*goal| goal.deinit(testing.allocator);
                const goal = if (found) |*g| g else {
                    try testing.expect(case.host == null);
                    continue;
                };
                try testing.expectEqualStrings(case.host orelse return error.LedSomewhere, goal.host.constItems());
                try expect.equal(case.port, goal.port);
                try expect.equal(case.params == null or (case.ech == null and std.mem.eql(u8, case.params.?, ech)), goal.is_alternative);
                if (case.ech) |list| try testing.expectEqualStrings(list, goal.ech orelse return error.NameShown) else try testing.expect(goal.ech == null);
            }
        }
    }.inSim, .{});
}
