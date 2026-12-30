//! TCP connections to a host by name or address: the name looked up, its
//! addresses raced by Happy Eyeballs (RFC 8305), the socket tuned, all
//! within one deadline; and connections to a Unix socket.
//!
//! Attempts start one at a time, the families alternating from the one the
//! resolver put first, each `attempt_delay` after the last or at once when
//! the last fails; the first to connect wins and the rest are canceled. A
//! host whose IPv6 path is broken costs a quarter second, not a timeout,
//! and a healthy one is not hit with a connection per address. With a
//! local address only the addresses of its family are tried.
//!
//! The socket's options, its local address and its interface are
//! reactor's (`reactor.net.connect`), set before the connect; a refused
//! option is the same for every address and is returned at once, named.
//!
//! An `https` origin is dialed as its HTTPS records say, when the resolver
//! reads them (`dialHttps`): the endpoints they name, in their order, then
//! the origin itself.
//!
//! The deadline is reactor's: every attempt is a `net.connect` that ends at
//! it. A runtime keeps it in the kernel, so one address is dialed on the
//! caller's own task with nothing beside it. Any other `Io` races the
//! attempt against a sleep as a task of its own; with no task to spare the
//! attempt runs unbounded, and the result says so.

const std = @import("std");
const aegis = @import("aegis");
const reactor = @import("reactor");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Allocator = std.mem.Allocator;
const Resolver = @import("Resolver.zig");
const OwnedStream = @import("stream.zig").Owned;
const span = @import("../span.zig");

/// The most addresses of a name that are tried.
pub const max_addresses = reactor.net.max_addresses;

/// How connections are made.
pub const Options = struct {
    /// The socket's options, set before it connects: Nagle's algorithm off
    /// unless asked otherwise.
    socket: reactor.net.SocketOptions = .{ .nodelay = true },
    /// Connect from this address (its port 0 for any), and so only to
    /// addresses of its family.
    local_address: ?IpAddress = null,
    /// Send through this interface only.
    interface: Io.net.Interface = .none,
    /// The name's lookup and every attempt, together.
    timeout: ?Io.Duration = null,
    /// What looks names up.
    resolver: Resolver = .system,
    /// How long an attempt runs alone before the next address is tried
    /// beside it: RFC 8305's recommended Connection Attempt Delay.
    attempt_delay: Io.Duration = .fromMilliseconds(250),
};

/// A connected stream, and what it took.
pub const Dialed = struct {
    /// The stream, with its one owner: `stream.deinit(io)` closes it, and
    /// `stream.borrow()` reaches it.
    stream: OwnedStream,
    /// The address connected to; null for a Unix socket. (A connected
    /// stream's own `socket.address` is the local end.)
    peer: ?IpAddress = null,
    /// How long the name's lookup took; zero for an address.
    lookup: Io.Duration = .zero,
    /// How many addresses the name had.
    addresses: u8 = 1,
};

/// Why no connection was made: the lookup's failure as
/// `Resolver.lookup` names it (`UnknownHostName`, `NoAddressReturned`,
/// `NameServerFailure`, ...), or the connection's.
pub const DialError = Resolver.LookupError || error{
    /// A Unix socket's or a named pipe's path names no file: no server has
    /// made it there. A path, not a host name, so no lookup failed.
    FileNotFound,
    /// Every address refused or failed.
    ConnectionFailed,
    /// The system has no such socket option, or refuses its value.
    OptionUnsupported,
    /// Every address was refused to this process: an option, the local
    /// address or the interface it may not have, or a firewall rule.
    AccessDenied,
    /// The name has no address of the local address's family.
    AddressFamilyMismatch,
    /// A named pipe asked for on a system that has none: Windows' alone.
    NamedPipeUnsupported,
};

/// Connect to `host` on `port`.
pub fn dial(io: Io, host: []const u8, port: u16, options: Options) DialError!Dialed {
    return dialBy(io, .{ .host = host, .port = port }, options, endOf(options.timeout, Io.Clock.awake.now(io)));
}

/// Connect to `target`, the lookup and every attempt ending at `deadline`.
fn dialBy(io: Io, target: Target, options: Options, deadline: Io.Timeout) DialError!Dialed {
    var ordered: [max_addresses]IpAddress = undefined;
    const found = try candidates(io, target, options, deadline, &ordered);
    var connected = try connectAny(io, found.addresses, aegis.units.clampSpan(options.attempt_delay), deadline, .of(options));
    return .{
        .stream = connected.stream.move(),
        .peer = connected.address,
        .lookup = found.lookup,
        .addresses = found.known,
    };
}

/// Where a dial's attempts go.
pub const Candidates = struct {
    /// The addresses to try, in their order (`interleave`): those of the local
    /// address's family alone, where there is one.
    addresses: []const IpAddress,
    /// How many the name had.
    known: u8,
    /// How long its lookup took; zero for an address.
    lookup: Io.Duration,
};

/// Where a connection goes.
pub const Target = struct {
    /// A name or an address, without IPv6 brackets.
    host: []const u8,
    port: u16,
    /// What stands in for the addresses of a name that has none.
    hints: []const IpAddress = &.{},

    /// The endpoint of `record`, of an origin on `port`: its hints in `room`.
    pub fn of(record: *const Resolver.Binding.Record, port: u16, room: *[max_addresses]IpAddress) Target {
        const on = record.service.port() orelse port;
        return .{ .host = record.target, .port = on, .hints = hintsOf(record.service, on, room) };
    }
};

/// Look `target`'s host up and put what to connect to into `out`, no later than
/// `deadline`: the first half of a dial, for whatever is connected then.
pub fn candidates(io: Io, target: Target, options: Options, deadline: Io.Timeout, out: *[max_addresses]IpAddress) DialError!Candidates {
    var storage: [max_addresses]IpAddress = undefined;
    const literal = reactor.net.literal(target.host, target.port) != null;
    const looking = Io.Clock.awake.now(io);
    // Resolver.lookup's contract returns the part of `out` it wrote; a resolver is any implementor's, behind a function pointer
    const addresses = options.resolver.lookup(io, target.host, target.port, null, &storage, deadline) catch |err| switch (err) {
        // The name has no address: the service's hints stand in. Every
        // other failure, a cancel first, is the dial's.
        error.UnknownHostName, error.NoAddressReturned => if (target.hints.len != 0) target.hints else return err,
        else => |e| return e,
    };
    const lookup: Io.Duration = if (literal) .zero else span.since(io, looking);
    var same: [max_addresses]IpAddress = undefined;
    const usable = if (options.local_address) |local| ofFamily(addresses, local, &same) else addresses;
    if (usable.len == 0) return error.AddressFamilyMismatch;
    return .{
        .addresses = interleave(usable, out),
        .known = @intCast(addresses.len), // safe: a lookup keeps at most `max_addresses`, 32
        .lookup = lookup,
    };
}

/// Where `timeout`, counted from `started`, ends: the one deadline a
/// dial's steps share. `.none` for no limit.
fn endOf(timeout: ?Io.Duration, started: Io.Timestamp) Io.Timeout {
    const t = timeout orelse return .none;
    return .{ .deadline = .{ .raw = span.after(started, t), .clock = .awake } };
}

/// Whether `deadline`, as `endOf` made it, is behind.
fn passed(io: Io, deadline: Io.Timeout) bool {
    return switch (deadline) {
        .none => false,
        .deadline => |d| !span.before(Io.Clock.awake.now(io), d.raw),
        .duration => aegis.assert.never("`endOf` makes a deadline of every limit"),
    };
}

/// What an `https` origin's dial needs to know of the connection.
pub const Https = struct {
    /// The protocols the connection may offer by ALPN: an endpoint that
    /// speaks none of them is passed over.
    protocols: []const []const u8,
    /// Whether the connection takes an endpoint's ECH config. When one an
    /// endpoint the connection can use publishes cannot be reached, the
    /// origin is not dialed bare in its place, which would show the name
    /// ECH hides.
    ech: bool,
    records: Records = .asked_for,

    /// Where the origin's records come from.
    pub const Records = union(enum) {
        /// The dial asks the resolver for them.
        asked_for,
        /// The caller did (`records`), and this is the answer: null where the
        /// origin has none.
        given: ?*const Resolver.Binding,
    };
};

/// The HTTPS records of the `https` origin `host` on `port`, which the caller
/// frees: null when it has none, or the resolver reads none. For one that chooses
/// by them before it dials.
pub fn records(gpa: Allocator, io: Io, host: []const u8, port: u16, options: Options) HttpsError!?Resolver.Binding {
    return serviceWithin(options.resolver, gpa, io, host, port, endOf(options.timeout, Io.Clock.awake.now(io)));
}

/// A connection to an `https` origin, and the endpoint it reached.
pub const DialedHttps = struct {
    dialed: Dialed,
    /// The origin's records, which the caller frees; null when it has none, and
    /// where the caller gave them.
    binding: ?Resolver.Binding,
    /// The record whose endpoint was reached, in `binding` or in those given;
    /// null when the origin was dialed as it is.
    record: ?*const Resolver.Binding.Record,
};

/// Connect to the `https` origin `host` on `port` as its HTTPS records say,
/// when the resolver reads them (RFC 9460 §3, §7): each record in turn that
/// speaks one of `https.protocols`, at its target and port, the target's
/// addresses or else its hints; then, when every one failed and none of
/// them publishes ECH, the origin as it is. The records' lookup, where they are
/// not given, and every attempt share `options.timeout`.
pub fn dialHttps(gpa: Allocator, io: Io, host: []const u8, port: u16, https: Https, options: Options) HttpsError!DialedHttps {
    const started = Io.Clock.awake.now(io);
    const deadline = endOf(options.timeout, started);
    var found: ?Resolver.Binding = null;
    errdefer if (found) |*b| b.deinit(gpa);
    const binding: ?*const Resolver.Binding = switch (https.records) {
        .given => |given| given,
        .asked_for => asked: {
            found = try serviceWithin(options.resolver, gpa, io, host, port, deadline);
            break :asked if (found) |*b| b else null;
        },
    };
    const looked: Io.Duration = span.since(io, started);
    var reliant = false;
    var last: HttpsError = error.ConnectionFailed;
    if (binding) |b| for (b.records) |*record| {
        if (!speaksAny(record.service, https.protocols)) continue;
        if (https.ech and record.service.ech() != null) reliant = true;
        var hints: [max_addresses]IpAddress = undefined;
        var dialed = dialBy(io, .of(record, port, &hints), options, deadline) catch |err| switch (err) {
            error.Canceled => return err,
            else => {
                // The deadline is every record's; a connect the system gave
                // up on by itself is this one's.
                if (err == error.TimedOut and passed(io, deadline)) return err;
                last = err;
                continue;
            },
        };
        dialed.lookup = span.sum(looked, dialed.lookup);
        return .{ .dialed = dialed, .binding = found, .record = record };
    };
    if (reliant) return last;
    var dialed = try dialBy(io, .{ .host = host, .port = port }, options, deadline);
    dialed.lookup = span.sum(looked, dialed.lookup);
    if (found) |*b| b.deinit(gpa);
    return .{ .dialed = dialed, .binding = null, .record = null };
}

/// Why an `https` origin could not be reached.
pub const HttpsError = DialError || Allocator.Error;

fn speaksAny(s: @import("uplink.wire").dns.Service, protocols: []const []const u8) bool {
    for (protocols) |p| if (s.speaks(p)) return true;
    return false;
}

/// A record's address hints on `port`, IPv6 first, as many of each family as
/// `Resolver.Room` gives it.
fn hintsOf(s: @import("uplink.wire").dns.Service, port: u16, out: *[max_addresses]IpAddress) []const IpAddress {
    const six = s.ipv6Hints();
    const four = s.ipv4Hints();
    const kept: Resolver.Room = .of(six.len / 16, four.len / 4, out.len);
    for (out[0..kept.first], 0..) |*a, i| a.* = .{ .ip6 = .{ .bytes = six[16 * i ..][0..16].*, .port = port } };
    for (out[kept.first..][0..kept.other], 0..) |*a, i| a.* = .{ .ip4 = .{ .bytes = four[4 * i ..][0..4].*, .port = port } };
    return out[0 .. kept.first + kept.other];
}

/// The service binding's lookup, given up at `deadline` as
/// `Resolver.lookup` gives up an address's: refused with
/// `ConcurrencyUnavailable` when no task can be had, never run unbounded.
fn serviceWithin(r: Resolver, gpa: Allocator, io: Io, host: []const u8, port: u16, deadline: Io.Timeout) HttpsError!?Resolver.Binding {
    if (!r.readsServices()) return null;
    if (deadline == .none) return serviceNow(r, gpa, io, host, port);
    const Race = union(enum) {
        found: HttpsError!?Resolver.Binding,
        expired: Io.Cancelable!void,
    };
    var buffer: [2]Race = undefined;
    var race: Io.Select(Race) = .init(io, &buffer);
    defer while (race.cancel()) |late| switch (late) {
        .found => |result| {
            var found = result catch null;
            if (found) |*b| b.deinit(gpa);
        },
        .expired => {},
    };
    // The timer first: a lookup is started only once its bound is kept.
    race.concurrent(.expired, Io.Timeout.sleep, .{ deadline, io }) catch return error.ConcurrencyUnavailable;
    race.concurrent(.found, serviceNow, .{ r, gpa, io, host, port }) catch return error.ConcurrencyUnavailable;
    return switch (try race.await()) {
        .found => |result| result,
        .expired => |result| if (result) |_| error.TimedOut else |err| err,
    };
}

fn serviceNow(r: Resolver, gpa: Allocator, io: Io, host: []const u8, port: u16) HttpsError!?Resolver.Binding {
    return r.service(gpa, io, host, port);
}

/// Connect to the Unix socket at `path`, within `options.timeout`; the
/// socket options for TCP do not apply.
///
/// A Unix socket's connect takes no timeout, so with one the attempt is raced
/// against a sleep as a task of its own; with no task to spare it is refused
/// with `ConcurrencyUnavailable` before it starts, never run unbounded.
pub fn dialUnix(io: Io, path: []const u8, options: Options) DialError!Dialed {
    const limit = options.timeout orelse return unixNow(io, path);
    const Race = union(enum) {
        connected: DialError!Dialed,
        expired: Io.Cancelable!void,
    };
    var buffer: [2]Race = undefined;
    var race: Io.Select(Race) = .init(io, &buffer);
    defer while (race.cancel()) |late| switch (late) {
        // A late dial that connected has its stream closed; one that failed
        // made none.
        .connected => |result| if (result catch null) |d| {
            var unclaimed = d;
            unclaimed.stream.deinit(io);
        },
        .expired => {},
    };
    // The timer first: the attempt is started only once its bound is kept.
    race.concurrent(.expired, Io.sleep, .{ io, aegis.units.clampSpan(limit), .awake }) catch return error.ConcurrencyUnavailable;
    race.concurrent(.connected, unixNow, .{ io, path }) catch return error.ConcurrencyUnavailable;
    return switch (try race.await()) {
        .connected => |result| result,
        .expired => |result| if (result) |_| error.TimedOut else |err| err,
    };
}

/// Connect to the Windows named pipe at `path` (`\\.\pipe\<name>`),
/// waiting for a free instance of a busy one within `options.timeout`;
/// the socket options do not apply. Elsewhere `NamedPipeUnsupported`.
pub fn dialPipe(io: Io, path: []const u8, options: Options) DialError!Dialed {
    const timeout: Io.Timeout = if (options.timeout) |t| span.within(t) else .none;
    var file = reactor.net.connectPipe(io, path, .{ .timeout = timeout }) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.NamedPipeUnsupported => error.NamedPipeUnsupported,
        error.InvalidPipeName => error.InvalidHostName,
        // No server has made it, as a Unix socket's missing path is.
        error.FileNotFound => error.FileNotFound,
        error.AccessDenied => error.AccessDenied,
        error.Timeout => error.TimedOut,
        error.Unexpected => error.ConnectionFailed,
    };
    var pipe: Io.File = undefined;
    file.take(&pipe);
    return .{ .stream = .init(.ofPipe(pipe)) };
}

fn unixNow(io: Io, path: []const u8) DialError!Dialed {
    const address = Io.net.UnixAddress.init(path) catch return error.InvalidHostName;
    var connected = reactor.net.connectUnix(io, &address) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.FileNotFound, error.NotDir => error.FileNotFound,
        // Past the room this system's socket address has.
        error.NameTooLong => error.InvalidHostName,
        else => error.ConnectionFailed,
    };
    var stream: Io.net.Stream = undefined;
    connected.take(&stream);
    return .{ .stream = .init(.ofUnix(stream)) };
}

/// The addresses of `local`'s family, in their order.
fn ofFamily(addresses: []const IpAddress, local: IpAddress, out: []IpAddress) []IpAddress {
    var n: usize = 0;
    for (addresses) |a| if (std.meta.activeTag(a) == std.meta.activeTag(local)) {
        out[n] = a;
        n += 1;
    };
    return out[0..n];
}

/// The addresses in Happy Eyeballs order (RFC 8305 §4): the resolver's
/// order within each family, the families alternating from the first's.
pub fn interleave(addresses: []const IpAddress, out: []IpAddress) []IpAddress {
    aegis.assert.invariant(out.len >= addresses.len, "out.len >= addresses.len");
    if (addresses.len == 0) return out[0..0];
    const first = std.meta.activeTag(addresses[0]);
    var a: usize = 0;
    var b: usize = 0;
    var n: usize = 0;
    var want_first = true;
    while (n < addresses.len) : (want_first = !want_first) {
        const index = if (want_first) &a else &b;
        while (index.* < addresses.len and (std.meta.activeTag(addresses[index.*]) == first) != want_first) index.* += 1;
        if (index.* == addresses.len) continue;
        out[n] = addresses[index.*];
        index.* += 1;
        n += 1;
    }
    return out[0..n];
}

/// The first of `addresses` to accept a connection, tried in order, each
/// `delay` after the one before or at once when it failed, every attempt
/// ending at `deadline`. Those no task could be found for are tried one
/// after another once the racing ones have failed.
/// A connection, and the address it went to.
const Won = struct {
    stream: OwnedStream,
    address: IpAddress,
};

/// What every attempt's socket is made with.
const Local = struct {
    socket: reactor.net.SocketOptions,
    address: ?IpAddress,
    interface: Io.net.Interface,

    fn of(o: Options) Local {
        return .{ .socket = o.socket, .address = o.local_address, .interface = o.interface };
    }
};

/// Why the attempts failed, as they went: an attempt refused to this
/// process counts toward `AccessDenied` only while every one is.
const Failures = struct {
    timed_out: bool = false,
    attempts: usize = 0,
    denied: usize = 0,

    /// Count one attempt's failure: an error to return at once, or null to
    /// try on.
    fn add(f: *Failures, err: reactor.net.ConnectError) ?DialError {
        f.attempts += 1;
        switch (err) {
            error.Canceled => return error.Canceled,
            // The same for every address: the socket's, not the peer's.
            error.OptionUnsupported => return error.OptionUnsupported,
            // No task to keep the timeout: this side's, the same for every
            // address, never a peer that failed.
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
            error.Timeout => f.timed_out = true,
            error.AccessDenied => f.denied += 1,
            else => {},
        }
        return null;
    }

    fn result(f: Failures) DialError {
        if (f.timed_out) return error.TimedOut;
        if (f.attempts > 0 and f.denied == f.attempts) return error.AccessDenied;
        return error.ConnectionFailed;
    }
};

fn connectAny(io: Io, addresses: []const IpAddress, delay: Io.Duration, deadline: Io.Timeout, local: Local) DialError!Won {
    aegis.assert.invariant(addresses.len <= max_addresses, "addresses.len <= max_addresses");
    var failures: Failures = .{};
    if (addresses.len == 1) return connectOne(io, addresses[0], deadline, local) catch |err| return failures.add(err) orelse failures.result();
    const Event = Attempts.Event;
    // Every attempt arms at most one delay.
    var buffer: [2 * max_addresses]Event = undefined;
    var race: Io.Select(Event) = .init(io, &buffer);
    defer while (race.cancel()) |late| switch (late) {
        // A late dial that connected has its stream closed; one that failed
        // made none.
        .connected => |result| if (result catch null) |c| {
            var unclaimed = c;
            unclaimed.stream.deinit(io);
        },
        .waited => {},
    };
    var state: Attempts = .{ .race = &race, .io = io, .addresses = addresses, .delay = delay, .deadline = deadline, .local = local };
    state.startNext();
    while (state.running > 0) {
        switch (try race.await()) {
            .connected => |result| {
                state.running -= 1;
                if (result) |connected| return connected else |err| if (failures.add(err)) |now| return now;
                state.startNext();
            },
            // A delay outrun by a failure is stale: the start that
            // followed the failure armed its own.
            .waited => |result| if ((result catch return error.Canceled) == state.started) state.startNext(),
        }
    }
    for (addresses[state.started..]) |address| {
        if (connectOne(io, address, deadline, local)) |connected| return connected else |err| if (failures.add(err)) |now| return now;
    }
    return failures.result();
}

/// The racing attempts of `connectAny`.
const Attempts = struct {
    race: *Io.Select(Event),
    io: Io,
    addresses: []const IpAddress,
    delay: Io.Duration,
    deadline: Io.Timeout,
    local: Local,
    started: usize = 0,
    running: usize = 0,
    /// False once a task could not be had: the rest go in turn.
    spare: bool = true,

    const Event = union(enum) {
        connected: reactor.net.ConnectError!Won,
        /// The delay armed when this many attempts had started.
        waited: Io.Cancelable!usize,
    };

    /// Start the next attempt, and the delay before the one after it.
    fn startNext(a: *Attempts) void {
        if (!a.spare or a.started == a.addresses.len) return;
        a.race.concurrent(.connected, connectOne, .{ a.io, a.addresses[a.started], a.deadline, a.local }) catch {
            a.spare = false;
            return;
        };
        a.started += 1;
        a.running += 1;
        if (a.started < a.addresses.len) {
            // With no task for the delay, the rest go in turn, the next when
            // this one fails.
            a.race.concurrent(.waited, waitFor, .{ a.io, a.delay, a.started }) catch {
                a.spare = false;
            };
        }
    }
};

fn waitFor(io: Io, delay: Io.Duration, armed_at: usize) Io.Cancelable!usize {
    try io.sleep(delay, .awake);
    return armed_at;
}

fn connectOne(io: Io, address: IpAddress, deadline: Io.Timeout, local: Local) reactor.net.ConnectError!Won {
    var c = try reactor.net.connect(io, &address, .{ .timeout = deadline, .socket = local.socket, .local_address = local.address, .interface = local.interface });
    var stream: Io.net.Stream = undefined;
    c.stream.take(&stream);
    return .{ .stream = .init(.ofSocket(stream)), .address = address };
}

const expect = @import("shakedown").expect;

test "a refused option ends the dial at once, named, and AccessDenied is named only when every address was denied" {
    var once: Failures = .{};
    try expect.equal(@as(?DialError, error.OptionUnsupported), once.add(error.OptionUnsupported));
    var denied: Failures = .{};
    try expect.equal(@as(?DialError, null), denied.add(error.AccessDenied));
    try expect.equal(@as(?DialError, null), denied.add(error.AccessDenied));
    try expect.equal(error.AccessDenied, denied.result());
    var mixed: Failures = .{};
    _ = mixed.add(error.AccessDenied);
    _ = mixed.add(error.ConnectionRefused);
    try expect.equal(error.ConnectionFailed, mixed.result());
}
