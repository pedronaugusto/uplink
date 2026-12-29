//! A resolver that speaks DNS itself, over a transport: a stub that asks
//! the configured name servers over UDP, and over TCP when an answer is
//! truncated, or anything else that carries a DNS message, such as DNS
//! over HTTPS (`client.Doh`). It asks for a name's AAAA and A records, the
//! two at once when a task can be had, follows the CNAMEs in the answer,
//! and tries the search domains as `resolv.conf` orders them. `https`
//! answers a name's HTTPS records (RFC 9460).
//!
//! The system's lookup stays the default: a client takes a `Dns` only when
//! asked (`Options.resolver`).

const std = @import("std");
const expect = @import("shakedown").expect;
const sync = @import("../sync.zig");
const reactor = @import("reactor");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const aegis = @import("aegis");
const IpAddress = Io.net.IpAddress;
const dns = @import("uplink.wire").dns;
const span = @import("../span.zig");
const Resolver = @import("Resolver.zig");
const Timed = @import("Timed.zig");

const Dns = @This();

/// What carries the queries: a field of the type that does.
transport: *Transport,
/// The search domains and `ndots`; its slices must outlive the resolver.
config: dns.Config = .{},
/// Private: the resolver's functions.
resolving: Resolver.Interface = .{ .lookupFn = lookupFn, .serviceFn = serviceFn },

/// What carries a query to a server and its answer back: a field of the
/// type that carries it, which `exchangeFn` finds by `@fieldParentPtr`.
pub const Transport = struct {
    /// Send `query`, a whole message, and return the answer to it in
    /// `answer`, its id and question checked.
    exchangeFn: *const fn (io: Io, t: *Transport, query: []const u8, answer: []u8) ExchangeError![]u8,

    pub fn exchange(t: *Transport, io: Io, query: []const u8, answer: []u8) ExchangeError![]u8 {
        return t.exchangeFn(io, t, query, answer);
    }
};

/// Why a query got no answer: with several servers, why the last one asked
/// gave none.
pub const ExchangeError = ExchangeFailure || error{
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// nothing was asked.
    ConcurrencyUnavailable,
    /// The transport had no memory for the query or its answer.
    OutOfMemory,
    Canceled,
};

/// What went wrong with a query that was asked, each named apart, so that a
/// caller, and a test, can say which.
pub const ExchangeFailure = error{
    /// The transport has no server to ask.
    NoServers,
    /// The query is none a transport sends: shorter than a header, or
    /// longer than a query is.
    InvalidQuery,
    /// The query could not be sent: no socket could be had for it, or its
    /// send or its connection failed.
    SendFailed,
    /// Reading the answer failed, or the connection ended before it.
    ReceiveFailed,
    /// No answer to the query came before the timeout, and nothing else
    /// came either.
    TimedOut,
    /// Replies came, from another address than the server's or answering
    /// another question, and no answer to the query before the timeout.
    StrayReplies,
    /// What came back is no answer to the query: it does not parse as DNS,
    /// is longer than any DNS message, or answers another question.
    BadAnswer,
    /// The server refused the query: over HTTPS, a status other than 200,
    /// or a body that is not a DNS message.
    Refused,
};

pub fn resolver(d: *Dns) Resolver {
    return .{ .interface = &d.resolving };
}

/// The ids of queries: random, so an answer cannot be guessed.
fn queryId(io: Io) u16 {
    var bytes: [2]u8 = undefined;
    io.random(&bytes);
    return std.mem.readInt(u16, &bytes, .little);
}

/// What one name's question found.
const Found = union(enum) {
    /// Addresses, possibly none for this type.
    addresses: usize,
    /// The name does not exist: the next search domain is tried.
    no_name,
};

fn lookupFn(io: Io, interface: *Resolver.Interface, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) Resolver.LookupError![]IpAddress {
    const d: *Dns = @alignCast(@fieldParentPtr("resolving", interface));
    var candidates = d.config.candidates(host);
    var name_buf: [dns.max_name]u8 = undefined;
    // What a candidate that gave no address was, for when no other gives
    // one: a name with no record of the family asked for, or a server's
    // failure.
    var no_address = false;
    var server_failure = false;
    while (candidates.next(&name_buf)) |name| {
        const n = d.lookupName(io, name, port, family, out) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.InvalidName => return error.InvalidHostName,
            error.NoName => continue,
            // SERVFAIL, REFUSED or an unreadable answer is this name's own.
            error.NoAnswer => {
                server_failure = true;
                continue;
            },
            // No answer, and why: reactor's one name for them, as
            // `Resolver.lookup` gives it. The next name would wait as long
            // for the same servers.
            error.NoServers, error.InvalidQuery, error.SendFailed, error.ReceiveFailed, error.TimedOut, error.StrayReplies, error.BadAnswer, error.Refused => return error.NameServerFailure,
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
            error.OutOfMemory => return error.SystemResources,
        };
        if (n != 0) return out[0..n];
        // NOERROR with no record of the family asked for.
        no_address = true;
    }
    if (no_address) return error.NoAddressReturned;
    if (server_failure) return error.NameServerFailure;
    // NXDOMAIN for every name the search list made.
    return error.UnknownHostName;
}

/// A name's question failed: `NoAnswer` when a server answered with a
/// failure (SERVFAIL, REFUSED) or an answer whose records could not be read;
/// `ExchangeError` when no answer came, by why.
const NameError = ExchangeError || error{ InvalidName, NoName, NoAnswer };

/// `name`'s addresses, IPv6 first, into `out`, as many of each family as
/// `Resolver.Room` gives it; how many.
fn lookupName(d: *const Dns, io: Io, name: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) NameError!usize {
    if (family) |f| return switch (try d.ask(io, name, if (f == .ip6) .aaaa else .a, port, out)) {
        .addresses => |n| n,
        .no_name => error.NoName,
    };
    // AAAA beside A when a task can be had; one after the other otherwise.
    var v6: [reactor.net.max_addresses]IpAddress = undefined;
    const most = @min(out.len, v6.len);
    var aaaa_task = io.concurrent(ask, .{ d, io, name, dns.Type.aaaa, port, v6[0..most] }) catch null;
    // One family failing leaves the other's answer; it is the lookup's
    // failure when the other has no address.
    var a_failure: ?NameError = null;
    const a_found: Found = d.ask(io, name, .a, port, out) catch |err| a: {
        if (!familysOwn(err)) {
            // The lookup is over: the other family's question is canceled,
            // and whatever it found, this is the answer.
            if (aaaa_task) |*t| return if (t.cancel(io)) |_| err else |_| err;
            return err;
        }
        a_failure = err;
        break :a .{ .addresses = 0 };
    };
    var aaaa_failure: ?NameError = null;
    const aaaa_asked: NameError!Found = if (aaaa_task) |*t| t.await(io) else d.ask(io, name, .aaaa, port, v6[0..most]);
    const aaaa_found: Found = aaaa_asked catch |err| aaaa: {
        if (!familysOwn(err)) return err;
        aaaa_failure = err;
        break :aaaa .{ .addresses = 0 };
    };
    const six: usize = switch (aaaa_found) {
        .addresses => |n| n,
        .no_name => 0,
    };
    const four: usize = switch (a_found) {
        .addresses => |n| n,
        .no_name => 0,
    };
    if (six == 0 and four == 0) {
        // A name that does not exist has no record of either family: where
        // A's question failed, AAAA's answer says so for both.
        if (a_found == .no_name or (a_failure != null and aaaa_found == .no_name)) return error.NoName;
        if (a_failure) |failure| return failure;
        if (aaaa_failure) |failure| return failure;
    }
    // IPv6 first, the IPv4 after them.
    const kept: Resolver.Room = .of(six, four, out.len);
    @memmove(out[kept.first..][0..kept.other], out[0..kept.other]);
    @memcpy(out[0..kept.first], v6[0..kept.first]);
    return kept.first + kept.other;
}

/// Whether a question's failure is its own family's: the server's, or the
/// exchange's, where the other family's question may be answered. The rest
/// end the lookup.
fn familysOwn(err: NameError) bool {
    return switch (err) {
        error.NoAnswer, error.NoServers, error.InvalidQuery, error.SendFailed, error.ReceiveFailed, error.TimedOut, error.StrayReplies, error.BadAnswer, error.Refused => true,
        error.InvalidName, error.NoName, error.ConcurrencyUnavailable, error.OutOfMemory, error.Canceled => false,
    };
}

/// One question: `name`'s records of `kind`, the addresses in `out`.
fn ask(d: *const Dns, io: Io, name: []const u8, kind: dns.Type, port: u16, out: []IpAddress) NameError!Found {
    var query_buf: [dns.max_name + 64]u8 = undefined;
    const id = queryId(io);
    const query = dns.writeQuery(&query_buf, id, name, kind) catch return error.InvalidName;
    var answer_buf: [dns.max_message]u8 = undefined;
    // Transport.exchange's contract returns the part of `answer` it wrote; a transport is any implementor's, behind a function pointer
    const answer = try d.transport.exchange(io, query, &answer_buf);
    const m = dns.Message.parse(answer) catch return error.NoAnswer;
    if (!(m.answers(id, name, kind) catch false)) return error.NoAnswer;
    switch (m.flags.rcode) {
        .no_error => {},
        .name_error => return .no_name,
        else => return error.NoAnswer,
    }
    return .{ .addresses = collect(answer, &m, name, kind, port, out) catch return error.NoAnswer };
}

/// How many CNAMEs of an answer are followed: more is a loop, or as good as
/// one, and each is a pass over every record of the answer.
const max_cnames = 16;

/// The addresses the answer gives `name`, following its CNAMEs.
fn collect(bytes: []const u8, m: *const dns.Message, name: []const u8, kind: dns.Type, port: u16, out: []IpAddress) dns.ParseError!usize {
    var owner_buf: [dns.max_name]u8 = undefined;
    var owner: []const u8 = name;
    if (owner.len != 0 and owner[owner.len - 1] == '.') owner = owner[0 .. owner.len - 1];
    @memcpy(owner_buf[0..owner.len], owner);
    owner = owner_buf[0..owner.len];
    for (0..max_cnames + 1) |_| {
        var records = m.records();
        var next: ?[]const u8 = null;
        var target_buf: [dns.max_name]u8 = undefined;
        var n: usize = 0;
        while (try records.next()) |r| {
            if (r.class != dns.class_in) continue;
            if (!try dns.nameIs(bytes, r.name_at, owner)) continue;
            if (r.kind == .cname) {
                next = try dns.cnameTarget(bytes, r, &target_buf);
            } else if (r.kind == kind and n < out.len) {
                const address = dns.Address.of(r) orelse continue;
                out[n] = switch (address) {
                    .ip4 => |b| .{ .ip4 = .{ .bytes = b, .port = port } },
                    .ip6 => |b| .{ .ip6 = .{ .bytes = b, .port = port } },
                };
                n += 1;
            }
        }
        if (n != 0) return n;
        const target = next orelse return 0;
        @memcpy(owner_buf[0..target.len], target);
        owner = owner_buf[0..target.len];
    }
    return 0;
}

/// Why `https` could not read a name's records: the question failed, by
/// why, or there was no memory for it or for its answer.
pub const HttpsError = NameError;

/// A name's HTTPS records (RFC 9460): the ServiceMode records a client can
/// use, the most preferred first, each target the name it is for when it
/// names none, AliasMode records followed; owned by `gpa`. Null when the
/// name has none.
pub fn https(d: *const Dns, gpa: Allocator, io: Io, host: []const u8) HttpsError!?Resolver.Binding {
    var name_buf: [dns.max_name]u8 = undefined;
    const trimmed = if (host.len != 0 and host[host.len - 1] == '.') host[0 .. host.len - 1] else host;
    if (trimmed.len > name_buf.len) return error.InvalidName;
    @memcpy(name_buf[0..trimmed.len], trimmed);
    var name: []const u8 = name_buf[0..trimmed.len];
    // RFC 9460 §3: a client follows a few aliases, then gives up.
    for (0..max_aliases) |_| {
        var query_buf: [dns.max_name + 64]u8 = undefined;
        const id = queryId(io);
        const query = dns.writeQuery(&query_buf, id, name, .https) catch return error.InvalidName;
        var answer_buf: [dns.max_message]u8 = undefined;
        // Transport.exchange's contract returns the part of `answer` it wrote; a transport is any implementor's, behind a function pointer
        const answer = try d.transport.exchange(io, query, &answer_buf);
        const m = dns.Message.parse(answer) catch return error.NoAnswer;
        if (!(m.answers(id, name, .https) catch false)) return error.NoAnswer;
        switch (m.flags.rcode) {
            .no_error => {},
            .name_error => return error.NoName,
            else => return error.NoAnswer,
        }
        var kept: aegis.bounded.Array(Resolver.Binding.Record, max_records) = .init;
        var targets: [max_records][dns.max_name]u8 = undefined;
        var n: usize = 0;
        var alias: ?[]const u8 = null;
        var records = m.records();
        var alias_buf: [dns.max_name]u8 = undefined;
        while (records.next() catch return error.NoAnswer) |r| {
            if (r.kind != .https or r.class != dns.class_in) continue;
            var target_buf: [dns.max_name]u8 = undefined;
            // A malformed HTTPS record is skipped; the answer's others are read.
            const s = (dns.Service.parse(r, &target_buf) catch null) orelse continue;
            if (s.priority == 0) {
                @memcpy(alias_buf[0..s.target.len], s.target);
                alias = alias_buf[0..s.target.len];
                continue;
            }
            if (!s.usable() or n == max_records) continue;
            // A target of "." is the record's own name (§2.5.2).
            const target = if (s.target.len == 0) name else s.target;
            @memcpy(targets[n][0..target.len], target);
            kept.append(.{ .target = targets[n][0..target.len], .service = s }) catch aegis.assert.never("fewer than `max_records` were kept, checked above");
            n += 1;
            // In order of priority; equal ones in the answer's order.
            const list = kept.items();
            var at = list.len - 1;
            while (at > 0 and list[at - 1].service.priority > s.priority) : (at -= 1) std.mem.swap(Resolver.Binding.Record, &list[at], &list[at - 1]);
        }
        // RFC 9460 §2.4.2: ServiceMode records beside an alias are ignored.
        if (n != 0 and alias == null) return try Resolver.Binding.init(gpa, kept.items());
        // An alias to the root, or to nowhere new, means no service.
        const next = alias orelse return null;
        if (next.len == 0 or std.ascii.eqlIgnoreCase(next, name)) return null;
        @memcpy(name_buf[0..next.len], next);
        name = name_buf[0..next.len];
    }
    return null;
}

fn serviceFn(gpa: Allocator, io: Io, interface: *Resolver.Interface, name: []const u8) Resolver.ServiceError!?Resolver.Binding {
    const d: *Dns = @alignCast(@fieldParentPtr("resolving", interface));
    return d.https(gpa, io, name) catch |err| switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        // RFC 9460 §3: records DNS does not give are none, whatever kept
        // them (`Dns.https` names it).
        error.InvalidName, error.NoName, error.NoAnswer, error.NoServers, error.InvalidQuery, error.SendFailed, error.ReceiveFailed, error.TimedOut, error.StrayReplies, error.BadAnswer, error.Refused => null,
        // Not DNS's answer but this `Io`'s refusal to bound the query.
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
    };
}

/// How many AliasMode records `https` follows.
pub const max_aliases = 8;

/// The most ServiceMode records `https` keeps for one name.
pub const max_records = 16;

/// The server a query starts at on its turn: the turns go round the
/// servers, whatever the count has reached.
fn turnOf(turn: sync.Events, servers: usize) usize {
    // No servers is no turn: `exchange` answers that before it asks.
    const round = turn.rem(servers) catch return 0;
    return aegis.int.cast(usize, round.raw()) catch aegis.assert.never("a turn is below the number of servers, a usize");
}

/// The configured name servers, asked over UDP and over TCP when an answer
/// is truncated: each in turn, `attempts` rounds, each wait `timeout`. A
/// server that answers that it failed, does not serve the question or
/// refuses it has the next one asked, as one that does not answer has; its
/// answer is the query's where no server gives a better one.
pub const Stub = struct {
    servers: []const IpAddress,
    timeout: Io.Duration = .fromSeconds(5),
    attempts: u8 = 2,
    /// Start each query at the next server in turn.
    rotate: bool = false,
    /// Private: the next server to start at, under `rotate`.
    turn: sync.Counter = .init(.fromRaw(0)),
    /// Private: the transport's function.
    exchanging: Transport = .{ .exchangeFn = exchange },

    /// A stub asking `servers`, each on port 53 unless it names another.
    pub fn init(servers: []const IpAddress, options: Options) Stub {
        return .{
            .servers = servers,
            .timeout = options.timeout,
            .attempts = options.attempts,
            .rotate = options.rotate,
        };
    }

    pub const Options = struct {
        timeout: Io.Duration = .fromSeconds(5),
        attempts: u8 = 2,
        rotate: bool = false,
    };

    /// The options `config` names.
    pub fn optionsOf(config: *const dns.Config) Options {
        return .{
            .timeout = config.timeout,
            .attempts = config.attempts,
            .rotate = config.rotate,
        };
    }

    pub fn transport(s: *Stub) *Transport {
        return &s.exchanging;
    }

    fn exchange(io: Io, t: *Transport, query: []const u8, answer: []u8) ExchangeError![]u8 {
        const s: *Stub = @alignCast(@fieldParentPtr("exchanging", t));
        if (s.servers.len == 0) return error.NoServers;
        const first: usize = if (s.rotate) turnOf(s.turn.fetchAddWrapping(.fromRaw(1), .monotonic), s.servers.len) else 0;
        // Why the last server asked gave no answer: what the query fails with.
        var failure: ExchangeFailure = error.TimedOut;
        // The flags of the last answer that was a server's own failure.
        var failed: ?[2]u8 = null;
        for (0..s.attempts) |_| for (0..s.servers.len) |i| {
            const server = s.servers[(first + i) % s.servers.len];
            const got = s.askServer(io, server, query, answer) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
                else => |e| {
                    failure = e;
                    continue;
                },
            };
            if (!serversOwn(got)) return got;
            failed = got[2..4].*;
        };
        // What the servers asked since left in `answer` is not that one's:
        // the query's question under its flags is all it said.
        const flags = failed orelse return failure;
        const asked = dns.Message.parse(query) catch return error.InvalidQuery;
        const head = query[0..asked.answers_at];
        if (answer.len < head.len) return error.BadAnswer;
        @memcpy(answer[0..head.len], head);
        answer[2] = flags[0] & ~@as(u8, 0x02); // whole, not truncated
        answer[3] = flags[1];
        // No records in any section.
        @memset(answer[6..12], 0);
        return answer[0..head.len];
    }

    /// Whether `answer`, which parses, says its server could not answer:
    /// SERVFAIL, NOTIMP or REFUSED, where another may.
    fn serversOwn(answer: []const u8) bool {
        const message = dns.Message.parse(answer) catch return true;
        return switch (message.flags.rcode) {
            .server_failure, .not_implemented, .refused => true,
            else => false,
        };
    }

    /// One server's answer: over UDP, and over TCP when that is truncated.
    fn askServer(s: *Stub, io: Io, server: IpAddress, query: []const u8, answer: []u8) TryError![]u8 {
        const got = try s.overUdp(io, server, query, answer);
        // An answer that does not parse is no answer: the next server is asked.
        const message = dns.Message.parse(got) catch return error.BadAnswer;
        if (!message.flags.truncated or serversOwn(got)) return got;
        return s.overTcp(io, server, query, answer);
    }

    /// Why one server gave no answer, or why the query ended.
    const TryError = error{ SendFailed, ReceiveFailed, TimedOut, StrayReplies, BadAnswer, ConcurrencyUnavailable, Canceled };

    /// The answer to `query` from `server` over UDP: a datagram from that
    /// address with the query's id and question, waited for until the
    /// timeout, which reactor's `Deadlines` end the wait at on any socket;
    /// others are dropped, and the timeout then says they came
    /// (`StrayReplies`).
    fn overUdp(s: *Stub, io: Io, server: IpAddress, query: []const u8, answer: []u8) TryError![]u8 {
        const any: IpAddress = switch (server) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        const socket = any.bind(io, .{ .mode = .dgram }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.SendFailed,
        };
        defer socket.close(io);
        socket.send(io, &server, query) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.SendFailed,
        };
        var timed: Timed = .init(.ofSocket(.{ .socket = socket }));
        const deadline = span.after(Io.Clock.awake.now(io), s.timeout);
        var strays = false;
        while (true) {
            var message: Io.net.IncomingMessage = .init;
            const result = timed.perform(io, .{ .net_receive = .{
                .socket_handle = socket.handle,
                .message_buffer = (&message)[0..1],
                .data_buffer = answer,
                .flags = .{},
            } }, deadline) catch |err| return switch (err) {
                error.TimedOut => if (strays) error.StrayReplies else error.TimedOut,
                error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
                error.Canceled => error.Canceled,
            };
            const maybe_err, const count = result.net_receive;
            if (maybe_err) |err| return switch (err) {
                error.Canceled => error.Canceled,
                else => error.ReceiveFailed,
            };
            if (count != 1) return error.ReceiveFailed;
            if (!message.from.eql(&server) or message.flags.trunc or !sameQuestion(query, message.data)) {
                strays = true;
                continue;
            }
            return message.data;
        }
    }

    /// The answer to `query` from `server` over TCP, each message after its
    /// two-byte length.
    fn overTcp(s: *Stub, io: Io, server: IpAddress, query: []const u8, answer: []u8) TryError![]u8 {
        const deadline = span.after(Io.Clock.awake.now(io), s.timeout);
        var connected = reactor.net.connect(io, &server, .{ .mode = .stream, .timeout = .{ .deadline = .{ .raw = deadline, .clock = .awake } } }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.Timeout => error.TimedOut,
            error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
            else => error.SendFailed,
        };
        defer connected.stream.deinit(io);
        const stream = connected.stream.borrow().*;
        var timed: Timed = .init(.ofSocket(stream));
        var length: [2]u8 = undefined;
        std.mem.writeInt(u16, &length, @intCast(query.len), .big); // safe: a query is far below 64 KiB
        const parts = [_][]const u8{ &length, query };
        var sent: usize = 0;
        const total = query.len + 2;
        while (sent < total) {
            var rest: [2][]const u8 = undefined;
            var n: usize = 0;
            var skip = sent;
            for (parts) |p| {
                if (skip >= p.len) {
                    skip -= p.len;
                    continue;
                }
                rest[n] = p[skip..];
                skip = 0;
                n += 1;
            }
            const result = timed.perform(io, .{ .net_write = .{ .socket_handle = stream.socket.handle, .data = rest[0..n] } }, deadline) catch |err| return switch (err) {
                error.TimedOut => error.TimedOut,
                error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
                error.Canceled => error.Canceled,
            };
            sent += result.net_write catch return error.SendFailed;
        }
        try readExact(io, &timed, stream, &length, deadline);
        const len = std.mem.readInt(u16, &length, .big);
        if (len > answer.len) return error.BadAnswer;
        try readExact(io, &timed, stream, answer[0..len], deadline);
        if (!sameQuestion(query, answer[0..len])) return error.BadAnswer;
        return answer[0..len];
    }

    fn readExact(io: Io, timed: *Timed, stream: Io.net.Stream, into: []u8, deadline: Io.Timestamp) TryError!void {
        var got: usize = 0;
        while (got < into.len) {
            var data = [_][]u8{into[got..]};
            const result = timed.perform(io, .{ .net_read = .{ .socket_handle = stream.socket.handle, .data = &data } }, deadline) catch |err| return switch (err) {
                error.TimedOut => error.TimedOut,
                error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
                error.Canceled => error.Canceled,
            };
            const n = (result.net_read catch return error.ReceiveFailed).data_len;
            // The connection ended before the whole answer.
            if (n == 0) return error.ReceiveFailed;
            got += n;
        }
    }
};

/// Whether `answer` is a response to `query`: its id, and its question
/// section the query's, byte for byte.
pub fn sameQuestion(query: []const u8, answer: []const u8) bool {
    const q = dns.Message.parse(query) catch return false;
    const a = dns.Message.parse(answer) catch return false;
    if (q.id != a.id or !a.flags.response or a.questions != 1) return false;
    const q_section = query[q.question_at..q.answers_at];
    const a_section = answer[a.question_at..a.answers_at];
    return std.ascii.eqlIgnoreCase(q_section, a_section);
}

/// The system's resolver configuration: `/etc/resolv.conf` on POSIX
/// systems, and the DNS servers of the adapters that are up on Windows,
/// held here with the text it was read from.
pub const System = struct {
    config: dns.Config = .{},
    servers: [dns.Config.max_servers]IpAddress = undefined,
    server_count: u8 = 0,
    /// Private: the text the configuration's slices point into, or the
    /// system's adapter records on Windows.
    text: [16 << 10]u8 align(8) = undefined,

    pub fn serverList(sys: *const System) []const IpAddress {
        return sys.servers[0..sys.server_count];
    }

    /// Why the configuration could not be read.
    pub const LoadError = error{ ConfigurationUnreadable, Canceled };

    /// Read the system's configuration into `sys`, which must stay where
    /// it is while it is used.
    pub fn load(sys: *System, io: Io) LoadError!void {
        sys.* = .{};
        if (@import("builtin").target.os.tag == .windows) {
            const n = windows_dns.load(&sys.servers, &sys.text) orelse return error.ConfigurationUnreadable;
            sys.server_count = @intCast(n); // safe: at most three servers
            return;
        }
        const text = Io.Dir.cwd().readFile(io, "/etc/resolv.conf", &sys.text) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            // No file names no server.
            error.FileNotFound => sys.fromText(io, ""),
            else => error.ConfigurationUnreadable,
        };
        try sys.fromText(io, text);
    }

    /// The configuration in `text`, each server with the interface its zone
    /// names, as a link-local one is written (`fe80::1%eth0`). Where the
    /// text names no server the local host is asked, as the C library does.
    fn fromText(sys: *System, io: Io, text: []const u8) Io.Cancelable!void {
        sys.config = .parse(text);
        if (sys.config.server_count == 0) {
            sys.servers[0] = .{ .ip4 = .loopback(53) };
            sys.server_count = 1;
            return;
        }
        for (sys.config.serverList()) |server| {
            const address = IpAddress.resolve(io, server, 53) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                // No address, or on an interface this machine does not have:
                // the servers after it are kept.
                else => continue,
            };
            sys.servers[sys.server_count] = address;
            sys.server_count += 1;
        }
    }
};

const windows_dns = @import("dns/windows.zig");

test "a stub asks a server over UDP, and over TCP when the answer is truncated" {
    const testing = std.testing;
    const shakedown = @import("shakedown");
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    const r = d.resolver();
    var out: [8]IpAddress = undefined;
    const got = try r.lookup(io, "small.test", 443, null, &out, .none);
    try expect.equal(2, got.len);
    try testing.expect(got[0] == .ip6);
    try expect.equal(443, got[1].getPort());
    try expect.equalSlices(u8, &.{ 192, 0, 2, 1 }, &got[1].ip4.bytes);
    // Truncated over UDP: the stub connects to the server over TCP, where a
    // cancel at the connect ends the query.
    var query_buf: [dns.max_name + 64]u8 = undefined;
    const query = try dns.writeQuery(&query_buf, 7, "big.test", .a);
    var answer: [dns.max_message]u8 = undefined;
    const fio = try shakedown.FaultIo.init(testing.allocator, io, .{ .plan = &.{.{ .at = .{ .nth = .{ .call = .netConnectIp, .n = 1 } }, .fault = .cancel }} });
    defer fio.deinit();
    try expect.failure(error.Canceled, stub.transport().exchange(fio.io(), query, &answer));
    // Over TCP the answer is whole: the CNAME and many.test's three A records.
    var tcp: FakeTcpServer = undefined;
    try tcp.start(io);
    defer tcp.stop(io);
    const whole = try dns.Message.parse(try stub.overTcp(io, tcp.address, query, &answer));
    try testing.expect(!whole.flags.truncated);
    try expect.equal(4, whole.answers_count);
}

test "a lookup's failure is named by what the server said" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromMilliseconds(200), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    const r = d.resolver();
    var out: [8]IpAddress = undefined;
    // NXDOMAIN.
    try expect.failure(error.UnknownHostName, r.lookup(io, "missing.test", 80, null, &out, .none));
    // NOERROR, and no record of the family asked for.
    try expect.equal(1, (try r.lookup(io, "four.test", 80, .ip4, &out, .none)).len);
    try expect.failure(error.NoAddressReturned, r.lookup(io, "four.test", 80, .ip6, &out, .none));
    // SERVFAIL and REFUSED.
    try expect.failure(error.NameServerFailure, r.lookup(io, "servfail.test", 80, null, &out, .none));
    try expect.failure(error.NameServerFailure, r.lookup(io, "refused.test", 80, null, &out, .none));
}

test "a server that fails or refuses a question leaves it to the next, and its answer stands where none does better" {
    const io = @import("../testing/io.zig").io();
    var good: FakeServer = undefined;
    try good.start(io);
    defer good.stop(io);
    // A server that says nothing: a socket no one reads.
    const loopback = try IpAddress.parse("127.0.0.1", 0);
    const mute = try loopback.bind(io, .{ .mode = .dgram });
    defer mute.close(io);
    // SERVFAIL, NOTIMP and REFUSED.
    for ([_]u4{ 2, 4, 5 }) |code| {
        var bad: FakeServer = undefined;
        try bad.startFailing(io, code);
        defer bad.stop(io);
        const servers = [_]IpAddress{ bad.address, good.address };
        var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
        var d: Dns = .{ .transport = stub.transport() };
        var out: [8]IpAddress = undefined;
        try expect.equal(2, (try d.resolver().lookup(io, "small.test", 80, null, &out, .none)).len);
        // The next server says nothing: what the first said is the answer.
        const last_mute = [_]IpAddress{ bad.address, mute.address };
        stub.servers = &last_mute;
        stub.timeout = .fromMilliseconds(100);
        var query_buf: [dns.max_name + 64]u8 = undefined;
        const query = try dns.writeQuery(&query_buf, 7, "small.test", .a);
        var answer: [dns.max_message]u8 = undefined;
        const said = try dns.Message.parse(try stub.transport().exchange(io, query, &answer));
        try expect.equal(code, @backingInt(said.flags.rcode));
        try std.testing.expect(try said.answers(7, "small.test", .a));
        try expect.equal(0, said.answers_count);
    }
}

test "one family's failure leaves the other's addresses, and is the answer when it has none" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    const r = d.resolver();
    var out: [8]IpAddress = undefined;
    // SERVFAIL for one, an address for the other.
    const six = try r.lookup(io, "six.test", 80, null, &out, .none);
    try expect.equal(1, six.len);
    try std.testing.expect(six[0] == .ip6);
    const four = try r.lookup(io, "fourfail.test", 80, null, &out, .none);
    try expect.equal(1, four.len);
    try std.testing.expect(four[0] == .ip4);
    // SERVFAIL for one, no record of the other.
    try expect.failure(error.NameServerFailure, r.lookup(io, "halffail.test", 80, null, &out, .none));
}

test "a name with more IPv6 addresses than there is room for keeps its IPv4 one" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    var cache: Resolver.Cache = .init(std.testing.allocator, d.resolver(), .{});
    defer cache.deinit(io);
    var out: [Resolver.Cache.max_kept]IpAddress = undefined;
    for ([_]Resolver{ d.resolver(), cache.resolver() }) |r| {
        const got = try r.lookup(io, "crowded.test", 80, null, &out, .none);
        try expect.equal(@as(usize, 16), got.len);
        // The order is the answer's.
        for (got[0..15], 1..) |a, i| try expect.equal(@as(u8, @intCast(i)), a.ip6.bytes[15]); // safe: at most 15
        try std.testing.expect(got[15] == .ip4);
    }
}

test "a server that never answers fails the lookup at the stub's timeout" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromMilliseconds(200), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    var out: [8]IpAddress = undefined;
    try expect.failure(error.NameServerFailure, d.resolver().lookup(io, "silent.test", 80, .ip4, &out, .none));
    // The stub says why.
    var query_buf: [dns.max_name + 64]u8 = undefined;
    const query = try dns.writeQuery(&query_buf, 7, "silent.test", .a);
    var answer: [dns.max_message]u8 = undefined;
    try expect.failure(error.TimedOut, stub.transport().exchange(io, query, &answer));
    var none: Stub = .init(&.{}, .{});
    try expect.failure(error.NoServers, none.transport().exchange(io, query, &answer));
}

/// An `Io` with no task to spare and no bound of its own on an operation.
const Unbounding = @import("shakedown").Layer(u8, .{
    .concurrent = struct {
        fn concurrent(_: ?*anyopaque, _: usize, _: std.mem.Alignment, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque, *anyopaque) void) Io.ConcurrentError!*Io.AnyFuture {
            return error.ConcurrencyUnavailable;
        }
    }.concurrent,
    .groupConcurrent = struct {
        fn groupConcurrent(_: ?*anyopaque, _: *Io.Group, _: []const u8, _: std.mem.Alignment, _: *const fn (*const anyopaque) void) Io.ConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.groupConcurrent,
    .batchAwaitConcurrent = struct {
        fn awaitBatch(_: ?*anyopaque, _: *Io.Batch, _: Io.Timeout) Io.Batch.AwaitConcurrentError!void {
            return error.ConcurrencyUnavailable;
        }
    }.awaitBatch,
});

test "a service lookup on an Io with no task to spare and no bound of its own is answered, its waits bounded on the calling thread" {
    const testing = std.testing;
    const base = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(base);
    defer fake.stop(base);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport() };
    var layer: Unbounding = .init(base, 0);
    // reactor bounds the stub's datagram receive on the calling thread.
    // `Dns.https` is the lookup `service` makes, and names why it found
    // nothing, which `service` reads as no records.
    var binding = (try d.https(testing.allocator, layer.io(), "small.test")) orelse return error.NoServiceBinding;
    defer binding.deinit(testing.allocator);
    try testing.expect(binding.records.len != 0);
}

test "a stub canceled at its socket returns error.Canceled, not the next server's answer" {
    const testing = std.testing;
    const shakedown = @import("shakedown");
    const base = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(base);
    defer fake.stop(base);
    // The same server twice: a failure moves on to the second, a cancelation ends the query.
    const servers = [_]IpAddress{ fake.address, fake.address };
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var query_buf: [dns.max_name + 64]u8 = undefined;
    const query = try dns.writeQuery(&query_buf, 7, "small.test", .a);
    var answer: [dns.max_message]u8 = undefined;
    for ([_]shakedown.IoPlan.Entry{
        .{ .at = .{ .nth = .{ .call = .netBindIp, .n = 1 } }, .fault = .cancel },
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .cancel },
    }) |entry| {
        const fio = try shakedown.FaultIo.init(testing.allocator, base, .{ .plan = &.{entry} });
        defer fio.deinit();
        try expect.failure(error.Canceled, stub.transport().exchange(fio.io(), query, &answer));
    }
}

test "search domains are tried as resolv.conf orders them" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var d: Dns = .{ .transport = stub.transport(), .config = .parse("search nowhere.test test\n") };
    var out: [8]IpAddress = undefined;
    const got = try d.resolver().lookup(io, "small", 80, .ip4, &out, .none);
    try expect.equal(1, got.len);
}

test "a search domain where the name has no address, or whose server fails, leaves the next to be tried" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    var out: [8]IpAddress = undefined;
    for ([_][]const u8{ "search empty.test test\n", "search broken.test test\n" }) |config| {
        var d: Dns = .{ .transport = stub.transport(), .config = .parse(config) };
        const got = try d.resolver().lookup(io, "small", 80, .ip4, &out, .none);
        try expect.equal(1, got.len);
        try expect.equalSlices(u8, &.{ 192, 0, 2, 1 }, &got[0].ip4.bytes);
    }
    // No candidate has an address: what one of them was is the answer, a
    // name that exists before a server that failed.
    for ([_]struct { []const u8, Resolver.LookupError }{
        .{ "search empty.test\n", error.NoAddressReturned },
        .{ "search broken.test\n", error.NameServerFailure },
        .{ "search broken.test empty.test\n", error.NoAddressReturned },
        .{ "search nowhere.test\n", error.UnknownHostName },
    }) |case| {
        var d: Dns = .{ .transport = stub.transport(), .config = .parse(case[0]) };
        try expect.failure(case[1], d.resolver().lookup(io, "small", 80, .ip4, &out, .none));
    }
}

test "with the root as the search domain a name is asked as it is, and an unknown one is unknown" {
    const io = @import("../testing/io.zig").io();
    var fake: FakeServer = undefined;
    try fake.start(io);
    defer fake.stop(io);
    const servers = [_]IpAddress{fake.address};
    var stub: Stub = .init(&servers, .{ .timeout = .fromSeconds(2), .attempts = 1 });
    // `ndots` past the names' dots: the search domains come first.
    for ([_][]const u8{ "search .\n", "search .\noptions ndots:2\n" }) |conf| {
        var d: Dns = .{ .transport = stub.transport(), .config = .parse(conf) };
        var out: [8]IpAddress = undefined;
        try expect.equal(1, (try d.resolver().lookup(io, "small.test", 80, .ip4, &out, .none)).len);
        try expect.failure(error.UnknownHostName, d.resolver().lookup(io, "missing.test", 80, .ip4, &out, .none));
    }
}

test "the system's configuration is read: its servers, at most three" {
    const io = @import("../testing/io.zig").io();
    var sys: System = undefined;
    sys.load(io) catch |err| switch (err) {
        // A machine may keep no configuration where it is looked for.
        error.ConfigurationUnreadable => return error.SkipZigTest,
        error.Canceled => return err,
    };
    try std.testing.expect(sys.server_count <= dns.Config.max_servers);
    for (sys.serverList()) |server| try expect.equal(53, server.getPort());
}

test "a name server with a zone is kept with its interface, and one that is no address is passed over" {
    const os = @import("builtin").target.os.tag;
    const io = @import("../testing/io.zig").io();
    const loopback = if (os == .linux) "lo" else if (os == .macos) "lo0" else return error.SkipZigTest;
    var sys: System = .{};
    try sys.fromText(io, "nameserver fe80::1%" ++ loopback ++ "\nnameserver not-an-address\nnameserver 192.0.2.53\n");
    try expect.equal(2, sys.server_count);
    try std.testing.expect(!sys.servers[0].ip6.interface.isNone());
    try expect.equal(53, sys.servers[0].getPort());
    try expect.equalSlices(u8, &.{ 192, 0, 2, 53 }, &sys.servers[1].ip4.bytes);
}

test "a configuration that names no server leaves the local host to ask" {
    const io = @import("../testing/io.zig").io();
    for ([_][]const u8{ "", "search corp.example\noptions ndots:2\n" }) |text| {
        var sys: System = .{};
        try sys.fromText(io, text);
        try expect.equal(1, sys.server_count);
        try expect.equal(53, sys.servers[0].getPort());
        try expect.equalSlices(u8, &.{ 127, 0, 0, 1 }, &sys.servers[0].ip4.bytes);
    }
}

test "a chain of sixteen CNAMEs is followed, and a longer one gives no address" {
    for ([_]u8{ max_cnames, max_cnames + 1 }) |links| {
        // `n0.test` to `n<links>.test`, whose record is the only address.
        var bytes: [2048]u8 = undefined;
        const query = try dns.writeQuery(&bytes, 1, "n0.test", .a);
        const asked = try dns.Message.parse(query);
        var at = asked.answers_at;
        for (0..links + 1) |i| {
            at += writeLink(bytes[at..], i);
            const last = i == links;
            const kind: dns.Type = if (last) .a else .cname;
            std.mem.writeInt(u16, bytes[at..][0..2], @backingInt(kind), .big);
            std.mem.writeInt(u16, bytes[at + 2 ..][0..2], dns.class_in, .big);
            std.mem.writeInt(u32, bytes[at + 4 ..][0..4], 60, .big);
            const data = bytes[at + 10 ..];
            const len: usize = if (last) ip: {
                data[0..4].* = .{ 192, 0, 2, 1 };
                break :ip 4;
            } else writeLink(data, i + 1);
            std.mem.writeInt(u16, bytes[at + 8 ..][0..2], @intCast(len), .big); // safe: a name of the test's
            at += 10 + len;
        }
        std.mem.writeInt(u16, bytes[2..4], 0x8180, .big);
        std.mem.writeInt(u16, bytes[6..8], links + 1, .big);
        std.mem.writeInt(u16, bytes[10..12], 0, .big);
        const m = try dns.Message.parse(bytes[0..at]);
        var out: [4]IpAddress = undefined;
        const found: usize = if (links == max_cnames) 1 else 0;
        try expect.equal(found, try collect(bytes[0..at], &m, "n0.test", .a, 80, &out));
    }
}

/// `n<i>.test` in its wire form at the front of `out`; its length.
fn writeLink(out: []u8, i: usize) usize {
    var text: [4]u8 = undefined;
    const label = std.mem.print(&text, "n{d}", .{i}) catch unreachable; // glint-ignore: Z026 -- the test's numbers have two digits
    out[0] = @intCast(label.len); // safe: at most three
    @memcpy(out[1..][0..label.len], label);
    @memcpy(out[1 + label.len ..][0..6], "\x04test\x00");
    return 1 + label.len + 6;
}

/// A name server on loopback for the tests, over UDP: `small.test` has an A
/// and an AAAA record and an HTTPS record; `big.test` comes truncated, as an
/// answer too long for a datagram; `answer` names a few more; any other name
/// does not exist. Its port is the one the system gives a datagram socket, with no TCP listener to
/// share it: a port given to one protocol can be one Windows excludes for
/// the other, and a bind there is refused as access denied. `FakeTcpServer`
/// answers over TCP on a port of its own.
const FakeServer = struct {
    udp: Io.net.Socket,
    address: IpAddress,
    udp_task: Io.Future(void),
    /// The code every query is answered with, where it is not null.
    fails: ?u4,

    fn start(f: *FakeServer, io: Io) !void {
        try f.startFailing(io, null);
    }

    /// A server that answers every query with `code`.
    fn startFailing(f: *FakeServer, io: Io, code: ?u4) !void {
        f.fails = code;
        const loopback = try IpAddress.parse("127.0.0.1", 0);
        f.udp = try loopback.bind(io, .{ .mode = .dgram });
        errdefer f.udp.close(io);
        f.address = f.udp.address;
        f.udp_task = io.concurrent(serveUdp, .{ f, io }) catch return error.SkipZigTest;
    }

    fn stop(f: *FakeServer, io: Io) void {
        f.udp_task.cancel(io);
        f.udp.close(io);
    }

    fn serveUdp(f: *FakeServer, io: Io) void {
        var buf: [512]u8 = undefined;
        var out: [dns.max_message]u8 = undefined;
        while (true) {
            // The test's fake server ends with its socket, or when `stop`
            // cancels it.
            const message = f.udp.receive(io, &buf) catch |err| return std.log.debug("fake name server: UDP ended: {t}", .{err});
            const reply = answer(message.data, &out, true) orelse continue;
            if (f.fails) |code| reply[3] = (reply[3] & 0xf0) | code;
            f.udp.send(io, &message.from, reply) catch |err| return std.log.debug("fake name server: UDP ended: {t}", .{err});
        }
    }

    /// The answer to `query`: its header and question, then the records.
    fn answer(query: []const u8, out: []u8, udp: bool) ?[]u8 {
        const q = dns.Message.parse(query) catch return null;
        var name_buf: [dns.max_name]u8 = undefined;
        const name = dns.readName(query, q.question_at, &name_buf) catch return null;
        const kind = std.mem.readInt(u16, query[q.answers_at - 4 ..][0..2], .big);
        @memcpy(out[0..q.answers_at], query[0..q.answers_at]);
        // `silent.test` is never answered.
        if (std.mem.eql(u8, name, "silent.test")) return null;
        var flags: u16 = 0x8180;
        var records: [16][]const u8 = undefined;
        var sixteen: [16][28]u8 = undefined;
        var n: usize = 0;
        // Each record's owner is the question's name, by a pointer to it.
        if (std.mem.eql(u8, name, "small.test") or std.mem.eql(u8, name, "small.nowhere.test")) {
            if (std.mem.eql(u8, name, "small.nowhere.test")) {
                flags |= 3;
            } else switch (kind) {
                1 => {
                    records[0] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01";
                    n = 1;
                },
                28 => {
                    records[0] = "\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
                    n = 1;
                },
                65 => {
                    records[0] = "\xc0\x0c\x00\x41\x00\x01\x00\x00\x00\x3c\x00\x10\x00\x01\x00\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x20\xfb";
                    n = 1;
                },
                else => {},
            }
        } else if (std.mem.eql(u8, name, "four.test")) {
            // An A record and no other: NOERROR and no AAAA.
            if (kind == 1) {
                records[0] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x04";
                n = 1;
            }
        } else if (std.mem.eql(u8, name, "crowded.test")) {
            // Sixteen AAAA records, 2001:db8::1 to ::10, and one A record.
            if (kind == 1) {
                records[0] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x05";
                n = 1;
            } else if (kind == 28) {
                for (&sixteen, records[0..], 1..) |*text, *record, last| {
                    text.* = "\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*;
                    text[27] = @intCast(last); // safe: at most 16
                    record.* = text;
                }
                n = sixteen.len;
            }
        } else if (std.mem.eql(u8, name, "six.test")) {
            // An AAAA record, and a failure for any other kind.
            if (kind == 28) {
                records[0] = "\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x06";
                n = 1;
            } else flags |= 2;
        } else if (std.mem.eql(u8, name, "fourfail.test")) {
            // An A record, and a failure for any other kind.
            if (kind == 1) {
                records[0] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x04";
                n = 1;
            } else flags |= 2;
        } else if (std.mem.eql(u8, name, "halffail.test")) {
            // NOERROR and no A record, and a failure for any other kind.
            if (kind != 1) flags |= 2;
        } else if (std.mem.eql(u8, name, "small.empty.test")) {
            // NOERROR, and no record of any kind.
        } else if (std.mem.eql(u8, name, "servfail.test") or std.mem.eql(u8, name, "small.broken.test")) {
            flags |= 2;
        } else if (std.mem.eql(u8, name, "refused.test")) {
            flags |= 5;
        } else if (std.mem.eql(u8, name, "big.test")) {
            if (udp) {
                flags |= 0x0200;
            } else {
                // big.test CNAME many.test, then many.test's three A records.
                records[0] = "\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x07\x04many\xc0\x10";
                n = 1;
                if (kind == 1) for (1..4) |i| {
                    records[i] = switch (i) {
                        1 => "\xc0\x26\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x01",
                        2 => "\xc0\x26\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x02",
                        else => "\xc0\x26\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x00\x03",
                    };
                    n += 1;
                };
            }
        } else flags |= 3;
        std.mem.writeInt(u16, out[2..4], flags, .big);
        std.mem.writeInt(u16, out[6..8], @intCast(n), .big); // safe: at most sixteen records
        std.mem.writeInt(u16, out[8..10], 0, .big);
        std.mem.writeInt(u16, out[10..12], 0, .big);
        var at = q.answers_at;
        for (records[0..n]) |r| {
            @memcpy(out[at..][0..r.len], r);
            at += r.len;
        }
        return out[0..at];
    }
};

/// `FakeServer`'s names over TCP, on a port the system gives a listener:
/// `big.test` whole, a CNAME to `many.test` and its three A records.
const FakeTcpServer = struct {
    tcp: aegis.own.Server,
    address: IpAddress,
    tcp_task: Io.Future(void),

    fn start(f: *FakeTcpServer, io: Io) !void {
        const loopback = try IpAddress.parse("127.0.0.1", 0);
        f.tcp = .init(try loopback.listen(io, .{}));
        errdefer f.tcp.deinit(io);
        f.address = f.tcp.borrow().socket.address;
        f.tcp_task = io.concurrent(serveTcp, .{ f, io }) catch return error.SkipZigTest;
    }

    fn stop(f: *FakeTcpServer, io: Io) void {
        f.tcp_task.cancel(io);
        f.tcp.deinit(io);
    }

    fn serveTcp(f: *FakeTcpServer, io: Io) void {
        while (true) {
            // The test's fake server ends with its listener, or when `stop`
            // cancels it.
            const stream = f.tcp.borrowMut().accept(io) catch |err| return std.log.debug("fake name server: TCP ended: {t}", .{err});
            defer stream.close(io);
            var rbuf: [1024]u8 = undefined;
            var r = stream.reader(io, &rbuf);
            var wbuf: [4096]u8 = undefined;
            var w = stream.writer(io, &wbuf);
            // A query cut short gets no answer, and a client gone before its
            // answer goes unanswered: the fake takes the next connection.
            const len = r.interface.takeInt(u16, .big) catch |err| {
                std.log.debug("fake name server: a query cut short: {t}", .{err});
                continue;
            };
            const query = r.interface.take(len) catch |err| {
                std.log.debug("fake name server: a query cut short: {t}", .{err});
                continue;
            };
            var out: [dns.max_message]u8 = undefined;
            const reply = FakeServer.answer(query, &out, false) orelse continue;
            sendReply(&w.interface, reply) catch |err| std.log.debug("fake name server: a client gone before its answer: {t}", .{err});
        }
    }

    /// `reply` on a TCP connection, after its length.
    fn sendReply(w: *Io.Writer, reply: []const u8) Io.Writer.Error!void {
        try w.writeInt(u16, @intCast(reply.len), .big); // safe: the fake's answers are small
        try w.writeAll(reply);
        try w.flush();
    }
};

test "service answers are kept for their time, none included, and a static name has none" {
    const testing = std.testing;
    const shakedown = @import("shakedown");
    const test_io = @import("../testing/io.zig");
    const zone = @import("../testing/zone.zig");
    const Cache = Resolver.Cache;
    const Static = Resolver.Static;
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    const gpa = testing.allocator;
    const entries = [_]zone.Entry{.{ .name = "svc.example", .https = &.{ .{ .priority = 2, .target = "b.example" }, .{ .priority = 1 } } }};
    var z: zone.Zone = .{ .entries = &entries };
    var d: Dns = .{ .transport = z.transport() };
    var cache: Cache = .init(gpa, d.resolver(), .{ .ttl = .fromSeconds(60) });
    defer cache.deinit(io);
    const r = cache.resolver();
    for (0..2) |_| {
        var b = (try r.service(gpa, io, "svc.example", 443)).?;
        defer b.deinit(gpa);
        // The most preferred first; "." is the record's own name.
        try expect.equal(2, b.records.len);
        try testing.expectEqualStrings("svc.example", b.records[0].target);
        try testing.expectEqualStrings("b.example", b.records[1].target);
        try expect.equal(null, try r.service(gpa, io, "none.example", 443));
    }
    // One question each for the two names, the second round from the cache.
    try expect.equal(@as(u64, 2), z.asked.load(.monotonic).raw());
    clock.advance(.fromSeconds(61));
    var again = (try r.service(gpa, io, "svc.example", 443)).?;
    again.deinit(gpa);
    try expect.equal(@as(u64, 3), z.asked.load(.monotonic).raw());
    // A name a static entry answers is reached at its addresses alone.
    const pinned = [_]Static.Entry{.{ .host = "svc.example", .addresses = &.{.{ .ip4 = .loopback(0) }} }};
    var s: Static = .init(&pinned, d.resolver());
    try expect.equal(null, try s.resolver().service(gpa, io, "svc.example", 8443));
    try testing.expect(s.resolver().readsServices());
    try expect.equal(null, try Resolver.system.service(gpa, io, "svc.example", 443));
}
