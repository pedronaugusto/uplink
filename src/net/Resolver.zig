//! How a host name becomes addresses: the system's lookup by default, or a
//! caller's own. `Static` answers chosen names with chosen addresses and
//! passes the rest on; `Cache` keeps answers for a while. Each wraps another
//! resolver, so they stack.
//!
//! A resolver that reads DNS itself (`Dns`) also answers a name's HTTPS
//! service binding (RFC 9460), which says where and how an `https` origin
//! is reached: `service`. The system's lookup reads none.
//!
//! An address literal never reaches a resolver: `lookup` answers it itself.

const std = @import("std");
const aegis = @import("aegis");
const reactor = @import("reactor");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const dns = @import("uplink.wire").dns;
const span = @import("../span.zig");
const IpAddress = Io.net.IpAddress;

const Resolver = @This();

/// What answers, embedded in the type that does; null is the system's.
interface: ?*Interface = null,

/// A resolver's functions, a field of the type that resolves: each finds
/// it from the interface it is given, by `@fieldParentPtr`.
pub const Interface = struct {
    /// Answer `host`, a name, with up to `out.len` addresses on `port`, of
    /// `family` when one is given. The caller's timeout is `lookup`'s to
    /// keep: it cancels the task this runs on.
    lookupFn: *const fn (io: Io, interface: *Interface, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress,
    /// Answer the HTTPS records of `name`, the DNS name asked (a port's prefix
    /// included), owned by `gpa`; null when it has none or they could not be
    /// had. Null for a resolver that reads none.
    serviceFn: ?*const fn (gpa: Allocator, io: Io, interface: *Interface, name: []const u8) ServiceError!?Binding = null,
    /// Whether `host` has other addresses on one port than on another. Null
    /// for a resolver whose answers never differ by port, as DNS's do not:
    /// a `Cache` over it then keeps one answer for every port.
    byPortFn: ?*const fn (interface: *Interface, host: []const u8) bool = null,
};

/// Whether `host`'s addresses differ from port to port.
fn answersByPort(r: Resolver, host: []const u8) bool {
    const i = r.interface orelse return false;
    const by_port = i.byPortFn orelse return false;
    return by_port(i, host);
}

/// Whether the resolver reads service bindings.
pub fn readsServices(r: Resolver) bool {
    const i = r.interface orelse return false;
    return i.serviceFn != null;
}

/// Why `lookup` gave no address: a failure named as reactor's
/// `net.resolve` names it, or the timeout.
pub const LookupError = reactor.net.ResolveError || error{
    /// `timeout` ran out first.
    TimedOut,
    /// No task to spare for the lookup or for its timeout: nothing was
    /// asked.
    ConcurrencyUnavailable,
};

/// Why `service` could not answer. A DNS outcome is no error: a name whose
/// records DNS does not give (no answer, a server failure) has none, and a
/// client then connects as it would without them (RFC 9460 §3). A refusal
/// of this side's is named.
pub const ServiceError = error{
    OutOfMemory,
    /// No task and no bound of the `Io`'s own could keep a wait's timeout:
    /// nothing was asked, which is no DNS outcome.
    ConcurrencyUnavailable,
    Canceled,
};

/// An origin's HTTPS service binding: the ServiceMode records a client can
/// use (every key they make mandatory known and there), the most preferred
/// first, held past the answer they came in.
pub const Binding = struct {
    records: []Record,
    /// Private: the records' targets and parameters.
    bytes: []u8,

    /// One endpoint of the binding.
    pub const Record = struct {
        /// The name to connect to: the record's target, or the name its
        /// owner when it names none.
        target: []const u8,
        /// Its priority and parameters; its target is `target`.
        service: dns.Service,
    };

    /// A binding of copies of `records`, each with its effective target.
    pub fn init(gpa: Allocator, records: []const Record) Allocator.Error!Binding {
        var len: usize = 0;
        for (records) |r| len += r.target.len + r.service.params.len;
        const bytes = try gpa.alloc(u8, len);
        errdefer gpa.free(bytes);
        const copies = try gpa.alloc(Record, records.len);
        var at: usize = 0;
        for (records, copies) |r, *c| {
            const target = bytes[at..][0..r.target.len];
            @memcpy(target, r.target);
            at += target.len;
            const params = bytes[at..][0..r.service.params.len];
            @memcpy(params, r.service.params);
            at += params.len;
            c.* = .{ .target = target, .service = .{ .priority = r.service.priority, .target = target, .params = params } };
        }
        return .{ .records = copies, .bytes = bytes };
    }

    /// A copy owned by `gpa`.
    pub fn clone(b: Binding, gpa: Allocator) Allocator.Error!Binding {
        return init(gpa, b.records);
    }

    pub fn deinit(b: *Binding, gpa: Allocator) void {
        gpa.free(b.records);
        gpa.free(b.bytes);
        b.* = undefined;
    }
};

/// The DNS name an `https` origin's records are under: the host itself on
/// port 443, else under its port's prefix, `_8443._https.host` (RFC 9460
/// §9.1).
pub fn serviceName(host: []const u8, port: u16, out: *[dns.max_name]u8) error{InvalidHostName}![]const u8 {
    const trimmed = if (host.len != 0 and host[host.len - 1] == '.') host[0 .. host.len - 1] else host;
    if (port == 443) {
        if (trimmed.len > out.len) return error.InvalidHostName;
        @memcpy(out[0..trimmed.len], trimmed);
        return out[0..trimmed.len];
    }
    return std.mem.print(out, "_{d}._https.{s}", .{ port, trimmed }) catch error.InvalidHostName;
}

/// The HTTPS service binding of the `https` origin `host` on `port`, owned
/// by `gpa`; null when it has none, when `host` is an address, or when the
/// resolver reads no such records.
pub fn service(r: Resolver, gpa: Allocator, io: Io, host: []const u8, port: u16) ServiceError!?Binding {
    const i = r.interface orelse return null;
    const answer = i.serviceFn orelse return null;
    if (reactor.net.literal(host, port) != null) return null;
    var name_buf: [dns.max_name]u8 = undefined;
    const name = serviceName(host, port, &name_buf) catch return null;
    return answer(gpa, io, i, name);
}

/// `host`'s addresses on `port`: the address itself when `host` is one,
/// else the resolver's answer.
///
/// With `.none` the lookup runs on this task, for as long as it takes. A
/// timeout runs it in a task of its own, raced against one that sleeps the
/// timeout out: with no task to spare for either it is refused with
/// `ConcurrencyUnavailable` before it starts, and never runs unbounded. A
/// name that is an address needs no lookup, and no task.
pub fn lookup(r: Resolver, io: Io, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress, timeout: Io.Timeout) LookupError![]IpAddress {
    aegis.assert.invariant(out.len != 0, "out.len != 0");
    if (reactor.net.literal(host, port)) |address| {
        if (family) |f| if (address != f) return error.NoAddressReturned;
        out[0] = address;
        return out[0..1];
    }
    if (timeout == .none) return r.ask(io, host, port, family, out);
    const Race = union(enum) {
        found: LookupError![]IpAddress,
        expired: Io.Cancelable!void,
    };
    var buffer: [2]Race = undefined;
    var race: Io.Select(Race) = .init(io, &buffer);
    defer while (race.cancel()) |_| {};
    // The timer first: a lookup is started only once its bound is kept.
    race.concurrent(.expired, Io.Timeout.sleep, .{ aegis.units.clampTimeout(timeout), io }) catch return error.ConcurrencyUnavailable;
    race.concurrent(.found, ask, .{ r, io, host, port, family, out }) catch return error.ConcurrencyUnavailable;
    return switch (try race.await()) {
        .found => |result| result,
        .expired => |result| if (result) |_| error.TimedOut else |err| err,
    };
}

/// The resolver's answer for `host`, a name, on this task.
fn ask(r: Resolver, io: Io, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
    const i = r.interface orelse return reactor.net.resolve(io, host, port, .{ .family = family }, out);
    return i.lookupFn(io, i, host, port, family, out);
}

/// How many addresses of each family a room for `room` of them takes.
pub const Room = struct {
    /// Of the family that comes first.
    first: usize,
    /// Of the other.
    other: usize,

    /// All of both where they fit. Where they do not, neither family crowds
    /// the other out: half the room is each one's, and what one cannot fill
    /// the other takes.
    pub fn of(first: usize, other: usize, room: usize) Room {
        const leading = @min(first, room - @min(other, room / 2));
        return .{ .first = leading, .other = @min(other, room - leading) };
    }
};

/// The addresses of `from`, those of `family` alone when one is given, on
/// `port` in `out`: in their order, and as many of each family as `Room` gives
/// it. For a resolver that has its answer at hand.
pub fn fit(from: []const IpAddress, port: u16, family: ?IpAddress.Family, out: []IpAddress) []IpAddress {
    if (from.len == 0) return out[0..0];
    const leading: IpAddress.Family = family orelse from[0];
    var leads: usize = 0;
    for (from) |a| leads += @intFromBool(a == leading);
    var left: Room = .of(leads, if (family == null) from.len - leads else 0, out.len);
    var n: usize = 0;
    for (from) |a| {
        const room = if (a == leading) &left.first else &left.other;
        if (room.* == 0) continue;
        room.* -= 1;
        out[n] = a;
        out[n].setPort(port);
        n += 1;
    }
    return out[0..n];
}

/// The system's lookup, by reactor's `net.resolve`: bounded, and waiting on
/// no work started with `io.async`.
pub const system: Resolver = .{};

/// Chosen names answered with chosen addresses; any other passed on.
pub const Static = struct {
    entries: []const Entry,
    /// What answers the names not listed.
    fallback: Resolver,
    /// Private: the resolver's functions, set once by `init` so that
    /// `resolver` writes nothing tasks could race on.
    resolving: Interface,

    /// One name's answer.
    pub const Entry = struct {
        /// Compared without case.
        host: []const u8,
        /// Only for this port; null for any.
        port: ?u16 = null,
        /// Their ports are replaced by the request's.
        addresses: []const IpAddress,
    };

    /// `entries` answered as listed, any other name by `fallback`
    /// (`.system` when nothing else is wanted).
    pub fn init(entries: []const Entry, fallback: Resolver) Static {
        return .{ .entries = entries, .fallback = fallback, .resolving = .{ .lookupFn = staticLookup, .serviceFn = if (fallback.readsServices()) staticService else null, .byPortFn = staticByPort } };
    }

    pub fn resolver(s: *Static) Resolver {
        return .{ .interface = &s.resolving };
    }

    /// A name listed is reached at the addresses given, so it has no
    /// binding to send it elsewhere; the rest are the fallback's.
    fn staticService(gpa: Allocator, io: Io, interface: *Interface, name: []const u8) ServiceError!?Binding {
        const s: *Static = @alignCast(@fieldParentPtr("resolving", interface));
        for (s.entries) |e| if (std.ascii.eqlIgnoreCase(e.host, originOf(name)) and (e.port orelse portOf(name)) == portOf(name)) return null;
        const fallback = s.fallback.interface.?;
        return fallback.serviceFn.?(gpa, io, fallback, name);
    }

    /// A name with an entry for one port has another answer on the rest, up
    /// to an entry for any; one not listed is the fallback's.
    fn staticByPort(interface: *Interface, host: []const u8) bool {
        const s: *Static = @alignCast(@fieldParentPtr("resolving", interface));
        for (s.entries) |e| if (std.ascii.eqlIgnoreCase(e.host, host)) return e.port != null;
        return s.fallback.answersByPort(host);
    }

    fn staticLookup(io: Io, interface: *Interface, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
        const s: *Static = @alignCast(@fieldParentPtr("resolving", interface));
        for (s.entries) |e| {
            if (!std.ascii.eqlIgnoreCase(e.host, host)) continue;
            if (e.port) |p| if (p != port) continue;
            const found = fit(e.addresses, port, family, out);
            return if (found.len == 0) error.NoAddressReturned else found;
        }
        return s.fallback.lookup(io, host, port, family, out, .none);
    }

    /// Why an entry cannot be read.
    pub const ParseError = error{ InvalidEntry, OutOfMemory };

    /// An entry in the form `host:port:address[,address]`, IPv6 addresses
    /// bracketed or not, `*` for any port, a leading `+` allowed; the
    /// addresses belong to `arena`.
    pub fn parseEntry(arena: Allocator, text: []const u8) ParseError!Entry {
        const t = if (text.len != 0 and text[0] == '+') text[1..] else text;
        const host_end = std.mem.findScalar(u8, t, ':') orelse return error.InvalidEntry;
        const port_end = std.mem.findScalarPos(u8, t, host_end + 1, ':') orelse return error.InvalidEntry;
        const host = t[0..host_end];
        if (host.len == 0) return error.InvalidEntry;
        const port_text = t[host_end + 1 .. port_end];
        const port: ?u16 = if (std.mem.eql(u8, port_text, "*")) null else std.fmt.parseUnsigned(u16, port_text, 10) catch return error.InvalidEntry;
        var list: std.ArrayList(IpAddress) = .empty;
        var it = std.mem.splitScalar(u8, t[port_end + 1 ..], ',');
        while (it.next()) |raw| {
            const a = std.mem.trim(u8, raw, " ");
            if (a.len == 0) continue;
            const address = reactor.net.literal(a, 0) orelse return error.InvalidEntry;
            try list.append(arena, address);
        }
        if (list.items.len == 0) return error.InvalidEntry;
        return .{ .host = host, .port = port, .addresses = list.items };
    }
};

/// The host a service name is for: past a port's prefix.
fn originOf(name: []const u8) []const u8 {
    if (name.len == 0 or name[0] != '_') return name;
    const https = std.mem.find(u8, name, "._https.") orelse return name;
    return name[https + "._https.".len ..];
}

/// The port of the origin a service name is for: its prefix's, or 443.
fn portOf(name: []const u8) u16 {
    if (name.len == 0 or name[0] != '_') return 443;
    const https = std.mem.find(u8, name, "._https.") orelse return 443;
    return std.fmt.parseUnsigned(u16, name[1..https], 10) catch 443;
}

/// Answers kept for `ttl`, per name, and per port where the resolver under
/// it answers by port, the system's lookup having no time to live to give. Shared by every task of a client; a name is looked up by
/// whichever task first misses it.
pub const Cache = struct {
    gpa: Allocator,
    inner: Resolver,
    options: Options,
    /// Private: names, lower-cased and owned, each with its port where its
    /// answer is that port's alone, to their answers, reached only through
    /// the lock beside them.
    entries: aegis.BlockingGuarded(std.StringHashMapUnmanaged(Entry)),
    /// Private: service names, lower-cased and owned, to their bindings,
    /// none included, reached only through the lock beside them.
    services: aegis.BlockingGuarded(std.StringHashMapUnmanaged(ServiceEntry)),
    /// Private: the resolver's functions, set once by `init` so that
    /// `resolver` writes nothing tasks could race on.
    resolving: Interface,

    pub const Options = struct {
        /// How long an answer is kept.
        ttl: Io.Duration = .fromSeconds(60),
        /// The most names kept, and apart from them the most service
        /// names; past it, expired answers go, then the one closest to
        /// expiring.
        max_entries: u32 = 256,
    };

    const ServiceEntry = struct {
        /// Null: the name has none.
        binding: ?Binding,
        /// On the awake clock.
        expires: Io.Timestamp,
    };

    /// The most addresses kept for one name.
    pub const max_kept = 16;

    const Entry = struct {
        addresses: [max_kept]IpAddress,
        len: u8,
        /// On the awake clock.
        expires: Io.Timestamp,
    };

    pub fn init(gpa: Allocator, inner: Resolver, options: Options) Cache {
        return .{ .gpa = gpa, .inner = inner, .options = options, .entries = .init(.empty), .services = .init(.empty), .resolving = .{ .lookupFn = cacheLookup, .serviceFn = if (inner.readsServices()) cacheService else null, .byPortFn = cacheByPort } };
    }

    fn cacheByPort(interface: *Interface, host: []const u8) bool {
        const c: *Cache = @alignCast(@fieldParentPtr("resolving", interface));
        return c.inner.answersByPort(host);
    }

    /// Free every answer. No task may be looking a name up.
    pub fn deinit(c: *Cache, io: Io) void {
        var held = c.entries.acquireUncancelable(io);
        const entries = held.value();
        var it = entries.keyIterator();
        while (it.next()) |k| c.gpa.free(k.*);
        entries.deinit(c.gpa);
        held.deinit(io);
        c.clearServices(io);
        var services = c.services.acquireUncancelable(io);
        services.value().deinit(c.gpa);
        services.deinit(io);
        c.* = undefined;
    }

    pub fn resolver(c: *Cache) Resolver {
        return .{ .interface = &c.resolving };
    }

    /// Forget every answer.
    pub fn clear(c: *Cache, io: Io) void {
        {
            var held = c.entries.acquireUncancelable(io);
            defer held.deinit(io);
            const entries = held.value();
            var it = entries.keyIterator();
            while (it.next()) |k| c.gpa.free(k.*);
            entries.clearRetainingCapacity();
        }
        c.clearServices(io);
    }

    fn clearServices(c: *Cache, io: Io) void {
        var held = c.services.acquireUncancelable(io);
        defer held.deinit(io);
        const services = held.value();
        var it = services.iterator();
        while (it.next()) |kv| c.freeService(kv.key_ptr.*, kv.value_ptr);
        services.clearRetainingCapacity();
    }

    fn freeService(c: *Cache, key: []const u8, e: *ServiceEntry) void {
        c.gpa.free(key);
        if (e.binding) |*b| b.deinit(c.gpa);
    }

    fn cacheService(gpa: Allocator, io: Io, interface: *Interface, name: []const u8) ServiceError!?Binding {
        const c: *Cache = @alignCast(@fieldParentPtr("resolving", interface));
        var key_buf: [dns.max_name]u8 = undefined;
        if (name.len > key_buf.len) return null;
        const key = std.ascii.lowerString(&key_buf, name);
        const now = Io.Clock.awake.now(io);
        {
            var held = c.services.acquireUncancelable(io);
            defer held.deinit(io);
            if (held.value().getPtr(key)) |e| if (span.before(now, e.expires)) {
                const b = e.binding orelse return null;
                return try b.clone(gpa);
            };
        }
        const inner = c.inner.interface.?;
        const fresh = try inner.serviceFn.?(gpa, io, inner, name);
        c.keepService(io, key, now, fresh);
        return fresh;
    }

    /// Keep `binding`, or that there is none, for `key`. One that cannot be
    /// kept for want of memory is simply not kept.
    fn keepService(c: *Cache, io: Io, key: []const u8, now: Io.Timestamp, binding: ?Binding) void {
        var entry: ServiceEntry = .{ .binding = null, .expires = span.after(now, c.options.ttl) };
        // A binding that cannot be kept for want of memory is not kept: the
        // next lookup asks again.
        if (binding) |b| entry.binding = (b.clone(c.gpa) catch null) orelse return;
        var held = c.services.acquireUncancelable(io);
        defer held.deinit(io);
        const services = held.value();
        if (services.getPtr(key)) |e| {
            if (e.binding) |*old| old.deinit(c.gpa);
            e.* = entry;
            return;
        }
        if (services.count() >= c.options.max_entries) c.evictService(services, now);
        if (services.count() >= c.options.max_entries or !c.putService(services, key, entry)) if (entry.binding) |*b| b.deinit(c.gpa);
    }

    fn putService(c: *Cache, services: *std.StringHashMapUnmanaged(ServiceEntry), key: []const u8, entry: ServiceEntry) bool {
        const owned = c.gpa.dupe(u8, key) catch return false;
        services.put(c.gpa, owned, entry) catch {
            c.gpa.free(owned);
            return false;
        };
        return true;
    }

    /// Drop every expired service answer, or else the one expiring first.
    fn evictService(c: *Cache, services: *std.StringHashMapUnmanaged(ServiceEntry), now: Io.Timestamp) void {
        var soonest: ?[]const u8 = null;
        var soonest_at: ?Io.Timestamp = null;
        var it = services.iterator();
        while (it.next()) |kv| {
            const at = kv.value_ptr.expires;
            if (at.compare(.lte, now)) {
                c.dropService(services, kv.key_ptr.*);
                it = services.iterator();
                continue;
            }
            if (soonest_at == null or at.compare(.lt, soonest_at.?)) {
                soonest_at = at;
                soonest = kv.key_ptr.*;
            }
        }
        if (services.count() < c.options.max_entries) return;
        if (soonest) |k| c.dropService(services, k);
    }

    fn dropService(c: *Cache, services: *std.StringHashMapUnmanaged(ServiceEntry), key: []const u8) void {
        var kv = services.fetchRemove(key) orelse return;
        c.freeService(kv.key, &kv.value);
    }

    fn cacheLookup(io: Io, interface: *Interface, host: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
        const c: *Cache = @alignCast(@fieldParentPtr("resolving", interface));
        var key_buf: [Io.net.HostName.max_len + ":65535".len]u8 = undefined;
        if (host.len > Io.net.HostName.max_len) return error.InvalidHostName;
        var key = std.ascii.lowerString(&key_buf, host);
        if (c.inner.answersByPort(host)) {
            const suffix = std.mem.print(key_buf[host.len..], ":{d}", .{port}) catch aegis.assert.never("a port is five digits at most");
            key = key_buf[0 .. host.len + suffix.len];
        }
        const now = Io.Clock.awake.now(io);
        if (c.cached(io, key, now, port, family, out)) |found| return found;
        // Every family is asked for, so a later lookup of either finds it.
        var fresh: [reactor.net.max_addresses]IpAddress = undefined;
        // Resolver.lookup's contract returns the part of `out` it wrote; the inner resolver is any implementor's, behind a function pointer
        const got = try c.inner.lookup(io, host, port, null, &fresh, .none);
        var room: [max_kept]IpAddress = undefined;
        const keeping = fit(got, port, null, &room);
        c.keep(io, key, now, keeping);
        const found = fit(keeping, port, family, out);
        return if (found.len == 0) error.NoAddressReturned else found;
    }

    fn cached(c: *Cache, io: Io, key: []const u8, now: Io.Timestamp, port: u16, family: ?IpAddress.Family, out: []IpAddress) ?[]IpAddress {
        var held = c.entries.acquireUncancelable(io);
        defer held.deinit(io);
        const e = held.value().getPtr(key) orelse return null;
        if (!span.before(now, e.expires)) return null;
        const found = fit(e.addresses[0..e.len], port, family, out);
        return if (found.len == 0) null else found;
    }

    /// Keep `addresses`, at most `max_kept`, for `key`. An answer that cannot
    /// be kept for want of memory is simply not kept.
    fn keep(c: *Cache, io: Io, key: []const u8, now: Io.Timestamp, addresses: []const IpAddress) void {
        var entry: Entry = .{ .addresses = undefined, .len = @intCast(addresses.len), .expires = span.after(now, c.options.ttl) };
        @memcpy(entry.addresses[0..entry.len], addresses[0..entry.len]);
        var held = c.entries.acquireUncancelable(io);
        defer held.deinit(io);
        const entries = held.value();
        if (entries.getPtr(key)) |e| {
            e.* = entry;
            return;
        }
        if (entries.count() >= c.options.max_entries) c.evict(entries, now);
        if (entries.count() >= c.options.max_entries) return;
        // An entry that cannot be kept for want of memory is not kept: the
        // next lookup asks again.
        const owned = (c.gpa.dupe(u8, key) catch null) orelse return;
        entries.put(c.gpa, owned, entry) catch c.gpa.free(owned);
    }

    /// Drop every expired answer, or else the one expiring first.
    fn evict(c: *Cache, entries: *std.StringHashMapUnmanaged(Entry), now: Io.Timestamp) void {
        var soonest: ?[]const u8 = null;
        var soonest_at: ?Io.Timestamp = null;
        var it = entries.iterator();
        while (it.next()) |kv| {
            const at = kv.value_ptr.expires;
            if (at.compare(.lte, now)) {
                c.dropAt(entries, kv.key_ptr.*);
                // The iterator is invalid after a removal: start over.
                it = entries.iterator();
                continue;
            }
            if (soonest_at == null or at.compare(.lt, soonest_at.?)) {
                soonest_at = at;
                soonest = kv.key_ptr.*;
            }
        }
        if (entries.count() < c.options.max_entries) return;
        if (soonest) |k| c.dropAt(entries, k);
    }

    fn dropAt(c: *Cache, entries: *std.StringHashMapUnmanaged(Entry), key: []const u8) void {
        const kv = entries.fetchRemove(key) orelse return;
        c.gpa.free(kv.key);
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const shakedown = @import("shakedown");

/// A resolver that answers every name with 10.0.0.1 and ::2, counting.
const Counting = struct {
    calls: u32 = 0,
    resolving: Interface = .{ .lookupFn = answer },

    fn resolver(self: *Counting) Resolver {
        return .{ .interface = &self.resolving };
    }

    fn answer(_: Io, interface: *Interface, _: []const u8, port: u16, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
        const self: *Counting = @alignCast(@fieldParentPtr("resolving", interface));
        self.calls += 1;
        const all = [_]IpAddress{ .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = port } }, .{ .ip6 = .loopback(port) } };
        return pick(&all, family, out);
    }

    fn pick(all: []const IpAddress, family: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
        var n: usize = 0;
        for (all) |a| if (family == null or a == family.?) {
            out[n] = a;
            n += 1;
        };
        return out[0..n];
    }
};

/// A resolver that waits a moment, a point a cancelation would end it at,
/// and answers 10.0.0.1.
const Slow = struct {
    resolving: Interface = .{ .lookupFn = answer },
    /// How many lookups started.
    started: u32 = 0,

    fn resolver(s: *Slow) Resolver {
        return .{ .interface = &s.resolving };
    }

    fn answer(io: Io, interface: *Interface, _: []const u8, port: u16, _: ?IpAddress.Family, out: []IpAddress) LookupError![]IpAddress {
        const s: *Slow = @alignCast(@fieldParentPtr("resolving", interface));
        s.started += 1;
        try io.sleep(aegis.units.Duration(.millisecond, u32).literal("20ms").toIoDuration(), .awake);
        out[0] = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = port } };
        return out[0..1];
    }
};

test "a lookup with no task for its limit is refused, and never runs unbounded" {
    // Either task of the race refused: the lookup never runs.
    for ([_]u32{ 1, 2 }) |n| {
        const plan = [_]shakedown.IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .groupConcurrent, .n = n } }, .fault = .{ .fail = error.ConcurrencyUnavailable } }};
        const fio = try shakedown.FaultIo.init(testing.allocator, test_io.io(), .{ .plan = &plan });
        defer fio.deinit();
        var out: [4]IpAddress = undefined;
        var slow: Slow = .{};
        try expect.failure(error.ConcurrencyUnavailable, slow.resolver().lookup(fio.io(), "slow.example", 80, null, &out, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }));
        try expect.equal(@as(u32, 0), slow.started);
    }
}

test "a lookup ends at its timeout, a span or a deadline, and one with none waits for its answer" {
    try test_io.simulated(struct {
        fn inSim() !void {
            const io = test_io.io();
            var out: [4]IpAddress = undefined;
            var slow: Slow = .{};
            const r = slow.resolver();
            const started = Io.Clock.awake.now(io);
            const soon: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(5), .clock = .awake } };
            try expect.failure(error.TimedOut, r.lookup(io, "slow.example", 80, null, &out, soon));
            try expect.equal(Io.Duration.fromMilliseconds(5), started.durationTo(Io.Clock.awake.now(io)));
            try expect.failure(error.TimedOut, r.lookup(io, "slow.example", 80, null, &out, soon.toDeadline(io)));
            try expect.equal(Io.Duration.fromMilliseconds(10), started.durationTo(Io.Clock.awake.now(io)));
            try expect.equal(@as(u32, 2), slow.started);
            // Longer than any clock counts, and none at all.
            const forever: Io.Timeout = .{ .duration = .{ .raw = .max, .clock = .awake } };
            for ([_]Io.Timeout{ forever, .none }) |timeout| {
                try expect.equal(@as(usize, 1), (try r.lookup(io, "slow.example", 80, null, &out, timeout)).len);
            }
        }
    }.inSim, .{});
}

test "a lookup with no timeout runs on its caller's task" {
    const plan = [_]shakedown.IoPlan.Entry{.{ .at = .{ .nth = .{ .call = .groupConcurrent, .n = 1 } }, .fault = .{ .fail = error.ConcurrencyUnavailable } }};
    const fio = try shakedown.FaultIo.init(testing.allocator, test_io.io(), .{ .plan = &plan });
    defer fio.deinit();
    var out: [4]IpAddress = undefined;
    var slow: Slow = .{};
    try expect.equal(@as(usize, 1), (try slow.resolver().lookup(fio.io(), "slow.example", 80, null, &out, .none)).len);
}

test "static entries answer their names on their ports, and pass the rest on" {
    const io = test_io.io();
    var counting: Counting = .{};
    const entries = [_]Static.Entry{
        .{ .host = "git.example", .port = 443, .addresses = &.{.{ .ip4 = .loopback(0) }} },
        .{ .host = "any.example", .addresses = &.{ .{ .ip6 = .loopback(0) }, .{ .ip4 = .loopback(0) } } },
    };
    var s: Static = .init(&entries, counting.resolver());
    var out: [4]IpAddress = undefined;
    const r = s.resolver();
    const git = try r.lookup(io, "GIT.example", 443, null, &out, .none);
    try expect.equal(@as(usize, 1), git.len);
    try expect.equal(@as(u16, 443), git[0].getPort());
    try expect.equal(@as(u32, 0), counting.calls);
    _ = try r.lookup(io, "git.example", 80, null, &out, .none);
    try expect.equal(@as(u32, 1), counting.calls);
    const four = try r.lookup(io, "any.example", 1, .ip4, &out, .none);
    try expect.equal(@as(usize, 1), four.len);
    try expect.equal(@as(u16, 1), four[0].getPort());
    try expect.equal(@as(u16, 9), (try r.lookup(io, "[::1]", 9, null, &out, .none))[0].getPort());
}

test "an answer cut to its room keeps both families, in their order" {
    const io = test_io.io();
    var addresses: [21]IpAddress = undefined;
    for (addresses[0..20], 0..) |*a, i| a.* = .{ .ip6 = .{ .bytes = @splat(@intCast(i)), .port = 0 } }; // safe: under 20
    addresses[20] = .{ .ip4 = .loopback(0) };
    const entries = [_]Static.Entry{.{ .host = "both.example", .addresses = &addresses }};
    var s: Static = .init(&entries, system);
    var cache: Cache = .init(testing.allocator, s.resolver(), .{});
    defer cache.deinit(io);
    var out: [16]IpAddress = undefined;
    for ([_]Resolver{ s.resolver(), cache.resolver(), cache.resolver() }) |r| {
        const got = try r.lookup(io, "both.example", 80, null, &out, .none);
        try expect.equal(@as(usize, 16), got.len);
        for (got[0..15], addresses[0..15]) |a, given| try expect.equalSlices(u8, &given.ip6.bytes, &a.ip6.bytes);
        try testing.expect(got[15] == .ip4);
        try expect.equal(@as(usize, 1), (try r.lookup(io, "both.example", 80, .ip4, &out, .none)).len);
    }
    // Room for one is the first family's, and what one family leaves the
    // other fills.
    try testing.expect((try s.resolver().lookup(io, "both.example", 80, null, out[0..1], .none))[0] == .ip6);
    try expect.equal(Room{ .first = 8, .other = 8 }, Room.of(20, 20, 16));
    try expect.equal(Room{ .first = 3, .other = 13 }, Room.of(3, 20, 16));
    try expect.equal(Room{ .first = 0, .other = 16 }, Room.of(0, 20, 16));
}

test "entries in host:port:address form are read, with bracketed IPv6 and any port" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const e = try Static.parseEntry(arena.allocator(), "+example.com:443:127.0.0.1,[::1]");
    try testing.expectEqualStrings("example.com", e.host);
    try expect.equal(@as(?u16, 443), e.port);
    try expect.equal(@as(usize, 2), e.addresses.len);
    try expect.equal(@as(?u16, null), (try Static.parseEntry(arena.allocator(), "h:*:10.0.0.1")).port);
    for ([_][]const u8{ "", "h:1", ":1:10.0.0.1", "h:x:10.0.0.1", "h:1:", "h:1:not-an-address" }) |bad| {
        try expect.failure(error.InvalidEntry, Static.parseEntry(arena.allocator(), bad));
    }
}

/// How many names the cache keeps answers for.
fn keptNames(c: *Cache, io: Io) u32 {
    var held = c.entries.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().count();
}

/// Whether the cache keeps an answer for `name`.
fn kept(c: *Cache, io: Io, name: []const u8) bool {
    var held = c.entries.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().contains(name);
}

test "a cached answer is kept for its time, for either family and any port" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var counting: Counting = .{};
    var cache: Cache = .init(testing.allocator, counting.resolver(), .{ .ttl = .fromSeconds(60), .max_entries = 2 });
    defer cache.deinit(io);
    const r = cache.resolver();
    var out: [4]IpAddress = undefined;
    try expect.equal(@as(usize, 2), (try r.lookup(io, "a.example", 80, null, &out, .none)).len);
    const v6 = try r.lookup(io, "A.EXAMPLE", 443, .ip6, &out, .none);
    try expect.equal(@as(usize, 1), v6.len);
    try expect.equal(@as(u16, 443), v6[0].getPort());
    try expect.equal(@as(u32, 1), counting.calls);
    // Full: an expired answer goes first, else the one expiring soonest.
    clock.advance(.fromSeconds(10));
    _ = try r.lookup(io, "b.example", 80, null, &out, .none);
    clock.advance(.fromSeconds(1));
    _ = try r.lookup(io, "c.example", 80, null, &out, .none);
    try expect.equal(@as(u32, 3), counting.calls);
    try expect.equal(@as(u32, 2), keptNames(&cache, io));
    try testing.expect(!kept(&cache, io, "a.example"));
    // Past its time an answer is asked for again.
    clock.advance(.fromSeconds(61));
    _ = try r.lookup(io, "b.example", 80, null, &out, .none);
    try expect.equal(@as(u32, 4), counting.calls);
    cache.clear(io);
    try expect.equal(@as(u32, 0), keptNames(&cache, io));
}

test "a cache over static entries keeps an answer for the port it is for" {
    const io = test_io.io();
    const entries = [_]Static.Entry{
        .{ .host = "git.example", .port = 443, .addresses = &.{.{ .ip4 = .loopback(0) }} },
        .{ .host = "any.example", .addresses = &.{.{ .ip4 = .loopback(0) }} },
    };
    const listed = [_]u8{ 127, 0, 0, 1 };
    const passed_on = [_]u8{ 10, 0, 0, 1 };
    for ([_][2]u16{ .{ 80, 443 }, .{ 443, 80 } }) |ports| {
        var counting: Counting = .{};
        var static: Static = .init(&entries, counting.resolver());
        // A cache over the cache: what answers by port says so through both.
        var inner: Cache = .init(testing.allocator, static.resolver(), .{});
        defer inner.deinit(io);
        var cache: Cache = .init(testing.allocator, inner.resolver(), .{});
        defer cache.deinit(io);
        const r = cache.resolver();
        var out: [4]IpAddress = undefined;
        for (0..2) |_| for (ports) |port| {
            const got = try r.lookup(io, "GIT.example", port, .ip4, &out, .none);
            try expect.equal(1, got.len);
            try expect.equalSlices(u8, if (port == 443) &listed else &passed_on, &got[0].ip4.bytes);
            try expect.equal(port, got[0].getPort());
        };
        try expect.equal(@as(u32, 1), counting.calls);
        // A name whose answer is the same on every port has one for them all.
        for (ports) |port| _ = try r.lookup(io, "any.example", port, .ip4, &out, .none);
        for (ports) |port| _ = try r.lookup(io, "other.example", port, .ip4, &out, .none);
        try expect.equal(@as(u32, 2), counting.calls);
        try expect.equal(@as(u32, 4), keptNames(&cache, io));
    }
}

test "a static entry for one port leaves the other ports' service bindings" {
    const Bound = struct {
        asked: u32 = 0,
        resolving: Interface = .{ .lookupFn = lookupNone, .serviceFn = answer },

        fn lookupNone(_: Io, _: *Interface, _: []const u8, _: u16, _: ?IpAddress.Family, _: []IpAddress) LookupError![]IpAddress {
            return error.NoAddressReturned;
        }

        fn answer(_: Allocator, _: Io, interface: *Interface, _: []const u8) ServiceError!?Binding {
            const self: *@This() = @alignCast(@fieldParentPtr("resolving", interface));
            self.asked += 1;
            return null;
        }
    };
    const io = test_io.io();
    var bound: Bound = .{};
    const entries = [_]Static.Entry{.{ .host = "git.example", .port = 443, .addresses = &.{.{ .ip4 = .loopback(0) }} }};
    var static: Static = .init(&entries, .{ .interface = &bound.resolving });
    const r = static.resolver();
    try expect.equal(null, try r.service(testing.allocator, io, "git.example", 443));
    try expect.equal(@as(u32, 0), bound.asked);
    try expect.equal(null, try r.service(testing.allocator, io, "git.example", 8443));
    try expect.equal(@as(u32, 1), bound.asked);
}

test "a cache that cannot allocate still answers" {
    const io = test_io.io();
    var counting: Counting = .{};
    var cache: Cache = .init(testing.failing_allocator, counting.resolver(), .{});
    defer cache.deinit(io);
    var out: [4]IpAddress = undefined;
    try expect.equal(@as(usize, 2), (try cache.resolver().lookup(test_io.io(), "a.example", 80, null, &out, .none)).len);
    try expect.equal(@as(usize, 2), (try cache.resolver().lookup(test_io.io(), "a.example", 80, null, &out, .none)).len);
    try expect.equal(@as(u32, 2), counting.calls);
}

test "fuzz: any entry is read or refused, and one read has its host and addresses" {
    const seeds = [_][]const u8{ "example.com:443:127.0.0.1", "+a:*:[::1],10.0.0.1", "h:80: 1.2.3.4 ,", "x:99999:1.1.1.1" };
    try shakedown.check(std.testing.allocator, {}, struct {
        fn one(_: void, case: *shakedown.Case) anyerror!void {
            const gen = shakedown.gen;
            const s = case.source;
            // A known entry with a few bytes changed, or bytes from the
            // entry's own alphabet.
            var buf: [96]u8 = undefined;
            var len: usize = 0;
            if (gen.boolean(s)) {
                const seed = gen.oneOf(s, []const u8, &seeds);
                @memcpy(buf[0..seed.len], seed);
                len = seed.len;
                for (0..gen.intRange(s, u8, 0, 4)) |_| buf[gen.intRange(s, usize, 0, len - 1)] = gen.oneOf(s, u8, "a:.,[]*+ 19f");
            } else {
                while (len < buf.len and s.more(24)) : (len += 1) buf[len] = gen.oneOf(s, u8, "a:.,[]*+ 019f");
            }
            const text = buf[0..len];
            var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
            defer arena.deinit();
            const entry = Static.parseEntry(arena.allocator(), text) catch return;
            try std.testing.expect(entry.host.len != 0);
            try std.testing.expect(std.mem.findScalar(u8, entry.host, ':') == null);
        }
    }.one, .{});
}

test "an origin's records are under its name on 443, and under its port's prefix elsewhere" {
    var buf: [dns.max_name]u8 = undefined;
    try testing.expectEqualStrings("example.com", try serviceName("example.com.", 443, &buf));
    try testing.expectEqualStrings("_8443._https.example.com", try serviceName("example.com", 8443, &buf));
    try testing.expectEqualStrings("example.com", originOf("_8443._https.example.com"));
    try testing.expectEqualStrings("example.com", originOf("example.com"));
    try expect.equal(@as(u16, 8443), portOf("_8443._https.example.com"));
    try expect.equal(@as(u16, 443), portOf("example.com"));
}
