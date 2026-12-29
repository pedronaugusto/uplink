//! A cookie store (RFC 6265bis): what servers set with `Set-Cookie`, kept
//! and sent back in a `Cookie` field to the requests it belongs to. A jar
//! is the caller's: one may serve several clients, and is safe to share
//! between tasks. It reads and writes the Netscape cookie file that git
//! (`http.cookieFile`, `http.saveCookies`) and browsers' exporters use.
//!
//! Cookies are filed by domain, so a request looks at the few domains its
//! host lies in, not at every cookie. Storing allocates; sending never
//! does.
//!
//! The store follows RFC 6265bis §5.7: a `Domain` must cover the request's
//! host and not be a public suffix; a `Secure` cookie is taken only over
//! `https`, and a plain one may not shadow it; `__Secure-` and `__Host-`
//! names keep their promises; the longest path is sent first. Expired
//! cookies are dropped as they are met. There is no public suffix list in
//! uplink: `Options.public_suffix` plugs one in, and without one a domain
//! of a single label (`com`, `local`) is taken as a suffix. A name with the
//! root's dot at its end (`example.com.`) is the name without it, in a
//! request's host, in a `Domain` and in a file.

const std = @import("std");
const builtin = @import("builtin");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const ascii_host = @import("ascii_host.zig");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const cookie = wire.cookie;
const fields = wire.fields;
const url_mod = wire.url;

const CookieJar = @This();

gpa: Allocator,
options: Options,
/// Private: the cookies, reached only through the lock beside them.
state: aegis.BlockingGuarded(State),
/// Private: cookies kept in all, and readable without the lock: a request
/// with no cookie to send reads it alone, and pays for no lock.
total: sync.Gauge = .init(.fromRaw(0)),

/// What the lock guards.
const State = struct {
    /// Lower-cased domains, owned, to their cookies.
    domains: std.StringHashMapUnmanaged(std.ArrayList(*Cookie)) = .empty,
    /// The order cookies were made in.
    next_seq: u64 = 0,
    /// The cookies one request sends, sorted; kept for the next.
    scratch: std.ArrayList(*Cookie) = .empty,
    /// Every cookie without `Secure`, and every one with it, each in the order
    /// of `seq`: the oldest is the first.
    plain: std.DoublyLinkedList = .{},
    secure: std.DoublyLinkedList = .{},
    /// No cookie expires before this, in seconds since the epoch: a full jar
    /// looks for expired ones only from then on.
    soonest: i64 = std.math.maxInt(i64),
    /// In test builds, the cookies looked at by what goes past one domain's.
    looked: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},

    fn look(s: *State) void {
        if (builtin.is_test) s.looked += 1;
    }

    fn cookieOf(node: *std.DoublyLinkedList.Node) *Cookie {
        return @fieldParentPtr("node", node);
    }

    /// The list a cookie is in, by whether it is `Secure`.
    fn madeOf(s: *State, secure: bool) *std.DoublyLinkedList {
        return if (secure) &s.secure else &s.plain;
    }

    /// Of `plain` and `secure`, each a place in its list, the older cookie,
    /// stepped past; null at the end of both.
    fn nextMade(plain: *?*std.DoublyLinkedList.Node, secure: *?*std.DoublyLinkedList.Node) ?*Cookie {
        const from = if (secure.*) |b| (if (plain.*) |a| (if (cookieOf(a).seq < cookieOf(b).seq) plain else secure) else secure) else plain;
        const node = from.* orelse return null;
        from.* = node.next;
        return cookieOf(node);
    }
};

/// How much a jar keeps, and how it knows a public suffix.
pub const Options = struct {
    /// Cookies kept for one domain. Past it the expired ones go, then the
    /// oldest without `Secure`, then the oldest.
    max_per_domain: u16 = 50,
    /// Cookies kept in all; past it, they go in the same order.
    max_total: u32 = 3000,
    /// Whether a domain is a public suffix (`co.uk`, `github.io`), where no
    /// cookie may be set for every host under it.
    public_suffix: ?*const PublicSuffix = null,
};

/// A public suffix list, the caller's: a field of the type that holds the
/// list, which `isFn` finds by `@fieldParentPtr`.
pub const PublicSuffix = struct {
    /// Whether `domain`, lower-cased and without the root's dot, is a public
    /// suffix.
    isFn: *const fn (ps: *const PublicSuffix, domain: []const u8) bool,
};

/// One kept cookie. Every slice is in `bytes`.
pub const Cookie = struct {
    name: []const u8,
    value: []const u8,
    /// Lower-cased, without the root's dot.
    domain: []const u8,
    path: []const u8,
    /// Seconds since the epoch; null for a session cookie, which goes with
    /// the jar.
    expires: ?i64,
    /// Sent to `domain` alone, not to the hosts under it.
    host_only: bool,
    secure: bool,
    http_only: bool,
    same_site: cookie.SameSite,
    /// Private: the order it was made in.
    seq: u64,
    bytes: []u8,
    /// Private: its place among all the jar's, in the order of `seq`.
    node: std.DoublyLinkedList.Node = .{},

    fn expired(c: *const Cookie, now: i64) bool {
        const e = c.expires orelse return false;
        return e <= now;
    }
};

pub fn init(gpa: Allocator, options: Options) CookieJar {
    return .{ .gpa = gpa, .options = options, .state = .init(.{}) };
}

/// Free every cookie. No task may be using the jar.
pub fn deinit(jar: *CookieJar, io: Io) void {
    var held = jar.state.acquireUncancelable(io);
    const s = held.value();
    var it = s.domains.iterator();
    while (it.next()) |kv| {
        for (kv.value_ptr.items) |c| jar.freeCookie(c);
        kv.value_ptr.deinit(jar.gpa);
        jar.gpa.free(kv.key_ptr.*);
    }
    s.domains.deinit(jar.gpa);
    s.scratch.deinit(jar.gpa);
    held.deinit(io);
    jar.* = undefined;
}

fn freeCookie(jar: *CookieJar, c: *Cookie) void {
    jar.gpa.free(c.bytes);
    jar.gpa.destroy(c);
}

/// Count `c`, just put in its domain's list, among the jar's: beside `aged`,
/// whose age it has, in the order they were made in, or last.
fn keep(jar: *CookieJar, s: *State, c: *Cookie, aged: ?*Cookie) void {
    const made = s.madeOf(c.secure);
    var before = made.last;
    if (aged) |old| {
        if (old.secure == c.secure) {
            before = &old.node;
        } else while (before) |n| : (before = n.prev) {
            // `aged` is in the other list: its age is looked for in this one.
            s.look();
            if (State.cookieOf(n).seq < c.seq) break;
        }
    }
    if (before) |n| made.insertAfter(n, &c.node) else made.prepend(&c.node);
    if (c.expires) |at| s.soonest = @min(s.soonest, at);
    _ = jar.total.fetchAddWrapping(.fromRaw(1), .monotonic);
}

/// Free `c`, just taken out of its domain's list.
fn forget(jar: *CookieJar, s: *State, c: *Cookie) void {
    s.madeOf(c.secure).remove(&c.node);
    jar.freeCookie(c);
    _ = jar.total.fetchSubWrapping(.fromRaw(1), .monotonic);
}

/// How many cookies are kept, expired ones not yet met included.
pub fn count(jar: *const CookieJar) u32 {
    return jar.total.load(.monotonic).raw();
}

/// Seconds since the epoch, now: the calendar clock in the seconds a
/// cookie's expiry is written in.
fn nowOf(io: Io) i64 {
    return span.calendar(io).raw();
}

/// Take one `Set-Cookie` value from a response to `url`. One the rules
/// refuse is dropped, as a browser drops it.
pub fn store(jar: *CookieJar, io: Io, url: url_mod.Url, set_cookie: []const u8) Allocator.Error!void {
    return jar.storeAt(io, url, set_cookie, nowOf(io));
}

/// Take every `Set-Cookie` of a response to `url`.
pub fn storeAll(jar: *CookieJar, io: Io, url: url_mod.Url, headers: *const fields.Headers) Allocator.Error!void {
    if (headers.getKnown(.@"set-cookie") == null) return;
    const now = nowOf(io);
    var it = headers.iterator();
    while (it.next()) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, "set-cookie")) try jar.storeAt(io, url, f.value, now);
    }
}

fn storeAt(jar: *CookieJar, io: Io, url: url_mod.Url, set_cookie: []const u8, now: i64) Allocator.Error!void {
    const sc = cookie.parse(set_cookie) orelse return;
    var host_buf: [Io.net.HostName.max_len]u8 = undefined;
    const host = nameOf(&host_buf, url.host) orelse return;
    var domain_buf: [Io.net.HostName.max_len]u8 = undefined;
    var domain: []const u8 = host;
    var host_only = true;
    if (sc.domain) |d| {
        const lower = nameOf(&domain_buf, d) orelse return;
        if (jar.isPublicSuffix(lower)) {
            if (!std.mem.eql(u8, lower, host)) return;
        } else {
            if (!cookie.domainMatch(host, lower)) return;
            domain = lower;
            host_only = false;
        }
    }
    const path = sc.path orelse cookie.defaultPath(cookie.pathOf(url.target));
    const secure = secureContext(url, host);
    if (sc.secure and !secure) return;
    if (!prefixKept(sc, host_only, path)) return;
    var expires: ?i64 = if (sc.expires) |at| at.raw() else null;
    if (sc.max_age) |age| expires = expiry(now, age);
    const in: Incoming = .{ .sc = sc, .domain = domain, .path = path, .expires = expires, .host_only = host_only };

    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    if (!sc.secure and !secure and shadowsSecure(s, domain, sc.name, path, now)) return;
    if (expires) |e| if (e <= now) return jar.remove(s, in);
    return jar.insert(s, in, .kept, now);
}

/// A cookie the rules let in.
const Incoming = struct {
    sc: cookie.SetCookie,
    /// As `nameOf` gives it, or `no_domain`.
    domain: []const u8,
    path: []const u8,
    expires: ?i64,
    host_only: bool,

    /// Where in `list`, its domain's, the cookie is that it replaces: the one
    /// of the same name, host-only flag and path.
    fn placeIn(in: Incoming, list: []const *Cookie) ?usize {
        for (list, 0..) |old, i| {
            if (old.host_only == in.host_only and std.mem.eql(u8, old.name, in.sc.name) and std.mem.eql(u8, old.path, in.path)) return i;
        }
        return null;
    }
};

/// Keep `in`, in place of the cookie it replaces, whose age it has with
/// `.kept`. All that can fail is done before the old cookie goes, so with no
/// memory the jar stays as it was.
fn insert(jar: *CookieJar, s: *State, in: Incoming, age: enum { kept, new }, now: i64) Allocator.Error!void {
    const gop = try s.domains.getOrPut(jar.gpa, in.domain);
    if (!gop.found_existing) {
        gop.key_ptr.* = jar.gpa.dupe(u8, in.domain) catch |err| {
            s.domains.removeByPtr(gop.key_ptr);
            return err;
        };
        gop.value_ptr.* = .empty;
    }
    // A domain is kept for its cookies: one left with none goes too.
    errdefer jar.dropEmpty(s, gop.key_ptr.*);
    const list = gop.value_ptr;
    const at = in.placeIn(list.items);
    const old: ?*Cookie = if (at) |i| list.items[i] else null;
    const aged: ?*Cookie = switch (age) {
        .kept => old,
        .new => null,
    };
    // Room for every cookie in the list a request sends, so sending never
    // allocates or drops one.
    try s.scratch.ensureTotalCapacity(jar.gpa, (jar.total.load(.monotonic).add(.fromRaw(1)) catch return error.OutOfMemory).raw());
    if (at == null) try list.ensureUnusedCapacity(jar.gpa, 1);
    const c = try jar.make(in, gop.key_ptr.*, if (aged) |o| o.seq else s.next_seq);
    // Nothing fails from here on.
    if (aged == null) s.next_seq += 1;
    if (at) |i| list.items[i] = c else list.appendAssumeCapacity(c);
    jar.keep(s, c, aged);
    if (old) |o| jar.forget(s, o);
    jar.enforceLimits(s, gop.key_ptr.*, now);
}

/// Drop the cookie `in`, which has expired, replaces.
fn remove(jar: *CookieJar, s: *State, in: Incoming) void {
    const list = s.domains.getPtr(in.domain) orelse return;
    const at = in.placeIn(list.items) orelse return;
    jar.forget(s, list.orderedRemove(at));
    jar.dropEmpty(s, in.domain);
}

/// A host or a domain as the jar has it, in `buf`: lower-cased, without the
/// root's dot. Null for what no cookie is kept for: an empty name or an empty
/// last label, a name past the longest there is, and an address with a dot
/// after it, which is looked up as a name and may lead anywhere.
fn nameOf(buf: *[Io.net.HostName.max_len]u8, text: []const u8) ?[]const u8 {
    const bare = ascii_host.withoutRoot(text);
    if (bare.len == 0 or bare.len > buf.len or bare[bare.len - 1] == '.') return null;
    if (bare.len != text.len and cookie.isAddress(bare)) return null;
    return std.ascii.lowerString(buf, bare);
}

/// Whether a request to `url`, whose name in the jar is `host`, may set and
/// be sent `Secure` cookies: over TLS, or to the loopback host by name or
/// address, as curl and RFC 6265bis treat it.
fn secureContext(url: url_mod.Url, host: []const u8) bool {
    return url.secure or std.mem.eql(u8, host, "localhost") or std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "::1");
}

/// When a cookie that arrives at `now` with `age` expires, in seconds since
/// the epoch: a zero age at once, one past the clock's range never.
fn expiry(now: i64, age: cookie.MaxAge) i64 {
    if (age.eql(.fromRaw(0))) return std.math.minInt(i64);
    const sum = aegis.int.Checked(i64).init(now).add(age.raw()) catch return std.math.maxInt(i64);
    return sum.raw();
}

/// The rules of the `__Secure-` and `__Host-` name prefixes.
fn prefixKept(sc: cookie.SetCookie, host_only: bool, path: []const u8) bool {
    const text = if (sc.name.len != 0) sc.name else sc.value;
    if (std.ascii.startsWithIgnoreCase(text, "__Secure-")) return sc.name.len != 0 and sc.secure;
    if (std.ascii.startsWithIgnoreCase(text, "__Host-")) return sc.name.len != 0 and sc.secure and host_only and std.mem.eql(u8, path, "/");
    return true;
}

fn isPublicSuffix(jar: *const CookieJar, domain: []const u8) bool {
    if (jar.options.public_suffix) |ps| return ps.isFn(ps, domain);
    return std.mem.findScalar(u8, domain, '.') == null;
}

/// Whether a plain cookie `name` of `domain` at `path` would shadow a
/// `Secure` one (RFC 6265bis §5.7, step 16): one of a domain that matches
/// either way, at `path` or above it, and not expired at `now`.
fn shadowsSecure(s: *State, domain: []const u8, name: []const u8, path: []const u8, now: i64) bool {
    var node = s.secure.first;
    while (node) |n| : (node = n.next) {
        const c = State.cookieOf(n);
        s.look();
        if (c.expired(now) or !std.mem.eql(u8, c.name, name)) continue;
        if (!cookie.domainMatch(domain, c.domain) and !cookie.domainMatch(c.domain, domain)) continue;
        if (cookie.pathMatch(path, c.path)) return true;
    }
    return false;
}

/// `in` as a cookie of the jar's, `domain` being its domain's own name there.
fn make(jar: *CookieJar, in: Incoming, domain: []const u8, seq: u64) Allocator.Error!*Cookie {
    const sc = in.sc;
    const path = in.path;
    const bytes = try jar.gpa.alloc(u8, sc.name.len + sc.value.len + path.len);
    errdefer jar.gpa.free(bytes);
    const c = try jar.gpa.create(Cookie);
    @memcpy(bytes[0..sc.name.len], sc.name);
    @memcpy(bytes[sc.name.len..][0..sc.value.len], sc.value);
    @memcpy(bytes[sc.name.len + sc.value.len ..], path);
    c.* = .{
        .name = bytes[0..sc.name.len],
        .value = bytes[sc.name.len..][0..sc.value.len],
        .domain = domain,
        .path = bytes[sc.name.len + sc.value.len ..],
        .expires = in.expires,
        .host_only = in.host_only,
        .secure = sc.secure,
        .http_only = sc.http_only,
        .same_site = sc.same_site,
        .seq = seq,
        .bytes = bytes,
    };
    return c;
}

/// Past the cap of `domain`, one of the jar's, or of the jar: expired
/// cookies go, then the oldest without `Secure`, then the oldest, and with a
/// domain's last cookie the domain (RFC 6265bis §5.7, where the age is the
/// last use's: a jar's is when the cookie was made).
fn enforceLimits(jar: *CookieJar, s: *State, domain: []const u8, now: i64) void {
    const list = s.domains.getPtr(domain).?;
    if (list.items.len > jar.options.max_per_domain) {
        jar.purgeExpired(s, list, now);
        while (list.items.len > jar.options.max_per_domain) jar.forget(s, list.orderedRemove(firstToGo(list.items)));
        jar.dropEmpty(s, domain);
    }
    if (jar.overfull() and s.soonest <= now) jar.purgeAll(s, now);
    while (jar.overfull()) {
        const c = State.cookieOf(s.plain.first orelse s.secure.first orelse break);
        s.look();
        // The domain's own name, which the cookie does not own.
        const emptied = c.domain;
        const its = s.domains.getPtr(emptied).?;
        _ = its.orderedRemove(std.mem.findScalar(*Cookie, its.items, c).?);
        jar.forget(s, c);
        jar.dropEmpty(s, emptied);
    }
}

fn overfull(jar: *const CookieJar) bool {
    return jar.total.load(.monotonic).compare(.fromRaw(jar.options.max_total)) == .gt;
}

/// Which of `list`, not empty, goes first: the oldest without `Secure`, or the
/// oldest where all have it.
fn firstToGo(list: []const *Cookie) usize {
    var first: usize = 0;
    for (list, 0..) |c, i| {
        const sooner = if (c.secure == list[first].secure) c.seq < list[first].seq else list[first].secure;
        if (sooner) first = i;
    }
    return first;
}

/// Drop every expired cookie, and learn when the next one expires.
fn purgeAll(jar: *CookieJar, s: *State, now: i64) void {
    var soonest: i64 = std.math.maxInt(i64);
    var it = s.domains.iterator();
    while (it.next()) |kv| {
        jar.purgeExpired(s, kv.value_ptr, now);
        for (kv.value_ptr.items) |c| {
            s.look();
            if (c.expires) |at| soonest = @min(soonest, at);
        }
        // Takes out this entry alone: the ones to come stay where they are.
        jar.dropEmpty(s, kv.key_ptr.*);
    }
    s.soonest = soonest;
}

fn purgeExpired(jar: *CookieJar, s: *State, list: *std.ArrayList(*Cookie), now: i64) void {
    var i: usize = 0;
    while (i < list.items.len) {
        if (list.items[i].expired(now)) {
            jar.forget(s, list.orderedRemove(i));
        } else i += 1;
    }
}

/// Drop a domain with no cookies left.
fn dropEmpty(jar: *CookieJar, s: *State, domain: []const u8) void {
    const list = s.domains.getPtr(domain) orelse return;
    if (list.items.len != 0) return;
    list.deinit(jar.gpa);
    const kv = s.domains.fetchRemove(domain).?;
    jar.gpa.free(kv.key);
}

/// Write `Cookie: …` and its line end for a request to `url`, with the
/// cookies that go to it, longest path first: whether any went. A
/// session-long cookie and a persistent one alike; expired ones are
/// dropped as they are met.
pub fn writeField(jar: *CookieJar, io: Io, w: *Io.Writer, url: url_mod.Url) Io.Writer.Error!bool {
    if (jar.total.load(.monotonic).eql(.fromRaw(0))) return false;
    var host_buf: [Io.net.HostName.max_len]u8 = undefined;
    const host = nameOf(&host_buf, url.host) orelse return false;
    const path = cookie.pathOf(url.target);
    const secure = secureContext(url, host);
    const now = nowOf(io);
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    s.scratch.clearRetainingCapacity();
    // The host, then each domain above it; an address is only itself.
    var domain = host;
    const address = cookie.isAddress(host);
    while (true) {
        if (s.domains.getPtr(domain)) |list| {
            jar.purgeExpired(s, list, now);
            for (list.items) |c| {
                if (c.host_only and domain.len != host.len) continue;
                if (c.secure and !secure) continue;
                if (!cookie.pathMatch(path, c.path)) continue;
                s.scratch.appendAssumeCapacity(c);
            }
            jar.dropEmpty(s, domain);
        }
        if (address) break;
        const dot = std.mem.findScalar(u8, domain, '.') orelse break;
        domain = domain[dot + 1 ..];
    }
    if (sharesNoDomain(host)) if (s.domains.getPtr(no_domain)) |list| {
        jar.purgeExpired(s, list, now);
        for (list.items) |c| {
            if (c.secure and !secure) continue;
            if (!cookie.pathMatch(path, c.path)) continue;
            s.scratch.appendAssumeCapacity(c);
        }
        jar.dropEmpty(s, no_domain);
    };
    if (s.scratch.items.len == 0) return false;
    std.sort.insertion(*Cookie, s.scratch.items, {}, sendFirst);
    try w.writeAll("Cookie: ");
    for (s.scratch.items, 0..) |c, i| {
        if (i != 0) try w.writeAll("; ");
        if (c.name.len != 0) {
            try w.writeAll(c.name);
            try w.writeByte('=');
        }
        try w.writeAll(c.value);
    }
    try w.writeAll("\r\n");
    return true;
}

/// The domain of a cookie that has none: one read from a `Set-Cookie:` line
/// with no `Domain`. `save` leaves such a cookie out, as curl does.
const no_domain = "";

/// Whether curl's cookie table keeps `host`'s cookies in the slot where it
/// keeps those with no domain (`cookiehash`, its first of 63): an address,
/// or a name whose last two labels hash there. curl sends a cookie with no
/// domain only to such hosts (`Curl_cookie_getlist`).
fn sharesNoDomain(host: []const u8) bool {
    // A host that is no address literal is a name, judged below.
    const literal: ?Io.net.IpAddress = Io.net.IpAddress.parseLiteral(host) catch null;
    if (literal != null) return true;
    var top = host;
    if (std.mem.findScalarLast(u8, host, '.')) |last| {
        if (std.mem.findScalarLast(u8, host[0..last], '.')) |first| top = host[first + 1 ..];
    }
    // curl's `cookie_hash_domain`, in its `size_t`.
    var h: usize = 5381;
    for (top) |c| {
        h +%= h << 5;
        h ^= std.ascii.toUpper(c);
    }
    return h % 63 == 0;
}

fn sendFirst(_: void, a: *Cookie, b: *Cookie) bool {
    if (a.path.len != b.path.len) return a.path.len > b.path.len;
    return a.seq < b.seq;
}

/// Forget every cookie.
pub fn clear(jar: *CookieJar, io: Io) void {
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    var it = s.domains.iterator();
    while (it.next()) |kv| {
        for (kv.value_ptr.items) |c| jar.freeCookie(c);
        kv.value_ptr.deinit(jar.gpa);
        jar.gpa.free(kv.key_ptr.*);
    }
    s.domains.clearRetainingCapacity();
    s.plain = .{};
    s.secure = .{};
    s.soonest = std.math.maxInt(i64);
    jar.total.store(.fromRaw(0), .monotonic);
}

/// Forget the session cookies, as a browser does when it closes.
pub fn clearSession(jar: *CookieJar, io: Io) void {
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    var it = s.domains.iterator();
    while (it.next()) |kv| {
        const list = kv.value_ptr;
        var i: usize = 0;
        while (i < list.items.len) {
            if (list.items[i].expires == null) {
                jar.forget(s, list.orderedRemove(i));
            } else i += 1;
        }
        // Takes out this entry alone: the ones to come stay where they are.
        jar.dropEmpty(s, kv.key_ptr.*);
    }
}

/// Errors from `load`.
pub const LoadError = error{
    ReadFailed,
    /// A line longer than the reader's buffer.
    StreamTooLong,
    OutOfMemory,
};

/// Read cookies from a Netscape cookie file:
/// `domain`, `TRUE` when hosts under it get it, `path`, `TRUE` for secure,
/// expiry in seconds (0 for a session cookie), name and value, separated by
/// tabs; `#HttpOnly_` before an HTTP-only cookie's domain; other `#` lines
/// are comments. A line that starts `Set-Cookie:` is a response's header
/// as curl reads one there (`cookie_load`): see `loadHeader`. Lines that are
/// not cookies, and expired cookies, are skipped. A cookie read replaces one
/// of the same name, domain and path.
pub fn load(jar: *CookieJar, io: Io, r: *Io.Reader) LoadError!void {
    const now = nowOf(io);
    while (true) {
        const taken = r.takeDelimiter('\n') catch |err| return switch (err) {
            error.ReadFailed => error.ReadFailed,
            error.StreamTooLong => error.StreamTooLong,
        };
        const raw = taken orelse return;
        const line = std.mem.trimEnd(u8, raw, "\r");
        try jar.loadLine(io, line, now);
    }
}

fn loadLine(jar: *CookieJar, io: Io, line: []const u8, now: i64) Allocator.Error!void {
    if (std.ascii.startsWithIgnoreCase(line, "Set-Cookie:")) return jar.loadHeader(io, std.mem.trimStart(u8, line["Set-Cookie:".len..], " \t"), now);
    var text = line;
    var http_only = false;
    if (std.mem.startsWith(u8, text, "#HttpOnly_")) {
        http_only = true;
        text = text["#HttpOnly_".len..];
    } else if (text.len == 0 or text[0] == '#') return;
    var parts: [6][]const u8 = undefined;
    var it = std.mem.splitScalar(u8, text, '\t');
    for (&parts) |*p| p.* = it.next() orelse return;
    const domain_raw = if (parts[0].len != 0 and parts[0][0] == '.') parts[0][1..] else parts[0];
    var domain_buf: [Io.net.HostName.max_len]u8 = undefined;
    const domain = nameOf(&domain_buf, domain_raw) orelse return;
    const name = parts[5];
    // The last, to the line's end: a value may hold a tab.
    const value = it.rest();
    if (name.len + value.len > cookie.max_name_value) return;
    if (fields.hasControl(name) or fields.hasControl(value) or std.mem.findScalar(u8, name, ';') != null or std.mem.findScalar(u8, value, ';') != null) return;
    const path = parts[2];
    if (path.len == 0 or path[0] != '/') return;
    // A line whose expiry is no number is not a cookie; the file's other lines are read.
    const expires_n: i64 = (std.fmt.parseInt(i64, parts[4], 10) catch null) orelse return;
    const expires: ?i64 = if (expires_n == 0) null else expires_n;
    if (expires) |e| if (e <= now) return;
    const sc: cookie.SetCookie = .{
        .name = name,
        .value = value,
        .secure = std.ascii.eqlIgnoreCase(parts[3], "TRUE"),
        .http_only = http_only,
    };
    return jar.put(io, .{ .sc = sc, .domain = domain, .path = path, .expires = expires, .host_only = !std.ascii.eqlIgnoreCase(parts[1], "TRUE") }, now);
}

/// A `Set-Cookie:` line of a cookie file, as curl takes one with no host
/// to judge it by (`Curl_cookie_add` with no domain or path): its `Domain`
/// makes it a cookie of that domain and the hosts under it; with none it has
/// no domain (`no_domain`), and is sent where curl's table keeps cookies
/// with no domain (`sharesNoDomain`); with no `Path` it goes to every path.
/// `Secure` is kept, as curl keeps it from a file.
fn loadHeader(jar: *CookieJar, io: Io, text: []const u8, now: i64) Allocator.Error!void {
    const sc = cookie.parse(text) orelse return;
    var domain_buf: [Io.net.HostName.max_len]u8 = undefined;
    var domain: []const u8 = no_domain;
    if (sc.domain) |d| domain = nameOf(&domain_buf, d) orelse return;
    // curl's `__Host-` asks for a path written as `/`, which a cookie with
    // none has not.
    if (!prefixKept(sc, sc.domain == null, sc.path orelse "")) return;
    var expires: ?i64 = if (sc.expires) |at| at.raw() else null;
    if (sc.max_age) |age| expires = expiry(now, age);
    if (expires) |e| if (e <= now) return;
    return jar.put(io, .{ .sc = sc, .domain = domain, .path = sc.path orelse "/", .expires = expires, .host_only = sc.domain == null }, now);
}

/// Keep a cookie read from a file, in place of one of the same name,
/// domain, host-only flag and path, as the newest of the jar's.
fn put(jar: *CookieJar, io: Io, in: Incoming, now: i64) Allocator.Error!void {
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    return jar.insert(held.value(), in, .new, now);
}

/// Which cookies `save` writes.
pub const SaveOptions = struct {
    /// Session cookies too, with expiry 0, as curl writes its cookie jar
    /// (git's `http.saveCookies`).
    session: bool = false,
};

/// Write the unexpired cookies as a Netscape cookie file, oldest first. One
/// with a tab in its name or its path is left out: the file has tabs between
/// its columns, and could not say where they end.
pub fn save(jar: *CookieJar, io: Io, w: *Io.Writer, options: SaveOptions) Io.Writer.Error!void {
    const now = nowOf(io);
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    const s = held.value();
    try w.writeAll("# Netscape HTTP Cookie File\n\n");
    var plain = s.plain.first;
    var secure = s.secure.first;
    while (State.nextMade(&plain, &secure)) |c| {
        s.look();
        // One with no domain is left out, as curl leaves it out.
        if (c.expired(now) or (c.expires == null and !options.session) or c.domain.len == 0) continue;
        if (std.mem.findScalar(u8, c.name, '\t') != null or std.mem.findScalar(u8, c.path, '\t') != null) continue;
        try w.print("{s}{s}{s}\t{s}\t{s}\t{s}\t{d}\t{s}\t{s}\n", .{
            if (c.http_only) "#HttpOnly_" else "",
            if (c.host_only) "" else ".",
            c.domain,
            if (c.host_only) "FALSE" else "TRUE",
            c.path,
            if (c.secure) "TRUE" else "FALSE",
            c.expires orelse 0,
            c.name,
            c.value,
        });
    }
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const test_io = @import("../testing/io.zig");
const shakedown = @import("shakedown");

fn field(jar: *CookieJar, io: Io, url: []const u8) ![]const u8 {
    const S = struct {
        threadlocal var buf: [1024]u8 = undefined;
    };
    var w: Io.Writer = .fixed(&S.buf);
    if (!try jar.writeField(io, &w, try url_mod.parse(url))) return "";
    return w.buffered();
}

test "cookies go back to their host, domain and path, longest path first" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const from = try url_mod.parse("https://www.example.com/docs/page");
    try jar.store(io, from, "host=1");
    try jar.store(io, from, "wide=2; Domain=.Example.com; Path=/");
    try jar.store(io, from, "deep=3; Path=/docs/web");
    try jar.store(io, from, "safe=4; Secure; Path=/");
    try testing.expectEqualStrings("Cookie: deep=3; host=1; wide=2; safe=4\r\n", try field(&jar, io, "https://www.example.com/docs/web/x"));
    try testing.expectEqualStrings("Cookie: wide=2\r\n", try field(&jar, io, "http://api.example.com/docs"));
    try testing.expectEqualStrings("Cookie: host=1; wide=2\r\n", try field(&jar, io, "http://WWW.example.com/docs"));
    try testing.expectEqualStrings("", try field(&jar, io, "https://example.org/"));
    try expect.equal(@as(u32, 4), jar.count());
}

test "the store's rules refuse what a browser refuses" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const plain = try url_mod.parse("http://www.example.com/");
    const secure = try url_mod.parse("https://www.example.com/");
    try jar.store(io, plain, "a=1; Domain=other.com");
    try jar.store(io, plain, "b=1; Domain=com");
    try jar.store(io, plain, "c=1; Secure");
    try jar.store(io, secure, "__Secure-d=1");
    try jar.store(io, secure, "__Host-e=1; Secure; Domain=example.com");
    try jar.store(io, secure, "__Host-f=1; Secure; Path=/sub");
    try expect.equal(@as(u32, 0), jar.count());
    try jar.store(io, secure, "__Host-ok=1; Secure; Path=/");
    try jar.store(io, secure, "s=secret; Secure");
    try jar.store(io, plain, "s=shadow");
    try expect.equal(@as(u32, 2), jar.count());
    // A domain of one label is a suffix, but may still be the host's own.
    const local = try url_mod.parse("http://localhost/");
    try jar.store(io, local, "l=1; Domain=localhost");
    try testing.expectEqualStrings("Cookie: l=1\r\n", try field(&jar, io, "http://localhost/"));
}

test "a name with the root's dot is the name without it" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    // A domain of one label is one with a dot after it too.
    const dotted = try url_mod.parse("http://Example.com./");
    try jar.store(io, dotted, "a=1; Domain=com.");
    try jar.store(io, dotted, "a=1; Domain=com");
    try jar.store(io, dotted, "a=1; Domain=..");
    try expect.equal(@as(u32, 0), jar.count());
    // Kept once, and sent to the name however it is written.
    try jar.store(io, dotted, "h=1");
    try jar.store(io, try url_mod.parse("http://example.com/"), "h=2");
    try jar.store(io, dotted, "w=3; Domain=example.com.; Max-Age=60");
    try expect.equal(@as(u32, 2), jar.count());
    for ([_][]const u8{ "http://example.com/", "http://example.com./" }) |url| try testing.expectEqualStrings("Cookie: h=2; w=3\r\n", try field(&jar, io, url));
    for ([_][]const u8{ "http://www.example.com/", "http://www.example.com./" }) |url| try testing.expectEqualStrings("Cookie: w=3\r\n", try field(&jar, io, url));
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try jar.save(io, &w, .{});
    try testing.expect(std.mem.find(u8, w.buffered(), "\n.example.com\tTRUE\t/\tFALSE\t") != null);
    // In a file too.
    jar.clear(io);
    var in: Io.Reader = .fixed(".example.com.\tTRUE\t/\tFALSE\t0\tf\t1\n" ++
        "Set-Cookie: g=2; Domain=example.com.\n" ++
        "Set-Cookie: none=3; Domain=..\n");
    try jar.load(io, &in);
    try expect.equal(@as(u32, 2), jar.count());
    try testing.expectEqualStrings("Cookie: f=1; g=2\r\n", try field(&jar, io, "http://www.example.com/"));
}

test "a list of public suffixes is asked about a domain without the root's dot" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    const suffixes: PublicSuffix = .{ .isFn = struct {
        fn is(_: *const PublicSuffix, domain: []const u8) bool {
            return std.mem.eql(u8, domain, "co.uk");
        }
    }.is };
    var jar: CookieJar = .init(testing.allocator, .{ .public_suffix = &suffixes });
    defer jar.deinit(io);
    const url = try url_mod.parse("http://www.a.co.uk./");
    try jar.store(io, url, "s=1; Domain=co.uk.");
    try jar.store(io, url, "s=1; Domain=CO.UK");
    try expect.equal(@as(u32, 0), jar.count());
    try jar.store(io, url, "s=1; Domain=a.co.uk.");
    try testing.expectEqualStrings("Cookie: s=1\r\n", try field(&jar, io, "http://a.co.uk/"));
}

test "an address with a dot after it is no address, and has no cookies" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    try jar.store(io, try url_mod.parse("http://127.0.0.1/"), "a=1; Secure");
    try jar.store(io, try url_mod.parse("http://127.0.0.1./"), "b=2");
    try expect.equal(@as(u32, 1), jar.count());
    try testing.expectEqualStrings("", try field(&jar, io, "http://127.0.0.1./"));
    try testing.expectEqualStrings("Cookie: a=1\r\n", try field(&jar, io, "http://127.0.0.1/"));
    // The loopback host's name is looked up as that host with its dot too.
    try jar.store(io, try url_mod.parse("http://localhost./"), "l=1; Secure");
    try testing.expectEqualStrings("Cookie: l=1\r\n", try field(&jar, io, "http://localhost/"));
}

test "a cookie is replaced by name, domain and path, and expires as it says" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const url = try url_mod.parse("http://h.test/");
    try jar.store(io, url, "a=1; Max-Age=60");
    try jar.store(io, url, "b=2");
    try jar.store(io, url, "a=3; Max-Age=60");
    try testing.expectEqualStrings("Cookie: a=3; b=2\r\n", try field(&jar, io, "http://h.test/"));
    clock.advance(.fromSeconds(61));
    try testing.expectEqualStrings("Cookie: b=2\r\n", try field(&jar, io, "http://h.test/"));
    try jar.store(io, url, "b=gone; Max-Age=0");
    try testing.expectEqualStrings("", try field(&jar, io, "http://h.test/"));
    try expect.equal(@as(u32, 0), jar.count());
    try jar.store(io, url, "x=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT");
    try jar.store(io, url, "y=1; Expires=Thu, 01 Jan 2000 00:00:00 GMT");
    try testing.expectEqualStrings("Cookie: x=1\r\n", try field(&jar, io, "http://h.test/"));
}

test "a domain keeps its cap, and the jar its own, by dropping the oldest" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{ .max_per_domain = 2, .max_total = 3 });
    defer jar.deinit(io);
    const a = try url_mod.parse("http://a.test/");
    const b = try url_mod.parse("http://b.test/");
    try jar.store(io, a, "one=1");
    try jar.store(io, a, "two=2");
    try jar.store(io, a, "three=3");
    try testing.expectEqualStrings("Cookie: two=2; three=3\r\n", try field(&jar, io, "http://a.test/"));
    try jar.store(io, b, "four=4");
    try jar.store(io, b, "five=5");
    try expect.equal(@as(u32, 3), jar.count());
    try testing.expectEqualStrings("Cookie: three=3\r\n", try field(&jar, io, "http://a.test/"));
}

test "past a cap expired cookies go first, then the oldest without Secure, then the oldest" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    // The cap of one domain, then the jar's, the cookies on hosts apart.
    for ([_]bool{ true, false }) |one_domain| {
        errdefer std.debug.print("one domain: {}\n", .{one_domain});
        var jar: CookieJar = .init(testing.allocator, if (one_domain) .{ .max_per_domain = 3 } else .{ .max_total = 3 });
        defer jar.deinit(io);
        const steps = [_]struct { host: []const u8, cookie: []const u8, left: []const u8 }{
            .{ .host = "h1", .cookie = "a=1; Secure", .left = "a" },
            .{ .host = "h2", .cookie = "b=1", .left = "ab" },
            .{ .host = "h3", .cookie = "c=1; Secure; Max-Age=1", .left = "abc" },
            // `c` has expired by now: it goes, not `b`, the oldest without `Secure`.
            .{ .host = "h4", .cookie = "d=1", .left = "abd" },
            .{ .host = "h5", .cookie = "e=1; Secure", .left = "ade" },
            .{ .host = "h6", .cookie = "f=1; Secure", .left = "aef" },
            // One without `Secure` where all others have it is the first to go.
            .{ .host = "h7", .cookie = "g=1", .left = "aef" },
            .{ .host = "h8", .cookie = "h=1; Secure", .left = "efh" },
        };
        for (steps, 0..) |step, i| {
            errdefer std.debug.print("step {d}\n", .{i});
            if (i == 3) clock.advance(.fromSeconds(2));
            var buf: [32]u8 = undefined;
            const url = try std.mem.print(&buf, "https://{s}.test/", .{if (one_domain) "h" else step.host});
            try jar.store(io, try url_mod.parse(url), step.cookie);
            var out: Io.Writer.Allocating = .init(testing.allocator);
            defer out.deinit();
            try jar.save(io, &out.writer, .{ .session = true });
            var names: [8]u8 = undefined;
            var n: usize = 0;
            var lines = std.mem.splitScalar(u8, out.written(), '\n');
            while (lines.next()) |line| {
                if (line.len == 0 or line[0] == '#') continue;
                // A name of one letter and a value of one.
                names[n] = line[line.len - 3];
                n += 1;
            }
            try testing.expectEqualStrings(step.left, names[0..n]);
            try expect.equal(@as(u32, @intCast(n)), jar.count());
        }
    }
}

test "cookies a plain connection sets take no Secure cookie's room, nor its name" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{ .max_total = 60 });
    defer jar.deinit(io);
    try jar.store(io, try url_mod.parse("https://example.com/"), "sid=good; Secure");
    var url_buf: [32]u8 = undefined;
    var buf: [32]u8 = undefined;
    for (0..80) |i| try jar.store(io, try url_mod.parse("http://example.com/"), try std.mem.print(&buf, "c{d}=1", .{i}));
    for (0..80) |i| try jar.store(io, try url_mod.parse(try std.mem.print(&url_buf, "http://h{d}.test/", .{i})), "c=1");
    try jar.store(io, try url_mod.parse("http://example.com/"), "sid=other");
    try expect.equal(@as(u32, 60), jar.count());
    try testing.expectEqualStrings("Cookie: sid=good\r\n", try field(&jar, io, "https://example.com/"));
}

test "a cookie that gains or loses Secure keeps its age" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const url = try url_mod.parse("https://h.test/");
    for ([_][]const u8{ "a=1", "b=1; Secure", "c=1", "d=1; Secure" }) |set| try jar.store(io, url, set);
    for ([_][]const u8{ "c=2; Secure", "b=2", "a=2; Secure", "d=2" }) |set| try jar.store(io, url, set);
    try testing.expectEqualStrings("Cookie: a=2; b=2; c=2; d=2\r\n", try field(&jar, io, "https://h.test/"));
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try jar.save(io, &out.writer, .{ .session = true });
    var at: usize = 0;
    for ([_][]const u8{ "\ta\t2\n", "\tb\t2\n", "\tc\t2\n", "\td\t2\n" }) |end| {
        at = std.mem.findPos(u8, out.written(), at, end) orelse return error.TestUnexpectedResult;
    }
}

fn domainsOf(jar: *CookieJar, io: Io) usize {
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    return held.value().domains.count();
}

fn lookedAt(jar: *CookieJar, io: Io) usize {
    var held = jar.state.acquireUncancelable(io);
    defer held.deinit(io);
    defer held.value().looked = 0;
    return held.value().looked;
}

test "a full jar stores a cookie and saves its own without a walk through all of them for each" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{ .max_total = 300 });
    defer jar.deinit(io);
    var buf: [64]u8 = undefined;
    for (0..300) |i| try jar.store(io, try url_mod.parse(try std.mem.print(&buf, "http://h{d}.test/", .{i})), "a=1; Max-Age=60");
    // One more over plain HTTP: no Secure cookie to shadow, and the oldest goes.
    _ = lookedAt(&jar, io);
    try jar.store(io, try url_mod.parse("http://one-more.test/"), "a=1; Max-Age=60");
    try testing.expect(lookedAt(&jar, io) <= 1);
    try expect.equal(@as(u32, 300), jar.count());
    try testing.expectEqualStrings("", try field(&jar, io, "http://h0.test/"));
    try testing.expectEqualStrings("Cookie: a=1\r\n", try field(&jar, io, "http://h1.test/"));
    // Replaced, a cookie keeps its place, and the file is in that order.
    try jar.store(io, try url_mod.parse("http://h1.test/"), "a=2; Max-Age=60");
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    _ = lookedAt(&jar, io);
    try jar.save(io, &out.writer, .{});
    try expect.equal(@as(usize, 300), lookedAt(&jar, io));
    var lines = std.mem.splitScalar(u8, out.written(), '\n');
    _ = lines.next();
    _ = lines.next();
    for (1..300) |i| try testing.expect(std.mem.startsWith(u8, lines.next().?, try std.mem.print(&buf, "h{d}.test\t", .{i})));
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "one-more.test\t"));
    // The next to go is the one replaced, the oldest still.
    try jar.store(io, try url_mod.parse("http://two-more.test/"), "a=1");
    try testing.expectEqualStrings("", try field(&jar, io, "http://h1.test/"));
    // Once a time is over all are looked at, and then no more.
    clock.advance(.fromSeconds(61));
    try jar.store(io, try url_mod.parse("http://three-more.test/"), "a=1");
    try expect.equal(@as(u32, 2), jar.count());
    for (0..298) |i| try jar.store(io, try url_mod.parse(try std.mem.print(&buf, "http://n{d}.test/", .{i})), "a=1; Max-Age=60");
    try expect.equal(@as(u32, 300), jar.count());
    _ = lookedAt(&jar, io);
    try jar.store(io, try url_mod.parse("http://four-more.test/"), "a=1");
    try testing.expect(lookedAt(&jar, io) <= 1);
}

test "a plain cookie for a domain does not shadow a Secure one of any host under it" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    try jar.store(io, try url_mod.parse("https://b.example.com/"), "sid=1; Secure; Path=/login");
    const beside = try url_mod.parse("http://a.example.com/");
    try jar.store(io, beside, "sid=2; Domain=example.com; Path=/login");
    try jar.store(io, beside, "sid=2; Domain=example.com; Path=/login/en");
    try expect.equal(@as(u32, 1), jar.count());
    // Its own host alone, and a path the `Secure` one is not sent to, are free.
    try jar.store(io, beside, "sid=3; Path=/login");
    try jar.store(io, beside, "sid=4; Domain=example.com; Path=/");
    try testing.expectEqualStrings("Cookie: sid=1; sid=4\r\n", try field(&jar, io, "https://b.example.com/login"));
    try testing.expectEqualStrings("Cookie: sid=3; sid=4\r\n", try field(&jar, io, "http://a.example.com/login"));
}

test "a Secure cookie is held from a plain one until it goes" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const secure = try url_mod.parse("https://h.test/");
    const plain = try url_mod.parse("http://h.test/");
    for (0..2) |_| {
        try jar.store(io, secure, "a=1; Secure; Max-Age=60");
        try jar.store(io, plain, "a=2");
        try testing.expectEqualStrings("Cookie: a=1\r\n", try field(&jar, io, "https://h.test/"));
        try jar.store(io, secure, "a=1; Secure; Max-Age=0");
        try jar.store(io, plain, "a=2");
        try testing.expectEqualStrings("Cookie: a=2\r\n", try field(&jar, io, "https://h.test/"));
        jar.clear(io);
    }
}

test "an expired Secure cookie holds no name" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    try jar.store(io, try url_mod.parse("https://a.example.com/"), "sid=1; Secure; Max-Age=60");
    const plain = try url_mod.parse("http://a.example.com/");
    clock.advance(.fromSeconds(59));
    try jar.store(io, plain, "sid=2");
    try testing.expectEqualStrings("Cookie: sid=1\r\n", try field(&jar, io, "https://a.example.com/"));
    // Nothing has met the expired cookie when the plain one comes.
    clock.advance(.fromSeconds(1));
    try jar.store(io, plain, "sid=2");
    try testing.expectEqualStrings("Cookie: sid=2\r\n", try field(&jar, io, "http://a.example.com/"));
    try expect.equal(@as(u32, 1), jar.count());
}

test "a domain goes with its last cookie, whatever took it" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{ .max_total = 3 });
    defer jar.deinit(io);
    for (0..50) |i| {
        var buf: [32]u8 = undefined;
        try jar.store(io, try url_mod.parse(try std.mem.print(&buf, "http://h{d}.test/", .{i})), "a=1");
    }
    try expect.equal(@as(u32, 3), jar.count());
    try expect.equal(@as(usize, 3), domainsOf(&jar, io));
    // Its end with the session, beside one that outlives it.
    const kept = try url_mod.parse("http://kept.test/");
    try jar.store(io, kept, "a=1; Max-Age=60");
    jar.clearSession(io);
    try expect.equal(@as(usize, 1), domainsOf(&jar, io));
    // Its expiry, met by a request.
    clock.advance(.fromSeconds(61));
    try testing.expectEqualStrings("", try field(&jar, io, "http://kept.test/"));
    try expect.equal(@as(u32, 0), jar.count());
    try expect.equal(@as(usize, 0), domainsOf(&jar, io));
}

test "the Netscape file is read and written in its tab-separated form" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const file =
        "# Netscape HTTP Cookie File\n" ++
        "# a comment\n\n" ++
        ".example.com\tTRUE\t/\tFALSE\t4102444800\twide\tw\r\n" ++
        "#HttpOnly_host.example.com\tFALSE\t/app\tTRUE\t4102444800\tsid\ts1\n" ++
        "old.example.com\tFALSE\t/\tFALSE\t1\tgone\tx\n" ++
        "session.example.com\tFALSE\t/\tFALSE\t0\tsess\t\n" ++
        "broken line\n";
    var in: Io.Reader = .fixed(file);
    try jar.load(io, &in);
    try expect.equal(@as(u32, 3), jar.count());
    try testing.expectEqualStrings("Cookie: sid=s1; wide=w\r\n", try field(&jar, io, "https://host.example.com/app/x"));
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try jar.save(io, &w, .{});
    try testing.expectEqualStrings(
        "# Netscape HTTP Cookie File\n\n" ++
            ".example.com\tTRUE\t/\tFALSE\t4102444800\twide\tw\n" ++
            "#HttpOnly_host.example.com\tFALSE\t/app\tTRUE\t4102444800\tsid\ts1\n",
        w.buffered(),
    );
    w = .fixed(&buf);
    try jar.save(io, &w, .{ .session = true });
    try testing.expect(std.mem.find(u8, w.buffered(), "session.example.com\tFALSE\t/\tFALSE\t0\tsess\t\n") != null);
    jar.clearSession(io);
    try expect.equal(@as(u32, 2), jar.count());
    jar.clear(io);
    try expect.equal(@as(u32, 0), jar.count());
}

test "a value with a tab goes through a cookie file, and a name or a path with one stays out of it" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const from = try url_mod.parse("http://h.test/");
    try jar.store(io, from, "s=a\tb; Max-Age=60");
    try jar.store(io, from, "n\tn=1; Max-Age=60");
    try jar.store(io, from, "p=1; Path=/a\tb; Max-Age=60");
    var buf: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try jar.save(io, &w, .{});
    try expect.equal(@as(usize, 3), std.mem.count(u8, w.buffered(), "\n"));
    var other: CookieJar = .init(testing.allocator, .{});
    defer other.deinit(io);
    var in: Io.Reader = .fixed(w.buffered());
    try other.load(io, &in);
    try expect.equal(@as(u32, 1), other.count());
    try testing.expectEqualStrings("Cookie: s=a\tb\r\n", try field(&other, io, "http://h.test/"));
}

test "a cookie file's Set-Cookie lines are read as curl 8.5 reads them" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    const file =
        "Set-Cookie: plain=1\n" ++
        "set-cookie:\twide=2; Domain=.example.com; Path=/docs\n" ++
        "Set-Cookie: safe=3; Secure; HttpOnly\n" ++
        // `__Host-` wants a path written as `/`; an expired one is skipped.
        "Set-Cookie: __Host-h=4; Secure\n" ++
        "Set-Cookie: gone=5; Max-Age=0\n";
    var in: Io.Reader = .fixed(file);
    try jar.load(io, &in);
    try expect.equal(@as(u32, 3), jar.count());
    // A cookie with no domain goes where curl's table keeps such cookies:
    // to an address, and to a name that hashes beside them (`ak.test`), not
    // to others. The loopback host is a secure context, as curl has it.
    try testing.expectEqualStrings("Cookie: plain=1; safe=3\r\n", try field(&jar, io, "http://127.0.0.1/x"));
    try testing.expectEqualStrings("Cookie: plain=1\r\n", try field(&jar, io, "http://ak.test/x"));
    try testing.expectEqualStrings("", try field(&jar, io, "http://example.org/x"));
    try testing.expectEqualStrings("Cookie: wide=2\r\n", try field(&jar, io, "http://www.example.com/docs/x"));
    // Saved as curl saves them: one with no domain is left out.
    var buf: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try jar.save(io, &w, .{ .session = true });
    try testing.expectEqualStrings("# Netscape HTTP Cookie File\n\n.example.com\tTRUE\t/docs\tFALSE\t0\twide\t2\n", w.buffered());
}

test "a Secure cookie is set and sent over plain HTTP to the loopback host alone" {
    var clock: shakedown.Clock = .init(test_io.io(), .{});
    const io = clock.io();
    var jar: CookieJar = .init(testing.allocator, .{});
    defer jar.deinit(io);
    try jar.store(io, try url_mod.parse("http://localhost:8080/"), "a=1; Secure");
    try jar.store(io, try url_mod.parse("http://example.com/"), "b=2; Secure");
    try expect.equal(@as(u32, 1), jar.count());
    try testing.expectEqualStrings("Cookie: a=1\r\n", try field(&jar, io, "http://LOCALHOST:8080/"));
}

test "a store that runs out of memory keeps the jar whole" {
    const Check = struct {
        fn run(gpa: Allocator) !void {
            var jar: CookieJar = .init(gpa, .{});
            defer jar.deinit(test_io.io());
            const url = try url_mod.parse("http://h.test/a/b");
            try jar.store(test_io.io(), url, "a=1; Path=/");
            try jar.store(test_io.io(), url, "b=2; Domain=h.test");
            var buf: [128]u8 = undefined;
            var w: Io.Writer = .fixed(&buf);
            _ = try jar.writeField(test_io.io(), &w, url);
        }
    };
    var no_resize: shakedown.alloc.NoResize = .init(testing.allocator);
    try testing.checkAllAllocationFailures(no_resize.allocator(), Check.run, .{});
}

test "a cookie stays as it was when there is no memory for the one to replace it" {
    const Check = struct {
        fn run(gpa: Allocator, from_file: bool) !void {
            const io = test_io.io();
            var jar: CookieJar = .init(gpa, .{});
            defer jar.deinit(io);
            const url = try url_mod.parse("http://h.test/");
            try jar.store(io, url, "a=1");
            try jar.store(io, url, "b=2");
            var in: Io.Reader = .fixed("h.test\tFALSE\t/\tFALSE\t0\ta\t3\n");
            const replaced: LoadError!void = if (from_file) jar.load(io, &in) else jar.store(io, url, "a=3");
            replaced catch |err| {
                try testing.expectEqualStrings("Cookie: a=1; b=2\r\n", try field(&jar, io, "http://h.test/"));
                return err;
            };
            // One from a file is the newest of the jar's; one from a server
            // has the age of the cookie it replaces.
            try testing.expectEqualStrings(if (from_file) "Cookie: b=2; a=3\r\n" else "Cookie: a=3; b=2\r\n", try field(&jar, io, "http://h.test/"));
            try expect.equal(@as(u32, 2), jar.count());
        }
    };
    for ([_]bool{ false, true }) |from_file| {
        var no_resize: shakedown.alloc.NoResize = .init(testing.allocator);
        try testing.checkAllAllocationFailures(no_resize.allocator(), Check.run, .{from_file});
    }
}
