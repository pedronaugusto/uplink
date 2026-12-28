//! The certificates a server presents, for one that changes them while it
//! runs: renewed before they expire, or one more name's added. A handshake
//! holds the set it began with until its connection ends, so a change ends no
//! connection, and the last to hold a set frees it.
//!
//! A client that resumes a session is shown no certificate: it keeps the one
//! it checked in the full handshake, until its ticket expires.

const std = @import("std");
const aegis = @import("aegis");
const cloak = @import("cloak");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Credential = cloak.tls.Credential;

const Certificates = @This();

/// Private: where every set is allocated.
gpa: Allocator,
/// Private: the set the next handshake takes.
current: aegis.BlockingGuarded(Set),

/// Credentials with everything they point at.
const Held = struct {
    arena: std.heap.ArenaAllocator,
    credentials: []const Credential,
};

/// One handle on a set of credentials, which `release` gives up.
pub const Set = aegis.Shared(Held, letGo);

pub const Error = error{
    /// A set no handshake would take: none or over 32, a name that is empty
    /// or over 253 bytes, a delegated credential of another certificate, a
    /// status or a timestamp list that does not parse.
    InvalidCredentials,
    OutOfMemory,
};

/// Certificates that are `credentials` until `replace`. Everything they
/// point at is copied or counted: the caller may let go of its own at once.
pub fn init(gpa: Allocator, credentials: []const Credential) Error!Certificates {
    return .{ .gpa = gpa, .current = .init(try hold(gpa, credentials)) };
}

/// Free the certificates. No server may use them any more.
pub fn deinit(c: *Certificates) void {
    c.current.teardown().release();
    c.* = undefined;
}

/// Present `credentials` in every handshake that begins from now on. On an
/// error the set before stays. One whose key is held elsewhere is taken
/// whether or not the servers have a `tls.ServerOptions.signer`, which is not
/// known here: without one, its handshakes fail.
pub fn replace(c: *Certificates, io: Io, credentials: []const Credential) (Error || Io.Cancelable)!void {
    var next = try hold(c.gpa, credentials);
    {
        errdefer next.release();
        var held = try c.current.acquire(io);
        defer held.deinit(io);
        std.mem.swap(Set, held.value(), &next);
    }
    // The set before, outside the lock: the last handle frees it.
    next.release();
}

/// The set to begin a handshake with, which the caller releases.
pub fn acquire(c: *Certificates, io: Io) Io.Cancelable!Set {
    var held = try c.current.acquire(io);
    defer held.deinit(io);
    return held.value().retain();
}

fn hold(gpa: Allocator, credentials: []const Credential) Error!Set {
    // What a handshake would say of them, said now.
    var checked = cloak.tls.Connection.server(gpa, .{ .credentials = credentials }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidCredentials,
    };
    checked.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const own = try a.dupe(Credential, credentials);
    for (own) |*credential| {
        const names = try a.dupe([]const u8, credential.names);
        for (names) |*name| name.* = try a.dupe(u8, name.*);
        credential.names = names;
        credential.scts = try a.dupe(u8, credential.scts);
        credential.ocsp = try a.dupe(u8, credential.ocsp);
        credential.schemes = try a.dupe(cloak.tls.SignatureScheme, credential.schemes);
    }
    const set: Set = try .create(gpa, .{ .arena = arena, .credentials = own });
    // Last: nothing fails after the counts are raised.
    for (own) |credential| {
        _ = credential.identity.retain();
        if (credential.delegated) |delegated| _ = delegated.retain();
    }
    return set;
}

fn letGo(held: *Held) void {
    for (held.credentials) |credential| {
        credential.identity.deinit();
        if (credential.delegated) |delegated| delegated.deinit();
    }
    held.arena.deinit();
}

const testing = std.testing;
const expect = @import("shakedown").expect;
const Pki = @import("../testing/Pki.zig");

test "a set outlives what it was made from, and a change of it for whoever holds it" {
    const io = testing.io;
    var pki: Pki = undefined;
    try pki.init();
    var certificates: Certificates = made: {
        // The caller's own names and identity are gone before the set is read.
        defer pki.deinit();
        const name = try testing.allocator.dupe(u8, "a.test");
        defer testing.allocator.free(name);
        break :made try .init(testing.allocator, &.{.{ .identity = pki.identity, .names = &.{name} }});
    };
    defer certificates.deinit();
    var before = try certificates.acquire(io);
    defer before.release();
    var other: Pki = undefined;
    try other.init();
    defer other.deinit();
    try certificates.replace(io, &.{ .{ .identity = other.identity, .names = &.{"b.test"} }, .{ .identity = other.identity } });
    var after = try certificates.acquire(io);
    defer after.release();
    try testing.expectEqualStrings("a.test", before.get().credentials[0].names[0]);
    try testing.expectEqualStrings("b.test", after.get().credentials[0].names[0]);
    try expect.equal(@as(usize, 2), after.get().credentials.len);
}

test "a set no handshake would take is refused, and the one before stays" {
    const io = testing.io;
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    try expect.failure(error.InvalidCredentials, Certificates.init(testing.allocator, &.{}));
    var certificates: Certificates = try .init(testing.allocator, &pki.credentials);
    defer certificates.deinit();
    for ([_]Credential{
        .{ .identity = pki.identity, .names = &.{""} },
        .{ .identity = pki.identity, .ocsp = "not DER" },
        .{ .identity = pki.identity, .delegated_only = true },
    }) |wrong| try expect.failure(error.InvalidCredentials, certificates.replace(io, &.{wrong}));
    var set = try certificates.acquire(io);
    defer set.release();
    try expect.equal(@as(usize, 1), set.get().credentials.len);
}

test "whichever allocation fails, the set before stays and nothing leaks" {
    var pki: Pki = undefined;
    try pki.init();
    defer pki.deinit();
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn one(gpa: Allocator, identity: cloak.Identity) !void {
            var certificates: Certificates = try .init(gpa, &.{.{ .identity = identity, .names = &.{"a.test"} }});
            defer certificates.deinit();
            try certificates.replace(testing.io, &.{.{ .identity = identity, .names = &.{ "b.test", "c.test" } }});
        }
    }.one, .{pki.identity});
}
