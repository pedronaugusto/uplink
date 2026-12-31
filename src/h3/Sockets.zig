//! The UDP sockets a client's HTTP/3 goes over, each an endpoint of
//! jumpgate's that carries every connection of its address family: one for
//! each family in use, made when the first connection needs it. One whose
//! socket fails is replaced, and closed with its last connection.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const jumpgate = @import("jumpgate");
const reactor = @import("reactor");
const core = @import("uplink.core");
const Context = core.transport.Context;
const Kept = core.transport.Engine.Kept;

const Sockets = @This();

gpa: Allocator,
all: std.ArrayList(*Socket) = .empty,
/// What servers gave to be known by at their next connection, some 35 KB in all;
/// null until a connection may use it (`tokens`).
given: ?jumpgate.endpoint.Tokens = null,
/// The tasks of `beside`.
last_words: Io.Group = .init,

pub const Socket = struct {
    endpoint: jumpgate.Endpoint,
    family: Family,
    /// The connections on it, and those that are being made.
    users: u32 = 0,
    /// It takes no new one.
    broken: bool = false,
};

const Family = std.meta.Tag(IpAddress);

pub const Error = error{ SocketFailed, AccessDenied, OptionUnsupported, ConcurrencyUnavailable, OutOfMemory, Canceled };

/// The socket for a connection to `peer`, which `release` gives back.
pub fn acquire(kept: *Kept, ctx: *Context, io: Io, peer: *const IpAddress) Error!*Socket {
    var held = try kept.acquire(io);
    defer held.deinit(io);
    const sockets = try of(held.value(), ctx.gpa);
    const family = std.meta.activeTag(peer.*);
    for (sockets.all.items) |socket| if (socket.family == family and !socket.broken) {
        socket.users += 1;
        return socket;
    };
    try sockets.all.ensureUnusedCapacity(ctx.gpa, 1);
    const socket = try ctx.gpa.create(Socket);
    errdefer ctx.gpa.destroy(socket);
    const any: IpAddress = switch (family) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    // The addresses tried are of the local one's family, where there is one.
    const local = ctx.dial.local_address orelse any;
    socket.* = .{
        .endpoint = jumpgate.Endpoint.bind(ctx.gpa, io, &local, .{
            .interface = ctx.dial.interface,
            // To the system a simulated socket's handle is nothing, or another file.
            .is_full_speed = reactor.net.hasSystemSockets(io),
        }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
            error.OptionUnsupported => error.OptionUnsupported,
            error.AccessDenied => error.AccessDenied,
            else => error.SocketFailed,
        },
        .family = family,
        .users = 1,
    };
    sockets.all.appendAssumeCapacity(socket);
    return socket;
}

/// What a connection on one of the sockets is known by to a server that asks who
/// comes to prove first where it is, and keeps for the next. In place until `end`.
pub fn tokens(kept: *Kept, io: Io) Allocator.Error!*jumpgate.endpoint.Tokens {
    var held = kept.acquireUncancelable(io);
    defer held.deinit(io);
    const sockets = there(held.value()).?; // the connection's socket was acquired of it
    if (sockets.given == null) sockets.given = try .init(sockets.gpa, .{});
    return &sockets.given.?;
}

/// What `kept` keeps, once there is something.
fn there(slot: *const ?*anyopaque) ?*Sockets {
    const known = slot.* orelse return null;
    const sockets: *Sockets = @ptrCast(@alignCast(known)); // safe: this engine alone fills the slot, with a Sockets
    return sockets;
}

/// What `kept` keeps, made at the first call.
fn of(slot: *?*anyopaque, gpa: Allocator) Allocator.Error!*Sockets {
    if (there(slot)) |known| return known;
    const sockets = try gpa.create(Sockets);
    sockets.* = .{ .gpa = gpa };
    slot.* = sockets;
    return sockets;
}

/// A connection on `socket` is over, or came to nothing: `broken` where the
/// socket was the reason.
pub fn release(kept: *Kept, io: Io, socket: *Socket, how: enum { sound, broken }) void {
    var held = kept.acquireUncancelable(io);
    defer held.deinit(io);
    const sockets = there(held.value()).?; // a socket was acquired of it
    if (how == .broken) socket.broken = true;
    socket.users -= 1;
    if (!socket.broken or socket.users != 0) return;
    const at = std.mem.findScalar(*Socket, sockets.all.items, socket).?; // a socket is on the list until here
    _ = sockets.all.swapRemove(at);
    sockets.free(io, socket);
}

fn free(sockets: *Sockets, io: Io, socket: *Socket) void {
    socket.endpoint.deinit(io);
    sockets.gpa.destroy(socket);
}

/// Run `function`, which ends a connection on one of the sockets, on a task of
/// the client's own that `end` waits for: whether there was one to spare.
pub fn beside(kept: *Kept, io: Io, comptime function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) bool {
    var held = kept.acquireUncancelable(io);
    defer held.deinit(io);
    const sockets = there(held.value()).?; // the connection's socket was acquired of it
    sockets.last_words.concurrent(io, function, args) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return false,
    };
    return true;
}

/// The client ends, its connections closed: once what `beside` runs is done, or
/// at once where the task is canceled.
pub fn end(kept: *Kept, io: Io) void {
    const waited = waited: {
        var held = kept.acquireUncancelable(io);
        defer held.deinit(io);
        break :waited there(held.value());
    } orelse return;
    // Without the lock, which its tasks take.
    waited.last_words.await(io) catch |err| switch (err) {
        error.Canceled => io.recancel(),
    };
    const slot = kept.teardown();
    const sockets = there(slot).?; // it was there above, and no other task has the client now
    slot.* = null;
    for (sockets.all.items) |socket| sockets.free(io, socket);
    sockets.all.deinit(sockets.gpa);
    if (sockets.given) |*given| given.deinit(sockets.gpa);
    sockets.gpa.destroy(sockets);
}
