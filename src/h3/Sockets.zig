//! The UDP sockets a client's HTTP/3 goes over, each an endpoint of
//! jumpgate's that carries every connection of its address family: one for
//! each family in use, made when the first connection needs it. One whose
//! socket fails is replaced, and closed with its last connection.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const jumpgate = @import("jumpgate");
const core = @import("uplink.core");
const Context = core.transport.Context;
const Kept = core.transport.Engine.Kept;

const Sockets = @This();

gpa: Allocator,
all: std.ArrayList(*Socket) = .empty,

pub const Socket = struct {
    endpoint: jumpgate.Endpoint,
    family: Family,
    /// The connections on it, and those that are being made.
    users: u32 = 0,
    /// It takes no new one.
    broken: bool = false,
};

const Family = std.meta.Tag(IpAddress);

pub const Error = error{ ConnectionFailed, AccessDenied, OptionUnsupported, ConcurrencyUnavailable, OutOfMemory, Canceled };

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
        .endpoint = jumpgate.Endpoint.bind(ctx.gpa, io, &local, .{ .interface = ctx.dial.interface }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
            error.OptionUnsupported => error.OptionUnsupported,
            error.AccessDenied => error.AccessDenied,
            else => error.ConnectionFailed,
        },
        .family = family,
        .users = 1,
    };
    sockets.all.appendAssumeCapacity(socket);
    return socket;
}

/// What `kept` keeps, made at the first call.
fn of(slot: *?*anyopaque, gpa: Allocator) Allocator.Error!*Sockets {
    if (slot.*) |known| {
        const there: *Sockets = @ptrCast(@alignCast(known)); // safe: this engine alone fills the slot, with a Sockets
        return there;
    }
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
    const sockets: *Sockets = @ptrCast(@alignCast(held.value().*.?)); // safe: a socket was acquired of it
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

/// The client ends, its connections closed.
pub fn end(kept: *Kept, io: Io) void {
    const slot = kept.teardown();
    const sockets: *Sockets = @ptrCast(@alignCast(slot.* orelse return)); // safe: this engine alone fills the slot, with a Sockets
    slot.* = null;
    for (sockets.all.items) |socket| sockets.free(io, socket);
    sockets.all.deinit(sockets.gpa);
    sockets.gpa.destroy(sockets);
}
