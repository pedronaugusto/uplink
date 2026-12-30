//! A connection that carries several requests at once: what the pool shares it
//! by, and the calls it is used through. The version's own struct holds this
//! one beside its protocol state, and gives the calls; it is made, begun and
//! handed over by that struct, and closed here.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const sync = @import("../sync.zig");
const awake = @import("awake.zig");
const Context = @import("Context.zig");
const Stream = @import("Stream.zig");
const TlsInfo = @import("../tls.zig").Info;
const wire = @import("uplink.wire");

const Multiplexed = @This();

vtable: *const VTable,
version: wire.Version,
/// Where it goes: the connection's own.
route: *const Context.Route,
/// When it was opened, for the pool (`Pool.Options.max_lifetime`).
opened: awake.Instant,
/// The address it reached, for its responses.
peer: ?Io.net.IpAddress,
/// The machine's own address on it, where that is known.
from: ?Io.net.IpAddress = null,
/// The place an `Alt-Svc` of the origin's named, where that led here: what the
/// requests on it say in `Alt-Used` (RFC 7838 §5). Empty otherwise.
alternative: Alternative = .{},
/// Private: nothing new goes on it, whatever it could carry (`retire`).
retired: sync.Latch = .init(.clear),
/// What TLS agreed on it, for its responses; null without it.
tls: ?TlsInfo,
/// Private: a response came on it (`isFirstAnswer`).
answered: sync.Latch = .init(.clear),
/// The exchanges using the connection now.
users: sync.Gauge = .init(.fromRaw(0)),
/// Who is told once the connection is closed and what it held is freed.
gone: ?Gone = null,

/// A place as `Alt-Used` names it.
pub const Alternative = struct {
    /// Private: `slice` reads it.
    text: Text = .init,

    const Text = aegis.bounded.Array(u8, Io.net.HostName.max_len + "[]:65535".len);

    /// `host`, without IPv6 brackets, on `port`.
    pub fn of(host: []const u8, port: u16) Alternative {
        const is_address = std.mem.findScalar(u8, host, ':') != null;
        var room: [Io.net.HostName.max_len + "[]:65535".len]u8 = undefined;
        const text = (if (is_address) std.mem.print(&room, "[{s}]:{d}", .{ host, port }) else std.mem.print(&room, "{s}:{d}", .{ host, port })) catch aegis.assert.never("a host that was connected to is no longer than a name can be");
        return .{ .text = Text.fromSlice(text) catch aegis.assert.never("the room is the array's own") };
    }

    /// Empty for none.
    pub fn slice(a: *const Alternative) []const u8 {
        return a.text.constItems();
    }
};

/// Who has the room that a connection took on its route: the pool.
pub const Gone = struct {
    context: *anyopaque,
    toldFn: *const fn (context: *anyopaque, io: Io, route: *const Context.Route) void,
};

/// What a version gives, each the function of its name below.
pub const VTable = struct {
    canOpen: *const fn (m: *Multiplexed, io: Io) bool,
    usable: *const fn (m: *Multiplexed, io: Io) bool,
    alive: *const fn (m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!bool,
    open: *const fn (m: *Multiplexed, io: Io, fields: []const wire.hpack.Field, opens: Stream.Opens) (Stream.Error || error{HeadTooLarge})!*Stream,
    takesConnect: *const fn (m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Stream.Error!bool,
    close: *const fn (m: *Multiplexed, io: Io) void,
};

/// Whether a new exchange can go on the connection now: every one using it
/// has a stream or is about to open one, so its users are what is counted
/// against the streams the server allows.
pub fn canOpen(m: *Multiplexed, io: Io) bool {
    return !m.isRetired() and m.vtable.canOpen(m, io);
}

/// Whether the connection can carry exchanges still.
pub fn usable(m: *Multiplexed, io: Io) bool {
    return !m.isRetired() and m.vtable.usable(m, io);
}

/// Whether the exchange just given the connection, one of its users already,
/// can go on it, after a look at what came while no task read it: what the
/// server said is taken, that it goes away among it, and the connection's end
/// is found. It leaves the look to a task that is reading, and waits for
/// nothing more, but where a silent server is asked after: one silent for that
/// long answers first, no longer than `deadline`.
pub fn alive(m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Io.Cancelable!bool {
    return !m.isRetired() and try m.vtable.alive(m, io, deadline);
}

/// Note that a response came on the connection: whether it is the first.
pub fn isFirstAnswer(m: *Multiplexed) bool {
    return !m.hasAnswered() and m.answered.swap(.set, .acq_rel) == .clear;
}

/// Whether a response came on the connection.
pub fn hasAnswered(m: *const Multiplexed) bool {
    return m.answered.load(.acquire) == .set;
}

/// Let no new exchange on the connection: those under way go on, and the last
/// closes it.
pub fn retire(m: *Multiplexed) void {
    m.retired.store(.set, .release);
}

fn isRetired(m: *const Multiplexed) bool {
    return m.retired.load(.acquire) == .set;
}

/// Open a stream with the request's head `fields`. One that
/// cannot open leaves nothing on the connection, and the other streams as
/// they were unless the connection failed, as it does when `opens.deadline`
/// comes in the middle of the write; `HeadTooLarge` is a head past
/// what one block may take.
pub fn open(m: *Multiplexed, io: Io, fields: []const wire.hpack.Field, opens: Stream.Opens) (Stream.Error || error{HeadTooLarge})!*Stream {
    return m.vtable.open(m, io, fields, opens);
}

/// Whether the server's settings take an extended `CONNECT` (RFC 8441 §3),
/// once they came, waiting for them no longer than `deadline` or the version's own
/// time for them: over HTTP/2 the activity timeout, and over HTTP/3 five seconds
/// from the handshake, after which the server is one that takes none.
pub fn takesConnect(m: *Multiplexed, io: Io, deadline: ?Io.Timestamp) Stream.Error!bool {
    return m.vtable.takesConnect(m, io, deadline);
}

/// Close the connection, telling the peer when it can still hear, within
/// `Connection.last_word`, free what it held, and tell `gone`. No exchange may be
/// using it.
/// A cancel waits until all is closed, as in `Connection.close`. One whose
/// transport is a program's own, as QUIC is, may see to what is on its way
/// after this, on a task the client waits for at its end.
pub fn close(m: *Multiplexed, io: Io) void {
    m.vtable.close(m, io);
}

/// For the version that has the connection: free it with `freeFn`, and tell
/// `gone`.
pub fn free(m: *Multiplexed, io: Io, comptime freeFn: fn (m: *Multiplexed, io: Io) void) void {
    const gone = m.gone orelse return freeFn(m, io);
    const route = m.route.*;
    freeFn(m, io);
    gone.toldFn(gone.context, io, &route);
}
