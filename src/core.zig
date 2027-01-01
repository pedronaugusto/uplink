//! uplink's core: every file but the public root, `src/uplink.zig`, and the
//! codecs, which are the module `uplink.wire`. Not an API: the build makes it
//! under a name no consumer can import, `uplink.core`, and a public module is
//! built over the one instance of it, so that what each hands out is the same
//! type. This is a plain list of its namespaces, for such a root to reach them
//! by; nothing here imports a root.

// What `uplink` publishes, whole or in part.
pub const capsules = @import("capsules.zig");
pub const client = @import("client.zig");
pub const net = @import("net.zig");
pub const ReverseProxy = @import("ReverseProxy.zig");
pub const server = @import("server.zig");
pub const tls = @import("tls.zig");
pub const transport = @import("transport.zig");
pub const ws = @import("ws.zig");

// What HTTP/3's module is made of beside those.
pub const place = @import("place.zig");
pub const span = @import("span.zig");
pub const sync = @import("sync.zig");
/// What a server's versions of HTTP share under a handler.
pub const serving = struct {
    pub const answer = @import("server/answer.zig").answer;
    pub const Context = @import("server/Context.zig");
    pub const Peer = @import("server/Peer.zig");
    pub const Stream = @import("server/Stream.zig");
    pub const Tasks = @import("server/Tasks.zig");
};

test {
    _ = client;
    _ = transport;
    _ = server;
    _ = ws;
    _ = capsules;
    _ = ReverseProxy;
    _ = tls;
    _ = net;
    _ = @import("coding.zig");
    _ = @import("uplink.wire");
    _ = @import("pool.zig");
}
