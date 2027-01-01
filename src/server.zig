//! The server: connections accepted and served, requests and the
//! responses that answer them.

/// An HTTP server: HTTP/1.1, and HTTP/2.
pub const Server = @import("server/Server.zig");
/// What a server does for each request.
pub const Handler = @import("server/Handler.zig");
/// A request as the server received it.
pub const Request = @import("server/Request.zig");
/// What a handler answers to a request, without a socket: for its tests.
pub const Trial = @import("server/Trial.zig");
/// The answer to a request.
pub const Response = @import("server/Response.zig");
/// Routes requests to handlers by pattern, as Go 1.22's `ServeMux`.
pub const Router = @import("server/Router.zig");
/// A router whose patterns are known at compile time: a conflict is a
/// compile error, captures are typed, and so is the state its handlers
/// share.
pub const Routes = @import("server/routes.zig").Routes;
/// The typed captures of a comptime route's pattern.
pub const Captures = @import("server/routes.zig").Captures;
/// Bytes from memory, a file or a source of the caller's own, with
/// conditional and range requests.
pub const Content = @import("server/Content.zig");
/// Which pages of other origins may read a handler's answers (CORS).
pub const Cors = @import("server/Cors.zig");
/// Refuses what pages of other sites have a browser send to change something.
pub const CrossSite = @import("server/CrossSite.zig");
/// Files from a directory, with conditional and range requests.
pub const Files = @import("server/Files.zig");
/// A route pattern and how two of them relate.
pub const Pattern = @import("server/Pattern.zig");

test {
    _ = Server;
    _ = Request;
    _ = Response;
    _ = Router;
    _ = Pattern;
    _ = Trial;
    _ = @import("server/trial_test.zig");
    _ = Content;
    _ = Cors;
    _ = CrossSite;
    _ = @import("server/origin.zig");
    _ = Files;
    _ = @import("server/routes.zig");
    _ = @import("server/routes_test.zig");
    _ = Handler;
    _ = @import("server/Connection.zig");
    _ = @import("server/Context.zig");
    _ = @import("server/Peer.zig");
    _ = @import("server/Stream.zig");
    _ = @import("server/Tasks.zig");
    _ = @import("server/answer.zig");
    _ = @import("server/Socket.zig");
    _ = @import("server/host.zig");
    _ = @import("server/h2.zig");
    _ = @import("server/server_test.zig");
    _ = @import("server/flush_test.zig");
    _ = @import("server/span_test.zig");
    _ = @import("server/readable_test.zig");
    _ = @import("server/reset_test.zig");
}
