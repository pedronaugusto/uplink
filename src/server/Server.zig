//! An HTTP server: it accepts connections, reads the requests on each in
//! order, pipelined ones included, or the streams of an HTTP/2 connection
//! each on a task of its own, and hands every request to one `Handler`,
//! which answers it through a `Response`. TLS is cloak's.
//!
//! `serve` accepts until `shutdown`, each connection a task of its own
//! started with `io.concurrent`. On an `Io` with no task to spare it
//! serves one connection at a time, to its end, and then the next: it never
//! deadlocks, and says so here because it is slower. `serveConnection`
//! serves one connection a caller accepted itself. While the system has no
//! descriptor or memory for another connection, the next accept waits: 5 ms,
//! doubled each time up to a second, or until a connection ends.
//!
//! Every wait has a limit (`Timeouts`): the whole of a request's head
//! (slowloris), the time between requests, each read and write while a
//! request is answered, the TLS handshake. Like the client's, they are kept
//! by reactor's deadlines, in the kernel on a reactor runtime and on any
//! other `Io` by running the operation in a task that the deadline cancels.
//!
//! The grammar is strict, as a server's must be: a bare LF or a folded
//! field is a 400, a request with both `Transfer-Encoding` and
//! `Content-Length`, or whose last coding is not `chunked`, is a 400 and
//! closes its connection, a head past `max_head` is a 431 and a body past
//! `max_body` a 413.
//!
//! A server must not move once `serve` or `serveConnection` was called:
//! its connections point at it.

const builtin = @import("builtin");
const std = @import("std");
const aegis = @import("aegis");
const span = @import("../span.zig");
const sync = @import("../sync.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const stream_owner = @import("../net/stream.zig");
const Endpoint = stream_owner.Endpoint;
const OwnedEndpoint = stream_owner.Owned;
const reactor = @import("reactor");
const Context = @import("Context.zig");
const Connection = @import("Connection.zig");
const Tasks = @import("Tasks.zig");

const Server = @This();

/// What the server does for each request.
pub const Handler = @import("Handler.zig");
/// How a server reads, limits and answers.
pub const Options = Context.Options;
/// How long each wait may take.
pub const Timeouts = Context.Timeouts;
/// Which responses go compressed, and how.
pub const Compression = Context.Compression;
/// A content coding a server can offer.
pub const Coding = @import("../coding/Encoder.zig").Coding;
/// The codecs a server answers with, made by `offer`.
pub const Codecs = @import("../coding/Encoder.zig").Codecs;
/// The codecs of `codings`, named at compile time, for `Compression.codecs`: a
/// program compiles these and no others.
pub const offer = @import("../coding/Encoder.zig").offer;
/// Every request as it is answered.
pub const Observer = Context.Observer;
/// How plain connections may speak HTTP/2.
pub const H2c = Context.H2c;
/// What the server's HTTP/2 connections allow, and whether they ask after a
/// silent client (`Options.http2_settings`).
pub const Http2Settings = Context.Http2Settings;

pub const EarlyRequests = Context.EarlyRequests;
/// Which limit a connection ran past.
pub const Timeout = Context.Timeout;

/// Private: what the connections share.
context: Context,
handler: *Handler,
/// Private: the connection tasks `serve` started. One is started under
/// `accepting`'s lock, and none once the server is stopping, so `shutdown`
/// never cancels the group while a task starts in it.
tasks: Tasks,
/// Private: the task that asks after the clients of handlers at work
/// (`Options.cancel_gone`), started under `accepting`'s lock as well.
looker: Io.Group = .init,
/// Private: where the accept loop is, and how `serve` and `shutdown` tell
/// each other. `Context.stopping` is set under its lock too.
accepting: aegis.BlockingGuarded(Accepting) = .init(.{}),
/// Private: signaled when the accept loop has stopped, and when it is to.
accepting_changed: aegis.Condition = .initLimit(std.math.maxInt(usize)),

/// The accept loop, as `serve` and `shutdown` both see it.
const Accepting = struct {
    loop: Loop = .none,
    grace: Grace = .given,
    /// Whether `looker` has its task.
    is_looking: bool = false,

    const Loop = enum {
        /// `serve` was not called yet, or its loop has stopped.
        none,
        /// On a task of its own, which `serve` cancels to stop it.
        accepting,
        /// On that task, serving a connection there was no other task for.
        serving,
        /// On `serve`'s own task, which nobody cancels to stop it.
        here,
    };

    /// The time `shutdown` gives the connections to finish. A loop that
    /// serves one itself is canceled once it is over.
    const Grace = enum { given, over };
};

/// A server answering every request with `handler`. `gpa`, `handler` and
/// what `options` points to outlive the server.
pub fn init(gpa: Allocator, handler: *Handler, options: Options) Server {
    return .{ .context = .init(gpa, options), .handler = handler, .tasks = .init(gpa) };
}

/// Release what the server holds. `serve` and `shutdown` must have returned
/// and every `serveConnection` ended.
pub fn deinit(s: *Server, io: Io) void {
    s.looker.cancel(io);
    s.tasks.cancelAll(io);
    s.tasks.deinit(io);
    s.context.deinit(io);
    s.* = undefined;
}

/// What a server has done, counted as it went.
pub const Stats = struct {
    accepted: u64,
    requests: u64,
    /// Connections open now.
    open: u32,
    /// Connections closed unserved for want of memory: a buffer to read
    /// their requests into, or an HTTP/2 session.
    dropped: u64,
};

/// The server's counts now. The connections open are read under the lock
/// their count is kept under.
pub fn stats(s: *Server, io: Io) Stats {
    const k = &s.context.counters;
    return .{
        .accepted = k.accepted.load(.monotonic).raw(),
        .requests = k.requests.load(.monotonic).raw(),
        .open = s.context.openNow(io),
        .dropped = k.dropped.load(.monotonic).raw(),
    };
}

/// Why `serve` stopped before `shutdown`.
pub const ServeError = error{
    /// The listener failed: its socket was closed, or does not listen. What
    /// fails one connection as it comes never ends the server.
    AcceptFailed,
    Canceled,
};

/// Accept connections on `listener` and serve each, until `shutdown`.
/// Returns once accepting has stopped; connections still being served
/// are `shutdown`'s to finish. After `shutdown` it returns at once and
/// accepts nothing.
pub fn serve(s: *Server, io: Io, listener: *Io.net.Server) ServeError!void {
    return s.serveFrom(io, .{ .socket = listener });
}

/// `serve` on a Windows named pipe's listener (reactor's `listenPipe`),
/// a client's end accepted per connection, as Docker's daemon serves its
/// API on `\\.\pipe\docker_engine`. A request's `remote` is null.
pub fn servePipe(s: *Server, io: Io, listener: *reactor.net.PipeListener) ServeError!void {
    return s.serveFrom(io, .{ .pipe = listener });
}

/// Where connections are accepted from.
const Listener = union(enum) {
    socket: *Io.net.Server,
    pipe: *reactor.net.PipeListener,
};

fn serveFrom(s: *Server, io: Io, listener: Listener) ServeError!void {
    {
        var held = s.accepting.acquireUncancelable(io);
        defer held.deinit(io);
        if (s.context.isStopping()) return;
        // From here on `shutdown` waits for the loop, started or not.
        held.value().loop = .accepting;
    }
    var result: ServeError!void = {};
    // The loop's task is started and canceled by this one alone, which
    // `shutdown` asks to: a group is not canceled while a task starts in it,
    // nor from two tasks at once.
    var acceptor: Io.Group = .init;
    acceptor.concurrent(io, acceptLoop, .{ s, io, listener, &result }) catch {
        // No task to spare: accept here, one connection at a time.
        s.acceptingHere(io);
        acceptLoop(s, io, listener, &result);
        return result;
    };
    const waited = s.awaitAccepting(io);
    // Also where the loop said it stopped: its task may still be ending, and
    // has ended once this returns.
    acceptor.cancel(io);
    try waited;
    return result;
}

/// Say the accept loop runs on `serve`'s own task. A `shutdown` that waits
/// for it already is told when it stops, which it does before it accepts.
fn acceptingHere(s: *Server, io: Io) void {
    var held = s.accepting.acquireUncancelable(io);
    defer held.deinit(io);
    held.value().loop = .here;
}

/// Wait for the accept loop to stop, or for `shutdown` to want it canceled:
/// at once, or after the connections' grace where it serves one itself.
fn awaitAccepting(s: *Server, io: Io) Io.Cancelable!void {
    var held = try s.accepting.acquire(io);
    defer held.deinit(io);
    while (true) {
        const now = held.value().*;
        if (now.loop == .none) return;
        if (s.context.isStopping() and (now.loop != .serving or now.grace == .over)) return;
        held.wait(&s.accepting_changed, io, .none) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and no limit on the waiters"),
        };
    }
}

/// Have the accept loop stop, and wait until it has. Not for one that serves
/// a connection while `grace` is given, nor for one on `serve`'s own task,
/// whose accept returns at the next connection only. No connection's task is
/// started once this returns.
fn stopAccepting(s: *Server, io: Io, grace: Accepting.Grace) void {
    var held = s.accepting.acquireUncancelable(io);
    defer held.deinit(io);
    s.context.stopping.store(.set, .release);
    held.value().grace = grace;
    s.accepting_changed.broadcast(io);
    while (true) {
        switch (held.value().loop) {
            .none, .here => return,
            .accepting => {},
            .serving => if (grace == .given) return,
        }
        held.waitUncancelable(&s.accepting_changed, io, .none) catch |err| switch (err) {
            error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and no limit on the waiters"),
        };
    }
}

/// Say the accept loop has stopped.
fn acceptingStopped(s: *Server, io: Io) void {
    {
        var held = s.accepting.acquireUncancelable(io);
        defer held.deinit(io);
        held.value().loop = .none;
    }
    s.accepting_changed.broadcast(io);
}

/// The first and the longest wait after the system had nothing to accept a
/// connection with.
const shortest_retry = aegis.units.Duration(.millisecond, u32).literal("5ms").toIoDuration();
const longest_retry = aegis.units.Duration(.second, u32).literal("1s").toIoDuration();

/// What an accept fails with, whichever listener it is asked of.
const AcceptError = Io.net.Server.AcceptError || reactor.net.pipe.AcceptError;

/// Whether to ask for the next connection after `err`, waited for where it is
/// likely to come again at once. False when the loop is to stop, `result`
/// said: for a cancelation, or for what fails the listener itself. `unix` is
/// what the listener's socket said it is.
fn asksAgain(s: *Server, io: Io, listener: Listener, unix: ?bool, err: AcceptError, delay: *Io.Duration, result: *ServeError!void) bool {
    switch (err) {
        error.Canceled => {
            if (!s.context.isStopping()) result.* = error.Canceled;
            return false;
        },
        // The one that came has gone or failed.
        error.ConnectionAborted, error.ProtocolFailure => return true,
        // Nothing to take a connection with, or a rule against this one,
        // which may be against every one.
        error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources, error.BlockedByFirewall => return s.waitToRetry(io, delay, result),
        // Among what has no name of its own are the network errors of a
        // connection still queued, which Linux tells its accept. A listener that
        // has gone no longer says what it is.
        error.Unexpected => switch (listener) {
            .socket => |l| if (unix == null or reactor.net.isUnix(io, l.socket.handle) != null) return s.waitToRetry(io, delay, result),
            .pipe => return s.waitToRetry(io, delay, result),
        },
        // The listener's own: it does not listen or does not wait, there is no
        // network, or a hooked `Io` has no named pipes.
        error.SocketNotListening, error.WouldBlock, error.NetworkDown, error.NamedPipeUnsupported => {},
    }
    result.* = error.AcceptFailed;
    return false;
}

/// The system has no descriptor or memory for a connection, and says so at
/// once while one is queued: wait `delay` before asking again, or until a
/// connection ends and gives some back, and double it for the next time.
/// False when the loop is to stop, `result` said.
fn waitToRetry(s: *Server, io: Io, delay: *Io.Duration, result: *ServeError!void) bool {
    s.context.waitForEnd(io, delay.*) catch |err| {
        if (!s.context.isStopping()) result.* = err;
        return false;
    };
    const doubled = span.sum(delay.*, delay.*);
    delay.* = if (span.shorter(longest_retry, doubled)) longest_retry else doubled;
    return true;
}

fn acceptLoop(s: *Server, io: Io, listener: Listener, result: *ServeError!void) void {
    defer s.acceptingStopped(io);
    var delay = shortest_retry;
    // Asked of the listener once, as no stream it accepts says it.
    const unix = switch (listener) {
        .socket => |l| reactor.net.isUnix(io, l.socket.handle),
        .pipe => null,
    };
    const options = s.optionsOf(unix);
    while (!s.context.isStopping()) {
        if (s.context.options.max_connections) |max| s.context.waitForRoom(io, max) catch |err| {
            if (!s.context.isStopping()) result.* = err;
            return;
        };
        const endpoint: Endpoint = switch (listener) {
            .socket => |l| ofKind(
                unix,
                l.accept(io) catch |err| {
                    if (s.asksAgain(io, listener, unix, err, &delay, result)) continue;
                    return;
                },
            ),
            .pipe => |l| .ofPipe(
                pipe: {
                    var accepted = l.accept(io) catch |err| {
                        if (s.asksAgain(io, listener, unix, err, &delay, result)) continue;
                        return;
                    };
                    // The endpoint's owner closes it from here.
                    var file: Io.File = undefined;
                    accepted.take(&file);
                    break :pipe file;
                },
            ),
        };
        delay = shortest_retry;
        if (s.context.isStopping()) {
            var owned: OwnedEndpoint = .init(endpoint);
            owned.deinit(io);
            return;
        }
        // Counted open before its task starts, so the next turn's wait for
        // room sees it.
        s.opened(io);
        switch (s.startServing(io, endpoint, options)) {
            .started => {},
            // No task to spare: this connection is served here, to its end.
            .here => {
                s.serveOpened(io, endpoint, options, null);
                s.servedHere(io);
            },
            .stopping => {
                var owned: OwnedEndpoint = .init(endpoint);
                owned.deinit(io);
                s.context.ended(io);
                return;
            },
        }
    }
}

/// Start a connection's task, or say the accept loop serves the connection
/// itself. Neither once the server is stopping: `shutdown`, which says so
/// under the same lock, then cancels the tasks and the loop.
fn startServing(s: *Server, io: Io, endpoint: Endpoint, options: reactor.net.SocketOptions) enum { started, here, stopping } {
    var held = s.accepting.acquireUncancelable(io);
    defer held.deinit(io);
    if (s.context.isStopping()) return .stopping;
    s.startTask(io, endpoint, options) catch {
        if (held.value().loop == .accepting) held.value().loop = .serving;
        return .here;
    };
    s.startLooking(io, held.value());
    return .started;
}

fn startTask(s: *Server, io: Io, endpoint: Endpoint, options: reactor.net.SocketOptions) (Io.ConcurrentError || error{OutOfMemory})!void {
    const task = try s.tasks.reserve(io);
    try s.tasks.launch(io, task, serveOpened, .{ s, io, endpoint, options, Tasks.Handle{ .tasks = &s.tasks, .task = task } });
}

/// Private: ask after the clients of handlers at work from here on, for a version of HTTP
/// that is served beside this server's own.
pub fn askAfterClients(s: *Server, io: Io) void {
    var held = s.accepting.acquireUncancelable(io);
    defer held.deinit(io);
    if (!s.context.isStopping()) s.startLooking(io, held.value());
}

/// Start the task that asks after clients, under the lock, unless it is there. Without one
/// to spare nobody is asked after, until the next connection finds one.
fn startLooking(s: *Server, io: Io, accepting: *Accepting) void {
    if (accepting.is_looking or !s.context.options.cancel_gone) return;
    accepting.is_looking = if (s.looker.concurrent(io, Context.lookAround, .{ &s.context, io })) |_| true else |err| switch (err) {
        error.ConcurrencyUnavailable => false,
    };
}

/// Say the accept loop is done with the connection it served itself.
fn servedHere(s: *Server, io: Io) void {
    var held = s.accepting.acquireUncancelable(io);
    defer held.deinit(io);
    if (held.value().loop == .serving) held.value().loop = .accepting;
}

/// Serve `stream`, which the server now owns, to its end on the caller's
/// task: every request on it, until the client closes it, a timeout, an
/// answer that closes it, or `shutdown`.
pub fn serveConnection(s: *Server, io: Io, stream: Io.net.Stream) void {
    s.opened(io);
    const unix = reactor.net.isUnix(io, stream.socket.handle);
    s.serveOpened(io, ofKind(unix, stream), s.optionsOf(unix), null);
}

/// The options an accepted socket is given. One known for a Unix one takes
/// its buffers alone: the rest is TCP's and IP's, and a system refuses it
/// there.
fn optionsOf(s: *const Server, unix: ?bool) reactor.net.SocketOptions {
    const asked = s.context.options.socket;
    return if (unix == true) .{ .send_buffer = asked.send_buffer, .receive_buffer = asked.receive_buffer } else asked;
}

/// `stream` as the kind of socket `unix` says it is. One the system says
/// nothing of is read as a Unix one where that kind's own read can miss the
/// close: `readUnix` reads any socket, and the other way round hangs.
fn ofKind(unix: ?bool, stream: Io.net.Stream) Endpoint {
    const misses_close = builtin.target.os.tag == .windows or builtin.target.os.tag.isDarwin();
    return if (unix orelse misses_close) .ofUnix(stream) else .ofSocket(stream);
}

fn opened(s: *Server, io: Io) void {
    sync.bump(&s.context.counters.accepted);
    s.context.opened(io);
}

/// Give an accepted socket that refused some of `asked` the others, each
/// alone, and tell the observer the ones refused. None is worth its
/// connection: the requests on it are answered the same without, and every
/// wait for its client has a timeout of the server's own.
fn setEachOption(s: *const Server, io: Io, socket: Io.net.Socket, asked: reactor.net.SocketOptions) void {
    inline for (@typeInfo(reactor.net.SocketOptions).@"struct".field_names) |name| {
        if (@field(asked, name)) |value| {
            var alone: reactor.net.SocketOptions = .{};
            @field(alone, name) = value;
            reactor.net.setOptions(io, socket, alone) catch |err| {
                if (s.context.options.observer) |o| o.emit(.{ .option_refused = .{ .option = name, .error_name = @errorName(err) } });
            };
        }
    }
}

/// Serve a connection already counted open, and count it closed. `task` is the one this
/// runs in, where it is the connection's own.
fn serveOpened(s: *Server, io: Io, endpoint: Endpoint, options: reactor.net.SocketOptions, task: ?Tasks.Handle) void {
    defer s.context.ended(io);
    // A pipe has no socket options, and no address to tell.
    if (endpoint.socketStream()) |stream| {
        reactor.net.setOptions(io, stream.socket, options) catch s.setEachOption(io, stream.socket, options);
        if (s.context.options.observer) |o| o.emit(.{ .accepted = .{ .remote = stream.socket.address } });
    }
    Connection.serve(&s.context, s.handler, io, endpoint, task);
}

/// Stop: accept no more, end the connections waiting for a request at
/// once, let those answering one finish it (their responses say
/// `Connection: close`) for up to `Timeouts.shutdown`, then end the rest.
/// Call it from a task other than `serve`'s, at any time; `serve` then
/// returns, also one called later.
pub fn shutdown(s: *Server, io: Io) void {
    // A loop that serves a connection itself accepts nothing meanwhile, and
    // the connection has the same time to finish as the others; any other
    // loop is ended first. A task of its own takes its accept's cancel;
    // inline, the accept returns at the next connection, which it closes.
    s.stopAccepting(io, .given);
    s.context.stop(io);
    s.stopAccepting(io, .over);
    s.looker.cancel(io);
    s.tasks.cancelAll(io);
}
