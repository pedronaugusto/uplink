//! A server's HTTP/3: the connections that come on one UDP socket, and the
//! requests on them, each answered by the server's handler on a task of its
//! own, through the same `Request` and `Response` as every other version's.
//!
//! A connection has one task, which takes its requests and all that goes beside
//! them (`Session`), and a request one more. There is no serving without tasks
//! here: a connection there is none for is refused, and so is a request.

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const cloak = @import("cloak");
const jumpgate = @import("jumpgate");
const reactor = @import("reactor");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const Exchange = @import("Exchange.zig");
const Session = @import("Session.zig");
const shake = @import("shake.zig");
const tuning = @import("tuning.zig");
const span = core.span;
const sync = core.sync;
const tls = core.tls;
const Timed = core.net.Timed;
const Server = core.server.Server;
const Handler = core.server.Handler;
const Context = core.serving.Context;
const Peer = core.serving.Peer;
const Base = core.serving.Stream;
const Tasks = core.serving.Tasks;
const WriteError = Base.WriteError;
const ReadError = Base.ReadError;
const hpack = wire.hpack;
const ErrorCode = wire.h3.ErrorCode;
const QuicStream = jumpgate.Stream;

pub const ServeError = error{
    /// The socket is no good any more.
    AcceptFailed,
    /// The `Io` has no task to spare, and HTTP/3 is not served without.
    ConcurrencyUnavailable,
    /// There is no randomness for the endpoint's keys.
    EntropyUnavailable,
    OutOfMemory,
    Canceled,
};

/// Serve HTTP/3 on `socket`, a bound UDP one, until `server.shutdown`, with the
/// server's handler and options, whose `tls` is set: QUIC has no connection
/// without. It returns once its connections are over, and the socket is closed
/// then, whatever it returns; `server.deinit` waits for that. Beside it
/// `server.serve` serves the other versions over TCP, most often on the same
/// port.
///
/// The endpoint sets the socket to what the system can do for it: packets as large
/// as the path carries, ECN marks, and on Linux many datagrams in one call. A
/// simulated `Io` is given by `reactor.testing`, and its socket is asked nothing.
///
/// Of `Options.http2_settings` HTTP/3 has the windows, the requests at once and
/// `ping`. `Options.socket`, `Options.proxy_protocol` and `Timeouts.linger` are
/// TCP's alone: a connection here ends once the client has every answer.
pub fn serve(server: *Server, io: Io, socket: Io.net.Socket) ServeError!void {
    const context = &server.context;
    const options = &context.options;
    aegis.assert.invariant(options.tls != null, "HTTP/3 goes by TLS alone");
    const guard = context.replayGuard(io) catch |err| {
        socket.close(io);
        return err;
    };
    const endpoint = try adopt(context, io, socket);
    var serving: Serving = .{ .server = server, .io = io, .endpoint = endpoint, .guard = guard, .entry = .{ .ends = .{ .told = Serving.told } } };
    // The last to go: the connections are let go before it.
    defer endpoint.deinit(io);
    context.enter(io, &serving.entry);
    defer context.leave(io, &serving.entry);
    // Whatever is left ends with its task.
    defer serving.connections.cancel(io);
    // A stop from here on is told; one before it is seen.
    if (context.isStopping()) return;
    server.askAfterClients(io);
    return serving.run();
}

/// The endpoint a server's connections come to, on `socket`, which is closed
/// after an error.
pub fn adopt(context: *const Context, io: Io, socket: Io.net.Socket) ServeError!jumpgate.Endpoint {
    var given: jumpgate.endpoint.Options = .{
        .is_serving = true,
        // To the system a simulated socket's handle is nothing, or another file.
        .is_full_speed = reactor.net.hasSystemSockets(io),
    };
    // The server's own count is the one that holds.
    if (context.options.max_connections) |max| given.limits.connections = @max(given.limits.connections, max);
    return jumpgate.Endpoint.adopt(context.gpa, io, socket, .{}, given) catch |err| {
        socket.close(io);
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
            error.EntropyUnavailable => error.EntropyUnavailable,
            error.OptionUnsupported, error.AddressUnavailable, error.AccessDenied, error.SystemResources, error.Unexpected => aegis.assert.never("the endpoint is kept to no interface"),
        };
    };
}

/// One endpoint being served.
const Serving = struct {
    server: *Server,
    io: Io,
    endpoint: jumpgate.Endpoint,
    /// What early requests are taken by; null takes none.
    guard: ?*cloak.tls.quic.ReplayGuard,
    /// What `Server.shutdown` finds it by.
    entry: Context.Entry,
    /// The connections' tasks, started by the accepting one alone.
    connections: Io.Group = .init,
    state: aegis.BlockingGuarded(State) = .init(.{}),
    changed: aegis.Condition = .init(),

    const State = struct {
        /// What `shutdown` asked for.
        stop: ?Context.Entry.Stop = null,
        /// The connections that have a task.
        open: u32 = 0,
        /// The endpoint gives no more.
        failed: bool = false,
    };

    fn told(entry: *Context.Entry, io: Io, stop: Context.Entry.Stop) void {
        const serving: *Serving = @alignCast(@fieldParentPtr("entry", entry)); // safe: this function is installed only on a Serving's entry
        {
            var held = serving.state.acquireUncancelable(io);
            defer held.deinit(io);
            held.value().stop = stop;
        }
        serving.changed.broadcast(io);
    }

    fn run(serving: *Serving) ServeError!void {
        const io = serving.io;
        var acceptor: Io.Group = .init;
        try acceptor.concurrent(io, acceptLoop, .{serving});
        const waited = serving.awaitStop();
        // No connection's task is started once it is over.
        acceptor.cancel(io);
        const failed = try waited;
        if (failed) return error.AcceptFailed;
        return serving.awaitConnections();
    }

    /// Wait for `shutdown`, or for the endpoint to fail: whether it did.
    fn awaitStop(serving: *Serving) Io.Cancelable!bool {
        const io = serving.io;
        var held = try serving.state.acquire(io);
        defer held.deinit(io);
        while (held.value().stop == null and !held.value().failed) try waitFor(&held, &serving.changed, io);
        return held.value().failed;
    }

    /// Wait for the connections to end, or for the time they have for it to.
    fn awaitConnections(serving: *Serving) Io.Cancelable!void {
        const io = serving.io;
        var held = try serving.state.acquire(io);
        defer held.deinit(io);
        while (held.value().open != 0 and held.value().stop != .cut) try waitFor(&held, &serving.changed, io);
    }

    fn waitFor(held: *aegis.BlockingGuarded(State).Guard, changed: *aegis.Condition, io: Io) Io.Cancelable!void {
        held.wait(changed, io, .none) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.Timeout, error.WaiterLimit => aegis.assert.never("no deadline, and one task waits"),
        };
    }

    fn acceptLoop(serving: *Serving) void {
        serving.accept() catch |err| switch (err) {
            // Asked for by the task that serves, which knows why.
            error.Canceled => serving.io.recancel(),
            error.EndpointClosed, error.SocketFailed => serving.fails(),
        };
    }

    /// The endpoint gives no more connections: the task that serves hears of it.
    fn fails(serving: *Serving) void {
        {
            var held = serving.state.acquireUncancelable(serving.io);
            defer held.deinit(serving.io);
            held.value().failed = true;
        }
        serving.changed.broadcast(serving.io);
    }

    fn accept(serving: *Serving) (Io.Cancelable || error{ EndpointClosed, SocketFailed })!noreturn {
        const io = serving.io;
        const context = &serving.server.context;
        // It hears once that it is to stop, and is told where it waits: beside that it calls the program's allocator, which may
        // wait for a lock and keep that word to itself.
        const before = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(before);
        while (true) {
            const incoming = try serving.next();
            sync.bump(&context.counters.accepted);
            // Counted open before its task starts, so the next turn's wait for
            // room sees it.
            serving.opened();
            serving.connections.concurrent(io, serveConnection, .{ serving, incoming }) catch {
                serving.ended();
                sync.bump(&context.counters.dropped);
                try incoming.refuse(io, "no room");
            };
        }
    }

    /// Waits for room and the next client.
    fn next(serving: *Serving) (Io.Cancelable || error{ EndpointClosed, SocketFailed })!jumpgate.endpoint.Incoming {
        const io = serving.io;
        const context = &serving.server.context;
        const before = io.swapCancelProtection(.unblocked);
        defer _ = io.swapCancelProtection(before);
        if (context.options.max_connections) |max| try context.waitForRoom(io, max);
        return serving.endpoint.accept(io);
    }

    fn opened(serving: *Serving) void {
        serving.server.context.opened(serving.io);
        var held = serving.state.acquireUncancelable(serving.io);
        defer held.deinit(serving.io);
        held.value().open += 1;
    }

    fn ended(serving: *Serving) void {
        serving.server.context.ended(serving.io);
        {
            var held = serving.state.acquireUncancelable(serving.io);
            defer held.deinit(serving.io);
            held.value().open -= 1;
        }
        serving.changed.broadcast(serving.io);
    }

    /// One connection, from its handshake to its end.
    fn serveConnection(serving: *Serving, incoming: jumpgate.endpoint.Incoming) void {
        defer serving.ended();
        const io = serving.io;
        const context = &serving.server.context;
        if (context.options.observer) |o| o.emit(.{ .accepted = .{ .remote = incoming.address() } });
        var shaking: shake.Server = undefined;
        defer shaking.deinit();
        const quic = serving.handshake(incoming, &shaking) orelse return;
        var conn: Conn = .{
            .context = context,
            .handler = serving.server.handler,
            .io = io,
            .entry = .{ .ends = .{ .told = Conn.told }, .look = Conn.look },
            .requests = .init(context.gpa),
            .unproven = .{ .remote = quic.address(io), .secure = true },
            .session = Session.init(context.gpa, &context.buffers, .server, quic, context.options.limits, context.options.http3_datagrams, tuning.silence(context.options.http2_settings.ping)) catch {
                quic.deinitWith(io, @backingInt(ErrorCode.internal_error), "");
                return sync.bump(&context.counters.dropped);
            },
        };
        defer conn.session.deinit(io);
        context.enter(io, &conn.entry);
        defer context.leave(io, &conn.entry);
        conn.run();
        // It asked early, and nobody showed to be there.
        if (conn.session.quic.early(io) == .going and !context.isStopping()) unmade(context, error.HandshakeUnfinished);
    }

    /// Shake hands: null where no connection came of it, which the observer or
    /// the counters were told.
    fn handshake(serving: *const Serving, incoming: jumpgate.endpoint.Incoming, shaking: *shake.Server) ?jumpgate.Connection {
        const io = serving.io;
        const context = &serving.server.context;
        const from = &context.options.tls.?; // `serve` holds its caller to it
        const offered = shaking.options(context, io, from) catch |err| {
            // Whatever it is, the client may come again.
            incoming.ignore(io);
            unmade(context, err);
            return null;
        };
        return incoming.accept(io, .{
            .tls = offered,
            .tickets_v2 = shaking.quic2_tickets,
            .tuning = tuning.server(&context.options.http2_settings, context.options.http3_datagrams),
            .handshake = .{
                .timeout = if (context.options.timeouts.handshake) |time| tuning.spanOf(time) else unlimited,
                .answerer = shaking.answerer.calls(),
            },
            // From a proven address alone, as jumpgate has it unless told otherwise.
            .early = if (serving.guard) |guard| .{
                .guard = guard,
                .context = shaking.settled(Session.settingsOf(.server, context.options.limits, context.options.http3_datagrams)),
            } else null,
        }) catch |err| {
            unmade(context, if (shaking.answerer.is_short) error.OutOfMemory else shaking.answerer.refusal orelse err);
            return null;
        };
    }

    /// A handshake nothing bounds: a client that says nothing is gone long
    /// before (`Tuning.idle`).
    const unlimited: jumpgate.connection.Span = .literal("24h");

    fn unmade(context: *Context, err: anyerror) void {
        const observer = context.options.observer;
        switch (err) {
            error.Canceled => {},
            error.OutOfMemory => sync.bump(&context.counters.dropped),
            error.HandshakeTimedOut => if (observer) |o| o.emit(.{ .timed_out = .{ .phase = .handshake } }),
            else => if (observer) |o| o.emit(.{ .handshake_failed = .{ .error_name = @errorName(err) } }),
        }
    }
};

/// One connection.
const Conn = struct {
    context: *Context,
    handler: *Handler,
    io: Io,
    entry: Context.Entry,
    /// Who the client says it is while its handshake goes on, which requests that
    /// come early are told.
    unproven: Peer,
    /// Who it is, once that is known. The connection's task writes it, before it
    /// starts a request's that reads it.
    peer: ?Peer = null,
    session: Session,
    /// The requests' tasks, and how many of them there are.
    requests: Tasks,
    working: sync.Gauge = .init(.fromRaw(0)),
    /// The streams whose requests the handler works on, while it does.
    asked: aegis.BlockingGuarded(std.DoublyLinkedList) = .init(.{}),

    /// How this end leaves (§5.2): the client hears first that it does, and
    /// which request was the last only once it knows that, so that none on its
    /// way meanwhile is refused.
    const Leaving = union(enum) {
        no,
        /// The client was told, and knows by then.
        soon: Io.Timestamp,
        /// No other request is taken.
        now,
    };

    /// How long the connection has stood still, as its task judges it.
    const Rest = struct {
        /// Whether no request's stream is left: it is idle. Otherwise an answer
        /// is made, or is on its way.
        is_settled: bool,
        /// When it was idle for too long, or is to be looked at again; null
        /// where no timeout says so.
        until: ?Io.Timestamp,
        /// How much the client lacked of its answers at the last look, with no
        /// handler at work.
        lacked: ?u64,
    };

    /// `Server.shutdown` speaks. The connection's task looks at the server
    /// itself.
    fn told(entry: *Context.Entry, io: Io, stop: Context.Entry.Stop) void {
        const conn: *Conn = @alignCast(@fieldParentPtr("entry", entry)); // safe: this function is installed only on a Conn's entry
        switch (stop) {
            .leave => conn.session.raise(io),
            .cut => conn.session.close(io, .no_error),
        }
    }

    /// Cancel each handler whose client refused the answer, or whose connection is over, and
    /// whose request came whole (`Context.Entry.look`): whether any is at work.
    fn look(entry: *Context.Entry, io: Io) bool {
        const conn: *Conn = @alignCast(@fieldParentPtr("entry", entry)); // safe: this function is installed only on a Conn's entry
        var held = conn.asked.acquireUncancelable(io);
        defer held.deinit(io);
        var at_work = false;
        var it = held.value().first;
        while (it) |node| : (it = node.next) {
            const st: *Stream = @alignCast(@fieldParentPtr("node", node)); // safe: the list holds Streams' nodes alone
            if (st.base.let_go.load(.acquire) == .set) continue;
            at_work = true;
            if (st.is_asking) continue;
            if (st.hasLeft(io)) _ = conn.requests.cancel(io, st.task);
        }
        return at_work;
    }

    /// Take requests until the connection ends, or nobody asks anything for too
    /// long, or a client with a request open says nothing at all, or does not take
    /// the last of its answers, or the server stops.
    fn run(conn: *Conn) void {
        const io = conn.io;
        // The connection is over by then, which whoever waits on it was told, and a
        // handler at work of its own is canceled for it (`look`), or goes on with what it
        // does until it asks. All are where this task is, whose cancel stays asked for.
        defer {
            conn.requests.finish(io);
            conn.requests.deinit(io);
        }
        conn.session.begin(io) catch |err| {
            if (err == error.OutOfMemory) sync.bump(&conn.context.counters.dropped);
            return;
        };
        var heard = conn.session.heardNow();
        var rest: ?Rest = null;
        var leaving: Leaving = .no;
        while (true) {
            conn.session.tend(io);
            while (conn.session.quic.tryAccept(io, .bidirectional) catch |err| switch (err) {
                // The wait says so.
                error.ConnectionClosed => null,
            }) |stream| if (conn.start(stream)) {
                rest = null;
            };
            if (leaving == .no and conn.context.isStopping()) leaving = conn.leave();
            if (leaving == .soon and !span.before(Io.Clock.awake.now(io), leaving.soon)) {
                conn.session.leave(io, .now);
                leaving = .now;
            }
            // An answer is written long before a slow client has it, and until
            // then the connection is not idle. A stream that came since the
            // look above counts too.
            const is_settled = conn.session.quic.isSettled(io);
            if (is_settled and leaving == .now) return;
            if (rest == null or rest.?.is_settled != is_settled) rest = conn.rests(is_settled, null);
            if (Exchange.isLate(.{ .until = rest.?.until }, io)) {
                if (is_settled) {
                    rest.?.until = null;
                    if (leaving == .no) {
                        conn.ranOut(.idle);
                        leaving = conn.leave();
                    }
                } else {
                    const left = conn.lacks();
                    if (left != null and rest.?.lacked != null and left.? >= rest.?.lacked.?) {
                        conn.ranOut(.activity);
                        return conn.session.close(io, .no_error);
                    }
                    rest = conn.rests(false, left);
                }
            }
            const until = span.nearer(rest.?.until, if (leaving == .soon) leaving.soon else null);
            const wanted = [_]jumpgate.Connection.Wanted{ .{ .opened = .bidirectional }, .settled };
            conn.session.wait(io, wanted[0..if (is_settled) 1 else 2], &heard, .{ .tends = true, .asks = !is_settled }, Base.awake(until)) catch |err| switch (err) {
                error.ConnectionClosed => {
                    if (!is_settled and conn.session.fellSilent(io)) conn.ranOut(.activity);
                    return;
                },
                error.Canceled => {
                    conn.session.close(io, .no_error);
                    return io.recancel();
                },
                // The next turn finds out which.
                error.Timeout => {},
            };
        }
    }

    fn ranOut(conn: *const Conn, phase: Context.Timeout) void {
        if (conn.context.options.observer) |o| o.emit(.{ .timed_out = .{ .phase = phase } });
    }

    /// The connection stands still from now on.
    fn rests(conn: *const Conn, is_settled: bool, lacked: ?u64) Rest {
        const timeouts = &conn.context.options.timeouts;
        const time = if (is_settled) timeouts.idle else timeouts.activity;
        return .{
            .is_settled = is_settled,
            .until = if (time) |t| span.after(Io.Clock.awake.now(conn.io), t) else null,
            .lacked = lacked,
        };
    }

    /// How much the client lacks of its answers, once no handler works on one:
    /// what it takes of them is all that moves then. With nothing lacking, a
    /// request it was told to stop has not ended.
    fn lacks(conn: *Conn) ?u64 {
        if (!conn.working.load(.acquire).eql(.fromRaw(0))) return null;
        return conn.session.lacks(conn.io);
    }

    /// Tell the client that this end leaves. It has two round trips to hear of
    /// it, and for what it sent before to come.
    fn leave(conn: *Conn) Leaving {
        const io = conn.io;
        conn.session.leave(io, .soon);
        const trip = conn.session.quic.sending(io).smoothed.toIoDuration();
        return .{ .soon = span.after(span.after(Io.Clock.awake.now(io), trip), trip) };
    }

    /// Answer the request on `stream` on a task of its own. Without one, or
    /// where this end closes, the client is told that it may ask again. Whether
    /// it is answered.
    fn start(conn: *Conn, stream: QuicStream) bool {
        if (conn.session.takes(conn.io, stream.id.int()) and conn.begin(stream)) return true;
        var ex = conn.exchange(stream);
        ex.deinit(conn.io, .request_rejected);
        return false;
    }

    /// Start the task that answers the request on `stream`: whether there was
    /// one.
    fn begin(conn: *Conn, stream: QuicStream) bool {
        const peer = conn.known();
        const task = conn.requests.reserve(conn.io) catch |err| switch (err) {
            error.OutOfMemory => return false,
        };
        _ = conn.working.fetchAddWrapping(.fromRaw(1), .monotonic);
        conn.requests.launch(conn.io, task, serveRequest, .{ conn, stream, peer, task }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => {
                _ = conn.working.fetchSubWrapping(.fromRaw(1), .monotonic);
                return false;
            },
        };
        return true;
    }

    /// Who asks, for a request that begins now; null while the client's handshake
    /// goes on, when it came early.
    fn known(conn: *Conn) ?*const Peer {
        if (conn.peer == null) conn.peer = conn.proven();
        return if (conn.peer) |*peer| peer else null;
    }

    /// Who the client is, once its handshake is done.
    fn proven(conn: *const Conn) ?Peer {
        const quic = conn.session.quic;
        if (quic.early(conn.io) == .going) return null;
        return .{
            .remote = quic.address(conn.io),
            .secure = true,
            .tls = .agreed(quic.info(conn.io)),
            .certificate = quic.peerLeaf(conn.io),
        };
    }

    fn exchange(conn: *Conn, stream: QuicStream) Exchange {
        return .init(&conn.session, stream, .{ .request = .{ .connect_protocol = true } }, conn.context.options.limits);
    }

    fn serveRequest(conn: *Conn, quic: QuicStream, peer: ?*const Peer, task: *Tasks.Task) void {
        const io = conn.io;
        // Once the stream is let go of: what is on its way is the client's to take.
        defer _ = conn.working.fetchSubWrapping(.fromRaw(1), .release);
        var st: Stream = .{ .base = undefined, .conn = conn, .task = task, .ex = conn.exchange(quic) };
        defer st.ex.deinit(io, st.code);
        const asked = st.readHead() orelse return;
        st.base = .init(&Stream.calls, &.{ .stream = Stream.streamRead }, conn.context, io, asked.kept, asked.end);
        defer st.base.release();
        st.base.early = peer == null;
        st.is_bare = asked.end;
        conn.worksOn(&st);
        defer conn.isDoneWith(&st);
        core.serving.answer(conn.handler, &st.base, peer orelse &conn.unproven, .h3);
        // One given up while it was answered cost its handler's work.
        if (!st.base.ended and st.isGone(&quic.fate(io))) conn.session.gaveUp(io);
    }

    /// The handler begins on `st`, whose client is asked after meanwhile.
    fn worksOn(conn: *Conn, st: *Stream) void {
        if (!conn.context.options.cancel_gone) return;
        {
            var held = conn.asked.acquireUncancelable(conn.io);
            defer held.deinit(conn.io);
            held.value().append(&st.node);
        }
        conn.context.works(conn.io);
    }

    fn isDoneWith(conn: *Conn, st: *Stream) void {
        if (!conn.context.options.cancel_gone) return;
        var held = conn.asked.acquireUncancelable(conn.io);
        defer held.deinit(conn.io);
        held.value().remove(&st.node);
    }
};

/// One request's stream: what every version knows of one, and what HTTP/3
/// does.
const Stream = struct {
    base: Base,
    conn: *Conn,
    /// Who is at work (`Conn.asked`).
    node: std.DoublyLinkedList.Node = .{},
    /// The task that answers it.
    task: *Tasks.Task,
    /// The request ended with its head.
    is_bare: bool = false,
    /// The handler waits for its client to leave, and is told (`Conn.asked`).
    is_asking: bool = false,
    ex: Exchange,
    /// What the client is told of a side that is not over in the end. The
    /// answering task's.
    code: ErrorCode = .internal_error,
    /// How many bytes of the answer went.
    moved: u64 = 0,

    const calls: Base.VTable = .{
        .writeHeaders = writeHeaders,
        .respond = respond,
        .writeData = writeData,
        .awaitReadable = awaitReadable,
        .awaitGone = awaitGone,
        .goBothWays = goBothWays,
        .seen = seen,
        .reset = reset,
        .canceled = canceled,
        .noteCanceled = noteCanceled,
        .confirm = confirm,
        .datagrams = datagrams,
    };

    fn of(base: *Base) *Stream {
        return @alignCast(@fieldParentPtr("base", base)); // safe: these calls are installed only on a Stream's base
    }

    /// Wait for the client's handshake, which its connection has so long for as any
    /// (`Timeouts.handshake`), and the request as long as it has at all.
    fn confirm(base: *Base, io: Io) Base.ConfirmError!Peer {
        const st = Stream.of(base);
        const conn = st.conn;
        try conn.session.checkCancel(io);
        var bound: Exchange.Bound = .{ .patience = .{ .until = base.answer_by } };
        while (true) {
            if (conn.proven()) |peer| return peer;
            conn.session.wait(io, &.{.confirmed}, &st.ex.heard_in, .{ .tends = false }, bound.at(io)) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => error.TimedOut,
                error.ConnectionClosed => error.ConnectionFailed,
            };
        }
    }

    /// Whether the client wants no answer any more: it refused that, or gave up its
    /// request before it was whole (§4.1.1), as `stands` has it; or the connection is
    /// over.
    fn isGone(st: *const Stream, stands: *const QuicStream.Fate) bool {
        return stands.sending == .stopped or stands.receiving == .reset or st.conn.session.quic.ending(st.conn.io) != null;
    }

    /// Whether the client left a request that came whole unanswered, for another task
    /// than the answering one: of one that did not the handler hears where it reads.
    fn hasLeft(st: *const Stream, io: Io) bool {
        const stands = st.ex.quic.fate(io);
        const is_whole = st.is_bare or switch (stands.receiving) {
            .none, .whole, .given_up => true,
            .open, .reset => false,
        };
        return is_whole and st.isGone(&stands);
    }

    // The request's head, before there is a `base`.

    const Asked = struct { kept: Base.Kept, end: bool };

    /// Read the request's head, all of it within the time it has; and whether
    /// the request ended with it. Null where there is nothing to answer, the
    /// client told why.
    fn readHead(st: *Stream) ?Asked {
        const conn = st.conn;
        const io = conn.io;
        const timeouts = &conn.context.options.timeouts;
        var bound: Exchange.Bound = .{ .patience = .{ .until = if (timeouts.head) |time| span.after(Io.Clock.awake.now(io), time) else null } };
        while (true) {
            const found = st.ex.look(io) catch |err| {
                st.code = st.ex.blame(io, err);
                return null;
            };
            switch (found) {
                .nothing => {},
                .section => |section| switch (st.takeHead(section)) {
                    .kept => |kept| {
                        st.ex.heedProtocol(io, kept.head.protocol) catch |err| switch (err) {
                            // Which `code` says.
                            error.OutOfMemory => {
                                conn.context.buffers.release(io, kept.buffer);
                                return null;
                            },
                        };
                        return st.endOf(kept);
                    },
                    .blocked => {},
                    .too_large => {
                        st.refuseHead();
                        return null;
                    },
                    .failed => return null,
                },
                .section_too_large => {
                    st.refuseHead();
                    return null;
                },
                .reset => {
                    st.code = .request_cancelled;
                    return null;
                },
                // A body before its head is a fault, and so is an end.
                .body, .end => aegis.assert.never("a request begins with its head"),
            }
            st.ex.wait(io, .readable, false, &bound) catch |err| {
                st.code = .request_cancelled;
                if (err == error.Canceled) io.recancel();
                if (err == error.Timeout) if (conn.context.options.observer) |o| o.emit(.{ .timed_out = .{ .phase = .head } });
                return null;
            };
        }
    }

    fn takeHead(st: *Stream, section: []const u8) union(enum) { kept: Base.Kept, blocked, too_large, failed } {
        const conn = st.conn;
        const io = conn.io;
        const decoded = conn.session.decode(io, &st.ex.waiting, section) catch |err| {
            st.code = st.ex.blame(io, err);
            return .failed;
        };
        var fields = switch (decoded) {
            .blocked => return .blocked,
            .too_large => return .too_large,
            .fields => |lent| lent,
        };
        defer fields.deinit(io);
        const what = Base.keepHead(conn.context, io, fields.items, false) catch return .failed; // out of memory, which `code` says
        const kept = switch (what) {
            .kept => |kept| kept,
            .too_large => return .too_large,
            .malformed => {
                st.code = .message_error;
                return .failed;
            },
        };
        st.ex.in.asked(&kept.head) catch |err| switch (err) {
            error.MessageError => {
                conn.context.buffers.release(io, kept.buffer);
                st.code = .message_error;
                return .failed;
            },
        };
        fields.arrange(io, st.ex.quic, wire.Priority.ofFields(kept.head.fields));
        st.ex.took();
        return .{ .kept = kept };
    }

    /// A request without a body most often ends in the packet of its head.
    fn endOf(st: *Stream, kept: Base.Kept) ?Asked {
        const io = st.conn.io;
        const found = st.ex.look(io) catch |err| {
            st.code = st.ex.blame(io, err);
            st.conn.context.buffers.release(io, kept.buffer);
            return null;
        };
        return .{ .kept = kept, .end = found == .end };
    }

    /// A head past the limits is answered as HTTP/1.1's is.
    fn refuseHead(st: *Stream) void {
        st.sendRefusal() catch |err| {
            // What did not go is given up, as `code` says.
            st.ex.cut();
            if (err == error.Canceled) st.conn.io.recancel();
        };
    }

    fn sendRefusal(st: *Stream) (Exchange.SendError || jumpgate.Connection.WaitError || error{HeadTooLarge})!void {
        const conn = st.conn;
        const io = conn.io;
        if (conn.context.options.observer) |o| o.emit(Base.too_large);
        var date: [span.http_date_len]u8 = undefined;
        var fields: [3]hpack.Field = undefined;
        const framed = try st.ex.frameHead(io, Base.tooLarge(io, &date, &fields));
        defer conn.context.buffers.release(io, framed.buffer);
        var bound: Exchange.Bound = .{ .patience = .{ .silence = conn.context.options.timeouts.activity } };
        var answer: Exchange.Outgoing = .{ .parts = .{ framed.bytes, "", "" }, .end = .due };
        try st.send(io, &answer, &bound);
        st.code = .no_error;
    }

    /// What bounds a read or a write that begins now: the request's own time and
    /// the activity timeout, or what whoever took the stream over said.
    fn patience(st: *const Stream, way: enum { read, write }) span.Patience {
        const base = &st.base;
        if (!base.unbound) return .{ .until = base.answer_by, .silence = base.context.options.timeouts.activity };
        return switch (way) {
            .read => .{ .until = base.read_until },
            .write => base.write_patience,
        };
    }

    // Reading.

    const Next = enum { nothing, body, end };

    /// What is next of the request, once its trailers were taken. A failure is
    /// kept, and the stream done with.
    fn step(st: *Stream, io: Io) ReadError!Next {
        if (st.base.read_failure) |err| return err;
        while (!st.base.recv_end) {
            const found = st.ex.look(io) catch |err| return st.faulty(io, err);
            switch (found) {
                .nothing => return .nothing,
                .body => return .body,
                .end => st.base.recv_end = true,
                .reset => return st.fails(error.StreamClosed),
                .section_too_large => return st.giveUp(io, .excessive_load),
                .section => |section| {
                    const decoded = st.conn.session.decode(io, &st.ex.waiting, section) catch |err| return st.faulty(io, err);
                    var fields = switch (decoded) {
                        .blocked => return .nothing,
                        .too_large => return st.giveUp(io, .excessive_load),
                        .fields => |lent| lent,
                    };
                    const fault: ?ErrorCode = if (st.base.takeTrailers(fields.items)) |good| (if (good) null else .message_error) else |err| switch (err) {
                        error.OutOfMemory => .internal_error,
                    };
                    fields.deinit(io);
                    if (fault) |code| {
                        st.ex.refuse();
                        return st.giveUp(io, code);
                    }
                    st.ex.took();
                    // Read on from here, the trailers taken: the end is next,
                    // or a fault.
                    st.base.recv_end = false;
                    st.ex.in.trailed() catch |err| return st.faulty(io, err);
                },
            }
        }
        return .end;
    }

    fn fails(st: *Stream, err: ReadError) ReadError {
        st.base.read_failure = err;
        return err;
    }

    fn faulty(st: *Stream, io: Io, err: Exchange.Error) ReadError {
        return st.giveUp(io, st.ex.blame(io, err));
    }

    /// The request is none that can be read on: both sides end with `code`.
    fn giveUp(st: *Stream, io: Io, code: ErrorCode) ReadError {
        st.resetWith(io, code);
        return st.fails(error.StreamClosed);
    }

    fn streamRead(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const base: *Base = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a Stream's interface
        return Stream.of(base).take(w, limit) catch |err| switch (err) {
            error.EndOfStream => error.EndOfStream,
            error.WriteFailed => error.WriteFailed,
            error.StreamClosed, error.BodyTooLarge, error.TimedOut, error.Canceled => |e| {
                base.read_failure = e;
                return error.ReadFailed;
            },
        };
    }

    fn take(st: *Stream, w: *Io.Writer, limit: Io.Limit) (ReadError || error{ EndOfStream, WriteFailed })!usize {
        // A read that failed stays failed.
        if (st.base.read_failure) |err| return err;
        const io = st.base.read_io;
        try st.conn.session.checkCancel(io);
        if (st.base.overdue(io)) return st.expire(io);
        const allowed: Io.Limit = if (st.base.allowance) |left| limit.min(.limited64(left)) else limit;
        var bound: Exchange.Bound = .{ .patience = st.patience(.read) };
        while (true) {
            if (st.base.recv_end) return error.EndOfStream;
            if (st.base.allowance == 0) {
                if (try st.step(io) == .body) return error.BodyTooLarge;
            } else {
                const given = st.ex.give(io, w, allowed) catch |err| return switch (err) {
                    error.WriteFailed => |e| e,
                    else => |e| st.faulty(io, e),
                };
                if (given == .bytes) {
                    if (st.base.allowance) |*left| left.* -= given.bytes;
                    return given.bytes;
                }
            }
            if (try st.step(io) != .nothing) continue;
            st.ex.wait(io, .readable, false, &bound) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => st.expire(io),
                error.ConnectionClosed => error.StreamClosed,
            };
        }
    }

    fn awaitReadable(base: *Base, io: Io, timeout: Io.Timeout) Io.Cancelable!Timed.Readiness {
        const st = Stream.of(base);
        try st.conn.session.checkCancel(io);
        if (base.interface.bufferedLen() != 0) return .ready;
        var bound: Exchange.Bound = .{ .patience = .{ .until = span.ending(io, timeout) } };
        while (true) {
            // The next read says what a failure is.
            if ((st.step(io) catch return .ready) != .nothing) return .ready;
            st.ex.wait(io, .readable, false, &bound) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => .timed_out,
                error.ConnectionClosed => .ready,
            };
        }
    }

    fn awaitGone(base: *Base, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
        const st = Stream.of(base);
        st.asks(io, true, false);
        var is_gone = false;
        defer st.asks(io, false, is_gone);
        is_gone = try st.awaitLeave(io, timeout);
        return is_gone;
    }

    /// The handler waits for its client to leave, or does no more, told or not: at once for
    /// who looks (`Conn.look`).
    fn asks(st: *Stream, io: Io, is_asking: bool, is_told: bool) void {
        var held = st.conn.asked.acquireUncancelable(io);
        defer held.deinit(io);
        st.is_asking = is_asking;
        if (is_told) st.base.let_go.store(.set, .release);
    }

    fn awaitLeave(st: *Stream, io: Io, timeout: Io.Timeout) Io.Cancelable!bool {
        const session = &st.conn.session;
        var bound: Exchange.Bound = .{ .patience = .{ .until = span.ending(io, timeout) } };
        // The news this wait knows: the reader's is the reader's.
        var heard = session.heardNow();
        // Another task may answer meanwhile, so every turn asks how the stream
        // stands, whether the caller is canceled and what time it is.
        while (true) {
            const stands = st.ex.quic.fate(io);
            // This end may have given the answer up, too.
            if (st.isGone(&stands) or stands.sending == .given_up) return true;
            try session.checkCancel(io);
            if (Exchange.isLate(bound.patience, io)) return false;
            const wanted = [_]jumpgate.Connection.Wanted{st.ex.quic.changedSince(stands)};
            session.wait(io, &wanted, &heard, .{ .tends = false }, bound.at(io)) catch |err| return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => false,
                error.ConnectionClosed => true,
            };
        }
    }

    fn goBothWays(base: *Base) error{ConcurrencyUnavailable}!void {
        base.duplex = .{ .on = true };
        Stream.of(base).ex.duplex = &base.duplex;
    }

    fn seen(base: *Base) Base.Seen {
        const next: Next = Stream.of(base).step(base.io) catch .nothing; // a read says what it is
        return .{ .ended = base.recv_end, .waits = next == .body, .trailers = if (base.recv_end) base.trailers else null };
    }

    // Writing.

    /// Have QUIC take all of `out`.
    fn send(st: *Stream, io: Io, out: *Exchange.Outgoing, bound: *Exchange.Bound) (Exchange.SendError || jumpgate.Connection.WaitError)!void {
        while (!out.isDone()) {
            const n = try st.ex.push(io, out);
            st.moved += n;
            if (out.isDone()) return;
            if (n != 0) bound.moved() else try st.ex.wait(io, .writable, false, bound);
        }
    }

    /// Send what is framed.
    fn put(st: *Stream, io: Io, out: *Exchange.Outgoing) WriteError!void {
        const base = &st.base;
        try st.conn.session.checkCancel(io);
        if (base.overdue(io)) return st.expire(io);
        var bound: Exchange.Bound = .{ .patience = st.patience(.write) };
        st.send(io, out, &bound) catch |err| {
            // The frame is short of its end, and nothing can follow it.
            st.ex.cut();
            return switch (err) {
                error.Canceled => error.Canceled,
                error.Timeout => st.expire(io),
                error.ConnectionClosed, error.Stopped => error.StreamClosed,
                error.OutOfMemory => error.WriteFailed,
            };
        };
        if (out.end == .gone) base.ended = true;
    }

    fn putHead(st: *Stream, io: Io, fields: []const hpack.Field, body: []const u8, end: bool) WriteError!void {
        // One past what the client takes fails its stream alone.
        const framed = st.ex.frameHead(io, fields) catch |err| return switch (err) {
            error.ConnectionClosed => error.StreamClosed,
            error.OutOfMemory, error.HeadTooLarge => error.WriteFailed,
        };
        defer st.base.context.buffers.release(io, framed.buffer);
        var front: [wire.h3.Head.max_len]u8 = undefined;
        var out: Exchange.Outgoing = .{ .parts = .{ framed.bytes, Exchange.dataHead(&front, body), body }, .end = if (end) .due else .none };
        return st.put(io, &out);
    }

    fn writeHeaders(base: *Base, io: Io, fields: []const hpack.Field, end_stream: bool) WriteError!void {
        return Stream.of(base).putHead(io, fields, "", end_stream);
    }

    fn respond(base: *Base, io: Io, fields: []const hpack.Field, end_stream: bool, body: []const u8) WriteError!void {
        const st = Stream.of(base);
        const before = st.moved;
        defer if (st.moved != before) {
            base.responded = true;
        };
        return st.putHead(io, fields, if (end_stream) "" else body, end_stream or body.len != 0);
    }

    fn writeData(base: *Base, io: Io, bytes: []const u8, end_stream: bool) WriteError!void {
        var front: [wire.h3.Head.max_len]u8 = undefined;
        var out: Exchange.Outgoing = .{ .parts = .{ Exchange.dataHead(&front, bytes), bytes, "" }, .end = if (end_stream) .due else .none };
        return Stream.of(base).put(io, &out);
    }

    // Ending.

    /// A wait of the stream's ran out: the stream is reset, but for one taken
    /// over, which whoever took it ends.
    fn expire(st: *Stream, io: Io) error{TimedOut} {
        if (!st.base.unbound) st.resetWith(io, .request_cancelled);
        return error.TimedOut;
    }

    fn resetWith(st: *Stream, io: Io, code: ErrorCode) void {
        st.ex.reset(io, code);
        st.ex.stop(io, code);
    }

    fn reset(base: *Base, io: Io, why: Base.Why) void {
        const st = Stream.of(base);
        switch (why) {
            .malformed => st.resetWith(io, .message_error),
            .failed => st.resetWith(io, .internal_error),
            .canceled => st.resetWith(io, .request_cancelled),
            // What the client still sends has no use (§4.1). The exchange's end
            // says so, where the request has none.
            .answered => st.code = .no_error,
        }
    }

    fn canceled(_: *const Base) bool {
        return false; // the connection's task reads and writes nothing of a request's
    }

    fn noteCanceled(_: *Base, _: Io) void {}

    fn datagrams(base: *Base, io: Io) error{OutOfMemory}!?*core.transport.Datagrams {
        return Stream.of(base).ex.listen(io, false);
    }
};
