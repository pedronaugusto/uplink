//! What a QUIC connection of HTTP/3 is held to, at both ends: the windows, the
//! streams and the questions of uplink's `http2_settings`, as QUIC has them.

const Io = @import("std").Io;
const aegis = @import("aegis");
const jumpgate = @import("jumpgate");
const core = @import("uplink.core");
const Datagrams = @import("Datagrams.zig");
const Session = @import("Session.zig");
const settings = core.transport.http2;
const span = core.span;
const Span = jumpgate.connection.Span;
const Tuning = jumpgate.endpoint.Tuning;

/// After how long without a word the peer is asked, and how long it then has to
/// answer, where the program asks for no question of its own: QUIC ends a
/// connection that is silent, and one whose answer takes its time is not to end
/// by it.
const question_of_ours: settings.Ping = .{
    .after = aegis.units.Duration(.second, u32).literal("15s").toIoDuration(),
    .timeout = aegis.units.Duration(.second, u32).literal("15s").toIoDuration(),
};

/// How much of one request may come at first, before its reader has kept up. Every
/// request begins anew with it, on a connection however old, and one that waits for
/// more waits a round trip.
const first_window = 256 << 10;

/// How many requests may stand with a whole first window nobody reads before
/// they hold up the bodies of the others on their connection. A stream's memory
/// reaches to the last byte that came, so a client has it kept with a few small
/// packets, and what a connection has kept is bounded by its window: so this is
/// what a client has for the asking, 1 MiB. It gets more, up to the settings'
/// window, as handlers read what it sends. Requests without a body take none of it.
const unread_at_first = 4;

/// A client's connections: a server opens no request, and pushes nothing. The
/// windows are whole from the start, as an answer that waits for a window costs
/// a round trip, and it is the client that chose its server.
///
/// One that is kept for the next request is asked after too, so that it is there
/// for as long as the pool keeps it. `datagrams` are taken beside the streams, or
/// not.
pub fn client(from: *const settings.Client, datagrams: bool) Tuning {
    var tuning = asked(from.ping, datagrams);
    tuning.keep_alive_for = .connection;
    tuning.streams = .{
        .bidirectional = 0,
        .unidirectional = Session.max_theirs,
        .window = from.window.raw(),
        .max_window = from.window.raw(),
        .connection_window = from.connection_window.raw(),
        .max_connection_window = from.connection_window.raw(),
    };
    return tuning;
}

/// A server's. Both windows grow to what the settings say as the handlers read.
/// It asks after a client while a request of its is open, and no longer: a
/// client that wants to keep its connection says so itself. `datagrams` as for a
/// client.
pub fn server(from: *const settings.Server, datagrams: bool) Tuning {
    const window = from.window.raw();
    const connection_window = from.connection_window.raw();
    // Named types: `@min` gives the narrowest there is, which has no room for their product.
    const first: u32 = @min(first_window, window);
    const unread: u32 = @min(from.streams, unread_at_first);
    var tuning = asked(from.ping, datagrams);
    tuning.keep_alive_for = .streams;
    tuning.streams = .{
        .bidirectional = from.streams,
        .unidirectional = Session.max_theirs,
        .window = first,
        .max_window = window,
        .connection_window = @min(first * unread, connection_window),
        .max_connection_window = connection_window,
    };
    return tuning;
}

/// How long a peer that is asked after may say nothing until it is gone
/// (`Session.wait`): it is asked after the first part of it at the latest, and has
/// the second to answer. QUIC's idle time is as long, but begins again with the
/// first question, so it ends a connection nobody waits on, or one whose peer is
/// not asked.
pub fn silence(ping: ?settings.Ping) Span {
    const question: settings.Ping = ping orelse question_of_ours;
    return spanOf(span.sum(question.after, question.timeout));
}

fn asked(ping: ?settings.Ping, datagrams: bool) Tuning {
    const question: settings.Ping = ping orelse question_of_ours;
    return .{
        .idle = silence(ping),
        .keep_alive = spanOf(question.after),
        .datagrams = .{ .outgoing = Datagrams.max_waiting, .incoming = Datagrams.max_waiting },
        .max_datagram_frame_size = if (datagrams) Datagrams.max_len else 0,
    };
}

/// A span of the program's as QUIC's clock counts it: a nanosecond at least,
/// and 292 years at most.
pub fn spanOf(d: Io.Duration) Span {
    const clamped: Span = .fromIoDurationClamped(d, .exact);
    return if (clamped.isPositive()) clamped else .fromRaw(1);
}
