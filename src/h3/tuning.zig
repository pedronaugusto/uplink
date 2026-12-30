//! What a QUIC connection of HTTP/3 is held to, at both ends: the windows, the
//! streams and the questions of uplink's `http2_settings`, as QUIC has them.

const Io = @import("std").Io;
const aegis = @import("aegis");
const jumpgate = @import("jumpgate");
const core = @import("uplink.core");
const Session = @import("Session.zig");
const settings = core.transport.http2;
const span = core.span;
const Span = jumpgate.connection.Span;
const Tuning = jumpgate.endpoint.Tuning;

/// After how long without a word the peer is asked, and after how long
/// without an answer the connection is over, where the program asks for no
/// question of its own: QUIC ends a connection that is silent, and one whose
/// answer takes its time is not to end by it.
const keep_alive = aegis.units.Duration(.second, u32).literal("15s").toIoDuration();
const idle = aegis.units.Duration(.second, u32).literal("30s").toIoDuration();

/// How much of one request may come at first, before its reader has kept up. A
/// stream's memory reaches to the last byte that came, so a client may have it
/// kept for each of its requests with one small packet.
const first_window = 64 << 10;

/// A client's connections: a server opens no request, and pushes nothing.
pub fn client(from: *const settings.Client) Tuning {
    return of(from.window.raw(), from.connection_window.raw(), from.window.raw(), from.connection_window.raw(), 0, from.ping);
}

/// A server's. Both windows grow to what the settings say as the handlers read;
/// the connection's has room for all its requests from the start, so those
/// nobody reads yet take none of what the others need.
pub fn server(from: *const settings.Server) Tuning {
    const window = from.window.raw();
    const connection_window = from.connection_window.raw();
    const first = @min(first_window, window);
    // 250 requests of 64 KiB at most.
    return of(window, connection_window, first, @min(first * from.streams, connection_window), from.streams, from.ping);
}

fn of(window: u32, connection_window: u32, first: u32, connection_first: u32, requests: u32, ping: ?settings.Ping) Tuning {
    const question: settings.Ping = ping orelse .{ .after = keep_alive, .timeout = .fromNanoseconds(idle.toNanoseconds() - keep_alive.toNanoseconds()) };
    return .{
        .idle = spanOf(span.sum(question.after, question.timeout)),
        .keep_alive = spanOf(question.after),
        .streams = .{
            .bidirectional = requests,
            .unidirectional = Session.max_theirs,
            .window = first,
            .max_window = window,
            .connection_window = connection_first,
            .max_connection_window = connection_window,
        },
        .max_datagram_frame_size = 0,
    };
}

/// A span of the program's as QUIC's clock counts it: a nanosecond at least,
/// and 292 years at most.
pub fn spanOf(d: Io.Duration) Span {
    const clamped: Span = .fromIoDurationClamped(d, .exact);
    return if (clamped.isPositive()) clamped else .fromRaw(1);
}
