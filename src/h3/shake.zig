//! TLS for a QUIC handshake, at both ends: what uplink's own TLS options come
//! to there, and the answers to what a handshake asks of its program, whether a
//! chain is good and a signature by a key held elsewhere. What a connection
//! refers to of it stays in place until the connection's `deinit`.

const std = @import("std");
const Io = std.Io;
const aegis = @import("aegis");
const cloak = @import("cloak");
const jumpgate = @import("jumpgate");
const wire = @import("uplink.wire");
const core = @import("uplink.core");
const tls = core.tls;
const Context = core.transport.Context;
const Suite = cloak.tls.Suite;
const Handshake = cloak.tls.quic.Handshake;
const KeyLog = cloak.tls.Connection.KeyLog;

/// Those of `from` that are TLS 1.3's, each once.
fn suitesOf(from: []const Suite, out: *[max_suites]Suite) []const Suite {
    var n: usize = 0;
    for (from) |suite| {
        if ((suite.version() orelse continue) != .tls13 or std.mem.findScalar(Suite, out[0..n], suite) != null) continue;
        if (n == out.len) break;
        out[n] = suite;
        n += 1;
    }
    return out[0..n];
}

/// All TLS 1.3 has that cloak speaks, and some to spare.
const max_suites = 8;

/// The key log, given the `Io` the handshake runs on, which the engine has
/// none of.
const Log = struct {
    relay: KeyLog = .{ .write = forward },
    inner: ?*KeyLog = null,
    io: Io,

    fn keyLog(log: *Log) ?*KeyLog {
        return if (log.inner == null) null else &log.relay;
    }

    fn forward(relay: *KeyLog, _: ?Io, line: []const u8) void {
        const log: *Log = @alignCast(@fieldParentPtr("relay", relay)); // safe: `keyLog` alone gives this relay, a Log's own
        const inner = log.inner orelse return;
        inner.write(inner, log.io, line);
    }
};

/// What answers a handshake's questions, for one connection.
pub const Answerer = struct {
    gpa: std.mem.Allocator,
    trust: ?cloak.Trust.Snapshot = null,
    signer: ?*cloak.tls.Session.Signer = null,
    /// Private: what an answer lends.
    receipt: ?cloak.certificates.types.Verification = null,
    signature: [cloak.certificates.PrivateKey.max_signature]u8 = undefined,
    /// Why the peer's chain was refused.
    refusal: ?anyerror = null,
    /// There was no memory for an answer, which ended the handshake.
    is_short: bool = false,

    fn deinit(a: *Answerer) void {
        if (a.receipt) |*receipt| receipt.deinit();
        a.* = undefined;
    }

    /// For `jumpgate.endpoint.Handshake.answerer`.
    pub fn calls(a: *Answerer) jumpgate.endpoint.Answerer {
        return .{ .context = a, .answer = answer };
    }

    fn answer(context: ?*anyopaque, io: Io, asked: Handshake.Request) ?Handshake.Answer {
        const a: *Answerer = @ptrCast(@alignCast(context.?)); // safe: `calls` gives this function an Answerer
        return switch (asked.service) {
            .verify => |request| a.verify(io, request),
            .sign => |request| a.sign(io, request),
            // The connection has its own of the first two, and no server here
            // is made to choose.
            .entropy, .time, .choose => null,
        };
    }

    fn verify(a: *Answerer, io: Io, request: cloak.certificates.types.Request) ?Handshake.Answer {
        const trust = a.trust orelse return .{ .verification_failed = .unknown };
        if (a.receipt) |*before| before.deinit();
        a.receipt = null;
        a.receipt = trust.judge(a.gpa, request, .{ .real = io }) catch |refused| {
            const err: Handshake.VerifyFailure.Error = refused;
            switch (err) {
                error.OutOfMemory => a.is_short = true,
                error.Canceled => io.recancel(),
                else => {
                    a.refusal = err;
                    return .{ .verification_failed = .of(err) };
                },
            }
            return null;
        };
        return .{ .verified = &a.receipt.? };
    }

    fn sign(a: *Answerer, io: Io, request: cloak.tls.Connection.SignRequest) ?Handshake.Answer {
        const signer = a.signer orelse return .signing_failed;
        const len = signer.sign(signer, io, request, &a.signature) catch |err| switch (err) {
            error.Canceled => {
                io.recancel();
                return null;
            },
            error.SigningFailed => return .signing_failed,
        };
        // No scheme makes a signature that long: the signer's length is none.
        return if (len > a.signature.len) .signing_failed else .{ .signature = a.signature[0..len] };
    }
};

/// How a client hides the name of the server it asks for (RFC 9849).
pub const Ech = union(enum) {
    /// Nobody published a config: the client's options say what goes instead.
    unpublished,
    /// With these configs.
    configs: []const u8,
    /// Not at all: the server, which was asked with a config, uses it no more.
    off,
};

/// A client's side of one connection.
pub const Client = struct {
    answerer: Answerer,
    log: Log,
    credential: [1]cloak.tls.ClientCredential,
    suites: [max_suites]Suite,
    decoders: [2]tls.Decoder,
    codecs: [2]*tls.Codec,
    /// The configs of `Ech.configs`, which the connection refers to.
    configs: []u8,

    pub const Error = Context.TrustError || error{ClientCertificateSchemeUnsupported};

    /// How the client of `ctx` shakes hands with `host`. `c` is `deinit`'s from
    /// here, also after an error.
    pub fn options(c: *Client, ctx: *Context, io: Io, host: []const u8, ech: Ech) Error!Handshake.Options {
        c.* = .{
            .answerer = .{ .gpa = ctx.gpa },
            .log = .{ .inner = if (ctx.key_log) |*sink| &sink.key_log else null, .io = io },
            .credential = undefined,
            .suites = undefined,
            .decoders = .{ .init(.zstd, ctx.gpa), .init(.zlib, ctx.gpa) },
            .codecs = undefined,
            .configs = &.{},
        };
        c.codecs = .{ &c.decoders[0].codec, &c.decoders[1].codec };
        const trust = try ctx.targetTrust(io);
        c.answerer.trust = trust;
        if (ctx.tls.client_auth) |auth| {
            if (auth.identity.noiseLength() == null) return error.ClientCertificateSchemeUnsupported;
            c.credential = .{.{ .auth = auth }};
        }
        if (ech == .configs) c.configs = try ctx.gpa.dupe(u8, ech.configs);
        return .{
            .identity = tls.reference(host),
            .verify = if (trust) |snapshot| .{ .full = .{
                .trust_generation = snapshot.generation(),
                .trust_digest = snapshot.digest(),
                .pins = ctx.tls.pins,
                .evidence = .{ .crls = ctx.tls.crls },
            } } else if (ctx.tls.pins.len != 0) .{ .leaf_key = .{ .pins = ctx.tls.pins } } else .none,
            .alpn = tls.http3_protocols,
            .suites = suitesOf(ctx.tls.suites, &c.suites),
            .groups = ctx.tls.groups,
            .credentials = if (ctx.tls.client_auth != null) &c.credential else &.{},
            .resumption = if (ctx.tls.resumption) |r| .{
                .cache = try ctx.sessions.get(ctx.gpa, io, r),
                .max_age = longest(trust, r.max_age),
            } else null,
            .ech = switch (ech) {
                .unpublished => ctx.greaseOr(),
                .configs => .{ .config_list = c.configs },
                .off => .off,
            },
            .certificate_compression = switch (ctx.tls.certificate_compression) {
                .zstd_zlib => &c.codecs,
                .none => &.{},
                .codecs => |own| own,
            },
            .key_log = c.log.keyLog(),
        };
    }

    pub fn deinit(c: *Client) void {
        c.answerer.gpa.free(c.configs);
        c.answerer.deinit();
        c.* = undefined;
    }
};

/// How long a session is resumed: what the system's own verifier found is good
/// for an hour, as in `cloak.tls.Session`.
fn longest(trust: ?cloak.Trust.Snapshot, asked: Io.Duration) Io.Duration {
    const snapshot = trust orelse return asked;
    if (snapshot.systemPolicy() == .portable) return asked;
    const most = cloak.tls.Session.native_max_age;
    return if (core.span.shorter(most, asked)) most else asked;
}

/// A server's side of one connection.
pub const Server = struct {
    answerer: Answerer,
    log: Log,
    suites: [max_suites]Suite,
    /// The certificates the handshake began with, where they may change.
    certificates: ?tls.Certificates.Set,
    /// What `settled` wrote.
    settings: [wire.h3.Settings.max_stored_len]u8,
    /// For `jumpgate.endpoint.Accept.tickets_v2`.
    quic2_tickets: ?*cloak.tls.TicketKeys,

    pub const Error = error{ OutOfMemory, EntropyUnavailable, Canceled, SignerRequired };

    /// How the server of `context`, whose TLS options are `from`, shakes hands.
    /// `s` is `deinit`'s from here, also after an error.
    pub fn options(s: *Server, context: *core.serving.Context, io: Io, from: *const tls.ServerOptions) Error!Handshake.ServerOptions {
        s.* = .{
            .answerer = .{ .gpa = context.gpa, .trust = from.client_trust, .signer = from.signer },
            .log = .{ .inner = if (context.key_log) |*sink| &sink.key_log else null, .io = io },
            .suites = undefined,
            .certificates = null,
            .settings = undefined,
            .quic2_tickets = null,
        };
        const tickets = try context.ticketKeys(io);
        s.quic2_tickets = try context.quic2TicketKeys(io);
        const credentials = switch (from.credentials) {
            .fixed => |list| list,
            .changing => |certificates| changing: {
                s.certificates = try certificates.acquire(io);
                break :changing s.certificates.?.get().credentials;
            },
        };
        if (from.signer == null) for (credentials) |*credential| {
            if (credential.identity.noiseLength() == null and !credential.delegated_only) return error.SignerRequired;
        };
        return .{
            .credentials = credentials,
            .alpn = tls.http3_protocols,
            .suites = suitesOf(from.suites, &s.suites),
            .groups = from.groups,
            .client_auth = from.client_certificate,
            .client_verify = if (from.client_trust) |snapshot| .{ .full = .{ .trust_generation = snapshot.generation(), .trust_digest = snapshot.digest() } } else .none,
            .tickets = tickets,
            .ech_keys = from.ech_keys,
            // Kept only where a client is asked for one: `Request.peer_certificate`.
            .keep_peer_leaf = from.client_certificate != .none,
            .key_log = s.log.keyLog(),
        };
    }

    /// `settings`, as a ticket has them, until the connection's `deinit`: requests
    /// sent early under any others are refused, so none that is less than what the
    /// client remembers ever holds for one (RFC 9114 §7.2.4.2, RFC 9297 §2.1.1).
    pub fn settled(s: *Server, settings: wire.h3.Settings) []const u8 {
        var w: Io.Writer = .fixed(&s.settings);
        settings.store(&w) catch aegis.assert.never("the room is for all of them");
        return w.buffered();
    }

    pub fn deinit(s: *Server) void {
        s.answerer.deinit();
        if (s.certificates) |*set| set.release();
        s.* = undefined;
    }
};
