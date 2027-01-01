//! A reverse proxy: a server `Handler` that sends each request on to an
//! upstream through a `Client` and writes back what came, the bytes as they
//! came both ways. Go's `httputil.ReverseProxy` is the model.
//!
//! The fields that belong to one connection stay on it, `Forwarded` (RFC
//! 7239) and the `X-Forwarded-` fields say who asked, no redirect is
//! followed and no status tried again, and a body streams through without
//! being decoded or gathered, its trailer after it. A 1xx answer goes back
//! as it comes, a request's body and its answer go at the same time, and a
//! WebSocket goes on in whichever version each side speaks. An upstream that
//! cannot be reached is a 502, one that runs out of time a 504. Neither
//! `Client` nor `Server` knows a proxy exists.
//!
//! A proxy must not move once a server holds its `handler`.

const std = @import("std");
const aegis = @import("aegis");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const wire = @import("uplink.wire");
const fields = wire.fields;
const span = @import("span.zig");
const Networks = @import("net/Networks.zig");
const Url = wire.url.Url;
const Scratch = @import("transport/Scratch.zig");
const Client = @import("client/Client.zig");
const ClientRequest = @import("client/Request.zig");
const ClientResponse = @import("client/Response.zig");
const ClientUpgraded = @import("client/Upgraded.zig");
const Outgoing = @import("client/Outgoing.zig");

const Handler = @import("server/Handler.zig");
const Request = @import("server/Request.zig");
const Response = @import("server/Response.zig");

const ReverseProxy = @This();

/// What a server calls: the proxy finds itself from it.
handler: Handler = .{ .handleFn = handle, .takesEarlyFn = takesEarly },
/// Private: where each request's outbound URL and fields are made.
gpa: Allocator,
client: *Client,
options: Options,
/// Private: the upstream, taken apart.
upstream: Url,

/// Where requests go, and how.
pub const Options = struct {
    /// An `http` or `https` URL: a request goes to its scheme and
    /// authority, the request's path joined after the upstream's, and the
    /// request's query after the upstream's. Its text must outlive the
    /// proxy.
    upstream: []const u8,
    /// Changes each request's outbound URL and fields; null sends them as
    /// the proxy made them.
    rewrite: ?*const Rewrite = null,
    /// Changes each answer's status and fields before they go back; null
    /// sends the upstream's own.
    answered: ?*const Answered = null,
    /// Writes the answer to a request the upstream could not answer; null
    /// sends the failure's status alone.
    failed: ?*const Failed = null,
    /// How the upstream is told who asked.
    forwarded: Forwarded = .both,
    /// The proxies in front of this one: what `Forwarded` and the
    /// `X-Forwarded-` fields of a request from there say is passed on, this
    /// hop added. From anyone else those fields are dropped.
    trusted: Networks = .none,
    /// Each request's time upstream: connecting, the head, each read of
    /// the body. Past it, or past the request's own (`Request.deadline`), a
    /// 504, or the connection ended when the head has gone out. With neither, and a
    /// client without `Timeouts.activity`, an upstream that takes no more of a body
    /// and says nothing holds the request for as long as it likes. That whoever asked has
    /// gone is noticed while a body passes, but not once it is whole, nor, of a client of
    /// HTTP/1.1 that closed its connection, before the body is read.
    timeout: Io.Timeout = .none,
    /// Whether a request that came ahead of its client's handshake goes on at once,
    /// with `Early-Data: 1` (RFC 8470): for an upstream that knows the field, and
    /// answers with a 425 what must not be done twice. That goes back to the
    /// client, which asks again. A `Server` of uplink's is such an upstream, and does so
    /// for every handler that does not say that it takes them
    /// (`server.Handler.takesEarlyFn`). With this off such a request waits here for the
    /// handshake, and one that a proxy in front of this one passed on is answered
    /// with the 425. The field counts from anybody, `trusted` or not (RFC 8470 §5.1):
    /// all it can do is have a request refused.
    ///
    /// Who asked is not proven for one that goes on: the address `Forwarded` and
    /// `X-Forwarded-For` name may be one that somebody else wrote on it. One that
    /// seems to come from a `trusted` proxy itself waits therefore.
    ///
    /// This alone says it, whatever a route in front does: a `Router` asks the proxy,
    /// and with `Router.takeEarly` on the route the request waits here all the same.
    /// It is said of every upstream a `rewrite` may choose: where one of them does not
    /// know the field, it is a proxy of its own that has this off.
    early: bool = false,
};

/// Which fields say who asked: the client's address, the host it asked for
/// and whether over TLS.
pub const Forwarded = enum {
    both,
    /// `Forwarded` alone (RFC 7239).
    standard,
    /// `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto` alone.
    x_forwarded,
    /// Neither: the upstream sees the proxy ask.
    none,
};

/// A request on its way upstream, for a `Rewrite` to change.
pub const Outbound = struct {
    /// Where it goes: the upstream with the request's path and query.
    url: []const u8,
    /// What it carries: the request's fields, those of its connection left
    /// out, then who asked. The fields of a switch of protocols are added
    /// after the rewrite, in the version the upstream speaks, and with no
    /// `Accept-Encoding` among them `identity` is: the answer passes through as
    /// it came.
    headers: std.ArrayList(std.http.Header),
    /// Where a rewrite makes what it sets: freed when the request is done.
    arena: Allocator,
};

/// The hook that decides where a request goes: a field of the type that
/// decides, found from here by `@fieldParentPtr`. What it sets must live
/// until the handler returns: the request's own bytes, the caller's, or
/// `Outbound.arena`'s. An error answers the request with a 500.
pub const Rewrite = struct {
    rewriteFn: *const fn (r: *const Rewrite, io: Io, request: *const Request, out: *Outbound) anyerror!void,

    pub fn rewrite(r: *const Rewrite, io: Io, request: *const Request, out: *Outbound) anyerror!void {
        return r.rewriteFn(r, io, request, out);
    }
};

/// An upstream's answer on its way back, for an `Answered` to change.
pub const Answer = struct {
    /// No 1xx. One that has no body (204, 304) drops what the upstream sent.
    status: std.http.Status,
    /// The upstream's fields, those of its connection and the body's length
    /// left out.
    headers: std.ArrayList(std.http.Header),
    /// Where a hook makes what it sets: freed when the request is done.
    arena: Allocator,
};

/// The hook that sees each answer before its head goes back, but for one that
/// switches protocols: a field of the type that decides, found from here by
/// `@fieldParentPtr`. What it sets must live until the handler returns. An
/// error answers the request with a 500.
pub const Answered = struct {
    answeredFn: *const fn (a: *const Answered, io: Io, request: *const Request, answer: *Answer) anyerror!void,
};

/// Why the upstream did not answer.
pub const Failure = struct {
    /// What the proxy answers by itself, and the response's status when the
    /// hook is called: a 504 for a time that ran out, else a 502.
    status: std.http.Status,
    err: Cause,

    pub const Cause = Client.SendError || ClientResponse.ReadError || error{
        /// An answer the proxy cannot pass on: a field or a length that is
        /// none, or a switch to a protocol nobody asked for.
        InvalidAnswer,
    };
};

/// The hook that answers for an upstream that could not: a page of one's own,
/// or what another place has. A field of the type that knows, found from here
/// by `@fieldParentPtr`. The response has the fields that handlers around the
/// proxy set and no others, and one the hook leaves unsent goes out as it
/// stands. An error answers with a 500.
pub const Failed = struct {
    failedFn: *const fn (f: *const Failed, io: Io, request: *const Request, response: *Response, failure: Failure) anyerror!void,
};

/// Why a proxy was not made.
pub const InitError = error{
    /// Not an `http` or `https` URL.
    InvalidUpstream,
    /// A client with a cookie jar, which would add its cookies to
    /// requests that came without.
    ClientKeepsCookies,
    /// A client with credentials, which would answer the upstream's 401s
    /// for whoever asked.
    ClientAnswersChallenges,
    /// A client with a `User-Agent` of its own, sent for requests that
    /// came without one.
    ClientNamesItself,
    /// A client with fields or credentials of its own, sent for requests
    /// that came without them.
    ClientAddsFields,
};

/// A proxy to `options.upstream` through `client`, which must outlive it
/// and add nothing of its own to a request.
pub fn init(gpa: Allocator, client: *Client, options: Options) InitError!ReverseProxy {
    const o = &client.shared.options;
    if (o.cookies != null) return error.ClientKeepsCookies;
    if (o.credentials != null) return error.ClientAnswersChallenges;
    if (o.user_agent != null) return error.ClientNamesItself;
    if (o.headers.len != 0 or o.auth != null) return error.ClientAddsFields;
    const upstream = wire.url.parse(options.upstream) catch return error.InvalidUpstream;
    return .{ .gpa = gpa, .client = client, .options = options, .upstream = upstream };
}

/// Why a request could not be answered. Every failure upstream is a
/// status sent instead; these are the downstream's, after its head went,
/// or why one that came early was not confirmed (`Options.early`): a
/// handler that passes `TooEarly` on has the client told so, with a 425.
pub const Error = error{
    /// Writing to the client failed.
    WriteFailed,
    /// The task answering was canceled, or the connection's.
    Canceled,
    /// The upstream's body failed after the head went out: the connection
    /// is ended, so the client sees it cut.
    UpstreamFailed,
    /// The upstream sent a trailer after a body whose length had gone out
    /// in the head, where no trailer can follow. It announced none.
    TrailerAfterLength,
    /// The request's body could not be read.
    BodyFailed,
    /// The rewrite hook failed with an error of its own: answered with a
    /// 500. Its `Canceled` and `OutOfMemory` keep their names, as the other
    /// hooks' do.
    RewriteFailed,
    /// The `Answered` hook failed, or gave a status that is no answer's.
    AnsweredHookFailed,
    /// The `Failed` hook failed.
    FailedHookFailed,
    /// No task could be had beside this one to carry a switched
    /// exchange's two directions: answered with a 500.
    ConcurrencyUnavailable,
    OutOfMemory,
} || Request.ConfirmError;

fn handle(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const p: *const ReverseProxy = @alignCast(@fieldParentPtr("handler", h));
    return p.forward(io, request, response);
}

fn takesEarly(h: *Handler, request: *const Request) bool {
    const p: *const ReverseProxy = @alignCast(@fieldParentPtr("handler", h));
    return p.mayPass(request);
}

/// Whether `request` may go on as it stands to its client's handshake.
fn mayPass(p: *const ReverseProxy, request: *const Request) bool {
    return switch (request.early) {
        .no => true,
        .passed_on => p.options.early,
        // Of a client that is not proven its address says nothing yet.
        .ahead => p.options.early and !p.options.trusted.contains(request.remote),
    };
}

/// Send `request` upstream and answer it with what came back. One that came early
/// waits here first where `Options.early` does not have it go on so, whoever called
/// this for it.
pub fn forward(p: *const ReverseProxy, io: Io, request: *Request, response: *Response) Error!void {
    // An upstream that does not know the field may be given no early request (RFC 8470
    // §6.1).
    if (!p.mayPass(request)) request.confirm(io) catch |err| if (err != error.TooEarly or !p.mayPass(request)) return err;
    const asked: ?Switch = .of(request);
    if (request.method.eql(.connect) and asked == null) return answer(io, response, .not_implemented);
    // A transfer coding is this hop's alone, and its bytes would go on with
    // nothing to say what they are.
    if (transferCoded(&request.headers)) return answer(io, response, .not_implemented);
    var scratch: Scratch = undefined;
    try scratch.init(io, &p.client.shared.context.buffers, .small, p.gpa);
    defer scratch.deinit(io);
    var x: Exchange = .{ .proxy = p, .request = request, .response = response, .arena = scratch.allocator(), .asked = asked, .before = response.mark() };
    // The names it adds are the exchange's.
    defer response.never_index = x.before.never_index;
    return x.run(io);
}

/// A switch of protocols a request asks for.
const Switch = struct {
    protocol: []const u8,
    /// The request's own form, and so its answer's: an extended `CONNECT` on
    /// a stream (RFC 8441, RFC 9220), or an `Upgrade` of its connection.
    form: Form,
    /// A WebSocket's key, of a request by `Upgrade` that is a handshake.
    key: ?[]const u8,

    const Form = enum { connect, upgrade };

    /// The protocol an HTTP/1.1 request asks its connection to switch to,
    /// but `h2c`, which is the hop's own, or one of a later version its stream.
    fn of(request: *const Request) ?Switch {
        const h = &request.headers;
        if (request.protocol) |protocol| return .{ .protocol = protocol, .form = .connect, .key = null };
        if (request.version != .http1_1 or !h.hasToken("connection", "upgrade")) return null;
        const protocol = std.mem.trim(u8, h.get("upgrade") orelse return null, " \t");
        if (protocol.len == 0 or std.ascii.eqlIgnoreCase(protocol, "h2c")) return null;
        const key = h.get("sec-websocket-key") orelse "";
        const handshake = std.ascii.eqlIgnoreCase(protocol, "websocket") and request.method.eql(.get) and wire.ws.validKey(key);
        return .{ .protocol = protocol, .form = .upgrade, .key = if (handshake) key else null };
    }

    /// Whether it may go on in the form `to`: in its own always, and a
    /// WebSocket, whose handshake both have, in either.
    fn goesAs(s: Switch, to: Form) bool {
        return s.form == to or s.key != null or (s.form == .connect and std.ascii.eqlIgnoreCase(s.protocol, "websocket"));
    }
};

/// One request on its way through.
const Exchange = struct {
    proxy: *const ReverseProxy,
    request: *Request,
    response: *Response,
    arena: Allocator,
    asked: ?Switch,
    /// The form the switch went upstream in, and the key an `Upgrade` went
    /// with that the client did not send.
    went: Switch.Form = .upgrade,
    key: [24]u8 = undefined,
    interim: ClientRequest.Interim = .{ .headFn = passInterim },
    trailers: ClientRequest.Trailers.After = .{ .fieldsFn = passTrailers },
    /// The request's fields that are to be in no table upstream either.
    never_index: []const []const u8 = &.{},
    /// The request's trailer had no room: the exchange fails.
    trailers_lost: bool = false,
    /// The request's body, where another task writes it while this one has the answer.
    upload: ?*Upload = null,
    /// The response before anything of the upstream's: with the fields of the
    /// handlers around this one.
    before: Response.Mark,

    fn run(x: *Exchange, io: Io) Error!void {
        const p = x.proxy;
        const request = x.request;
        var out: Outbound = .{ .url = try p.join(x.arena, request), .headers = .empty, .arena = x.arena };
        try x.outboundFields(&out.headers);
        if (request.carrier == .stream) x.never_index = try neverIndexed(x.arena, &.{}, request.carrier.stream.fields);
        if (p.options.rewrite) |r| r.rewrite(io, request, &out) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RewriteFailed,
        };
        // The client's own codings would be decoded for a requester that
        // asked for none: it is sent what it can read.
        for (out.headers.items) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "accept-encoding")) break;
        } else try out.headers.append(x.arena, .{ .name = "Accept-Encoding", .value = "identity" });
        // Whatever a rewrite left: the upstream has to know (RFC 8470 §5.1).
        if (request.early != .no) for (out.headers.items) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "early-data")) break;
        } else try out.headers.append(x.arena, .{ .name = "Early-Data", .value = "1" });
        // A body that is not all here goes on while its answer comes; it goes first where one task has the client's
        // connection.
        const both_ways = x.asked == null and !request.bodyArrived() and
            if (request.bothWays(io)) true else |err| switch (err) {
                error.ConcurrencyUnavailable => false,
            };
        if (both_ways) return x.passBoth(io, &out);
        var upstream = x.send(io, &out) catch |err| return x.failedUpstream(io, err);
        defer upstream.deinit(io);
        if (x.trailers_lost) return error.OutOfMemory;
        return x.passBack(io, &upstream);
    }

    /// Send the request on, and its answer back as soon as there is one: the body goes
    /// meanwhile, a task of its own passing it on.
    fn passBoth(x: *Exchange, io: Io, out: *Outbound) Error!void {
        const request = x.request;
        // A trailer has no place after a declared length.
        const trailed = request.length() == null or request.headers.get("trailer") != null;
        var asking = x.outgoing(io, out.url, out.headers.items, .{ .streamed = .{ .length = if (trailed) null else request.length(), .both_ways = true } });
        if (trailed) asking.trailers = .{ .after = &x.trailers };
        var upload: Upload = .{
            .x = x,
            .sending = x.proxy.client.begin(io, asking) catch |err| return x.failedUpstream(io, err),
            .arena = .init(x.proxy.gpa),
        };
        defer upload.arena.deinit();
        defer upload.sending.deinit(io);
        x.upload = &upload;
        defer upload.stop(io);
        // One the upstream refused before its body has no use for it.
        if (!upload.sending.answered()) upload.start(io);
        var upstream = upload.sending.receive(io) catch |err| switch (err) {
            error.ExchangeOver => aegis.assert.never("the answer is received once"),
            else => |e| return x.failedUpstream(io, e),
        };
        defer upstream.deinit(io);
        // The body is done with before the answer is let go of.
        defer upload.stop(io);
        // What the client still sends is not read (RFC 9112 §9.6).
        if (request.carrier == .socket and upload.sending.isLeft()) x.response.closeAfter();
        return x.passBack(io, &upstream);
    }

    /// The upstream's answer, back to the client.
    fn passBack(x: *Exchange, io: Io, upstream: *ClientResponse) Error!void {
        x.response.never_index = try neverIndexed(x.arena, x.response.never_index, upstream.headers.fields);
        const code = @backingInt(upstream.status);
        if (x.asked) |asked| {
            if (if (x.went == .connect) code / 100 == 2 else code == 101) return x.switchWith(io, asked, upstream);
            // A 2xx to a `CONNECT` would open the stream for good.
            if (asked.form == .connect and code / 100 == 2) return x.fail(io, error.InvalidAnswer);
        }
        // Switched to a protocol nobody asked for.
        if (code == 101) return x.fail(io, error.InvalidAnswer);
        return x.answerWith(io, upstream);
    }

    /// Send the request on, a switch first as an extended `CONNECT` where it
    /// may be one, then as an `Upgrade`: an upstream that takes none has been
    /// sent nothing.
    fn send(x: *Exchange, io: Io, out: *Outbound) Client.SendError!ClientResponse {
        const asked = x.asked orelse return x.sendAs(io, out, null);
        const either = asked.goesAs(.upgrade);
        if (asked.goesAs(.connect) and (!either or x.proxy.client.shared.options.hasStreams())) {
            return x.sendAs(io, out, .connect) catch |err| {
                if (err == error.ExtendedConnectUnsupported and either) return x.sendAs(io, out, .upgrade);
                return err;
            };
        }
        return x.sendAs(io, out, .upgrade);
    }

    fn sendAs(x: *Exchange, io: Io, out: *Outbound, form: ?Switch.Form) Client.SendError!ClientResponse {
        const request = x.request;
        const length = request.length();
        const body: ClientRequest.Body = if (form == .connect or request.method.eql(.connect) or length == 0 or (length == null and request.bodyComplete()))
            .none
        else
            .{ .reader = .{ .reader = request.rawReader(io), .length = length } };
        if (form) |to| x.went = to;
        // A trailer can follow a body of no declared length, and one that
        // was announced.
        const trailed = body != .none and (length == null or request.headers.get("trailer") != null);
        var asking = x.outgoing(io, out.url, if (form == null) out.headers.items else try x.switchFields(io, out.headers.items), body);
        if (form != null) asking.method = switch (x.went) {
            .connect => .connect,
            .upgrade => if (x.asked.?.form == .connect) .get else request.method,
        };
        if (form == .connect) asking.protocol = x.asked.?.protocol;
        if (trailed) asking.trailers = .{ .after = &x.trailers };
        return x.proxy.client.send(io, asking);
    }

    /// The request as it goes upstream, but for a switch and a trailer.
    fn outgoing(x: *Exchange, io: Io, url: []const u8, headers: []const std.http.Header, body: ClientRequest.Body) ClientRequest {
        return .{
            .method = x.request.method,
            .url = url,
            .headers = headers,
            .never_index = x.never_index,
            .body = body,
            .interim = &x.interim,
            .timeout = x.timeout(io),
            .redirects = .none,
            // A kept connection the upstream just closed is the proxy's to replace.
            .retries = .{ .max_attempts = 1 },
            .expect_continue = x.request.headers.hasToken("expect", "100-continue") and body != .none,
        };
    }

    /// The nearer of the proxy's time and the request's own.
    fn timeout(x: *const Exchange, io: Io) Io.Timeout {
        const own = span.ending(io, x.request.deadline()) orelse return x.proxy.options.timeout;
        const given = span.ending(io, x.proxy.options.timeout) orelse return x.request.deadline();
        return .{ .deadline = .{ .raw = if (span.before(own, given)) own else given, .clock = .awake } };
    }

    /// `sent`, with the fields that ask for the switch in the form it goes in.
    fn switchFields(x: *Exchange, io: Io, sent: []const std.http.Header) error{OutOfMemory}![]const std.http.Header {
        if (x.went == .connect) return sent;
        const asked = x.asked.?;
        var all: std.ArrayList(std.http.Header) = try .initCapacity(x.arena, sent.len + 3);
        all.appendSliceAssumeCapacity(sent);
        all.appendAssumeCapacity(.{ .name = "Connection", .value = "Upgrade" });
        all.appendAssumeCapacity(.{ .name = "Upgrade", .value = asked.protocol });
        if (asked.form == .connect) {
            var random: [16]u8 = undefined;
            io.random(&random);
            x.key = wire.ws.keyOf(random);
            all.appendAssumeCapacity(.{ .name = "Sec-WebSocket-Key", .value = &x.key });
        } else if (asked.key) |key| all.appendAssumeCapacity(.{ .name = "Sec-WebSocket-Key", .value = key });
        return all.items;
    }

    /// A 1xx answer of the upstream's, to the client.
    fn passInterim(i: *ClientRequest.Interim, io: Io, status: std.http.Status, headers: *const fields.Headers) void {
        const x: *Exchange = @alignCast(@fieldParentPtr("interim", i));
        // Room of the call's own: an upstream may send any number of these.
        var passed: [64]std.http.Header = undefined;
        var n: usize = 0;
        var secret: [passed.len][]const u8 = undefined;
        var secrets: usize = 0;
        for (headers.fields) |f| if (!staysUpstream(headers, f.name)) {
            // A hint with more fields is not passed on: any may be left out.
            if (n == passed.len) return;
            passed[n] = .{ .name = f.name, .value = f.value };
            n += 1;
            if (!f.never_index) continue;
            secret[secrets] = f.name;
            secrets += 1;
        };
        const names = x.response.never_index;
        defer x.response.never_index = names;
        x.response.never_index = secret[0..secrets];
        x.response.interim(io, status, passed[0..n]) catch |err| switch (err) {
            // Met again where the exchange waits next.
            error.Canceled => io.recancel(),
            // A client that is gone is found so when its answer is written; a
            // hint that cannot be sent on is left out.
            else => {},
        };
    }

    /// The trailer that came after the request's body, but what may not
    /// follow one.
    fn passTrailers(a: *ClientRequest.Trailers.After, _: Io) []const std.http.Header {
        const x: *Exchange = @alignCast(@fieldParentPtr("trailers", a));
        const came = x.request.trailers() orelse return &.{};
        // The task that has the answer makes its own meanwhile.
        const arena = if (x.upload) |upload| upload.arena.allocator() else x.arena;
        var passed: std.ArrayList(std.http.Header) = .empty;
        for (came.fields) |f| if (fields.mayTrail(f.name) and !hopByHop(&came, f.name) and !saysWhoAsked(f.name)) {
            passed.append(arena, .{ .name = f.name, .value = f.value }) catch {
                x.trailers_lost = true;
                return &.{};
            };
        };
        a.never_index = neverIndexed(arena, &.{}, came.fields) catch {
            x.trailers_lost = true;
            return &.{};
        };
        return passed.items;
    }

    /// The request's fields but its connection's, `Host` and its length,
    /// which the client writes, and those of a switch; then who asked.
    fn outboundFields(x: *Exchange, out: *std.ArrayList(std.http.Header)) error{OutOfMemory}!void {
        const h = &x.request.headers;
        const trusted = x.request.early != .ahead and x.proxy.options.trusted.contains(x.request.remote);
        // Who asked, and the coding and the word of an early one `run` may add.
        try out.ensureTotalCapacity(x.arena, h.count() + 6);
        for (h.fields) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "te")) {
                // `trailers` is the one element that reaches past a hop: it
                // says the client reads a trailer.
                if (fields.ListIterator.contains(f.value, "trailers")) out.appendAssumeCapacity(.{ .name = "TE", .value = "trailers" });
                continue;
            }
            if (hopByHop(h, f.name)) continue;
            if (std.ascii.eqlIgnoreCase(f.name, "host") or std.ascii.eqlIgnoreCase(f.name, "content-length") or
                std.ascii.eqlIgnoreCase(f.name, "expect")) continue;
            // Whatever it says and however often, it is one `1` (RFC 8470 §5.1), which
            // `run` writes.
            if (std.ascii.eqlIgnoreCase(f.name, "early-data")) continue;
            if (!trusted and saysWhoAsked(f.name)) continue;
            if (x.asked) |asked| if ((asked.key != null or asked.form == .connect) and std.ascii.eqlIgnoreCase(f.name, "sec-websocket-key")) continue;
            out.appendAssumeCapacity(.{ .name = f.name, .value = f.value });
        }
        const how = x.proxy.options.forwarded;
        if (how == .both or how == .standard) out.appendAssumeCapacity(.{ .name = "Forwarded", .value = try forwardedElement(x.arena, x.request) });
        if (how == .both or how == .x_forwarded) {
            if (x.request.remote) |remote| out.appendAssumeCapacity(.{ .name = "X-Forwarded-For", .value = try addressAlone(x.arena, remote) });
            // The first proxy's word, where one before this is believed.
            if (!trusted or h.get("x-forwarded-host") == null) out.appendAssumeCapacity(.{ .name = "X-Forwarded-Host", .value = x.request.host });
            if (!trusted or h.get("x-forwarded-proto") == null) out.appendAssumeCapacity(.{ .name = "X-Forwarded-Proto", .value = if (x.request.secure) "https" else "http" });
        }
    }

    /// The upstream switched: the client's connection or stream the same way,
    /// then each side's bytes to the other until either ends.
    fn switchWith(x: *Exchange, io: Io, asked: Switch, upstream: *ClientResponse) Error!void {
        const response = x.response;
        const h = &upstream.headers;
        if (x.went == .upgrade) {
            if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, h.get("upgrade") orelse "", " \t"), asked.protocol)) return x.fail(io, error.InvalidAnswer);
            // The key was the proxy's, and so is its proof to check.
            if (asked.form == .connect and !std.mem.eql(u8, std.mem.trim(u8, h.get("sec-websocket-accept") orelse "", " \t"), &wire.ws.acceptKey(&x.key))) return x.fail(io, error.InvalidAnswer);
        }
        response.status = if (asked.form == .upgrade) .switching_protocols else .ok;
        const proves = x.went == .connect or asked.form == .connect;
        for (h.fields) |f| {
            if (hopByHop(h, f.name) or std.ascii.eqlIgnoreCase(f.name, "content-length")) continue;
            if (proves and std.ascii.eqlIgnoreCase(f.name, "sec-websocket-accept")) continue;
            response.header(f.name, f.value) catch |err| return x.fieldFailed(io, err);
        }
        if (asked.form == .upgrade) {
            response.header("Connection", "Upgrade") catch |err| return sendFailed(err);
            response.header("Upgrade", asked.protocol) catch |err| return sendFailed(err);
            if (x.went == .connect) response.header("Sec-WebSocket-Accept", &wire.ws.acceptKey(asked.key.?)) catch |err| return sendFailed(err);
        }
        var upgraded = upstream.upgrade(io) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotUpgraded => return x.fail(io, error.InvalidAnswer),
        };
        defer upgraded.close(io);
        // The protocol keeps its own time now, as a WebSocket's keepalive does.
        upgraded.unbind();
        // Both ends are taken here, on the task that has the connection to
        // itself: taking one sets the connection's `Io`, which the two tasks
        // must not both do.
        var pipe: Pipe = .{ .upgraded = &upgraded, .from_upstream = upgraded.reader(io), .to_upstream = upgraded.writer(io) };
        var ended: [2]Pipe.Ended = undefined;
        var select: Io.Select(Pipe.Ended) = .init(io, &ended);
        defer select.cancelDiscard();
        // Both directions have their tasks before the head goes: past it there
        // is no status left to say that one could not be had.
        select.concurrent(.up, Pipe.toUpstream, .{ io, &pipe }) catch return error.ConcurrencyUnavailable;
        select.concurrent(.down, Pipe.toDownstream, .{ io, &pipe }) catch return error.ConcurrencyUnavailable;
        pipe.take(io, response.hijack(io) catch |err| return sendFailed(err));
        // Either end ending ends both; a direction canceled is the exchange's
        // cancel, both connections closed on the way out.
        switch (select.await() catch return error.Canceled) {
            inline else => |outcome| outcome catch return error.Canceled,
        }
    }

    /// Answer with the upstream's response: its status, its fields but those
    /// of its connection, as the hook leaves them, its body as it came, and
    /// its trailer.
    fn answerWith(x: *Exchange, io: Io, upstream: *ClientResponse) Error!void {
        const response = x.response;
        const h = &upstream.headers;
        const announced = h.get("trailer") != null;
        const length = declaredLength(h) catch return x.fail(io, error.InvalidAnswer);
        response.status = upstream.status;
        if (x.proxy.options.answered) |hook| {
            try x.answeredBy(io, hook, h);
            if (response.status != upstream.status and bodiless(response.status)) return response.end(io) catch |err| return sendFailed(err);
        } else for (h.fields) |f| {
            if (staysUpstream(h, f.name)) continue;
            response.header(f.name, f.value) catch |err| return x.fieldFailed(io, err);
        }
        // The length a 304 names is no body's, for a hook that made it another.
        const named = response.status != upstream.status and bodiless(upstream.status);
        if (length) |n| if (!announced and !named) response.setLength(n) catch |err| return sendFailed(err);
        const from = upstream.reader(io);
        const to = response.writer(io) catch |err| return sendFailed(err);
        var flushed = false;
        var owed = false;
        // A client that has more to send may wait for the head first.
        if (x.upload != null and !upstream.ready(io)) {
            response.flush(io) catch |err| return sendFailed(err);
            flushed = true;
        }
        while (true) {
            // A step moves at most what the response's buffer holds.
            const n = from.stream(to, .limited(to.buffer.len)) catch |err| switch (err) {
                error.EndOfStream => break,
                error.WriteFailed => return response.failure(),
                error.ReadFailed => {
                    const failed = upstream.failure();
                    if (failed == error.Canceled) return error.Canceled;
                    if (response.headSent()) return x.uploadFailed(io) orelse error.UpstreamFailed;
                    return x.fail(io, failed);
                },
            };
            // Of a declared length too, where the client may wait for this to go on.
            if (length != null and x.upload == null) continue;
            // A body of no declared length streams: what came goes on before the
            // wait for more, as an event stream needs it to. The first piece goes
            // at once. A server that compresses codes each piece so that it can
            // be read when it comes.
            owed = owed or n != 0;
            if (!owed or ((flushed or length != null) and upstream.ready(io))) continue;
            response.flush(io) catch |err| return sendFailed(err);
            flushed = true;
            owed = false;
        }
        if (upstream.trailers()) |t| {
            if (length != null and !announced) return error.TrailerAfterLength;
            response.never_index = try neverIndexed(x.arena, response.never_index, t.fields);
            // What may not follow a body is left out, and what is a hop's.
            for (t.fields) |f| if (fields.mayTrail(f.name) and !hopByHop(&t, f.name)) {
                response.trailer(f.name, f.value) catch |err| return sendFailed(err);
            };
        }
        // A HEAD's answer with no length declared goes as a streamed body's head
        // does: ended with nothing written, it would say the length is zero.
        if (response.head_only and (length == null or announced)) response.flush(io) catch |err| return sendFailed(err);
        response.end(io) catch |err| return sendFailed(err);
    }

    /// The upstream's status and fields as `hook` changes them, set.
    fn answeredBy(x: *Exchange, io: Io, hook: *const Answered, h: *const fields.Headers) Error!void {
        var a: Answer = .{ .status = x.response.status, .headers = try .initCapacity(x.arena, h.count()), .arena = x.arena };
        for (h.fields) |f| if (!staysUpstream(h, f.name)) a.headers.appendAssumeCapacity(.{ .name = f.name, .value = f.value });
        hook.answeredFn(hook, io, x.request, &a) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.AnsweredHookFailed,
        };
        if (@backingInt(a.status) < 200) return error.AnsweredHookFailed;
        x.response.status = a.status;
        for (a.headers.items) |f| x.response.header(f.name, f.value) catch |err| return x.fieldFailed(io, err);
    }

    /// A field the server cannot send is a broken answer.
    fn fieldFailed(x: *Exchange, io: Io, err: Response.Error) Error!void {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        return x.fail(io, error.InvalidAnswer);
    }

    /// The answer a failure to send stands for, or the failure itself when it
    /// is the downstream's.
    fn failedUpstream(x: *Exchange, io: Io, err: Client.SendError) Error!void {
        return switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            // The request's own body failed: the client's fault, or its
            // connection's.
            error.BodyReadFailed, error.BodyIncomplete => if (x.request.bodyFault()) |status|
                answer(io, x.response, status)
            else switch (x.request.failure()) {
                error.Canceled => error.Canceled,
                else => error.BodyFailed,
            },
            else => |e| x.fail(io, e),
        };
    }

    /// The body is passed on no further: why, where it was the body that failed the
    /// exchange. The request is this task's alone after it.
    fn uploadFailed(x: *Exchange, io: Io) ?Error {
        const upload = x.upload orelse return null;
        upload.stop(io);
        return switch (upload.outcome) {
            .passed, .canceled => null,
            .unread => if (x.request.failure() == error.Canceled) error.Canceled else error.BodyFailed,
            .gone => error.WriteFailed,
            .out_of_memory => error.OutOfMemory,
        };
    }

    /// Answer for an upstream that did not, what was set from it forgotten.
    fn fail(x: *Exchange, io: Io, err: Failure.Cause) Error!void {
        if (x.uploadFailed(io)) |failed| {
            const status = if (failed == error.BodyFailed) x.request.bodyFault() else null;
            x.response.resetTo(io, x.before);
            return answer(io, x.response, status orelse return failed);
        }
        const status: std.http.Status = if (err == error.TimedOut) .gateway_timeout else .bad_gateway;
        // The time that ran out was for the upstream: the answer has its own.
        if (x.request.overdue(io)) x.request.limit(io, null);
        x.response.resetTo(io, x.before);
        const hook = x.proxy.options.failed orelse return answer(io, x.response, status);
        x.response.status = status;
        hook.failedFn(hook, io, x.request, x.response, .{ .status = status, .err = err }) catch |failed| return switch (failed) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.FailedHookFailed,
        };
    }
};

/// A request's body on its way upstream while its answer comes back: read from the
/// client and written in a task of its own, which `stop` ends.
const Upload = struct {
    x: *Exchange,
    sending: Outgoing,
    from: *Io.Reader = undefined,
    task: ?Io.Future(void) = null,
    /// Where the body's trailer is made.
    arena: std.heap.ArenaAllocator,
    heed: Outgoing.Heed = .{ .endedFn = clientEnded },
    /// The client went while a write upstream waited.
    is_gone: bool = false,
    /// How the task ended. Read once it has.
    outcome: Outcome = .passed,

    const Outcome = enum {
        /// The body went, or nobody wanted the rest; or the upstream failed, which its
        /// answer's reader finds too.
        passed,
        canceled,
        /// The client's body could not be read.
        unread,
        /// The client went.
        gone,
        out_of_memory,
    };

    /// Pass the body on from here on. With no task to spare it goes first, and the
    /// answer is read after it.
    fn start(u: *Upload, io: Io) void {
        // This asks the client for its body, before another task writes to it.
        u.from = u.x.request.rawReader(io);
        u.sending.heedEnd(&u.heed);
        u.task = io.concurrent(pass, .{ u, io }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => {
                u.outcome = u.send(io);
                if (u.outcome == .canceled) io.recancel();
                return;
            },
        };
    }

    /// End the task, whose body has no more use. What it writes is let through or
    /// left first, so that no connection others share is cut short with it.
    fn stop(u: *Upload, io: Io) void {
        if (u.task) |*task| {
            u.sending.leave(io);
            task.cancel(io);
        }
        u.task = null;
    }

    fn pass(u: *Upload, io: Io) void {
        u.outcome = u.send(io);
        // An HTTP/1.1 client that ended its side may still read.
        if (u.outcome != .passed or u.sending.isLeft() or u.x.request.carrier == .socket) return;
        const is_gone = u.x.request.gone(io, .none) catch |err| switch (err) {
            // Its reader's fault, or the end of the exchange.
            error.BodyUnread, error.Canceled => false,
        };
        if (!is_gone) return;
        u.outcome = .gone;
        u.sending.giveUp(io);
    }

    fn send(u: *Upload, io: Io) Outcome {
        const request = u.x.request;
        const to = u.sending.writer();
        while (!u.sending.answered()) {
            // What came goes on before the wait for more, the head before any of it.
            if (!request.bodyReady()) u.sending.flush(io) catch |err| return u.failed(io, err);
            _ = u.from.stream(to, .limited(to.buffer.len)) catch |err| switch (err) {
                error.EndOfStream => {
                    u.sending.end(io) catch |failure| return u.failed(io, failure);
                    return if (u.x.trailers_lost) u.failed(io, error.OutOfMemory) else .passed;
                },
                error.WriteFailed => return u.failed(io, u.sending.failure(io)),
                error.ReadFailed => {
                    if (request.failure() == error.Canceled) return .canceled;
                    u.sending.giveUp(io);
                    return .unread;
                },
            };
        }
        if (!u.is_gone) return .passed;
        u.sending.giveUp(io);
        return .gone;
    }

    /// The upstream took no more, for `err`: it is not to take what went for the whole.
    fn failed(u: *Upload, io: Io, err: Outgoing.FinishError) Outcome {
        u.sending.giveUp(io);
        return switch (err) {
            error.Canceled => .canceled,
            error.OutOfMemory => .out_of_memory,
            else => .passed,
        };
    }

    /// Whether the client is gone, asked while the upstream takes nothing. Over
    /// HTTP/1.1 an end that waits behind more of the body than there is room for is not
    /// seen; a reset is.
    fn clientEnded(h: *Outgoing.Heed, io: Io) bool {
        const u: *Upload = @alignCast(@fieldParentPtr("heed", h)); // safe: this function is an Upload's `heed`'s alone
        const is_gone = switch (u.x.request.carrier) {
            .socket => |socket| socket.awaitGone(io, span.within(.zero)),
            .stream => |st| st.awaitGone(io, span.within(.zero)),
        };
        u.is_gone = is_gone catch |err| switch (err) {
            // Met again where the write waits next.
            error.Canceled => canceled: {
                io.recancel();
                break :canceled false;
            },
        };
        return u.is_gone;
    }
};

/// The two connections of a switched exchange, and a task each way.
const Pipe = struct {
    /// The upstream's connection, whose record says why a read or write on it failed.
    upgraded: *ClientUpgraded,
    /// The upstream's two ends.
    from_upstream: *Io.Reader,
    to_upstream: *Io.Writer,
    /// The client's connection once it is taken over, and the two tasks'
    /// wait for it.
    hijacked: aegis.BlockingGuarded(?Response.Hijacked) = .init(null),
    taken: aegis.Condition = .initLimit(2),

    /// How each direction ended: its stream's end or a failure, or its cancel.
    const Ended = union(enum) { up: Io.Cancelable!void, down: Io.Cancelable!void };

    /// Hand the tasks the client's connection.
    fn take(pipe: *Pipe, io: Io, hijacked: Response.Hijacked) void {
        {
            var held = pipe.hijacked.acquireUncancelable(io);
            defer held.deinit(io);
            held.value().* = hijacked;
        }
        pipe.taken.broadcast(io);
    }

    /// The client's connection, once it is taken over.
    fn awaitTaken(pipe: *Pipe, io: Io) Io.Cancelable!Response.Hijacked {
        var held = try pipe.hijacked.acquire(io);
        defer held.deinit(io);
        while (held.value().* == null) held.wait(&pipe.taken, io, .none) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            // No deadline, and two waiters at most.
            error.Timeout, error.WaiterLimit => unreachable,
        };
        return held.value().*.?;
    }

    /// The client's bytes to the upstream, until either end ends or fails.
    fn toUpstream(io: Io, pipe: *Pipe) Io.Cancelable!void {
        const hijacked = try pipe.awaitTaken(io);
        while (true) {
            try io.checkCancel();
            pump(hijacked.reader, pipe.to_upstream) catch return ended(hijacked, pipe.upgraded);
            pipe.to_upstream.flush() catch return ended(hijacked, pipe.upgraded);
        }
    }

    /// The upstream's bytes to the client, until either end ends or fails.
    fn toDownstream(io: Io, pipe: *Pipe) Io.Cancelable!void {
        const hijacked = try pipe.awaitTaken(io);
        while (true) {
            try io.checkCancel();
            pump(pipe.from_upstream, hijacked.writer) catch return ended(pipe.upgraded, hijacked);
            hijacked.flush() catch return ended(pipe.upgraded, hijacked);
        }
    }

    /// Why the direction that reads `from` and writes `to` stopped: what a
    /// cancel failed is the task's cancel; anything else (a stream's end, a
    /// broken connection) ends the pipe.
    fn ended(from: anytype, to: anytype) Io.Cancelable!void {
        if (from.readCanceled() or to.writeCanceled()) return error.Canceled;
    }

    /// One read's worth from `from` into `to`; the end of either is a
    /// failure here, as it ends the pipe.
    fn pump(from: *Io.Reader, to: *Io.Writer) error{Ended}!void {
        _ = from.stream(to, .limited(to.buffer.len)) catch return error.Ended;
    }
};

/// `names`, and those of `received` that came never to be put in a table, which
/// holds for whoever they are passed on to as well (RFC 7541 §7.1.3, RFC 9204
/// §7.1.3).
fn neverIndexed(arena: Allocator, names: []const []const u8, received: []const fields.Field) error{OutOfMemory}![]const []const u8 {
    var count: usize = 0;
    for (received) |f| count += @intFromBool(f.never_index);
    if (count == 0) return names;
    var all: std.ArrayList([]const u8) = try .initCapacity(arena, names.len + count);
    all.appendSliceAssumeCapacity(names);
    for (received) |f| if (f.never_index) all.appendAssumeCapacity(f.name);
    return all.items;
}

/// Send `status` alone, as the whole answer.
fn answer(io: Io, response: *Response, status: std.http.Status) Error!void {
    response.status = status;
    response.send(io, "") catch |err| return sendFailed(err);
}

fn sendFailed(err: Response.HijackError) Error {
    return switch (err) {
        error.Canceled => error.Canceled,
        error.OutOfMemory => error.OutOfMemory,
        else => error.WriteFailed,
    };
}

/// The upstream's URL with the request's path joined after its own, and
/// the request's query after its own.
fn join(p: *const ReverseProxy, arena: Allocator, request: *const Request) error{OutOfMemory}![]const u8 {
    const u = p.upstream;
    var w: Io.Writer.Allocating = .init(arena);
    const query_at = std.mem.findScalar(u8, u.target, '?') orelse u.target.len;
    const base_path = std.mem.trimEnd(u8, u.target[0..query_at], "/");
    const base_query: ?[]const u8 = if (query_at < u.target.len) u.target[query_at + 1 ..] else null;
    // An allocating writer fails only for want of memory.
    writeJoined(&w.writer, u, base_path, base_query, request) catch return error.OutOfMemory;
    return w.written();
}

fn writeJoined(w: *Io.Writer, u: Url, base_path: []const u8, base_query: ?[]const u8, request: *const Request) Io.Writer.Error!void {
    try w.writeAll(if (u.secure) "https://" else "http://");
    try u.writeAuthority(w, false);
    try w.writeAll(base_path);
    if (request.path.len == 0 or request.path[0] != '/') try w.writeByte('/');
    try w.writeAll(request.path);
    if (base_query != null or request.query != null) try w.writeByte('?');
    if (base_query) |q| try w.writeAll(q);
    if (base_query != null and request.query != null) try w.writeByte('&');
    if (request.query) |q| try w.writeAll(q);
}

/// `for`, `host` and `proto` of RFC 7239 for this hop.
fn forwardedElement(arena: Allocator, request: *const Request) error{OutOfMemory}![]const u8 {
    var w: Io.Writer.Allocating = .init(arena);
    // An allocating writer fails only for want of memory.
    writeForwarded(&w.writer, request) catch return error.OutOfMemory;
    return w.written();
}

fn writeForwarded(w: *Io.Writer, request: *const Request) Io.Writer.Error!void {
    try w.writeAll("for=");
    if (request.remote) |remote| {
        var buf: [64]u8 = undefined;
        var node: Io.Writer = .fixed(&buf);
        // An address and its port fit 64 bytes.
        try remote.format(&node);
        try writeValue(w, node.buffered());
    } else try w.writeAll("unknown");
    try w.writeAll(";host=");
    try writeValue(w, request.host);
    try w.writeAll(if (request.secure) ";proto=https" else ";proto=http");
}

/// `remote` without its port, as `X-Forwarded-For` has it.
fn addressAlone(arena: Allocator, remote: Io.net.IpAddress) error{OutOfMemory}![]const u8 {
    var buf: [64]u8 = undefined;
    var node: Io.Writer = .fixed(&buf);
    remote.format(&node) catch aegis.assert.never("an address and its port fit 64 bytes");
    const text = node.buffered();
    const colon = std.mem.findScalarLast(u8, text, ':') orelse aegis.assert.never("an address is written with its port");
    return arena.dupe(u8, std.mem.trim(u8, text[0..colon], "[]"));
}

/// Whether a field is a proxy's word on who asked.
fn saysWhoAsked(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "forwarded") or std.ascii.startsWithIgnoreCase(name, "x-forwarded-");
}

/// Whether a field of the upstream's answer is not for the client: its
/// connection's, or the length, which the response writes itself.
fn staysUpstream(h: *const fields.Headers, name: []const u8) bool {
    return hopByHop(h, name) or std.ascii.eqlIgnoreCase(name, "content-length");
}

fn bodiless(status: std.http.Status) bool {
    return status == .no_content or status == .not_modified;
}

/// A token as it is, anything else as a quoted string.
fn writeValue(w: *Io.Writer, value: []const u8) Io.Writer.Error!void {
    if (fields.isToken(value)) return w.writeAll(value);
    try w.writeByte('"');
    for (value) |c| {
        if (c == '"' or c == '\\') try w.writeByte('\\');
        try w.writeByte(c);
    }
    try w.writeByte('"');
}

/// The fields that belong to one connection (RFC 9110 §7.6.1), and the
/// ones its `Connection` names.
fn hopByHop(h: *const fields.Headers, name: []const u8) bool {
    const always = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "proxy-authenticate", "proxy-authorization" };
    for (always) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    var named = h.values("connection");
    while (named.next()) |n| if (std.ascii.eqlIgnoreCase(name, n)) return true;
    return false;
}

/// Whether the body came under a transfer coding besides `chunked`.
fn transferCoded(h: *const fields.Headers) bool {
    var codings = h.values("transfer-encoding");
    while (codings.next()) |c| if (!std.ascii.eqlIgnoreCase(c, "chunked")) return true;
    return false;
}

/// The body's declared length, null when it declares none.
fn declaredLength(h: *const fields.Headers) error{InvalidLength}!?u64 {
    var length: ?u64 = null;
    var values = h.values("content-length");
    while (values.next()) |v| {
        const n = std.fmt.parseUnsigned(u64, v, 10) catch return error.InvalidLength;
        if (length) |l| if (l != n) return error.InvalidLength;
        length = n;
    }
    return length;
}
