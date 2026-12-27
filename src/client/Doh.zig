//! DNS over HTTPS (RFC 8484): a `Dns.Transport` that posts each query to a
//! server's URL as `application/dns-message` through a client of its own,
//! and takes the answer from the response's body.
//!
//! The client it posts through must not resolve names with a `Dns` over
//! this transport: it reaches the DoH server by the system's lookup, by
//! an address in the URL, or by a `Resolver.Static` entry for its name.

const std = @import("std");
const Io = std.Io;
const dns = @import("uplink.wire").dns;
const Dns = @import("../net/Dns.zig");
const Client = @import("Client.zig");
const Response = @import("Response.zig");

const Doh = @This();

client: *Client,
/// The server's URL, `https://dns.example/dns-query` say.
url: []const u8,
/// Private: the transport's function.
exchanging: Dns.Transport = .{ .exchangeFn = exchange },

pub fn transport(d: *Doh) *Dns.Transport {
    return &d.exchanging;
}

const media_type = "application/dns-message";

fn exchange(io: Io, t: *Dns.Transport, query: []const u8, answer: []u8) Dns.ExchangeError![]u8 {
    const d: *Doh = @alignCast(@fieldParentPtr("exchanging", t));
    if (query.len < dns.header_len or query.len > dns.max_message) return error.InvalidQuery;
    // The id goes as 0, so equal queries are equal requests a cache can
    // answer (§4.1); the answer gets the query's own back.
    var sent: [dns.max_name + 64]u8 = undefined;
    if (query.len > sent.len) return error.InvalidQuery;
    @memcpy(sent[0..query.len], query);
    sent[0] = 0;
    sent[1] = 0;
    var response = d.client.send(io, .{
        .url = d.url,
        .method = .post,
        .headers = &.{ .{ .name = "Content-Type", .value = media_type }, .{ .name = "Accept", .value = media_type } },
        .body = .{ .bytes = sent[0..query.len] },
    }) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.TimedOut => error.TimedOut,
        error.OutOfMemory => error.OutOfMemory,
        // The request was not sent, or its response did not come.
        else => error.SendFailed,
    };
    defer response.deinit(io);
    if (response.status != .ok) return error.Refused;
    const content_type = response.headers.get("content-type") orelse return error.Refused;
    if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, content_type, " \t"), media_type)) return error.Refused;
    const r = response.reader(io);
    const n = r.readSliceShort(answer) catch return readFailed(&response);
    // An answer longer than any DNS message is no DNS answer.
    if (n == answer.len and (r.discardRemaining() catch return readFailed(&response)) != 0) return error.BadAnswer;
    const got = answer[0..n];
    if (!Dns.sameQuestion(sent[0..query.len], got)) return error.BadAnswer;
    got[0] = query[0];
    got[1] = query[1];
    return got;
}

/// Why the answer's body could not be read.
fn readFailed(response: *const Response) Dns.ExchangeError {
    return switch (response.failure()) {
        error.Canceled => error.Canceled,
        error.TimedOut => error.TimedOut,
        error.OutOfMemory => error.OutOfMemory,
        else => error.ReceiveFailed,
    };
}
