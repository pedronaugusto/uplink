//! What the writers of a WebSocket connection share, held by whoever has the
//! turn to write: why the stream broke, and the lists a message is made
//! ready in.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Compressor = @import("Compressor.zig");

const Writing = @This();

/// Why a write failed.
pub const WriteError = error{
    ConnectionFailed,
    /// A close was sent: nothing more goes.
    Closed,
    /// The peer took nothing for twice `ping_interval`: the connection is
    /// over.
    TimedOut,
    /// A control frame's payload past 125 bytes.
    PayloadTooLarge,
    Canceled,
    OutOfMemory,
};

/// The most of each list a connection keeps between messages, and the most
/// a client masks at once.
pub const kept_len = 64 << 10;

/// A write of the stream failed, and a frame may have gone in part:
/// whatever went after it would be read as the rest of that frame. Why.
broken: ?WriteError = null,
deflate: ?*Compressor = null,
/// A message's compressed bytes, before they go.
compressed: std.ArrayList(u8) = .empty,
/// A client's masked copy of a payload the stream's buffer cannot hold,
/// a piece of it at a time.
scratch: std.ArrayList(u8) = .empty,
/// A fragment's pieces gathered into one payload, where they must be:
/// for a client to mask, or a piece repeated to compress.
gathered: std.ArrayList(u8) = .empty,

/// Give back what a large message grew.
pub fn settle(w: *Writing, gpa: Allocator) void {
    for ([_]*std.ArrayList(u8){ &w.compressed, &w.gathered }) |list| {
        if (list.capacity > kept_len) list.clearAndFree(gpa);
    }
}
