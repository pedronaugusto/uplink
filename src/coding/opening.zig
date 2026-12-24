//! A decoder's reader that takes a body of no bytes at all as an empty one.
//!
//! An answer to `HEAD`, an empty file and a `204` a proxy rewrote come
//! labelled `Content-Encoding: gzip` with nothing after their heads. No
//! coding has an empty stream, so its decoder would call that one cut short;
//! here a source that ends before its first byte ends the decoded body too,
//! and every other body is the decoder's to judge.

const std = @import("std");
const Io = std.Io;

/// One of warp's streaming decoders, `Reader_`, whose first read looks for
/// the source's first byte. Its own functions serve every read after it, so
/// a body pays for the look once. It must not move once started.
pub fn Opening(comptime Reader_: type) type {
    return struct {
        const Self = @This();

        /// The decoder; read through its `interface`.
        reader: Reader_,
        /// Private: the decoder's own functions, put back at the first byte.
        own: *const Io.Reader.VTable,

        /// Start reading. `reader` was made in place, a decoder being large
        /// for a stack, and has read nothing.
        pub fn start(o: *Self) void {
            o.own = o.reader.interface.vtable;
            o.reader.interface.vtable = &.{ .stream = stream, .discard = discard, .readVec = readVec, .rebase = rebase };
        }

        fn open(r: *Io.Reader) Io.Reader.Error!*const Io.Reader.VTable {
            const decoder: *Reader_ = @alignCast(@fieldParentPtr("interface", r)); // safe: this vtable is installed only on a started decoder's interface
            const o: *Self = @alignCast(@fieldParentPtr("reader", decoder)); // safe: `start` installs it on the decoder an `Opening` holds
            _ = try decoder.input.peekGreedy(1);
            r.vtable = o.own;
            return o.own;
        }

        fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            return (try open(r)).stream(r, w, limit);
        }

        fn discard(r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
            return (try open(r)).discard(r, limit);
        }

        fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            return (try open(r)).readVec(r, data);
        }

        fn rebase(r: *Io.Reader, capacity: usize) Io.Reader.RebaseError!void {
            return (try open(r)).rebase(r, capacity);
        }
    };
}
