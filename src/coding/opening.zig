//! A decoder's reader that takes a body of no bytes at all as an empty one,
//! and ends no body before its source has.
//!
//! An answer to `HEAD`, an empty file and a `204` a proxy rewrote come
//! labelled `Content-Encoding: gzip` with nothing after their heads. No
//! coding has an empty stream, so its decoder would call that one cut short;
//! here a source that ends before its first byte ends the decoded body too,
//! and every other body is the decoder's to judge.
//!
//! A zlib or DEFLATE stream says itself where it ends, and its decoder reads
//! nothing after that, where the other codings' look for a further member or
//! frame. What frames the body ends later, with its last chunk or frame and
//! its trailers, or is cut short there. So the source is asked for its end
//! before the decoded body is given one, and bytes it has there instead are
//! no part of the coding: they are refused, as the other decoders refuse them.

const std = @import("std");
const Io = std.Io;

/// One of warp's streaming decoders, `Reader_`, whose first read looks for
/// the source's first byte, and whose end waits for the source's. It must
/// not move once started.
pub fn Opening(comptime Reader_: type) type {
    return struct {
        const Self = @This();

        /// The decoder; read through its `interface`.
        reader: Reader_,
        /// Private: the decoder's own functions.
        own: *const Io.Reader.VTable,
        /// Private: the source went on after the decoder's stream had ended.
        went_on: bool,

        /// Start reading. `reader` was made in place, a decoder being large
        /// for a stack, and has read nothing.
        pub fn start(o: *Self) void {
            o.own = o.reader.interface.vtable;
            o.went_on = false;
            o.reader.interface.vtable = &.{ .stream = stream, .discard = discard, .readVec = readVec, .rebase = rebase };
        }

        /// The functions of every read after the source's first byte.
        const opened: Io.Reader.VTable = .{ .stream = streamOpened, .discard = discardOpened, .readVec = readVecOpened, .rebase = rebaseOpened };

        fn of(r: *Io.Reader) *Self {
            const decoder: *Reader_ = @alignCast(@fieldParentPtr("interface", r)); // safe: these functions are installed only on a started decoder's interface
            return @alignCast(@fieldParentPtr("reader", decoder)); // safe: `start` installs them on the decoder an `Opening` holds
        }

        fn open(r: *Io.Reader) Io.Reader.Error!void {
            _ = try of(r).reader.input.peekGreedy(1);
            r.vtable = &opened;
        }

        /// The decoder's stream has ended: the end, if the source has too, or
        /// how reading on failed.
        fn ended(r: *Io.Reader) Io.Reader.Error {
            const o = of(r);
            _ = o.reader.input.peekGreedy(1) catch |err| return err;
            o.went_on = true;
            return error.ReadFailed;
        }

        fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            try open(r);
            return streamOpened(r, w, limit);
        }
        fn streamOpened(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
            return of(r).own.stream(r, w, limit) catch |err| if (err == error.EndOfStream) ended(r) else err;
        }

        fn discard(r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
            try open(r);
            return discardOpened(r, limit);
        }
        fn discardOpened(r: *Io.Reader, limit: Io.Limit) Io.Reader.Error!usize {
            return of(r).own.discard(r, limit) catch |err| if (err == error.EndOfStream) ended(r) else err;
        }

        fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            try open(r);
            return readVecOpened(r, data);
        }
        fn readVecOpened(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            return of(r).own.readVec(r, data) catch |err| if (err == error.EndOfStream) ended(r) else err;
        }

        fn rebase(r: *Io.Reader, capacity: usize) Io.Reader.RebaseError!void {
            try open(r);
            return rebaseOpened(r, capacity);
        }
        fn rebaseOpened(r: *Io.Reader, capacity: usize) Io.Reader.RebaseError!void {
            return of(r).own.rebase(r, capacity);
        }
    };
}
