//! A file as a request's body, read from its start each time the request is
//! sent: `.body = .{ .source = &file_body.source }`.

const std = @import("std");
const aegis = @import("aegis");
const Io = std.Io;
const Source = @import("Request.zig").Source;

const FileBody = @This();

/// What the request takes: the body must not move while it is sent.
source: Source,
/// Private: the file, which the caller opened and closes.
file: aegis.own.Unowned(Io.File),
/// Private: what the file is read through, the caller's.
buffer: []u8,
/// Private: the reading under way.
reader: Io.File.Reader = undefined,

/// All of `file`, as long as it is now: one that shrinks before it is sent
/// fails with `BodyIncomplete`, and what is added to it stays unsent. It is
/// read through `buffer`, by offset, so its own position does not matter.
pub fn init(io: Io, file: Io.File, buffer: []u8) Io.File.LengthError!FileBody {
    return .{
        .source = .{ .openFn = open, .closeFn = close, .length = try file.length(io) },
        .file = .of(file),
        .buffer = buffer,
    };
}

fn open(source: *Source, io: Io) Source.OpenError!*Io.Reader {
    const f: *FileBody = @alignCast(@fieldParentPtr("source", source));
    f.reader = f.file.get().reader(io, f.buffer);
    return &f.reader.interface;
}

/// Nothing to give back: the file and the buffer are the caller's.
fn close(_: *Source, _: Io) void {}
