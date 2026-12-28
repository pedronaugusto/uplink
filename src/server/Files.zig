//! Files from a directory, as Go's `FileServer` and tower-http's
//! `ServeDir` serve them: `GET` and `HEAD`, a `Content-Type` from the
//! name, `Last-Modified` and a strong `ETag`, conditional requests and byte
//! ranges (`Content`), a directory's index file, and a directory named
//! without its `/` redirected to it.
//!
//! Nothing outside the root is reached: a path with a `..` segment, a
//! backslash or a NUL is refused before the directory is asked, and every
//! open is relative to the root. So is, on Windows, a path with a colon, a
//! device's name (`NUL`, `com1.txt`) or a segment that ends in a dot or a
//! space, which the system reads as another name. A path is matched with
//! its escapes undone.

const std = @import("std");
const aegis = @import("aegis");
const airlock = @import("airlock");
const Io = std.Io;
const wire = @import("uplink.wire");
const Content = @import("Content.zig");
const Request = @import("Request.zig");
const Response = @import("Response.zig");
const Handler = @import("Handler.zig");
const Router = @import("Router.zig");
const Pattern = @import("Pattern.zig");

const Files = @This();

/// The directory served; the caller keeps it open.
root: aegis.own.Unowned(Io.Dir),
options: Options,
/// Private: the file server as a handler.
handling: Handler = .{ .handleFn = handled },

pub const Options = struct {
    /// The file a directory is answered with; null answers a directory 404.
    index: ?[]const u8 = "index.html",
    /// The start of the request path that names the root, `/static/` for a
    /// directory mounted there; the rest names the file.
    prefix: []const u8 = "/",
    /// Sent as `Cache-Control` with every file.
    cache_control: ?[]const u8 = null,
    /// The codings a file may have been put under beforehand, this server's
    /// preference first: `app.js` is answered with `app.js.br` where that is
    /// there and the client takes `br`, its own weights deciding first. It is
    /// sent whatever its age: who changes a file codes it again. Nothing is
    /// coded for a request here (`Server.Options.compression` does that, for a
    /// file with none beside it).
    precompressed: []const Precompressed = &.{},
    /// The page answered with for a name that is not there; null answers a
    /// plain 404.
    fallback: ?Fallback = null,
};

/// The page for a name that is not there: a program that runs in the browser
/// and reads the path itself takes its index under a 200, and a site its own
/// page under `.not_found`. A name that is refused (one that leaves the root)
/// is a plain 404 all the same.
pub const Fallback = struct {
    /// The page's name, from the root.
    file: []const u8,
    status: std.http.Status = .ok,
};

/// A coding a file may be under, by the ending its name then has.
pub const Precompressed = enum {
    br,
    zstd,
    gzip,

    fn ending(p: Precompressed) []const u8 {
        return switch (p) {
            .br => ".br",
            .zstd => ".zst",
            .gzip => ".gz",
        };
    }

    fn content(p: Precompressed) wire.coding.ContentCoding {
        return switch (p) {
            .br => .br,
            .zstd => .zstd,
            .gzip => .gzip,
        };
    }
};

/// Files under `root`.
pub fn init(root: Io.Dir, options: Options) Files {
    return .{ .root = .of(root), .options = options };
}

/// The file server as the server's handler.
pub fn handler(f: *Files) *Handler {
    return &f.handling;
}

fn handled(h: *Handler, io: Io, request: *Request, response: *Response) anyerror!void {
    const f: *const Files = @alignCast(@fieldParentPtr("handling", h));
    return f.serve(io, request, response);
}

/// Answer `request` from the directory.
pub fn serve(f: *const Files, io: Io, request: *Request, response: *Response) anyerror!void {
    if (!request.method.eql(.get) and !request.method.eql(.head)) {
        try response.header("Allow", "GET, HEAD");
        return Router.plain(io, response, .method_not_allowed, "method not allowed\n");
    }
    const path = request.path;
    if (!std.mem.startsWith(u8, path, f.options.prefix)) return Router.plain(io, response, .not_found, "not found\n");
    const rest = path[f.options.prefix.len..];
    const scratch = try request.scratchBuffer(io, rest.len + 1);
    const name = Pattern.unescape(rest, scratch) orelse return Router.plain(io, response, .bad_request, "bad request\n");
    if (!safe(name)) return Router.plain(io, response, .not_found, "not found\n");
    const relative = if (name.len == 0) "." else std.mem.trimEnd(u8, name, "/");
    const stat = look(io, f.root.get(), if (relative.len == 0) "." else relative) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return f.missing(io, request, response),
    };
    if (stat.kind == .directory) {
        if (path[path.len - 1] != '/') return redirectTo(io, request, response, path);
        const index = f.options.index orelse return f.missing(io, request, response);
        var joined: [4096]u8 = undefined;
        const index_path = std.mem.print(&joined, "{s}/{s}", .{ relative, index }) catch return f.missing(io, request, response);
        return f.serveFile(io, request, response, index_path);
    }
    if (f.options.index) |index| if (std.mem.endsWith(u8, path, index) and path.len > index.len and path[path.len - index.len - 1] == '/')
        return redirectTo(io, request, response, path[0 .. path.len - index.len - 1]);
    if (stat.kind != .file or path[path.len - 1] == '/') return f.missing(io, request, response);
    return f.serveFile(io, request, response, relative);
}

/// The longest segment `look` stats without asking `access` first. Most file systems take names of 255 bytes, some
/// fewer (an encrypted directory of Linux's eCryptfs 143), and this is under what each of those takes.
const plain_segment = 128;

/// The most UTF-16 units a path of Windows' has.
const longest_windows_path = 32_767;

/// What `relative` names in `dir`: the one way a name a client sent reaches the file system.
///
/// On POSIX a segment, or one of a link's target, can be longer than the file system's names may be: `access` has an
/// error for that and std's stat has not, so a name with a long segment is asked of `access` first, and in a Debug build
/// every name is. On Windows it is the other way about: the stat has an error for a name that is too long or holds a
/// character no name may, and `access` has none. There std also takes no path longer than the system's longest, and a
/// request may hold one.
fn look(io: Io, dir: Io.Dir, relative: []const u8) (Io.Dir.AccessError || Io.Dir.StatFileError)!Io.File.Stat {
    if (builtin.target.os.tag == .windows) {
        // A path takes no more units than it has bytes.
        if (relative.len > longest_windows_path) return error.NameTooLong;
        return dir.statFile(io, relative, .{});
    }
    if (builtin.optimize == .debug or longest(relative) > plain_segment) try dir.access(io, relative, .{});
    return dir.statFile(io, relative, .{});
}

/// The length of `path`'s longest segment.
fn longest(path: []const u8) usize {
    var most: usize = 0;
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| most = @max(most, segment.len);
    return most;
}

/// Whether `name` names something under the root, by the rules of this
/// system.
fn safe(name: []const u8) bool {
    return stays(name, airlock.escapes(name));
}

/// Whether `name`, which escapes as `escaped` says, stays under the root. A
/// name of nothing but `.` and empty segments is the root itself. A
/// backslash separates on Windows, and is refused everywhere.
fn stays(name: []const u8, escaped: ?airlock.Escaped) bool {
    if (std.mem.findScalar(u8, name, '\\') != null) return false;
    const found = escaped orelse return true;
    return found.why == .empty;
}

/// A redirect to the directory at `path`, which ends without its `/`.
fn redirectTo(io: Io, request: *Request, response: *Response, path: []const u8) anyerror!void {
    const buffer = try Router.locationBuffer(io, request);
    @memcpy(buffer[0..path.len], path);
    buffer[path.len] = '/';
    return Router.redirect(io, request, response, buffer, path.len + 1);
}

/// A file open to be sent, and the coding its bytes are under.
const Found = struct { file: Io.File, stat: Io.File.Stat, coding: wire.coding.ContentCoding };

/// The file `relative` names, or the one beside it that is under the coding
/// the client rates highest; null when neither can be read.
fn find(f: *const Files, io: Io, request: *const Request, relative: []const u8) Io.Cancelable!?Found {
    var left: std.EnumSet(Precompressed) = .initMany(f.options.precompressed);
    while (left.count() != 0) {
        var offered: [std.enums.values(Precompressed).len]wire.coding.ContentCoding = undefined;
        var n: usize = 0;
        for (f.options.precompressed) |each| if (left.contains(each) and n < offered.len) {
            offered[n] = each.content();
            n += 1;
        };
        const chosen = wire.coding.negotiate(request.headers.get("accept-encoding"), offered[0..n]) orelse break;
        for (f.options.precompressed) |each| if (each.content() == chosen) {
            left.remove(each);
            var name_buf: [4096]u8 = undefined;
            const name = std.mem.print(&name_buf, "{s}{s}", .{ relative, each.ending() }) catch break;
            if (try f.open(io, name)) |opened| return .{ .file = opened.file, .stat = opened.stat, .coding = chosen };
            break;
        };
    }
    const opened = try f.open(io, relative) orelse return null;
    return .{ .file = opened.file, .stat = opened.stat, .coding = .identity };
}

const Opened = struct { file: Io.File, stat: Io.File.Stat };

/// The file `relative` names, open; null when it is none or cannot be read.
fn open(f: *const Files, io: Io, relative: []const u8) Io.Cancelable!?Opened {
    const root = f.root.get();
    const known = look(io, root, relative) catch |err| return gone(err);
    if (known.kind != .file) return null;
    const file = root.openFile(io, relative, .{}) catch |err| return gone(err);
    const stat = file.stat(io) catch |err| {
        file.close(io);
        return gone(err);
    };
    if (stat.kind == .file) return .{ .file = file, .stat = stat };
    file.close(io);
    return null;
}

/// Why a file was not had, told to nobody: whatever it is, the client is
/// answered that nothing is there.
fn gone(err: anyerror) Io.Cancelable!?Opened {
    return if (err == error.Canceled) error.Canceled else null;
}

fn serveFile(f: *const Files, io: Io, request: *Request, response: *Response, relative: []const u8) anyerror!void {
    const found = try f.find(io, request, relative) orelse return f.missing(io, request, response);
    return f.sendFound(io, request, response, relative, found, .ok);
}

/// Answer for a name that is not there: the fallback, where there is one.
fn missing(f: *const Files, io: Io, request: *Request, response: *Response) anyerror!void {
    if (f.options.fallback) |page| if (try f.find(io, request, page.file)) |found| return f.sendFound(io, request, response, page.file, found, page.status);
    return Router.plain(io, response, .not_found, "not found\n");
}

/// Send `found`, a file named `relative`, and close it.
fn sendFound(f: *const Files, io: Io, request: *Request, response: *Response, relative: []const u8, found: Found, status: std.http.Status) anyerror!void {
    defer found.file.close(io);
    if (f.options.precompressed.len != 0) try response.header("Vary", "Accept-Encoding");
    const content: Content = .{
        .source = .{ .file = .{ .file = found.file, .stat = found.stat } },
        .content_type = typeOf(relative),
        .coding = found.coding,
        .cache_control = f.options.cache_control,
        .status = status,
    };
    return content.serve(io, request, response);
}

/// The media type of a name, by its extension.
pub fn typeOf(name: []const u8) []const u8 {
    const dot = std.mem.findScalarLast(u8, name, '.') orelse return "application/octet-stream";
    const ext = name[dot + 1 ..];
    const table = [_]struct { []const u8, []const u8 }{
        .{ "html", "text/html; charset=utf-8" },         .{ "htm", "text/html; charset=utf-8" },
        .{ "css", "text/css; charset=utf-8" },           .{ "js", "text/javascript; charset=utf-8" },
        .{ "mjs", "text/javascript; charset=utf-8" },    .{ "json", "application/json" },
        .{ "txt", "text/plain; charset=utf-8" },         .{ "md", "text/markdown; charset=utf-8" },
        .{ "xml", "application/xml" },                   .{ "svg", "image/svg+xml" },
        .{ "png", "image/png" },                         .{ "jpg", "image/jpeg" },
        .{ "jpeg", "image/jpeg" },                       .{ "gif", "image/gif" },
        .{ "webp", "image/webp" },                       .{ "avif", "image/avif" },
        .{ "ico", "image/vnd.microsoft.icon" },          .{ "wasm", "application/wasm" },
        .{ "pdf", "application/pdf" },                   .{ "zip", "application/zip" },
        .{ "gz", "application/gzip" },                   .{ "zst", "application/zstd" },
        .{ "tar", "application/x-tar" },                 .{ "woff", "font/woff" },
        .{ "woff2", "font/woff2" },                      .{ "ttf", "font/ttf" },
        .{ "otf", "font/otf" },                          .{ "mp4", "video/mp4" },
        .{ "webm", "video/webm" },                       .{ "mp3", "audio/mpeg" },
        .{ "ogg", "audio/ogg" },                         .{ "wav", "audio/wav" },
        .{ "csv", "text/csv; charset=utf-8" },           .{ "map", "application/json" },
        .{ "webmanifest", "application/manifest+json" },
    };
    for (table) |entry| if (std.ascii.eqlIgnoreCase(ext, entry[0])) return entry[1];
    return "application/octet-stream";
}

const builtin = @import("builtin");
const testing = std.testing;

/// `safe`, by the rules of Windows on any system.
fn safeOnWindows(name: []const u8) bool {
    return stays(name, airlock.windowsEscapes(name));
}

test "on Windows every name std opens anywhere but from the root's handle is refused" {
    const kindOf = std.Io.Dir.path.getWin32PathType;
    // Drives, shares and devices, written with either separator.
    for ([_][]const u8{
        "C:/Windows/win.ini",     "C:\\Windows\\win.ini", "c:win.ini",    "C:",
        "//server/share/a.txt",   "\\\\server\\share",    "/Windows",     "\\Windows",
        "//./COM1",               "\\\\.\\C:\\a.txt",     "//?/C:/a.txt", "\\\\?\\C:\\a.txt",
        "//?/UNC/server/share/a", "\\??\\C:\\a.txt",      "//.",          "//?",
    }) |name| {
        try testing.expect(kindOf(u8, name) != .relative);
        try testing.expect(!safeOnWindows(name));
    }
    // Any name of these bytes that is let through is relative.
    const bytes = "aC:/\\.? ";
    var name: [5]u8 = undefined;
    for (0..std.math.pow(usize, bytes.len, name.len)) |n| {
        var rest = n;
        for (&name) |*c| {
            c.* = bytes[rest % bytes.len];
            rest /= bytes.len;
        }
        for (0..name.len + 1) |len| if (safeOnWindows(name[0..len])) try testing.expect(kindOf(u8, name[0..len]) == .relative);
    }
}

test "on Windows a device's name, a file's other stream and a stripped end are refused, and are names elsewhere" {
    for ([_][]const u8{
        "NUL",     "com1",     "con.txt",    "a/aux",  "a/prn/b.txt", "NUL .txt",
        "COM0",    "lpt9.tar", "COM\u{b9}",  "conin$", "CONOUT$",     "a.txt::$DATA",
        "a.txt:b", "c:a.txt",  "a/c:/b.txt", "a.txt.", "a.txt ",      "a/... /b",
    }) |name| {
        try testing.expect(!safeOnWindows(name));
        try testing.expect(safe(name) == (builtin.target.os.tag != .windows));
    }
    for ([_][]const u8{ "a.txt", "null", "com", "com10", "a/console.txt", ".well-known/x", "a b.txt" }) |name| {
        try testing.expect(safeOnWindows(name));
        try testing.expect(safe(name));
    }
}

test "names that leave the root are refused, the root's own are not, and types are found by extension" {
    for ([_]*const fn ([]const u8) bool{ &safe, &safeOnWindows }) |check| {
        for ([_][]const u8{ "a/b.txt", "a/", "a//b", "a/./b", "", ".", "./", "./." }) |name| try testing.expect(check(name));
        for ([_][]const u8{ "a/../b", "..", "../", "/etc/passwd", "/", "a\\b", ".\\", "a\x00b", "\x00" }) |name| try testing.expect(!check(name));
    }
    try testing.expectEqualStrings("text/html; charset=utf-8", typeOf("x/index.HTML"));
    try testing.expectEqualStrings("application/octet-stream", typeOf("noext"));
}
