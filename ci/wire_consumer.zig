//! Writes the project `zig build check-wire-consumer` builds and builds it:
//! a consumer of `uplink.wire` alone. The build runs this file as a program:
//! `<zig> <project> <global cache> <packages> <uplink root> <program>`.
//!
//! The project depends on uplink by path, fetching is off, and the package
//! directory holds every package uplink's graph needs, as a fetch leaves them.
//! Its program imports `uplink.wire` and nothing else, so it compiles nothing
//! of the client. The build has a global cache of its own for packages, so none
//! found in the machine's stands in for one the directory lacks. What Zig
//! compiled is the machine's (`globalCache`): its build program alone takes
//! longer to compile than the project.
const std = @import("std");
const builtin = @import("builtin");
const aegis = @import("aegis");

pub fn main(init: std.process.Init) !void {
    var arena: std.heap.ArenaAllocator = .init(init.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    if (args.len < 7) return error.MissingArguments;
    // "cold" is the client from an empty cache, fetching what it names; any
    // other value, or none, is `uplink.wire` alone with fetching off.
    const cold = args.len > 7 and std.mem.eql(u8, args[7], "cold");
    const cwd = std.Io.Dir.cwd();
    // A cold build starts from nothing, whatever an earlier run fetched.
    if (cold) try cwd.deleteTree(io, args[2]);
    var dir = try cwd.createDirPathOpen(io, args[2], .{});
    defer dir.close(io);
    try dir.createDirPath(io, "src");
    const directory = try cwd.realPathFileAlloc(io, args[2], a);
    const root = try cwd.realPathFileAlloc(io, args[5], a);
    const relative = try std.Io.Dir.path.relativeAlloc(a, directory, null, directory, root);
    std.mem.replaceScalar(u8, relative, '\\', '/');
    const program = try aegis.own.readFile(io, cwd, args[6], a, .literal("1MiB"));
    try dir.writeFile(io, .{ .sub_path = "src/main.zig", .data = program });
    try dir.writeFile(io, .{ .sub_path = "build.zig.zon", .data = try a.print(manifest, .{std.zig.fmtString(relative)}) });
    try dir.writeFile(io, .{ .sub_path = "build.zig", .data = if (cold) cold_script else script });
    var env = try init.environ_map.clone(a);
    try globalCache(io, dir, try cwd.realPathFileAlloc(io, args[3], a), a);
    try env.put("ZIG_GLOBAL_CACHE_DIR", try std.Io.Dir.path.join(a, &.{ directory, global_cache }));
    const packages = try cwd.realPathFileAlloc(io, args[4], a);
    const argv: []const []const u8 = if (cold) &.{ args[1], "build" } else &.{ args[1], "build", "--system", packages };
    var child = try std.process.spawn(io, .{ .argv = argv, .cwd = .{ .path = directory }, .environ_map = &env });
    const term = try child.wait(io);
    if (term != .exited or term.exited != 0) std.process.exit(1);
}

const global_cache = ".zig-global-cache";

/// The project's global cache, made anew: no package in it, and the folders of `machine`, the
/// global cache of the build that runs this, that hold what Zig compiled, each a link. Packages
/// (`p`) are in none of them. On Windows, where a link takes a privilege, Zig compiles it all again.
fn globalCache(io: std.Io, project: std.Io.Dir, machine: []const u8, a: std.mem.Allocator) !void {
    // A link is deleted, never what it names.
    try project.deleteTree(io, global_cache);
    var own = try project.createDirPathOpen(io, global_cache, .{});
    defer own.close(io);
    if (builtin.target.os.tag == .windows) return;
    for ([_][]const u8{ "b", "h", "o", "z" }) |name| {
        const compiled = try std.Io.Dir.path.join(a, &.{ machine, name });
        std.Io.Dir.cwd().access(io, compiled, .{}) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        try own.symLink(io, compiled, name, .{ .is_directory = true });
    }
}

const manifest =
    \\.{{
    \\    .name = .consumer,
    \\    .version = "0.0.0",
    \\    .fingerprint = 0x705b37272f017aed,
    \\    .minimum_zig_version = "0.17.0",
    \\    .dependencies = .{{ .uplink = .{{ .path = "{f}" }} }},
    \\    .paths = .{{""}},
    \\}}
    \\
;

const script =
    \\const std = @import("std");
    \\pub fn build(b: *std.Build) void {
    \\    const target = b.standardTargetOptions(.{});
    \\    const optimize = b.standardOptimizeOption(.{});
    \\    const uplink = b.dependency("uplink", .{ .target = target, .optimize = optimize });
    \\    const exe = b.addExecutable(.{ .name = "consumer", .root_module = b.createModule(.{
    \\        .root_source_file = b.path("src/main.zig"),
    \\        .target = target,
    \\        .optimize = optimize,
    \\        .imports = &.{.{ .name = "uplink.wire", .module = uplink.module("uplink.wire") }},
    \\    }) });
    \\    b.installArtifact(exe);
    \\}
    \\
;

/// The client with nothing fetched yet: the first configuration pass has no
/// reactor and must still find the `uplink` module it asks for.
const cold_script =
    \\const std = @import("std");
    \\pub fn build(b: *std.Build) void {
    \\    const target = b.standardTargetOptions(.{});
    \\    const optimize = b.standardOptimizeOption(.{});
    \\    const uplink = b.dependency("uplink", .{ .target = target, .optimize = optimize });
    \\    const exe = b.addExecutable(.{ .name = "consumer", .root_module = b.createModule(.{
    \\        .root_source_file = b.path("src/main.zig"),
    \\        .target = target,
    \\        .optimize = optimize,
    \\        .imports = &.{.{ .name = "uplink", .module = uplink.module("uplink") }},
    \\    }) });
    \\    b.installArtifact(exe);
    \\}
    \\
;
