//! A response's priority as its client asks for it (RFC 9218): the `Priority`
//! field, and the value of a PRIORITY_UPDATE frame, read and written.

const std = @import("std");
const fields = @import("fields.zig");
const structured = @import("structured.zig");
const Io = std.Io;

/// What a request asks for: a server orders its responses by it, or does
/// not. The defaults are those of a request that says nothing.
pub const Priority = struct {
    /// 0 is the most urgent, 7 the least (§4.1).
    urgency: u3 = 3,
    /// Whether the response is of use in parts, as it comes, and so may share
    /// the connection with others of its urgency (§4.2).
    incremental: bool = false,

    /// The bytes the longest priority is written in.
    pub const max_len = "u=7, i".len;

    /// Read a value. A member unknown, of another type or out of range is
    /// passed over (§4), and a value that is no dictionary is as if it were
    /// not there: the defaults.
    pub fn parse(value: []const u8) Priority {
        var p: Priority = .{};
        return if (p.readLine(value)) |_| p else |err| switch (err) {
            error.Malformed => .{},
        };
    }

    /// The priority the `Priority` field gives, over all the lines it was
    /// sent on, or null when there is none.
    pub fn ofFields(headers: *const fields.Headers) ?Priority {
        var p: Priority = .{};
        var found = false;
        var it = headers.iterator();
        while (it.next()) |f| {
            if (!std.ascii.eqlIgnoreCase(f.name, "priority")) continue;
            found = true;
            // One line that is no dictionary makes the whole field none.
            p.readLine(f.value) catch |err| switch (err) {
                error.Malformed => return .{},
            };
        }
        return if (found) p else null;
    }

    /// What one line says, over what the lines before it said.
    fn readLine(p: *Priority, line: []const u8) structured.Error!void {
        var members: structured.Dictionary = .init(line);
        while (try members.next()) |member| {
            if (std.mem.eql(u8, member.key, "u")) switch (member.value) {
                .integer => |n| if (n >= 0 and n <= 7) {
                    p.urgency = @intCast(n); // safe: 0 to 7
                },
                .boolean, .other => {},
            } else if (std.mem.eql(u8, member.key, "i")) switch (member.value) {
                .boolean => |b| p.incremental = b,
                .integer, .other => {},
            };
        }
    }

    /// Write the value: what differs from the defaults, and so nothing for a
    /// priority that is all default.
    pub fn write(p: Priority, w: *Io.Writer) Io.Writer.Error!void {
        if (p.urgency != 3) try w.print("u={d}", .{p.urgency});
        if (p.incremental) try w.writeAll(if (p.urgency != 3) ", i" else "i");
    }
};

const testing = std.testing;
const expect = @import("shakedown").expect;

test "a priority is read, with what it does not know passed over" {
    const cases = [_]struct { []const u8, Priority }{
        .{ "", .{} },
        .{ "u=5, i", .{ .urgency = 5, .incremental = true } },
        .{ "u=0", .{ .urgency = 0 } },
        .{ "i=?0", .{} },
        .{ "u=8, i", .{ .incremental = true } },
        .{ "u=-1", .{} },
        .{ "u=2.0, i=1", .{} },
        .{ "u=1, u=6, x=\"y\"", .{ .urgency = 6 } },
        // No dictionary at all, so the first member is void with the rest.
        .{ "u=1, i,", .{} },
        .{ "U=1", .{} },
    };
    for (cases) |case| try expect.equal(case[1], Priority.parse(case[0]));
}

test "every priority is written as it is read" {
    for (0..8) |urgency| for ([_]bool{ false, true }) |incremental| {
        const p: Priority = .{ .urgency = @intCast(urgency), .incremental = incremental }; // safe: 0 to 7
        var buffer: [Priority.max_len]u8 = undefined;
        var w: Io.Writer = .fixed(&buffer);
        try p.write(&w);
        try expect.equal(p, Priority.parse(w.buffered()));
    };
}

test "a Priority field on two lines is one, and a broken line voids it" {
    const none: fields.Headers = .init(&.{.{ .name = "accept", .value = "*/*" }});
    try testing.expect(Priority.ofFields(&none) == null);
    const two: fields.Headers = .init(&.{ .{ .name = "priority", .value = "u=1" }, .{ .name = "Priority", .value = "i" } });
    try expect.equal(Priority{ .urgency = 1, .incremental = true }, Priority.ofFields(&two).?);
    const broken: fields.Headers = .init(&.{ .{ .name = "priority", .value = "u=1" }, .{ .name = "priority", .value = "i=" } });
    try expect.equal(Priority{}, Priority.ofFields(&broken).?);
}
