//! What the fields made of `;` parts share (RFC 9110 §5.6.6): where a part
//! ends, and its value.

const std = @import("std");
const fields = @import("fields.zig");

/// Where the first part of `text` ends, a `;` in quotes being its own; null for
/// a quote that is not closed.
pub fn end(text: []const u8) ?usize {
    var quoted = false;
    var i: usize = 0;
    while (i < text.len) : (i += 1) switch (text[i]) {
        '"' => quoted = !quoted,
        '\\' => if (quoted) {
            i += 1;
        },
        ';' => if (!quoted) return i,
        else => {},
    };
    return if (quoted) null else text.len;
}

/// A token, or what is between a string's quotes, as it stands there; null for
/// what is neither.
pub fn unquoted(text: []const u8) ?[]const u8 {
    if (fields.isToken(text)) return text;
    if (text.len < 2 or text[0] != '"' or text[text.len - 1] != '"') return null;
    return text[1 .. text.len - 1];
}
