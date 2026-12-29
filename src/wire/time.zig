//! The time HTTP's fields are in. almanac reads and writes their dates, and has the calendar.

const aegis = @import("aegis");

/// An instant on the calendar clock, in whole seconds since 1970 began in UTC: what an HTTP date names.
pub const Second = aegis.units.Instant(.real, .second, i64);
