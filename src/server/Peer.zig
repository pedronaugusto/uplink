//! Who is at the other end of a connection, as a request on it says: known by
//! the time its first request is read, and the same for each.

const Io = @import("std").Io;
const TlsInfo = @import("../tls.zig").Info;

/// The client's address: the one the PROXY protocol gave, else the
/// connection's own; null where it is not over IP, as on a Unix socket or a
/// named pipe.
remote: ?Io.net.IpAddress = null,
/// Whether the client's bytes come over TLS.
secure: bool = false,
/// What TLS agreed; null without it.
tls: ?TlsInfo = null,
/// The client's leaf certificate (DER), where the handshake asked for one and
/// kept it; valid until the connection closes.
certificate: ?[]const u8 = null,
