//! The test root: every unit test, and the tests that drive the package
//! from outside.
test {
    _ = @import("core.zig");
    _ = @import("span.zig");
    _ = @import("tls.zig");
    _ = @import("net.zig");
    _ = @import("net/dial_test.zig");
    _ = @import("transport.zig");
    _ = @import("transport/collect.zig");
    _ = @import("transport/Scratch.zig");
    _ = @import("coding.zig");
    _ = @import("pool.zig");
    _ = @import("capsules.zig");
    _ = @import("capsules_test.zig");
    _ = @import("client.zig");
    _ = @import("client/client_test.zig");
    _ = @import("client/policy_test.zig");
    _ = @import("client/cache_test.zig");
    _ = @import("client/cache_disk_test.zig");
    _ = @import("client/Cache.zig");
    _ = @import("client/tls_test.zig");
    _ = @import("client/ascii_host.zig");
    _ = @import("transport/verify_test.zig");
    _ = @import("ws_test.zig");
    _ = @import("reverse_proxy_test.zig");
    _ = @import("sim_test.zig");
    _ = @import("conformance_test.zig");
    _ = @import("pipe_test.zig");
    _ = @import("place.zig");
}
