const builtin = @import("builtin");

pub const core = @import("sfs_core");
pub const disk_store = @import("disk_store.zig");
pub const http_client = @import("http_client.zig");
pub const hub_http = @import("hub_http.zig");
pub const local_snapshot = @import("local_snapshot.zig");
pub const secret = @import("secret.zig");
pub const nfs = @import("nfs/server.zig");
pub const fuse = @import("fuse/linux.zig");
pub const ctl = @import("ctl/server.zig");
/// The `~/s` workspace: branch folders over a Git tree. macOS only; Linux mounts use `fuse`.
pub const ws = if (builtin.os.tag == .macos) @import("ws/mod.zig") else struct {};

test {
    _ = disk_store;
    _ = http_client;
    _ = hub_http;
    _ = local_snapshot;
    _ = secret;
    _ = nfs;
    _ = fuse;
    _ = ctl;
    _ = ws;
}
