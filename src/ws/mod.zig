//! The product folder: `~/s/<project>/<branch>/` over Git trees, with edits kept as ordinary local
//! files. See docs/workspace.md.
pub const sys = @import("sys.zig");
pub const tree = @import("tree.zig");
pub const cache = @import("cache.zig");
pub const fetch = @import("fetch.zig");
pub const undo = @import("undo.zig");
pub const fs = @import("fs.zig");
pub const nfs = @import("nfs.zig");
pub const mount = @import("mount.zig");
/// The model and request fuzzers, also run by `zig build fuzz`.
pub const fs_test = @import("fs_test.zig");
pub const dedup = @import("dedup.zig");
pub const git = @import("git.zig");
pub const localgit = @import("localgit.zig");

test {
    _ = sys;
    _ = tree;
    _ = cache;
    _ = fetch;
    _ = localgit;
    _ = dedup;
    _ = git;
    _ = undo;
    _ = nfs;
    _ = mount;
    _ = fs;
    _ = fs_test;
}
