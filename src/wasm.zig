//! Browser WASM entrypoint (`wasm32-freestanding`) for `@smithers/sfs` OPFS virtual trees.
const std = @import("std");
const core = @import("sfs_core");

var wasm_alloc = std.heap.wasm_allocator;

export fn sfs_alloc(len: usize) ?[*]u8 {
    const slice = wasm_alloc.alloc(u8, len) catch return null;
    return slice.ptr;
}

export fn sfs_free(ptr: [*]u8, len: usize) void {
    wasm_alloc.free(ptr[0..len]);
}

/// Validates and decodes an SFS1 binary manifest in the browser, returning the entry count
/// or a negative error code on invalid input.
export fn sfs_manifest_count(ptr: [*]const u8, len: usize) i32 {
    var m = core.manifest.Manifest.decode(wasm_alloc, ptr[0..len]) catch return -1;
    defer m.deinit();
    return @intCast(m.entries.len);
}
