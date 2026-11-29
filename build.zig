const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Core portable module (zero OS mount dependencies; also compiles to wasm32)
    const core_mod = b.addModule("sfs_core", .{
        .root_source_file = b.path("src/core/mod.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Full native library module
    const sfs_mod = b.addModule("sfs", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sfs_mod.addImport("sfs_core", core_mod);

    // Unified `sfs` CLI + `sfsd` daemon executable
    const cli_exe = b.addExecutable(.{
        .name = "sfs",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "sfs", .module = sfs_mod },
                .{ .name = "sfs_core", .module = core_mod },
            },
        }),
    });
    b.installArtifact(cli_exe);

    const daemon_alias = b.addInstallArtifact(cli_exe, .{ .dest_sub_path = "sfsd" });
    b.getInstallStep().dependOn(&daemon_alias.step);

    // Browser WASM build (wasm32-freestanding)
    const wasm_target = b.resolveTargetQuery(.{
        .cpu_arch = .wasm32,
        .os_tag = .freestanding,
    });
    const wasm_core = b.createModule(.{
        .root_source_file = b.path("src/core/mod.zig"),
        .target = wasm_target,
        .optimize = .ReleaseSmall,
    });
    const wasm_exe = b.addExecutable(.{
        .name = "sfs_core",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/wasm.zig"),
            .target = wasm_target,
            .optimize = .ReleaseSmall,
            .imports = &.{
                .{ .name = "sfs_core", .module = wasm_core },
            },
        }),
    });
    wasm_exe.entry = .disabled;
    wasm_exe.rdynamic = true;
    const wasm_step = b.step("wasm", "Build sfs_core.wasm for browser OPFS virtual trees");
    wasm_step.dependOn(&b.addInstallArtifact(wasm_exe, .{}).step);

    // Tests
    const test_step = b.step("test", "Run TigerStyle core, simulation, NFSv3, FUSE, and CLI tests");

    const core_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/core/mod.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    test_step.dependOn(&b.addRunArtifact(core_tests).step);

    const full_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "sfs_core", .module = core_mod },
            },
        }),
    });
    test_step.dependOn(&b.addRunArtifact(full_tests).step);
}
