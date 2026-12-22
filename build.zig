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
    const cli_tests = b.addTest(.{ .root_module = cli_exe.root_module });
    test_step.dependOn(&b.addRunArtifact(cli_tests).step);

    const kernel_probe = b.addExecutable(.{
        .name = "sfs-kernel-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("scripts/fuse-helper-probe.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{ .{ .name = "sfs", .module = sfs_mod }, .{ .name = "sfs_core", .module = core_mod } },
        }),
    });
    const probe_build = b.step("kernel-probe", "Build the real nonroot Linux kernel lifecycle probe");
    probe_build.dependOn(&b.addInstallArtifact(kernel_probe, .{}).step);
    const probe_run = b.step("test-kernel", "Run real Linux FUSE lifecycle checks (requires UID1000 and distro fuse3)");
    probe_run.dependOn(&b.addRunArtifact(kernel_probe).step);

    // Driven by scripts/test-https-client.mjs against a local TLS server
    const https_probe = b.addExecutable(.{
        .name = "sfs-https-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("scripts/https-probe.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "sfs", .module = sfs_mod }},
        }),
    });
    const https_probe_step = b.step("probe-https", "Build the HTTPS client probe used by scripts/test-https-client.mjs");
    https_probe_step.dependOn(&b.addInstallArtifact(https_probe, .{}).step);

    // Multi-seed state-machine + wire-protocol fuzzer (`zig build fuzz`)
    const fuzz_exe = b.addExecutable(.{
        .name = "sfs-fuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/fuzz.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
            .link_libc = true,
            .imports = &.{
                .{ .name = "sfs", .module = sfs_mod },
                .{ .name = "sfs_core", .module = core_mod },
            },
        }),
    });
    const fuzz_step = b.step("fuzz", "Run 45,000-case state-machine, SFS1, WAL2, NFSv3, FUSE, and HTTP fuzzer");
    fuzz_step.dependOn(&b.addRunArtifact(fuzz_exe).step);

    // `.gitignore` verdicts for scripts/test-ignore-against-git.mjs (cases on stdin)
    const ignore_oracle = b.addExecutable(.{
        .name = "ignore-oracle",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/ignore_oracle.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "sfs_core", .module = core_mod }},
        }),
    });
    const ignore_oracle_run = b.addRunArtifact(ignore_oracle);
    ignore_oracle_run.stdio = .inherit;
    const ignore_oracle_step = b.step("ignore-oracle", "Print .gitignore verdicts for the cases on stdin");
    ignore_oracle_step.dependOn(&ignore_oracle_run.step);

    // Reproducible benchmark runner (`zig build bench`, BOTH harness and core compiled ReleaseFast!)
    const bench_core_mod = b.createModule(.{
        .root_source_file = b.path("src/core/mod.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    const bench_exe = b.addExecutable(.{
        .name = "sfs-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/bench.zig"),
            .target = target,
            .optimize = .ReleaseFast,
            .link_libc = true,
            .imports = &.{
                .{ .name = "sfs_core", .module = bench_core_mod },
            },
        }),
    });
    const bench_step = b.step("bench", "Run reproducible SFS1/overlay/status/fork/WAL benchmarks");
    bench_step.dependOn(&b.addRunArtifact(bench_exe).step);
}
