# Resource ownership review

Use [FV] for modeled properties, [FUZZ] for exercised state transitions,
[TEST] for regression coverage and [ARG] for inspection. Evidence applies
only to the stated boundary. These are whole-file review units, including
indirect allocation, error exits and test code. Hashes detect drift, not leaks.
Before replacing a changed digest from `python3 scripts/check-memory-audit.py --inventory`,
trace acquisition through failure, transfer and final release and revise the row.

- [ARG] `build.zig` Build graph owns generated steps and artifact processes until builder teardown.
- [ARG] `scripts/fuse-helper-probe.zig` Probe process owns helper results for the mount lifecycle. Never transfer an unverified target to cleanup.
- [TEST] `src/core/manifest.zig` Decode owns entries, string slab and indices until return. Allocation failure sweep exercises partial teardown. Views expire at deinit.
- [FUZZ] `src/core/overlay.zig` Upper map owns keys and staged content. Replacing entries must release prior bytes or spill slots. Replay checks restored values.
- [ARG] `src/core/mod.zig` Reexports share module state and confer no ownership of imported objects.
- [TEST] `src/core/sim.zig` Simulation fixtures must outlive overlay references and release owned state after each run.
- [TEST] `src/core/unit_tests.zig` Testing allocator catches unreleased fixture and result buffers on test teardown.
- [ARG] `src/core/vfs.zig` Mounted repositories own overlays. Inode and path references must expire before backing mount storage.
- [TEST] `src/ctl/server.zig` Request buffer owns parsed slices through dispatch. Connection completion releases socket. Intent bytes must survive until durable publication.
- [FUZZ] `src/disk_store.zig` Spill slots belong to overlay entries. Bounded reads close descriptors on return and transfer successful buffers to caller. Atomic writes require file and parent sync.
- [FUZZ] `src/fuse/linux.zig` Packet fields borrow the request. Dispatch replies need independent storage until write completes. Device lifetime spans the dispatch loop.
- [ARG] `src/fuse/mount_helper.zig` Child pidfd controls kill and reap. Reject paths close received rights. Only a proven source and mount ID authorize unmount. Close probe descriptors after statx.
- [FUZZ] `src/http_client.zig` Framing views borrow response bytes. Decoded body ownership crosses the client boundary and sockets must close on parse errors.
- [ARG] `src/main.zig` Daemon owns mount and listener lifetime. Shutdown must stop serving before destroying shared VFS state.
- [FUZZ] `src/nfs/server.zig` RPC fields borrow record bytes. Reply storage must remain live through TCP writes and be reclaimed per request.
- [ARG] `src/root.zig` Exporting server modules does not transfer ownership of daemon state or descriptors.
- [ARG] `src/wasm.zig` Guest linear memory backs exported pointers. Host must respect release boundaries and reacquire views after memory growth.
- [ARG] `src/bench.zig` Encoded fixtures outlive timed decodes. Release temporary manifests and WAL buffers per iteration.
- [ARG] `src/fuzz.zig` Disk spill adapter borrows the store. Destroy replay overlays before store teardown and free oracle buffers independently.

```text
build.zig b294fb5a1f328aa0150aea902fd5d02004d96d1e2a18dabf150c39b851c94b38
scripts/fuse-helper-probe.zig e42218c7034ff63020dd2bd07bd3b2f69fecf80eaf0672f55f732047dd518c37
src/bench.zig bbf6304e797b3277069eb32c7af093e6868d0c7cda5d6c1e6a34a6a70a6775e8
src/core/manifest.zig 43fbcd0fb487ccaf9f5acd3f6021f861b7545e1f948e64a9bc387e35524ef63f
src/core/mod.zig d17ae67a2efdf1b43ef1df529594db573cb60e92de35790afaeede886e0c7017
src/core/overlay.zig 1e85e53bbeb530555eb4e8e7af6e9fc17fac6d1bb010b1cb064c9537aaae6f1d
src/core/sim.zig d4a38210efbc38b4cee8e18cf965c0a22b948702530ff9c569f209f2f8f0c8e3
src/core/unit_tests.zig 22ee0b48364be11a09670d3266b3a1e8a1f608745e308c0455d4934c0afd2c08
src/core/vfs.zig 8ac7414f19f034ef3810dd0f0623e8417eba4e9ec2ad1f01e5ff3abe8b3cdb7c
src/ctl/server.zig 8e83acceaebe0a29f7c915ba008068bec5792bbc3cf01d23444491dcbd4f7d8b
src/disk_store.zig 923fb9c8c1daa1b4c3727bdb832902a6fcac47e3e563e1bf2f7e608280af4566
src/fuse/linux.zig 1dbe4486d48cde69c5e825f6bde99bb8d27cb228db39e5bfda541c2c3c4fafd3
src/fuse/mount_helper.zig 1b18da130bc36c9b144ff490255d0b4215a33666facd68eeecf1aec3b875eb96
src/fuzz.zig 9c3f2f1ba7a0c848b059fbd8e97b154bcb6aa95ba92c131f0cf12bcde83ad3ff
src/http_client.zig 3413404c9ecd99708d6153adbdb4beb192dd3ab42a317705ca502db423251285
src/main.zig e39b3c2f4836930b443ee890060bd1465abd5de7c43fb480e506ae931db1447f
src/nfs/server.zig 83a08a780be6627a705ddd64ca9006ac93863b4cfc3530eb47efdfa6c02084ab
src/root.zig 98c75aede9a13c008b644d0dcb93ff2893e322a37ced7abf548155cff8f04db3
src/wasm.zig e5f31bacdc3c5e1e868f0a6bd9e54cb7ac76a5a7a280c672375b339833856f86
```
