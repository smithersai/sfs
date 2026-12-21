# Resource ownership review

Use [FV] for modeled properties, [FUZZ] for exercised state transitions,
[TEST] for regression coverage and [ARG] for inspection. Evidence applies
only to the stated boundary. These are whole-file review units, including
indirect allocation, error exits and test code. Hashes detect drift, not leaks.
Before replacing a changed digest from `python3 scripts/check-memory-audit.py --inventory`,
trace acquisition through failure, transfer and final release and revise the row.

- [ARG] `build.zig` Build graph owns generated steps and artifact processes until builder teardown.
- [ARG] `scripts/https-probe.zig` Test-only process joins its request threads before client teardown and frees each response body in the loop that received it.
- [ARG] `scripts/fuse-helper-probe.zig` Probe process owns helper results for the mount lifecycle. Never transfer an unverified target to cleanup.
- [TEST] `src/core/journal.zig` A bounded journal copies event paths and releases the event list and owned strings on teardown. Allocation loss marks the observation incomplete.
- [TEST] `src/local_snapshot.zig` Temporary directory names, source buffers and entries expire after traversal. Partial walks return acquired pins. Completed captures transfer manifest bytes and pins together to the caller.
- [TEST] `src/core/manifest.zig` Decode owns entries, string slab and indices until return. Allocation failure sweep exercises partial teardown. Views expire at deinit.
- [FUZZ] `src/core/overlay.zig` Upper map owns keys and staged content. Replacing entries must release prior bytes or spill slots. Replay checks restored values. Freezing a fork transfers an independent manifest and writes its dirty blobs to the sink. Temporary path maps and entry buffers are released on exit.
- [TEST] `src/core/ignore.zig` Rules own a copy of the file text and the parsed rule slice. The set owns directory keys and rules until replacement, removal or teardown. An allocation failure sweep covers put. Queries borrow the set and never allocate.
- [ARG] `src/core/mod.zig` Reexports share module state and confer no ownership of imported objects. The shadow journal export likewise borrows the caller’s allocator.
- [TEST] `src/core/sim.zig` Simulation fixtures must outlive overlay references and release owned state after each run.
- [TEST] `src/core/unit_tests.zig` Testing allocator catches unreleased fixture and result buffers on test teardown. View fixtures use scoped VFS teardown and release caller-owned read buffers.
- [ARG] `src/core/vfs.zig` Mounted repositories own overlays. Inode and path references must expire before backing mount storage. A view consumes its lower manifest even on failure. Its journal, parent ID and overlay expire at discard or VFS teardown.
- [TEST] `src/ctl/server.zig` Request buffer owns parsed slices through dispatch. Connection completion releases socket. Intent bytes must survive until durable publication. Local snapshot IDs, encoded manifests and per-file pins transfer together on registration. A retry releases the temporary result. State releases stored pins before cache shutdown.
- [FUZZ] `src/disk_store.zig` Spill slots belong to overlay entries. Bounded reads close descriptors on return and transfer successful buffers to caller. Atomic writes require file and parent sync. Pin counts protect active blobs from eviction. Failed pinned puts return the pin. Cache teardown releases the pin map.
- [FUZZ] `src/fuse/linux.zig` Packet fields borrow the request. Dispatch replies need independent storage until write completes. Device lifetime spans the dispatch loop. Observation borrows paths synchronously under the dispatch lock.
- [ARG] `src/fuse/mount_helper.zig` Child pidfd controls kill and reap. Reject paths close received rights. Only a proven source and mount ID authorize unmount. Close probe descriptors after statx.
- [FUZZ] `src/http_client.zig` Framing views borrow response bytes. Decoded body ownership crosses the client boundary and sockets must close on parse errors.
- [TEST] `src/hub_http.zig` Each request owns its head buffer, framer and connection. The connection closes or enters the pool on every exit, and only the decoded body transfers to the caller. The testing allocator covers loopback success, retry, timeout and cancel paths. Handshake secrets and the head buffer are wiped. By inspection only: a name lookup that outlives its caller frees its own C-allocated record, and system roots stay loaded until client teardown.
- [ARG] `src/main.zig` Daemon owns mount and listener lifetime. Shutdown must stop serving before destroying shared VFS state. The local backend owns fork pins until the last discard or shutdown. State and VFS tear down before the backend and cache.
- [FUZZ] `src/nfs/server.zig` RPC fields borrow record bytes. Reply storage must remain live through TCP writes and be reclaimed per request. View exports validate a borrowed mount path and return handles backed by the inode table.
- [ARG] `src/root.zig` Exporting server modules does not transfer ownership of daemon state or descriptors. Snapshot test imports own no persistent buffers.
- [ARG] `src/wasm.zig` Guest linear memory backs exported pointers. Host must respect release boundaries and reacquire views after memory growth.
- [ARG] `src/bench.zig` Encoded fixtures outlive timed decodes. Release temporary manifests and WAL buffers per iteration.
- [ARG] `src/ignore_oracle.zig` Input and verdict buffers live for the whole process. Each case releases its rule set before the next is read.
- [ARG] `src/fuzz.zig` Disk spill adapter borrows the store. Destroy replay overlays before store teardown and free oracle buffers independently.

```text
build.zig 7c9191f37797fb3e1c6d38cdb38cb728eda518d944a18ad4c73bd2cea5872d10
scripts/fuse-helper-probe.zig e42218c7034ff63020dd2bd07bd3b2f69fecf80eaf0672f55f732047dd518c37
scripts/https-probe.zig 27aceae5c0fe64a7b36d8260a35b4c144cb2d1ec6399adcc5f76af9a2e1ae246
src/bench.zig bbf6304e797b3277069eb32c7af093e6868d0c7cda5d6c1e6a34a6a70a6775e8
src/core/ignore.zig fdddcd054a366b869c1490a27d5e921ba3a2f1084f5e8e60f7b2750223c4d114
src/core/journal.zig ce180346320950b39e43b2ab5a36aaadc9af368992ff3c5f125ab932bf026a87
src/core/manifest.zig 43fbcd0fb487ccaf9f5acd3f6021f861b7545e1f948e64a9bc387e35524ef63f
src/core/mod.zig 9ee7344f6fa2c4b70f9cafb917a28be54520fce14fda9503049ea444d22347f8
src/core/overlay.zig 36a7eddef4b2569e8b8b264407003e539571d6cd510f2b21eb59d35394207900
src/core/sim.zig d4a38210efbc38b4cee8e18cf965c0a22b948702530ff9c569f209f2f8f0c8e3
src/core/unit_tests.zig 36c34c2374f925645c7494e45b922c446bd68ad29dd69f76af72812e4e35af1d
src/core/vfs.zig a8b26eefeade03ec3927a3cf73ca2295ea35af1e0b042c24a7ec57db536961bd
src/ctl/server.zig b3fbdbdb91fcaea12c61f861edcd582d93eb9fee0ec0357fbf9076e2ae51cf61
src/disk_store.zig 0982d730e13427b9400e158f368e06f8d948c57a0ddd6fac4e786bb5f3b5bc71
src/fuse/linux.zig 53b1b2e587529aa8fa5790521ad84024605fd75b4961e49236c62c3844822d5c
src/fuse/mount_helper.zig 1b18da130bc36c9b144ff490255d0b4215a33666facd68eeecf1aec3b875eb96
src/fuzz.zig 9c3f2f1ba7a0c848b059fbd8e97b154bcb6aa95ba92c131f0cf12bcde83ad3ff
src/http_client.zig 839d526f9be006bd760ac1e78b65c5c1df8d0a9b0e3de37284605b4362444bc4
src/hub_http.zig 31ae4e2055e2a6db76d6cf4dc5b1bcfc4a1f2d602ce62f8d4ddedcd2eaba61cf
src/ignore_oracle.zig 2dea66c938997f4493e44e630eba713bdd4755dbcc3ab479ca3fb5ae66efb7cf
src/local_snapshot.zig f84f5867c2afb0550d0884e88b92db07ed7d1bf00cce213ba24f3fc4b5ce60da
src/main.zig 9e366ebfd48a38d28d094a60b998c24c11bfa6b2b9a11e5514c0781890c33a4f
src/nfs/server.zig 8268e2749ef7a5826377680ba3d8df0d32fe66889aa932674f16a9eafe2cd8c6
src/root.zig fe089073e322ecfb7f9eb736c9ac37b9660de592fef85855dae47a9e50782da8
src/wasm.zig e5f31bacdc3c5e1e868f0a6bd9e54cb7ac76a5a7a280c672375b339833856f86
```
