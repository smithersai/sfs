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
- [FUZZ] `src/http_client.zig` Framing views borrow response bytes. Decoded body ownership crosses the client boundary and sockets must close on parse errors. The backend owns the Hub client and closes its pool before the cache. It borrows the actor and token, which the daemon wipes after it.
- [TEST] `src/hub_http.zig` Each request owns its head buffer, framer and connection. The connection closes or enters the pool on every exit, and only the decoded body transfers to the caller. The testing allocator covers loopback success, retry, timeout and cancel paths. Handshake secrets and the head buffer are wiped. By inspection only: a name lookup that outlives its caller frees its own C-allocated record, and system roots stay loaded until client teardown.
- [ARG] `src/main.zig` Daemon owns mount and listener lifetime. Shutdown waits for every worker before it tears down shared VFS state. When one is still busy at the deadline the process exits and frees nothing. Each worker closes its own descriptor and flags that it is done. Workers borrow the export path from the daemon's frame. Tokens outlive the daemon state and are wiped last. The local backend owns fork pins until the last discard or shutdown. State and VFS tear down before the backend and cache.
- [FUZZ] `src/nfs/server.zig` RPC fields borrow record bytes. Reply storage must remain live through TCP writes and be reclaimed per request, including the denial written before dispatch. View exports validate a borrowed mount path and return handles backed by the inode table.
- [TEST] `src/secret.zig` The file is read into a stack buffer that is wiped on every exit, and closed by the function that opened it. The caller owns the copy and wipes it with discard.
- [ARG] `src/root.zig` Exporting server modules does not transfer ownership of daemon state or descriptors. Snapshot test imports own no persistent buffers. The workspace is compiled on macOS only.
- [ARG] `src/wasm.zig` Guest linear memory backs exported pointers. Host must respect release boundaries and reacquire views after memory growth.
- [ARG] `src/bench.zig` Encoded fixtures outlive timed decodes. Release temporary manifests and WAL buffers per iteration.
- [ARG] `src/ignore_oracle.zig` Input and verdict buffers live for the whole process. Each case releases its rule set before the next is read.
- [ARG] `src/fuzz.zig` Disk spill adapter borrows the store. Destroy replay overlays before store teardown and free oracle buffers independently. Workspace fuzzers remove their own directories.
- [TEST] `src/ws/sys.zig` Descriptors belong to the caller that opened them. Directory iterators and spawned children are released by deinit and wait. File reads return one owned slice.
- [FUZZ] `src/ws/tree.zig` A tree owns one block holding its entries, names and index. The decoder owns partial levels until deinit and hands finished trees to the sink, which copies them.
- [TEST] `src/ws/cache.zig` The cache owns its directory descriptor and in-memory index. Contents cross to the caller as descriptors the caller closes. Restart, corruption and eviction run under the testing allocator.
- [TEST] `src/ws/fetch.zig` A flight is freed by its completion, or by the background queue when that still names it. Stop joins every thread, then frees what either still names and fails its waiters. Waiters own their own contexts.
- [FUZZ] `src/ws/fs.zig` Node names live in one arena until teardown. Directory state, listings, change paths, trees, in-memory attribute files and pending folder requests are heap-owned and released by dropDir, freeGhost, freeBranch or deinit. Every returned descriptor is closed by the caller.
- [FUZZ] `src/ws/fs_test.zig` The model owns every path and contents it holds. Each rig stops its threads and removes its own directory.
- [FUZZ] `src/ws/undo.zig` Parsed records borrow the log bytes. Undo holds no memory and closes each descriptor in the step that opened it.
- [ARG] `src/ws/localgit.zig` Idle Git processes are pooled under a lock and waited for at deinit. An unhealthy one is reaped at once. Reply buffers are freed on every exit.
- [ARG] `src/ws/mod.zig` Reexports the workspace modules and owns nothing. Test imports run each module under the testing allocator.
- [FUZZ] `src/ws/nfs.zig` A request owns its bytes until answered; a parked one is handed to the fetcher and comes back through the queue exactly once. Connections are counted by the server and by each request. Descriptors close in the operation that opened them.
- [ARG] `src/ws/mount.zig` Arguments are built in stack buffers. The kernel mount table copy is freed after the search. The mount itself belongs to the caller until detach.
- [ARG] `src/ws/dedup.zig` The hash buffer is on the stack. Each settled file is one descriptor, closed by step. Temporary pool files are removed on every path that does not rename them into place.
- [ARG] `src/ws/git.zig` Git output is returned to the caller, who frees it; a failed run frees its own. IndexWriter owns both buffers until deinit. Argument lists are freed after the child exits.
- [TEST] `src/ws/scan.zig` A result owns one arena that holds every list and path, freed by deinit or by the failed walk. Paths borrowed by the caller expire with it. Descriptors close in the step that opened them.
- [TEST] `src/ws/hubapi.zig` The client owns the sign-in token and wipes it at deinit. Each answer is parsed into the caller's arena, and a refusal is copied into fixed buffers. The testing allocator covers paths and refusals.
- [TEST] `src/ws/workspace.zig` Folders and interned text live in one arena until destroy, so background threads may keep them. Snapshots and issues own their own arenas and are replaced under the lock. A cloud connection is counted and closed by its last user. stopWork joins every thread before destroy frees anything.
- [TEST] `src/ws/workspace_test.zig` Each case owns its workspace and scratch directory, steps the background work itself and tears both down under the testing allocator.
- [ARG] `src/ws/daemon.zig` One request owns one arena and one descriptor, closed when its thread ends. The lock file, control socket and mount belong to serve, which removes the mount in a child process before it stops the workspace. Request lines may hold a token and are wiped.
- [ARG] `src/ws/cli.zig` The process arena owns every reply until exit. A token is read from the environment or standard input and is never placed in an argument list.

```text
build.zig 619f45d89c97900ab4d57f12bb1c77c0e948eea5815ea6cb8aa03516afe58117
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
src/core/vfs.zig e2759f80d85865bc4096d0089a7442ced0ea78bca14ecd6d8d19f8f2db7623ea
src/ctl/server.zig 2b83fe5059d28e1e7abeda3c1caaeba5482a10ff250b28e0c08b8e6315f95e8b
src/disk_store.zig 0982d730e13427b9400e158f368e06f8d948c57a0ddd6fac4e786bb5f3b5bc71
src/fuse/linux.zig 53b1b2e587529aa8fa5790521ad84024605fd75b4961e49236c62c3844822d5c
src/fuse/mount_helper.zig 1b18da130bc36c9b144ff490255d0b4215a33666facd68eeecf1aec3b875eb96
src/fuzz.zig 1706dbacdcc832de26a20ad991d110c0557efd6ab67faafdd65bf24f7ae5ebcf
src/http_client.zig eedfa245aea9d18d89dba0469305286bc4440e6c8504acc420bde2e49b4010cb
src/hub_http.zig c69c6e9a56fe1360830ef5ef7466e4eb177bf135fdb838898b6baa45b223b662
src/ignore_oracle.zig 2dea66c938997f4493e44e630eba713bdd4755dbcc3ab479ca3fb5ae66efb7cf
src/local_snapshot.zig f84f5867c2afb0550d0884e88b92db07ed7d1bf00cce213ba24f3fc4b5ce60da
src/main.zig 5e3cd37ef175b9bfacecd970d5fd1b01a8844be2a75755bf291d1f13c9b4250d
src/nfs/server.zig c7dc6ff770ffabb38773404e63d9999528569c552902f5f5469dae4a6f82727d
src/root.zig b1db9b955fc1225d6ae0e309ed74afaccb8f02fa06953870a5164b6037ed4fa7
src/secret.zig 53ab12eb0a2ad4acd126c3fbb142b4093cbee2326479cdf34b2e4689f40b733b
src/wasm.zig e5f31bacdc3c5e1e868f0a6bd9e54cb7ac76a5a7a280c672375b339833856f86
src/ws/cache.zig ed3b44e77a20134c47653d6c46eb2cbdf6289d01f14baa1e0091bf0cf9b14863
src/ws/cli.zig c5517806c2c04d30899ce92c6ab37380bf5447f582cc4b72573bbb2cafe15d4b
src/ws/daemon.zig d158baa6e64f9d28ea2972cf064752b3a40dae11ac4dae92fce67fe4e3b37c64
src/ws/dedup.zig b75d99c49a03ceefcd7f2ac98e04ac4b7a64bbd613d763357ce14cbcd6c97d4f
src/ws/fetch.zig 91e7ad75aeec509c62285115027b47813c168a01225a4ea7019e1b82fb080fd3
src/ws/fs.zig 79b6415e154351e22032b72e2fbb9ed689eb8d420891915a15af140b56de1c63
src/ws/fs_test.zig 2c76b7f88a9ce60c0da7403a2ab8ac73e52c7acb41d6d56aa2292ddbb0f19780
src/ws/git.zig 318e61c9ab6d080cacdb3ad6ff4952e232aee3b0e268eec9df91096ca600682c
src/ws/hubapi.zig 3b2215c1f996dea809f929082404a3b8d0077da4a8e703157b60f834cd675cdd
src/ws/localgit.zig ff7bb2494291d3a30e75fefc0cc6b95df3b935faf786b7ea9e28be6360661097
src/ws/mod.zig d3ef23781bb728d2decfd9239f3eddbc84358d788348b0709ee365f6c49843cc
src/ws/mount.zig 8d040e6191ee1fbc98ec655d4920b87d1494959ad67c00f9f0ea3a137885e905
src/ws/nfs.zig e5928cffb5ceeed2ebae7dc63fbf9a331367c9512384ab485db59cb5daf68f1f
src/ws/scan.zig 058692a0d6bcd244e6b8589faefedafc642657287f68f8b265e89a81eea17d03
src/ws/sys.zig 2b42bd184c30e9a94419bd2a7508a839e87cf94d957befcdc9364b25973db13b
src/ws/tree.zig 50f124645c8d0fe35af3dec9daf27c1ff488550e1bb1268e633e86a913127ec4
src/ws/undo.zig 3ff6262d7c373d83b95e41b5de4df770fbc34bc96a6ea12f2ca93aead0695062
src/ws/workspace.zig ccdc6cbab4d19205cccd956b16f131d41d8df368fb2b812d031af4cf81fdac11
src/ws/workspace_test.zig c749a01f3849dcff995eaf5fea86fb3e22ec427bdf197359688ec46c7552a944
```
