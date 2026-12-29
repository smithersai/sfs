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
- [TEST] `src/core/copy.zig` The last copy releases the shared manifest, verified cache and slot tables. Upper entries retain interned bytes or disk slots until final removal. Each child owns its paths, link targets and initial identities. Exports borrow names and targets and own file bytes. Allocation failure tests cover cleanup.
- [TEST] `src/core/journal.zig` A bounded journal copies event paths and releases the event list and owned strings on teardown. Allocation loss marks the observation incomplete.
- [TEST] `src/local_snapshot.zig` Temporary directory names, source buffers and entries expire after traversal. Partial walks return acquired pins. Completed captures transfer manifest bytes and pins together to the caller.
- [TEST] `src/core/manifest.zig` Decode owns entries, string slab and indices until return. Allocation failure sweep exercises partial teardown. Views expire at deinit.
- [FUZZ] `src/core/overlay.zig` Upper map owns keys and staged content. Managed copies borrow their shared base and release a slot reference for each removed file. Replacing entries must release prior bytes or spill slots. Replay checks restored values. Freezing a fork transfers an independent manifest and writes its dirty blobs to the sink. Temporary path maps and entry buffers are released on exit.
- [TEST] `src/core/ignore.zig` Rules own a copy of the file text and the parsed rule slice. The set owns directory keys and rules until replacement, removal or teardown. An allocation failure sweep covers put. Queries borrow the set and never allocate.
- [ARG] `src/core/mod.zig` Reexports share module state and confer no ownership of imported objects. The shadow journal export likewise borrows the caller’s allocator.
- [TEST] `src/core/sim.zig` Simulation fixtures must outlive overlay references and release owned state after each run.
- [TEST] `src/core/unit_tests.zig` Testing allocator catches unreleased fixture and result buffers on test teardown. View fixtures use scoped VFS teardown and release caller-owned read buffers.
- [ARG] `src/core/vfs.zig` Mounted repositories own overlays. Inode and path references must expire before backing mount storage. A view consumes its lower manifest even on failure. Its journal, parent ID, overlay and optional copy state expire at discard or VFS teardown. Each copy retains the shared store independently of its parent.
- [TEST] `src/ctl/server.zig` Request buffer owns parsed slices through dispatch. Connection completion releases socket. Intent bytes must survive until durable publication. Local snapshot IDs, encoded manifests and per-file pins transfer together on registration. A retry releases the temporary result. State releases stored pins before cache shutdown. Copy creation transfers a decoded manifest to the VFS. Export frees temporary deltas after encoding their contents in the response.
- [FUZZ] `src/disk_store.zig` Spill slots belong to overlay entries. Bounded reads close descriptors on return and transfer successful buffers to caller. Atomic writes require file and parent sync. Pin counts protect active blobs from eviction. Failed pinned puts return the pin. Cache teardown releases the pin map.
- [FUZZ] `src/fuse/linux.zig` Packet fields borrow the request. Dispatch replies need independent storage until write completes. Device lifetime spans the dispatch loop. Observation borrows paths synchronously under the dispatch lock.
- [ARG] `src/fuse/mount_helper.zig` Child pidfd controls kill and reap. Reject paths close received rights. Only a proven source and mount ID authorize unmount. Close probe descriptors after statx.
- [FUZZ] `src/http_client.zig` Framing views borrow response bytes. Decoded body ownership crosses the client boundary and sockets must close on parse errors. The backend owns the Hub client and closes its pool before the cache. It borrows the actor and token, which the daemon wipes after it.
- [TEST] `src/hub_http.zig` Each request owns its head buffer, framer and connection. The connection closes or enters the pool on every exit, and only the decoded body transfers to the caller. The testing allocator covers loopback success, retry, timeout and cancel paths. Handshake secrets and the head buffer are wiped. By inspection only: a name lookup that outlives its caller frees its own C-allocated record, and system roots stay loaded until client teardown.
- [ARG] `src/main.zig` Daemon owns mount and listener lifetime. Shutdown waits for every worker before it tears down shared VFS state. When one is still busy at the deadline the process exits and frees nothing. Each worker closes its own descriptor and flags that it is done. Workers borrow the export path from the daemon's frame. Tokens outlive the daemon state and are wiped last. The local backend owns fork pins until the last discard or shutdown. State and VFS tear down before the backend and cache. The copy CLI owns the serialized request and releases the returned body after writing it.
- [FUZZ] `src/nfs/server.zig` RPC fields borrow record bytes. Reply storage must remain live through TCP writes and be reclaimed per request, including the denial written before dispatch. View exports validate a borrowed mount path and return handles backed by the inode table.
- [TEST] `src/secret.zig` The file is read into a stack buffer that is wiped on every exit, and closed by the function that opened it. The caller owns the copy and wipes it with discard.
- [ARG] `src/root.zig` Exporting server modules does not transfer ownership of daemon state or descriptors. Snapshot test imports own no persistent buffers. The workspace is compiled on macOS only.
- [ARG] `src/wasm.zig` Guest linear memory backs exported pointers. Host must respect release boundaries and reacquire views after memory growth.
- [ARG] `src/bench.zig` Encoded fixtures outlive timed decodes. Release temporary manifests and WAL buffers per iteration.
- [ARG] `src/ignore_oracle.zig` Input and verdict buffers live for the whole process. Each case releases its rule set before the next is read.
- [ARG] `src/fuzz.zig` Disk spill adapter borrows the store. Destroy replay overlays before store teardown and free oracle buffers independently. Workspace fuzzers remove their own directories.
- [TEST] `src/ws/sys.zig` Descriptors belong to the caller that opened them. Directory and bulk iterators (`DirIter`, `BulkIter`) and spawned children are released by deinit and wait. A killed child that is still in a system call after two seconds is left to the system. File reads return one owned slice.
- [FUZZ] `src/ws/tree.zig` A tree owns one block holding its `gitOrder`-sorted entries, names and index. The decoder owns partial levels until deinit and hands finished trees to the sink, which copies them.
- [TEST] `src/ws/cache.zig` The cache owns its directory descriptor, slot/LRU arrays, free list, in-flight `evicting` map and hash index, all freed at deinit. Contents cross to the caller as descriptors the caller closes; evicted paths unlink outside `mu` while tracked in `evicting`. Restart, corruption and eviction run under the testing allocator.
- [TEST] `src/ws/fetch.zig` A flight is freed by its completion, or by the background queue when that still names it. Stop joins every thread, then frees what either still names and fails its waiters. Waiters own their own contexts.
- [FUZZ] `src/ws/fs.zig` Root/project names live in the engine arena and per-branch inner nodes, names, child maps, hardlink maps, change logs and bounded 32-slot open write FD caches live on each branch until freeBranch or deinit. Directory state (including authoritative `local` entries), listings, change paths, trees, in-memory attribute files and pending folder requests are heap-owned and released by localDel, dropDir, freeGhost, freeBranch or deinit. Settled records identify nodes by `(branch_slot, node_id)` rather than raw pointers. Every returned descriptor is closed by the caller or returned to the branch cache.
- [FUZZ] `src/ws/fs_test.zig` The model owns every path and contents it holds. Each rig stops its threads and removes its own directory.
- [FUZZ] `src/ws/undo.zig` Parsed records borrow the log bytes. Undo holds no memory and closes each descriptor in the step that opened it.
- [ARG] `src/ws/localgit.zig` Idle `cat-file --batch` and `--batch-check` Git processes are pooled under a lock and waited for at deinit. An unhealthy one is reaped at once. Streamed `ls-tree` arenas and reply buffers are freed on every exit.
- [ARG] `src/ws/mod.zig` Reexports the workspace modules and owns nothing. Test imports run each module under the testing allocator.
- [FUZZ] `src/ws/nfs.zig` A request owns its bytes until answered; a parked one is handed to the fetcher and comes back through the queue exactly once. Connections are counted by the server and by each request. Read replies clamp allocation to remaining file bytes, and descriptors close or return to the branch write cache in the operation that borrowed them.
- [ARG] `src/ws/mount.zig` Arguments are built in stack buffers. The kernel mount table copy is freed after the search. The mount itself belongs to the caller until detach.
- [ARG] `src/ws/dedup.zig` The hash and bulk-sweep buffers are on the stack. Each settled file is one descriptor, closed by step. Sharded pool subdirectories close per bucket and temporary pool files are removed on every path that does not rename them into place.
- [ARG] `src/ws/git.zig` Git output is returned to the caller, who frees it; a failed run frees its own. IndexWriter owns its output, directory record and name buffers until deinit. Argument lists are freed after the child exits.
- [TEST] `src/ws/scan.zig` A result owns one arena that holds every list, bitset and path, freed by deinit or by the failed walk. Paths borrowed by the caller expire with it. Descriptors close in the step that opened them.
- [TEST] `src/ws/hubapi.zig` The client owns the sign-in token and wipes it at deinit. Each answer is parsed into the caller's arena, and a refusal is copied into fixed buffers. The testing allocator covers paths and refusals.
- [TEST] `src/ws/workspace.zig` Folders and interned text live in one arena until destroy, so background threads may keep them. Snapshots, issues and settled trash-size keys are freed on replacement, discard, restore or destroy. Iterative weighing uses a scoped arena and holds at most two directory descriptors; off-lock `pruneUndo` and `noteUse` close duplicated descriptors and unlink aborted temp logs on every exit. A cloud connection is counted and closed by its last user. stopWork joins every thread before destroy frees anything.
- [TEST] `src/ws/workspace_test.zig` Each case owns its workspace and scratch directory, steps the background work itself and tears both down under the testing allocator.
- [ARG] `src/ws/daemon.zig` One request owns one arena and one descriptor, closed when its thread ends. The lock file, control socket and mount belong to serve, which removes the mount in a child process before it stops the workspace. Request lines may hold a token and are wiped.
- [ARG] `src/ws/cli.zig` The process arena owns every reply until exit; `fsmonitor-query` resolves its control socket in stack buffers and closes the socket on exit. A token is read from the environment or standard input and is never placed in an argument list.

```text
build.zig 619f45d89c97900ab4d57f12bb1c77c0e948eea5815ea6cb8aa03516afe58117
scripts/fuse-helper-probe.zig e42218c7034ff63020dd2bd07bd3b2f69fecf80eaf0672f55f732047dd518c37
scripts/https-probe.zig 27aceae5c0fe64a7b36d8260a35b4c144cb2d1ec6399adcc5f76af9a2e1ae246
src/bench.zig bbf6304e797b3277069eb32c7af093e6868d0c7cda5d6c1e6a34a6a70a6775e8
src/core/copy.zig e409ef78df1745f4840a8c6a80a8e4c03cf267c17741970311fa775944de375e
src/core/ignore.zig fdddcd054a366b869c1490a27d5e921ba3a2f1084f5e8e60f7b2750223c4d114
src/core/journal.zig ce180346320950b39e43b2ab5a36aaadc9af368992ff3c5f125ab932bf026a87
src/core/manifest.zig 43fbcd0fb487ccaf9f5acd3f6021f861b7545e1f948e64a9bc387e35524ef63f
src/core/mod.zig a8a4aacc4f1e6504ce6cbb24b7679b1f13f91290736e5e4f4dc74cc039474671
src/core/overlay.zig 843060b5267c191b49581379ed63a2be70a86f666cdd0a7d69ecb0e8535eb875
src/core/sim.zig d4a38210efbc38b4cee8e18cf965c0a22b948702530ff9c569f209f2f8f0c8e3
src/core/unit_tests.zig 3e7d94f6f1ac3036e83780d555ae4ac1e8c33c710fdb6a4eaf5a23bd19938a04
src/core/vfs.zig a79772f3d8e0d619164157fc714ad79b5970522d23cf7cbe3e4ce869e15d81c6
src/ctl/server.zig 410c358950a2afd28598b211ffa4c598100315dc04233c5e015d009bd4971e62
src/disk_store.zig 0982d730e13427b9400e158f368e06f8d948c57a0ddd6fac4e786bb5f3b5bc71
src/fuse/linux.zig 53b1b2e587529aa8fa5790521ad84024605fd75b4961e49236c62c3844822d5c
src/fuse/mount_helper.zig 1b18da130bc36c9b144ff490255d0b4215a33666facd68eeecf1aec3b875eb96
src/fuzz.zig 1706dbacdcc832de26a20ad991d110c0557efd6ab67faafdd65bf24f7ae5ebcf
src/http_client.zig eedfa245aea9d18d89dba0469305286bc4440e6c8504acc420bde2e49b4010cb
src/hub_http.zig c69c6e9a56fe1360830ef5ef7466e4eb177bf135fdb838898b6baa45b223b662
src/ignore_oracle.zig 2dea66c938997f4493e44e630eba713bdd4755dbcc3ab479ca3fb5ae66efb7cf
src/local_snapshot.zig f84f5867c2afb0550d0884e88b92db07ed7d1bf00cce213ba24f3fc4b5ce60da
src/main.zig 6cd5a098168e73f1e8df3b7a6ba620fa4804a709c7b4e2dc42c20a1f884bebe2
src/nfs/server.zig c7dc6ff770ffabb38773404e63d9999528569c552902f5f5469dae4a6f82727d
src/root.zig b1db9b955fc1225d6ae0e309ed74afaccb8f02fa06953870a5164b6037ed4fa7
src/secret.zig 53ab12eb0a2ad4acd126c3fbb142b4093cbee2326479cdf34b2e4689f40b733b
src/wasm.zig e5f31bacdc3c5e1e868f0a6bd9e54cb7ac76a5a7a280c672375b339833856f86
src/ws/cache.zig 4ba23164df8c462ac4ac0eb8177ac78e5f82823120e12f9c7743955637b7e385
src/ws/cli.zig 927f46a3569b4f8a22d53aac86bfa92648d246a7d0d64570c82197705a9ff282
src/ws/daemon.zig c0e05a1451e9dd28a7b5cc148d691d7897ee1ae8277b1c11ef0cd6013d7eeed6
src/ws/dedup.zig aedfd0a2d349036f8c48d8ad9c6e5d63366c58e9e194db7475ba8285ed5e42f3
src/ws/fetch.zig 2089378908d47a0bfc22e642847148b1d719310bc278316712a8723bcf247eae
src/ws/fs.zig 370b20601c8226761b69064d13c1ff3a0b2478cb977ae85ea4d36a770e9811fe
src/ws/fs_test.zig 1541d98f14c7c46ffca713d6034995a8b5e9bf1d1ffa0a129eaf421f3a75f132
src/ws/git.zig a6d1e2791c28f3962b3aeee8c08c0b6514741134d1a17532b9535c57c86d7f63
src/ws/hubapi.zig 3b2215c1f996dea809f929082404a3b8d0077da4a8e703157b60f834cd675cdd
src/ws/localgit.zig 08cda5d97afc9a70a3840d91e5dc99e4320bf7761fbc30a1f72b0a5b2c0d74c3
src/ws/mod.zig d3ef23781bb728d2decfd9239f3eddbc84358d788348b0709ee365f6c49843cc
src/ws/mount.zig 5f6c807594eaaec72e6d413f8ca94255181b3730b00730da4271e8089aa77807
src/ws/nfs.zig 5062d3d4025a5d50e4019e9bd43f094793edf59dc76dca6d103eb6e2f36b442b
src/ws/scan.zig 782641ed4b8e86d2b392770faab5611302e3cc010ead21496cace2b097995880
src/ws/sys.zig 76d5aa5ce02cf4f7e7621f6f990e01728b08313f5ef9c77a926da8b88424768f
src/ws/tree.zig d94cff37a42184df4ce4b7c5656bf98e917b2c7d2a843535a440e5acae88d9cf
src/ws/undo.zig 3ff6262d7c373d83b95e41b5de4df770fbc34bc96a6ea12f2ca93aead0695062
src/ws/workspace.zig 90b0af6b23250f4bd5aa8948f8ad84160f1999b453b0ad7cfca30366940b50af
src/ws/workspace_test.zig 6b378cb97a31203b5d2c6d82001ec64887e13f1578c9e1cc19be66c8d2846544
```
