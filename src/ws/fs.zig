//! The union engine behind `~/s/<project>/<branch>/`.
//!
//! A branch shows a Git tree (the lower layer, fetched by object ID when something looks) under the
//! person's local changes (the upper layer). The upper layer is an ordinary directory, so a crash
//! loses nothing the operating system had, and it needs no log of file contents:
//!
//!   upper/<path>            a file, link or directory that exists locally, as itself
//!   upper/<dir>/.sfs-w.<n>  whiteout: the lower entry `n` is hidden
//!   upper/<dir>/.sfs-r.<n>  metadata-only entry: a symlink whose text names a Git object, so a
//!                           renamed, chmodded or re-dated lower file costs no download, and a
//!                           renamed lower directory costs one entry whatever its size
//!
//! Order of precedence for a name: local entry, then metadata-only entry, then (unless whited out)
//! the lower tree. A whiteout beside a local directory makes that directory opaque. Every operation
//! writes its steps so that a crash between any two leaves the old state, the new state, or both
//! names visible, never neither.
//!
//! Locking: every method runs under `mu` and none waits for a network. When contents or a listing
//! are missing the method changes nothing, names them in `need` and returns `error.Pending`; the
//! caller releases the lock, has the need met, and calls again.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fetch = @import("fetch.zig");
const cache_mod = @import("cache.zig");
const undo = @import("undo.zig");
const git = @import("git.zig");
const Oid = tree.Oid;

pub const Error = sys.Error || error{ Pending, Stale, OutOfMemory, Reserved };
/// Room for `.sfs-w.` in a 255-byte directory entry.
pub const max_name = 246;

pub const Attr = struct {
    kind: tree.Kind,
    mode: u32,
    nlink: u32 = 1,
    size: u64,
    used: u64,
    fileid: u64,
    mtime_ns: i64,
    ctime_ns: i64,
};

pub const Low = struct { kind: tree.Kind, mode: u32, size: u64, oid: Oid, mtime_ns: i64 };

pub const Project = struct {
    folder: []const u8,
    source: fetch.Source,
    node: *Node = undefined,
    fs: *Fs,
    trees_mu: sys.RwLock = .{},
    trees: std.AutoHashMapUnmanaged(Oid, *tree.Tree) = .{},
    /// Branches whose folder has been opened on this machine.
    branches: std.StringHashMapUnmanaged(*Branch) = .{},
    /// Folder names of branches that exist elsewhere. Naming one is free; using what is inside it
    /// opens it. The value says whether a listing shows it.
    elsewhere: std.StringHashMapUnmanaged(bool) = .{},
    /// Owned by the layer above.
    owner: ?*anyopaque = null,

    fn addTree(ctx: *anyopaque, oid: Oid, entries: []const tree.Entry, object: []const u8) error{OutOfMemory}!void {
        const self: *Project = @ptrCast(@alignCast(ctx));
        _ = object;
        const t = try tree.Tree.create(self.fs.gpa, oid, entries);
        self.trees_mu.wlock();
        defer self.trees_mu.wunlock();
        const gop = self.trees.getOrPut(self.fs.gpa, oid) catch |e| {
            t.deinit(self.fs.gpa);
            return e;
        };
        if (gop.found_existing) t.deinit(self.fs.gpa) else gop.value_ptr.* = t;
    }
};

/// Bounded LRU pool of open O_RDWR descriptors for recently created/written files in one branch.
/// Each descriptor is owned exclusively by either this cache or one active NFS operation.
pub const FdCache = struct {
    slots: [32]Slot = @splat(.{}),
    tick: u64 = 0,

    const Slot = struct { node_id: u64 = 0, fd: sys.Fd = -1, used: u64 = 0 };

    pub fn take(self: *FdCache, node_id: u64) ?sys.Fd {
        for (&self.slots) |*s| if (s.fd >= 0 and s.node_id == node_id) {
            const fd = s.fd;
            s.* = .{};
            return fd;
        };
        return null;
    }

    pub fn put(self: *FdCache, node_id: u64, fd: sys.Fd) void {
        self.tick += 1;
        // One slot for each file: `evict` must leave no second descriptor behind.
        self.evict(node_id);
        var victim = &self.slots[0];
        for (&self.slots) |*s| {
            if (s.fd < 0) {
                victim = s;
                break;
            }
            if (s.used < victim.used) victim = s;
        }
        if (victim.fd >= 0) sys.close(victim.fd);
        victim.* = .{ .node_id = node_id, .fd = fd, .used = self.tick };
    }

    pub fn evict(self: *FdCache, node_id: u64) void {
        for (&self.slots) |*s| if (s.fd >= 0 and s.node_id == node_id) {
            sys.close(s.fd);
            s.* = .{};
            return;
        };
    }

    pub fn evictAll(self: *FdCache) void {
        for (&self.slots) |*s| if (s.fd >= 0) {
            sys.close(s.fd);
            s.* = .{};
        };
    }
};

pub const Branch = struct {
    /// Per-branch lock, always acquired after `Fs.mu.rlock()` (and never needed under `Fs.mu.wlock()`).
    mu: sys.Lock = .{},
    /// Monotonic 1-based slot index in `Fs.slots`; encoded in high 32 bits of inner node handles.
    slot: u32 = 0,
    folder: []const u8,
    project: *Project,
    node: *Node = undefined,
    /// Holds upper/, removed/, tmp/, undo.log.
    dir: sys.Fd,
    upper: sys.Fd,
    removed: sys.Fd,
    tmp: sys.Fd,
    log: sys.Fd,
    /// Tracked length of `undo.log`, avoiding `fstat(b.log)` before every undo record.
    log_size: i64 = 0,
    base: ?Oid,
    base_time_ns: i64,
    /// Times of base paths that changed when the base moved. Every other path keeps its time.
    times: std.StringHashMapUnmanaged(i64) = .{},
    owner: ?*anyopaque = null,
    /// The tree whose complete listing `buildIndex` has already asked for.
    listed: ?Oid = null,
    /// When a program last did more than ask for attributes here.
    used_ms: std.atomic.Value(i64) = .init(0),

    /// Per-branch inner nodes, child map, name arena, and intra-branch hardlink tracking.
    arena: std.heap.ArenaAllocator,
    nodes: std.ArrayListUnmanaged(*Node) = .empty,
    kids: std.HashMapUnmanaged(KidKey, *Node, KidContext, 80) = .{},
    linked: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    twins: std.AutoHashMapUnmanaged(u64, std.ArrayListUnmanaged(*Node)) = .empty,
    fd_cache: FdCache = .{},

    clock: u64 = 1,
    /// Incremented only on real mutations, never on read-only `changesSince` queries.
    edit_clock: u64 = 1,
    /// Counts what takes or gives space without being an edit: copies dropped, files shared.
    space_clock: u64 = 0,
    /// Clock when someone last asked what changed; a file noted since then need not be noted again.
    asked: u64 = 0,
    changes: std.StringHashMapUnmanaged(u64) = .{},
    /// Chronological tail of change records for O(changed) `changesSince` answers.
    change_log: std.ArrayListUnmanaged(ChangeRec) = .empty,
    change_log_floor: u64 = 0,
    /// Changes at or before this clock are no longer listed one by one.
    forgotten: u64 = 0,

    /// Some local file here has, or had, more than one name.
    links: bool = false,

    next_removed: u64 = 1,
    last_kind: undo.Kind = .mark,
    scan: Scan = .{},

    const ChangeRec = struct { clock: u64, key: []const u8 };

    const Scan = struct {
        recent: [4]?*Node = @splat(null),
        next: usize = 0,
        last_ms: i64 = 0,
        stack: std.ArrayListUnmanaged(Level) = .empty,
        const Level = struct { t: *tree.Tree, i: usize };
    };
};

const DirState = struct {
    lower: ?*tree.Tree,
    ctl: std.StringHashMapUnmanaged(Ctl) = .{},
    /// Authoritative map of non-control local entries on disk (folded key -> stored spelling + kind).
    /// Eliminates negative-lookup `fstatat`, `getattrlistat`, and disk `DirIter` scans in `list()`.
    local: std.StringHashMapUnmanaged(LocalEnt) = .{},
    native: bool,
    listing: ?[]Item = null,
    const Ctl = struct {
        white: bool = false,
        ref: ?Low = null,
        /// How the metadata-only entry is spelled; the map's key may be folded.
        spelled: []const u8 = "",
    };
    const LocalEnt = struct {
        spelled: []const u8,
        kind: u8,
    };
};

pub const Item = struct { cookie: u64, name: []const u8 };

pub const Node = struct {
    id: u64,
    parent: ?*Node,
    name: []const u8,
    kind: enum { root, project, branch, inner },
    project: ?*Project = null,
    branch: ?*Branch = null,
    ds: ?*DirState = null,
    dead: bool = false,
    /// Cached `isRegenerated` bit so hot write/delete/commit paths avoid walking parents.
    regen: enum(u2) { unknown, no, yes } = .unknown,
    /// When this `._name` file was made, until somebody writes to it. See `awaitsContents`.
    bare_ms: i64 = 0,
    /// True once this node was observed with `nlink > 1`.
    is_linked: bool = false,
    noted: u64 = 0,
    ghost: ?*Ghost = null,
    /// What `stat` last said about the local entry. Only this daemon changes local entries, so it
    /// holds until one of the methods below changes the entry. Never kept for files with several
    /// names, whose attributes also change through the others.
    st: ?sys.Stat = null,
    /// When contents last changed, and how many writes are under way.
    written_ms: i64 = 0,
    writers: u32 = 0,
    settling: bool = false,
    /// The change time to report while the stored one is `real`: sharing blocks is not a change.
    ctime: struct { real: i64 = 0, shown: i64 = 0 } = .{},
};

/// An extended-attribute file (`._name`) beside a regenerated file. macOS writes one for every file
/// any program creates, so these live in memory: the attributes work, and end with the daemon.
const Ghost = struct {
    size: u64 = 0,
    mode: u32 = 0o644,
    time_ns: i64,
    /// Contents without trailing zeros.
    data: std.ArrayListUnmanaged(u8) = .empty,

    const max = 64 << 10;
};

const KidKey = struct { parent: u64, name: []const u8 };
const KidContext = struct {
    pub fn hash(_: KidContext, k: KidKey) u64 {
        return std.hash.Wyhash.hash(k.parent, k.name);
    }
    pub fn eql(_: KidContext, a: KidKey, b: KidKey) bool {
        return a.parent == b.parent and std.mem.eql(u8, a.name, b.name);
    }
};

pub const Hooks = struct {
    ctx: *anyopaque,
    /// Put a branch folder in place with `addBranch`. Runs on a fetch thread without the lock and may
    /// be slow. With `create` the branch must not exist anywhere yet; without, it must.
    make_branch: *const fn (ctx: *anyopaque, project: *Project, folder: []const u8, create: bool) Error!void,
    /// Someone named a branch nobody knows. Called under the lock; must be quick.
    unknown_branch: *const fn (ctx: *anyopaque, project: *Project, folder: []const u8) void,
    /// The branch folder is empty and being removed. Called under the lock; must be quick.
    put_away: *const fn (ctx: *anyopaque, branch: *Branch) Error!void,
    /// Called under the lock before `.git` is read; may return Pending through `Fs.need`.
    git_wanted: *const fn (ctx: *anyopaque, branch: *Branch) Error!void,
    /// Contents about to be edited: keep the original where Git can find it.
    keep_original: *const fn (ctx: *anyopaque, project: *Project, oid: Oid) void,
};

pub const Child = struct {
    /// The name as stored, which may differ from the name asked for in case only.
    name: []const u8,
    up: ?sys.Stat = null,
    low: ?Low = null,
    /// The lower tree has this name, hidden or not.
    in_tree: bool = false,
    white: bool = false,
    ref: bool = false,
    ghost: ?*Ghost = null,

    pub fn visible(self: *const Child) bool {
        return self.up != null or self.low != null or self.ghost != null;
    }
    pub fn kind(self: *const Child) tree.Kind {
        if (self.ghost != null) return .file;
        if (self.up) |st| return kindOf(st);
        return if (self.low.?.kind == .submodule) .dir else self.low.?.kind;
    }
};

fn kindOf(st: sys.Stat) tree.Kind {
    return switch (st.mode & c.S.IFMT) {
        c.S.IFDIR => .dir,
        c.S.IFLNK => .symlink,
        else => .file,
    };
}

/// Names tools give to content they can make again. Whether a folder is one also depends on where it
/// is; see `Fs.generated`.
pub fn isScratchName(name: []const u8) bool {
    const names = [_][]const u8{ "node_modules", ".next", ".turbo", ".zig-cache", "zig-cache", "zig-out", "target", "__pycache__", ".venv", ".parcel-cache" };
    for (names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// Files the operating system scatters. Kept locally, never part of a commit.
pub fn isNoiseName(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "._") or std.mem.startsWith(u8, name, ".nfs.") or std.mem.eql(u8, name, ".DS_Store");
}

fn isControlName(name: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(name, ".sfs-");
}

fn isAscii(s: []const u8) bool {
    for (s) |ch| if (ch >= 0x80) return false;
    return true;
}

pub const PathBuf = [c.PATH_MAX]u8;

/// Thread-local fetch need set whenever any engine method returns `error.Pending`, so concurrent
/// branches never overwrite each other's pending need.
threadlocal var tls_need: fetch.Need = undefined;

pub const Fs = struct {
    gpa: std.mem.Allocator,
    mu: sys.RwLock = .{},
    cache: *cache_mod.BlobCache,
    fetcher: *fetch.Fetcher,
    hooks: Hooks,
    /// Distinguishes this run's file handles from an earlier run's.
    session: u64,
    fold_case: bool,
    /// This engine ends before the fetcher does, so it asks for nothing it does not wait for.
    brief: bool = false,
    start_ns: i64,
    arena: std.heap.ArenaAllocator,
    /// Global nodes only: `.root`, `.project`, `.branch` (ids `2..`).
    nodes: std.ArrayListUnmanaged(*Node) = .empty,
    /// Children of `.root` and `.project` nodes. Inner branch children live in `Branch.kids`.
    kids: std.HashMapUnmanaged(KidKey, *Node, KidContext, 80) = .{},
    /// Open branches indexed by `b.slot - 1`. Slots are never reused so stale handles fail fast.
    slots: std.ArrayListUnmanaged(?*Branch) = .empty,
    projects: std.StringHashMapUnmanaged(*Project) = .{},
    virtual_ns: i64,
    making: std.StringHashMapUnmanaged(*Making) = .{},
    /// The clock the last opened folder started from; see `addBranch`.
    epoch: u64 = 0,
    /// Files written since `Dedup` last looked, oldest first from `settled_at`.
    settling_mu: sys.Lock = .{},
    settling: std.ArrayListUnmanaged(SettleItem) = .empty,
    settled_at: usize = 0,

    const SettleItem = struct { branch_slot: u32, node_id: u64 };

    pub fn pendingNeed(_: *const Fs) fetch.Need {
        return tls_need;
    }

    pub fn slotBranch(self: *const Fs, slot: u32) ?*Branch {
        if (slot == 0 or slot > self.slots.items.len) return null;
        return self.slots.items[slot - 1];
    }

    /// Resolve the owning branch for a file handle `id`, or null for root/project/unopened branch.
    /// Caller must hold `self.mu.rlock()` or `self.mu.wlock()`.
    pub fn branchForHandle(self: *const Fs, id: u64) ?*Branch {
        const slot: u32 = @intCast(id >> 32);
        if (slot > 0) return self.slotBranch(slot);
        if (id < 2 or id - 2 >= self.nodes.items.len) return null;
        const n = self.nodes.items[id - 2];
        if (n.dead or n.kind != .branch) return null;
        return n.branch;
    }

    /// Pick a valid or near-valid handle ID for fuzzing across global and branch-local nodes.
    pub fn fuzzHandleId(self: *const Fs, rand: std.Random) u64 {
        if (self.slots.items.len > 0 and rand.uintLessThan(u8, 4) != 0) {
            const si = rand.uintLessThan(usize, self.slots.items.len);
            if (self.slots.items[si]) |b| {
                const local = rand.uintLessThan(u64, b.nodes.items.len + 2);
                return (@as(u64, b.slot) << 32) | local;
            }
        }
        return rand.uintLessThan(u64, self.nodes.items.len + 4);
    }

    /// One request to put a branch folder in place, shared by everyone waiting for it.
    const Making = struct {
        fs: *Fs,
        project: *Project,
        folder: []const u8,
        create: bool,
        /// Guarded by `mu`.
        done: bool = false,
        failure: ?Error = null,

        fn run(ctx: *anyopaque, _: usize) fetch.Error!void {
            const m: *Making = @ptrCast(@alignCast(ctx));
            const failure: ?Error = if (m.fs.hooks.make_branch(m.fs.hooks.ctx, m.project, m.folder, m.create)) null else |e| e;
            m.fs.mu.wlock();
            defer m.fs.mu.wunlock();
            m.failure = failure;
            m.done = true;
        }
    };

    pub fn init(gpa: std.mem.Allocator, cache: *cache_mod.BlobCache, fetcher: *fetch.Fetcher, hooks: Hooks, fold_case: bool) !*Fs {
        const self = try gpa.create(Fs);
        const now = sys.nowNs();
        self.* = .{ .gpa = gpa, .cache = cache, .fetcher = fetcher, .hooks = hooks, .session = sys.randomU64() | 1, .fold_case = fold_case, .start_ns = now, .virtual_ns = now, .arena = std.heap.ArenaAllocator.init(gpa) };
        _ = try self.newNode(null, "", .root);
        return self;
    }

    pub fn deinit(self: *Fs) void {
        for (self.nodes.items) |n| {
            self.dropDir(n);
            self.freeGhost(n);
        }
        var it = self.projects.valueIterator();
        while (it.next()) |pp| {
            const p = pp.*;
            var bt = p.branches.valueIterator();
            while (bt.next()) |b| self.freeBranch(b.*);
            p.branches.deinit(self.gpa);
            var ei = p.elsewhere.keyIterator();
            while (ei.next()) |k| self.gpa.free(k.*);
            p.elsewhere.deinit(self.gpa);
            var tt = p.trees.valueIterator();
            while (tt.next()) |t| t.*.deinit(self.gpa);
            p.trees.deinit(self.gpa);
            self.gpa.destroy(p);
        }
        self.projects.deinit(self.gpa);
        self.making.deinit(self.gpa);
        self.settling.deinit(self.gpa);
        self.slots.deinit(self.gpa);
        self.nodes.deinit(self.gpa);
        self.kids.deinit(self.gpa);
        self.arena.deinit();
        self.gpa.destroy(self);
    }

    fn freeBranch(self: *Fs, b: *Branch) void {
        b.fd_cache.evictAll();
        for (b.nodes.items) |n| {
            self.dropDir(n);
            self.freeGhost(n);
        }
        for ([_]sys.Fd{ b.upper, b.removed, b.tmp, b.log, b.dir }) |fd| sys.close(fd);
        var it = b.changes.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        b.changes.deinit(self.gpa);
        b.change_log.deinit(self.gpa);
        var ti = b.times.keyIterator();
        while (ti.next()) |k| self.gpa.free(k.*);
        b.times.deinit(self.gpa);
        b.scan.stack.deinit(self.gpa);
        b.nodes.deinit(self.gpa);
        b.kids.deinit(self.gpa);
        b.linked.deinit(self.gpa);
        var tw = b.twins.valueIterator();
        while (tw.next()) |l| l.deinit(self.gpa);
        b.twins.deinit(self.gpa);
        b.arena.deinit();
        self.gpa.destroy(b);
    }

    // -----------------------------------------------------------------------------------------
    // Nodes

    fn kidsOf(self: *Fs, parent: *const Node) *std.HashMapUnmanaged(KidKey, *Node, KidContext, 80) {
        return if (parent.branch) |b| &b.kids else &self.kids;
    }

    fn newNode(self: *Fs, parent: ?*Node, name: []const u8, kind: @FieldType(Node, "kind")) error{OutOfMemory}!*Node {
        if (kind == .inner) {
            const p = parent.?;
            const b = p.branch.?;
            const a = b.arena.allocator();
            const n = try a.create(Node);
            const id: u64 = (@as(u64, b.slot) << 32) | @as(u64, @intCast(b.nodes.items.len));
            n.* = .{ .id = id, .parent = p, .name = try a.dupe(u8, name), .kind = .inner, .project = p.project, .branch = b };
            try b.nodes.append(self.gpa, n);
            errdefer b.nodes.items.len -= 1;
            try b.kids.put(self.gpa, .{ .parent = p.id, .name = n.name }, n);
            return n;
        }
        const a = self.arena.allocator();
        const n = try a.create(Node);
        n.* = .{ .id = self.nodes.items.len + 2, .parent = parent, .name = try a.dupe(u8, name), .kind = kind };
        if (parent) |p| {
            n.project = p.project;
            n.branch = p.branch;
        }
        try self.nodes.append(self.gpa, n);
        errdefer self.nodes.items.len -= 1;
        if (parent) |p| try self.kids.put(self.gpa, .{ .parent = p.id, .name = n.name }, n);
        return n;
    }

    pub fn root(self: *Fs) *Node {
        return self.nodes.items[0];
    }

    pub fn node(self: *Fs, id: u64) Error!*Node {
        const slot: u32 = @intCast(id >> 32);
        const n = if (slot == 0) blk: {
            if (id < 2 or id - 2 >= self.nodes.items.len) return error.Stale;
            break :blk self.nodes.items[id - 2];
        } else blk: {
            const b = self.slotBranch(slot) orelse return error.Stale;
            const local: usize = @intCast(id & 0xffff_ffff);
            if (local >= b.nodes.items.len) return error.Stale;
            break :blk b.nodes.items[local];
        };
        var p: ?*Node = n;
        while (p) |x| : (p = x.parent) if (x.dead) return error.Stale;
        return n;
    }

    pub fn intern(self: *Fs, parent: *Node, name: []const u8) Error!*Node {
        if (self.kidsOf(parent).get(.{ .parent = parent.id, .name = name })) |n| return n;
        return self.newNode(parent, name, .inner);
    }

    fn forget(self: *Fs, parent: *Node, name: []const u8) void {
        if (self.kidsOf(parent).fetchRemove(.{ .parent = parent.id, .name = name })) |kv| {
            if (kv.value.branch) |b| b.fd_cache.evict(kv.value.id);
            kv.value.dead = true;
            self.freeGhost(kv.value);
        }
    }

    fn freeGhost(self: *Fs, n: *Node) void {
        const g = n.ghost orelse return;
        g.data.deinit(self.gpa);
        self.gpa.destroy(g);
        n.ghost = null;
    }

    fn dropDir(self: *Fs, n: *Node) void {
        const ds = n.ds orelse return;
        self.dropListing(ds);
        var it = ds.ctl.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        ds.ctl.deinit(self.gpa);
        var li = ds.local.iterator();
        while (li.next()) |kv| {
            self.gpa.free(kv.key_ptr.*);
            self.gpa.free(kv.value_ptr.spelled);
        }
        ds.local.deinit(self.gpa);
        self.gpa.destroy(ds);
        n.ds = null;
    }

    fn localPut(self: *Fs, dir: *Node, ds: *DirState, name: []const u8, kind: u8) void {
        if (!ds.native) return;
        var kb: [256]u8 = undefined;
        const key = self.foldKey(&kb, name);
        if (ds.local.getPtr(key)) |ent| {
            if (!std.mem.eql(u8, ent.spelled, name)) {
                const sp = self.gpa.dupe(u8, name) catch {
                    self.dropDir(dir);
                    return;
                };
                self.gpa.free(ent.spelled);
                ent.spelled = sp;
            }
            ent.kind = kind;
            return;
        }
        const k = self.gpa.dupe(u8, key) catch {
            self.dropDir(dir);
            return;
        };
        const sp = self.gpa.dupe(u8, name) catch {
            self.gpa.free(k);
            self.dropDir(dir);
            return;
        };
        ds.local.put(self.gpa, k, .{ .spelled = sp, .kind = kind }) catch {
            self.gpa.free(k);
            self.gpa.free(sp);
            self.dropDir(dir);
        };
    }

    fn localDel(self: *Fs, dir: *Node, name: []const u8) void {
        const ds = dir.ds orelse return;
        if (!ds.native) return;
        var kb: [256]u8 = undefined;
        if (ds.local.fetchRemove(self.foldKey(&kb, name))) |kv| {
            self.gpa.free(kv.key);
            self.gpa.free(kv.value.spelled);
        } else if (!isAscii(name)) {
            // The volume knows more spellings of a name than the map does, so this one may stand
            // there under another. Only the disk can tell.
            self.dropDir(dir);
        }
    }

    fn dropListing(self: *Fs, ds: *DirState) void {
        const l = ds.listing orelse return;
        for (l) |i| self.gpa.free(i.name);
        self.gpa.free(l);
        ds.listing = null;
    }

    /// Path below the branch folder, "" for the folder itself.
    pub fn relPath(n: *const Node, buf: []u8) Error![]const u8 {
        var at = buf.len;
        var p = n;
        while (p.kind == .inner) : (p = p.parent.?) {
            if (at != buf.len) {
                if (at == 0) return error.NameTooLong;
                at -= 1;
                buf[at] = '/';
            }
            if (at < p.name.len) return error.NameTooLong;
            at -= p.name.len;
            @memcpy(buf[at..][0..p.name.len], p.name);
        }
        return buf[at..];
    }

    pub fn childPath(dir: *const Node, prefix: []const u8, name: []const u8, buf: *PathBuf) Error![:0]const u8 {
        var tmp: PathBuf = undefined;
        const d = try relPath(dir, &tmp);
        return std.fmt.bufPrintSentinel(buf, "{s}{s}{s}{s}", .{ d, if (d.len > 0) "/" else "", prefix, name }, 0) catch error.NameTooLong;
    }

    /// Regenerated content: `dir/name` has a tool's name and the project does not keep it itself. Such
    /// content is really deleted, not kept for undo, and it never ends a deletion run. Needs the lock.
    fn generated(dir: *const Node, name: []const u8) bool {
        if (!isScratchName(name)) return false;
        const target = std.mem.eql(u8, name, "target");
        // Not known counts as somebody's work.
        const ds = dir.ds orelse return false;
        const t = ds.lower orelse return !target;
        if (t.get(name, true) != null) return false;
        // Anyone may call a folder `target`. Beside these files it is a build's.
        if (target) for ([_][]const u8{ "Cargo.toml", "pom.xml", "build.sbt" }) |x| {
            if (t.get(x, false) != null) return true;
        } else return false;
        return true;
    }

    /// Nothing here needs to survive a power failure, and nothing here is worth an attribute file.
    /// Needs the branch lock.
    pub fn isRegenerated(n: *Node) bool {
        if (n.regen != .unknown) return n.regen == .yes;
        var p: *const Node = n;
        var yes = false;
        var known = true;
        while (p.kind == .inner) : (p = p.parent.?) {
            if (p.parent.?.ds == null and isScratchName(p.name)) known = false; // `generated` guesses
            if (p.regen != .unknown) {
                yes = p.regen == .yes;
                break;
            }
            if (generated(p.parent.?, p.name)) {
                yes = true;
                break;
            }
        }
        if (yes or known) n.regen = if (yes) .yes else .no;
        return yes;
    }

    /// True below a directory of regenerated files, and for noise files.
    fn isScratch(dir: *Node, name: []const u8) bool {
        return isNoiseName(name) or generated(dir, name) or isRegenerated(dir);
    }

    // -----------------------------------------------------------------------------------------
    // Resolving names

    pub fn getTree(self: *Fs, p: *Project, oid: Oid) Error!*tree.Tree {
        _ = self;
        p.trees_mu.rlock();
        const found = p.trees.get(oid);
        p.trees_mu.runlock();
        if (found) |t| return t;
        tls_need = .{ .tree = .{ .src = &p.source, .oid = oid } };
        return error.Pending;
    }

    fn foldKey(self: *const Fs, buf: *[256]u8, name: []const u8) []const u8 {
        if (!self.fold_case or name.len > buf.len) return name;
        return std.ascii.lowerString(buf, name);
    }

    fn dirState(self: *Fs, n: *Node) Error!*DirState {
        if (n.ds) |ds| return ds;
        const b = try self.inside(n);
        var lower: ?*tree.Tree = null;
        var native = true;
        if (n.kind == .branch) {
            if (b.base) |t| lower = try self.getTree(b.project, t);
        } else {
            const ch = try self.resolve(n.parent.?, n.name);
            if (!ch.visible()) return error.Stale;
            if (ch.kind() != .dir) return error.NotDir;
            native = ch.up != null;
            if (ch.low) |l| if (l.kind == .dir) {
                lower = try self.getTree(b.project, l.oid);
            };
        }
        const ds = try self.gpa.create(DirState);
        ds.* = .{ .lower = lower, .native = native };
        n.ds = ds;
        errdefer self.dropDir(n);
        if (native) {
            var buf: PathBuf = undefined;
            const p = try relPath(n, buf[0 .. buf.len - 1]);
            buf[buf.len - 1] = 0;
            const path: [:0]const u8 = if (p.len == 0) "." else buf[buf.len - 1 - p.len .. buf.len - 1 :0];
            var it = try sys.DirIter.init(b.upper, path);
            defer it.deinit();
            while (it.next()) |e| {
                if (std.mem.startsWith(u8, e.name, undo.white_prefix)) {
                    (try self.ctlPtr(ds, e.name[undo.white_prefix.len..])).white = true;
                } else if (std.mem.startsWith(u8, e.name, undo.ref_prefix)) {
                    const name = e.name[undo.ref_prefix.len..];
                    var pb: PathBuf = undefined;
                    var tb: [256]u8 = undefined;
                    const text = try sys.readlink(b.upper, try childPath(n, undo.ref_prefix, name, &pb), &tb);
                    const ctl = try self.ctlPtr(ds, name);
                    ctl.ref = parseRef(text) orelse return error.Io;
                    ctl.spelled = try b.arena.allocator().dupe(u8, name);
                } else if (!isControlName(e.name)) {
                    var kb: [256]u8 = undefined;
                    const key = self.foldKey(&kb, e.name);
                    const gop = try ds.local.getOrPut(self.gpa, key);
                    if (!gop.found_existing) {
                        gop.key_ptr.* = try self.gpa.dupe(u8, key);
                        errdefer {
                            self.gpa.free(gop.key_ptr.*);
                            ds.local.removeByPtr(gop.key_ptr);
                        }
                        gop.value_ptr.* = .{ .spelled = try self.gpa.dupe(u8, e.name), .kind = e.kind };
                    }
                }
            }
        }
        return ds;
    }

    fn baseTime(b: *const Branch, dir: *const Node, name: []const u8) Error!i64 {
        if (b.times.count() == 0) return b.base_time_ns;
        var pb: PathBuf = undefined;
        return b.times.get(try childPath(dir, "", name, &pb)) orelse b.base_time_ns;
    }

    fn ctlPtr(self: *Fs, ds: *DirState, name: []const u8) Error!*DirState.Ctl {
        var kb: [256]u8 = undefined;
        const key = self.foldKey(&kb, name);
        const gop = try ds.ctl.getOrPut(self.gpa, key);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
            gop.key_ptr.* = self.gpa.dupe(u8, key) catch |e| {
                ds.ctl.removeByPtr(gop.key_ptr);
                return e;
            };
        }
        return gop.value_ptr;
    }

    fn formatRef(buf: *[128]u8, l: Low) [:0]const u8 {
        const hex = tree.oidHex(l.oid);
        return std.fmt.bufPrintSentinel(buf, "{d}:{o}:{d}:{s}:{d}", .{ @backingInt(l.kind), l.mode, l.size, &hex, l.mtime_ns }, 0) catch unreachable;
    }

    pub fn parseRef(text: []const u8) ?Low {
        var it = std.mem.splitScalar(u8, text, ':');
        const k = std.fmt.parseInt(u8, it.next() orelse return null, 10) catch return null;
        if (k < 1 or k > 4) return null;
        const mode = std.fmt.parseInt(u32, it.next() orelse return null, 8) catch return null;
        const size = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
        const oid = tree.parseOid(it.next() orelse return null) orelse return null;
        const mtime = std.fmt.parseInt(i64, it.next() orelse return null, 10) catch return null;
        if (it.next() != null) return null;
        return .{ .kind = @fromBackingInt(k), .mode = mode, .size = size, .oid = oid, .mtime_ns = mtime };
    }

    pub fn resolve(self: *Fs, dir: *Node, name: []const u8) Error!Child {
        var out = Child{ .name = name };
        if (isControlName(name) or name.len > max_name) return out;
        const b = try self.inside(dir);
        if (std.mem.startsWith(u8, name, "._")) if (b.kids.get(.{ .parent = dir.id, .name = name })) |k| if (k.ghost) |g| {
            out.ghost = g;
            return out;
        };
        const ds = try self.dirState(dir);
        var kb: [256]u8 = undefined;
        const key = if (ds.ctl.count() > 0 or ds.native) self.foldKey(&kb, name) else name;
        const ctl: DirState.Ctl = if (ds.ctl.count() == 0) .{} else ds.ctl.get(key) orelse .{};
        if (ds.lower) |t| if (t.get(name, self.fold_case)) |e| {
            out.in_tree = true;
            if (!ctl.white) {
                out.name = e.name;
                const perm: u32 = switch (e.kind) {
                    .file => if (e.mode & 0o111 != 0) 0o755 else 0o644,
                    .symlink => 0o777,
                    else => 0o755,
                };
                out.low = .{ .kind = e.kind, .mode = perm, .size = e.size, .oid = e.oid, .mtime_ns = try baseTime(b, dir, e.name) };
            }
        };
        out.white = ctl.white;
        if (ctl.ref) |r| {
            out.ref = true;
            out.name = ctl.spelled;
            out.low = r;
        }
        if (ds.native) {
            // The spelling on disk comes first, known or not: two spellings would be two nodes, each
            // with a size of its own. `local` knows every name whose case it can compare.
            const ascii = isAscii(name);
            const loc = if (ascii) ds.local.get(key) else null;
            if (loc) |l| out.name = l.spelled;
            if (!ascii or loc != null) {
                const stored = if (loc) |l| l.spelled else name;
                const known = b.kids.get(.{ .parent = dir.id, .name = stored });
                out.up = if (known) |k| k.st else null;
                if (out.up == null) {
                    var pb: PathBuf = undefined;
                    if (sys.stat(b.upper, try childPath(dir, "", stored, &pb))) |st| {
                        out.up = st;
                        if (known) |k| remember(k, st);
                    } else |e| switch (e) {
                        error.NotFound, error.NotDir => {},
                        else => return e,
                    }
                }
            }
            if (out.up) |st| if (kindOf(st) != .dir or (out.low != null and out.low.?.kind != .dir)) {
                out.low = null;
            };
        }
        return out;
    }

    fn remember(n: *Node, st: sys.Stat) void {
        if (kindOf(st) == .file and st.nlink > 1) {
            n.st = null;
            n.is_linked = true;
            if (n.branch) |b| b.links = true;
        } else {
            n.st = st;
        }
    }

    fn attrOf(self: *Fs, n: *Node, ch: *const Child) Attr {
        if (ch.ghost) |g| return .{ .kind = .file, .mode = g.mode, .size = g.size, .used = 0, .fileid = n.id, .mtime_ns = g.time_ns, .ctime_ns = g.time_ns };
        if (ch.up) |st| {
            const kind = kindOf(st);
            var id = n.id;
            if (kind == .file and st.nlink > 1) {
                n.is_linked = true;
                if (n.branch) |b| {
                    b.links = true;
                    if (b.linked.getOrPut(self.gpa, st.ino)) |gop| {
                        if (!gop.found_existing) gop.value_ptr.* = id;
                        id = gop.value_ptr.*;
                    } else |_| {}
                }
            }
            return .{
                .kind = kind,
                .mode = @as(u32, st.mode) & 0o7777,
                .nlink = if (kind == .dir) 1 else @intCast(@min(st.nlink, 1 << 30)),
                .size = @intCast(@max(st.size, 0)),
                .used = @as(u64, @intCast(@max(st.blocks, 0))) * 512,
                .fileid = id,
                .mtime_ns = sys.specToNs(st.mtimespec),
                .ctime_ns = if (n.ctime.real == sys.specToNs(st.ctimespec)) n.ctime.shown else sys.specToNs(st.ctimespec),
            };
        }
        const l = ch.low.?;
        const dir = l.kind == .dir or l.kind == .submodule;
        return .{
            .kind = if (dir) .dir else l.kind,
            .mode = l.mode & 0o7777,
            .size = if (dir) 128 else l.size,
            .used = if (dir) 0 else (l.size + 511) & ~@as(u64, 511),
            .fileid = n.id,
            .mtime_ns = l.mtime_ns,
            .ctime_ns = l.mtime_ns,
        };
    }

    pub fn attr(self: *Fs, n: *Node) Error!Attr {
        switch (n.kind) {
            .root, .project => return .{ .kind = .dir, .mode = 0o700, .size = 128, .used = 0, .fileid = n.id, .mtime_ns = self.virtual_ns, .ctime_ns = self.virtual_ns },
            .branch => {
                // Known, not opened: `ls -l`, Finder and `find` may ask about every branch there is.
                if (n.branch == null) return .{ .kind = .dir, .mode = 0o755, .size = 128, .used = 0, .fileid = n.id, .mtime_ns = self.start_ns, .ctime_ns = self.start_ns };
                if (n.st == null) n.st = try sys.fstat(n.branch.?.upper);
                return self.attrOf(n, &.{ .name = "", .up = n.st });
            },
            .inner => {
                const ch = try self.resolve(n.parent.?, n.name);
                if (!ch.visible()) return error.Stale;
                return self.attrOf(n, &ch);
            },
        }
    }

    /// The stored spelling of a local name on a volume that ignores case.
    fn storedName(self: *Fs, b: *Branch, path: [:0]const u8, name: []const u8, buf: *[1024]u8) []const u8 {
        if (!self.fold_case and isAscii(name)) return name;
        const AttrList = extern struct { count: u16 = 5, reserved: u16 = 0, common: u32 = 1, vol: u32 = 0, dir: u32 = 0, file: u32 = 0, fork: u32 = 0 };
        const getattrlistat = struct {
            extern "c" fn getattrlistat(fd: c_int, path: [*:0]const u8, list: *const AttrList, buf: [*]u8, size: usize, opts: c_ulong) c_int;
        }.getattrlistat;
        const want = AttrList{};
        if (getattrlistat(b.upper, path.ptr, &want, buf, buf.len, 1) != 0) return name; // FSOPT_NOFOLLOW
        const off = std.mem.readInt(i32, buf[4..8], .little);
        const len = std.mem.readInt(u32, buf[8..12], .little);
        if (off < 0 or len == 0) return name;
        const s: usize = 4 + @as(usize, @intCast(off));
        if (s + len > buf.len) return name;
        return buf[s .. s + len - 1];
    }

    /// `resolve` for a name about to go: its spelling is the one on disk, under which its node, its
    /// listing and its original are known, and lives in `buf`, because what follows frees names.
    fn resolveStored(self: *Fs, dir: *Node, name: []const u8, buf: *[max_name]u8) Error!Child {
        var ch = try self.resolve(dir, name);
        if (!ch.visible()) return ch; // and it may be longer than `buf`
        if (ch.up != null and !isAscii(name)) {
            var pb: PathBuf = undefined;
            var nb: [1024]u8 = undefined;
            const s = self.storedName(dir.branch.?, try childPath(dir, "", name, &pb), ch.name, &nb);
            if (s.len <= max_name and !std.mem.eql(u8, s, ch.name)) {
                @memcpy(buf[0..s.len], s);
                return self.resolveStored(dir, buf[0..s.len], buf);
            }
        }
        std.mem.copyForwards(u8, buf[0..ch.name.len], ch.name);
        ch.name = buf[0..ch.name.len];
        return ch;
    }

    pub fn lookup(self: *Fs, dir: *Node, name: []const u8) Error!*Node {
        if (std.mem.eql(u8, name, ".")) return dir;
        if (std.mem.eql(u8, name, "..")) return dir.parent orelse dir;
        if (name.len > max_name) return error.NameTooLong;
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\x00") != null) return error.Invalid;
        switch (dir.kind) {
            .root, .project => {
                if (self.kids.get(.{ .parent = dir.id, .name = name })) |n| return n;
                if (dir.kind == .project) {
                    if (dir.project.?.elsewhere.getKey(name)) |k| return self.newNode(dir, k, .branch);
                }
                if (self.fold_case) {
                    if (dir.kind == .root) {
                        var it = self.projects.iterator();
                        while (it.next()) |kv| if (std.ascii.eqlIgnoreCase(kv.key_ptr.*, name)) return kv.value_ptr.*.node;
                    } else {
                        var it = dir.project.?.branches.iterator();
                        while (it.next()) |kv| if (std.ascii.eqlIgnoreCase(kv.key_ptr.*, name)) return kv.value_ptr.*.node;
                        var et = dir.project.?.elsewhere.keyIterator();
                        while (et.next()) |k| if (std.ascii.eqlIgnoreCase(k.*, name)) return self.lookup(dir, k.*);
                    }
                }
                if (dir.kind == .project and !isProbe(name)) self.hooks.unknown_branch(self.hooks.ctx, dir.project.?, name);
                return error.NotFound;
            },
            .branch, .inner => {
                const ch = try self.resolve(dir, name);
                if (!ch.visible()) return error.NotFound;
                const b = dir.branch.?;
                if (b.kids.get(.{ .parent = dir.id, .name = ch.name })) |n| return n;
                if (ch.up != null and !isAscii(name)) {
                    var pb: PathBuf = undefined;
                    var nb: [1024]u8 = undefined;
                    const n = try self.intern(dir, self.storedName(b, try childPath(dir, "", name, &pb), ch.name, &nb));
                    remember(n, ch.up.?);
                    return n;
                }
                const n = try self.intern(dir, ch.name);
                if (ch.up) |st| remember(n, st);
                return n;
            },
        }
    }

    /// Lookup returning both node and attributes in one `resolve` pass (no double resolve in NFS LOOKUP).
    pub fn lookupAttr(self: *Fs, dir: *Node, name: []const u8) Error!struct { *Node, Attr } {
        if (dir.kind == .root or dir.kind == .project or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
            const k = try self.lookup(dir, name);
            return .{ k, try self.attr(k) };
        }
        if (name.len > max_name) return error.NameTooLong;
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\x00") != null) return error.Invalid;
        const ch = try self.resolve(dir, name);
        if (!ch.visible()) return error.NotFound;
        const b = dir.branch.?;
        const k = if (b.kids.get(.{ .parent = dir.id, .name = ch.name })) |n| n else blk: {
            if (ch.up != null and self.fold_case and !isAscii(name)) {
                var pb: PathBuf = undefined;
                var nb: [1024]u8 = undefined;
                const n = try self.intern(dir, self.storedName(b, try childPath(dir, "", name, &pb), ch.name, &nb));
                remember(n, ch.up.?);
                break :blk n;
            }
            const n = try self.intern(dir, ch.name);
            if (ch.up) |st| remember(n, st);
            break :blk n;
        };
        return .{ k, self.attrOf(k, &ch) };
    }

    // -----------------------------------------------------------------------------------------
    // Listing

    /// Fast O(1) emptiness check without allocating or sorting a listing.
    fn isDirEmpty(self: *Fs, dir: *Node) Error!bool {
        const ds = try self.dirState(dir);
        if (ds.listing) |l| return l.len == 0;
        if (ds.native) {
            if (ds.local.count() > 0) {
                // Hidden `._x` only hides beside an existing `x`, so if any local entry is not `._*`
                // or has no peer, the directory is definitely non-empty.
                var li = ds.local.valueIterator();
                while (li.next()) |e| {
                    if (!std.mem.startsWith(u8, e.spelled, "._")) return false;
                }
                // Only `._*` local files: fall back to full list() for exact hiding rules.
                return (try self.list(dir)).len == 0;
            }
            if (ds.ctl.count() > 0) {
                var ci = ds.ctl.valueIterator();
                while (ci.next()) |ctl| if (ctl.ref != null) return false;
            }
        }
        if (ds.lower) |t| {
            var kb: [256]u8 = undefined;
            for (t.entries) |e| {
                if (isControlName(e.name) or e.name.len > max_name) continue;
                if (ds.ctl.count() > 0) {
                    if (ds.ctl.get(self.foldKey(&kb, e.name))) |ctl| if (ctl.white) continue;
                }
                return false;
            }
        }
        return true;
    }

    /// Names in `nameCookie` order. Valid until the directory changes or the lock is released.
    pub fn list(self: *Fs, dir: *Node) Error![]const Item {
        if (dir.kind == .root or dir.kind == .project) {
            const ds = dir.ds orelse blk: {
                const d = try self.gpa.create(DirState);
                d.* = .{ .lower = null, .native = false };
                dir.ds = d;
                break :blk d;
            };
            self.dropListing(ds);
            var out: std.ArrayListUnmanaged(Item) = .empty;
            errdefer self.freeItems(&out);
            if (dir.kind == .root) {
                var it = self.projects.keyIterator();
                while (it.next()) |k| try self.addItem(&out, k.*);
            } else {
                var it = dir.project.?.branches.keyIterator();
                while (it.next()) |k| try self.addItem(&out, k.*);
                var et = dir.project.?.elsewhere.iterator();
                while (et.next()) |kv| if (kv.value_ptr.* and !dir.project.?.branches.contains(kv.key_ptr.*)) try self.addItem(&out, kv.key_ptr.*);
            }
            return self.sealListing(ds, &out);
        }
        const ds = try self.dirState(dir);
        if (ds.listing) |l| return l;
        var out: std.ArrayListUnmanaged(Item) = .empty;
        errdefer self.freeItems(&out);
        const merged = ds.lower != null or ds.ctl.count() > 0;
        var kb: [256]u8 = undefined;
        if (ds.native) {
            try out.ensureTotalCapacity(self.gpa, ds.local.count() + ds.ctl.count() + (if (ds.lower) |t| t.entries.len else 0));
            var li = ds.local.valueIterator();
            while (li.next()) |e| try self.addItem(&out, e.spelled);
            // Metadata-only entries that are not shadowed by a local entry.
            if (ds.ctl.count() > 0) {
                var ci = ds.ctl.iterator();
                while (ci.next()) |kv| {
                    if (kv.value_ptr.ref == null) continue;
                    if (ds.local.contains(kv.key_ptr.*)) continue;
                    try self.addItem(&out, kv.value_ptr.spelled);
                }
            }
        }
        if (ds.lower) |t| {
            if (!ds.native) try out.ensureTotalCapacity(self.gpa, t.entries.len);
            for (t.entries) |e| {
                if (isControlName(e.name) or e.name.len > max_name) continue;
                if (merged) {
                    const key = self.foldKey(&kb, e.name);
                    if (ds.native and ds.local.contains(key)) continue;
                    if (ds.ctl.get(key)) |ctl| if (ctl.white or ctl.ref != null) continue;
                    if (self.fold_case and t.case_collision and t.get(key, true) != t.get(e.name, false)) {
                        const first = t.get(key, true).?;
                        if (!std.mem.eql(u8, first.name, e.name)) continue;
                    }
                } else if (self.fold_case and t.case_collision) {
                    const key = self.foldKey(&kb, e.name);
                    if (t.get(key, true) != t.get(e.name, false)) {
                        const first = t.get(key, true).?;
                        if (!std.mem.eql(u8, first.name, e.name)) continue;
                    }
                }
                try self.addItem(&out, e.name);
            }
        }
        if (ds.native) try self.hideAttributes(ds, &out);
        return self.sealListing(ds, &out);
    }

    /// macOS keeps extended attributes of `x` in `._x` on volumes without them, finds that file by
    /// its name, and removes it with `x`. A listing shows it only when `x` is gone, or when the
    /// project itself has such a file.
    fn hideAttributes(self: *Fs, ds: *DirState, out: *std.ArrayListUnmanaged(Item)) Error!void {
        for (out.items) |i| {
            if (std.mem.startsWith(u8, i.name, "._")) break;
        } else return;
        var names: std.StringHashMapUnmanaged(void) = .{};
        defer names.deinit(self.gpa);
        for (out.items) |i| try names.put(self.gpa, i.name, {});
        var n: usize = 0;
        // Names leave the list last: the set still refers to them.
        var gone: std.ArrayListUnmanaged([]const u8) = .empty;
        defer {
            for (gone.items) |x| self.gpa.free(x);
            gone.deinit(self.gpa);
        }
        try gone.ensureTotalCapacity(self.gpa, out.items.len);
        for (out.items) |i| {
            const ours = std.mem.startsWith(u8, i.name, "._") and names.contains(i.name[2..]) and (ds.lower == null or ds.lower.?.get(i.name, false) == null);
            if (ours) {
                gone.appendAssumeCapacity(i.name);
                continue;
            }
            out.items[n] = i;
            n += 1;
        }
        out.items.len = n;
    }

    /// The node behind a listed name. Listed names are already spelled as stored.
    pub fn childForListing(self: *Fs, dir: *Node, name: []const u8) Error!*Node {
        if (dir.kind == .root or dir.kind == .project) return self.lookup(dir, name);
        return self.intern(dir, name);
    }

    fn addItem(self: *Fs, out: *std.ArrayListUnmanaged(Item), name: []const u8) Error!void {
        const n = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(n);
        try out.append(self.gpa, .{ .cookie = tree.nameCookie(name), .name = n });
    }

    fn freeItems(self: *Fs, out: *std.ArrayListUnmanaged(Item)) void {
        for (out.items) |i| self.gpa.free(i.name);
        out.deinit(self.gpa);
    }

    fn sealListing(self: *Fs, ds: *DirState, out: *std.ArrayListUnmanaged(Item)) Error![]const Item {
        std.mem.sort(Item, out.items, {}, struct {
            fn lt(_: void, a: Item, b: Item) bool {
                return a.cookie < b.cookie;
            }
        }.lt);
        ds.listing = try out.toOwnedSlice(self.gpa);
        return ds.listing.?;
    }

    // -----------------------------------------------------------------------------------------
    // Reading

    pub const Data = union(enum) { fd: sys.Fd, empty, memory: []const u8 };

    /// A descriptor on the current contents. The caller closes it and may use it without the lock.
    pub fn openRead(self: *Fs, n: *Node) Error!Data {
        if (n.kind != .inner) return error.IsDir;
        const dir = n.parent.?;
        if (dir.kind == .branch and std.mem.eql(u8, n.name, ".git")) try self.hooks.git_wanted(self.hooks.ctx, try self.inside(dir));
        const ch = try self.resolve(dir, n.name);
        if (!ch.visible()) return error.Stale;
        if (ch.kind() == .dir) return error.IsDir;
        if (ch.ghost) |g| return .{ .memory = g.data.items };
        if (ch.up != null) {
            var pb: PathBuf = undefined;
            const path = try childPath(dir, "", n.name, &pb);
            return .{
                .fd = sys.open(n.branch.?.upper, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch |e| switch (e) {
                    // The owner of a file may read it through any mode it had when it was opened.
                    error.Access => try self.openForced(n.branch.?, path, ch.up.?.mode, .RDONLY),
                    else => return e,
                },
            };
        }
        if (ch.low.?.size == 0) return .empty;
        return .{ .fd = try self.openBlob(dir, ch.low.?) };
    }

    fn openForced(_: *Fs, b: *Branch, path: [:0]const u8, mode: c.mode_t, acc: std.posix.ACCMODE) Error!sys.Fd {
        try sys.chmod(b.upper, path, mode & 0o7777 | 0o600);
        defer sys.chmod(b.upper, path, mode & 0o7777) catch {};
        return sys.open(b.upper, path, .{ .ACCMODE = acc, .NOFOLLOW = true }, 0);
    }

    /// Open for reading and return attributes in one `resolve` pass (used by NFS READ).
    pub fn openReadWithAttr(self: *Fs, n: *Node) Error!struct { Data, Attr } {
        if (n.kind != .inner) return error.IsDir;
        const dir = n.parent.?;
        if (dir.kind == .branch and std.mem.eql(u8, n.name, ".git")) try self.hooks.git_wanted(self.hooks.ctx, try self.inside(dir));
        const ch = try self.resolve(dir, n.name);
        if (!ch.visible()) return error.Stale;
        if (ch.kind() == .dir) return error.IsDir;
        const a = self.attrOf(n, &ch);
        if (ch.ghost) |g| return .{ .{ .memory = g.data.items }, a };
        if (ch.up != null) {
            var pb: PathBuf = undefined;
            const path = try childPath(dir, "", n.name, &pb);
            const fd = sys.open(n.branch.?.upper, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch |e| switch (e) {
                error.Access => try self.openForced(n.branch.?, path, ch.up.?.mode, .RDONLY),
                else => return e,
            };
            return .{ .{ .fd = fd }, a };
        }
        if (ch.low.?.size == 0) return .{ .empty, a };
        return .{ .{ .fd = try self.openBlob(dir, ch.low.?) }, a };
    }

    pub fn openBlob(self: *Fs, dir: *Node, l: Low) Error!sys.Fd {
        const p = dir.project.?;
        switch (self.cache.open(l.oid)) {
            .fd => |fd| {
                self.scanMore(dir.branch.?);
                return fd;
            },
            .missing => self.scanMiss(dir),
            .unverified => {},
        }
        tls_need = .{ .blob = .{ .src = &p.source, .oid = l.oid, .size = l.size } };
        return error.Pending;
    }

    const scan_file_max = 4 << 20;

    fn prefetch(self: *Fs, p: *Project, e: *const tree.Entry) bool {
        if (self.brief or e.kind != .file and e.kind != .symlink) return false;
        if (e.size == 0 or e.size > scan_file_max or self.cache.has(e.oid)) return false;
        self.fetcher.request(.{ .blob = .{ .src = &p.source, .oid = e.oid, .size = e.size } }, null) catch return false;
        return true;
    }

    /// Someone read a file we did not have. Its neighbours are the best guess for what comes next;
    /// misses in several directories mean a walk, and then everything below their common ancestor is
    /// worth having before it is asked for.
    fn scanMiss(self: *Fs, dir: *Node) void {
        const b = dir.branch.?;
        const s = &b.scan;
        const now = sys.monoMs();
        if (now - s.last_ms > 3000) {
            s.recent = @splat(null);
            s.stack.clearRetainingCapacity();
        }
        s.last_ms = now;
        const known = for (s.recent) |r| {
            if (r == dir) break true;
        } else false;
        if (!known) {
            s.recent[s.next % s.recent.len] = dir;
            s.next += 1;
            if (dir.ds) |ds| if (ds.lower) |t| {
                var bytes: u64 = 0;
                var count: usize = 0;
                for (t.entries) |*e| {
                    if (count == 512 or bytes > 16 << 20) break;
                    if (self.prefetch(b.project, e)) {
                        count += 1;
                        bytes += e.size;
                    }
                }
            };
            var dirs: usize = 0;
            var top: ?*Node = null;
            for (s.recent) |r| if (r) |x| {
                if (x.dead) continue;
                dirs += 1;
                top = if (top) |t| commonAncestor(t, x) else x;
            };
            if (dirs >= 3 and s.stack.items.len == 0) if (top.?.ds) |ds| if (ds.lower) |t| {
                s.stack.append(self.gpa, .{ .t = t, .i = 0 }) catch {};
            };
        }
        self.scanMore(b);
    }

    fn commonAncestor(a: *Node, b: *Node) *Node {
        var x = a;
        while (true) : (x = x.parent.?) {
            var y: ?*Node = b;
            while (y) |n| : (y = n.parent) if (n == x) return x;
        }
    }

    /// Keep a walk's queue topped up, in listing order, while its reader is still active.
    fn scanMore(self: *Fs, b: *Branch) void {
        const s = &b.scan;
        if (s.stack.items.len == 0) return;
        if (self.fetcher.pendingBackground() > 512) return;
        s.last_ms = sys.monoMs();
        var count: usize = 0;
        var bytes: u64 = 0;
        var steps: usize = 0;
        while (s.stack.items.len > 0 and count < 1024 and bytes < 32 << 20 and steps < 20_000) : (steps += 1) {
            const top = &s.stack.items[s.stack.items.len - 1];
            if (top.i == top.t.entries.len) {
                s.stack.items.len -= 1;
                continue;
            }
            const e = &top.t.entries[top.i];
            top.i += 1;
            if (e.kind == .dir) {
                b.project.trees_mu.rlock();
                const child_tree = b.project.trees.get(e.oid);
                b.project.trees_mu.runlock();
                if (child_tree) |t| s.stack.append(self.gpa, .{ .t = t, .i = 0 }) catch return;
            } else if (self.prefetch(b.project, e)) {
                count += 1;
                bytes += e.size;
            }
        }
    }

    pub fn readLink(self: *Fs, n: *Node, buf: []u8) Error![]const u8 {
        if (n.kind != .inner) return error.Invalid;
        const ch = try self.resolve(n.parent.?, n.name);
        if (!ch.visible()) return error.Stale;
        if (ch.kind() != .symlink) return error.Invalid;
        if (ch.up != null) {
            var pb: PathBuf = undefined;
            return sys.readlink(n.branch.?.upper, try childPath(n.parent.?, "", n.name, &pb), buf);
        }
        const fd = try self.openBlob(n.parent.?, ch.low.?);
        defer sys.close(fd);
        return buf[0..try sys.preadAll(fd, buf, 0)];
    }

    // -----------------------------------------------------------------------------------------
    // Changing

    /// The branch around `dir`, opening it when it is only known so far.
    fn inside(self: *Fs, dir: *Node) Error!*Branch {
        if (dir.branch) |b| return b;
        if (dir.kind == .inner or dir.dead) return error.Stale;
        if (dir.kind != .branch) return error.Access;
        try self.make(dir.project.?, dir.name, false);
        return dir.branch orelse error.Stale;
    }

    /// Have a branch folder put in place, or learn why it could not be.
    fn make(self: *Fs, p: *Project, folder: []const u8, create_it: bool) Error!void {
        var kb: [600]u8 = undefined;
        const key = std.fmt.bufPrint(&kb, "{s}/{s}", .{ p.folder, folder }) catch return error.NameTooLong;
        const m = self.making.get(key) orelse blk: {
            // In the arena: a request that saw this one unfinished may still start it after another
            // has taken the answer. It then runs once more, for nobody.
            const m = try self.arena.allocator().create(Making);
            const k = try self.arena.allocator().dupe(u8, key);
            m.* = .{ .fs = self, .project = p, .folder = k[p.folder.len + 1 ..], .create = create_it };
            try self.making.put(self.gpa, k, m);
            break :blk m;
        };
        if (!m.done) {
            tls_need = .{ .call = .{ .run = Making.run, .ctx = m, .arg = 0 } };
            return error.Pending;
        }
        _ = self.making.remove(key);
        if (m.failure) |e| return e;
        // Someone else's request was answered; this one starts over.
        if (m.create != create_it) return self.make(p, folder, create_it);
    }

    /// Names that programs probe for in every directory. No branch is asked for under these.
    fn isProbe(name: []const u8) bool {
        return name[0] == '.' or isScratchName(name) or std.mem.eql(u8, name, "Icon\r");
    }

    fn checkNew(name: []const u8) Error!void {
        if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.Exists;
        if (name.len > max_name) return error.NameTooLong;
        if (std.mem.indexOfAny(u8, name, "/\x00") != null) return error.Invalid;
        if (isControlName(name)) return error.Reserved;
    }

    /// Record that `dir/name` changed: for Git's change query, and as the end of a deletion run.
    fn changed(self: *Fs, dir: *Node, name: []const u8, deletion: bool) void {
        const b = dir.branch.?;
        dir.st = null;
        if (b.kids.get(.{ .parent = dir.id, .name = name })) |k| k.st = null;
        if (dir.ds) |ds| self.dropListing(ds);
        if (!deletion and !isScratch(dir, name)) self.logMark(b);
        self.note(dir, name);
    }

    /// Record a metadata-only change (SETATTR) without dropping directory listings or parent `st`.
    fn changedAttr(self: *Fs, dir: *Node, name: []const u8) void {
        const b = dir.branch.?;
        if (!isScratch(dir, name)) self.logMark(b);
        self.note(dir, name);
    }

    fn note(self: *Fs, dir: *Node, name: []const u8) void {
        const b = dir.branch.?;
        b.clock += 1;
        b.edit_clock += 1;
        defer if (b.links and !isScratch(dir, name)) {
            // Only check hardlink siblings when this node is actually known to have multiple names,
            // or its stat is uncached and needs verification.
            const known = b.kids.get(.{ .parent = dir.id, .name = name });
            const many = if (known) |k| blk: {
                if (k.is_linked) break :blk true;
                if (k.st != null) break :blk false;
                var lb: PathBuf = undefined;
                break :blk if (childPath(dir, "", name, &lb)) |x| (if (sys.stat(b.upper, x)) |st| kindOf(st) == .file and st.nlink > 1 else |_| false) else |_| true;
            } else blk: {
                var lb: PathBuf = undefined;
                break :blk if (childPath(dir, "", name, &lb)) |x| (if (sys.stat(b.upper, x)) |st| kindOf(st) == .file and st.nlink > 1 else |_| false) else |_| true;
            };
            if (many) b.forgotten = b.clock;
        };
        // A regenerated directory is noted as a whole, for the files Git may track in it, and once for
        // each directory in it, because Git remembers what it saw in each. Not once for each file:
        // an install makes a hundred thousand.
        var top: ?*Node = null;
        var p = dir;
        while (p.kind == .inner) : (p = p.parent.?) if (generated(p.parent.?, p.name)) {
            top = p;
        };
        if (top) |t| {
            self.notePath(b, t.parent.?, t.name);
            self.notePath(b, dir, some_name);
        } else self.notePath(b, dir, name);
    }

    /// Stands for any name in a directory. No file can have it.
    const some_name = ".sfs-n";

    fn notePath(self: *Fs, b: *Branch, dir: *Node, name: []const u8) void {
        var buf: PathBuf = undefined;
        const path = childPath(dir, "", name, &buf) catch {
            b.forgotten = b.clock;
            return;
        };
        if (b.changes.getEntry(path)) |ent| {
            const prev = ent.value_ptr.*;
            ent.value_ptr.* = b.clock;
            if (prev <= b.asked) {
                self.appendChangeLog(b, ent.key_ptr.*);
            } else if (b.change_log.items.len > 0 and b.change_log.items[b.change_log.items.len - 1].key.ptr == ent.key_ptr.*.ptr) {
                b.change_log.items[b.change_log.items.len - 1].clock = b.clock;
            } else {
                self.appendChangeLog(b, ent.key_ptr.*);
            }
            return;
        }
        if (b.changes.count() >= 100_000) {
            var it = b.changes.keyIterator();
            while (it.next()) |k| self.gpa.free(k.*);
            b.changes.clearRetainingCapacity();
            b.change_log.clearRetainingCapacity();
            b.change_log_floor = b.clock;
            b.forgotten = b.clock;
            return;
        }
        const key = self.gpa.dupe(u8, path) catch {
            b.forgotten = b.clock;
            return;
        };
        b.changes.put(self.gpa, key, b.clock) catch {
            self.gpa.free(key);
            b.forgotten = b.clock;
            return;
        };
        self.appendChangeLog(b, key);
    }

    fn appendChangeLog(self: *Fs, b: *Branch, key: []const u8) void {
        if (b.change_log.items.len >= 131_072) {
            // Trim the oldest half; queries older than floor fall back cleanly to `b.changes`.
            const half = b.change_log.items.len / 2;
            b.change_log_floor = b.change_log.items[half].clock;
            const tail = b.change_log.items[half..];
            std.mem.copyForwards(Branch.ChangeRec, b.change_log.items[0..tail.len], tail);
            b.change_log.items.len = tail.len;
        }
        b.change_log.append(self.gpa, .{ .clock = b.clock, .key = key }) catch {
            b.change_log_floor = b.clock;
        };
    }

    fn nowMs() i64 {
        return @divFloor(sys.nowNs(), std.time.ns_per_ms);
    }

    /// Write down how to take a deletion back, before it happens. When that fails the deletion must
    /// not happen either: its bytes would stay behind without a name.
    fn logUndo(_: *Fs, b: *Branch, r: undo.Record) Error!void {
        var buf: [2400]u8 = undefined;
        const line = undo.encode(&buf, r) orelse return error.NameTooLong;
        const size = b.log_size;
        sys.writeAll(b.log, line) catch |e| {
            _ = c.ftruncate(b.log, size); // half a record would spoil the next
            return e;
        };
        b.log_size = size + @as(i64, @intCast(line.len));
        b.last_kind = r.kind;
    }

    /// Write raw pre-encoded undo lines in one syscall, rolling back on failure.
    fn logUndoRaw(_: *Fs, b: *Branch, bytes: []const u8, last_kind: undo.Kind) Error!void {
        if (bytes.len == 0) return;
        const size = b.log_size;
        sys.writeAll(b.log, bytes) catch |e| {
            _ = c.ftruncate(b.log, size);
            return e;
        };
        b.log_size = size + @as(i64, @intCast(bytes.len));
        b.last_kind = last_kind;
    }

    /// Something other than a deletion happened. Without the record an undo may bring back too much,
    /// never too little.
    fn logMark(self: *Fs, b: *Branch) void {
        if (b.last_kind != .mark) self.logUndo(b, .{ .kind = .mark, .ms = nowMs(), .n = 0, .aux = "", .path = "" }) catch {};
    }

    /// Create the local directory behind `dir`, with its parents.
    fn nativize(self: *Fs, dir: *Node) Error!void {
        const ds = try self.dirState(dir);
        if (ds.native) return;
        try self.nativize(dir.parent.?);
        var pb: PathBuf = undefined;
        const path = try childPath(dir.parent.?, "", dir.name, &pb);
        sys.mkdir(dir.branch.?.upper, path, 0o755) catch |e| if (e != error.Exists) return e;
        if (dir.parent.?.ds) |pds| self.localPut(dir.parent.?, pds, dir.name, c.DT.DIR);
        dir.parent.?.st = null;
        dir.st = null;
        ds.native = true;
    }

    fn setWhite(self: *Fs, dir: *Node, name: []const u8) Error!void {
        const ds = try self.dirState(dir);
        const ctl = try self.ctlPtr(ds, name);
        if (ctl.white) return;
        try self.nativize(dir);
        var pb: PathBuf = undefined;
        const fd = try sys.open(dir.branch.?.upper, try childPath(dir, undo.white_prefix, name, &pb), .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600);
        sys.close(fd);
        dir.st = null;
        ctl.white = true;
    }

    fn setRef(self: *Fs, dir: *Node, name: []const u8, l: Low) Error!void {
        const ds = try self.dirState(dir);
        const ctl = try self.ctlPtr(ds, name);
        try self.nativize(dir);
        const b = dir.branch.?;
        var pb: PathBuf = undefined;
        const path = try childPath(dir, undo.ref_prefix, name, &pb);
        var tb: [128]u8 = undefined;
        const text = formatRef(&tb, l);
        const spelled = if (ctl.ref != null and std.mem.eql(u8, ctl.spelled, name)) ctl.spelled else try b.arena.allocator().dupe(u8, name);
        sys.symlink(text, b.upper, path) catch |e| switch (e) {
            error.Exists => {
                var nb: [64]u8 = undefined;
                const t = sys.tmpName(&nb);
                try sys.symlink(text, b.tmp, t);
                try sys.rename(b.tmp, t, b.upper, path);
                // Replacing an entry keeps its old spelling; renaming it onto itself does not.
                if (ctl.ref != null and !std.mem.eql(u8, ctl.spelled, name)) {
                    var ob: PathBuf = undefined;
                    try sys.rename(b.upper, try childPath(dir, undo.ref_prefix, ctl.spelled, &ob), b.upper, path);
                }
            },
            else => return e,
        };
        dir.st = null;
        ctl.ref = l;
        ctl.spelled = spelled;
    }

    fn dropRef(self: *Fs, dir: *Node, name: []const u8) Error!void {
        const ds = try self.dirState(dir);
        const ctl = try self.ctlPtr(ds, name);
        if (ctl.ref == null) return;
        dir.st = null;
        var pb: PathBuf = undefined;
        sys.unlink(dir.branch.?.upper, try childPath(dir, undo.ref_prefix, name, &pb)) catch |e| if (e != error.NotFound) return e;
        ctl.ref = null;
    }

    /// Give a lower file a local copy that shares its blocks. Keeps mode and time.
    fn copyUp(self: *Fs, dir: *Node, ch: *const Child) Error!void {
        const l = ch.low.?;
        const b = dir.branch.?;
        var nb: [64]u8 = undefined;
        const t = sys.tmpName(&nb);
        if (l.size == 0) {
            const fd = try sys.open(b.tmp, t, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
            sys.close(fd);
        } else {
            // The cache may drop the name at any time; the open file stays.
            const fd = try self.openBlob(dir, l);
            defer sys.close(fd);
            try sys.cloneOpen(fd, b.tmp, t);
        }
        errdefer sys.unlink(b.tmp, t) catch {};
        try self.nativize(dir);
        try sys.chmod(b.tmp, t, @intCast(l.mode & 0o777));
        try sys.setMtime(b.tmp, t, l.mtime_ns);
        self.hooks.keep_original(self.hooks.ctx, b.project, l.oid);
        var pb: PathBuf = undefined;
        try sys.rename(b.tmp, t, b.upper, try childPath(dir, "", ch.name, &pb));
        if (dir.ds) |ds| self.localPut(dir, ds, ch.name, c.DT.REG);
        try self.dropRef(dir, ch.name);
    }

    /// Write an in-memory attribute file. False when `n` is an ordinary file.
    pub fn writeGhost(self: *Fs, n: *Node, off: u64, bytes: []const u8) Error!bool {
        const g = n.ghost orelse return false;
        n.bare_ms = 0;
        const end = off + bytes.len;
        const used = off + std.mem.trimEnd(u8, bytes, "\x00").len;
        if (used > Ghost.max) return error.NoSpace;
        if (g.data.items.len < used) try g.data.appendNTimes(self.gpa, 0, @as(usize, @intCast(used)) - g.data.items.len);
        if (off < g.data.items.len) {
            const at: usize = @intCast(off);
            const k = @min(bytes.len, g.data.items.len - at);
            @memcpy(g.data.items[at..][0..k], bytes[0..k]);
        }
        g.size = @max(g.size, end);
        g.time_ns = sys.nowNs();
        return true;
    }

    /// A writable descriptor. Always call `wrote` afterwards, also when writing failed.
    pub fn openWrite(self: *Fs, n: *Node) Error!sys.Fd {
        const fd = try self.openLocal(n);
        n.writers += 1;
        return fd;
    }

    /// Borrow a cached writable descriptor if present (0 `openat`), falling back to `openLocal`.
    /// Caller must call `wroteWithStat(n, post_st, fd, keep)` afterwards.
    pub fn openWriteCached(self: *Fs, n: *Node) Error!sys.Fd {
        if (n.kind != .inner) return error.IsDir;
        const b = n.branch.?;
        if (b.fd_cache.take(n.id)) |fd| {
            n.writers += 1;
            return fd;
        }
        const fd = try self.openLocal(n);
        n.writers += 1;
        return fd;
    }

    fn openLocal(self: *Fs, n: *Node) Error!sys.Fd {
        if (n.kind != .inner) return error.IsDir;
        const dir = n.parent.?;
        const ch = try self.resolve(dir, n.name);
        if (!ch.visible()) return error.Stale;
        if (ch.kind() != .file) return if (ch.kind() == .dir) error.IsDir else error.Invalid;
        if (ch.ghost != null) return error.Invalid; // it has no descriptor; see `writeGhost`
        if (ch.up == null) {
            try self.copyUp(dir, &ch);
            self.changed(dir, n.name, false);
        }
        var pb: PathBuf = undefined;
        const path = try childPath(dir, "", n.name, &pb);
        return sys.open(n.branch.?.upper, path, .{ .ACCMODE = .RDWR, .NOFOLLOW = true }, 0) catch |e| switch (e) {
            error.Access => self.openForced(n.branch.?, path, (ch.up orelse return e).mode, .RDWR),
            else => e,
        };
    }

    /// Contents changed. Runs after the bytes are in place, so a change query answered in between
    /// is followed by another report of the same file.
    pub fn wrote(self: *Fs, n: *Node) void {
        self.wroteInternal(n, null);
    }

    /// Variant of `wrote` for NFS WRITE: takes the attributes from `fd` and returns it to
    /// `b.fd_cache` when reusable. It looks at them under the lock, because a mode or a size set
    /// while the bytes were written must not be overwritten by what was true before.
    pub fn wroteThrough(self: *Fs, n: *Node, fd: sys.Fd, keep_fd: bool) void {
        self.wroteInternal(n, if (keep_fd) sys.fstat(fd) catch null else null);
        if (keep_fd and !n.dead and n.branch != null) {
            n.branch.?.fd_cache.put(n.id, fd);
        } else {
            sys.close(fd);
        }
    }

    fn wroteInternal(self: *Fs, n: *Node, post_st: ?sys.Stat) void {
        n.writers -= 1;
        n.bare_ms = 0;
        self.unsettle(n);
        const b = n.branch orelse return;
        b.edit_clock += 1; // also for a file already noted, so nobody keeps an answer from before
        if (post_st) |st| remember(n, st) else n.st = null;
        if (n.dead or n.kind != .inner) return;
        if (n.noted > b.asked and n.noted > 0 and b.last_kind == .mark) return;
        const dir = n.parent.?;
        if (!isScratch(dir, n.name)) self.logMark(b);
        self.note(dir, n.name);
        n.noted = b.clock;
    }

    fn unsettle(self: *Fs, n: *Node) void {
        n.written_ms = sys.monoMs();
        if (n.settling) return;
        const b = n.branch orelse return;
        self.settling_mu.lock();
        defer self.settling_mu.unlock();
        if (self.settled_at > 1024 and self.settled_at * 2 >= self.settling.items.len) {
            const tail = self.settling.items[self.settled_at..];
            std.mem.copyForwards(SettleItem, self.settling.items[0..tail.len], tail);
            self.settling.items.len = tail.len;
            self.settled_at = 0;
        }
        // Missing one only costs the space of a second copy.
        self.settling.append(self.gpa, .{ .branch_slot = b.slot, .node_id = n.id }) catch return;
        n.settling = true;
    }

    /// A file nobody has written for a while, open for reading.
    pub const Settled = struct { branch_slot: u32, node_id: u64, fd: sys.Fd, written_ms: i64 };

    pub fn takeSettled(self: *Fs, before_ms: i64) ?Settled {
        self.mu.rlock();
        defer self.mu.runlock();
        var checked: usize = 0;
        while (true) {
            self.settling_mu.lock();
            const avail = self.settling.items.len - self.settled_at;
            if (avail == 0) {
                self.settling.clearRetainingCapacity();
                self.settled_at = 0;
                self.settling_mu.unlock();
                return null;
            }
            if (checked >= avail) {
                self.settling_mu.unlock();
                return null;
            }
            const item = self.settling.items[self.settled_at];
            self.settled_at += 1;
            self.settling_mu.unlock();
            checked += 1;

            const b = self.slotBranch(item.branch_slot) orelse continue;
            b.mu.lock();
            const n = self.node(item.node_id) catch {
                b.mu.unlock();
                continue;
            };
            if (n.writers > 0 or n.written_ms > before_ms) {
                b.mu.unlock();
                self.settling_mu.lock();
                self.settling.append(self.gpa, item) catch {
                    self.settling_mu.unlock();
                    b.mu.lock();
                    n.settling = false;
                    b.mu.unlock();
                    return null;
                };
                self.settling_mu.unlock();
                continue;
            }
            n.settling = false;
            const written_ms = n.written_ms;
            var pb: PathBuf = undefined;
            const path = childPath(n.parent.?, "", n.name, &pb) catch {
                b.mu.unlock();
                continue;
            };
            const upper = b.upper;
            // Release branch lock BEFORE `sys.open`: `b.upper` stays valid under `self.mu.rlock()`.
            b.mu.unlock();
            const fd = sys.open(upper, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true }, 0) catch continue;
            return .{ .branch_slot = item.branch_slot, .node_id = item.node_id, .fd = fd, .written_ms = written_ms };
        }
    }

    /// True while the file is the one that was read, with the same contents. Needs `b.mu`.
    fn unchanged(self: *Fs, b: *Branch, t: Settled, was: sys.Stat) ?struct { *Node, sys.Stat } {
        const n = self.node(t.node_id) catch return null;
        if (n.writers > 0 or n.written_ms != t.written_ms or n.branch != b) return null;
        var pb: PathBuf = undefined;
        const now = sys.stat(b.upper, childPath(n.parent.?, "", n.name, &pb) catch return null) catch return null;
        const same = now.ino == was.ino and now.size == was.size and now.mode == was.mode and now.nlink == was.nlink and
            sys.specToNs(now.mtimespec) == sys.specToNs(was.mtimespec);
        return if (same) .{ n, now } else null;
    }

    pub fn stillSettled(self: *Fs, t: Settled, was: sys.Stat) bool {
        self.mu.rlock();
        defer self.mu.runlock();
        const b = self.slotBranch(t.branch_slot) orelse return false;
        b.mu.lock();
        defer b.mu.unlock();
        return self.unchanged(b, t, was) != null;
    }

    /// Every name of a settled file, or null when one of them is not known or was written later.
    fn namesOf(_: *Fs, b: *Branch, n: *Node, t: *const Settled, was: sys.Stat, room: *[8]*Node) ?[]*Node {
        room[0] = n;
        var k: usize = 1;
        if (was.nlink > 1) for ((b.twins.get(was.ino) orelse return null).items) |m| {
            if (std.mem.indexOfScalar(*Node, room[0..k], m) != null) continue;
            if (m.dead or m.kind != .inner or m.branch != b) continue;
            var pb: PathBuf = undefined;
            const st = sys.stat(b.upper, childPath(m.parent.?, "", m.name, &pb) catch continue) catch continue;
            if (st.ino != was.ino) continue;
            if (m.writers > 0 or m.written_ms > t.written_ms or k == room.len) return null;
            room[k] = m;
            k += 1;
        };
        return if (k == was.nlink) room[0..k] else null;
    }

    /// Put an identical file in its place, under all its names. False when the file has changed or
    /// moved away, or has a name nobody knows. `name` is then still there.
    pub fn replaceSettled(self: *Fs, t: Settled, was: sys.Stat, dir: sys.Fd, name: [:0]const u8) Error!bool {
        self.mu.rlock();
        defer self.mu.runlock();
        const b = self.slotBranch(t.branch_slot) orelse return false;
        b.mu.lock();
        defer b.mu.unlock();
        const n, const old = self.unchanged(b, t, was) orelse return false;
        var room: [8]*Node = undefined;
        const names = self.namesOf(b, n, &t, was, &room) orelse return false;
        for (names) |m| b.fd_cache.evict(m.id);
        const upper = b.upper;
        const real = sys.specToNs(old.ctimespec);
        var pb: PathBuf = undefined;
        // A crash in between leaves the names with one file each, of the same contents.
        for (names[1..]) |m| {
            var nb: [64]u8 = undefined;
            const extra = sys.tmpName(&nb);
            try sys.link(dir, name, dir, extra);
            errdefer sys.unlink(dir, extra) catch {};
            try sys.rename(dir, extra, upper, try childPath(m.parent.?, "", m.name, &pb));
        }
        try sys.rename(dir, name, upper, try childPath(n.parent.?, "", n.name, &pb));
        b.space_clock += 1;
        const st = try sys.stat(upper, try childPath(n.parent.?, "", n.name, &pb));
        for (names) |m| {
            remember(m, st);
            m.ctime = .{ .real = sys.specToNs(st.ctimespec), .shown = if (m.ctime.real == real) m.ctime.shown else real };
        }
        if (b.linked.fetchRemove(was.ino)) |kv| try b.linked.put(self.gpa, st.ino, kv.value);
        if (b.twins.fetchRemove(was.ino)) |kv| {
            var l = kv.value;
            const gop = b.twins.getOrPut(self.gpa, st.ino) catch |e| {
                l.deinit(self.gpa);
                return e;
            };
            if (gop.found_existing) gop.value_ptr.deinit(self.gpa);
            gop.value_ptr.* = l;
        }
        return true;
    }

    pub const Set = struct { mode: ?u32 = null, size: ?u64 = null, mtime_ns: ?i64 = null };

    pub fn setattr(self: *Fs, n: *Node, set: Set) Error!void {
        if (n.kind != .inner) {
            if (n.kind != .branch) return error.Access;
            if (set.size != null) return error.IsDir;
            return; // the folder's own mode and time belong to the daemon
        }
        const dir = n.parent.?;
        const b = n.branch.?;
        var ch = try self.resolve(dir, n.name);
        if (!ch.visible()) return error.Stale;
        if (ch.ghost) |g| {
            if (set.size) |s| {
                g.size = s;
                if (g.data.items.len > s) g.data.items.len = @intCast(s);
            }
            if (set.mode) |m| g.mode = m & 0o777;
            g.time_ns = set.mtime_ns orelse sys.nowNs();
            return;
        }
        const kind = ch.kind();
        if (set.size != null and kind != .file) return if (kind == .dir) error.IsDir else error.Invalid;
        var pb: PathBuf = undefined;
        const path = try childPath(dir, "", n.name, &pb);
        if (ch.up == null) {
            if (kind == .dir) {
                if (set.mode == null and set.mtime_ns == null) return;
                try self.nativize(n);
            } else if (set.size == null or set.size.? == ch.low.?.size) {
                var l = ch.low.?;
                if (set.mode) |m| l.mode = m & 0o777;
                if (set.mtime_ns) |t| l.mtime_ns = t;
                if (!std.meta.eql(l, ch.low.?)) {
                    try self.setRef(dir, n.name, l);
                    self.changed(dir, n.name, false);
                }
                return;
            } else {
                if (set.size.? == 0) {
                    // Contents are about to be replaced; do not download what will be thrown away.
                    try self.nativize(dir);
                    var nb: [64]u8 = undefined;
                    const t = sys.tmpName(&nb);
                    const fd = try sys.open(b.tmp, t, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, @intCast(ch.low.?.mode & 0o777));
                    sys.close(fd);
                    try sys.rename(b.tmp, t, b.upper, path);
                    if (dir.ds) |ds| self.localPut(dir, ds, ch.name, c.DT.REG);
                    try self.dropRef(dir, ch.name);
                    if (set.mode == null and set.mtime_ns == null) {
                        self.changed(dir, n.name, false);
                        n.st = null;
                        n.noted = 0;
                        return;
                    }
                } else try self.copyUp(dir, &ch);
            }
        }
        // Check each attribute independently so redundant chmod/ftruncate/utimensat calls are skipped
        // even when another attribute (like mtime) is also being set.
        const need_size = if (set.size) |s| (if (ch.up) |st| s != @as(u64, @intCast(@max(st.size, 0))) else true) else false;
        const need_mode = if (set.mode) |m| (kind != .symlink and (if (ch.up) |st| (m & 0o777) != (st.mode & 0o777) else true)) else false;
        const need_mtime = if (set.mtime_ns) |t| (if (ch.up) |st| t != sys.specToNs(st.mtimespec) else true) else false;
        if (ch.up != null and !need_size and !need_mode and !need_mtime) return;

        var cached_fd: ?sys.Fd = null;
        if (need_size) {
            const size = set.size.?;
            const fd = b.fd_cache.take(n.id) orelse try self.openLocal(n);
            cached_fd = fd;
            self.unsettle(n);
            const rc = c.ftruncate(fd, std.math.cast(i64, size) orelse {
                b.fd_cache.put(n.id, fd);
                return error.Invalid;
            });
            if (rc != 0) {
                b.fd_cache.put(n.id, fd);
                return sys.errnoError(std.posix.errno(rc));
            }
        }
        errdefer if (cached_fd) |fd| b.fd_cache.put(n.id, fd);
        if (need_mode) {
            const m: c.mode_t = @intCast(set.mode.? & 0o777);
            if (m & 0o200 == 0) {
                if (cached_fd) |fd| {
                    sys.close(fd);
                    cached_fd = null;
                } else b.fd_cache.evict(n.id);
            }
            try sys.chmod(b.upper, path, m);
        }
        if (need_mtime) try sys.setMtime(b.upper, path, set.mtime_ns.?);
        if (cached_fd) |fd| {
            if (sys.fstat(fd)) |st| remember(n, st) else |_| n.st = null;
            b.fd_cache.put(n.id, fd);
        } else {
            // Ask again: the time of the change moved too, and Git compares it.
            if (sys.stat(b.upper, path)) |st| remember(n, st) else |_| n.st = null;
        }
        if (ch.up == null) self.changed(dir, n.name, false) else self.changedAttr(dir, n.name);
        n.noted = 0;
    }

    pub fn create(self: *Fs, dir: *Node, name: []const u8, mode: u32, exclusive: bool) Error!*Node {
        const b = try self.inside(dir);
        try checkNew(name);
        const ch = try self.resolve(dir, name);
        if (ch.visible()) {
            if (exclusive) return error.Exists;
            if (ch.kind() == .dir) return error.IsDir;
            return self.lookup(dir, name);
        }
        if (std.mem.startsWith(u8, name, "._") and isRegenerated(dir)) {
            const g = try self.gpa.create(Ghost);
            g.* = .{ .mode = mode & 0o777, .time_ns = sys.nowNs() };
            const n = self.fresh(dir, name) catch |e| {
                self.gpa.destroy(g);
                return e;
            };
            n.ghost = g;
            n.bare_ms = sys.monoMs();
            return n;
        }
        try self.nativize(dir);
        var pb: PathBuf = undefined;
        const path = try childPath(dir, "", name, &pb);
        const fd = try sys.open(b.upper, path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .NOFOLLOW = true }, @intCast(mode & 0o777));
        var fd_owned = true;
        defer if (fd_owned) sys.close(fd);
        if (dir.ds) |ds| self.localPut(dir, ds, name, c.DT.REG);
        self.changed(dir, name, false);
        const n = try self.fresh(dir, name);
        if (sys.fstat(fd)) |st| {
            // The daemon clears its umask; anything else that embeds the engine may not have.
            if (st.mode & 0o777 == mode & 0o777) {
                remember(n, st);
            } else try sys.chmod(b.upper, path, @intCast(mode & 0o777));
        } else |_| {}
        if (mode & 0o200 != 0) {
            b.fd_cache.put(n.id, fd);
            fd_owned = false;
        }
        if (std.mem.startsWith(u8, name, "._")) n.bare_ms = sys.monoMs();
        return n;
    }

    /// True for a `._name` file just made and not written yet. Whoever made it is about to write to
    /// it; after `ms` nobody is.
    pub fn awaitsContents(self: *Fs, dir: *const Node, name: []const u8, ms: i64) bool {
        const n = self.kidsOf(dir).get(.{ .parent = dir.id, .name = name }) orelse return false;
        return n.bare_ms > 0 and sys.monoMs() - n.bare_ms < ms;
    }

    fn fresh(self: *Fs, dir: *Node, name: []const u8) Error!*Node {
        self.forget(dir, name);
        return self.intern(dir, name);
    }

    pub fn mkdir(self: *Fs, dir: *Node, name: []const u8, mode: u32) Error!*Node {
        try checkNew(name);
        if (dir.kind == .project) return self.mkdirBranch(dir, name);
        const b = try self.inside(dir);
        const ch = try self.resolve(dir, name);
        if (ch.visible()) return error.Exists;
        try self.nativize(dir);
        var pb: PathBuf = undefined;
        // Beside an existing whiteout the new directory is opaque, so old contents stay hidden.
        try sys.mkdir(b.upper, try childPath(dir, "", name, &pb), @intCast(mode & 0o777 | 0o700));
        if (dir.ds) |ds| self.localPut(dir, ds, name, c.DT.DIR);
        self.changed(dir, name, false);
        const k = try self.fresh(dir, name);
        // Pre-populate empty native DirState so the first lookup/create inside avoids `DirIter`.
        if (self.gpa.create(DirState)) |kds| {
            kds.* = .{ .lower = null, .native = true };
            k.ds = kds;
        } else |_| {}
        return k;
    }

    pub fn symlink(self: *Fs, dir: *Node, name: []const u8, target: []const u8) Error!*Node {
        const b = try self.inside(dir);
        try checkNew(name);
        const ch = try self.resolve(dir, name);
        if (ch.visible()) return error.Exists;
        var tb: [c.PATH_MAX]u8 = undefined;
        const t = std.fmt.bufPrintSentinel(&tb, "{s}", .{target}, 0) catch return error.NameTooLong;
        if (target.len == 0 or std.mem.indexOfScalar(u8, target, 0) != null) return error.Invalid;
        try self.nativize(dir);
        var pb: PathBuf = undefined;
        try sys.symlink(t, b.upper, try childPath(dir, "", name, &pb));
        if (dir.ds) |ds| self.localPut(dir, ds, name, c.DT.LNK);
        self.changed(dir, name, false);
        return self.fresh(dir, name);
    }

    pub fn link(self: *Fs, n: *Node, dir: *Node, name: []const u8) Error!void {
        const b = try self.inside(dir);
        try checkNew(name);
        if (n.kind != .inner) return error.IsDir;
        if (n.branch != b) return error.CrossDevice;
        const src_dir = n.parent.?;
        const src = try self.resolve(src_dir, n.name);
        if (!src.visible()) return error.Stale;
        if (src.kind() != .file) return error.Access;
        const dst = try self.resolve(dir, name);
        if (dst.visible()) return error.Exists;
        if (src.up == null) try self.copyUp(src_dir, &src);
        try self.nativize(dir);
        var p1: PathBuf = undefined;
        var p2: PathBuf = undefined;
        const from = try childPath(src_dir, "", n.name, &p1);
        const st = try sys.stat(b.upper, from);
        b.links = true;
        n.is_linked = true;
        // Both names must report one file number from now on.
        const gop = try b.linked.getOrPut(self.gpa, st.ino);
        if (!gop.found_existing or st.nlink == 1) gop.value_ptr.* = n.id;
        try sys.link(b.upper, from, b.upper, try childPath(dir, "", name, &p2));
        if (dir.ds) |ds| self.localPut(dir, ds, name, c.DT.REG);
        self.changed(src_dir, n.name, false);
        self.changed(dir, name, false);
        n.st = null;
        const other = try self.fresh(dir, name);
        other.is_linked = true;
        const tw = try b.twins.getOrPut(self.gpa, st.ino);
        if (!tw.found_existing or st.nlink == 1) {
            if (tw.found_existing) tw.value_ptr.clearRetainingCapacity() else tw.value_ptr.* = .empty;
            try tw.value_ptr.append(self.gpa, n);
        }
        try tw.value_ptr.append(self.gpa, other);
    }

    /// Hide whatever the lower layers would still show at `name` once its local entry is gone.
    fn hideLower(self: *Fs, dir: *Node, ch: *const Child, log: bool) Error!void {
        var pb: PathBuf = undefined;
        const b = dir.branch.?;
        const path = try childPath(dir, "", ch.name, &pb);
        if (ch.in_tree and !ch.white) {
            if (log) try self.logUndo(b, .{ .kind = .white, .ms = nowMs(), .n = 0, .aux = "", .path = path });
            try self.setWhite(dir, ch.name);
        }
        if (ch.ref) {
            var tb: [128]u8 = undefined;
            const ctl = try self.ctlPtr(try self.dirState(dir), ch.name);
            if (log) try self.logUndo(b, .{ .kind = .ref, .ms = nowMs(), .n = 0, .aux = formatRef(&tb, ctl.ref.?), .path = path });
            try self.dropRef(dir, ch.name);
        }
    }

    pub fn unlink(self: *Fs, dir: *Node, name: []const u8) Error!void {
        const b = try self.inside(dir);
        var cnb: [max_name]u8 = undefined;
        var ch = try self.resolveStored(dir, name, &cnb);
        if (!ch.visible()) {
            // Cold path: catch a file created directly in `upper/` outside `Fs` before returning NotFound.
            if (dir.ds) |ds| if (ds.native and !isControlName(name) and name.len <= max_name) {
                var pb_chk: PathBuf = undefined;
                if (sys.stat(b.upper, try childPath(dir, "", name, &pb_chk))) |st| {
                    const dt_kind: u8 = switch (kindOf(st)) {
                        .dir => c.DT.DIR,
                        .symlink => c.DT.LNK,
                        else => c.DT.REG,
                    };
                    self.localPut(dir, ds, name, dt_kind);
                    ch = try self.resolveStored(dir, name, &cnb);
                } else |_| {}
            };
            if (!ch.visible()) return error.NotFound;
        }
        if (ch.kind() == .dir) return error.IsDir;
        if (ch.ghost != null) return self.forget(dir, name);
        if (b.kids.get(.{ .parent = dir.id, .name = ch.name })) |k| b.fd_cache.evict(k.id);
        if (!std.mem.eql(u8, ch.name, name)) if (b.kids.get(.{ .parent = dir.id, .name = name })) |k| b.fd_cache.evict(k.id);
        const scratch = isScratch(dir, name);
        try self.hideLower(dir, &ch, !scratch);
        if (ch.up != null) {
            var pb: PathBuf = undefined;
            const path = try childPath(dir, "", name, &pb);
            if (scratch and !std.mem.startsWith(u8, name, ".nfs.")) {
                try sys.unlink(b.upper, path);
            } else {
                const k = b.next_removed;
                b.next_removed += 1;
                var nb: [32]u8 = undefined;
                try self.logUndo(b, .{ .kind = .file, .ms = nowMs(), .n = k, .aux = "", .path = path });
                try sys.rename(b.upper, path, b.removed, std.fmt.bufPrintSentinel(&nb, "{d}", .{k}, 0) catch unreachable);
            }
            self.localDel(dir, ch.name);
            if (isAscii(name) and !std.mem.eql(u8, ch.name, name)) self.localDel(dir, name);
        }
        self.changed(dir, ch.name, true);
        self.forget(dir, ch.name);
        if (!std.mem.eql(u8, ch.name, name)) self.forget(dir, name);
    }

    pub fn rmdir(self: *Fs, dir: *Node, name: []const u8) Error!void {
        if (dir.kind == .project) {
            const n = try self.lookup(dir, name);
            if (!try self.isDirEmpty(n)) return error.NotEmpty;
            const b = n.branch.?;
            try self.hooks.put_away(self.hooks.ctx, b);
            self.removeBranch(b);
            return;
        }
        _ = try self.inside(dir);
        var cnb: [max_name]u8 = undefined;
        const ch = try self.resolveStored(dir, name, &cnb);
        if (!ch.visible()) return error.NotFound;
        if (ch.kind() != .dir) return error.NotDir;
        const n = try self.lookup(dir, name);
        if (!try self.isDirEmpty(n)) return error.NotEmpty;
        const scratch = isScratch(dir, name);
        try self.hideLower(dir, &ch, !scratch);
        if (ch.up) |st| {
            try self.removeEmptyLocal(dir, n, st.mode, !scratch);
            self.localDel(dir, ch.name);
        }
        self.changed(dir, ch.name, true);
        self.forget(dir, ch.name);
        self.dropDir(n);
    }

    /// Remove a local directory that shows nothing, with the whiteouts it still holds.
    fn removeEmptyLocal(self: *Fs, dir: *Node, n: *Node, mode: u32, log: bool) Error!void {
        const b = dir.branch.?;
        var pb: PathBuf = undefined;
        const path = try childPath(dir, "", n.name, &pb);
        // Fast path: when `n.ds` is populated and has no local files, unlink any known control
        // files directly and batch their undo records in one write (0 `DirIter`s).
        if (n.ds) |nds| if (nds.native and nds.local.count() == 0) {
            if (nds.ctl.count() > 0) {
                var batch: std.ArrayListUnmanaged(u8) = .empty;
                defer batch.deinit(self.gpa);
                const ms = nowMs();
                var ci = nds.ctl.iterator();
                while (ci.next()) |kv| {
                    if (log and kv.value_ptr.white) {
                        var qb: PathBuf = undefined;
                        var lb: [2400]u8 = undefined;
                        const rec = undo.encode(&lb, .{ .kind = .old_white, .ms = ms, .n = 0, .aux = "", .path = try childPath(n, "", kv.key_ptr.*, &qb) }) orelse return error.NameTooLong;
                        try batch.appendSlice(self.gpa, rec);
                    }
                }
                if (batch.items.len > 0) try self.logUndoRaw(b, batch.items, .old_white);
                var ci2 = nds.ctl.iterator();
                while (ci2.next()) |kv| {
                    var qb: PathBuf = undefined;
                    if (kv.value_ptr.white) {
                        sys.unlink(b.upper, try childPath(n, undo.white_prefix, kv.key_ptr.*, &qb)) catch |e| if (e != error.NotFound) return e;
                        kv.value_ptr.white = false;
                    }
                    if (kv.value_ptr.ref != null) {
                        sys.unlink(b.upper, try childPath(n, undo.ref_prefix, kv.value_ptr.spelled, &qb)) catch |e| if (e != error.NotFound) return e;
                        kv.value_ptr.ref = null;
                    }
                }
            }
            if (log) try self.logUndo(b, .{ .kind = .dir, .ms = nowMs(), .n = mode & 0o777, .aux = "", .path = path });
            sys.rmdir(b.upper, path) catch |e| {
                if (e != error.NotEmpty) return e;
                // Fall back to disk scan if case-differing whiteout files remain.
                return self.removeEmptyLocalScan(b, n, path, mode, false);
            };
            return;
        };
        return self.removeEmptyLocalScan(b, n, path, mode, log);
    }

    fn removeEmptyLocalScan(self: *Fs, b: *Branch, n: *Node, path: [:0]const u8, mode: u32, log: bool) Error!void {
        while (true) {
            var it = try sys.DirIter.init(b.upper, path);
            defer it.deinit();
            var any = false;
            while (it.next()) |e| {
                if (!isControlName(e.name)) return error.NotEmpty;
                any = true;
                var qb: PathBuf = undefined;
                if (log and std.mem.startsWith(u8, e.name, undo.white_prefix))
                    try self.logUndo(b, .{ .kind = .old_white, .ms = nowMs(), .n = 0, .aux = "", .path = try childPath(n, "", e.name[undo.white_prefix.len..], &qb) });
                try sys.unlink(b.upper, try childPath(n, "", e.name, &qb));
            }
            if (!any) break;
        }
        if (log) try self.logUndo(b, .{ .kind = .dir, .ms = nowMs(), .n = mode & 0o777, .aux = "", .path = path });
        try sys.rmdir(b.upper, path);
    }

    pub fn rename(self: *Fs, d1: *Node, n1: []const u8, d2: *Node, n2: []const u8) Error!void {
        // Projects and branch folders keep their names: a branch folder is not a file to move.
        const b = try self.inside(d1);
        if (try self.inside(d2) != b) return error.CrossDevice;
        checkNew(n2) catch |e| return if (e == error.Exists) error.Invalid else e;
        var snb: [max_name]u8 = undefined;
        const src = try self.resolveStored(d1, n1, &snb);
        if (!src.visible()) return error.NotFound;
        const from = try self.lookup(d1, n1);
        if (src.ghost != null) {
            const at = try self.resolve(d2, n2);
            if (from.parent == d2 and std.mem.eql(u8, n1, n2)) return;
            if (at.visible()) try self.unlink(d2, n2);
            self.forgetKeepNode(d1, n1);
            from.parent = d2;
            from.name = try b.arena.allocator().dupe(u8, n2);
            return b.kids.put(self.gpa, .{ .parent = d2.id, .name = from.name }, from);
        }
        const src_dir = src.kind() == .dir;
        if (src_dir) {
            var p: ?*Node = d2;
            while (p) |x| : (p = x.parent) if (x == from) return error.Invalid;
        }
        var dnb: [max_name]u8 = undefined;
        var dst = try self.resolveStored(d2, n2, &dnb);
        if (dst.ghost != null) {
            self.forget(d2, n2);
            dst = try self.resolveStored(d2, n2, &dnb);
        }
        const same_entry = d1 == d2 and dst.visible() and std.mem.eql(u8, src.name, dst.name);
        if (same_entry and std.mem.eql(u8, n1, n2)) return;
        if (dst.visible() and !same_entry) {
            if (dst.kind() == .dir) {
                if (!src_dir) return error.IsDir;
                const t = try self.lookup(d2, n2);
                if (t == from) return;
                if (!try self.isDirEmpty(t)) return error.NotEmpty;
            } else if (src_dir) return error.NotDir;
        }
        try self.nativize(d2);
        const silly = std.mem.startsWith(u8, n2, ".nfs.") and d1 == d2;
        var p1: PathBuf = undefined;
        var p2: PathBuf = undefined;
        const old_path = try childPath(d1, "", n1, &p1);
        const new_path = try childPath(d2, "", n2, &p2);

        if (dst.visible() and !same_entry and dst.kind() == .dir) {
            // An empty directory in the way.
            const t = try self.lookup(d2, n2);
            try self.hideLower(d2, &dst, false);
            if (dst.up) |st| {
                try self.removeEmptyLocal(d2, t, st.mode, false);
                self.localDel(d2, dst.name);
            }
            self.dropDir(t);
        }
        if (silly and !isScratch(d1, n1)) try self.logUndo(b, .{ .kind = .silly, .ms = nowMs(), .n = 0, .aux = new_path, .path = old_path });

        if (!same_entry) {
            if (b.kids.get(.{ .parent = d2.id, .name = if (dst.visible()) dst.name else n2 })) |dk| b.fd_cache.evict(dk.id);
        }
        b.fd_cache.evict(from.id);

        if (src.up == null or src_dir) {
            if (src.low) |l| try self.setRef(d2, n2, l) else if (dst.ref) try self.dropRef(d2, n2);
        }
        if (src.up != null) {
            // For a file the old name is hidden first: until the move, the local entry still wins.
            // For a directory that would hide its lower half, so its old name is hidden last.
            if (!src_dir and src.in_tree and !src.white) try self.setWhite(d1, src.name);
            if (!src_dir and src.ref) try self.dropRef(d1, src.name);
            try sys.rename(b.upper, old_path, b.upper, new_path);
            const dt_kind: u8 = switch (kindOf(src.up.?)) {
                .dir => c.DT.DIR,
                .symlink => c.DT.LNK,
                else => c.DT.REG,
            };
            if (!same_entry) {
                self.localDel(d1, src.name);
                if (dst.up != null) self.localDel(d2, dst.name);
            }
            if (d2.ds) |ds2| self.localPut(d2, ds2, n2, dt_kind);
            if (!src_dir and dst.ref and !same_entry) try self.dropRef(d2, n2);
        } else if (dst.up != null and !src_dir and !same_entry) {
            try sys.unlink(b.upper, new_path); // the metadata-only entry written above now shows
            self.localDel(d2, dst.name);
        }
        if (!(same_entry and self.sameKey(src.name, n2))) try self.hideLower(d1, &(try self.resolveControl(d1, src.name)), false);

        if (!same_entry) self.forget(d2, if (dst.visible()) dst.name else n2);
        self.forgetKeepNode(d1, src.name);
        from.parent = d2;
        from.st = null;
        from.regen = .unknown;
        if (src_dir) {
            // Reset cached regen bit on descendants since their ancestry changed.
            for (b.nodes.items) |cand| if (cand.regen != .unknown) {
                cand.regen = .unknown;
            };
        }
        from.name = try b.arena.allocator().dupe(u8, n2);
        try b.kids.put(self.gpa, .{ .parent = d2.id, .name = from.name }, from);
        if (from.ds) |ds| {
            self.dropListing(ds);
            // A directory that was only a tree entry is now a metadata-only one; its state holds.
        }
        self.changed(d1, src.name, silly);
        self.changed(d2, n2, silly);
    }

    fn sameKey(self: *const Fs, a: []const u8, b: []const u8) bool {
        return if (self.fold_case) std.ascii.eqlIgnoreCase(a, b) else std.mem.eql(u8, a, b);
    }

    /// The hidden parts of a name, whatever is visible there.
    fn resolveControl(self: *Fs, dir: *Node, name: []const u8) Error!Child {
        const ds = try self.dirState(dir);
        var kb: [256]u8 = undefined;
        const ctl = ds.ctl.get(self.foldKey(&kb, name)) orelse DirState.Ctl{};
        var out = Child{ .name = name, .white = ctl.white, .ref = ctl.ref != null };
        if (ds.lower) |t| out.in_tree = t.get(name, self.fold_case) != null;
        return out;
    }

    fn forgetKeepNode(self: *Fs, dir: *Node, name: []const u8) void {
        _ = self.kidsOf(dir).remove(.{ .parent = dir.id, .name = name });
    }

    /// Flush one file, or the folder's own entries, to the device.
    pub fn openForSync(self: *Fs, n: *Node) Error!?sys.Fd {
        if (n.kind != .inner) return null;
        const dir = n.parent.?;
        const ch = try self.resolve(dir, n.name);
        if (ch.up == null or isScratch(dir, n.name)) return null;
        var pb: PathBuf = undefined;
        return sys.open(n.branch.?.upper, try childPath(dir, "", n.name, &pb), .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch null;
    }

    /// Borrow a cached descriptor for COMMIT sync (0 `openat`) or open read-only.
    pub fn takeForSync(self: *Fs, n: *Node) Error!struct { fd: ?sys.Fd, cached: bool } {
        if (n.kind != .inner) return .{ .fd = null, .cached = false };
        const dir = n.parent.?;
        if (isScratch(dir, n.name)) return .{ .fd = null, .cached = false };
        const b = n.branch.?;
        if (b.fd_cache.take(n.id)) |fd| {
            // Counts as a writer, so nobody puts another file in place while the descriptor is out.
            n.writers += 1;
            return .{ .fd = fd, .cached = true };
        }
        return .{ .fd = try self.openForSync(n), .cached = false };
    }

    pub fn returnSyncFd(_: *Fs, n: *Node, fd: sys.Fd, cached: bool, good: bool) void {
        if (cached) n.writers -= 1;
        if (cached and good and !n.dead and n.branch != null) {
            n.branch.?.fd_cache.put(n.id, fd);
        } else {
            sys.close(fd);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Projects and branches. Called by the layer above, with the lock held.

    pub fn addProject(self: *Fs, folder: []const u8, provider: fetch.Provider) Error!*Project {
        if (self.projects.contains(folder)) return error.Exists;
        const p = try self.gpa.create(Project);
        const n = try self.newNode(self.root(), folder, .project);
        p.* = .{ .folder = n.name, .fs = self, .node = n, .source = .{ .provider = provider, .sink = undefined } };
        p.source.sink = .{ .ctx = p, .treeFn = Project.addTree };
        n.project = p;
        try self.projects.put(self.gpa, n.name, p);
        self.virtual_ns = sys.nowNs();
        return p;
    }

    pub const BranchOptions = struct { base: ?Oid, base_time_ns: i64, owner: ?*anyopaque = null };

    /// `dir` is the branch's state directory; ownership passes to the branch.
    pub fn addBranch(self: *Fs, p: *Project, folder: []const u8, dir: sys.Fd, opts: BranchOptions) Error!*Branch {
        if (p.branches.contains(folder)) return error.Exists;
        for ([_][:0]const u8{ "upper", "removed", "tmp" }) |d| sys.mkdir(dir, d, 0o700) catch |e| if (e != error.Exists) return e;
        const b = try self.gpa.create(Branch);
        errdefer self.gpa.destroy(b);
        const log_fd = try sys.open(dir, "undo.log", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o600);
        const log_sz: i64 = if (sys.fstat(log_fd)) |st| st.size else |_| 0;
        b.* = .{
            .folder = "",
            .project = p,
            .dir = dir,
            .upper = try sys.openDir(dir, "upper"),
            .removed = try sys.openDir(dir, "removed"),
            .tmp = try sys.openDir(dir, "tmp"),
            .log = log_fd,
            .log_size = log_sz,
            .base = opts.base,
            .base_time_ns = opts.base_time_ns,
            .owner = opts.owner,
            .arena = std.heap.ArenaAllocator.init(self.gpa),
        };
        // An index may hold a token from before this folder was closed and opened again. Every
        // number from then must read as forgotten.
        self.epoch += 1 << 32;
        b.clock = self.epoch;
        b.edit_clock = self.epoch;
        b.forgotten = self.epoch;
        b.change_log_floor = self.epoch;
        // A new run of the daemon does not know what happened in between; start past every old number,
        // also those only the log still names.
        if (sys.readFile(self.gpa, dir, "undo.log", 1 << 30)) |text| {
            defer self.gpa.free(text);
            const old = try undo.parseAll(self.gpa, text);
            defer self.gpa.free(old);
            for (old) |r| if (r.kind == .file) {
                b.next_removed = @max(b.next_removed, r.n + 1);
            };
        } else |e| switch (e) {
            error.NotFound => {},
            error.TooBig => return error.Io,
            else => |k| return k,
        }
        var it = try sys.DirIter.init(dir, "removed");
        while (it.next()) |e| b.next_removed = @max(b.next_removed, (std.fmt.parseInt(u64, e.name, 10) catch 0) + 1);
        it.deinit();
        var tmp = try sys.DirIter.init(dir, "tmp");
        while (tmp.next()) |e| sys.removeTree(b.tmp, e.name) catch {};
        tmp.deinit();
        b.last_kind = .white;
        try self.slots.append(self.gpa, b);
        b.slot = @intCast(self.slots.items.len);
        const known = self.kids.get(.{ .parent = p.node.id, .name = folder });
        const n = known orelse try self.newNode(p.node, folder, .branch);
        self.dropDir(n);
        n.st = null;
        n.branch = b;
        b.node = n;
        b.folder = n.name;
        try p.branches.put(self.gpa, n.name, b);
        self.virtual_ns = sys.nowNs();
        return b;
    }

    /// Forget a branch folder. Its state directory stays as it is.
    pub fn removeBranch(self: *Fs, b: *Branch) void {
        self.forgetBranch(b, false);
    }

    /// As `removeBranch`, for a folder that gets other contents at once: its handle stays good.
    pub fn vacateBranch(self: *Fs, b: *Branch) void {
        self.forgetBranch(b, true);
    }

    fn forgetBranch(self: *Fs, b: *Branch, stays: bool) void {
        if (b.slot > 0 and b.slot <= self.slots.items.len) self.slots.items[b.slot - 1] = null;
        self.dropDir(b.node);
        if (stays) {
            b.node.branch = null;
            b.node.st = null;
        } else {
            self.freeGhost(b.node);
            b.node.dead = true;
            _ = self.kids.remove(.{ .parent = b.node.parent.?.id, .name = b.node.name });
            b.node.branch = null;
        }
        _ = b.project.branches.remove(b.folder);
        self.virtual_ns = sys.nowNs();
        self.freeBranch(b);
    }

    fn mkdirBranch(self: *Fs, dir: *Node, name: []const u8) Error!*Node {
        const p = dir.project.?;
        var kb: [600]u8 = undefined;
        const key = std.fmt.bufPrint(&kb, "{s}/{s}", .{ p.folder, name }) catch return error.NameTooLong;
        const mine = if (self.making.get(key)) |m| m.create else false;
        if (!mine) if (self.lookup(dir, name)) |_| return error.Exists else |e| if (e != error.NotFound) return e;
        try self.make(p, name, true);
        const b = p.branches.get(name) orelse return error.Stale;
        return b.node;
    }

    /// Folder names of branches that exist elsewhere, replacing the previous ones. True when they
    /// differ.
    pub fn setElsewhere(self: *Fs, p: *Project, names: []const struct { []const u8, bool }) error{OutOfMemory}!bool {
        var next: std.StringHashMapUnmanaged(bool) = .{};
        errdefer {
            var it = next.keyIterator();
            while (it.next()) |k| self.gpa.free(k.*);
            next.deinit(self.gpa);
        }
        var changed_any = names.len != p.elsewhere.count();
        for (names) |n| {
            const old = p.elsewhere.get(n[0]);
            if (old == null or old.? != n[1]) changed_any = true;
            const gop = try next.getOrPut(self.gpa, n[0]);
            if (!gop.found_existing) gop.key_ptr.* = try self.gpa.dupe(u8, n[0]);
            gop.value_ptr.* = n[1];
        }
        var it = p.elsewhere.iterator();
        while (it.next()) |kv| {
            // A name that is gone has no folder any more, unless it was opened here.
            if (!next.contains(kv.key_ptr.*)) if (self.kids.get(.{ .parent = p.node.id, .name = kv.key_ptr.* })) |n| if (n.branch == null) self.forget(p.node, n.name);
            self.gpa.free(kv.key_ptr.*);
        }
        p.elsewhere.deinit(self.gpa);
        p.elsewhere = next;
        if (changed_any) self.virtual_ns = @max(sys.nowNs(), self.virtual_ns + 1);
        return changed_any;
    }

    /// A name nobody has any more, so that it can be made again at once.
    pub fn forgetElsewhere(self: *Fs, p: *Project, folder: []const u8) void {
        if (p.elsewhere.fetchRemove(folder)) |kv| self.gpa.free(kv.key);
    }

    /// Leave a name out of listings. It still opens.
    pub fn unlistElsewhere(self: *Fs, p: *Project, folder: []const u8) void {
        if (p.elsewhere.getPtr(folder)) |shown| shown.* = false;
        self.virtual_ns = @max(sys.nowNs(), self.virtual_ns + 1);
    }

    /// Before a new base brings `path`: true when no local entry will hide it. A local copy that is
    /// known to be what the old base had is moved out of the way.
    pub fn clearFor(self: *Fs, b: *Branch, path: []const u8, copies: *const std.StringHashMapUnmanaged(Same)) Error!bool {
        const dir, const name = self.splitPath(b, path) catch |e| return switch (e) {
            error.NotFound => true,
            // A file stands where the new base has a folder. It is on the list itself, so it goes,
            // unless it is the person's own.
            error.NotDir => self.fileAbove(b, path, copies),
            else => e,
        };
        const ch = self.resolve(dir, name) catch |e| return if (e == error.NotDir) self.fileAbove(b, path, copies) else e;
        if (ch.ref or ch.white) return false;
        const st = ch.up orelse return true;
        if (kindOf(st) == .dir) {
            // Git too replaces a folder that holds nothing.
            var db: PathBuf = undefined;
            const at = try childPath(dir, "", name, &db);
            if (!try holdsNothing(b.upper, at)) return false;
            self.dropBelow(dir, name);
            var tb: [64]u8 = undefined;
            const t = sys.tmpName(&tb);
            try sys.rename(b.upper, at, b.tmp, t);
            b.space_clock += 1;
            self.localDel(dir, name);
            sys.removeTree(b.tmp, t) catch {};
            return true;
        }
        const known = copies.get(path) orelse return false;
        if (b.kids.get(.{ .parent = dir.id, .name = name })) |n| {
            if (n.writers > 0) return false;
            b.fd_cache.evict(n.id);
        }
        if (!untouched(known.st, st)) return false;
        var pb: PathBuf = undefined;
        var nb: [64]u8 = undefined;
        try sys.rename(b.upper, try childPath(dir, "", name, &pb), b.tmp, sys.tmpName(&nb));
        b.space_clock += 1;
        self.localDel(dir, name);
        if (b.kids.get(.{ .parent = dir.id, .name = name })) |n| n.st = null;
        return true;
    }

    fn fileAbove(self: *Fs, b: *Branch, path: []const u8, copies: *const std.StringHashMapUnmanaged(Same)) Error!bool {
        for (path, 0..) |ch, i| if (ch == '/') {
            const dir, const name = try self.splitPath(b, path[0..i]);
            const at = try self.resolve(dir, name);
            if (at.kind() == .dir) continue;
            return at.up == null and !at.ref or copies.contains(path[0..i]);
        };
        return false;
    }

    /// True when a local folder has no entry of any kind but such folders.
    fn holdsNothing(parent: sys.Fd, path: [:0]const u8) sys.Error!bool {
        const d = try sys.openDir(parent, path);
        defer sys.close(d);
        var it = try sys.DirIter.init(d, ".");
        defer it.deinit();
        while (it.next()) |e| if (e.kind != c.DT.DIR or !try holdsNothing(d, e.name)) return false;
        return true;
    }

    /// Record when base paths last changed. `path` is relative to the branch folder.
    pub fn setTime(self: *Fs, b: *Branch, path: []const u8, ns: i64) error{OutOfMemory}!void {
        const gop = try b.times.getOrPut(self.gpa, path);
        if (!gop.found_existing) gop.key_ptr.* = self.gpa.dupe(u8, path) catch |e| {
            b.times.removeByPtr(gop.key_ptr);
            return e;
        };
        gop.value_ptr.* = ns;
    }

    /// Put another tree under the branch. `paths` are the ones that differ; the caller has made
    /// sure no local entry stands on any of them. Every other file keeps its time and handle.
    pub fn moveBase(self: *Fs, b: *Branch, new: Oid, paths: []const []const u8, now_ns: i64) Error!void {
        for (paths) |p| {
            try self.setTime(b, p, now_ns);
            var at: usize = p.len;
            while (std.mem.lastIndexOfScalar(u8, p[0..at], '/')) |s| {
                at = s;
                try self.setTime(b, p[0..at], now_ns);
                var pb: PathBuf = undefined;
                const z = std.fmt.bufPrintSentinel(&pb, "{s}", .{p[0..at]}, 0) catch return error.NameTooLong;
                // A program that lists the folder again must see that it changed.
                sys.setMtime(b.upper, z, now_ns) catch |e| if (e != error.NotFound and e != error.NotDir) return e;
            }
        }
        try sys.setMtime(b.dir, "upper", now_ns);
        b.base = new;
        self.dropDir(b.node);
        b.node.st = null;
        b.node.noted = 0;
        for (b.nodes.items) |n| {
            self.dropDir(n);
            n.st = null;
            n.noted = 0;
            n.regen = .unknown;
        }
        for (paths) |p| {
            const gop = try b.changes.getOrPut(self.gpa, p);
            if (!gop.found_existing) gop.key_ptr.* = self.gpa.dupe(u8, p) catch |e| {
                b.changes.removeByPtr(gop.key_ptr);
                return e;
            };
            gop.value_ptr.* = b.clock;
            self.appendChangeLog(b, gop.key_ptr.*);
        }
    }

    /// Put another tree under the branch without changing anything it shows: what the old base
    /// supplied and the new one does not becomes a metadata-only entry, and what only the new one
    /// has is hidden. `persist` runs once the local entries are in place and before the switch, so a
    /// crash on either side of it shows the same files. Pending until the trees that differ are here.
    pub fn adoptBase(self: *Fs, b: *Branch, new: Oid, ctx: anytype, comptime persist: fn (@TypeOf(ctx)) Error!void) Error!void {
        const old = if (b.base) |o| try self.getTree(b.project, o) else null;
        try self.keepVisible(b.node, old, try self.getTree(b.project, new));
        try persist(ctx);
        b.base = new;
        self.dropDir(b.node);
        for (b.nodes.items) |n| {
            self.dropDir(n);
            n.regen = .unknown;
        }
    }

    fn keepVisible(self: *Fs, dir: *Node, old: ?*tree.Tree, new: ?*tree.Tree) Error!void {
        if (old) |t| for (t.entries) |*e| {
            const now = if (new) |x| x.get(e.name, false) else null;
            if (now) |x| if (x.kind == e.kind and x.mode == e.mode and std.mem.eql(u8, &x.oid, &e.oid)) continue;
            try self.keepName(dir, e, now);
        };
        if (new) |t| for (t.entries) |*e| {
            if (old == null or old.?.get(e.name, false) == null) try self.keepName(dir, null, e);
        };
    }

    fn keepName(self: *Fs, dir: *Node, was: ?*const tree.Entry, now: ?*const tree.Entry) Error!void {
        const name = (was orelse now.?).name;
        if (isControlName(name) or name.len > max_name) return;
        const ch = try self.resolve(dir, name);
        if (ch.ref or ch.white) return; // already independent of the base
        if (ch.up) |st| {
            if (kindOf(st) != .dir) return;
            const o = if (was) |e| if (e.kind == .dir) try self.getTree(dir.project.?, e.oid) else null else null;
            const n = if (now) |e| if (e.kind == .dir) try self.getTree(dir.project.?, e.oid) else null else null;
            if (o == null and n == null) return;
            return self.keepVisible(try self.lookup(dir, name), o, n);
        }
        if (was != null) try self.setRef(dir, name, ch.low.?) else try self.setWhite(dir, name);
    }

    /// The folder holding `path` and the last name in it, when every step is a folder.
    fn splitPath(self: *Fs, b: *Branch, path: []const u8) Error!struct { *Node, []const u8 } {
        var n = b.node;
        var rest = path;
        while (std.mem.indexOfScalar(u8, rest, '/')) |s| {
            n = try self.lookup(n, rest[0..s]);
            rest = rest[s + 1 ..];
        }
        return .{ n, rest };
    }

    /// True when nobody wrote to a local file between two looks. A program can put the modification
    /// time back after a write, but never the change time.
    fn untouched(a: sys.Stat, b: sys.Stat) bool {
        return a.ino == b.ino and a.size == b.size and sys.specToNs(a.mtimespec) == sys.specToNs(b.mtimespec) and sys.specToNs(a.ctimespec) == sys.specToNs(b.ctimespec);
    }

    /// A local file read outside the lock and found to hold exactly the object `oid`.
    pub const Same = struct { path: []const u8, st: sys.Stat, oid: Oid };

    /// Let the base supply a file whose local copy is identical. The caller has recorded the file's
    /// time with `setTime`. False, with nothing changed, when the two are not interchangeable.
    pub fn dropCopy(self: *Fs, b: *Branch, s: Same) Error!bool {
        const dir, const name = try self.splitPath(b, s.path);
        const ch = try self.resolve(dir, name);
        const up = ch.up orelse return false;
        if (ch.white or ch.ref or !ch.in_tree or kindOf(up) == .dir) return false;
        const e = (try self.dirState(dir)).lower.?.get(name, false) orelse return false;
        if (!std.mem.eql(u8, &e.oid, &s.oid)) return false;
        if (b.kids.get(.{ .parent = dir.id, .name = name })) |n| {
            if (n.writers > 0) return false;
            b.fd_cache.evict(n.id);
        }
        var pb: PathBuf = undefined;
        const path = try childPath(dir, "", name, &pb);
        const st = try sys.stat(b.upper, path);
        const mtime = sys.specToNs(st.mtimespec);
        if (!untouched(s.st, st) or st.mode != s.st.mode or st.nlink != 1) return false;
        const perm: u32 = if (e.kind == .symlink) @as(u32, st.mode) & 0o777 else if (e.mode & 0o111 != 0) 0o755 else 0o644;
        if (@as(u32, st.mode) & 0o777 != perm or try baseTime(b, dir, name) != mtime) return false;
        var db: PathBuf = undefined;
        const parent: [:0]const u8 = if (dir.kind == .branch) "." else try childPath(dir.parent.?, "", dir.name, &db);
        const before = try sys.stat(b.upper, parent);
        try sys.unlink(b.upper, path);
        b.space_clock += 1;
        self.localDel(dir, name);
        // Nothing in the folder changed for anyone who looks, so its time stays too.
        sys.setMtime(b.upper, parent, sys.specToNs(before.mtimespec)) catch {};
        dir.st = null;
        if (b.kids.get(.{ .parent = dir.id, .name = name })) |n| n.st = null;
        return true;
    }

    /// Drop a whiteout that hides nothing, so that a later base may show the name.
    pub fn dropWhite(self: *Fs, b: *Branch, path: []const u8) Error!bool {
        const dir, const name = try self.splitPath(b, path);
        const ds = try self.dirState(dir);
        const ctl = try self.ctlPtr(ds, name);
        if (!ctl.white or (if (ds.lower) |t| t.get(name, self.fold_case) != null else false)) return false;
        var pb: PathBuf = undefined;
        try sys.unlink(b.upper, try childPath(dir, undo.white_prefix, name, &pb));
        ctl.white = false;
        dir.st = null;
        return true;
    }

    /// Take a local folder away at once and return the path below the branch's `tmp` where it now
    /// is, for the caller to delete without the lock. Refused when the base has a hand in it.
    pub fn takeAway(self: *Fs, b: *Branch, path: []const u8, buf: *[64]u8) Error![:0]const u8 {
        const dir, const name = try self.splitPath(b, path);
        const ch = try self.resolve(dir, name);
        const st = ch.up orelse return error.NotFound;
        if (kindOf(st) != .dir) return error.NotDir;
        if (ch.in_tree or ch.ref or ch.low != null) return error.Access;
        var pb: PathBuf = undefined;
        const t = sys.tmpName(buf);
        try sys.rename(b.upper, try childPath(dir, "", name, &pb), b.tmp, t);
        self.localDel(dir, name);
        self.dropBelow(dir, name);
        self.changed(dir, name, true);
        self.forget(dir, name);
        return t;
    }

    /// Forget what is remembered about a local folder that just went, and about all it held.
    fn dropBelow(self: *Fs, dir: *Node, name: []const u8) void {
        const b = dir.branch orelse return;
        const top = b.kids.get(.{ .parent = dir.id, .name = name }) orelse return;
        for (b.nodes.items) |n| {
            var p: ?*Node = n;
            while (p) |x| : (p = x.parent) if (x == top) {
                b.fd_cache.evict(n.id);
                self.dropDir(n);
                n.st = null;
                break;
            };
        }
    }

    /// A Git index for the branch's base, as the mount shows it. Pending until the whole tree is here.
    pub fn buildIndex(self: *Fs, b: *Branch, token: []const u8) Error!git.IndexWriter {
        var w = try git.IndexWriter.init(self.gpa);
        errdefer w.deinit();
        if (b.base) |base| {
            b.project.trees_mu.rlock();
            const hole_opt = self.missingTreeLocked(b.project, base);
            const root_tree = if (hole_opt == null) b.project.trees.get(base).? else null;
            b.project.trees_mu.runlock();
            if (hole_opt) |hole| {
                // Everything at once first. Whatever that did not bring is asked for by itself, so
                // each round either makes progress or fails.
                const src = &b.project.source;
                const first = b.listed == null or !std.mem.eql(u8, &b.listed.?, &base);
                b.listed = base;
                tls_need = if (first) .{ .deep = .{ .src = src, .oid = base } } else .{ .tree = .{ .src = src, .oid = hole } };
                return error.Pending;
            }
            var path: PathBuf = undefined;
            b.project.trees_mu.rlock();
            defer b.project.trees_mu.runlock();
            _ = try self.indexDir(&w, b, root_tree.?, "", &path, 0);
        }
        _ = try w.finish(token);
        return w;
    }

    fn missingTreeLocked(self: *Fs, p: *Project, oid: Oid) ?Oid {
        const t = p.trees.get(oid) orelse return oid;
        for (t.entries) |e| if (e.kind == .dir) if (self.missingTreeLocked(p, e.oid)) |m| return m;
        return null;
    }

    fn indexDir(self: *Fs, w: *git.IndexWriter, b: *Branch, t: *tree.Tree, name: []const u8, path: *PathBuf, len: usize) Error!void {
        const d = try w.beginDir(name);
        var subdirs: u32 = 0;
        for (t.entries) |e| {
            const end = len + e.name.len;
            if (end + 1 >= path.len) return error.NameTooLong;
            @memcpy(path[len..end], e.name);
            if (e.kind == .dir) {
                subdirs += 1;
                path[end] = '/';
                try self.indexDir(w, b, b.project.trees.get(e.oid) orelse return error.Io, e.name, path, end + 1);
            } else try w.file(path[0..end], e.mode, e.size, e.oid, b.times.get(path[0..end]) orelse b.base_time_ns);
        }
        w.endDir(d, subdirs, t.oid);
    }

    /// Name a path as a file and as a folder. Some versions of Git take the first to mean one file
    /// only and would trust everything below a folder that was moved or removed.
    pub fn addChanged(gpa: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), path: []const u8) error{OutOfMemory}!void {
        try out.print(gpa, "{s}\x00{s}/\x00", .{ path, path });
    }

    /// Paths changed after `since`, for Git's change query. False when that is no longer known.
    pub fn changesSince(self: *Fs, b: *Branch, since: u64, out: *std.ArrayListUnmanaged(u8)) error{OutOfMemory}!bool {
        b.asked = b.clock;
        b.clock += 1;
        if (since < b.forgotten or since > b.clock) return false;
        // Fast O(changed) tail scan when `since` is covered by the chronological change log.
        if (since > b.change_log_floor) {
            var i = b.change_log.items.len;
            while (i > 0) {
                i -= 1;
                const rec = b.change_log.items[i];
                if (rec.clock < since) break;
                try addChanged(self.gpa, out, rec.key);
            }
            return true;
        }
        var it = b.changes.iterator();
        while (it.next()) |kv| if (kv.value_ptr.* >= since) {
            try addChanged(self.gpa, out, kv.key_ptr.*);
        };
        return true;
    }
};
