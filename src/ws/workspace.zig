//! Projects and branches as folders: what `~/s` means, on top of the engine in `fs.zig`.
//!
//! Everything lives in one private directory:
//!
//!   projects/<folder>/project.json          the project's name, main branch and cloud ID
//!   projects/<folder>/git                   one bare repository; every branch folder is a worktree
//!   projects/<folder>/branches/<id>         an open folder's local files, `branch.json` beside them
//!   projects/<folder>/trash/<ms>-<id>       a removed folder's, until its week is over
//!   cache, pool                             contents that can be had again; shared copies
//!
//! What is known about a branch is kept in Git refs, which move atomically and survive a crash:
//!
//!   refs/heads/<b>                 the branch
//!   refs/smithers/start/<b>        where it began; while the two agree it holds nothing of its own
//!   refs/smithers/saved/<b>        the last commit the cloud confirmed from here
//!   refs/remotes/smithers/<b>      the cloud's branch as last fetched, for `git merge smithers/<b>`
//!   refs/smithers/checkout/<b>     branches of the checkout the project was added from
//!
//! Locks, outermost first: `Proj.op` (one Git change at a time, may be held for long), `Fs.mu`,
//! `Workspace.mu` (lists and snapshots, held for moments). The engine's hooks run under `Fs.mu`.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const git = @import("git.zig");
const fetch = @import("fetch.zig");
const cache_mod = @import("cache.zig");
const fs_mod = @import("fs.zig");
const undo = @import("undo.zig");
const scan = @import("scan.zig");
const dedup = @import("dedup.zig");
const localgit = @import("localgit.zig");
const hubapi = @import("hubapi.zig");
const Fs = fs_mod.Fs;
const Oid = tree.Oid;

pub const Options = struct {
    /// Private state, absolute.
    home: []const u8,
    /// Where the folder appears, absolute. Written into each branch's Git files.
    mount: []const u8,
    /// This program, which Git runs to ask what changed.
    exe: []const u8 = "/usr/bin/false",
    /// Bytes this machine may spend on what can be had again. Null picks a share of the disk.
    budget: ?u64 = null,
    /// Clear until at least this much of the disk is free.
    keep_free: u64 = 10 << 30,
    trash_ms: i64 = 7 * std.time.ms_per_day,
    /// A branch nobody has used for this long may have its rebuildable folders cleared.
    idle_ms: i64 = 15 * std.time.ms_per_min,
    /// A branch nobody has used for this long may have its committed copies dropped.
    quiet_ms: i64 = 30_000,
    refresh_ms: i64 = 5 * std.time.ms_per_min,
    poll_ms: u32 = 500,
    /// Longest `mkdir` waits for a fresher main.
    main_wait_ms: i64 = 2000,
};

pub const Ref = struct { oid: Oid, tree: Oid, time_s: i64 };

/// Everything Git knows about one branch name.
pub const Known = struct {
    head: ?Ref = null,
    start: ?Ref = null,
    saved: ?Ref = null,
    ahead: ?Ref = null,
    origin: ?Ref = null,
    checkout: ?Ref = null,
    /// The cloud's head according to the catalog, fetched or not.
    cloud: ?Oid = null,

    fn listed(k: *const Known) bool {
        return k.head != null or k.ahead != null or k.cloud != null;
    }
    /// The branch exists only because its folder was made.
    fn empty(k: *const Known) bool {
        const h = k.head orelse return false;
        const s = k.start orelse return false;
        return eql(h.oid, s.oid) and k.saved == null and k.ahead == null and k.cloud == null and k.origin == null and k.checkout == null;
    }
};

const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    known: std.StringArrayHashMapUnmanaged(Known) = .empty,
    /// Folder name to branch name.
    folders: std.StringHashMapUnmanaged([]const u8) = .empty,

    fn destroy(self: *Snapshot, gpa: std.mem.Allocator) void {
        self.arena.deinit();
        gpa.destroy(self);
    }
};

pub const Issue = struct {
    branch: []const u8,
    code: []const u8,
    message: []const u8,
    fix: ?[]const u8 = null,
    needsPerson: bool = false,
    arena: std.heap.ArenaAllocator,
};

const Sig = struct { log_size: i64 = -1, log_ns: i64 = 0, head_ino: u64 = 0, ref_ns: i64 = 0 };

/// One open branch folder. Never freed before the daemon ends, so a thread may keep a pointer; what
/// tells whether the folder still exists is `slot`, read under `Fs.mu`.
pub const Folder = struct {
    p: *Proj,
    id: []const u8,
    name: []const u8,
    folder: []const u8,
    slot: ?*fs_mod.Branch = null,
    base_ns: i64 = 0,
    pending: ?Pending = null,
    /// Under `Fs.mu`: Git's index has been written.
    index_ready: bool = false,
    sig: Sig = .{},
    /// Under `Workspace.mu`: what HEAD names, when it is not this folder's branch.
    other: ?[]const u8 = null,
    /// The commit whose copies were last dropped, and the engine clock when the folder was measured.
    settled: ?Oid = null,
    measured_clock: u64 = std.math.maxInt(u64),
    /// The same count when `keepBudget` last dropped copies here: nothing changed, nothing to drop.
    dropped_clock: u64 = std.math.maxInt(u64),
    bytes: u64 = 0,
    /// Size of the undo log when everything it could lose was gone.
    pruned: i64 = -1,
    /// Under `Proj.op`: the files moved to a new main and Git was not told; see `mend`.
    broken: bool = false,
    use_noted_ms: i64 = 0,
    seen: struct { clock: u64 = 0, head: ?Oid = null, valid: bool = false, count: usize = 0, first: [3][]const u8 = @splat("") } = .{},
};

const Pending = struct { old: Oid, new: Oid };

pub const Proj = struct {
    ws: *Workspace,
    folder: []const u8,
    path: []const u8,
    dir: sys.Fd,
    repo: git.Repo,
    objects: localgit.LocalGit,
    main: []const u8,
    fsp: *fs_mod.Project,
    op: sys.Mutex = .{},
    load: sys.Mutex = .{},
    // Under `Workspace.mu`:
    hub: ?[]const u8 = null,
    snap: *Snapshot,
    open: std.ArrayListUnmanaged(*Folder) = .empty,
    hidden: std.StringHashMapUnmanaged(void) = .empty,
    cloud: std.StringArrayHashMapUnmanaged(Oid) = .empty,
    cloud_revision: u64 = 0,
    issues: std.StringArrayHashMapUnmanaged(*Issue) = .empty,
    has_origin: bool = false,
    fetched_ns: i64 = 0,
    fetch_ok: bool = true,
    tried_ms: i64 = 0,
    /// Under `Workspace.look_mu`: when branches last came or went.
    refs_ns: [3]i64 = @splat(0),
    /// The kernel still lists the names from before.
    names_moved: std.atomic.Value(bool) = .init(false),
    /// Under `Workspace.mu`: cached byte weights of settled (immutable) trash entries.
    trash_sizes: std.StringHashMapUnmanaged(u64) = .{},
    want_fetch: bool = false,
    want_save: bool = false,

    pub fn known(p: *Proj, name: []const u8) Known {
        p.ws.mu.lock();
        defer p.ws.mu.unlock();
        return p.snap.known.get(name) orelse .{};
    }
};

/// A signed-in connection, kept alive while any thread uses it.
const Cloud = struct {
    hub: hubapi.Hub,
    url: []const u8,
    account: []const u8,
    refs: std.atomic.Value(u32) = .init(1),
    cancel: std.atomic.Value(bool) = .init(false),

    fn release(self: *Cloud, gpa: std.mem.Allocator) void {
        if (self.refs.fetchSub(1, .acq_rel) != 1) return;
        self.hub.deinit();
        gpa.free(self.url);
        gpa.free(self.account);
        gpa.destroy(self);
    }
};

fn eql(a: Oid, b: Oid) bool {
    return std.mem.eql(u8, &a, &b);
}
fn same(a: ?Oid, b: ?Oid) bool {
    if (a == null or b == null) return a == null and b == null;
    return eql(a.?, b.?);
}
fn streql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn wallMs() i64 {
    return @divFloor(sys.nowNs(), std.time.ns_per_ms);
}

/// What went wrong, for the person who asked. `code` is stable, `fix` is a command or advice.
pub const Fault = struct { code: []const u8 = "failed", message: []const u8 = "", fix: ?[]const u8 = null };

pub const Workspace = struct {
    gpa: std.mem.Allocator,
    o: Options,
    home: sys.Fd,
    arena: std.heap.ArenaAllocator,
    arena_mu: sys.Mutex = .{},
    kept: std.StringHashMapUnmanaged(void) = .empty,
    cache: cache_mod.BlobCache,
    fetcher: fetch.Fetcher,
    fs: *Fs,
    dedup: dedup.Dedup,
    exclude: []const u8 = "",
    budget: u64,

    /// The file with the sign-in and `cloud` change together.
    sign_mu: sys.Mutex = .{},
    /// One reader of marks at a time. Taken before `Proj.load`.
    look_mu: sys.Mutex = .{},
    mu: sys.Mutex = .{},
    projects: std.ArrayListUnmanaged(*Proj) = .empty,
    cloud: ?*Cloud = null,
    offline: bool = false,
    signed_out: bool = false,
    used_bytes: u64 = 0,
    trash_bytes: u64 = 0,

    /// Whether the folder is mounted, as opposed to driven by a test.
    mounted: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    gate: sys.Mutex = .{},
    bell: sys.Cond = .{},
    /// Rung to wake every background thread; each remembers the count it last saw.
    rings: u64 = 0,
    threads: [4]?std.Thread = @splat(null),

    pub fn create(gpa: std.mem.Allocator, o: Options) !*Workspace {
        const self = try gpa.create(Workspace);
        errdefer gpa.destroy(self);
        var pb: [c.PATH_MAX]u8 = undefined;
        const home_z = try std.fmt.bufPrintSentinel(&pb, "{s}", .{o.home}, 0);
        sys.mkdirp(c.AT.FDCWD, o.home, 0o700) catch |e| if (e != error.Exists) return e;
        try sys.chmod(c.AT.FDCWD, home_z, 0o700);
        const home = try sys.openDir(c.AT.FDCWD, home_z);
        for ([_][:0]const u8{ "cache", "pool", "projects" }) |d| sys.mkdir(home, d, 0o700) catch |e| if (e != error.Exists) return e;
        self.* = .{ .gpa = gpa, .o = o, .home = home, .arena = std.heap.ArenaAllocator.init(gpa), .cache = undefined, .fetcher = undefined, .fs = undefined, .dedup = undefined, .budget = undefined };
        self.o.home = try self.keep(o.home);
        self.o.mount = try self.keep(o.mount);
        self.o.exe = try self.keep(o.exe);
        const total = if (sys.volume(home)) |v| v.total else 0;
        self.budget = o.budget orelse std.math.clamp(total / 20, 5 << 30, 50 << 30);
        self.cache = cache_mod.BlobCache.init(gpa, try sys.openDir(home, "cache"), self.budget);
        self.fetcher = .{ .gpa = gpa, .cache = &self.cache };
        try self.fetcher.start();
        self.fs = try Fs.init(gpa, &self.cache, &self.fetcher, .{ .ctx = self, .make_branch = makeBranch, .unknown_branch = unknownBranch, .put_away = putAway, .git_wanted = gitWanted, .keep_original = keepOriginal }, true);
        self.dedup = .{ .gpa = gpa, .fs = self.fs, .pool = try sys.openDir(home, "pool") };
        self.exclude = self.readExclude() catch "";
        var it = try sys.DirIter.init(home, "projects");
        defer it.deinit();
        while (it.next()) |e| {
            if (e.name[0] == '.') {
                // A project that was still being added when the daemon died.
                var nb: [300]u8 = undefined;
                sys.removeTree(home, std.fmt.bufPrintSentinel(&nb, "projects/{s}", .{e.name}, 0) catch continue) catch {};
                continue;
            }
            self.openProject(e.name) catch |err| std.log.err("project {s} cannot be opened: {t}", .{ e.name, err });
        }
        self.loadSignIn() catch |e| std.log.err("the saved sign-in cannot be used: {t}", .{e});
        return self;
    }

    /// Background work. Separate from `create` so that a test can step through it instead.
    pub fn start(self: *Workspace) !void {
        try self.dedup.start();
        const jobs = [_]*const fn (*Workspace) void{ watch, saveLoop, refreshLoop, tidyLoop };
        for (&self.threads, jobs) |*t, f| t.* = try std.Thread.spawn(.{ .stack_size = 2 << 20 }, run, .{ self, f });
    }
    fn run(self: *Workspace, f: *const fn (*Workspace) void) void {
        f(self);
    }

    /// The folder must be unmounted and its server's requests finished with `fetcher.stop()`.
    pub fn stopWork(self: *Workspace) void {
        self.stopping.store(true, .release);
        self.mu.lock();
        if (self.cloud) |k| k.cancel.store(true, .release);
        self.mu.unlock();
        self.ring();
        for (&self.threads) |*t| if (t.*) |th| {
            th.join();
            t.* = null;
        };
        self.dedup.stop();
        self.fetcher.stop();
    }

    pub fn destroy(self: *Workspace) void {
        self.fs.mu.lock();
        for (self.projects.items) |p| for (p.open.items) |f| self.saveFolder(f) catch {};
        self.fs.mu.unlock();
        self.fs.deinit();
        for (self.projects.items) |p| {
            p.objects.deinit();
            p.snap.destroy(self.gpa);
            for (p.issues.values()) |i| self.freeIssue(i);
            p.issues.deinit(self.gpa);
            p.open.deinit(self.gpa);
            p.hidden.deinit(self.gpa);
            p.cloud.deinit(self.gpa);
            var tsi = p.trash_sizes.keyIterator();
            while (tsi.next()) |k| self.gpa.free(k.*);
            p.trash_sizes.deinit(self.gpa);
            sys.close(p.dir);
        }
        self.projects.deinit(self.gpa);
        if (self.cloud) |k| k.release(self.gpa);
        self.cache.deinit();
        sys.close(self.dedup.pool);
        sys.close(self.home);
        self.arena.deinit();
        self.gpa.destroy(self);
    }

    pub fn ring(self: *Workspace) void {
        self.gate.lock();
        self.rings += 1;
        self.bell.broadcast();
        self.gate.unlock();
    }

    /// Wait for a ring after `seen`, or `ms`. False when the daemon is stopping.
    fn pause(self: *Workspace, seen: *u64, ms: u64) bool {
        const until = sys.monoMs() + @as(i64, @intCast(ms));
        self.gate.lock();
        defer self.gate.unlock();
        while (!self.stopping.load(.acquire) and self.rings == seen.*) {
            const left = until - sys.monoMs();
            if (left <= 0) break;
            self.bell.timedWait(&self.gate, @intCast(left));
        }
        seen.* = self.rings;
        return !self.stopping.load(.acquire);
    }

    /// Text that lives as long as the daemon, stored once however often it is kept.
    fn keep(self: *Workspace, s: []const u8) error{OutOfMemory}![]const u8 {
        self.arena_mu.lock();
        defer self.arena_mu.unlock();
        const a = self.arena.allocator();
        if (self.kept.getKey(s)) |k| return k;
        const own = try a.dupe(u8, s);
        try self.kept.put(a, own, {});
        return own;
    }
    fn keepf(self: *Workspace, comptime f: []const u8, args: anytype) error{OutOfMemory}![]const u8 {
        const s = try std.fmt.allocPrint(self.gpa, f, args);
        defer self.gpa.free(s);
        return self.keep(s);
    }

    /// The person's own ignore file, which counts for every repository.
    fn readExclude(self: *Workspace) ![]const u8 {
        const r = try sys.run(self.gpa, &.{ "git", "config", "--global", "--type=path", "--get", "core.excludesFile" }, "", 1 << 16, .{});
        defer self.gpa.free(r.stdout);
        const named = std.mem.trimEnd(u8, r.stdout, "\n");
        var pb: [c.PATH_MAX]u8 = undefined;
        const home = if (c.getenv("HOME")) |h| std.mem.sliceTo(h, 0) else return "";
        const path = if (r.code == 0 and named.len > 0) try std.fmt.bufPrintSentinel(&pb, "{s}", .{named}, 0) else try std.fmt.bufPrintSentinel(&pb, "{s}/.config/git/ignore", .{home}, 0);
        const text = try sys.readFile(self.gpa, c.AT.FDCWD, path, 1 << 20);
        defer self.gpa.free(text);
        return self.keep(text);
    }

    // -----------------------------------------------------------------------------------------
    // Projects

    const ProjectFile = struct { main: []const u8 = "main", hub: ?[]const u8 = null, hidden: []const []const u8 = &.{}, cloudRevision: u64 = 0, cloud: []const hubapi.Branch = &.{} };

    fn openProject(self: *Workspace, folder_in: []const u8) !void {
        const folder = try self.keep(folder_in);
        const path = try self.keepf("{s}/projects/{s}", .{ self.o.home, folder });
        var pb: [c.PATH_MAX]u8 = undefined;
        const dir = try sys.openDir(c.AT.FDCWD, try std.fmt.bufPrintSentinel(&pb, "{s}", .{path}, 0));
        errdefer sys.close(dir);
        const text = try sys.readFile(self.gpa, dir, "project.json", 64 << 20);
        defer self.gpa.free(text);
        const parsed = try std.json.parseFromSlice(ProjectFile, self.gpa, text, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const f = parsed.value;
        // What a crash left half written.
        var litter = try sys.DirIter.init(dir, ".");
        defer litter.deinit();
        while (litter.next()) |e| if (std.mem.startsWith(u8, e.name, ".sfs-t.") or std.mem.startsWith(u8, e.name, "gone-")) sys.removeTree(dir, e.name) catch {};
        for ([_][:0]const u8{ "branches", "trash" }) |d| sys.mkdir(dir, d, 0o700) catch |e| if (e != error.Exists) return e;

        const git_dir = try self.keepf("{s}/git", .{path});
        const p = blk: {
            self.arena_mu.lock();
            defer self.arena_mu.unlock();
            break :blk try self.arena.allocator().create(Proj);
        };
        const snap = try self.gpa.create(Snapshot);
        snap.* = .{ .arena = std.heap.ArenaAllocator.init(self.gpa) };
        p.* = .{ .ws = self, .folder = folder, .path = path, .dir = dir, .repo = .{ .gpa = self.gpa, .dir = git_dir }, .objects = .{ .gpa = self.gpa, .git_dir = git_dir }, .main = try self.keep(f.main), .fsp = undefined, .snap = snap };
        if (f.hub) |h| p.hub = try self.keep(h);
        for (f.hidden) |h| try p.hidden.put(self.gpa, try self.keep(h), {});
        for (f.cloud) |b| if (tree.parseOid(b.head)) |oid| try p.cloud.put(self.gpa, try self.keep(b.name), oid);
        p.cloud_revision = f.cloudRevision;
        try self.configure(p);
        if (sys.stat(dir, "fetched")) |st| p.fetched_ns = sys.specToNs(st.mtimespec) else |_| {}

        self.fs.mu.lock();
        const made = self.fs.addProject(folder, p.objects.provider());
        self.fs.mu.unlock();
        p.fsp = try made;
        p.fsp.owner = p;
        self.mu.lock();
        const added = self.projects.append(self.gpa, p);
        self.mu.unlock();
        try added;
        try self.loadRefs(p);
        var it = try sys.DirIter.init(dir, "branches");
        defer it.deinit();
        while (it.next()) |e| self.openSaved(p, e.name) catch |err| std.log.err("folder {s}/{s} cannot be opened: {t}", .{ folder, e.name, err });
        try self.loadRefs(p);
    }

    /// Names the system makes, which are nobody's work. `scan` leaves the same ones out.
    const noise = "._*\n.DS_Store\n.nfs.*\n";

    /// Settings every branch folder shares. Written again at each start: the program may have moved.
    fn configure(self: *Workspace, p: *Proj) !void {
        var qb: [2 * c.PATH_MAX]u8 = undefined;
        var q = std.Io.Writer.fixed(&qb);
        try q.writeByte('\'');
        for (self.o.exe) |ch| if (ch == '\'') try q.writeAll("'\\''") else try q.writeByte(ch);
        try q.writeAll("' fsmonitor-query");
        const settings = [_][2][]const u8{
            .{ "core.bare", "true" },               .{ "core.fsmonitor", q.buffered() },
            .{ "core.fsmonitorHookVersion", "2" },  .{ "core.untrackedCache", "true" },
            // The daemon reports a size and a time that stay true; the rest of a file's status is made up.
            // It is a local program on a local socket; only the kernel's protocol says otherwise.
            .{ "fsmonitor.allowRemote", "true" },   .{ "core.checkStat", "minimal" },
            .{ "core.trustctime", "false" },        .{ "core.ignorecase", "true" },
            .{ "core.precomposeunicode", "true" },  .{ "core.logAllRefUpdates", "true" },
            // While the folder is not mounted every worktree looks deleted. None is.
            .{ "gc.worktreePruneExpire", "never" },
            // A folder may show contents that no commit has any more, and Git does not know that.
            .{ "gc.pruneExpire", "never" },
        };
        // One process per setting is slow at start, so write only what differs.
        const now = try p.repo.attempt(&.{ "config", "--local", "--list", "-z" }, "");
        defer self.gpa.free(now.stdout);
        for (settings) |s| {
            var it = std.mem.splitScalar(u8, now.stdout, 0);
            const ok = while (it.next()) |line| {
                const nl = std.mem.indexOfScalar(u8, line, '\n') orelse continue;
                if (std.ascii.eqlIgnoreCase(line[0..nl], s[0]) and streql(line[nl + 1 ..], s[1])) break true;
            } else false;
            if (!ok) try p.repo.do(&.{ "config", "--local", s[0], s[1] });
        }
        sys.mkdir(p.dir, "git/info", 0o700) catch |e| if (e != error.Exists) return e;
        try sys.writeFileAtomic(p.dir, "git/info/exclude", noise, 0o600, false);
        const r = try p.repo.attempt(&.{ "config", "--local", "--get", "remote.origin.url" }, "");
        self.gpa.free(r.stdout);
        p.has_origin = r.code == 0;
    }

    fn saveProject(self: *Workspace, p: *Proj) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var hidden: std.ArrayListUnmanaged([]const u8) = .empty;
        var cloud: std.ArrayListUnmanaged(hubapi.Branch) = .empty;
        self.mu.lock();
        const text = blk: {
            defer self.mu.unlock();
            var it = p.hidden.keyIterator();
            while (it.next()) |k| try hidden.append(a, k.*);
            for (p.cloud.keys(), p.cloud.values()) |k, v| try cloud.append(a, .{ .name = k, .head = try a.dupe(u8, &tree.oidHex(v)) });
            break :blk try std.json.Stringify.valueAlloc(a, ProjectFile{ .main = p.main, .hub = p.hub, .hidden = hidden.items, .cloudRevision = p.cloud_revision, .cloud = cloud.items }, .{});
        };
        try sys.writeFileAtomic(p.dir, "project.json", text, 0o600, true);
    }

    pub fn find(self: *Workspace, folder: []const u8) ?*Proj {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.projects.items) |p| if (std.ascii.eqlIgnoreCase(p.folder, folder)) return p;
        return null;
    }

    fn list(self: *Workspace, a: std.mem.Allocator) ![]*Proj {
        self.mu.lock();
        defer self.mu.unlock();
        return a.dupe(*Proj, self.projects.items);
    }

    /// Read every ref again and publish what they say, here and to the engine's listings.
    pub fn loadRefs(self: *Workspace, p: *Proj) !void {
        p.load.lock();
        defer p.load.unlock();
        const out = try p.repo.run(&.{ "for-each-ref", "--format=%(objectname) %(tree) %(committerdate:unix) %(refname)", "refs/heads", "refs/remotes/origin", "refs/remotes/smithers", "refs/smithers" }, "");
        defer self.gpa.free(out);
        const s = try self.gpa.create(Snapshot);
        s.* = .{ .arena = std.heap.ArenaAllocator.init(self.gpa) };
        var published = false;
        defer if (!published) s.destroy(self.gpa);
        const a = s.arena.allocator();
        var lines = std.mem.splitScalar(u8, out, '\n');
        while (lines.next()) |line| {
            var it = std.mem.splitScalar(u8, line, ' ');
            const oid = tree.parseOid(it.next() orelse continue) orelse continue;
            const top = tree.parseOid(it.next() orelse continue) orelse continue; // not a commit
            const time = std.fmt.parseInt(i64, it.next() orelse continue, 10) catch 0;
            const ref = Ref{ .oid = oid, .tree = top, .time_s = time };
            const full = it.rest();
            inline for (.{ .{ "refs/heads/", "head" }, .{ "refs/remotes/origin/", "origin" }, .{ "refs/remotes/smithers/", "ahead" }, .{ "refs/smithers/start/", "start" }, .{ "refs/smithers/saved/", "saved" }, .{ "refs/smithers/checkout/", "checkout" } }) |k| {
                if (std.mem.startsWith(u8, full, k[0])) {
                    const name = full[k[0].len..];
                    if (k[1][0] == 'o' and streql(name, "HEAD")) break;
                    const gop = try s.known.getOrPut(a, name);
                    if (!gop.found_existing) {
                        gop.key_ptr.* = try a.dupe(u8, name);
                        gop.value_ptr.* = .{};
                    }
                    @field(gop.value_ptr, k[1]) = ref;
                }
            }
        }
        {
            self.mu.lock();
            defer self.mu.unlock();
            for (p.cloud.keys(), p.cloud.values()) |name, oid| {
                const gop = try s.known.getOrPut(a, name);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try a.dupe(u8, name);
                    gop.value_ptr.* = .{};
                }
                gop.value_ptr.cloud = oid;
            }
            // An open folder keeps its name whatever else appears.
            for (p.open.items) |f| try s.folders.put(a, try a.dupe(u8, f.folder), try a.dupe(u8, f.name));
        }
        try nameFolders(a, s);
        const Shown = @typeInfo(@typeInfo(@TypeOf(Fs.setElsewhere)).@"fn".param_types[2].?).pointer.child;
        var names: std.ArrayListUnmanaged(Shown) = .empty;
        // Held from here until the names are published. A folder that goes in between would come
        // back with them, and `mkdir` would call its name taken. The engine's lock comes first, as
        // in `putAway`.
        self.fs.mu.lock();
        defer self.fs.mu.unlock();
        {
            self.mu.lock();
            defer self.mu.unlock();
            var fi = s.folders.iterator();
            while (fi.next()) |kv| {
                const name = kv.value_ptr.*;
                const k = s.known.get(name) orelse Known{};
                const gone = p.hidden.contains(name);
                // Removed, and never had a commit: the name is free, though its ref still waits for
                // `settleTrash`.
                if (gone and k.empty() and !streql(name, p.main)) continue;
                try names.append(a, .{ kv.key_ptr.*, k.listed() and !gone });
            }
            const old = p.snap;
            p.snap = s;
            published = true;
            old.destroy(self.gpa);
        }
        // Until now another load could not have replaced `s`: `p.load` is held.
        if (try self.fs.setElsewhere(p.fsp, names.items)) p.names_moved.store(true, .release);
    }

    /// Give every branch a folder name. `/` becomes `-`; names without one go first and keep theirs.
    fn nameFolders(a: std.mem.Allocator, s: *Snapshot) !void {
        var taken: std.StringHashMapUnmanaged(void) = .empty;
        var it = s.folders.iterator();
        while (it.next()) |kv| try taken.put(a, kv.value_ptr.*, {});
        const names = try a.dupe([]const u8, s.known.keys());
        std.mem.sort([]const u8, names, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                const sx = std.mem.indexOfScalar(u8, x, '/') != null;
                const sy = std.mem.indexOfScalar(u8, y, '/') != null;
                return if (sx != sy) sy else std.mem.lessThan(u8, x, y);
            }
        }.lt);
        for (names) |n| {
            if (taken.contains(n) or n.len > 200) continue;
            const flat = try a.dupe(u8, n);
            std.mem.replaceScalar(u8, flat, '/', '-');
            var f: []const u8 = flat;
            var i: usize = 2;
            while (hasFold(&s.folders, f)) : (i += 1) f = try std.fmt.allocPrint(a, "{s}-{d}", .{ flat, i });
            try s.folders.put(a, f, n);
        }
    }

    /// The volume ignores case, so two folders may not differ in case only.
    fn hasFold(m: *const std.StringHashMapUnmanaged([]const u8), name: []const u8) bool {
        if (m.contains(name)) return true;
        for (name) |ch| {
            if (std.ascii.isUpper(ch)) break;
        } else {
            var it = m.keyIterator();
            while (it.next()) |k| if (k.*.len == name.len and std.ascii.eqlIgnoreCase(k.*, name)) return true;
            return false;
        }
        var it = m.keyIterator();
        while (it.next()) |k| if (std.ascii.eqlIgnoreCase(k.*, name)) return true;
        return false;
    }

    /// Where a new branch starts. `origin` decides when there is one; otherwise the newest of what
    /// the cloud and this machine have.
    fn newestMain(self: *Workspace, p: *Proj) ?Ref {
        const k = p.known(p.main);
        if (k.origin) |r| return r;
        const own = k.head orelse k.checkout;
        const theirs = k.ahead orelse return own;
        if (own == null or p.repo.isAncestor(own.?.oid, theirs.oid)) return theirs;
        _ = self;
        return own;
    }

    /// `stripped` names the remotes whose address had a password, which was left out.
    pub const Added = struct { folder: []const u8, stripped: []const []const u8 = &.{} };

    /// Make a project from a checkout on this machine or from a URL. The checkout is only read.
    pub fn add(self: *Workspace, target: []const u8, name: ?[]const u8, fault: *Fault) !Added {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const url = isUrl(target);
        var source: []const u8 = target;
        var origin: ?[]const u8 = null;
        var top: []const u8 = target;
        if (url) {
            source = if (std.mem.indexOf(u8, target, "://") == null and std.mem.indexOfScalar(u8, target, ':') == null) try std.fmt.allocPrint(a, "https://{s}", .{target}) else target;
            var cb: [2000]u8 = undefined;
            if (git.withoutCredential(&cb, source)) |clean| {
                fault.* = .{ .code = "credential_in_url", .message = "The address contains a password. Smithers FS does not store one.", .fix = try self.keepf("sfs add {s}", .{clean}) };
                return error.Reported;
            }
            origin = source;
        } else {
            const r = try sys.run(self.gpa, &.{ "git", "-C", target, "rev-parse", "--path-format=absolute", "--git-common-dir", "--show-toplevel" }, "", 1 << 16, .{});
            defer self.gpa.free(r.stdout);
            var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, r.stdout, "\n"), '\n');
            source = try a.dupe(u8, it.next() orelse "");
            top = try a.dupe(u8, it.next() orelse source);
            if (source.len == 0) {
                fault.* = .{ .code = "not_a_repository", .message = "That folder is not in a Git repository.", .fix = "git init" };
                return error.Reported;
            }
            if (std.mem.startsWith(u8, source, self.o.home)) {
                fault.* = .{ .code = "already_added", .message = "That folder is already part of Smithers FS." };
                return error.Reported;
            }
        }
        const folder = name orelse projectName(origin orelse self.originName(a, source) orelse top);
        if (!hubapi.validHalf(folder) or folder[0] == '.' or folder.len > 100) {
            fault.* = .{ .code = "bad_name", .message = "The project needs a folder name of letters, digits, dots, dashes and underscores.", .fix = try self.keepf("sfs add {s} --name <folder>", .{target}) };
            return error.Reported;
        }
        if (self.find(folder) != null) {
            fault.* = .{ .code = "name_taken", .message = try self.keepf("~/s already has a project named {s}.", .{folder}), .fix = try self.keepf("sfs add {s} --name <folder>", .{target}) };
            return error.Reported;
        }
        // Built under a name no listing shows, then put in place in one step.
        const tmp = try std.fmt.allocPrintSentinel(a, "projects/.{s}-{x}", .{ folder, sys.randomU64() }, 0);
        try sys.mkdir(self.home, tmp, 0o700);
        errdefer sys.removeTree(self.home, tmp) catch {};
        const repo = git.Repo{ .gpa = self.gpa, .dir = try std.fmt.allocPrint(a, "{s}/{s}/git", .{ self.o.home, tmp }) };
        var stripped: std.ArrayListUnmanaged([]const u8) = .empty;
        const main = self.importRepo(a, repo, source, top, origin, url, &stripped) catch |e| switch (e) {
            error.GitFailed, error.TimedOut => {
                fault.* = if (url) .{ .code = "clone_failed", .message = "Git could not read that address without asking for a password.", .fix = "gh auth login" } else .{ .code = "clone_failed", .message = "Git could not read that repository." };
                return error.Reported;
            },
            else => return e,
        };
        const dir = try sys.openDir(self.home, tmp);
        defer sys.close(dir);
        const text = try std.json.Stringify.valueAlloc(a, ProjectFile{ .main = main }, .{});
        try sys.writeFileAtomic(dir, "project.json", text, 0o600, true);
        if (url) try sys.writeFileAtomic(dir, "fetched", "", 0o600, false);
        try sys.rename(self.home, tmp, self.home, try std.fmt.allocPrintSentinel(a, "projects/{s}", .{folder}, 0));
        try self.openProject(folder);
        const p = self.find(folder).?;
        self.mu.lock();
        p.want_fetch = p.has_origin and !url;
        p.want_save = true;
        self.mu.unlock();
        self.ring();
        const names = blk: {
            self.arena_mu.lock();
            defer self.arena_mu.unlock();
            break :blk try self.arena.allocator().dupe([]const u8, stripped.items);
        };
        return .{ .folder = p.folder, .stripped = names };
    }

    fn originName(self: *Workspace, a: std.mem.Allocator, git_dir: []const u8) ?[]const u8 {
        const out = (git.Repo{ .gpa = self.gpa, .dir = git_dir }).run(&.{ "config", "--get", "remote.origin.url" }, "") catch return null;
        defer self.gpa.free(out);
        return a.dupe(u8, std.mem.trimEnd(u8, out, "\n")) catch null;
    }

    /// Returns the main branch's name.
    fn importRepo(self: *Workspace, a: std.mem.Allocator, repo: git.Repo, source: []const u8, top: []const u8, origin: ?[]const u8, url: bool, stripped: *std.ArrayListUnmanaged([]const u8)) ![]const u8 {
        const env = [_][2][]const u8{ .{ "GIT_TERMINAL_PROMPT", "0" }, .{ "GCM_INTERACTIVE", "never" }, .{ "GIT_SSH_COMMAND", "ssh -oBatchMode=yes -oConnectTimeout=10" }, .{ "SSH_AUTH_SOCK", if (c.getenv("SSH_AUTH_SOCK")) |v| std.mem.sliceTo(v, 0) else "" }, .{ "LC_ALL", "C" } };
        // A clone on the same volume links Git's object files instead of copying them.
        const kind: []const u8 = if (url) "--bare" else "--mirror";
        const r = try sys.run(self.gpa, &.{ "git", "clone", "-q", kind, "--template=", "--", source, repo.dir }, "", 1 << 20, .{ .env = &env, .timeout_ms = 60 * std.time.ms_per_min, .cancel = &self.stopping });
        self.gpa.free(r.stdout);
        if (r.code != 0) return error.GitFailed;

        // Sort the refs into the places this program gives them, in one transaction.
        const head = try repo.attempt(&.{ "symbolic-ref", "-q", "--short", "HEAD" }, "");
        defer self.gpa.free(head.stdout);
        const refs = try repo.run(&.{ "for-each-ref", "--format=%(objectname) %(objecttype) %(symref) %(refname)" }, "");
        defer self.gpa.free(refs);
        const place = if (url) "refs/remotes/origin/" else "refs/smithers/checkout/";
        var tx: std.ArrayListUnmanaged(u8) = .empty;
        var main: ?[]const u8 = null;
        var it = std.mem.splitScalar(u8, refs, '\n');
        while (it.next()) |line| {
            var f = std.mem.splitScalar(u8, line, ' ');
            const oid = f.next() orelse continue;
            const kind_of = f.next() orelse continue;
            const sym = f.next() orelse continue;
            const name = f.rest();
            if (streql(name, "refs/remotes/origin/HEAD") and std.mem.startsWith(u8, sym, "refs/remotes/origin/")) main = try a.dupe(u8, sym["refs/remotes/origin/".len..]);
            const stays = std.mem.startsWith(u8, name, "refs/tags/") or std.mem.startsWith(u8, name, "refs/remotes/");
            if (stays) continue;
            if (std.mem.startsWith(u8, name, "refs/heads/") and streql(kind_of, "commit")) try tx.print(a, "create {s}{s} {s}\n", .{ place, name["refs/heads/".len..], oid });
            try tx.print(a, "delete {s}\n", .{name});
        }
        // The shared repository itself is on no branch, so that every branch can have a folder. Git's
        // own reftable format says it with this name, which no branch can have.
        try sys.writeFileAtomic(c.AT.FDCWD, try std.fmt.allocPrintSentinel(a, "{s}/HEAD", .{repo.dir}, 0), "ref: refs/heads/.invalid\n", 0o644, false);
        if (tx.items.len > 0) self.gpa.free(try repo.run(&.{ "update-ref", "--no-deref", "--stdin" }, tx.items));

        // The clone's own settings are about the checkout; take the ones that belong to the project.
        const old = try repo.attempt(&.{ "config", "--local", "--remove-section", "remote.origin" }, "");
        self.gpa.free(old.stdout);
        if (url) {
            try repo.do(&.{ "config", "--local", "remote.origin.url", origin.? });
            try repo.do(&.{ "config", "--local", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*" });
        } else try self.copySettings(a, repo, source, top, stripped);

        const own = std.mem.trimEnd(u8, head.stdout, "\n");
        if (main == null and url and own.len > 0) main = own;
        const candidates = [_]?[]const u8{ main, "main", "master", if (own.len > 0) own else null };
        for ([_][]const u8{ "refs/remotes/origin/", "refs/smithers/checkout/" }) |where| for (candidates) |cand| {
            const n = cand orelse continue;
            const oid = try repo.resolve(try std.fmt.allocPrint(a, "{s}{s}^{{commit}}", .{ where, n })) orelse continue;
            const hex = tree.oidHex(oid);
            self.gpa.free(try repo.run(&.{ "update-ref", "--stdin" }, try std.fmt.allocPrint(a, "create refs/heads/{s} {s}\ncreate refs/smithers/start/{s} {s}\n", .{ n, &hex, n, &hex })));
            return a.dupe(u8, n);
        };
        // No commit yet: the first one will be on this branch.
        return a.dupe(u8, if (own.len > 0) own else "main");
    }

    /// Remotes and identity, so that `git push origin`, `gh` and commits work as in the checkout.
    fn copySettings(self: *Workspace, a: std.mem.Allocator, to: git.Repo, source: []const u8, top: []const u8, stripped: *std.ArrayListUnmanaged([]const u8)) !void {
        const out = (git.Repo{ .gpa = self.gpa, .dir = source }).run(&.{ "config", "--local", "--list", "-z" }, "") catch return;
        defer self.gpa.free(out);
        var it = std.mem.splitScalar(u8, out, 0);
        while (it.next()) |line| {
            const nl = std.mem.indexOfScalar(u8, line, '\n') orelse continue;
            const key = line[0..nl];
            var value = line[nl + 1 ..];
            const remote = std.mem.startsWith(u8, key, "remote.") and (std.mem.endsWith(u8, key, ".url") or std.mem.endsWith(u8, key, ".pushurl") or std.mem.endsWith(u8, key, ".fetch"));
            const own = std.mem.startsWith(u8, key, "user.") or std.mem.startsWith(u8, key, "gpg.") or streql(key, "commit.gpgsign") or streql(key, "tag.gpgsign") or streql(key, "pull.rebase") or
                // A relative hooks folder, such as husky's, is inside every branch folder too.
                (streql(key, "core.hookspath") and value.len > 0 and value[0] != '/');
            if (!remote and !own) continue;
            var cb: [4000]u8 = undefined;
            if (remote and !std.mem.endsWith(u8, key, ".fetch")) {
                if (git.withoutCredential(&cb, value)) |clean| {
                    value = clean;
                    const name = key["remote.".len..std.mem.lastIndexOfScalar(u8, key, '.').?];
                    for (stripped.items) |x| {
                        if (streql(x, name)) break;
                    } else try stripped.append(a, try self.keep(name));
                }
                // Git reads a relative path from the checkout, which is not where this repository is.
                if (value.len > 0 and value[0] == '.') value = try std.fmt.allocPrint(a, "{s}/{s}", .{ top, value });
            }
            try to.do(&.{ "config", "--local", "--add", key, value });
        }
    }

    // -----------------------------------------------------------------------------------------
    // Branch folders

    const FolderFile = struct {
        folder: []const u8,
        branch: []const u8,
        base: ?[]const u8 = null,
        baseNs: i64 = 0,
        pending: ?[2][]const u8 = null,
        times: std.json.ArrayHashMap(i64) = .{},
    };

    fn stateOf(p: *Proj, a: std.mem.Allocator, name: []const u8, branch: []const u8) ![:0]const u8 {
        _ = p;
        return std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ name, branch }, 0);
    }

    /// Write down what the folder stands on. Needs `Fs.mu`.
    fn saveFolder(self: *Workspace, f: *Folder) fs_mod.Error!void {
        const b = f.slot orelse return;
        return self.writeFolder(f, b, b.base);
    }

    fn writeFolder(self: *Workspace, f: *Folder, b: *fs_mod.Branch, base: ?Oid) fs_mod.Error!void {
        var out: std.Io.Writer.Allocating = .init(self.gpa);
        defer out.deinit();
        var file = FolderFile{ .folder = f.folder, .branch = f.name, .baseNs = f.base_ns };
        const hex: [40]u8 = if (base) |o| tree.oidHex(o) else undefined;
        if (base != null) file.base = &hex;
        const ph: [2][40]u8 = if (f.pending) |x| .{ tree.oidHex(x.old), tree.oidHex(x.new) } else undefined;
        if (f.pending != null) file.pending = .{ &ph[0], &ph[1] };
        var it = b.times.iterator();
        defer file.times.map.deinit(self.gpa);
        while (it.next()) |kv| try file.times.map.put(self.gpa, kv.key_ptr.*, kv.value_ptr.*);
        std.json.Stringify.value(file, .{}, &out.writer) catch return error.OutOfMemory;
        try sys.writeFileAtomic(b.dir, "branch.json", out.written(), 0o600, true);
    }

    fn adminPath(f: *const Folder, buf: []u8, name: []const u8) ![:0]const u8 {
        return std.fmt.bufPrintSentinel(buf, "git/worktrees/{s}{s}{s}", .{ f.id, if (name.len > 0) "/" else "", name }, 0);
    }

    /// The files by which Git knows a linked worktree. Safe to repeat.
    fn writeAdmin(self: *Workspace, f: *Folder) !void {
        const d = f.p.dir;
        var b1: [600]u8 = undefined;
        var b2: [c.PATH_MAX]u8 = undefined;
        sys.mkdir(d, "git/worktrees", 0o700) catch |e| if (e != error.Exists) return e;
        sys.mkdir(d, try adminPath(f, &b1, ""), 0o700) catch |e| if (e != error.Exists) return e;
        if (!sys.exists(d, try adminPath(f, &b1, "HEAD"))) try sys.writeFileAtomic(d, try adminPath(f, &b1, "HEAD"), try std.fmt.bufPrint(&b2, "ref: refs/heads/{s}\n", .{f.name}), 0o600, false);
        try sys.writeFileAtomic(d, try adminPath(f, &b1, "commondir"), "../..\n", 0o600, false);
        try sys.writeFileAtomic(d, try adminPath(f, &b1, "gitdir"), try std.fmt.bufPrint(&b2, "{s}/{s}/{s}/.git\n", .{ self.o.mount, f.p.folder, f.folder }), 0o600, false);
        try sys.writeFileAtomic(d, try adminPath(f, &b1, "locked"), "in use by Smithers FS\n", 0o600, false);
    }

    fn newFolder(self: *Workspace, p: *Proj, id: []const u8, folder: []const u8, name: []const u8) !*Folder {
        const f = blk: {
            self.arena_mu.lock();
            defer self.arena_mu.unlock();
            break :blk try self.arena.allocator().create(Folder);
        };
        f.* = .{ .p = p, .id = try self.keep(id), .folder = try self.keep(folder), .name = try self.keep(name) };
        return f;
    }

    /// Hand a state directory to the engine and list the folder as open.
    fn attach(self: *Workspace, f: *Folder, dir: sys.Fd, base: ?Oid, times: ?*const std.json.ArrayHashMap(i64)) !void {
        const p = f.p;
        self.fs.mu.lock();
        defer self.fs.mu.unlock();
        const b = try self.fs.addBranch(p.fsp, f.folder, dir, .{ .base = base, .base_time_ns = f.base_ns, .owner = f });
        f.slot = b;
        b.used_ms.store(sys.monoMs(), .monotonic);
        if (times) |t| for (t.map.keys(), t.map.values()) |k, v| try self.fs.setTime(b, k, v);
        self.mu.lock();
        defer self.mu.unlock();
        try p.open.append(self.gpa, f);
        _ = p.hidden.remove(f.name);
    }

    /// Open a folder an earlier run of the daemon left.
    fn openSaved(self: *Workspace, p: *Proj, id: []const u8) !void {
        var pb: [600]u8 = undefined;
        const dir = try sys.openDir(p.dir, try std.fmt.bufPrintSentinel(&pb, "branches/{s}", .{id}, 0));
        errdefer sys.close(dir);
        const text = sys.readFile(self.gpa, dir, "branch.json", 256 << 20) catch |e| {
            if (e == error.NotFound) sys.removeTree(p.dir, try std.fmt.bufPrintSentinel(&pb, "branches/{s}", .{id}, 0)) catch {}; // it was never shown
            return e;
        };
        defer self.gpa.free(text);
        const parsed = try std.json.parseFromSlice(FolderFile, self.gpa, text, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        var s = parsed.value;
        const f = try self.newFolder(p, id, s.folder, s.branch);
        f.base_ns = s.baseNs;
        try self.writeAdmin(f);
        if (s.pending) |x| {
            // The files had moved to the new main and Git had not been told yet.
            const old = tree.parseOid(x[0]) orelse return error.Io;
            const new = tree.parseOid(x[1]) orelse return error.Io;
            var rb: [300]u8 = undefined;
            p.repo.moveRef(try std.fmt.bufPrint(&rb, "refs/heads/{s}", .{f.name}), new, old) catch {};
            // While our lock is there the new index was not put in place, and the old one is about
            // the old files. Without it the index is right, and a person may have staged into it.
            if (try self.ourLock(f)) for ([_][]const u8{ "index", "index.lock" }) |n| sys.unlink(p.dir, try adminPath(f, &pb, n)) catch {};
            // Done, once. Another crash must not take an index a person has staged into since.
            s.pending = null;
            const done = try std.json.Stringify.valueAlloc(self.gpa, s, .{});
            defer self.gpa.free(done);
            try sys.writeFileAtomic(dir, "branch.json", done, 0o600, true);
        }
        if (try self.ourLock(f)) sys.unlink(p.dir, try adminPath(f, &pb, "index.lock")) catch {};
        f.index_ready = sys.exists(p.dir, try adminPath(f, &pb, "index"));
        try self.attach(f, dir, if (s.base) |h| tree.parseOid(h) else null, &s.times);
        if (sys.stat(dir, "used")) |st| {
            self.fs.mu.lock();
            defer self.fs.mu.unlock();
            f.slot.?.used_ms.store(sys.monoMs() - @max(0, @divFloor(sys.nowNs() - sys.specToNs(st.mtimespec), std.time.ns_per_ms)), .monotonic);
        } else |_| {}
    }

    /// Engine hook, on a fetch thread: put a branch folder in place.
    fn makeBranch(ctx: *anyopaque, fsp: *fs_mod.Project, folder: []const u8, create_it: bool) fs_mod.Error!void {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        const p: *Proj = @ptrCast(@alignCast(fsp.owner.?));
        self.makeFolder(p, folder, create_it) catch |e| return switch (e) {
            error.NotFound, error.Exists, error.Invalid, error.NoSpace, error.NameTooLong, error.OutOfMemory, error.Access => |k| @errorCast(k),
            else => {
                std.log.err("{s}/{s} could not be opened: {t}", .{ p.folder, folder, e });
                return error.Io;
            },
        };
    }

    pub fn makeFolder(self: *Workspace, p: *Proj, folder: []const u8, create_it: bool) !void {
        if (create_it) {
            if (!git.validBranch(folder)) return error.Invalid;
            self.freshenMain(p);
        }
        const named = blk: {
            self.mu.lock();
            defer self.mu.unlock();
            break :blk if (p.snap.folders.get(folder)) |n| try self.gpa.dupe(u8, n) else null;
        };
        defer if (named) |n| self.gpa.free(n);
        // Outside `op`: a large branch takes a while, and others in the project need not wait.
        if (!create_it) try self.bringNewest(p, named orelse return error.NotFound);
        p.op.lock();
        defer p.op.unlock();
        var nb: [600]u8 = undefined;
        self.mu.lock();
        const is_open = for (p.open.items) |f| {
            if (std.ascii.eqlIgnoreCase(f.folder, folder)) break true;
        } else false;
        self.mu.unlock();
        if (is_open) return if (create_it) error.Exists else {};
        const at = if (create_it) blk: {
            const k = p.known(folder);
            // The ref of a folder that was removed without a commit of its own is free again.
            if (k.listed() and !k.empty()) return error.Exists;
            const from = self.newestMain(p) orelse break :blk null;
            const hex = tree.oidHex(from.oid);
            const zero: [40]u8 = @splat('0');
            const old = if (k.head) |h| tree.oidHex(h.oid) else zero;
            const tx = try std.fmt.allocPrint(self.gpa, "update refs/heads/{s} {s} {s}\nupdate refs/smithers/start/{s} {s}\n", .{ folder, &hex, &old, folder, &hex });
            defer self.gpa.free(tx);
            self.gpa.free(p.repo.run(&.{ "update-ref", "--stdin" }, tx) catch |e| return if (e == error.GitFailed) error.Exists else e);
            break :blk from;
        } else try self.bringHead(p, named.?);
        const name = if (create_it) folder else named.?;

        const id = try std.fmt.bufPrint(nb[0..300], "{s}-{x:0>8}", .{ folder[0..@min(folder.len, 100)], @as(u32, @truncate(sys.randomU64())) });
        const f = try self.newFolder(p, id, folder, name);
        // A commit's own time would make a build tool think nothing is newer than its last output.
        f.base_ns = @divFloor(sys.nowNs(), std.time.ns_per_s) * std.time.ns_per_s;
        try self.writeAdmin(f);
        const dir_name = try std.fmt.bufPrintSentinel(nb[300..], "branches/{s}", .{f.id}, 0);
        try sys.mkdir(p.dir, dir_name, 0o700);
        const dir = try sys.openDir(p.dir, dir_name);
        errdefer sys.close(dir);
        try sys.mkdir(dir, "upper", 0o755);
        var gb: [c.PATH_MAX]u8 = undefined;
        try sys.writeFileAtomic(dir, "upper/.git", try std.fmt.bufPrint(&gb, "gitdir: {s}/git/worktrees/{s}\n", .{ p.path, f.id }), 0o644, false);
        try sys.writeFileAtomic(dir, "used", "", 0o600, false);
        var none = fs_mod.Branch{ .folder = "", .project = p.fsp, .dir = dir, .upper = -1, .removed = -1, .tmp = -1, .log = -1, .base = null, .base_time_ns = 0, .arena = std.heap.ArenaAllocator.init(self.gpa) };
        defer none.arena.deinit();
        try self.writeFolder(f, &none, if (at) |r| r.tree else null);
        try self.attach(f, dir, if (at) |r| r.tree else null, null);
        try self.loadRefs(p);
        self.ring();
    }

    /// Fetch what the cloud's branch has and this machine lacks.
    fn bringNewest(self: *Workspace, p: *Proj, name: []const u8) !void {
        const k = p.known(name);
        if (k.cloud == null or same(if (k.ahead) |r| r.oid else null, k.cloud)) return;
        self.fetchCloud(p, name) catch |e| if (k.head == null and k.ahead == null) return e;
        try self.loadRefs(p);
    }

    /// The commit an existing branch opens at, with `refs/heads` pointing to it. Needs `p.op`.
    fn bringHead(self: *Workspace, p: *Proj, name: []const u8) !?Ref {
        const k = p.known(name);
        const theirs = k.ahead orelse k.checkout orelse k.origin;
        if (k.head) |h| {
            // Someone added to the cloud's branch, and there is nothing here it lacks.
            const t = k.ahead orelse return h;
            if (eql(t.oid, h.oid) or !p.repo.isAncestor(h.oid, t.oid)) return h;
            try self.setHead(p, name, t.oid, h.oid, true);
            return t;
        }
        const t = theirs orelse {
            if (streql(name, p.main)) return null;
            return error.NotFound;
        };
        try self.setHead(p, name, t.oid, null, k.ahead != null);
        return t;
    }

    fn setHead(self: *Workspace, p: *Proj, name: []const u8, new: Oid, old: ?Oid, saved: bool) !void {
        const tx = try self.headUpdate(name, new, old, saved);
        defer self.gpa.free(tx);
        self.gpa.free(try p.repo.run(&.{ "update-ref", "--stdin" }, tx));
    }

    /// The ref updates that put a branch at a commit it holds nothing beyond.
    fn headUpdate(self: *Workspace, name: []const u8, new: Oid, old: ?Oid, saved: bool) ![]u8 {
        const hex = tree.oidHex(new);
        const zero: [40]u8 = @splat('0');
        var tx: std.ArrayListUnmanaged(u8) = .empty;
        errdefer tx.deinit(self.gpa);
        try tx.print(self.gpa, "update refs/heads/{s} {s} {s}\nupdate refs/smithers/start/{s} {s}\n", .{ name, &hex, if (old) |o| &tree.oidHex(o) else &zero, name, &hex });
        if (saved) try tx.print(self.gpa, "update refs/smithers/saved/{s} {s}\n", .{ name, &hex });
        return tx.toOwnedSlice(self.gpa);
    }

    /// Engine hook, under its lock: a name nobody knows was asked for.
    fn unknownBranch(ctx: *anyopaque, fsp: *fs_mod.Project, _: []const u8) void {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        const p: *Proj = @ptrCast(@alignCast(fsp.owner orelse return));
        self.mu.lock();
        const again = p.has_origin and !p.want_fetch and sys.monoMs() - p.tried_ms > 30_000;
        if (again) p.want_fetch = true;
        self.mu.unlock();
        if (again) self.ring();
    }

    /// Engine hook, under its lock: the folder's last entry is gone and now the folder goes. Two
    /// renames; everything that takes time happens later, in `settleTrash`.
    fn putAway(ctx: *anyopaque, b: *fs_mod.Branch) fs_mod.Error!void {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        const f: *Folder = @ptrCast(@alignCast(b.owner.?));
        const p = f.p;
        try self.moveToTrash(f);
        f.slot = null;
        self.mu.lock();
        for (p.open.items, 0..) |x, i| if (x == f) {
            _ = p.open.swapRemove(i);
            break;
        };
        p.hidden.put(self.gpa, f.name, {}) catch {};
        // The snapshot may be older than a commit made a moment ago, so ask the ref itself.
        const k = p.snap.known.get(f.name) orelse Known{};
        self.mu.unlock();
        self.fs.unlistElsewhere(p.fsp, f.folder);
        if (k.empty() and !streql(f.name, p.main)) {
            var pb: [600]u8 = undefined;
            var hb: [64]u8 = undefined;
            const path = std.fmt.bufPrintSentinel(&pb, "git/refs/heads/{s}", .{f.name}, 0) catch return;
            const fd = sys.open(p.dir, path, .{ .ACCMODE = .RDONLY }, 0) catch return;
            defer sys.close(fd);
            const n = sys.preadAll(fd, &hb, 0) catch return;
            if (n >= 40) if (tree.parseOid(hb[0..40])) |now| if (eql(now, k.start.?.oid)) self.fs.forgetElsewhere(p.fsp, f.folder);
        }
        self.ring();
    }

    fn moveToTrash(self: *Workspace, f: *Folder) sys.Error!void {
        _ = self;
        var b1: [600]u8 = undefined;
        var b2: [600]u8 = undefined;
        const ms = wallMs();
        const from = std.fmt.bufPrintSentinel(&b1, "branches/{s}", .{f.id}, 0) catch return error.NameTooLong;
        const to = std.fmt.bufPrintSentinel(&b2, "trash/{d}-{s}", .{ ms, f.id }, 0) catch return error.NameTooLong;
        try sys.rename(f.p.dir, from, f.p.dir, to);
        const admin = adminPath(f, &b1, "") catch return;
        const beside = std.fmt.bufPrintSentinel(&b2, "trash/{d}-{s}/admin", .{ ms, f.id }, 0) catch return;
        sys.rename(f.p.dir, admin, f.p.dir, beside) catch {};
    }

    /// What Git should be told when it asks for the first time: everything ever edited here.
    const first_token = "sfs:0:0";

    /// Engine hook, under its lock: a program is about to read `.git`.
    fn gitWanted(ctx: *anyopaque, b: *fs_mod.Branch) fs_mod.Error!void {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        const f: *Folder = @ptrCast(@alignCast(b.owner orelse return));
        if (f.index_ready) return;
        var pb: [600]u8 = undefined;
        const path = adminPath(f, &pb, "index") catch return error.NameTooLong;
        if (!sys.exists(f.p.dir, path)) {
            var w = try self.fs.buildIndex(b, first_token);
            defer w.deinit();
            try sys.writeFileAtomic(f.p.dir, path, w.out.items, 0o600, false);
        }
        f.index_ready = true;
    }

    pub fn testGitWanted(self: *Workspace, _: *Fs, b: *fs_mod.Branch) fs_mod.Error!void {
        return gitWanted(self, b);
    }

    /// Engine hook. Every object is in the project's repository already.
    fn keepOriginal(_: *anyopaque, _: *fs_mod.Project, _: Oid) void {}

    /// The answer to Git's change query for the folder that contains `path`: a new token, then the
    /// changed paths. Null when the path is in no open folder.
    pub fn changes(self: *Workspace, path: []const u8, token: []const u8, out: *std.ArrayListUnmanaged(u8)) !bool {
        if (!std.mem.startsWith(u8, path, self.o.mount) or path.len <= self.o.mount.len + 1) return false;
        var it = std.mem.splitScalar(u8, path[self.o.mount.len + 1 ..], '/');
        const p = self.find(it.next().?) orelse return false;
        const name = it.next() orelse return false;
        var parts = std.mem.splitScalar(u8, token, ':');
        _ = parts.next();
        const session = std.fmt.parseInt(u64, parts.next() orelse "0", 16) catch 0;
        const since = std.fmt.parseInt(u64, parts.next() orelse "0", 10) catch 0;

        self.fs.mu.rlock();
        defer self.fs.mu.runlock();
        const b = p.fsp.branches.get(name) orelse return false;
        b.mu.lock();
        defer b.mu.unlock();
        try out.print(self.gpa, "sfs:{x}:{d}", .{ self.fs.session, b.clock });
        try out.append(self.gpa, 0);
        const at = out.items.len;
        if (session == self.fs.session and try self.fs.changesSince(b, since, out)) return true;
        out.items.len = at;
        // An index from an earlier run, or a change list that grew too long. It may hold names that
        // are gone without a trace, so only looking at everything is right.
        if (!streql(token, first_token)) {
            _ = try self.fs.changesSince(b, b.clock, out);
            out.items.len = at;
            try out.appendSlice(self.gpa, "/\x00");
            return true;
        }
        // An index this daemon wrote and Git has not written since. It holds the base and nothing
        // else, so what differs has a local entry or a time of its own.
        _ = try self.fs.changesSince(b, b.clock, out);
        out.items.len = at;
        var ti = b.times.keyIterator();
        while (ti.next()) |k| {
            try Fs.addChanged(self.gpa, out, k.*);
        }
        var rel: std.ArrayListUnmanaged(u8) = .empty;
        defer rel.deinit(self.gpa);
        try self.localNames(b, &rel, out);
        return true;
    }

    fn localNames(self: *Workspace, b: *fs_mod.Branch, rel: *std.ArrayListUnmanaged(u8), out: *std.ArrayListUnmanaged(u8)) !void {
        var pb: [c.PATH_MAX]u8 = undefined;
        var it = try sys.DirIter.init(b.upper, if (rel.items.len == 0) "." else try std.fmt.bufPrintSentinel(&pb, "{s}", .{rel.items[0 .. rel.items.len - 1]}, 0));
        defer it.deinit();
        while (it.next()) |e| {
            var name: []const u8 = e.name;
            const control = std.mem.startsWith(u8, name, undo.white_prefix) or std.mem.startsWith(u8, name, undo.ref_prefix);
            if (control) name = name[undo.white_prefix.len..];
            if (rel.items.len == 0 and streql(name, ".git")) continue;
            const len = rel.items.len;
            defer rel.items.len = len;
            try rel.appendSlice(self.gpa, name);
            const dir = !control and e.kind == c.DT.DIR;
            if (dir) try rel.append(self.gpa, '/');
            // Git ignores a regenerated folder as a whole.
            if (dir and !fs_mod.isScratchName(name)) try self.localNames(b, rel, out);
            try Fs.addChanged(self.gpa, out, std.mem.trimEnd(u8, rel.items, "/"));
        }
    }

    // -----------------------------------------------------------------------------------------
    // Watching branches move

    fn watch(self: *Workspace) void {
        var seen: u64 = 0;
        while (self.pause(&seen, self.o.poll_ms)) self.look();
    }

    /// Notice commits, merges, pulls, amends and rebases by their marks on the native disk.
    pub fn look(self: *Workspace) void {
        self.look_mu.lock();
        defer self.look_mu.unlock();
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const ps = self.list(arena.allocator()) catch return;
        for (ps) |p| {
            if (p.names_moved.swap(false, .acq_rel)) self.renew(&.{std.fmt.allocPrint(arena.allocator(), "{s}/{s}", .{ self.o.mount, p.folder }) catch continue});
            self.mu.lock();
            const open = arena.allocator().dupe(*Folder, p.open.items) catch &.{};
            self.mu.unlock();
            var moved = false;
            for (open) |f| if (self.lookAt(f)) {
                moved = true;
            };
            const refs = [3]i64{ marked(p.dir, "git/refs/heads"), marked(p.dir, "git/refs/remotes/origin"), marked(p.dir, "git/packed-refs") };
            if (!moved and std.meta.eql(refs, p.refs_ns)) continue;
            p.refs_ns = refs;
            self.loadRefs(p) catch continue;
            self.mu.lock();
            p.want_save = true;
            self.mu.unlock();
            self.ring();
        }
    }

    /// Make the kernel ask again about paths this program changed itself. It trusts what it knows
    /// for up to a minute, except when a file is opened. Another process opens them: a thread that
    /// waited for the mount it serves could wait forever. No lock may be held that a request needs.
    fn renew(self: *Workspace, paths: []const []const u8) void {
        if (!self.mounted.load(.acquire) or paths.len == 0) return;
        const input = std.mem.join(self.gpa, "\x00", paths) catch return;
        defer self.gpa.free(input);
        const r = sys.run(self.gpa, &.{ self.o.exe, "renew" }, input, 1024, .{ .timeout_ms = 10_000, .cancel = &self.stopping }) catch |e| return std.log.warn("the kernel was not told of {d} paths: {t}", .{ paths.len, e });
        self.gpa.free(r.stdout);
    }

    fn marked(dir: sys.Fd, path: [:0]const u8) i64 {
        return if (sys.stat(dir, path)) |st| sys.specToNs(st.mtimespec) else |_| 0;
    }

    fn lookAt(self: *Workspace, f: *Folder) bool {
        var pb: [600]u8 = undefined;
        var s = Sig{};
        if (sys.stat(f.p.dir, adminPath(f, &pb, "logs/HEAD") catch return false)) |st| {
            s.log_size = st.size;
            s.log_ns = sys.specToNs(st.mtimespec);
        } else |_| {}
        if (sys.stat(f.p.dir, std.fmt.bufPrintSentinel(&pb, "git/refs/heads/{s}", .{f.name}, 0) catch return false)) |st| s.ref_ns = sys.specToNs(st.mtimespec) else |_| {}
        if (sys.stat(f.p.dir, adminPath(f, &pb, "HEAD") catch return false)) |st| s.head_ino = st.ino else |_| return false;
        if (std.meta.eql(s, f.sig)) return false;
        f.sig = s;
        var hb: [400]u8 = undefined;
        const fd = sys.open(f.p.dir, adminPath(f, &pb, "HEAD") catch return true, .{ .ACCMODE = .RDONLY }, 0) catch return true;
        defer sys.close(fd);
        const text = std.mem.trimEnd(u8, hb[0 .. sys.preadAll(fd, &hb, 0) catch return true], "\n");
        const prefix = "ref: refs/heads/";
        var other: ?[]const u8 = null;
        if (std.mem.startsWith(u8, text, prefix)) {
            if (!streql(text[prefix.len..], f.name)) other = self.keep(text[prefix.len..]) catch null;
        } else {
            // A rebase in progress has no branch for a while.
            const busy = for ([_][]const u8{ "rebase-merge", "rebase-apply", "BISECT_LOG" }) |n| {
                if (sys.exists(f.p.dir, adminPath(f, &pb, n) catch continue)) break true;
            } else false;
            if (!busy) other = "no branch";
        }
        self.mu.lock();
        f.other = other;
        self.mu.unlock();
        return true;
    }

    // -----------------------------------------------------------------------------------------
    // Fresh main

    /// Give a stale main a short chance to become fresh before a branch starts from it.
    fn freshenMain(self: *Workspace, p: *Proj) void {
        const t0 = sys.monoMs();
        self.mu.lock();
        const now = wallMs();
        const wanted = p.has_origin and self.threads[2] != null and now - @divFloor(p.fetched_ns, std.time.ns_per_ms) > 60_000 and (p.want_fetch or t0 - p.tried_ms > 10_000);
        if (wanted) p.want_fetch = true;
        self.mu.unlock();
        if (!wanted) return;
        self.ring();
        while (sys.monoMs() - t0 < self.o.main_wait_ms and !self.stopping.load(.acquire)) {
            sys.sleepMs(10);
            self.mu.lock();
            const done = !p.want_fetch;
            self.mu.unlock();
            if (done) return;
        }
    }

    fn refreshLoop(self: *Workspace) void {
        var seen: u64 = 0;
        var asked_ms: i64 = 0;
        while (true) {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            for (self.list(arena.allocator()) catch &.{}) |p| {
                self.mu.lock();
                const due = p.has_origin and (p.want_fetch or sys.monoMs() - p.tried_ms > self.o.refresh_ms or p.tried_ms == 0);
                self.mu.unlock();
                if (due) self.refresh(p);
                self.advanceMain(p) catch |e| if (e != error.Gone) std.log.warn("{s}/{s} did not move forward: {t}", .{ p.folder, p.main, e });
                if (self.stopping.load(.acquire)) return;
            }
            if (sys.monoMs() - asked_ms > 15_000) {
                self.readCatalog() catch {};
                asked_ms = sys.monoMs();
            }
            if (!self.pause(&seen, 5000)) return;
        }
    }

    /// Fetch `origin` as the person would, but never ask them anything.
    pub fn refresh(self: *Workspace, p: *Proj) void {
        const r = p.repo.attemptWith(&.{ "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=20", "fetch", "--quiet", "--prune", "--no-tags", "--no-write-fetch-head", "origin" }, "", .{ .timeout_ms = 10 * std.time.ms_per_min, .cancel = &self.stopping });
        const ok = if (r) |x| blk: {
            self.gpa.free(x.stdout);
            break :blk x.code == 0;
        } else |_| false;
        if (ok) {
            sys.writeFileAtomic(p.dir, "fetched", "", 0o600, false) catch {};
            self.loadRefs(p) catch {};
        }
        self.mu.lock();
        defer self.mu.unlock();
        p.fetch_ok = ok;
        if (ok) p.fetched_ns = sys.nowNs();
        p.tried_ms = sys.monoMs();
        p.want_fetch = false;
    }

    fn folderOf(self: *Workspace, p: *Proj, name: []const u8) ?*Folder {
        self.mu.lock();
        defer self.mu.unlock();
        for (p.open.items) |f| if (streql(f.name, name)) return f;
        return null;
    }

    /// Move `main` to the newest known main while it holds no edits or commits of its own.
    pub fn advanceMain(self: *Workspace, p: *Proj) !void {
        if (self.folderOf(p, p.main)) |f| if (f.broken) try self.mend(p, f);
        const now = p.known(p.main);
        const h = now.head orelse return;
        {
            const t = now.origin orelse now.ahead orelse return;
            if (eql(t.oid, h.oid)) return;
        }
        p.op.lock();
        var held = true;
        defer if (held) p.op.unlock();
        const k = p.known(p.main);
        const head = (k.head orelse return).oid;
        const target = self.newestMain(p) orelse return;
        if (eql(target.oid, head) or !p.repo.isAncestor(head, target.oid)) return;
        const f = self.folderOf(p, p.main) orelse {
            try self.setHead(p, p.main, target.oid, head, false);
            try self.loadRefs(p);
            return self.wantSave(p);
        };
        var pb: [600]u8 = undefined;
        self.mu.lock();
        const elsewhere = f.other != null;
        self.mu.unlock();
        if (elsewhere) return;
        for ([_][]const u8{ "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply" }) |n| if (sys.exists(p.dir, try adminPath(f, &pb, n))) return;
        try self.dropCopies(f);

        var lb: [600]u8 = undefined;
        const lock = try adminPath(f, &lb, "index.lock");
        if (!try takeLock(p, lock)) return; // Git is at work
        var locked = true;
        var moved_files = false;
        defer if (locked) {
            // The old index would show the new main's changes as staged the other way round.
            if (moved_files) self.breakIndex(f);
            sys.unlink(p.dir, lock) catch {};
        };
        // Files that were staged differ from the commit even when the folder does not. Nobody can
        // stage more while the lock is ours.
        if (sys.exists(p.dir, try adminPath(f, &pb, "index")) and !try self.stagedNothing(f, head)) return;

        const from = (k.head orelse return).tree;
        var seen = try scan.run(self.gpa, self.fs, &f.slot, from, self.exclude);
        defer seen.deinit();
        if (seen.edits.items.len > 0) return;
        const a = seen.arena.allocator();
        var copies: std.StringHashMapUnmanaged(Fs.Same) = .empty;
        for (seen.copies.items) |s| try copies.put(a, s.path, s);
        const diff = try p.repo.run(&.{ "diff-tree", "-r", "-z", "--name-only", "--no-renames", &tree.oidHex(head), &tree.oidHex(target.oid) }, "");
        defer self.gpa.free(diff);
        var paths: std.ArrayListUnmanaged([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, diff, 0);
        while (it.next()) |x| if (x.len > 0) try paths.append(a, x);

        // The branch must still be where it was, and stay there while the files move.
        const tx = try self.headUpdate(p.main, target.oid, head, false);
        defer self.gpa.free(tx);
        var refs = p.repo.hold(tx) catch |e| return if (e == error.GitFailed) {} else e;
        defer if (!moved_files) refs.finish(false) catch {};
        while (true) {
            self.fs.mu.lock();
            const r = self.switchMain(f, seen.clock, from, target, head, paths.items, &copies);
            const need = self.fs.pendingNeed();
            self.fs.mu.unlock();
            if (r) |moved| {
                if (!moved) return;
                break;
            } else |e| {
                if (e != error.Pending) return e;
                try self.fetcher.await(need);
            }
        }
        moved_files = true;
        try refs.finish(true);
        // Git may read the old index until the lock's file takes its place.
        const index = try adminPath(f, &pb, "index");
        try self.writeIndex(f, lock);
        try self.loadRefs(p);
        // Git must not see the new index with files the kernel remembers from before. `op` is let go
        // first: a `mkdir` that waits for it holds the folder these paths go through.
        p.op.unlock();
        held = false;
        self.renew(try self.around(a, f, paths.items));
        try sys.rename(p.dir, lock, p.dir, index);
        locked = false;
        try self.movedMain(f, target.oid);
        self.wantSave(p);
    }

    fn movedMain(self: *Workspace, f: *Folder, to: Oid) !void {
        self.fs.mu.lock();
        defer self.fs.mu.unlock();
        f.pending = null;
        f.settled = to;
        try self.saveFolder(f);
    }

    fn writeIndex(self: *Workspace, f: *Folder, path: [:0]const u8) !void {
        while (true) {
            self.fs.mu.lock();
            const w = if (f.slot) |b| self.fs.buildIndex(b, first_token) else error.Stale;
            const need = self.fs.pendingNeed();
            self.fs.mu.unlock();
            if (w) |x| {
                var y = x;
                defer y.deinit();
                return sys.writeFileAtomic(f.p.dir, path, y.out.items, 0o600, false);
            } else |e| {
                if (e != error.Pending) return e;
                try self.fetcher.await(need);
            }
        }
    }

    /// The files moved to a new main and telling Git failed, on a full disk for example.
    fn breakIndex(self: *Workspace, f: *Folder) void {
        f.broken = true;
        var pb: [600]u8 = undefined;
        sys.unlink(f.p.dir, adminPath(f, &pb, "index") catch return) catch {};
        self.fs.mu.lock();
        f.index_ready = false;
        self.fs.mu.unlock();
    }

    /// Finish what `advanceMain` could not: move the branch, then write the index.
    fn mend(self: *Workspace, p: *Proj, f: *Folder) !void {
        p.op.lock();
        defer p.op.unlock();
        if (!f.broken) return;
        const to = f.pending orelse {
            f.broken = false;
            return;
        };
        var lb: [600]u8 = undefined;
        var ib: [600]u8 = undefined;
        const lock = try adminPath(f, &lb, "index.lock");
        if (!try takeLock(p, lock)) return;
        errdefer sys.unlink(p.dir, lock) catch {};
        var rb: [300]u8 = undefined;
        // Refused when the branch is there already, or a person moved it since.
        p.repo.moveRef(try std.fmt.bufPrint(&rb, "refs/heads/{s}", .{f.name}), to.new, to.old) catch {};
        try self.loadRefs(p);
        const index = try adminPath(f, &ib, "index");
        // Git may have asked for one meanwhile, and a person may have staged into it.
        if (!sys.exists(p.dir, index)) {
            try self.writeIndex(f, lock);
            try sys.rename(p.dir, lock, p.dir, index);
        } else try sys.unlink(p.dir, lock);
        f.broken = false;
        try self.movedMain(f, to.new);
    }

    /// The given paths of a folder and every folder above them, each once.
    fn around(self: *Workspace, a: std.mem.Allocator, f: *Folder, paths: []const []const u8) ![]const []const u8 {
        var all: std.StringArrayHashMapUnmanaged(void) = .empty;
        const root = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ self.o.mount, f.p.folder, f.folder });
        try all.put(a, root, {});
        for (paths) |x| {
            for (x, 0..) |ch, i| if (ch == '/') try all.put(a, try std.fmt.allocPrint(a, "{s}/{s}", .{ root, x[0..i] }), {});
            try all.put(a, try std.fmt.allocPrint(a, "{s}/{s}", .{ root, x }), {});
        }
        return all.keys();
    }

    /// The files move first and Git is told next; `pending` finishes the job after a crash.
    fn switchMain(self: *Workspace, f: *Folder, clock: u64, from: Oid, to: Ref, head: Oid, paths: []const []const u8, copies: *const std.StringHashMapUnmanaged(Fs.Same)) fs_mod.Error!bool {
        const b = f.slot orelse return false;
        if (b.edit_clock != clock or !same(b.base, from)) return false; // edited meanwhile; try again later
        for (paths) |x| if (!try self.fs.clearFor(b, x, copies)) return false;
        const now = sys.nowNs();
        for (paths) |x| try self.fs.setTime(b, x, now);
        f.pending = .{ .old = head, .new = to.oid };
        self.writeFolder(f, b, to.tree) catch |e| {
            f.pending = null;
            return e;
        };
        self.fs.moveBase(b, to.tree, paths, now) catch |e| {
            if (same(b.base, to.tree)) { // all but the list of changed names, for want of memory
                b.forgotten = b.clock;
                return true;
            }
            // Still on the old tree, so nothing may say otherwise: a later save would.
            f.pending = null;
            self.writeFolder(f, b, b.base) catch {};
            return e;
        };
        return true;
    }

    /// Whether `index.lock` was left by this program: the mark, or an index with our first token.
    fn ourLock(self: *Workspace, f: *Folder) !bool {
        var pb: [600]u8 = undefined;
        const held = sys.readFile(self.gpa, f.p.dir, try adminPath(f, &pb, "index.lock"), 1 << 30) catch return false;
        defer self.gpa.free(held);
        return streql(held, lock_mark) or std.mem.indexOf(u8, held, first_token ++ "\x00") != null;
    }

    /// In an `index.lock` of ours, to tell it from one of Git's after a crash.
    const lock_mark = "Smithers FS\n";

    /// Take Git's lock with our mark in it from the start. False when somebody has it.
    fn takeLock(p: *Proj, lock: [:0]const u8) !bool {
        var nb: [64]u8 = undefined;
        const mine = sys.tmpName(&nb);
        try sys.writeFileAtomic(p.dir, mine, lock_mark, 0o600, false);
        defer sys.unlink(p.dir, mine) catch {};
        sys.link(p.dir, mine, p.dir, lock) catch |e| return if (e == error.Exists) false else e;
        return true;
    }

    fn stagedNothing(self: *Workspace, f: *Folder, head: Oid) !bool {
        var ab: [c.PATH_MAX]u8 = undefined;
        const repo = git.Repo{ .gpa = self.gpa, .dir = try std.fmt.bufPrint(&ab, "{s}/git/worktrees/{s}", .{ f.p.path, f.id }) };
        const r = try repo.attempt(&.{ "diff-index", "--cached", "--quiet", &tree.oidHex(head) }, "");
        self.gpa.free(r.stdout);
        return r.code == 0;
    }

    // -----------------------------------------------------------------------------------------
    // Giving space back

    /// Let the branch's commit supply every file whose local copy it has. Needs `p.op`.
    pub fn dropCopies(self: *Workspace, f: *Folder) !void {
        const p = f.p;
        const head = p.known(f.name).head orelse return;
        self.mu.lock();
        const elsewhere = f.other != null;
        self.mu.unlock();
        if (elsewhere) return;
        var seen = try scan.run(self.gpa, self.fs, &f.slot, head.tree, self.exclude);
        defer seen.deinit();
        const Step = struct {
            ws: *Workspace,
            f: *Folder,
            tree: Oid,
            fn persist(s: @This()) fs_mod.Error!void {
                return s.ws.writeFolder(s.f, s.f.slot.?, s.tree);
            }
        };
        const step = Step{ .ws = self, .f = f, .tree = head.tree };
        while (true) {
            self.fs.mu.lock();
            const r: fs_mod.Error!void = blk: {
                const b = f.slot orelse break :blk;
                if (same(b.base, head.tree) and seen.copies.items.len == 0) break :blk;
                for (seen.copies.items) |s| self.fs.setTime(b, s.path, sys.specToNs(s.st.mtimespec)) catch |e| break :blk e;
                if (same(b.base, head.tree)) step.persist() catch |e| break :blk e else self.fs.adoptBase(b, head.tree, step, Step.persist) catch |e| break :blk e;
            };
            const need = self.fs.pendingNeed();
            self.fs.mu.unlock();
            if (r) |_| break else |e| {
                if (e != error.Pending) return e;
                try self.fetcher.await(need);
            }
        }
        // One lock per file: a person's own work goes in between.
        for (seen.copies.items) |s| _ = try self.engine(f, Fs.dropCopy, s);
        for (seen.whites.items) |x| _ = try self.engine(f, Fs.dropWhite, x);
        f.settled = head.oid;
    }

    /// Run one engine call on an open folder, bringing in whatever it needs.
    fn engine(self: *Workspace, f: *Folder, comptime call: anytype, arg: anytype) !bool {
        while (true) {
            self.fs.mu.lock();
            const r = if (f.slot) |b| call(self.fs, b, arg) else false;
            const need = self.fs.pendingNeed();
            self.fs.mu.unlock();
            return r catch |e| switch (e) {
                error.Pending => {
                    try self.fetcher.await(need);
                    continue;
                },
                error.NotFound, error.Stale, error.NotDir => false,
                else => e,
            };
        }
    }

    const TrashNote = struct { head: ?[]const u8 = null, edits: usize = 0, folder: []const u8 = "", branch: []const u8 = "" };

    /// Work out what a removed folder held that is nowhere else. Usually nothing, and then it goes.
    pub fn settleTrash(self: *Workspace, p: *Proj) !void {
        p.op.lock();
        defer p.op.unlock();
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        var it = try sys.DirIter.init(p.dir, "trash");
        defer it.deinit();
        while (it.next()) |e| {
            if (self.stopping.load(.acquire)) return;
            const path = try std.fmt.allocPrintSentinel(arena.allocator(), "trash/{s}", .{e.name}, 0);
            const dir = sys.openDir(p.dir, path) catch continue;
            defer sys.close(dir);
            if (sys.exists(dir, "note.json")) continue;
            self.settleOne(p, arena.allocator(), dir, path, e.name) catch |err| std.log.warn("{s}/{s} is kept as it is: {t}", .{ p.folder, e.name, err });
        }
        try self.saveProject(p);
        try self.loadRefs(p);
    }

    fn settleOne(self: *Workspace, p: *Proj, a: std.mem.Allocator, dir: sys.Fd, path: [:0]const u8, entry: []const u8) !void {
        const text = try sys.readFile(a, dir, "branch.json", 256 << 20);
        const s = try std.json.parseFromSliceLeaky(FolderFile, a, text, .{ .ignore_unknown_fields = true });
        if (sys.exists(dir, "undo.log")) {
            const upper = try sys.openDir(dir, "upper");
            defer sys.close(upper);
            const removed = try sys.openDir(dir, "removed");
            defer sys.close(removed);
            _ = try undo.undo(try undo.parseAll(a, try sys.readFile(a, dir, "undo.log", 1 << 30)), upper, removed);
            // Repeating the steps after a crash is safe; forgetting them before they are done is not.
            try sys.unlink(dir, "undo.log");
        }
        const k = p.known(s.branch);
        const head: ?Oid = lastLogged(a, dir) orelse if (k.head) |h| h.oid else null;
        const top = if (head) |h| try p.repo.treeOf(h) else null;

        // The same comparison as for an open folder, on an engine nobody else sees.
        const side = try Fs.init(self.gpa, &self.cache, &self.fetcher, self.fs.hooks, true);
        side.brief = true;
        defer side.deinit();
        const sp = try side.addProject("p", p.objects.provider());
        const own = try sys.openDir(p.dir, path);
        const b = side.addBranch(sp, "b", own, .{ .base = if (s.base) |h| tree.parseOid(h) else null, .base_time_ns = s.baseNs }) catch |e| {
            sys.close(own);
            return e;
        };
        var slot: ?*fs_mod.Branch = b;
        var seen = try scan.run(self.gpa, side, &slot, top, self.exclude);
        defer seen.deinit();
        // What was staged and then changed back in the folder exists only in the index.
        var staged: usize = 0;
        if (sys.exists(dir, "admin/index")) {
            const empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
            const r = try p.repo.attemptWith(&.{ "diff-index", "--cached", "--name-only", "-z", if (head) |h| &tree.oidHex(h) else empty_tree }, "", .{ .index = try std.fmt.allocPrint(a, "{s}/{s}/admin/index", .{ p.path, path }) });
            defer self.gpa.free(r.stdout);
            if (r.code != 0) return error.GitFailed; // unreadable is not the same as empty
            var names = std.mem.splitScalar(u8, r.stdout, 0);
            while (names.next()) |n| if (n.len > 0) {
                for (seen.edits.items) |x| {
                    if (streql(x, n)) break;
                } else staged += 1;
            };
        }
        const edits = seen.edits.items.len + staged + seen.ignored.items.len;
        // Commits made beside any branch have no other name.
        const loose = if (head) |h| try self.countNew(p, h, &.{ "--branches", "--tags", "--glob=refs/remotes/*", "--glob=refs/smithers/start/*", "--glob=refs/smithers/saved/*", "--glob=refs/smithers/checkout/*" }) else 0;
        if (edits == 0 and loose == 0) {
            try self.discard(p, path);
        } else {
            try sys.removeTree(dir, "removed");
            const hex: [40]u8 = if (head) |h| tree.oidHex(h) else undefined;
            if (head) |h| try p.repo.setRef(try std.fmt.allocPrint(a, "refs/smithers/trash/{s}", .{entry}), h);
            const note = try std.json.Stringify.valueAlloc(a, TrashNote{ .head = if (head != null) &hex else null, .edits = edits, .folder = s.folder, .branch = s.branch }, .{});
            try sys.writeFileAtomic(dir, "note.json", note, 0o600, true);
        }
        // Nothing was ever committed: the name is free again.
        if (k.empty() and !streql(s.branch, p.main) and self.folderOf(p, s.branch) == null) {
            const hex = tree.oidHex(k.head.?.oid);
            const tx = try std.fmt.allocPrint(a, "delete refs/heads/{s} {s}\ndelete refs/smithers/start/{s}\n", .{ s.branch, &hex, s.branch });
            if (p.repo.run(&.{ "update-ref", "--stdin" }, tx)) |out| self.gpa.free(out) else |_| {}
        }
    }

    /// The commit the folder was on, from Git's own log of it.
    fn lastLogged(a: std.mem.Allocator, dir: sys.Fd) ?Oid {
        const log = sys.readFile(a, dir, "admin/logs/HEAD", 64 << 20) catch return null;
        const all = std.mem.trimEnd(u8, log, "\n");
        const line = all[if (std.mem.lastIndexOfScalar(u8, all, '\n')) |i| i + 1 else 0..];
        return if (line.len > 81) tree.parseOid(line[41..81]) else null;
    }

    /// Delete a trash entry. It first leaves the list, so half an entry is never offered back.
    fn discard(self: *Workspace, p: *Proj, path: [:0]const u8) !void {
        const entry_name = path["trash/".len..];
        self.mu.lock();
        if (p.trash_sizes.fetchRemove(entry_name)) |kv| self.gpa.free(kv.key);
        self.mu.unlock();
        var nb: [80]u8 = undefined;
        const gone = try std.fmt.bufPrintSentinel(&nb, "gone-{x}", .{sys.randomU64()}, 0);
        try sys.rename(p.dir, path, p.dir, gone);
        try sys.removeTree(p.dir, gone);
        var rb: [400]u8 = undefined;
        const ref = try std.fmt.bufPrint(&rb, "refs/smithers/trash/{s}", .{path["trash/".len..]});
        if (p.repo.ok(&.{ "show-ref", "--verify", "--quiet", ref })) p.repo.do(&.{ "update-ref", "-d", ref }) catch {};
    }

    pub const TrashEntry = struct { project: []const u8, folder: []const u8, branch: []const u8, edits: usize, deletedAt: i64, entry: []const u8 };

    /// Removed folders with edits that are nowhere else, newest first.
    pub fn trash(self: *Workspace, p: *Proj, a: std.mem.Allocator) ![]TrashEntry {
        _ = self;
        var out: std.ArrayListUnmanaged(TrashEntry) = .empty;
        var it = try sys.DirIter.init(p.dir, "trash");
        defer it.deinit();
        while (it.next()) |e| {
            const text = sys.readFile(a, p.dir, try std.fmt.allocPrintSentinel(a, "trash/{s}/note.json", .{e.name}, 0), 1 << 20) catch continue;
            const n = std.json.parseFromSliceLeaky(TrashNote, a, text, .{ .ignore_unknown_fields = true }) catch continue;
            const ms = std.fmt.parseInt(i64, std.mem.sliceTo(e.name, '-'), 10) catch continue;
            try out.append(a, .{ .project = p.folder, .folder = n.folder, .branch = n.branch, .edits = n.edits, .deletedAt = ms, .entry = try a.dupe(u8, e.name) });
        }
        std.mem.sort(TrashEntry, out.items, {}, struct {
            fn lt(_: void, x: TrashEntry, y: TrashEntry) bool {
                return x.deletedAt > y.deletedAt;
            }
        }.lt);
        return out.items;
    }

    /// Bring a removed folder's uncommitted edits back, with what was staged.
    pub fn restore(self: *Workspace, p: *Proj, folder: []const u8, fault: *Fault) !void {
        try self.settleTrash(p);
        p.op.lock();
        defer p.op.unlock();
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const e = for (try self.trash(p, a)) |x| {
            if (std.ascii.eqlIgnoreCase(x.folder, folder)) break x;
        } else {
            fault.* = .{ .code = "nothing_to_restore", .message = try self.keepf("There are no removed edits for {s}/{s}. Commits need no restore: open the folder.", .{ p.folder, folder }), .fix = try self.keepf("cd {s}/{s}/{s}", .{ self.o.mount, p.folder, folder }) };
            return error.Reported;
        };
        if (self.folderOf(p, e.branch)) |open| {
            var seen = try scan.run(self.gpa, self.fs, &open.slot, if (p.known(e.branch).head) |h| h.tree else null, self.exclude);
            defer seen.deinit();
            self.fs.mu.lock();
            defer self.fs.mu.unlock();
            const b = open.slot orelse return error.Gone;
            if (seen.edits.items.len > 0 or b.edit_clock != seen.clock) {
                fault.* = .{ .code = "folder_in_use", .message = try self.keepf("{s}/{s} is open and has edits of its own.", .{ p.folder, folder }), .fix = try self.keepf("git -C {s}/{s}/{s} stash", .{ self.o.mount, p.folder, folder }) };
                return error.Reported;
            }
            try self.moveToTrash(open);
            open.slot = null;
            self.fs.vacateBranch(b);
            self.mu.lock();
            defer self.mu.unlock();
            for (p.open.items, 0..) |x, i| if (x == open) {
                _ = p.open.swapRemove(i);
                break;
            };
        }
        const dash = std.mem.indexOfScalar(u8, e.entry, '-').?;
        const id = e.entry[dash + 1 ..];
        const from = try std.fmt.allocPrintSentinel(a, "trash/{s}", .{e.entry}, 0);
        const note = try std.json.parseFromSliceLeaky(TrashNote, a, try sys.readFile(a, p.dir, try std.fmt.allocPrintSentinel(a, "{s}/note.json", .{from}, 0), 1 << 20), .{ .ignore_unknown_fields = true });
        if (p.known(e.branch).head == null) if (note.head) |h| try self.setHead(p, e.branch, tree.parseOid(h) orelse return error.Io, null, false);
        sys.mkdir(p.dir, "git/worktrees", 0o700) catch |x| if (x != error.Exists) return x;
        sys.rename(p.dir, try std.fmt.allocPrintSentinel(a, "{s}/admin", .{from}, 0), p.dir, try std.fmt.allocPrintSentinel(a, "git/worktrees/{s}", .{id}, 0)) catch |x| if (x != error.NotFound) return x;
        try sys.unlink(p.dir, try std.fmt.allocPrintSentinel(a, "{s}/note.json", .{from}, 0));
        try sys.rename(p.dir, from, p.dir, try std.fmt.allocPrintSentinel(a, "branches/{s}", .{id}, 0));
        self.mu.lock();
        if (p.trash_sizes.fetchRemove(e.entry)) |kv| self.gpa.free(kv.key);
        self.mu.unlock();
        p.repo.do(&.{ "update-ref", "-d", try std.fmt.allocPrint(a, "refs/smithers/trash/{s}", .{e.entry}) }) catch {};
        try self.openSaved(p, id);
        try self.loadRefs(p);
    }

    fn tidyLoop(self: *Workspace) void {
        sys.lowPriority();
        self.cache.adopt();
        var seen: u64 = 0;
        var swept: i64 = sys.monoMs();
        var weighed: i64 = 0;
        while (true) {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            const ps = self.list(arena.allocator()) catch &.{};
            for (ps) |p| {
                if (self.trashWaits(p)) self.settleTrash(p) catch |e| std.log.warn("trash of {s}: {t}", .{ p.folder, e });
                self.dropQuiet(p) catch |e| std.log.warn("copies in {s}: {t}", .{ p.folder, e });
                self.noteUse(p);
            }
            const now = sys.monoMs();
            if (now - weighed > 60_000 or weighed == 0) {
                self.expireTrash(ps, wallMs() - self.o.trash_ms) catch {};
                for (ps) |p| {
                    self.mu.lock();
                    const open = arena.allocator().dupe(*Folder, p.open.items) catch &.{};
                    self.mu.unlock();
                    for (open) |f| self.pruneUndo(f) catch |e| std.log.warn("undo log of {s}/{s}: {t}", .{ p.folder, f.folder, e });
                }
                self.keepBudget(ps) catch |e| std.log.warn("disk budget: {t}", .{e});
                weighed = sys.monoMs();
            }
            if (now - swept > 10 * std.time.ms_per_min) {
                _ = self.dedup.sweep() catch {};
                swept = now;
            }
            if (!self.pause(&seen, 5000)) return;
        }
    }

    fn trashWaits(_: *Workspace, p: *Proj) bool {
        var it = sys.DirIter.init(p.dir, "trash") catch return false;
        defer it.deinit();
        while (it.next()) |e| {
            var pb: [700]u8 = undefined;
            if (!sys.exists(p.dir, std.fmt.bufPrintSentinel(&pb, "trash/{s}/note.json", .{e.name}, 0) catch continue)) return true;
        }
        return false;
    }

    /// Remember across restarts when each folder was last used.
    fn noteUse(self: *Workspace, p: *Proj) void {
        const Item = struct { fd: sys.Fd, ns: i64 };
        var todo: std.ArrayListUnmanaged(Item) = .empty;
        defer {
            for (todo.items) |it| sys.close(it.fd);
            todo.deinit(self.gpa);
        }
        const now_ns = sys.nowNs();
        const now_ms = sys.monoMs();
        {
            self.fs.mu.rlock();
            defer self.fs.mu.runlock();
            self.mu.lock();
            defer self.mu.unlock();
            for (p.open.items) |f| if (f.slot) |b| {
                const u = b.used_ms.load(.monotonic);
                if (u - f.use_noted_ms > 60_000) {
                    const fd = c.dup(b.dir);
                    if (fd >= 0) {
                        f.use_noted_ms = u;
                        todo.append(self.gpa, .{ .fd = fd, .ns = now_ns - (now_ms - u) * std.time.ns_per_ms }) catch sys.close(fd);
                    }
                }
            };
        }
        for (todo.items) |it| sys.setMtime(it.fd, "used", it.ns) catch {};
    }

    fn quietFor(self: *Workspace, f: *Folder) i64 {
        self.fs.mu.rlock();
        defer self.fs.mu.runlock();
        return if (f.slot) |b| sys.monoMs() - b.used_ms.load(.monotonic) else -1;
    }

    fn dropQuiet(self: *Workspace, p: *Proj) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        self.mu.lock();
        const open = arena.allocator().dupe(*Folder, p.open.items) catch &.{};
        self.mu.unlock();
        for (open) |f| {
            const head = p.known(f.name).head orelse continue;
            if (same(f.settled, head.oid) or self.quietFor(f) < self.o.quiet_ms) continue;
            p.op.lock();
            defer p.op.unlock();
            self.dropCopies(f) catch |e| if (e != error.Gone) return e;
        }
    }

    fn expireTrash(self: *Workspace, ps: []const *Proj, before_ms: i64) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        for (ps) |p| {
            p.op.lock();
            defer p.op.unlock();
            for (try self.trash(p, arena.allocator())) |e| if (e.deletedAt < before_ms)
                try self.discard(p, try std.fmt.allocPrintSentinel(arena.allocator(), "trash/{s}", .{e.entry}, 0));
        }
    }

    /// Bytes below a folder that deleting it would give back. Iterative DFS over a single
    /// `getattrlistbulk(2)` buffer keeps stack O(1) and holds at most two open directory FDs.
    fn weigh(gpa: std.mem.Allocator, dir: sys.Fd, path: [:0]const u8) u64 {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const root_fd = sys.openDir(dir, path) catch return 0;
        defer sys.close(root_fd);
        var stack: std.ArrayListUnmanaged([:0]const u8) = .empty;
        stack.append(a, ".") catch return 0;
        var bulk: sys.BulkIter = .{ .fd = -1 };
        var total: u64 = 0;
        while (stack.pop()) |rel| {
            const fd = if (streql(rel, ".")) root_fd else sys.openDir(root_fd, rel) catch continue;
            defer if (fd != root_fd) sys.close(fd);
            bulk.resetFd(fd);
            while (bulk.next()) |e| {
                if (e.is_dir) {
                    const child = if (streql(rel, "."))
                        a.dupeSentinel(u8, e.name, 0)
                    else
                        std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ rel, e.name }, 0);
                    if (child) |cp| stack.append(a, cp) catch {} else |_| {}
                } else {
                    total += e.private_bytes orelse e.alloc_bytes orelse sys.privateBytes(fd, e.name) orelse if (sys.stat(fd, e.name)) |st| @as(u64, @intCast(@max(st.blocks, 0))) * 512 else |_| 0;
                }
            }
        }
        return total;
    }

    fn weighTrash(self: *Workspace, p: *Proj) u64 {
        var it = sys.DirIter.init(p.dir, "trash") catch return 0;
        defer it.deinit();
        var bin: u64 = 0;
        while (it.next()) |e| {
            if (e.kind != c.DT.DIR) continue;
            self.mu.lock();
            const cached = p.trash_sizes.get(e.name);
            self.mu.unlock();
            if (cached) |n| {
                bin += n;
                continue;
            }
            var pb: [700]u8 = undefined;
            const entry_path = std.fmt.bufPrintSentinel(&pb, "trash/{s}", .{e.name}, 0) catch continue;
            const n = weigh(self.gpa, p.dir, entry_path);
            bin += n;
            var nb: [720]u8 = undefined;
            const note_path = std.fmt.bufPrintSentinel(&nb, "trash/{s}/note.json", .{e.name}, 0) catch continue;
            if (sys.exists(p.dir, note_path)) {
                self.mu.lock();
                if (!p.trash_sizes.contains(e.name)) {
                    if (self.gpa.dupe(u8, e.name)) |k| {
                        p.trash_sizes.put(self.gpa, k, n) catch self.gpa.free(k);
                    } else |_| {}
                }
                self.mu.unlock();
            }
        }
        return bin;
    }

    fn weighPool(pool_fd: sys.Fd) u64 {
        var bulk: sys.BulkIter = .{ .fd = -1 };
        var n: u64 = 0;
        const hex = "0123456789abcdef";
        for (hex) |ch| {
            const sub = [2:0]u8{ ch, 0 };
            const fd = sys.openDir(pool_fd, sub[0..1 :0]) catch continue;
            defer sys.close(fd);
            bulk.resetFd(fd);
            while (bulk.next()) |e| {
                if (e.is_dir) continue;
                n += e.alloc_bytes orelse if (sys.stat(fd, e.name)) |st| @as(u64, @intCast(@max(st.blocks, 0))) * 512 else |_| 0;
            }
        }
        // Include any legacy flat entries in `pool/`.
        if (sys.openDir(pool_fd, ".")) |root| {
            defer sys.close(root);
            bulk.resetFd(root);
            while (bulk.next()) |e| {
                if (e.is_dir) continue;
                n += e.alloc_bytes orelse if (sys.stat(root, e.name)) |st| @as(u64, @intCast(@max(st.blocks, 0))) * 512 else |_| 0;
            }
        } else |_| {}
        return n;
    }

    const Weight = struct { total: u64, trash: u64 };

    /// Counts every change to what the folder holds on disk; it only grows.
    fn clockOf(self: *Workspace, f: *const Folder) ?u64 {
        self.fs.mu.rlock();
        defer self.fs.mu.runlock();
        const b = f.slot orelse return null;
        b.mu.lock();
        defer b.mu.unlock();
        return b.edit_clock + b.space_clock;
    }

    fn weighAll(self: *Workspace, ps: []const *Proj) Weight {
        var sum: u64 = 0;
        var bin: u64 = 0;
        for (ps) |p| {
            bin += self.weighTrash(p);
            var i: usize = 0;
            while (true) : (i += 1) {
                self.fs.mu.rlock();
                self.mu.lock();
                const f = if (i < p.open.items.len) p.open.items[i] else null;
                self.mu.unlock();
                var dir: ?sys.Fd = null;
                var clock: u64 = 0;
                if (f) |x| if (x.slot) |b| {
                    b.mu.lock();
                    dir = c.dup(b.dir);
                    clock = b.edit_clock + b.space_clock; // both only grow
                    b.mu.unlock();
                };
                self.fs.mu.runlock();
                const x = f orelse break;
                const fd = dir orelse continue;
                defer sys.close(fd);
                if (x.measured_clock != clock) {
                    x.bytes = weigh(self.gpa, fd, ".");
                    x.measured_clock = clock;
                }
                sum += x.bytes;
            }
        }
        self.cache.mu.lock();
        const cached = self.cache.total;
        self.cache.mu.unlock();
        // A pool file shares every block with a copy in some folder, where it is counted as shared.
        const pooled = weighPool(self.dedup.pool);
        const all = Weight{ .total = sum + bin + cached + pooled, .trash = bin };
        self.mu.lock();
        self.used_bytes = all.total;
        self.trash_bytes = all.trash;
        self.mu.unlock();
        return all;
    }

    /// Stay under the budget and leave the disk some room. Clears, in this order and only as far as
    /// needed: cached contents, copies a commit has, rebuildable folders of branches nobody uses,
    /// longest unused first, and last the oldest trash. Trash holds edits that are nowhere else, so
    /// it goes only when Smithers FS itself is over its budget, not because others filled the disk.
    /// Edits in a folder that exists, and commits, are never among them.
    pub fn keepBudget(self: *Workspace, ps: []const *Proj) !void {
        var over = self.excess(self.weighAll(ps).total);
        if (over == 0) return;
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();

        over -|= self.cache.shrink(over);
        if (over == 0) return self.reweigh(ps);

        // Everything after this looks inside folders, so take them once, longest unused first.
        const Idle = struct { f: *Folder, ms: i64 };
        var idle: std.ArrayListUnmanaged(Idle) = .empty;
        for (ps) |p| {
            self.mu.lock();
            const open = a.dupe(*Folder, p.open.items) catch &.{};
            self.mu.unlock();
            for (open) |f| try idle.append(a, .{ .f = f, .ms = self.quietFor(f) });
        }
        std.mem.sort(Idle, idle.items, {}, struct {
            fn lt(_: void, x: Idle, y: Idle) bool {
                return x.ms > y.ms;
            }
        }.lt);
        var dropped_any = false;
        for (idle.items) |x| if (x.ms >= self.o.quiet_ms) {
            // Also when they were dropped at this commit before: Git may have written them again.
            x.f.p.op.lock();
            defer x.f.p.op.unlock();
            const clock = self.clockOf(x.f) orelse continue;
            const head = x.f.p.known(x.f.name).head orelse continue;
            if (x.f.dropped_clock == clock and same(x.f.settled, head.oid)) continue;
            self.dropCopies(x.f) catch continue;
            x.f.dropped_clock = clock;
            dropped_any = true;
        };
        if (dropped_any) {
            over = self.excess(self.weighAll(ps).total);
            if (over == 0) return;
        }
        const has_idle = idle.items.len > 0 and idle.items[0].ms >= self.o.idle_ms;
        if (has_idle) {
            const busy = try sys.openPaths(a, self.o.mount);
            var cleared_any = false;
            for (idle.items) |x| {
                if (over == 0) break;
                if (x.ms < self.o.idle_ms) break;
                if (self.inUse(x.f, busy)) continue;
                const freed = self.clearRebuildable(x.f, over) catch |e| blk: {
                    if (e != error.Gone) std.log.warn("{s}/{s}: {t}", .{ x.f.p.folder, x.f.folder, e });
                    break :blk 0;
                };
                if (freed > 0) cleared_any = true;
                over -|= freed;
            }
            if (cleared_any) _ = self.dedup.sweep() catch 0;
        }
        over = self.weighAll(ps).total -| self.budget;
        if (over == 0) return;
        const Bin = struct { p: *Proj, e: TrashEntry };
        var bins: std.ArrayListUnmanaged(Bin) = .empty;
        for (ps) |p| for (try self.trash(p, a)) |e| try bins.append(a, .{ .p = p, .e = e });
        std.mem.sort(Bin, bins.items, {}, struct {
            fn lt(_: void, x: Bin, y: Bin) bool {
                return x.e.deletedAt < y.e.deletedAt;
            }
        }.lt);
        for (bins.items) |x| {
            const path = try std.fmt.allocPrintSentinel(a, "trash/{s}", .{x.e.entry}, 0);
            const n = weigh(self.gpa, x.p.dir, path);
            x.p.op.lock();
            defer x.p.op.unlock();
            try self.discard(x.p, path);
            over -|= n;
            if (over == 0) break;
        }
        self.reweigh(ps);
    }

    /// Drop what deletions put aside once a later change shows that they were meant. Until then it
    /// may be the start of an `rm -rf` on the whole folder, which can be taken back.
    pub fn pruneUndo(self: *Workspace, f: *Folder) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const Snap = struct { b: *fs_mod.Branch, dir: sys.Fd, removed: sys.Fd };
        const snap = blk: {
            self.fs.mu.rlock();
            defer self.fs.mu.runlock();
            const b = f.slot orelse return;
            b.mu.lock();
            defer b.mu.unlock();
            if (b.log_size == 0 or b.log_size == f.pruned) return;
            const d = c.dup(b.dir);
            if (d < 0) return error.Io;
            const rm = c.dup(b.removed);
            if (rm < 0) {
                sys.close(d);
                return error.Io;
            }
            break :blk Snap{ .b = b, .dir = d, .removed = rm };
        };
        defer sys.close(snap.dir);
        defer sys.close(snap.removed);

        // Read, parse, and unlink prunable files outside all locks.
        const old = sys.readFile(a, snap.dir, "undo.log", 1 << 30) catch |e| return if (e == error.NotFound) {} else e;
        const gone = try undo.prunable(a, old);
        for (gone.records) |r| if (r.kind == .file) {
            var nb: [32]u8 = undefined;
            sys.unlink(snap.removed, std.fmt.bufPrintSentinel(&nb, "{d}", .{r.n}, 0) catch unreachable) catch |e| if (e != error.NotFound) return e;
        };
        if (gone.bytes == 0) {
            self.fs.mu.rlock();
            defer self.fs.mu.runlock();
            const b = f.slot orelse return;
            if (b != snap.b) return;
            b.mu.lock();
            defer b.mu.unlock();
            if (b.log_size == @as(i64, @intCast(old.len))) f.pruned = @intCast(old.len);
            return;
        }
        // Prepare and fsync the compacted log outside `b.mu`, so lock hold time is just rename + open.
        var tb: [64]u8 = undefined;
        const tmp = sys.tmpName(&tb);
        {
            const fd = try sys.open(snap.dir, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
            defer sys.close(fd);
            errdefer sys.unlink(snap.dir, tmp) catch {};
            try sys.writeAll(fd, old[gone.bytes..]);
            try sys.sync(fd);
        }
        var tmp_alive = true;
        defer if (tmp_alive) sys.unlink(snap.dir, tmp) catch {};

        var synced_dir = false;
        {
            self.fs.mu.rlock();
            defer self.fs.mu.runlock();
            const b = f.slot orelse return;
            if (b != snap.b) return;
            b.mu.lock();
            defer b.mu.unlock();
            if (b.log_size == @as(i64, @intCast(old.len))) {
                try sys.rename(b.dir, tmp, b.dir, "undo.log");
                tmp_alive = false;
                const log = try sys.open(b.dir, "undo.log", .{ .ACCMODE = .WRONLY, .APPEND = true }, 0o600);
                sys.close(b.log);
                b.log = log;
                const rem: i64 = @intCast(old.len - gone.bytes);
                b.log_size = rem;
                f.pruned = rem;
                synced_dir = true;
            } else {
                // New records arrived concurrently; compact the updated tail under `b.mu`.
                const now = try sys.readFile(a, b.dir, "undo.log", 1 << 30);
                if (!std.mem.startsWith(u8, now, old)) return;
                try sys.writeFileAtomic(b.dir, "undo.log", now[gone.bytes..], 0o600, true);
                const log = try sys.open(b.dir, "undo.log", .{ .ACCMODE = .WRONLY, .APPEND = true }, 0o600);
                sys.close(b.log);
                b.log = log;
                const rem: i64 = @intCast(now.len - gone.bytes);
                b.log_size = rem;
                f.pruned = rem;
            }
        }
        if (synced_dir) try sys.syncDir(snap.dir, "");
    }

    fn reweigh(self: *Workspace, ps: []const *Proj) void {
        _ = self.weighAll(ps);
    }

    fn excess(self: *Workspace, total: u64) u64 {
        const over = total -| self.budget;
        const v = sys.volume(self.home) orelse return over;
        return @max(over, self.o.keep_free -| v.available);
    }

    fn inUse(self: *Workspace, f: *Folder, busy: []const u8) bool {
        var pb: [c.PATH_MAX]u8 = undefined;
        const root = std.fmt.bufPrint(&pb, "{s}/{s}/{s}", .{ self.o.mount, f.p.folder, f.folder }) catch return true;
        var it = std.mem.splitScalar(u8, busy, 0);
        while (it.next()) |x| if (std.mem.startsWith(u8, x, root) and (x.len == root.len or x[root.len] == '/')) return true;
        return false;
    }

    /// Clear recognised folders of one branch until `want` bytes came back. Only what Git ignores
    /// and does not track qualifies; see `scan.rebuildable`. Returns bytes freed.
    pub fn clearRebuildable(self: *Workspace, f: *Folder, want: u64) !u64 {
        var seen = try scan.runWithOptions(self.gpa, self.fs, &f.slot, if (f.p.known(f.name).head) |h| h.tree else null, self.exclude, .{ .skip_hash = true });
        defer seen.deinit();
        var freed: u64 = 0;
        for (seen.rebuildable.items) |path| {
            if (freed >= want) return freed;
            var nb: [64]u8 = undefined;
            self.fs.mu.rlock();
            const b = f.slot orelse {
                self.fs.mu.runlock();
                return freed;
            };
            b.mu.lock();
            // Someone came back while we were looking.
            const still = sys.monoMs() - b.used_ms.load(.monotonic) >= self.o.idle_ms;
            const at = if (still) self.fs.takeAway(b, path, &nb) else error.Access;
            const tmp = c.dup(b.tmp);
            b.mu.unlock();
            self.fs.mu.runlock();
            defer sys.close(tmp);
            if (!still) return freed;
            const t = at catch continue;
            freed += weigh(self.gpa, tmp, t);
            try sys.removeTree(tmp, t);
        }
        return freed;
    }

    // -----------------------------------------------------------------------------------------
    // Cloud

    fn connect(self: *Workspace, url: []const u8, token: []const u8) !*Cloud {
        const k = try self.gpa.create(Cloud);
        errdefer self.gpa.destroy(k);
        k.* = .{ .hub = undefined, .url = try self.gpa.dupe(u8, std.mem.trimEnd(u8, url, "/")), .account = "" };
        errdefer self.gpa.free(k.url);
        k.account = if (hubapi.accountOf(self.gpa, token)) |x| x else try self.gpa.dupe(u8, "");
        errdefer self.gpa.free(k.account);
        k.hub = try hubapi.Hub.init(self.gpa, k.url, token, &k.cancel);
        return k;
    }

    fn useCloud(self: *Workspace) ?*Cloud {
        self.mu.lock();
        defer self.mu.unlock();
        const k = self.cloud orelse return null;
        _ = k.refs.fetchAdd(1, .monotonic);
        return k;
    }

    fn loadSignIn(self: *Workspace) !void {
        const text = sys.readFile(self.gpa, self.home, "token", 1 << 16) catch return;
        defer {
            std.crypto.secureZero(u8, text);
            self.gpa.free(text);
        }
        const p = try std.json.parseFromSlice(SignIn, self.gpa, text, .{});
        defer p.deinit();
        self.cloud = try self.connect(p.value.hub, p.value.token);
    }

    /// One file, so that a token can never meet the address of another Hub.
    const SignIn = struct { hub: []const u8, token: []const u8 };

    pub fn login(self: *Workspace, url: []const u8, token: []const u8, fault: *Fault) !void {
        const k = self.connect(url, token) catch |e| {
            fault.* = .{ .code = "bad_address", .message = if (e == error.CaLoadFailed) "The certificate file could not be read." else "That is not an address of a Smithers Hub." };
            return error.Reported;
        };
        var ours = true;
        defer if (ours) k.release(self.gpa);
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        var no = hubapi.Refusal{};
        if (!k.hub.private()) {
            fault.* = .{ .code = "plaintext", .message = "That address is not encrypted, so the sign-in was not sent.", .fix = "Use an https:// address." };
            return error.Reported;
        }
        k.hub.hello() catch |e| {
            fault.* = switch (e) {
                error.NotSupported => .{ .code = "hub_unsupported", .message = "This Hub does not support branches as folders." },
                else => .{ .code = "offline", .message = "The Hub cannot be reached." },
            };
            return error.Reported;
        };
        _ = k.hub.projects(arena.allocator(), &no) catch |e| {
            fault.* = if (e == error.Denied) .{ .code = "sign_in_refused", .message = "The Hub did not accept this sign-in." } else .{ .code = "offline", .message = "The Hub cannot be reached." };
            return error.Reported;
        };
        const text = try std.json.Stringify.valueAlloc(self.gpa, SignIn{ .hub = k.url, .token = token }, .{});
        defer {
            std.crypto.secureZero(u8, text);
            self.gpa.free(text);
        }
        self.sign_mu.lock();
        defer self.sign_mu.unlock();
        try sys.writeFileAtomic(self.home, "token", text, 0o600, true);
        self.mu.lock();
        const old = self.cloud;
        self.cloud = k;
        self.signed_out = false;
        for (self.projects.items) |p| p.want_save = true;
        self.mu.unlock();
        ours = false;
        if (old) |x| {
            x.cancel.store(true, .release);
            x.release(self.gpa);
        }
        self.readCatalog() catch {};
        self.ring();
    }

    pub fn logout(self: *Workspace) !void {
        self.sign_mu.lock();
        defer self.sign_mu.unlock();
        sys.unlink(self.home, "token") catch |e| if (e != error.NotFound) return e;
        self.mu.lock();
        const old = self.cloud;
        self.cloud = null;
        self.mu.unlock();
        if (old) |k| {
            k.cancel.store(true, .release);
            k.release(self.gpa);
        }
    }

    fn noteFailure(self: *Workspace, e: anyerror) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (e == error.Offline) self.offline = true;
        if (e == error.Denied) self.signed_out = true;
    }

    /// Learn which projects and branches the cloud has. No contents, no file names.
    pub fn readCatalog(self: *Workspace) !void {
        const k = self.useCloud() orelse return;
        defer k.release(self.gpa);
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var no = hubapi.Refusal{};
        const all = k.hub.projects(a, &no) catch |e| {
            self.noteFailure(e);
            return e;
        };
        self.mu.lock();
        const came_back = self.offline;
        self.offline = false;
        self.signed_out = false;
        if (came_back) for (self.projects.items) |p| {
            p.want_save = true;
        };
        self.mu.unlock();
        if (came_back) self.ring();
        for (all) |x| {
            const p = self.byCloudId(x.project) orelse self.adopt(a, x) catch |e| {
                std.log.warn("{s} cannot be shown: {t}", .{ x.project, e });
                continue;
            } orelse continue;
            self.mu.lock();
            const since = p.cloud_revision;
            self.mu.unlock();
            if (x.revision != null and x.revision.? == since) continue;
            const got = k.hub.branches(a, x.project, since, &no) catch |e| {
                self.noteFailure(e);
                return e;
            };
            var stale: std.ArrayListUnmanaged([]const u8) = .empty;
            {
                var kept: std.ArrayListUnmanaged(struct { []const u8, Oid }) = .empty;
                for (got.branches) |b| if (git.validBranch(b.name)) try kept.append(a, .{ try self.keep(b.name), tree.parseOid(b.head) orelse continue });
                self.mu.lock();
                defer self.mu.unlock();
                if (got.reset or since == 0) p.cloud.clearRetainingCapacity();
                for (got.deleted) |n| _ = p.cloud.swapRemove(n);
                for (kept.items) |b| {
                    try p.cloud.put(self.gpa, b[0], b[1]);
                    const have = p.snap.known.get(b[0]) orelse Known{};
                    if (have.head != null and !same(if (have.ahead) |r| r.oid else null, b[1]) and !same(have.head.?.oid, b[1])) try stale.append(a, b[0]);
                }
                p.cloud_revision = got.revision;
            }
            for (stale.items) |n| self.fetchCloud(p, n) catch {};
            try self.saveProject(p);
            try self.loadRefs(p);
        }
    }

    fn byCloudId(self: *Workspace, id: []const u8) ?*Proj {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.projects.items) |p| if (p.hub) |h| if (streql(h, id)) return p;
        return null;
    }

    /// Show a cloud project that is not on this machine yet. Its repository starts empty.
    fn adopt(self: *Workspace, a: std.mem.Allocator, x: hubapi.Project) !?*Proj {
        const slash = std.mem.indexOfScalar(u8, x.project, '/') orelse return null;
        if (!git.validBranch(x.defaultBranch)) return null;
        const short = x.project[slash + 1 ..];
        // Two projects may want one folder; the account tells the second apart.
        const flat = try std.fmt.allocPrint(a, "{s}-{s}", .{ x.project[0..slash], short });
        const folder = if (self.find(short) == null) short else if (self.find(flat) == null) flat else return null;
        if (folder[0] == '.') return null;
        const tmp = try std.fmt.allocPrintSentinel(a, "projects/.{s}-{x}", .{ folder, sys.randomU64() }, 0);
        try sys.mkdir(self.home, tmp, 0o700);
        errdefer sys.removeTree(self.home, tmp) catch {};
        const r = try sys.run(self.gpa, &.{ "git", "init", "-q", "--bare", "--template=", try std.fmt.allocPrint(a, "{s}/{s}/git", .{ self.o.home, tmp }) }, "", 1 << 16, .{});
        self.gpa.free(r.stdout);
        if (r.code != 0) return error.GitFailed;
        const dir = try sys.openDir(self.home, tmp);
        defer sys.close(dir);
        try sys.writeFileAtomic(dir, "git/HEAD", "ref: refs/heads/.invalid\n", 0o644, false);
        try sys.writeFileAtomic(dir, "project.json", try std.json.Stringify.valueAlloc(a, ProjectFile{ .main = x.defaultBranch, .hub = x.project }, .{}), 0o600, true);
        try sys.rename(self.home, tmp, self.home, try std.fmt.allocPrintSentinel(a, "projects/{s}", .{folder}, 0));
        try self.openProject(folder);
        return self.find(folder);
    }

    /// Bring one cloud branch's commits here, as `refs/remotes/smithers/<name>`.
    fn fetchCloud(self: *Workspace, p: *Proj, name: []const u8) !void {
        const k = self.useCloud() orelse return error.Offline;
        defer k.release(self.gpa);
        if (!k.hub.private()) return error.Offline;
        self.mu.lock();
        const id = p.hub;
        self.mu.unlock();
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const plain = try std.fmt.allocPrint(a, "x:{s}", .{k.hub.token});
        const enc = std.base64.standard.Encoder;
        const code = try a.alloc(u8, enc.calcSize(plain.len));
        const secret = try std.fmt.allocPrint(a, "Authorization: Basic {s}", .{enc.encode(code, plain)});
        defer for ([_][]u8{ plain, code, secret }) |s| std.crypto.secureZero(u8, s);
        const r = try p.repo.attemptWith(&.{ "-c", "credential.helper=", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "protocol.version=2", "-c", "http.followRedirects=false", "-c", "http.lowSpeedLimit=1000", "-c", "http.lowSpeedTime=20", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", try std.fmt.allocPrint(a, "{s}/v1/git/{s}.git", .{ k.url, id orelse return error.NotFound }), try std.fmt.allocPrint(a, "+refs/heads/{s}:refs/remotes/smithers/{s}", .{ name, name }) }, "", .{ .secret = .{ "http.extraHeader", secret }, .timeout_ms = 30 * std.time.ms_per_min, .cancel = &k.cancel });
        self.gpa.free(r.stdout);
        if (r.code != 0) return error.Offline;
    }

    fn wantSave(self: *Workspace, p: *Proj) void {
        self.mu.lock();
        p.want_save = true;
        self.mu.unlock();
        self.ring();
    }

    fn saveLoop(self: *Workspace) void {
        var seen: u64 = 0;
        var wait: u64 = 5000;
        while (self.pause(&seen, wait)) {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            var failed = false;
            for (self.list(arena.allocator()) catch &.{}) |p| {
                self.mu.lock();
                const due = p.want_save and self.cloud != null;
                if (due) p.want_save = false;
                self.mu.unlock();
                if (!due) continue;
                self.save(p) catch |e| {
                    failed = true;
                    self.noteFailure(e);
                    self.mu.lock();
                    p.want_save = true;
                    self.mu.unlock();
                    if (e != error.Offline) std.log.warn("{s} is not saved yet: {t}", .{ p.folder, e });
                };
            }
            // Rings keep coming while a person works; do not hammer a Hub that is away.
            if (failed) {
                wait = @min(wait * 2, 60_000);
                const until = sys.monoMs() + @as(i64, @intCast(wait));
                while (sys.monoMs() < until) {
                    self.mu.lock();
                    const back = !self.offline;
                    self.mu.unlock();
                    if (back) break;
                    if (!self.pause(&seen, 1000)) return;
                }
            } else wait = 5000;
        }
    }

    /// Save every branch that has something the cloud lacks. Offline is an error; a branch the cloud
    /// refuses becomes an issue and does not hold up the others.
    pub fn save(self: *Workspace, p: *Proj) !void {
        const k = self.useCloud() orelse return;
        defer k.release(self.gpa);
        try k.hub.hello(); // limits may have changed, and this tells a dead network early
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        try self.loadRefs(p);
        var names: std.ArrayListUnmanaged([]const u8) = .empty;
        const id = blk: {
            self.mu.lock();
            defer self.mu.unlock();
            for (p.snap.known.keys(), p.snap.known.values()) |n, x| if (x.head != null) try names.append(a, try a.dupe(u8, n));
            break :blk p.hub;
        };
        if (id == null) {
            if (names.items.len == 0) return;
            if (k.account.len == 0) return self.report(p, p.main, "no_account", "This sign-in does not name an account to keep the project in.", null, true);
            var no = hubapi.Refusal{};
            const new = try std.fmt.allocPrint(a, "{s}/{s}", .{ k.account, p.folder });
            k.hub.createProject(new, p.main, &no) catch |e| {
                if (e != error.Refused) return e;
                if (!no.is("project_exists")) return self.report(p, p.main, "project_refused", no.text(), null, true);
            };
            // It may have been there: the same project, added on another machine first, or another one
            // of that name. The Hub answers a second creation like the first.
            const list_ = try p.repo.run(&.{ "rev-list", "--max-parents=0", "--branches" }, "");
            defer self.gpa.free(list_);
            var roots: std.ArrayListUnmanaged([]const u8) = .empty;
            var lines = std.mem.tokenizeScalar(u8, list_, '\n');
            while (lines.next()) |x| if (roots.items.len < 1000) try roots.append(a, x);
            if (!try k.hub.sameHistory(a, new, roots.items, &no)) {
                const text = try std.fmt.allocPrint(a, "The cloud already has another project named {s}, so this one is not saved. Add it under another name with: sfs add <repository> --name <name>", .{new});
                return self.report(p, p.main, "project_name_taken", text, null, true);
            }
            const kept = try self.keep(new);
            self.mu.lock();
            p.hub = kept;
            self.mu.unlock();
            try self.saveProject(p);
        }
        // Main first: everything else is then a small difference from it.
        for (names.items, 0..) |n, i| if (streql(n, p.main)) std.mem.swap([]const u8, &names.items[0], &names.items[i]);
        for (names.items) |n| {
            if (k.cancel.load(.acquire)) return error.Offline;
            try self.saveBranch(p, k, n);
        }
    }

    fn saveBranch(self: *Workspace, p: *Proj, k: *Cloud, name: []const u8) !void {
        var recheck = false;
        for (0..4) |_| {
            const s = p.known(name);
            const head = (s.head orelse return).oid;
            const is_main = streql(name, p.main);
            if (same(if (s.saved) |r| r.oid else null, head)) return self.clear(p, name);
            // A branch reaches the cloud with its first commit; main goes at once.
            if (!is_main and s.saved == null and s.ahead == null) {
                if (s.start) |r| if (eql(r.oid, head)) return self.clear(p, name);
                if (s.start == null and try self.countNew(p, head, &.{ "--glob=refs/remotes/*", "--glob=refs/smithers/start/*", "--glob=refs/smithers/checkout/*" }) == 0) return self.clear(p, name);
            }
            const theirs: ?Oid = if (s.ahead) |r| r.oid else null;
            if (theirs) |t| if (p.repo.isAncestor(head, t)) {
                try self.noteSaved(p, name, head, null);
                return self.clear(p, name);
            };
            const forward = theirs == null or p.repo.isAncestor(theirs.?, head);
            if (!forward and !same(theirs, if (s.saved) |r| r.oid else null)) return self.reportMoved(p, name, theirs.?, head);

            var no = hubapi.Refusal{};
            const r = self.upload(p, k, name, theirs, head, !forward, recheck, &no);
            if (r) |_| {
                try self.noteSaved(p, name, head, head);
                return self.clear(p, name);
            } else |e| switch (e) {
                error.Reported => return,
                error.Refused => {},
                else => return e,
            }
            if (no.is("head_moved") or no.is("not_fast_forward") or no.is("branch_exists")) {
                // Bring the newer commit here, then judge again with it in hand.
                if (no.current == null and no.is("head_moved")) {
                    // Deleted in the cloud. A commit made since is still worth keeping there.
                    p.repo.do(&.{ "update-ref", "-d", try self.refName("refs/remotes/smithers/", name) }) catch {};
                    p.repo.do(&.{ "update-ref", "-d", try self.refName("refs/smithers/saved/", name) }) catch {};
                } else try self.fetchCloud(p, name);
                try self.loadRefs(p);
                continue;
            }
            // The cloud purged something this machine saved there. Ask about every object once.
            if (no.is("objects_missing") and !recheck) {
                recheck = true;
                continue;
            }
            if (no.is("read_only")) {
                // Main moves on its own here; nobody asked to save it.
                if (is_main and s.origin != null and p.repo.isAncestor(head, s.origin.?.oid)) return self.clear(p, name);
                return self.report(p, name, "read_only", no.text(), null, true);
            }
            const code = try self.keep(std.mem.sliceTo(&no.code, 0));
            return self.report(p, name, if (code.len > 0) code else "refused", no.text(), null, true);
        }
        return error.Offline;
    }

    fn refName(self: *Workspace, prefix: []const u8, name: []const u8) ![]const u8 {
        return self.keepf("{s}{s}", .{ prefix, name });
    }

    fn noteSaved(self: *Workspace, p: *Proj, name: []const u8, head: Oid, cloud: ?Oid) !void {
        var tx: std.ArrayListUnmanaged(u8) = .empty;
        defer tx.deinit(self.gpa);
        try tx.print(self.gpa, "update refs/smithers/saved/{s} {s}\n", .{ name, &tree.oidHex(head) });
        if (cloud) |o| {
            try tx.print(self.gpa, "update refs/remotes/smithers/{s} {s}\n", .{ name, &tree.oidHex(o) });
            const kept = try self.keep(name);
            self.mu.lock();
            defer self.mu.unlock();
            try p.cloud.put(self.gpa, kept, o);
        }
        self.gpa.free(try p.repo.run(&.{ "update-ref", "--stdin" }, tx.items));
        try self.loadRefs(p);
    }

    fn countNew(self: *Workspace, p: *Proj, head: Oid, not: []const []const u8) !u64 {
        var args: std.ArrayListUnmanaged([]const u8) = .empty;
        defer args.deinit(self.gpa);
        const hex = tree.oidHex(head);
        try args.appendSlice(self.gpa, &.{ "rev-list", "--count", &hex, "--not" });
        try args.appendSlice(self.gpa, not);
        const out = try p.repo.run(args.items, "");
        defer self.gpa.free(out);
        return std.fmt.parseInt(u64, std.mem.trim(u8, out, "\n "), 10) catch error.GitFailed;
    }

    const in_cloud = [_][]const u8{ "--glob=refs/smithers/saved/*", "--glob=refs/remotes/smithers/*" };

    /// Send what is missing and move the cloud's branch. Large histories go in several pushes, each
    /// a real commit of the branch, so an interruption keeps what was done.
    fn upload(self: *Workspace, p: *Proj, k: *Cloud, name: []const u8, old: ?Oid, head: Oid, force: bool, recheck: bool, no: *hubapi.Refusal) !void {
        const id = p.hub.?;
        const limit = @max(1, k.hub.limits.pushCommits);
        var at = old;
        if (!force and !recheck and try self.countNew(p, head, &in_cloud) > limit) {
            const out = try p.repo.run(&(.{ "rev-list", "--first-parent", "--reverse", &tree.oidHex(head), "--not" } ++ in_cloud), "");
            defer self.gpa.free(out);
            const n = out.len / 41;
            var done: usize = 0;
            while (done < n) {
                // The furthest commit that brings no more than one push may carry.
                var lo = done;
                var hi = n - 1;
                while (lo < hi) {
                    const mid = lo + (hi - lo + 1) / 2;
                    const oid = tree.parseOid(out[mid * 41 ..][0..40]) orelse return error.GitFailed;
                    const base: [48]u8 = if (at) |x| tree.oidHex(x) ++ @as([8]u8, @splat(0)) else @splat(0);
                    const count = if (at != null) try self.countNew(p, oid, &.{ in_cloud[0], in_cloud[1], base[0..40] }) else try self.countNew(p, oid, &in_cloud);
                    if (count <= limit) lo = mid else hi = mid - 1;
                }
                if (lo == n - 1) break;
                const step = tree.parseOid(out[lo * 41 ..][0..40]) orelse return error.GitFailed;
                try self.sendObjects(p, k, id, name, step, &in_cloud, no);
                try k.hub.push(id, name, at, step, false, no);
                try self.noteSaved(p, name, step, step);
                at = step;
                done = lo + 1;
            }
        }
        try self.sendObjects(p, k, id, name, head, if (recheck) &.{} else &in_cloud, no);
        try k.hub.push(id, name, at, head, force, no);
    }

    /// Upload every object `head` needs and the cloud lacks. Asking first makes an interrupted
    /// upload continue where it stopped. Nothing reachable from `not` is asked about.
    fn sendObjects(self: *Workspace, p: *Proj, k: *Cloud, id: []const u8, name: []const u8, head: Oid, not: []const []const u8, no: *hubapi.Refusal) !void {
        const hub = &k.hub;
        const lim = hub.limits;
        const hex = tree.oidHex(head);
        const args = try std.mem.concat(self.gpa, []const u8, &.{ &.{ "rev-list", "--objects", "--no-object-names", &hex, "--not" }, not });
        defer self.gpa.free(args);
        const all = try p.repo.run(args, "");
        defer self.gpa.free(all);
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        var absent: std.ArrayListUnmanaged(u8) = .empty;
        defer absent.deinit(self.gpa);
        const total = all.len / 41;
        var i: usize = 0;
        while (i < total) {
            _ = arena.reset(.retain_capacity);
            const a = arena.allocator();
            const n = @min(total - i, @max(1, lim.missingOids));
            const oids = try a.alloc([]const u8, @intCast(n));
            for (oids, i..) |*o, j| o.* = all[j * 41 ..][0..40];
            for (try hub.missing(a, id, oids, no)) |o| if (tree.parseOid(o) != null) {
                try absent.appendSlice(self.gpa, o);
                try absent.append(self.gpa, '\n');
            };
            i += oids.len;
        }
        if (absent.items.len == 0) return;
        const sizes = try p.repo.run(&.{ "cat-file", "--batch-check=%(objectsize) %(objecttype) %(objectname)" }, absent.items);
        defer self.gpa.free(sizes);

        // Refuse before sending anything: a commit is saved whole or not at all.
        var lines = std.mem.splitScalar(u8, sizes, '\n');
        while (lines.next()) |line| {
            const size, const kind, const oid = sizeLine(line) orelse continue;
            if (streql(kind, "blob") and size > lim.largestFile()) return self.tooLarge(p, name, head, oid, size, lim.largestFile());
        }
        var group: std.ArrayListUnmanaged(u8) = .empty;
        defer group.deinit(self.gpa);
        const room = @min(@min(lim.packBytes, lim.packInflatedBytes) / 4 * 3, 24 << 20);
        var bytes: u64 = 0;
        var count: u64 = 0;
        lines.reset();
        while (lines.next()) |line| {
            const size, _, const oid = sizeLine(line) orelse continue;
            if (size > @min(lim.objectBytes, lim.packBytes -| 1024)) {
                const pack = try p.repo.run(&pack_args, oid);
                defer self.gpa.free(pack);
                try hub.uploadLarge(id, tree.parseOid(oid).?, size, zlibOf(pack) orelse return error.GitFailed, no);
                continue;
            }
            if (count > 0 and (bytes + size > room or count >= lim.packObjects)) {
                try self.sendPack(p, hub, id, group.items, no);
                group.clearRetainingCapacity();
                bytes = 0;
                count = 0;
            }
            try group.appendSlice(self.gpa, oid);
            try group.append(self.gpa, '\n');
            bytes += size + 64;
            count += 1;
        }
        if (count > 0) try self.sendPack(p, hub, id, group.items, no);
    }

    /// Whole objects: the Hub stores them so, and deltas would only cost it work.
    const pack_args = [_][]const u8{ "pack-objects", "--stdout", "-q", "--window=0", "--no-reuse-delta" };

    fn sendPack(self: *Workspace, p: *Proj, hub: *hubapi.Hub, id: []const u8, oids: []const u8, no: *hubapi.Refusal) !void {
        const pack = try p.repo.run(&pack_args, oids);
        defer self.gpa.free(pack);
        return hub.uploadPack(id, pack, no);
    }

    fn sizeLine(line: []const u8) ?struct { u64, []const u8, []const u8 } {
        var it = std.mem.splitScalar(u8, line, ' ');
        const size = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch return null;
        return .{ size, it.next() orelse return null, it.next() orelse return null };
    }

    /// The compressed stream inside a pack that holds one whole object.
    fn zlibOf(pack: []const u8) ?[]const u8 {
        if (pack.len < 12 + 1 + 20 or !streql(pack[0..4], "PACK") or std.mem.readInt(u32, pack[8..12], .big) != 1) return null;
        var at: usize = 12;
        while (at < pack.len - 20 and pack[at] & 0x80 != 0) at += 1;
        return pack[at + 1 .. pack.len - 20];
    }

    // -----------------------------------------------------------------------------------------
    // Issues

    fn freeIssue(self: *Workspace, i: *Issue) void {
        i.arena.deinit();
        self.gpa.destroy(i);
    }

    fn clear(self: *Workspace, p: *Proj, name: []const u8) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (p.issues.fetchOrderedRemove(name)) |kv| self.freeIssue(kv.value);
    }

    fn report(self: *Workspace, p: *Proj, name: []const u8, code: []const u8, message: []const u8, fix: ?[]const u8, person: bool) !void {
        const i = try self.gpa.create(Issue);
        i.* = .{ .branch = "", .code = "", .message = "", .needsPerson = person, .arena = std.heap.ArenaAllocator.init(self.gpa) };
        errdefer self.freeIssue(i);
        const a = i.arena.allocator();
        i.branch = try a.dupe(u8, name);
        i.code = try a.dupe(u8, code);
        i.message = try a.dupe(u8, message);
        if (fix) |x| i.fix = try a.dupe(u8, x);
        self.mu.lock();
        defer self.mu.unlock();
        if (p.issues.fetchOrderedRemove(name)) |kv| self.freeIssue(kv.value);
        try p.issues.put(self.gpa, i.branch, i);
    }

    /// Text for a command line, quoted only when it has to be.
    fn quoted(a: std.mem.Allocator, s: []const u8) ![]const u8 {
        for (s) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "/._-+@%,:=", ch) == null) break;
        } else return s;
        var out: std.ArrayListUnmanaged(u8) = .empty;
        try out.append(a, '\'');
        for (s) |ch| if (ch == '\'') try out.appendSlice(a, "'\\''") else try out.append(a, ch);
        try out.append(a, '\'');
        return out.items;
    }

    fn folderPath(self: *Workspace, a: std.mem.Allocator, p: *Proj, name: []const u8) ![]const u8 {
        self.mu.lock();
        defer self.mu.unlock();
        var it = p.snap.folders.iterator();
        while (it.next()) |kv| if (streql(kv.value_ptr.*, name)) return quoted(a, try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ self.o.mount, p.folder, kv.key_ptr.* }));
        return quoted(a, try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ self.o.mount, p.folder, name }));
    }

    fn reportMoved(self: *Workspace, p: *Proj, name: []const u8, theirs: Oid, ours: Oid) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        try self.report(p, name, "cloud_moved", try std.fmt.allocPrint(a, "The cloud has a newer commit of {s} ({s}) that {s} does not include. Your commit is on this machine and not saved.", .{ name, tree.oidHex(theirs)[0..10], tree.oidHex(ours)[0..10] }), try std.fmt.allocPrint(a, "git -C {s} merge {s}", .{ try self.folderPath(a, p, name), try quoted(a, try std.fmt.allocPrint(a, "smithers/{s}", .{name})) }), false);
    }

    fn tooLarge(self: *Workspace, p: *Proj, name: []const u8, head: Oid, oid: []const u8, size: u64, limit: u64) error{ Reported, OutOfMemory, GitFailed } {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const out = p.repo.run(&(.{ "rev-list", "--objects", &tree.oidHex(head), "--not" } ++ in_cloud), "") catch return error.GitFailed;
        defer self.gpa.free(out);
        var it = std.mem.splitScalar(u8, out, '\n');
        const path = while (it.next()) |line| {
            if (line.len > 41 and streql(line[0..40], oid)) break line[41..];
        } else oid;
        const text = std.fmt.allocPrint(a, "{s} is {d} MB and the cloud takes files up to {d} MB. The commit is on this machine and not saved.", .{ path, (size + 999_999) / 1_000_000, limit / 1_000_000 }) catch return error.OutOfMemory;
        self.report(p, name, "file_too_large", text, null, true) catch return error.OutOfMemory;
        return error.Reported;
    }

    // -----------------------------------------------------------------------------------------
    // Status

    pub const BranchStatus = struct { branch: []const u8, folder: []const u8, open: bool, state: []const u8, edits: usize, editedFiles: []const []const u8, unsavedCommits: u64, head: ?[]const u8, cloudHead: ?[]const u8, bytes: u64 };
    pub const ProjectStatus = struct { project: []const u8, cloud: ?[]const u8, main: []const u8, mainCheckedAt: ?i64, originReachable: bool, branches: []const BranchStatus };
    pub const IssueStatus = struct { branch: []const u8, code: []const u8, message: []const u8, fix: ?[]const u8, needsPerson: bool };
    pub const Status = struct { folder: []const u8, account: ?[]const u8, online: bool, usedBytes: u64, trashBytes: u64, budgetBytes: u64, sharedBytes: u64, projects: []const ProjectStatus, removed: []const TrashEntry, issues: []const IssueStatus };

    pub fn status(self: *Workspace, a: std.mem.Allocator) !Status {
        self.look(); // a commit made a moment ago counts
        var ps: std.ArrayListUnmanaged(ProjectStatus) = .empty;
        var issues: std.ArrayListUnmanaged(IssueStatus) = .empty;
        var removed: std.ArrayListUnmanaged(TrashEntry) = .empty;
        for (try self.list(a)) |p| {
            var bs: std.ArrayListUnmanaged(BranchStatus) = .empty;
            const Row = struct { name: []const u8, folder: []const u8, k: Known, f: ?*Folder, other: ?[]const u8, bytes: u64 };
            var rows: std.ArrayListUnmanaged(Row) = .empty;
            self.mu.lock();
            const signed_in = self.cloud != null;
            const hub = p.hub;
            const reachable = p.fetch_ok;
            const checked: ?i64 = if (p.has_origin and p.fetched_ns > 0) @divFloor(p.fetched_ns, std.time.ns_per_ms) else null;
            {
                defer self.mu.unlock();
                var it = p.snap.folders.iterator();
                while (it.next()) |kv| {
                    const k = p.snap.known.get(kv.value_ptr.*) orelse continue;
                    const f = for (p.open.items) |x| {
                        if (streql(x.name, kv.value_ptr.*)) break x;
                    } else null;
                    if (f == null and (!k.listed() or p.hidden.contains(kv.value_ptr.*))) continue;
                    try rows.append(a, .{ .name = try a.dupe(u8, kv.value_ptr.*), .folder = try a.dupe(u8, kv.key_ptr.*), .k = k, .f = f, .other = if (f) |x| x.other else null, .bytes = if (f) |x| x.bytes else 0 });
                }
                for (p.issues.values()) |i| try issues.append(a, .{ .branch = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.folder, i.branch }), .code = try a.dupe(u8, i.code), .message = try a.dupe(u8, i.message), .fix = if (i.fix) |x| try a.dupe(u8, x) else null, .needsPerson = i.needsPerson });
            }
            std.mem.sort(Row, rows.items, p.main, struct {
                fn lt(main: []const u8, x: Row, y: Row) bool {
                    const mx = streql(x.name, main);
                    const my = streql(y.name, main);
                    return if (mx != my) mx else std.mem.lessThan(u8, x.folder, y.folder);
                }
            }.lt);
            for (rows.items) |r| {
                var edits: usize = 0;
                var first: []const []const u8 = &.{};
                if (r.f) |f| {
                    if (self.editsOf(f, if (r.k.head) |h| h.tree else null)) {
                        edits = f.seen.count;
                        const names = try a.alloc([]const u8, @min(edits, f.seen.first.len));
                        for (names, 0..) |*n, i| n.* = f.seen.first[i];
                        first = names;
                    } else |e| if (e != error.Gone) return e;
                    if (r.other) |o| try issues.append(a, .{ .branch = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.folder, r.name }), .code = "branch_switched", .message = try std.fmt.allocPrint(a, "The folder {s} has {s} checked out.", .{ r.folder, o }), .fix = try std.fmt.allocPrint(a, "git -C {s} switch {s}", .{ try self.folderPath(a, p, r.name), try quoted(a, r.name) }), .needsPerson = false });
                }
                const unsaved: u64 = if (r.k.head == null or !signed_in and r.k.saved == null) 0 else if (same(if (r.k.saved) |x| x.oid else null, r.k.head.?.oid)) 0 else if (r.k.empty() and !streql(r.name, p.main)) 0 else self.countNew(p, r.k.head.?.oid, &in_cloud) catch 1;
                const state: []const u8 = if (r.k.head == null) "cloud" else if (edits > 0) "edited" else if (unsaved > 0) "unsaved" else if (r.k.empty()) "new" else if (r.k.saved != null) "saved" else "local";
                try bs.append(a, .{ .branch = r.name, .folder = r.folder, .open = r.f != null, .state = state, .edits = edits, .editedFiles = first, .unsavedCommits = unsaved, .head = if (r.k.head) |h| try a.dupe(u8, &tree.oidHex(h.oid)) else null, .cloudHead = if (r.k.cloud) |h| try a.dupe(u8, &tree.oidHex(h)) else null, .bytes = r.bytes });
            }
            if (!reachable) try issues.append(a, .{ .branch = try std.fmt.allocPrint(a, "{s}/{s}", .{ p.folder, p.main }), .code = "origin_unreachable", .message = "The remote named origin could not be read, so new branches start from the main this machine last saw.", .fix = try std.fmt.allocPrint(a, "git -C {s} fetch origin", .{try self.folderPath(a, p, p.main)}), .needsPerson = true });
            try removed.appendSlice(a, try self.trash(p, a));
            try ps.append(a, .{ .project = p.folder, .cloud = hub, .main = p.main, .mainCheckedAt = checked, .originReachable = reachable, .branches = bs.items });
        }
        self.mu.lock();
        defer self.mu.unlock();
        if (self.signed_out and self.cloud != null) try issues.append(a, .{ .branch = "", .code = "sign_in_expired", .message = "The Hub no longer accepts this sign-in. Commits stay on this machine until you sign in again.", .fix = "sfs login", .needsPerson = true });
        return .{ .folder = self.o.mount, .account = if (self.cloud) |k| try a.dupe(u8, k.account) else null, .online = self.cloud != null and !self.offline, .usedBytes = self.used_bytes, .trashBytes = self.trash_bytes, .budgetBytes = self.budget, .sharedBytes = self.dedup.shared_bytes.load(.monotonic), .projects = ps.items, .removed = removed.items, .issues = issues.items };
    }

    /// Count a folder's edits, again only when something changed.
    fn editsOf(self: *Workspace, f: *Folder, head: ?Oid) !void {
        self.fs.mu.rlock();
        const clock = if (f.slot) |b| blk: {
            b.mu.lock();
            defer b.mu.unlock();
            break :blk b.edit_clock;
        } else 0;
        self.fs.mu.runlock();
        if (f.seen.valid and f.seen.clock == clock and same(f.seen.head, head)) return;
        var r = try scan.run(self.gpa, self.fs, &f.slot, head, self.exclude);
        defer r.deinit();
        f.seen = .{ .clock = r.clock, .head = head, .valid = true, .count = r.edits.items.len };
        for (r.edits.items[0..@min(r.edits.items.len, 3)], 0..) |x, i| f.seen.first[i] = try self.keep(x);
    }
};

pub fn isUrl(s: []const u8) bool {
    if (std.mem.indexOf(u8, s, "://") != null) return true;
    if (s.len == 0 or s[0] == '/' or s[0] == '.' or s[0] == '~') return false;
    // `git@host:path`, or `github.com/owner/name` when no such folder is meant.
    const slash = std.mem.indexOfScalar(u8, s, '/') orelse s.len;
    if (std.mem.indexOfScalar(u8, s[0..slash], ':') != null) return true;
    return std.mem.count(u8, s, "/") >= 2 and std.mem.indexOfScalar(u8, s[0..slash], '.') != null;
}

/// The last part of a path or address, without `.git`.
pub fn projectName(s: []const u8) []const u8 {
    var t = std.mem.trimEnd(u8, s, "/");
    if (std.mem.endsWith(u8, t, "/.git")) t = t[0 .. t.len - 5];
    if (std.mem.endsWith(u8, t, ".git")) t = t[0 .. t.len - 4];
    const at = std.mem.lastIndexOfAny(u8, t, "/:") orelse return t;
    return t[at + 1 ..];
}

test "addresses, paths and the names projects get from them" {
    for ([_][]const u8{ "https://h/a/b", "git@github.com:a/b.git", "github.com/a/b", "ssh://h/x" }) |s| try std.testing.expect(isUrl(s));
    for ([_][]const u8{ ".", "/a/b", "../x", "a/b/c", "work/app", "~/x" }) |s| try std.testing.expect(!isUrl(s));
    for ([_]struct { []const u8, []const u8 }{ .{ "https://h/a/app.git", "app" }, .{ "git@h:a/app", "app" }, .{ "/x/app/.git", "app" }, .{ "git@h:app.git", "app" }, .{ "/x/app/", "app" } }) |t| try std.testing.expectEqualStrings(t[1], projectName(t[0]));
}

test {
    _ = @import("workspace_test.zig");
}

test "every part compiles" {
    std.testing.refAllDecls(Workspace);
}
