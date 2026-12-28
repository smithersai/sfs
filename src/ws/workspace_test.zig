//! Projects and branch folders, driven through the engine as the server would, without a mount and
//! with Git's own programs reading and writing the repositories.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fs_mod = @import("fs.zig");
const ws_mod = @import("workspace.zig");
const Workspace = ws_mod.Workspace;
const Fs = fs_mod.Fs;
const Node = fs_mod.Node;
const gpa = std.testing.allocator;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

const Rig = struct {
    path: [:0]const u8,
    ws: *Workspace,
    arena: std.heap.ArenaAllocator,

    fn start(tag: []const u8) !Rig {
        var arena = std.heap.ArenaAllocator.init(gpa);
        const path = try std.fmt.allocPrintSentinel(arena.allocator(), "/tmp/sfs-ws-{s}-{d}", .{ tag, c.getpid() }, 0);
        try sys.removeTree(c.AT.FDCWD, path);
        try sys.mkdir(c.AT.FDCWD, path, 0o700);
        var self = Rig{ .path = path, .ws = undefined, .arena = arena };
        try self.sh(
            \\git init -q --bare -b main origin.git; git init -q -b main work; cd work
            \\git config user.name t; git config user.email t@t; git remote add origin ../origin.git
            \\mkdir src; echo one > a; echo x > src/x; echo '{}' > package.json; echo node_modules > .gitignore
            \\git add -A; git commit -qm one; git push -q -u origin main; git switch -qc topic; echo t > t; git add t; git commit -qm topic; git switch -q main
        );
        try self.boot();
        return self;
    }
    fn boot(self: *Rig) !void {
        const a = self.arena.allocator();
        self.ws = try Workspace.create(gpa, .{ .home = try std.fmt.allocPrint(a, "{s}/home", .{self.path}), .mount = try std.fmt.allocPrint(a, "{s}/s", .{self.path}), .keep_free = 0, .main_wait_ms = 0 });
    }
    fn restart(self: *Rig) !void {
        self.ws.stopWork();
        self.ws.destroy();
        try self.boot();
    }
    fn stop(self: *Rig) void {
        self.ws.stopWork();
        self.ws.destroy();
        sys.removeTree(c.AT.FDCWD, self.path) catch {};
        self.arena.deinit();
    }
    fn sh(self: *Rig, script: []const u8) !void {
        gpa.free(try self.out(script));
    }
    fn out(self: *Rig, script: []const u8) ![]u8 {
        const full = try std.fmt.allocPrint(gpa, "set -e; cd {s}\n{s}", .{ self.path, script });
        defer gpa.free(full);
        const r = try sys.run(gpa, &.{ "sh", "-c", full }, "", 1 << 20, .{});
        if (r.code == 0) return r.stdout;
        std.debug.print("{s}\n{s}\n", .{ script, r.stdout });
        gpa.free(r.stdout);
        return error.ScriptFailed;
    }
    fn add(self: *Rig) !*ws_mod.Proj {
        var f = ws_mod.Fault{};
        const from = try std.fmt.allocPrint(gpa, "{s}/work", .{self.path});
        defer gpa.free(from);
        _ = self.ws.add(from, "app", &f) catch |e| {
            std.debug.print("{s}\n", .{f.message});
            return e;
        };
        return self.ws.find("app").?;
    }

    fn go(self: *Rig, comptime f: anytype, args: anytype) @typeInfo(@TypeOf(f)).@"fn".return_type.? {
        while (true) {
            self.ws.fs.mu.lock();
            const r = @call(.auto, f, args);
            const need = self.ws.fs.pendingNeed();
            self.ws.fs.mu.unlock();
            if (r) |v| return v else |e| {
                if (e != error.Pending) return e;
                self.ws.fetcher.await(need) catch |x| return if (x == error.NotFound) error.NotFound else error.Io;
            }
        }
    }
    fn walk(self: *Rig, path: []const u8) fs_mod.Error!*Node {
        var n = self.ws.fs.root();
        var it = std.mem.tokenizeScalar(u8, path, '/');
        while (it.next()) |x| n = try self.go(Fs.lookup, .{ self.ws.fs, n, x });
        return n;
    }
    fn parent(self: *Rig, path: []const u8) !struct { *Node, []const u8 } {
        const i = std.mem.lastIndexOfScalar(u8, path, '/').?;
        return .{ try self.walk(path[0..i]), path[i + 1 ..] };
    }
    fn mkdir(self: *Rig, path: []const u8) !void {
        const d, const n = try self.parent(path);
        _ = try self.go(Fs.mkdir, .{ self.ws.fs, d, n, 0o755 });
    }
    fn write(self: *Rig, path: []const u8, text: []const u8) !void {
        const d, const n = try self.parent(path);
        const f = try self.go(Fs.create, .{ self.ws.fs, d, n, 0o644, false });
        try self.go(Fs.setattr, .{ self.ws.fs, f, Fs.Set{ .size = 0 } });
        self.ws.fs.mu.lock();
        defer self.ws.fs.mu.unlock();
        const fd = try self.ws.fs.openWrite(f);
        try sys.pwriteAll(fd, text, 0);
        try sys.sync(fd); // the volume counts blocks once they are on it
        self.ws.fs.wrote(f);
    }
    fn read(self: *Rig, path: []const u8, buf: []u8) ![]const u8 {
        return switch (try self.go(Fs.openRead, .{ self.ws.fs, try self.walk(path) })) {
            .fd => |fd| buf[0..try sys.preadAll(fd, buf, 0)],
            .empty => "",
            .memory => |m| m,
        };
    }
    fn expectFile(self: *Rig, path: []const u8, text: []const u8) !void {
        var buf: [4096]u8 = undefined;
        try expectEqualStrings(text, try self.read(path, &buf));
    }
    /// `rm -rf`, entry by entry, as the program does it.
    fn remove(self: *Rig, path: []const u8) !void {
        const d, const name = try self.parent(path);
        try self.removeIn(d, name);
    }
    fn removeIn(self: *Rig, d: *Node, name: []const u8) !void {
        const n = try self.go(Fs.lookup, .{ self.ws.fs, d, name });
        const at = try self.go(Fs.attr, .{ self.ws.fs, n });
        if (at.kind != .dir) return self.go(Fs.unlink, .{ self.ws.fs, d, name });
        while (true) {
            const items = try self.go(Fs.list, .{ self.ws.fs, n });
            if (items.len == 0) break;
            var nb: [300]u8 = undefined;
            const kid = try std.fmt.bufPrint(&nb, "{s}", .{items[0].name});
            try self.removeIn(n, kid);
        }
        try self.go(Fs.rmdir, .{ self.ws.fs, d, name });
    }
    /// Commit the given file on a branch, as `git commit` in the folder would leave the refs.
    fn commit(self: *Rig, branch: []const u8, file: []const u8, text: []const u8) !void {
        const s = try std.fmt.allocPrint(gpa,
            \\cd home/projects/app/git; export GIT_INDEX_FILE=$PWD/ti GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t
            \\git read-tree {s}; b=$(printf '%s' '{s}' | git hash-object -w --stdin); git update-index --add --cacheinfo 100644,$b,{s}
            \\git update-ref refs/heads/{s} $(git commit-tree -m c -p {s} $(git write-tree)); rm ti
        , .{ branch, text, file, branch, branch });
        defer gpa.free(s);
        try self.sh(s);
        try self.ws.loadRefs(self.ws.find("app").?);
    }
    fn branchStatus(self: *Rig, name: []const u8) !Workspace.BranchStatus {
        const s = try self.ws.status(self.arena.allocator());
        for (s.projects) |p| for (p.branches) |b| if (std.mem.eql(u8, b.branch, name)) return b;
        return error.NotListed;
    }
};

test "a removed branch stays removed when refs were read just before" {
    var r = try Rig.start("again");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/again");
    const app, const name = try r.parent("app/again");
    const again = try r.walk("app/again");
    while (true) {
        const items = try r.go(Fs.list, .{ r.ws.fs, again });
        if (items.len == 0) break;
        var nb: [300]u8 = undefined;
        try r.removeIn(again, try std.fmt.bufPrint(&nb, "{s}", .{items[0].name}));
    }
    const Reader = struct {
        fn run(ws: *Workspace, proj: *ws_mod.Proj) void {
            ws.loadRefs(proj) catch {};
        }
    };
    // The reader gets as far as it can without the engine's lock. Then the folder goes.
    r.ws.fs.mu.lock();
    const t = std.Thread.spawn(.{}, Reader.run, .{ r.ws, p }) catch |e| {
        r.ws.fs.mu.unlock();
        return e;
    };
    const before = p.snap;
    var waited: usize = 0;
    while (waited < 1000 and @atomicLoad(*const anyopaque, @as(*const *const anyopaque, @ptrCast(&p.snap)), .acquire) == @as(*const anyopaque, before)) : (waited += 10) sys.sleepMs(10);
    const gone = Fs.rmdir(r.ws.fs, app, name);
    r.ws.fs.mu.unlock();
    t.join();
    try gone;
    try std.testing.expectError(error.NotFound, r.walk("app/again"));
    try r.mkdir("app/again");
}

test "a branch folder is made, edited, removed, brought back and forgotten" {
    var r = try Rig.start("life");
    defer r.stop();
    const p = try r.add();
    try expectEqualStrings("main", p.main);
    // The checkout's branch opens by name but is not listed; main is.
    try expectEqual(@as(usize, 1), (try r.go(Fs.list, .{ r.ws.fs, try r.walk("app") })).len);
    try r.expectFile("app/topic/t", "t\n");
    try r.expectFile("app/main/src/x", "x\n");

    try r.mkdir("app/fix");
    try std.testing.expectError(error.Exists, r.mkdir("app/topic"));
    try std.testing.expectError(error.Exists, r.mkdir("app/fix"));
    try expectEqualStrings("new", (try r.branchStatus("fix")).state);
    try r.write("app/fix/a", "edited\n");
    try r.write("app/fix/new", "n\n");
    try r.remove("app/fix/src");
    const s = try r.branchStatus("fix");
    try expectEqualStrings("edited", s.state);
    try expectEqual(@as(usize, 3), s.edits);

    // A restart finds everything.
    try r.restart();
    try r.expectFile("app/fix/a", "edited\n");
    try std.testing.expectError(error.NotFound, r.walk("app/fix/src/x"));

    // Removed and named again at once: a new folder from main, without the old edits.
    try r.remove("app/fix");
    try std.testing.expectError(error.NotListed, r.branchStatus("fix"));
    try r.mkdir("app/fix");
    try r.expectFile("app/fix/a", "one\n");
    try r.remove("app/fix");

    // The first one had edits and is kept. The second one had none. Deleting `src` moments before
    // cannot be told from deleting the folder, so it comes back too: the safe side of the two.
    const q = r.ws.find("app").?;
    try r.ws.settleTrash(q);
    const kept = try r.ws.trash(q, r.arena.allocator());
    try expectEqual(@as(usize, 1), kept.len);
    try expectEqual(@as(usize, 2), kept[0].edits);
    try expect(!q.repo.ok(&.{ "show-ref", "--verify", "--quiet", "refs/heads/fix" }));
    var f = ws_mod.Fault{};
    try std.testing.expectError(error.Reported, r.ws.restore(q, "other", &f));
    try r.ws.restore(q, "fix", &f);
    try r.expectFile("app/fix/a", "edited\n");
    try r.expectFile("app/fix/new", "n\n");
    try r.expectFile("app/fix/src/x", "x\n");
    try expectEqual(@as(usize, 2), (try r.branchStatus("fix")).edits);
    try expectEqual(@as(usize, 0), (try r.ws.trash(q, r.arena.allocator())).len);
    // The person's checkout was only read.
    const st = try r.out("git -C work status --porcelain; git -C work branch --format='%(refname:short)'");
    defer gpa.free(st);
    try expectEqualStrings("main\ntopic\n", st);
}

test "what only the index holds keeps a removed folder and stops main" {
    var r = try Rig.start("staged");
    defer r.stop();
    const p = try r.add();
    const stage =
        \\cd home/projects/app/git/worktrees/{s}-*; b=$(echo staged | git hash-object -w --stdin); git update-index --cacheinfo 100644,$b,a
    ;
    // Staged in `fix`, then changed back in the folder: only the index has it.
    try r.mkdir("app/fix");
    try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/fix")).branch.? });
    try r.sh(try std.fmt.allocPrint(r.arena.allocator(), stage, .{"fix"}));
    try r.remove("app/fix");
    try r.ws.settleTrash(p);
    const kept = try r.ws.trash(p, r.arena.allocator());
    try expectEqual(@as(usize, 1), kept.len);
    try expectEqual(@as(usize, 1), kept[0].edits);
    var f = ws_mod.Fault{};
    try r.ws.restore(p, "fix", &f);
    const back = try r.out("cd home/projects/app/git/worktrees/fix-*; git show :a");
    defer gpa.free(back);
    try expectEqualStrings("staged\n", back);

    try r.expectFile("app/main/a", "one\n");
    try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/main")).branch.? });
    try r.sh(try std.fmt.allocPrint(r.arena.allocator(), stage, .{"main"}));
    try r.sh("cd work; echo two > a; git commit -qam two; git push -q");
    r.ws.refresh(p);
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a", "one\n");
    try r.sh("cd home/projects/app/git/worktrees/main-*; test ! -e index.lock; test \"$(git show :a)\" = staged; git read-tree HEAD");
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a", "two\n");
}

test "main moves through a file that becomes a folder and back" {
    var r = try Rig.start("shape");
    defer r.stop();
    const p = try r.add();
    try r.expectFile("app/main/a", "one\n");
    // A local copy of `a`, equal to the commit, stands in the way at first.
    try r.write("app/main/a", "one\n");
    try r.mkdir("app/main/src/empty");
    try r.sh("cd work; rm a; mkdir a; echo in > a/b; git rm -qr src; echo f > src; git add -A; git commit -qm shape; git push -q");
    r.ws.refresh(p);
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a/b", "in\n");
    try r.expectFile("app/main/src", "f\n");
    try r.write("app/main/a/b", "in\n");
    try r.sh("cd work; git rm -qr a; echo back > a; git add -A; git commit -qm back; git push -q");
    r.ws.refresh(p);
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a", "back\n");
    try expectEqual(@as(usize, 0), (try r.branchStatus("main")).edits);
}

test "a branch somebody moves meanwhile keeps its files" {
    var r = try Rig.start("held");
    defer r.stop();
    const p = try r.add();
    const k = p.known("main");
    const at = tree.oidHex(k.head.?.oid);
    const tx = try std.fmt.allocPrint(r.arena.allocator(), "update refs/heads/main {s} {s}\n", .{ &at, &at });
    var held = try p.repo.hold(tx);
    try std.testing.expectError(error.GitFailed, p.repo.do(&.{ "update-ref", "-d", "refs/heads/main" }));
    try std.testing.expectError(error.GitFailed, p.repo.hold(tx));
    try held.finish(false);
    try p.repo.do(&.{ "update-ref", "-d", "refs/heads/main" });
    try std.testing.expectError(error.GitFailed, p.repo.hold(tx));
}

test "a commit survives its folder, and its files stop taking space" {
    var r = try Rig.start("commit");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/fix");
    try r.write("app/fix/a", "done\n");
    try r.write("app/fix/b", "still working\n");
    try r.commit("fix", "a", "done\n");
    var s = try r.branchStatus("fix");
    try expectEqual(@as(usize, 1), s.edits);
    try expectEqualStrings("b", s.editedFiles[0]);
    const f = p.open.items[0];
    try expect(sys.exists(f.slot.?.upper, "a"));
    const before = try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/fix/a") });
    try r.ws.dropCopies(f);
    try expect(!sys.exists(f.slot.?.upper, "a"));
    try expect(sys.exists(f.slot.?.upper, "b"));
    const after = try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/fix/a") });
    try expectEqual(before.mtime_ns, after.mtime_ns);
    try r.restart();
    try r.expectFile("app/fix/a", "done\n");
    try expectEqual(before.mtime_ns, (try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/fix/a") })).mtime_ns);
    s = try r.branchStatus("fix");
    try expectEqual(@as(usize, 1), s.edits);

    try r.commit("fix", "b", "still working\n");
    try r.remove("app/fix");
    const q = r.ws.find("app").?;
    try r.ws.settleTrash(q);
    try expectEqual(@as(usize, 0), (try r.ws.trash(q, r.arena.allocator())).len);
    // The commit makes the name taken, and opening it brings the work back.
    try std.testing.expectError(error.Exists, r.mkdir("app/fix"));
    try r.expectFile("app/fix/a", "done\n");
}

test "main follows origin while it is clean and waits while it is not" {
    var r = try Rig.start("main");
    defer r.stop();
    const p = try r.add();
    try r.expectFile("app/main/a", "one\n");
    const kept = (try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/main/package.json") })).mtime_ns;
    try r.sh("cd work; echo two > a; git rm -q src/x; echo z > z; git add -A; git commit -qm two; git push -q");
    r.ws.refresh(p);
    try expect(p.fetch_ok);

    try r.write("app/main/note", "mine\n");
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a", "one\n");
    // A new branch does not wait for it.
    try r.mkdir("app/fresh");
    try r.expectFile("app/fresh/a", "two\n");

    try r.remove("app/main/note");
    // The first `git` command in the folder writes the index; it must be right after the move too.
    try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/main")).branch.? });
    try r.ws.advanceMain(p);
    try r.expectFile("app/main/a", "two\n");
    try r.expectFile("app/main/z", "z\n");
    try std.testing.expectError(error.NotFound, r.walk("app/main/src/x"));
    try expectEqual(kept, (try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/main/package.json") })).mtime_ns);
    try expectEqual(@as(usize, 0), (try r.branchStatus("main")).edits);
    const out = try r.out("cd home/projects/app/git/worktrees/main-*; git -C . diff-index --cached --name-only HEAD; ls index.lock 2>/dev/null || true");
    defer gpa.free(out);
    try expectEqualStrings("", out);
    try r.restart();
    try r.expectFile("app/main/a", "two\n");
}

test "the budget clears what can be had again and never an edit" {
    var r = try Rig.start("budget");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/old");
    try r.mkdir("app/old/node_modules");
    const big = try gpa.alloc(u8, 300_000);
    defer gpa.free(big);
    @memset(big, 'x');
    try r.write("app/old/node_modules/lib", big);
    try r.write("app/old/a", big);
    try r.mkdir("app/bin");
    try r.write("app/bin/a", big);
    try r.remove("app/bin");
    try r.ws.settleTrash(p);
    const all = [_]*ws_mod.Proj{p};

    r.ws.budget = 1 << 30;
    try r.ws.keepBudget(&all);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);
    if (r.ws.used_bytes < 900_000) std.debug.print("used {d} trash {d}\n", .{ r.ws.used_bytes, r.ws.trash_bytes });
    try expect(r.ws.used_bytes > 900_000);

    // Over the budget by a little: only the trash goes.
    r.ws.budget = r.ws.used_bytes - 1000;
    try r.ws.keepBudget(&all);
    try expectEqual(@as(usize, 0), (try r.ws.trash(p, r.arena.allocator())).len);
    _ = try r.walk("app/old/node_modules/lib");

    // Somebody else filled the disk: edits that are nowhere else stay, whatever that gives back.
    try r.mkdir("app/bin2");
    try r.write("app/bin2/a", big);
    try r.remove("app/bin2");
    try r.ws.settleTrash(p);
    r.ws.budget = 1 << 40;
    r.ws.o.keep_free = 1 << 60;
    try r.ws.keepBudget(&all);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);
    r.ws.o.keep_free = 0;

    // Far over it, but the branch is in use.
    r.ws.budget = 1;
    try r.ws.keepBudget(&all);
    _ = try r.walk("app/old/node_modules/lib");

    r.ws.o.idle_ms = 0;
    r.ws.o.quiet_ms = 0;
    try r.ws.keepBudget(&all);
    try std.testing.expectError(error.NotFound, r.walk("app/old/node_modules"));
    try r.expectFile("app/old/package.json", "{}\n");
    var buf: [10]u8 = undefined;
    try expectEqualStrings("xxxxxxxxxx", try r.read("app/old/a", &buf));
    try expectEqual(@as(usize, 1), (try r.branchStatus("old")).edits);
}

/// True when the answer to Git's query names `path`.
fn names(r: *Rig, folder: []const u8, token: []const u8, path: []const u8) !bool {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(gpa);
    var pb: [200]u8 = undefined;
    try expect(try r.ws.changes(try std.fmt.bufPrint(&pb, "{s}/s/app/{s}", .{ r.path, folder }), token, &out));
    var it = std.mem.splitScalar(u8, out.items, 0);
    _ = it.next();
    // `/` is everything.
    while (it.next()) |x| if (std.mem.eql(u8, x, path) or std.mem.eql(u8, x, "/")) return true;
    return false;
}
fn tokenNow(r: *Rig, folder: []const u8, buf: []u8) ![]const u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(gpa);
    var pb: [200]u8 = undefined;
    try expect(try r.ws.changes(try std.fmt.bufPrint(&pb, "{s}/s/app/{s}", .{ r.path, folder }), "sfs:0:0", &out));
    return std.fmt.bufPrint(buf, "{s}", .{std.mem.sliceTo(out.items, 0)});
}

test "the change query never leaves a changed path out" {
    var r = try Rig.start("query");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/fix");
    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    const t0 = try tokenNow(&r, "fix", &b1);
    try r.write("app/fix/a", "1\n");
    try expect(try names(&r, "fix", t0, "a"));
    const t1 = try tokenNow(&r, "fix", &b2);
    try expect(!try names(&r, "fix", t1, "a"));

    // A second name of a file changes with it.
    const top = try r.walk("app/fix");
    try r.go(Fs.link, .{ r.ws.fs, try r.walk("app/fix/a"), top, "second" });
    const t2 = try tokenNow(&r, "fix", &b2);
    try r.write("app/fix/a", "2\n");
    try expect(try names(&r, "fix", t2, "second"));

    // A folder that moves takes its files with it, also for a Git that reads names literally.
    const t3 = try tokenNow(&r, "fix", &b2);
    try r.go(Fs.rename, .{ r.ws.fs, top, "src", top, "lib" });
    for ([_][]const u8{ "src/", "lib/" }) |x| try expect(try names(&r, "fix", t3, x));

    // Closed and opened again in one run: old tokens know nothing of the new folder.
    const t4 = try tokenNow(&r, "fix", &b2);
    try r.write("app/fix/late", "x");
    try r.remove("app/fix");
    var f = ws_mod.Fault{};
    try r.ws.restore(p, "fix", &f);
    try expect(try names(&r, "fix", t4, "late"));
    try expect(try names(&r, "fix", t0, "a"));

    // A new daemon cannot know which names Git saw that are gone without a trace.
    const t5 = try tokenNow(&r, "fix", &b2);
    try r.restart();
    try expect(try names(&r, "fix", t5, "/"));
    try expect(!try names(&r, "fix", "sfs:0:0", "/"));
}

test "a folder with a tool's name is work like any other when the project keeps it" {
    var r = try Rig.start("target");
    defer r.stop();
    try r.sh("cd work; mkdir -p src/target; echo x86 > src/target/x86; git add -A; git commit -qm target; git push -q");
    const p = try r.add();
    try r.mkdir("app/fix");
    var b1: [64]u8 = undefined;
    _ = try r.go(Fs.list, .{ r.ws.fs, try r.walk("app/fix/src/target") });
    var t = try tokenNow(&r, "fix", &b1);
    try r.write("app/fix/src/target/arm", "new\n");
    try expect(try names(&r, "fix", t, "src/target/arm"));
    // One nobody tracks and no build file explains.
    try r.mkdir("app/fix/target");
    try r.write("app/fix/target/plan", "mine\n");
    // A real one is noted by folder: the whole, and each folder in it that changed.
    try r.mkdir("app/fix/node_modules");
    try r.mkdir("app/fix/node_modules/dep");
    t = try tokenNow(&r, "fix", &b1);
    try r.write("app/fix/node_modules/dep/x", "x");
    try expect(try names(&r, "fix", t, "node_modules/"));
    try expect(try names(&r, "fix", t, "node_modules/dep/.sfs-n"));
    try expect(!try names(&r, "fix", t, "node_modules/dep/x"));

    try expectEqual(@as(usize, 2), (try r.branchStatus("fix")).edits);
    try r.remove("app/fix");
    try r.ws.settleTrash(p);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);
    var f = ws_mod.Fault{};
    try r.ws.restore(p, "fix", &f);
    try r.expectFile("app/fix/src/target/arm", "new\n");
    try r.expectFile("app/fix/src/target/x86", "x86\n");
    try r.expectFile("app/fix/target/plan", "mine\n");
}

test "what deletions put aside goes once they are known to be meant, and an rm -rf is still undone" {
    var r = try Rig.start("prune");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/fix");
    const f = p.open.items[0];
    const kept = struct {
        fn n(b: *fs_mod.Branch) !usize {
            var it = try sys.DirIter.init(b.removed, ".");
            defer it.deinit();
            var k: usize = 0;
            while (it.next()) |_| k += 1;
            return k;
        }
    }.n;
    for (0..3) |_| {
        try r.write("app/fix/out", "built\n");
        try r.remove("app/fix/out");
    }
    try expectEqual(@as(usize, 3), try kept(f.slot.?));
    // The last deletion may be the start of an rm -rf.
    try r.ws.pruneUndo(f);
    try expectEqual(@as(usize, 1), try kept(f.slot.?));
    try r.ws.pruneUndo(f);
    try expectEqual(@as(usize, 1), try kept(f.slot.?));
    try r.write("app/fix/note", "mine\n");
    try r.ws.pruneUndo(f);
    try expectEqual(@as(usize, 0), try kept(f.slot.?));
    try expectEqual(@as(i64, 0), (try sys.fstat(f.slot.?.log)).size);

    try r.remove("app/fix/a");
    try r.ws.pruneUndo(f);
    try r.write("app/fix/more", "too\n");
    try r.restart();
    const q = r.ws.find("app").?;
    try r.remove("app/fix/note");
    try r.ws.pruneUndo(q.open.items[0]);
    try r.remove("app/fix");
    try r.ws.settleTrash(q);
    var fault = ws_mod.Fault{};
    try r.ws.restore(q, "fix", &fault);
    try r.expectFile("app/fix/note", "mine\n");
    try r.expectFile("app/fix/more", "too\n");
    try std.testing.expectError(error.NotFound, r.walk("app/fix/a"));
}

test "moving main can fail or stop at any step and is finished later" {
    defer sys.steps_left = null;
    defer sys.failures = std.math.maxInt(u32);
    var r = try Rig.start("mend");
    defer r.stop();
    _ = try r.add();
    var stopped: usize = 0;
    var mended: usize = 0;
    var i: u32 = 0;
    while (i < 50) : (i += 1) {
        const p = r.ws.find("app").?;
        try r.expectFile("app/main/package.json", "{}\n");
        try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/main")).branch.? });
        const text = try std.fmt.allocPrint(gpa, "cd work; echo {d} > a; git commit -qam {d}; git push -q", .{ i, i });
        defer gpa.free(text);
        try r.sh(text);
        r.ws.refresh(p);
        // Even: one change to the disk fails. Odd: every one from there on, as in a crash.
        const crash = i % 2 == 1;
        sys.failures = if (crash) std.math.maxInt(u32) else 1;
        sys.steps_left = i / 2;
        const failed = if (r.ws.advanceMain(p)) |_| false else |_| true;
        sys.steps_left = null;
        if (failed) stopped += 1;
        if (crash) try r.restart() else {
            const f = for (p.open.items) |f| {
                if (std.mem.eql(u8, f.name, "main")) break f;
            } else unreachable;
            if (f.broken) mended += 1;
            // A git command may come before the next try, and asks for an index.
            if (i % 4 == 0) try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/main")).branch.? });
        }
        const q = r.ws.find("app").?;
        try r.expectFile("app/main/package.json", "{}\n");
        try r.ws.advanceMain(q);
        try r.ws.advanceMain(q);
        errdefer std.debug.print("round {d}, failed {}\n", .{ i, failed });
        const want = try std.fmt.allocPrint(gpa, "{d}\n", .{i});
        defer gpa.free(want);
        try r.expectFile("app/main/a", want);
        try r.go(Workspace.testGitWanted, .{ r.ws, r.ws.fs, (try r.walk("app/main")).branch.? });
        const out = try r.out("cd home/projects/app/git/worktrees/main-*; git -C . diff-index --cached --name-only HEAD; ls index.lock 2>/dev/null || true; git log -1 --format=%s");
        defer gpa.free(out);
        try expectEqualStrings(want, out);
        try expectEqual(@as(usize, 0), (try r.branchStatus("main")).edits);
    }
    if (stopped < 10 or mended < 3) std.debug.print("stopped {d} mended {d}\n", .{ stopped, mended });
    try expect(stopped >= 10 and mended >= 3);
}

test "a folder whose copies were dropped is weighed again before the trash goes" {
    var r = try Rig.start("fbstale");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/fix");
    const big = try gpa.alloc(u8, 600_000);
    defer gpa.free(big);
    for (big, 0..) |*x, i| x.* = 'a' + @as(u8, @truncate((i *% 2654435761 >> 7) % 26));
    try r.write("app/fix/a", big);
    try r.commit("fix", "a", big);
    const f = p.open.items[0];

    // An uncommitted edit in a folder that was removed: it is nowhere but in the trash.
    try r.mkdir("app/bin");
    try r.write("app/bin/only-here", "work nobody committed\n");
    try r.remove("app/bin");
    try r.ws.settleTrash(p);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);

    const all = [_]*ws_mod.Proj{p};
    r.ws.budget = 1 << 30;
    try r.ws.keepBudget(&all); // the minute's weighing, a moment after the commit
    const with_copy = r.ws.used_bytes;
    try r.ws.dropCopies(f); // 30 s after the commit the copy goes; 600 kB are free again
    try expect(!sys.exists(f.slot.?.upper, "a"));
    var tb: [64]u8 = undefined;
    _ = try tokenNow(&r, "fix", &tb); // `git status` in the folder
    r.ws.budget = with_copy - 100_000; // far more than what is really used now
    try r.ws.keepBudget(&all);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);
}

test "over budget, copies a commit has go before the trash" {
    var r = try Rig.start("fbcopies");
    defer r.stop();
    const p = try r.add();
    try r.mkdir("app/fix");
    const big = try gpa.alloc(u8, 600_000);
    defer gpa.free(big);
    for (big, 0..) |*x, i| x.* = @truncate(i *% 2654435761 >> 7);
    // No NUL or quote in what the commit helper passes through a shell.
    for (big) |*x| x.* = 'a' + (x.* % 26);
    try r.write("app/fix/a", big);
    try r.commit("fix", "a", big);
    const f = p.open.items[0];
    try r.ws.dropCopies(f); // what the daemon does 30 s after the commit
    try expect(!sys.exists(f.slot.?.upper, "a"));
    // `git checkout -- a`, `git stash`, an editor that saves without a change: the same bytes again.
    try r.write("app/fix/a", big);
    try expect(sys.exists(f.slot.?.upper, "a"));
    try expectEqual(@as(usize, 0), (try r.branchStatus("fix")).edits);

    // An uncommitted edit in a folder that was removed: it is nowhere but in the trash.
    try r.mkdir("app/bin");
    try r.write("app/bin/only-here", "work nobody committed\n");
    try r.remove("app/bin");
    try r.ws.settleTrash(p);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);

    const all = [_]*ws_mod.Proj{p};
    r.ws.budget = 1 << 30;
    try r.ws.keepBudget(&all);
    r.ws.o.quiet_ms = 0; // the folder has been quiet long enough
    r.ws.budget = r.ws.used_bytes - 100_000; // the copy alone is 600 kB
    try r.ws.keepBudget(&all);
    try expectEqual(@as(usize, 1), (try r.ws.trash(p, r.arena.allocator())).len);
}

test "a name removed in another spelling than it was made in is gone from the listing" {
    var r = try Rig.start("fbnfd");
    defer r.stop();
    _ = try r.add();
    try r.mkdir("app/x");
    try r.mkdir("app/x/d");
    // Git and most editors write the name precomposed; Finder and every Cocoa program ask for it decomposed.
    try r.write("app/x/d/caf\u{e9}.txt", "a");
    const d = try r.walk("app/x/d");
    _ = try r.go(Fs.attr, .{ r.ws.fs, try r.walk("app/x/d/caf\u{e9}.txt") }); // its attributes are known now
    try r.go(Fs.unlink, .{ r.ws.fs, d, "cafe\u{301}.txt" });
    try std.testing.expectError(error.NotFound, r.walk("app/x/d/caf\u{e9}.txt"));
    const items = try r.go(Fs.list, .{ r.ws.fs, d });
    const gone = r.go(Fs.rmdir, .{ r.ws.fs, try r.walk("app/x"), "d" });
    try expectEqual(@as(usize, 0), items.len);
    try gone;
}
