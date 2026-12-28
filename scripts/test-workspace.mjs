#!/usr/bin/env node
// The `sfs` program end to end on macOS: a real mount, real Git, and, with --hub, a real Hub.
//
//   node scripts/test-workspace.mjs zig-out/bin/sfs [--hub <path to hub-server.mjs>] [--only local|cloud] [--keep]
//
// Everything lives in one new folder under /tmp. Whatever touches the mount runs in a child process
// with a deadline, so a mount that stops answering fails the test and never this program.
import assert from "node:assert/strict"
import { execFileSync, spawn, spawnSync } from "node:child_process"
import { createHmac, randomBytes } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs"
import path from "node:path"

const exe = path.resolve(process.argv[2] ?? "zig-out/bin/sfs")
const at = process.argv.indexOf("--hub")
const hubServer = at > 0 ? path.resolve(process.argv[at + 1]) : null
const only = process.argv.includes("--only") ? process.argv[process.argv.indexOf("--only") + 1] : null
const keep = process.argv.includes("--keep")
if (process.platform !== "darwin") {
  console.log("skipped: the workspace mount is macOS only")
  process.exit(0)
}
const root = realpathSync(mkdtempSync("/tmp/sfs-e2e-"))
const clean = { PATH: process.env.PATH, HOME: root, TMPDIR: "/tmp", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t", GIT_CONFIG_NOSYSTEM: "1" }

const machine = (name) => {
  const home = path.join(root, name)
  const mnt = path.join(root, `${name}-s`)
  const env = { ...clean, SFS_HOME: home, SFS_MOUNT: mnt }
  const sfs = (...args) => {
    const extra = typeof args.at(-1) === "object" ? args.pop() : {}
    const r = spawnSync(exe, [...args, "--json"], { env: { ...env, ...extra }, encoding: "utf8", timeout: 60_000, cwd: root })
    assert.equal(r.signal, null, `sfs ${args.join(" ")} did not end`)
    return { code: r.status, ...JSON.parse(r.stdout || '{"ok":false}') }
  }
  return { home, mnt, env, sfs, sh: (script, o = {}) => sh(script, { cwd: mnt, env, ...o }) }
}

function sh(script, { cwd = root, env = clean, fails = false, timeout = 20_000 } = {}) {
  // `cd` in the child: were it done by this process, a dead mount would block this process.
  const r = spawnSync("/bin/sh", ["-ec", `cd '${cwd}'\n${script}`], { env, encoding: "utf8", timeout, killSignal: "SIGKILL", maxBuffer: 1 << 28 })
  if (r.signal) throw new Error(`timed out: ${script}`)
  if (fails ? r.status === 0 : r.status !== 0) throw new Error(`exit ${r.status}: ${script}\n${r.stdout}${r.stderr}`)
  return (r.stdout + (fails ? r.stderr : "")).trim()
}

async function until(what, f, ms = 20_000) {
  const end = Date.now() + ms
  let last
  while (Date.now() < end) {
    try {
      const v = f()
      if (v) return v
    } catch (e) {
      last = e
    }
    await new Promise((r) => setTimeout(r, 100))
  }
  throw new Error(`waited too long: ${what}${last ? `\n${last.stack}` : ""}`)
}

const branch = (m, name, project = "app") => m.sfs().data.projects.find((p) => p.project === project)?.branches.find((b) => b.branch === name)
const issue = (m, code) => m.sfs().data.issues.find((i) => i.code === code)
const tests = []
let group = "local"
const test = (name, f) => (only === null || only === group) && tests.push([name, f])
const one = machine("one")
const two = machine("two")
const all = [one, two]
let hub

const makeRepo = () =>
  sh(`git init -q --bare -b main app.git; git init -q -b main app; cd app; git remote add origin ${root}/app.git
    mkdir -p src/deep docs; echo one > a.txt; echo x > src/x.ts; echo d > src/deep/d.ts; printf '#!/bin/sh\\necho ran\\n' > run.sh; chmod +x run.sh; ln -s a.txt link
    echo '{"name":"app"}' > package.json; echo node_modules > .gitignore
    git add -A; git commit -qm one; git push -q -u origin main; git remote set-head origin main`)

test("add a checkout without changing it", () => {
  makeRepo()
  const before = sh("find app -type f -not -path '*/.git/*' -exec shasum {} + ; git -C app status --porcelain -b; git -C app worktree list; git -C app config --local --list")
  const r = one.sfs("add", `${root}/app`)
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.equal(r.data.folder, `${one.mnt}/app`)
  assert.equal(sh("find app -type f -not -path '*/.git/*' -exec shasum {} + ; git -C app status --porcelain -b; git -C app worktree list; git -C app config --local --list"), before)
  assert.equal(one.sfs("add", `${root}/app`).error.code, "name_taken")
  sh("git clone -q app.git secret; git -C secret remote add far https://ann:hunter2@example.invalid/x.git")
  const s = one.sfs("add", `${root}/secret`, "--name", "secret")
  assert.deepEqual(s.data.stripped, ["far"])
  assert.equal(sh(`grep -rl hunter2 '${one.home}' || true`), "")
  assert.equal(one.sfs("add", "https://ann:hunter2@example.invalid/y.git").error.code, "credential_in_url")
})

test("read, run and list main", () => {
  assert.equal(one.sh("ls; ls app; cat app/main/a.txt app/main/link; app/main/run.sh; ls -a app/main | tr '\\n' ' '"), "app\nsecret\nmain\none\none\nran\n. .. .git .gitignore a.txt docs link package.json run.sh src".replace(" docs", ""))
  assert.equal(one.sh("git -C app/main status --porcelain"), "")
  assert.equal(one.sh("git -C app/main log --oneline | wc -l").trim(), "1")
  assert.equal(one.sh("git -C app/main ls-files | wc -l").trim(), "7")
})

test("mkdir makes a branch, git works in it", () => {
  one.sh("mkdir app/fix; cd app/fix; test \"$(git branch --show-current)\" = fix; test -z \"$(git status --porcelain)\"")
  assert.match(one.sh("mkdir app/fix", { fails: true }), /File exists/)
  one.sh("mkdir -p app/fix")
  one.sh("cd app/fix; echo two >> a.txt; echo n > new.txt; rm src/x.ts; mkdir dir; echo k > dir/k; chmod +x package.json")
  assert.equal(one.sh("git -C app/fix status --porcelain"), "M a.txt\n M package.json\n D src/x.ts\n?? dir/\n?? new.txt")
  const b = branch(one, "fix")
  assert.equal(b.edits, 5)
  one.sh("cd app/fix; git add -A; git commit -qm work; test -z \"$(git status --porcelain)\"; test \"$(git show HEAD:a.txt)\" = \"$(cat a.txt)\"")
  assert.equal(one.sh("cat app/main/a.txt"), "one")
  assert.equal(branch(one, "fix").edits, 0)
})

test("git's other commands", () => {
  one.sh("cd app/fix; echo tmp > a.txt; git stash -q; test \"$(cat a.txt)\" = \"$(printf 'one\\ntwo')\"; git stash pop -q; test \"$(cat a.txt)\" = tmp; git restore a.txt; test -z \"$(git status --porcelain)\"")
  one.sh("cd app/fix; echo 3 > c3; git add c3; git commit -qm three; git reset -q --hard HEAD~1; test ! -e c3; git reflog | grep -q three; git cherry-pick ORIG_HEAD >/dev/null; cat c3")
  one.sh("cd app/fix; git rebase -q main; git commit -q --amend -m again; git clean -fdq; git fsck --connectivity-only 2>&1 | grep -v dangling | grep -c error || true")
  assert.equal(one.sh("git -C app/fix status --porcelain"), "")
  one.sh("cd app/fix; git mv c3 c4; git status --porcelain | grep -q '^R'; git commit -qm mv; git checkout -q HEAD~1 -- c3; test -e c3; git reset -q --hard")
  // A name made by git shows up as a folder.
  one.sh("cd app/fix; git branch side")
})
test("git branch makes a folder appear", async () => {
  await until("side is listed", () => one.sh("ls app").includes("side"))
  assert.equal(one.sh("cat app/side/c4"), "3")
  assert.equal(one.sh("git -C app/side status --porcelain"), "")
})

test("status finds every kind of change through the change query", () => {
  one.sh("mkdir app/q; cd app/q; git status >/dev/null")
  const both = (what) => {
    const fast = one.sh("git -C app/q status --porcelain")
    assert.equal(fast, one.sh("git -C app/q -c core.fsmonitor=false -c core.untrackedCache=false status --porcelain"), what)
    return fast
  }
  for (const [s, want] of [["echo z > a.txt", /M a.txt/], ["git checkout a.txt 2>/dev/null; mv src lib", /D src\/x.ts/], ["mv lib src", /^$/], ["touch src/deep/n", /\?\? src\/deep\/n/], ["rm src/deep/n; ln -sf package.json link", /M link/], ["git restore link; chmod -x run.sh", /M run.sh/], ["chmod +x run.sh; rm -rf src", /D src\/x.ts/], ["git restore src; mkdir -p node_modules/p; echo 1 > node_modules/p/i.js", /^$/]]) {
    one.sh(`cd app/q; ${s}`)
    assert.match(both(s), want, s)
  }
  assert.match(one.sh("git -C app/q config core.fsmonitor"), /fsmonitor-query/)
})

test("editors and tools: atomic saves, locks, mmap, sparse and big files, long names", () => {
  one.sh("cd app/q; printf 'x\\n' > .s.swp; mv .s.swp a.txt; test \"$(cat a.txt)\" = x; ln a.txt hard; echo y >> hard; test \"$(tail -1 a.txt)\" = y; rm hard; git restore a.txt")
  one.sh("cd app/q; vim -es -u NONE -c '%s/one/uno/' -c 'wq' a.txt </dev/null; grep -q uno a.txt; git restore a.txt")
  one.sh("cd app/q; head -c 20000000 /dev/urandom > big; shasum big > sum; cp big big2; cmp big big2; dd if=big of=big2 bs=1000 seek=3 skip=3 count=5 conv=notrunc 2>/dev/null; cmp big big2; shasum -c sum >/dev/null; rm big big2 sum")
  one.sh(`cd app/q; python3 -c "
import mmap,os,fcntl
f=open('m','w+b'); f.truncate(100000); m=mmap.mmap(f.fileno(),100000); m[50000:50005]=b'hello'; m.flush(); m.close(); f.seek(50000); assert f.read(5)==b'hello'
fcntl.lockf(f,fcntl.LOCK_EX); fcntl.lockf(f,fcntl.LOCK_UN); fcntl.flock(f,fcntl.LOCK_EX); fcntl.flock(f,fcntl.LOCK_UN)
n='n'*240; open(n,'w').write('1'); assert n in os.listdir('.'); os.unlink(n)
f.close(); os.unlink('m')
os.makedirs('many'); [open(f'many/{i}','w').write(str(i)) for i in range(1500)]
assert sorted(os.listdir('many'),key=int)==[str(i) for i in range(1500)]
f=open('gone','w+'); os.unlink('gone'); f.write('still'); f.seek(0); assert f.read()=='still'; f.close()
"; rm -rf many; git status --porcelain`, { timeout: 60_000 }) // 1,500 files, each flushed to disk: 17 s of work on a busy Mac
  assert.equal(one.sh("ls -A app/q | grep -c nfs || true"), "0")
})

test("rm -rf, trash and restore", async () => {
  one.sh("cd app/q; echo keep > keep.txt; echo more >> a.txt; echo s > staged; git add staged")
  one.sh("rm -rf app/q")
  assert.equal(one.sh("ls app | grep -c '^q$' || true"), "0")
  const kept = await until("the trash names it", () => one.sfs().data.removed.find((r) => r.branch === "q"))
  assert.equal(kept.edits, 3)
  one.sh("mkdir app/q; test \"$(cat app/q/a.txt)\" = one")
  assert.equal(one.sfs("restore", "app/q").ok, true)
  assert.equal(one.sh("cat app/q/keep.txt; tail -1 app/q/a.txt; git -C app/q status --porcelain"), "keep\nmore\n M a.txt\nA  staged\n?? keep.txt")
  assert.equal(one.sfs("restore", "app/none").error.code, "nothing_to_restore")
  one.sh("rm -rf app/side; mkdir app/clean; rm -rf app/clean; mkdir app/clean; rm -rf app/clean")
})

test("main follows origin", async () => {
  one.sh("git -C app/main status >/dev/null; stat -f %m app/main/package.json > /tmp/m1; ls app/main/src >/dev/null", {})
  sh("cd app; echo v2 > a.txt; git rm -q src/x.ts; mkdir new; echo f > new/f; git add -A; git commit -qm two; git push -q")
  one.sh("git -C app/main fetch -q origin")
  await until("main has the new file", () => one.sh("cat app/main/new/f") === "f", 90_000)
  assert.equal(one.sh("cat app/main/a.txt; ls app/main/src; git -C app/main status --porcelain; git -C app/main log -1 --format=%s"), "v2\ndeep\ntwo")
  assert.equal(one.sh("mkdir app/after; cat app/after/a.txt"), "v2")
  assert.equal(one.sh("cat app/fix/a.txt"), "one\ntwo")
  one.sh("cd app/q; git pull -q --no-rebase --no-edit origin main 2>&1 || git status --porcelain")
})

test("main moves under a kernel that remembers the old files", async () => {
  one.sh("cd app/main; for i in 1 2 3; do cat a.txt package.json new/f; ls -lR; git status; done >/dev/null")
  const lock = `${sh(`echo ${one.home}/projects/app/git/worktrees/main-*`)}/index.lock`
  sh("cd app; echo v3-longer > a.txt; echo g > new/g; git rm -q new/f; git add -A; git commit -qm three; git push -q")
  const tip = sh("git -C app rev-parse HEAD")
  const git = `git --git-dir ${one.home}/projects/app/git`
  sh(`${git} fetch -q origin`)
  // Look only at native files until it has moved, so that nothing here wakes the kernel.
  await until("main moved", () => sh(`${git} rev-parse main`) === tip && !existsSync(lock))
  assert.equal(one.sh("stat -f %z app/main/a.txt; cat app/main/a.txt; ls app/main/new; git -C app/main status --porcelain"), "10\nv3-longer\ng")
})

test("switching inside a folder is reported with its way back", async () => {
  one.sh("cd app/after; git switch -qc elsewhere; echo e > e; git add e; git commit -qm e")
  const i = await until("the issue", () => issue(one, "branch_switched"))
  assert.equal(i.branch, "app/after")
  sh(i.fix, { env: one.env })
  await until("it is gone", () => !issue(one, "branch_switched"))
  assert.equal(one.sh("cat app/elsewhere/e"), "e")
})

test("three writers at once", async () => {
  const jobs = [1, 2, 3].map((n) => new Promise((ok, no) => {
    const p = spawn("/bin/sh", ["-ec", `cd '${one.mnt}'; mkdir app/w${n}; cd app/w${n}; for i in $(seq 40); do echo $i > f$i; mkdir -p d/$i; echo $i > d/$i/x; done; git add -A; git commit -qm w; git status --porcelain; rm -rf d; git add -A; git commit -qm x`], { env: one.env, stdio: ["ignore", "pipe", "pipe"] })
    let out = ""
    p.stdout.on("data", (d) => (out += d))
    p.stderr.on("data", (d) => (out += d))
    const t = setTimeout(() => p.kill("SIGKILL"), 60_000)
    p.on("exit", (c) => (clearTimeout(t), c === 0 && out === "" ? ok() : no(new Error(`${c} ${out}`))))
  }))
  await Promise.all(jobs)
  assert.equal(one.sh("for n in 1 2 3; do git -C app/w$n ls-files | grep -c '^f'; done"), "40\n40\n40")
})

test("a killed daemon loses nothing", async () => {
  one.sh("cd app/fix; echo precious > p; sync p 2>/dev/null || true")
  const pid = readFileSync(path.join(one.home, "lock"), "utf8")
  process.kill(Number(pid), "SIGKILL")
  assert.equal(one.sfs().ok, true)
  assert.equal(one.sh("cat app/fix/p; git -C app/fix status --porcelain"), "precious\n?? p")
})

test("status after a restart knows what is gone, in folders with a tool's name too", async () => {
  one.sh(`mkdir app/seen; cd app/seen; mkdir -p d src/target __pycache__/in; echo x > d/x; echo n > n; echo t > src/target/t; echo p > __pycache__/in/p
    git add n src/target __pycache__; git commit -qm tool -- src __pycache__; git status -uall --porcelain >/dev/null`)
  const both = (what) => {
    const args = "status --porcelain -uall"
    assert.equal(one.sh(`git -C app/seen ${args}`), one.sh(`git -C app/seen -c core.fsmonitor=false -c core.untrackedCache=false ${args}`), what)
  }
  both("before")
  one.sh("cd app/seen; echo t2 > src/target/t2; echo p2 > __pycache__/in/p2")
  assert.match(one.sh("git -C app/seen status --porcelain -uall"), /__pycache__\/in\/p2[^]*src\/target\/t2/)
  one.sh("cd app/seen; rm d/x n")
  process.kill(Number(readFileSync(path.join(one.home, "lock"), "utf8")), "SIGKILL")
  // Started from a folder that is then deleted, it still works.
  mkdirSync(path.join(root, "passing"))
  spawnSync(exe, ["--json"], { env: one.env, cwd: path.join(root, "passing"), timeout: 60_000 })
  rmSync(path.join(root, "passing"), { recursive: true })
  both("after")
  assert.equal(one.sh("mkdir app/later; git -C app/later log -1 --format=%s; mkdir -m 775 app/later/wide; stat -f %Lp app/later/wide").split("\n")[1], "775")
})

test("commits made beside any branch are kept", async () => {
  one.sh("mkdir app/loose; cd app/loose; git checkout -q --detach; git commit -q --allow-empty -m adrift; cd ../..; rm -rf app/loose")
  await until("the trash names it", () => one.sfs().data.removed.find((r) => r.branch === "loose"))
  assert.equal(one.sfs("restore", "app/loose").ok, true)
  assert.equal(one.sh("git -C app/loose log -1 --format=%s; git -C app/loose status --porcelain"), "adrift")
})

test("stop and start", async () => {
  const holder = spawn("/bin/sh", ["-c", `cd '${one.mnt}/app/fix' && echo in && exec sleep 30`], { stdio: ["ignore", "pipe", "ignore"] })
  await new Promise((r) => holder.stdout.once("data", r))
  assert.equal(one.sfs("stop").error.code, "in_use")
  holder.kill()
  await until("stopped", () => one.sfs("stop").ok)
  assert.equal(sh(`mount | grep -c '${one.mnt}' || true`), "0")
  assert.equal(sh(`ls ${one.mnt}`), "")
  assert.equal(one.sfs("stop").ok, true)
  assert.equal(one.sfs().ok, true)
  assert.equal(one.sh("cat app/fix/p; tail -1 app/q/keep.txt"), "precious\nkeep")
})

if (hubServer) {
  group = "cloud"
  const secret = randomBytes(24).toString("hex")
  const token = (actor) => {
    const body = Buffer.from(JSON.stringify({ actor, iatMs: Date.now(), expMs: Date.now() + 3_600_000 })).toString("base64url")
    return `sh1.${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`
  }
  const saved = (m, name, project) => {
    const b = branch(m, name, project)
    return b?.unsavedCommits === 0 && b.cloudHead === b.head
  }
  test("sign in, and earlier commits reach the Hub", async () => {
    if (only) makeRepo()
    assert.equal(one.sfs("add", `${root}/app`, ...(only ? [] : ["--name", "cloud"])).ok, true)
    if (!only) one.sfs("add", `${root}/app`)
    one.sh("[ -e app/fix ] || mkdir app/fix; cd app/fix; git status >/dev/null; echo t > 'odd ñame'; head -c 45000000 /dev/urandom > big.bin; git add -A; git commit -qm first; mkdir ../empty")
    hub = await startHub(secret)
    assert.equal(one.sfs("login", "--hub", hub.url, { SFS_TOKEN: "sh1.bad.bad" }).error.code, "sign_in_refused")
    const r = one.sfs("login", "--hub", hub.url, { SFS_TOKEN: token("ada") })
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.data.account, "ada")
    await until("main and fix are saved", () => saved(one, "main") && saved(one, "fix"), 30_000)
    assert.equal(branch(one, "empty").cloudHead, null)
    // The token is in one private file, and in no process list, log or settings.
    const t = token("ada").slice(0, 24)
    assert.equal(sh(`grep -rl 'sh1\\.' '${one.home}' || true`), path.join(one.home, "token"))
    assert.equal(sh(`ls -l '${one.home}/token' | cut -c1-10`), "-rw-------")
    assert.equal(execFileSync("ps", ["-axww", "-o", "args"], { encoding: "utf8", maxBuffer: 1 << 26 }).includes(t), false)
  })
  test("a second machine sees the projects and opens a branch", async () => {
    assert.equal(two.sfs("login", "--hub", hub.url, { SFS_TOKEN: token("ada") }).ok, true)
    await until("the project", () => two.sh("ls app").includes("fix"), 60_000)
    assert.equal(two.sh("cat app/fix/a.txt; git -C app/fix status --porcelain"), one.sh("cat app/fix/a.txt"))
    assert.equal(two.sh("shasum app/fix/big.bin 'app/fix/odd ñame'"), one.sh("shasum app/fix/big.bin 'app/fix/odd ñame'"))
    assert.equal(two.sh("git -C app/fix rev-parse HEAD"), one.sh("git -C app/fix rev-parse HEAD"))
  })
  test("two machines commit to one branch: the second save is refused, then merged", async () => {
    one.sh("cd app/fix; echo 1 > from-one; git add -A; git commit -qm one")
    await until("one is saved", () => branch(one, "fix").unsavedCommits === 0)
    two.sh("cd app/fix; echo 2 > from-two; git add -A; git commit -qm two")
    const i = await until("the issue", () => issue(two, "cloud_moved"), 60_000)
    assert.equal(i.needsPerson, false)
    sh(i.fix.replace(" merge ", " merge --no-edit "), { env: two.env })
    await until("two is saved", () => !issue(two, "cloud_moved") && branch(two, "fix").unsavedCommits === 0)
    await until("one learns of it", () => one.sh("git -C app/fix rev-parse smithers/fix") === two.sh("git -C app/fix rev-parse HEAD"), 60_000)
    one.sh("cd app/fix; git merge -q --ff-only smithers/fix; cat from-two")
  })
  test("offline commits wait and are saved later", async () => {
    await hub.stop()
    one.sh("cd app/fix; echo off > off; git add off; git commit -qm offline")
    await until("status says so", () => one.sfs().data.online === false && branch(one, "fix").unsavedCommits === 1)
    await hub.start()
    await until("it is saved", () => branch(one, "fix").unsavedCommits === 0, 90_000)
  })
  test("a long history arrives in steps, a rewritten branch replaces its own copy", async () => {
    one.sh(`mkdir app/long; cd app/long; git status >/dev/null; b=$(git rev-parse HEAD)
      for i in $(seq 2500); do printf 'commit refs/heads/long\\ncommitter t <t> %s +0000\\ndata 1\\nc%s\\n\\n' $i "$([ $i = 1 ] && printf '\\nfrom %s' $b)"; done > /tmp/$$.fi
      git fast-import --quiet --force < /tmp/$$.fi; rm /tmp/$$.fi`)
    await until("all of it is saved", () => saved(one, "long") && branch(one, "long").head === one.sh("git -C app/long rev-parse HEAD"), 40_000)
    one.sh("cd app/long; git reset -q --soft HEAD~5; git commit -q --allow-empty -m rewritten")
    await until("the rewrite is saved", () => saved(one, "long"))
    assert.deepEqual(one.sfs().data.issues, [])
  })
  test("a file over the Hub's limit: the commit stays, the branch is named, the rest goes on", async () => {
    const { fileBytes } = (await (await fetch(`${hub.url}/v1/fs`)).json()).limits
    one.sh(`mkdir app/large; cd app/large; mkfile -n ${fileBytes + 1} huge; git add huge; git commit -qm huge`)
    const i = await until("the issue", () => issue(one, "file_too_large"), 40_000)
    assert.equal(i.branch, "app/large")
    assert.equal(i.needsPerson, true)
    assert.match(i.message, /^huge is \d+ MB/)
    one.sh("cd app/fix; git commit -q --allow-empty -m after")
    await until("another branch is saved", () => saved(one, "fix"))
    one.sh("cd app/large; git rm -q --cached huge; rm huge; echo s > small; git add small; git commit -q --amend -m small")
    await until("it is saved without the file", () => saved(one, "large") && !issue(one, "file_too_large"))
  })
  test("work built on something the cloud purged is sent again", async () => {
    one.sh("mkdir app/gone; cd app/gone; echo g > g; git add g; git commit -qm gone")
    await until("it is saved", () => saved(one, "gone"))
    const api = async (method, at) => {
      const r = await fetch(`${hub.url}/v1/fs/projects/ada/app/${at}`, { method, headers: { authorization: `Bearer ${token("ada")}` } })
      assert.equal(r.ok, true, `${method} ${at}: ${r.status}`)
      return r.json()
    }
    await api("DELETE", `branches/gone?expectedHead=${one.sh("git -C app/gone rev-parse HEAD")}`)
    for (const e of (await api("GET", "trash")).entries) await api("DELETE", `trash/${e.id}`)
    one.sh("mkdir app/after; cd app/after; git reset -q --hard refs/heads/gone; echo a > a; git add a; git commit -qm after")
    await until("it is saved", () => saved(one, "after"), 40_000)
  })
  test("removing a saved branch here keeps it in the cloud", async () => {
    one.sh("rm -rf app/long")
    assert.equal(one.sh("ls app | grep -c long || true"), "0")
    assert.match(one.sh("mkdir app/long", { fails: true }), /File exists/)
    assert.equal(one.sh("git -C app/long log -1 --format=%s"), "rewritten")
  })
  test("another project of the same name is not mixed in", async () => {
    const three = machine("three")
    all.push(three)
    sh("git init -q -b main other/app; cd other/app; echo o > o; git add o; git commit -qm other")
    assert.equal(three.sfs("add", `${root}/other/app`).ok, true)
    assert.equal(three.sfs("login", "--hub", hub.url, { SFS_TOKEN: token("ada") }).ok, true)
    await until("the issue", () => issue(three, "project_name_taken"), 40_000)
    assert.equal(branch(three, "main").cloudHead, null)
  })
  test("sign out", () => {
    assert.equal(one.sfs("logout").ok, true)
    assert.equal(existsSync(path.join(one.home, "token")), false)
    assert.equal(one.sh("cat app/fix/off"), "off")
    assert.equal(one.sfs().data.account, null)
  })
}

async function startHub(secret) {
  const h = { port: 0 }
  h.start = async () => {
    h.p = spawn(process.execPath, [hubServer, "--dir", path.join(root, "hub"), "--port", String(h.port)], { env: { ...clean, SMITHERS_HUB_AUTH_SECRET: secret }, stdio: ["ignore", "pipe", "inherit"] })
    const line = await new Promise((ok, no) => {
      let s = ""
      h.p.stdout.on("data", (d) => ((s += d), /:(\d+)/.test(s) && ok(s)))
      h.p.once("exit", () => no(new Error(`the Hub ended: ${s}`)))
    })
    h.port = Number(/127\.0\.0\.1:(\d+)/.exec(line)[1])
    h.url = `http://127.0.0.1:${h.port}`
  }
  h.stop = () => new Promise((r) => (h.p.exitCode !== null || h.p.signalCode ? r() : (h.p.once("exit", r), h.p.kill())))
  await h.start()
  return h
}

let failed = 0
for (const [name, f] of tests) {
  const t0 = Date.now()
  try {
    await f()
    console.log(`ok   ${name} (${Date.now() - t0} ms)`)
  } catch (e) {
    failed++
    console.log(`FAIL ${name}\n${e.stack}`)
    if (/timed out|did not end/.test(e.message)) break
  }
}
for (const m of all) {
  if (!existsSync(m.home)) continue
  try {
    if (!m.sfs("stop").ok) throw 0
  } catch {
    sh(`kill -TERM $(cat '${m.home}/lock') || true; sleep 2; mount | grep -q ' ${m.mnt} ' && umount -f '${m.mnt}' || true`)
  }
  const log = readFileSync(path.join(m.home, "log"), "utf8")
  if (log) console.log(`log of ${path.basename(m.home)}:\n${log}`)
}
if (hub) await hub.stop()
if (keep || failed) console.log(`kept: ${root}`)
else rmSync(root, { recursive: true, force: true })
console.log(failed ? `${failed} failed` : "all passed")
process.exit(failed ? 1 : 0)
