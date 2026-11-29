#!/usr/bin/env bun
/**
 * Live Linux Kernel `/dev/fuse` End-to-End Test (runs inside `unshare -Urm` on Linux / CF Containers).
 *
 * Spawns `@smithers/hub` in a separate child process (avoiding single-process FUSE callback deadlock)
 * and runs real OS syscalls, `bun install --offline` from `/s/.stores/bun`, real `jj` & `git`,
 * disk-spilled CoW writes, directory rename over lower trees, container sleep/wake recovery,
 * Hub commits, and non-maintainer `EACCES` directly through a LIVE Linux kernel `/dev/fuse` mount!
 */
import * as cp from "node:child_process"
import * as fs from "node:fs"
import * as os from "node:os"
import * as path from "node:path"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import {
  Hub,
  HubLive,
  MetadataStoreSqlite,
  ObjectStoreDisk,
  ingestPackageStoreDirectory,
  signAuthToken,
  startNodeHubServer
} from "./hub/dist/esm/index.js"

const secret = "linux-live-fuse-e2e-secret-2026"

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`)
}

// ---------------------------------------------------------------------------
// Child Mode: Dedicated Layer 1 `@smithers/hub` HTTP server process
// ---------------------------------------------------------------------------
if (process.argv[2] === "--hub-child") {
  const tmp = process.argv[3]
  const seedDir = path.join(tmp, "bun-seed")
  const depDir = path.join(seedDir, "dep-hello")
  const appSeedDir = path.join(seedDir, "app")
  const realStoreDir = path.join(tmp, "real-bun-store")
  fs.mkdirSync(depDir, { recursive: true })
  fs.mkdirSync(appSeedDir, { recursive: true })
  fs.mkdirSync(realStoreDir, { recursive: true })
  fs.writeFileSync(
    path.join(depDir, "package.json"),
    JSON.stringify({ name: "dep-hello", version: "1.0.0", main: "index.js" })
  )
  fs.writeFileSync(path.join(depDir, "index.js"), "module.exports = { msg: 'from-fuse-bun-store' }\n")
  cp.execFileSync("bun", ["pm", "pack", "--quiet"], { cwd: depDir, stdio: "pipe" })
  const tgzFile = fs.readdirSync(depDir).find((f) => f.endsWith(".tgz"))
  assert(tgzFile, "bun pm pack did not create a tarball")
  const tgzPath = path.join(depDir, tgzFile)
  fs.writeFileSync(
    path.join(appSeedDir, "package.json"),
    JSON.stringify({ name: "demo-app", version: "1.0.0", dependencies: { "dep-hello": `file:${tgzPath}` } })
  )
  cp.execFileSync("bun", ["install", "--cache-dir", realStoreDir], { cwd: appSeedDir, stdio: "pipe" })
  const pkgJsonBytes = fs.readFileSync(path.join(appSeedDir, "package.json"))
  const lockBytes = fs.readFileSync(path.join(appSeedDir, "bun.lock"))

  const hubLayer = HubLive.pipe(
    Layer.provide(
      Layer.mergeAll(
        ObjectStoreDisk(path.join(tmp, "hub/objects")),
        MetadataStoreSqlite(path.join(tmp, "hub/meta.db"))
      )
    )
  )

  const hubServer = await Effect.runPromise(
    Effect.provide(
      Effect.gen(function* () {
        const hub = yield* Hub
        yield* hub.createRepo({ actor: "will", org: "smithersai", name: "demo", visibility: "public" })
        yield* hub.createRepo({ actor: "will", org: "smithersai", name: "zmux", visibility: "public" })
        const b1 = new TextEncoder().encode("export const v = 1\n")
        const b2 = new TextEncoder().encode("export const untouched = true\n")
        const b3 = new TextEncoder().encode("# zmux live kernel fuse test\n")
        const s1 = yield* hub.putBlob("will", b1)
        const s2 = yield* hub.putBlob("will", b2)
        const s3 = yield* hub.putBlob("will", b3)
        const sPkg = yield* hub.putBlob("will", pkgJsonBytes)
        const sLock = yield* hub.putBlob("will", lockBytes)
        yield* hub.commit({
          actor: "will",
          repoId: "smithersai/demo",
          targetRef: "main",
          message: "init demo",
          delta: [
            { path: "src/app.ts", op: "put", mode: 0o100644, size: b1.byteLength, sha256: s1 },
            { path: "src/untouched.ts", op: "put", mode: 0o100644, size: b2.byteLength, sha256: s2 },
            { path: "package.json", op: "put", mode: 0o100644, size: pkgJsonBytes.byteLength, sha256: sPkg },
            { path: "bun.lock", op: "put", mode: 0o100644, size: lockBytes.byteLength, sha256: sLock }
          ]
        })
        yield* hub.commit({
          actor: "will",
          repoId: "smithersai/zmux",
          targetRef: "main",
          message: "init zmux",
          delta: [{ path: "README.md", op: "put", mode: 0o100644, size: b3.byteLength, sha256: s3 }]
        })
        yield* ingestPackageStoreDirectory({
          manager: "bun",
          key: "linux_fuse_v1",
          os: "linux",
          arch: "x64",
          lockfileHash: "fuse_lock",
          storeDir: realStoreDir
        })
        yield* hub.createSandbox({
          actor: "will",
          sandboxId: "sbx_linux_will",
          mounts: [{ repoId: "smithersai/demo", ref: "main" }]
        })
        yield* hub.createSandbox({
          actor: "guest",
          sandboxId: "sbx_linux_guest",
          mounts: [{ repoId: "smithersai/demo", ref: "main" }]
        })
        return yield* startNodeHubServer(0, "127.0.0.1", { authSecret: secret })
      }),
      hubLayer
    )
  )

  process.stdout.write(`${JSON.stringify({ url: hubServer.url, port: hubServer.port })}\n`)
  process.on("SIGTERM", async () => {
    await hubServer.close()
    process.exit(0)
  })
  // Keep child process alive serving Hub HTTP requests until SIGTERM
  await new Promise(() => {})
}

// ---------------------------------------------------------------------------
// Main Driver: Spawns Hub child + `sfsd --mode fuse` + live kernel POSIX tests
// ---------------------------------------------------------------------------
const SFSD = path.resolve(import.meta.dirname, "sfsd")
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sfs-live-fuse-"))

function spawnHubChild(tmpDir) {
  return new Promise((resolve, reject) => {
    const proc = cp.spawn(process.execPath, [import.meta.filename, "--hub-child", tmpDir])
    let out = ""
    let err = ""
    let done = false
    proc.stdout.on("data", (d) => {
      out += d.toString("utf8")
      const nl = out.indexOf("\n")
      if (!done && nl !== -1) {
        done = true
        const ready = JSON.parse(out.slice(0, nl))
        resolve({
          ...ready,
          stop: () =>
            new Promise((res) => {
              if (proc.exitCode !== null) return res()
              proc.once("exit", () => res())
              proc.kill("SIGTERM")
              setTimeout(() => {
                if (proc.exitCode === null) proc.kill("SIGKILL")
                res()
              }, 2000)
            })
        })
      }
    })
    proc.stderr.on("data", (d) => {
      err += d.toString("utf8")
    })
    proc.once("exit", (code) => {
      if (!done) {
        done = true
        reject(new Error(`hub child exited (${code}): ${err}`))
      }
    })
  })
}

function spawnFuseSfsd(opts) {
  return new Promise((resolve, reject) => {
    const proc = cp.spawn(SFSD, [
      "daemon",
      "--mode",
      "fuse",
      "--mount",
      opts.mount,
      "--hub",
      opts.hubUrl,
      "--actor",
      opts.actor,
      "--token",
      opts.token,
      "--sandbox",
      opts.sandboxId,
      "--cache",
      opts.cacheDir,
      "--overlay-dir",
      opts.overlayDir,
      "--ctl-port",
      "0"
    ])
    let out = ""
    let err = ""
    let done = false
    proc.stdout.on("data", (d) => {
      out += d.toString("utf8")
      const nl = out.indexOf("\n")
      if (!done && nl !== -1) {
        done = true
        const ready = JSON.parse(out.slice(0, nl))
        resolve({
          ...ready,
          ctlUrl: `http://127.0.0.1:${ready.ctlPort}`,
          stop: () =>
            new Promise((res) => {
              if (proc.exitCode !== null) return res()
              proc.once("exit", () => res())
              proc.kill("SIGTERM")
              setTimeout(() => {
                if (proc.exitCode === null) proc.kill("SIGKILL")
                res()
              }, 2500)
            })
        })
      }
    })
    proc.stderr.on("data", (d) => {
      err += d.toString("utf8")
    })
    proc.once("exit", (code) => {
      if (!done) {
        done = true
        reject(new Error(`sfsd fuse exited (${code}): ${err}`))
      }
    })
  })
}

let hubChild
try {
  hubChild = await spawnHubChild(tmp)

  const now = Date.now()
  const willTok = signAuthToken(secret, { actor: "will", iatMs: now, expMs: now + 300_000 })
  const guestTok = signAuthToken(secret, { actor: "guest", iatMs: now, expMs: now + 300_000 })

  const mnt1 = path.join(tmp, "mnt-will")
  const d1 = await spawnFuseSfsd({
    mount: mnt1,
    hubUrl: hubChild.url,
    actor: "will",
    token: willTok,
    sandboxId: "sbx_linux_will",
    cacheDir: path.join(tmp, "cache1"),
    overlayDir: path.join(tmp, "ov1")
  })

  try {
    // 1. Live kernel POSIX reads across TWO repos without cloning!
    const rootList = fs.readdirSync(mnt1)
    assert(rootList.includes(".stores") && rootList.includes("smithersai"), `unexpected root: ${rootList}`)

    const appPath = path.join(mnt1, "smithersai/demo/src/app.ts")
    assert(fs.readFileSync(appPath, "utf8") === "export const v = 1\n", "lazy read app.ts mismatch")

    // Cross-repo automount via real Linux kernel lookup!
    const zmuxReadme = fs.readFileSync(path.join(mnt1, "smithersai/zmux/README.md"), "utf8")
    assert(zmuxReadme === "# zmux live kernel fuse test\n", "cross-repo automount failed")

    // 2. Real CoW write + 6 KB disk-spilled file + symlink + directory rename over lower tree!
    fs.writeFileSync(appPath, "export const v = 2\n")
    assert(fs.readFileSync(appPath, "utf8") === "export const v = 2\n", "CoW write readback failed")

    const spilledPayload = "Z".repeat(6000)
    fs.writeFileSync(path.join(mnt1, "smithersai/demo/src/spilled.txt"), spilledPayload)
    assert(
      fs.readFileSync(path.join(mnt1, "smithersai/demo/src/spilled.txt"), "utf8").length === 6000,
      "spilled file readback mismatch"
    )
    const spilledDiskFiles = fs.readdirSync(path.join(tmp, "ov1")).filter((f) => f.endsWith(".dat"))
    assert(spilledDiskFiles.length >= 1, `expected >=1 spilled .dat file in ov1, got: ${spilledDiskFiles}`)

    fs.symlinkSync("lib/app.ts", path.join(mnt1, "smithersai/demo/entry-link"))
    assert(fs.readlinkSync(path.join(mnt1, "smithersai/demo/entry-link")) === "lib/app.ts", "symlink failed")

    // Directory rename over lower tree (`mv src lib`!)
    fs.renameSync(path.join(mnt1, "smithersai/demo/src"), path.join(mnt1, "smithersai/demo/lib"))
    assert(!fs.existsSync(path.join(mnt1, "smithersai/demo/src")), "old dir still exists after rename")
    assert(
      fs.readFileSync(path.join(mnt1, "smithersai/demo/lib/app.ts"), "utf8") === "export const v = 2\n",
      "renamed file mismatch"
    )

    // 3. Live `bun install --offline` directly inside FUSE mount using `/s/.stores/bun`!
    const demoDir = path.join(mnt1, "smithersai/demo")
    const fuseBunStore = path.join(mnt1, ".stores/bun")
    assert(fs.readdirSync(fuseBunStore).length > 0, "FUSE .stores/bun is empty")
    cp.execFileSync("bun", ["install", "--offline", "--backend=copyfile", "--cache-dir", fuseBunStore], {
      cwd: demoDir,
      stdio: "pipe"
    })
    const depMsg = cp
      .execFileSync("bun", ["-e", "console.log(require('dep-hello').msg)"], {
        cwd: demoDir,
        encoding: "utf8"
      })
      .trim()
    assert(depMsg === "from-fuse-bun-store", `offline bun dep mismatch: ${depMsg}`)

    // 4. Real `jj` + `git` running DIRECTLY INSIDE the live Linux kernel FUSE mount!
    cp.execFileSync("jj", ["--no-pager", "git", "init", "--colocate"], { cwd: demoDir, stdio: "pipe" })
    const jjStatus = cp.execFileSync("jj", ["--no-pager", "status"], { cwd: demoDir, encoding: "utf8" })
    const gitStatus = cp.execFileSync("git", ["status", "--short"], { cwd: demoDir, encoding: "utf8" })
    assert(jjStatus.includes("lib/app.ts"), `jj status inside FUSE missing lib/app.ts: ${jjStatus}`)
    assert(gitStatus.includes("lib/app.ts"), `git status inside FUSE missing lib/app.ts: ${gitStatus}`)

    // 5. Verify `sfs status` omits `.git`, `.jj`, `node_modules`!
    const statusJson = JSON.parse(
      cp.execFileSync(SFSD, ["status", "--ctl", d1.ctlUrl, "smithersai/demo"], { encoding: "utf8" })
    )
    const dirtyPaths = statusJson.dirty.map((x) => x.path)
    assert(dirtyPaths.includes("lib/app.ts"), `missing lib/app.ts in dirty: ${dirtyPaths}`)
    assert(dirtyPaths.includes("lib/spilled.txt"), `missing lib/spilled.txt in dirty: ${dirtyPaths}`)
    assert(
      !dirtyPaths.some((p) => p.includes("node_modules") || p.includes(".git") || p.includes(".jj")),
      `scratch leaked into dirty: ${dirtyPaths}`
    )
  } finally {
    // SIGTERM triggers pre-sleep durable flush of dirty overlay to Layer 1 Hub!
    await d1.stop()
  }

  // 6. Simulate Cloudflare Container SLEEP / EVICTION: fresh cache + fresh overlay dir + new mountpoint!
  const mnt2 = path.join(tmp, "mnt-will-wake")
  const d2 = await spawnFuseSfsd({
    mount: mnt2,
    hubUrl: hubChild.url,
    actor: "will",
    token: willTok,
    sandboxId: "sbx_linux_will",
    cacheDir: path.join(tmp, "cache2-fresh"),
    overlayDir: path.join(tmp, "ov2-fresh")
  })
  try {
    assert(d2.hydratedOverlayEntries >= 2, `expected hydrated overlay after wake, got ${d2.hydratedOverlayEntries}`)
    assert(
      fs.readFileSync(path.join(mnt2, "smithersai/demo/lib/app.ts"), "utf8") === "export const v = 2\n",
      "app.ts lost across container sleep"
    )
    assert(
      fs.readFileSync(path.join(mnt2, "smithersai/demo/lib/spilled.txt"), "utf8").length === 6000,
      "spilled.txt lost across container sleep"
    )
    assert(
      fs.readlinkSync(path.join(mnt2, "smithersai/demo/entry-link")) === "lib/app.ts",
      "symlink lost across container sleep"
    )

    // Commit straight from woken FUSE daemon to Hub!
    const commitJson = JSON.parse(
      cp.execFileSync(SFSD, ["commit", "--ctl", d2.ctlUrl, "smithersai/demo", "-m", "live fuse commit"], {
        encoding: "utf8"
      })
    )
    assert(commitJson.commitId.length === 40, "commitId invalid")
  } finally {
    await d2.stop()
  }

  // 7. Verify Non-Maintainer EACCES directly through Linux kernel `/dev/fuse`!
  const mntGuest = path.join(tmp, "mnt-guest")
  const dGuest = await spawnFuseSfsd({
    mount: mntGuest,
    hubUrl: hubChild.url,
    actor: "guest",
    token: guestTok,
    sandboxId: "sbx_linux_guest",
    cacheDir: path.join(tmp, "cache-guest"),
    overlayDir: path.join(tmp, "ov-guest")
  })
  try {
    assert(
      fs.readFileSync(path.join(mntGuest, "smithersai/demo/lib/app.ts"), "utf8") === "export const v = 2\n",
      "guest didn't see committed file"
    )
    let gotEacces = false
    try {
      fs.writeFileSync(path.join(mntGuest, "smithersai/demo/lib/app.ts"), "hacked")
    } catch (e) {
      gotEacces = e.code === "EACCES"
    }
    assert(gotEacces, "guest write to main MUST fail with EACCES through Linux kernel FUSE!")
  } finally {
    await dGuest.stop()
  }

  console.log(
    JSON.stringify({
      liveLinuxKernelFuseE2E: "PASS",
      verified: [
        "mount2_dev_fuse",
        "cross_repo_automount",
        "cow_write",
        "disk_spill_6kb",
        "dir_rename_over_lower",
        "symlink",
        "offline_bun_from_fuse_store",
        "jj_and_git_inside_fuse",
        "scratch_isolation",
        "container_sleep_wake_recovery",
        "commit_to_hub",
        "non_maintainer_eacces"
      ]
    })
  )
} finally {
  if (hubChild) await hubChild.stop()
  fs.rmSync(tmp, { recursive: true, force: true })
}
