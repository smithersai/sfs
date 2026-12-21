// Three agents, three branches, the same work at the same time: install, edit, build, search, test.
//
//   node bench/three-agents.mjs --system worktree --repo <repo> --work <dir> --manager npm --caches <dir>
//   node bench/three-agents.mjs --system fs --dirs <a,b,c> --state <daemon state> --manager npm --caches <dir>
//
// `worktree` makes three `git worktree` folders on the native volume and removes them afterwards.
// `fs` uses three branch folders that are already mounted. Package caches are warm for both, and no
// installed dependencies are placed in a branch beforehand.
// Prints one JSON object: seconds per step and agent, wall time of the whole run, disk by physical
// extent (bench/disk-extents.c, SFS_DISK_EXTENTS), and the machine's load before and after.
import { execFileSync, spawn } from "node:child_process"
import { appendFileSync, mkdirSync } from "node:fs"
import { loadavg } from "node:os"
import { join } from "node:path"

const arg = (n, d) => { const i = process.argv.indexOf(`--${n}`); return i < 0 ? d : process.argv[i + 1] }
const system = arg("system"), manager = arg("manager"), caches = arg("caches"), work = arg("work")
const js = {
  build: "node_modules/.bin/vp pack", search: "grep -rn createMiddleware . > /dev/null",
  test: "node_modules/.bin/tsc -p tsconfig.spec.json && bun test --jsx-import-source ../../src/jsx runtime-tests/bun",
  edit: "src/hono.ts", generated: ["node_modules", "dist"],
}
const steps = {
  npm: { install: "npm ci --no-audit --no-fund --prefer-offline", ...js },
  pnpm: { install: `pnpm install --frozen-lockfile --prefer-offline --store-dir ${caches}/pnpmstore`, ...js },
  bun: { install: "bun install --frozen-lockfile", ...js },
  cargo: { install: "cargo fetch --locked", build: "cargo build --locked", search: "grep -rn RegexMatcher . > /dev/null", test: "cargo test --locked -q", edit: "crates/core/main.rs", generated: ["target"] },
}[manager]
const env = { ...process.env, CI: "1", BUN_INSTALL_CACHE_DIR: `${caches}/buncache`, npm_config_cache: `${caches}/npmcache`, CARGO_HOME: `${caches}/cargohome` }
delete env.SFS_TOKEN

const sh = (cmd, cwd) => new Promise((done, fail) => {
  const t = performance.now(), p = spawn("/bin/sh", ["-c", cmd], { cwd, env, stdio: ["ignore", "pipe", "pipe"] })
  let tail = ""
  const keep = (d) => { tail = (tail + d).slice(-1500) }
  p.stdout.on("data", keep); p.stderr.on("data", keep)
  p.on("close", (code) => code === 0 ? done((performance.now() - t) / 1000) : fail(new Error(`${cmd} in ${cwd}: exit ${code}\n${tail}`)))
})
const extents = (dirs) => JSON.parse(execFileSync(process.env.SFS_DISK_EXTENTS, [...dirs, "--minus", caches, ...(arg("repo") ? [arg("repo")] : [])], { maxBuffer: 1 << 20 }))
const settle = (ms) => new Promise((r) => setTimeout(r, ms))

let dirs = arg("dirs")?.split(",")
if (system === "worktree") {
  mkdirSync(work, { recursive: true })
  dirs = [1, 2, 3].map((i) => join(work, `agent-${i}`))
  for (const d of dirs) execFileSync("git", ["-C", arg("repo"), "worktree", "add", "-q", "--detach", d])
}
const out = { system, manager, started: new Date().toISOString(), loadBefore: loadavg(), agents: [] }
try {
  const t = performance.now()
  out.agents = await Promise.all(dirs.map(async (d, i) => {
    const a = { install: await sh(steps.install, d) }
    appendFileSync(join(d, steps.edit), `\n// agent ${i}\n`)
    for (const s of ["build", "search", "test"]) a[s] = await sh(steps[s], d)
    return a
  }))
  out.wallSeconds = (performance.now() - t) / 1000
  out.loadAfter = loadavg()
  // Files are shared once they have been left alone; give both systems the same pause.
  await settle(Number(arg("settle", "60")) * 1000)
  execFileSync("/bin/sync")
  out.disk = extents(system === "fs" ? [arg("state")] : dirs)
  console.log(JSON.stringify(out))
} finally {
  if (system === "worktree") for (const d of dirs) execFileSync("git", ["-C", arg("repo"), "worktree", "remove", "--force", d])
}
