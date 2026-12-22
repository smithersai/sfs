// Runs the real `sfs daemon` against a fake Hub and speaks NFS to it over a plain TCP socket.
// Nothing here mounts a file system.
// usage: zig build && node scripts/test-daemon.mjs [zig-out/bin/sfs]
import assert from "node:assert/strict"
import { execFile, execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import http from "node:http"
import https from "node:https"
import net from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { promisify } from "node:util"

const binary = resolve(process.argv[2] ?? "zig-out/bin/sfs")
const dir = mkdtempSync(join(tmpdir(), "sfs-daemon-"))
const cleanups = [() => rmSync(dir, { recursive: true, force: true })]
const cleanUp = () => { for (const cleanup of cleanups.splice(0).reverse()) cleanup() }
const watchdog = setTimeout(() => { console.error("test timed out"); cleanUp(); process.exit(1) }, 90_000)
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => { cleanUp(); process.exit(1) })
const uid = process.getuid()
const tests = []
const test = (name, body) => tests.push([name, body])

// Fake Hub: one repository, acme/demo, whose main holds hello.txt ----------------------------------

const hello = Buffer.from("hello from the hub\n")
const helloSha = createHash("sha256").update(hello).digest()

/** An SFS1 manifest with one file. */
function manifest() {
  const name = Buffer.from("hello.txt")
  const entry = Buffer.alloc(1 + 4 + 8 + 32 + 2 + name.length + 2)
  entry.writeUInt8(1, 0)
  entry.writeUInt32LE(0o100644, 1)
  entry.writeBigUInt64LE(BigInt(hello.length), 5)
  helloSha.copy(entry, 13)
  entry.writeUInt16LE(name.length, 45)
  name.copy(entry, 47)
  const header = Buffer.alloc(16)
  header.write("SFS1")
  header.writeUInt32LE(1, 4)
  header.writeUInt32LE(1, 8)
  return Buffer.concat([header, entry])
}

/** `state.fault(request)` may name a fault: "stall" never answers, "drop" closes the connection. */
async function startHub(tls) {
  // Behind TLS the Hub sits under a path, as it does in production.
  const base = tls ? "/api/hub" : ""
  const state = { requests: [], generation: 1, fault: () => undefined }
  const answer = (request, response) => {
    const chunks = []
    request.on("data", (chunk) => chunks.push(chunk))
    request.on("end", () => {
      const seen = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) }
      state.requests.push(seen)
      const fault = state.fault(seen)
      if (fault === "drop") return request.socket.destroy()
      if (fault === "stall") return
      const json = (status, body) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body))
      if (!request.url.startsWith(base)) return json(400, {})
      const path = request.url.slice(base.length)
      if (request.method === "GET" && path.startsWith("/v1/sandboxes/")) return json(404, {})
      if (request.method === "POST" && path === "/v1/sandboxes") return json(201, { generation: state.generation, callerActor: "will" })
      if (request.method === "PUT" && path.endsWith("/overlay")) return json(200, { generation: ++state.generation, callerActor: "will" })
      if (path === "/v1/repos/acme/demo/refs/main") return json(200, { commitId: "c0ffee", writable: true })
      if (path === "/v1/repos/acme/demo/commits/c0ffee/tree.sfs1") return response.end(manifest())
      if (path === `/v1/blobs/${helloSha.toString("hex")}`) return response.end(hello)
      if (request.method === "PUT" && path.startsWith("/v1/blobs/")) return json(201, {})
      json(404, {})
    })
  }
  const server = tls ? https.createServer(tls, answer) : http.createServer(answer)
  const sockets = new Set()
  server.on("connection", (socket) => {
    sockets.add(socket)
    socket.on("error", () => {})
    socket.on("close", () => sockets.delete(socket))
  })
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready))
  state.close = () => { for (const socket of sockets) socket.destroy(); server.close() }
  cleanups.push(state.close)
  state.url = `${tls ? "https://localhost" : "http://127.0.0.1"}:${server.address().port}${base}`
  return state
}

// Daemon ------------------------------------------------------------------------------------------

let runs = 0

/** Starts a daemon and resolves with its ready line, or with its exit when it never got ready. */
function startDaemon(args, { env = {} } = {}) {
  const home = join(dir, `run-${runs++}`)
  const child = spawn(binary, ["daemon", "--sandbox", "sbx", "--cache", join(home, "cache"), "--overlay-dir", join(home, "overlay"), ...args], {
    env: { PATH: process.env.PATH, ...env }
  })
  cleanups.push(() => child.kill("SIGKILL"))
  const daemon = { child, home, stdout: "", stderr: "" }
  daemon.exited = new Promise((done) => child.on("close", (code, signal) => { done({ code, signal }) }))
  child.stderr.on("data", (chunk) => { daemon.stderr += chunk })
  return new Promise((done, fail) => {
    child.on("error", fail)
    child.stdout.on("data", (chunk) => {
      daemon.stdout += chunk
      if (daemon.ready || !daemon.stdout.includes("\n")) return
      daemon.ready = JSON.parse(daemon.stdout.split("\n")[0])
      done(daemon)
    })
    daemon.exited.then(() => done(daemon))
  })
}

/** POST /ctl/flush. Returns the status and the parsed answer. */
async function flush(daemon) {
  const response = await fetch(`http://127.0.0.1:${daemon.ready.ctlPort}/ctl/flush`, { method: "POST", body: "{}" })
  return [response.status, await response.json()]
}

// NFS over a plain TCP socket ---------------------------------------------------------------------

const MOUNT = 100005
const NFS = 100003
const u32 = (...values) => { const b = Buffer.alloc(4 * values.length); values.forEach((v, i) => b.writeUInt32BE(v, 4 * i)); return b }
const opaque = (data) => { const raw = Buffer.from(data); return Buffer.concat([u32(raw.length), raw, Buffer.alloc((4 - (raw.length % 4)) % 4)]) }

async function connectNfs(port) {
  const socket = net.connect(port, "127.0.0.1")
  socket.on("error", () => {})
  await new Promise((ready) => socket.once("connect", ready))
  cleanups.push(() => socket.destroy())
  let received = Buffer.alloc(0)
  let wake = () => {}
  socket.on("data", (chunk) => { received = Buffer.concat([received, chunk]); wake() })
  socket.on("close", () => { socket.ended = true; wake() })
  const take = async (n) => {
    while (received.length < n) {
      if (socket.ended) throw new Error("the daemon closed the connection")
      await new Promise((resume) => { wake = resume })
    }
    const out = received.subarray(0, n)
    received = received.subarray(n)
    return out
  }
  let xid = 0
  return {
    socket,
    /** Returns "denied", or the reply's results after the RPC header. */
    async call(program, proc, args = [], as = uid) {
      const cred = opaque(Buffer.concat([u32(0), opaque("test"), u32(as, 20, 0)]))
      const message = Buffer.concat([u32(++xid, 0, 2, program, 3, proc, 1), cred, u32(0, 0), ...args])
      socket.write(Buffer.concat([u32((message.length | 0x80000000) >>> 0), message]))
      const reply = await take((await take(4)).readUInt32BE(0) & 0x7fffffff)
      assert.equal(reply.readUInt32BE(0), xid)
      if (reply.readUInt32BE(8) === 1) return "denied"
      assert.equal(reply.readUInt32BE(20), 0, "RPC call accepted")
      return reply.subarray(24)
    }
  }
}

/** Reads a status and the handle that follows it. */
function handleIn(reply) {
  assert.equal(reply.readUInt32BE(0), 0)
  return opaque(reply.subarray(8, 8 + reply.readUInt32BE(4)))
}

async function lookup(nfs, root, ...names) {
  let handle = root
  for (const name of names) handle = handleIn(await nfs.call(NFS, 3, [handle, opaque(name)]))
  return handle
}

// Tests -------------------------------------------------------------------------------------------

test("each run exports its own random path, and MNT accepts no other", async () => {
  const hub = await startHub()
  const paths = []
  for (let i = 0; i < 2; i++) {
    const daemon = await startDaemon(["--hub", hub.url])
    const path = daemon.ready.nfsExport
    assert.match(path, /^\/[0-9a-f]{32}$/)
    const nfs = await connectNfs(daemon.ready.nfsPort)
    for (const wrong of ["/s", "/", "", ...paths]) assert.equal((await nfs.call(MOUNT, 1, [opaque(wrong)])).readUInt32BE(0), 2, wrong)
    assert.deepEqual(await nfs.call(MOUNT, 5), u32(0), "EXPORT lists nothing")
    const root = handleIn(await nfs.call(MOUNT, 1, [opaque(path)]))
    const file = await lookup(nfs, root, "acme", "demo", "hello.txt")
    const read = await nfs.call(NFS, 6, [file, u32(0, 0, 4096)])
    assert(read.includes(hello), "the file reads back through the mounted root")
    // The instance id is public. A handle made from it must not work.
    const forged = Buffer.alloc(16)
    forged.writeBigUInt64BE(BigInt(daemon.stdout.match(/"instanceId":(\d+)/)[1]))
    forged.writeBigUInt64BE(1n, 8)
    assert.equal((await nfs.call(NFS, 1, [opaque(forged)])).readUInt32BE(0), 70, "NFS3ERR_STALE")
    paths.push(path)
  }
  assert.notEqual(paths[0], paths[1])
})

test("root may ask for the root handle and nothing more", async () => {
  const hub = await startHub()
  const { ready } = await startDaemon(["--hub", hub.url])
  const nfs = await connectNfs(ready.nfsPort)
  const root = handleIn(await nfs.call(MOUNT, 1, [opaque(ready.nfsExport)], 0))
  assert.equal(await nfs.call(MOUNT, 1, [opaque(ready.nfsExport)], uid + 1), "denied")
  for (let proc = 1; proc <= 21; proc++) assert.equal(await nfs.call(NFS, proc, [root], 0), "denied", `procedure ${proc}`)
  assert.notEqual(await nfs.call(NFS, 1, [root]), "denied")
})

test("LINK is refused with a reply the client can decode", async () => {
  const hub = await startHub()
  const { ready } = await startDaemon(["--hub", hub.url])
  const nfs = await connectNfs(ready.nfsPort)
  const root = handleIn(await nfs.call(MOUNT, 1, [opaque(ready.nfsExport)]))
  const folder = await lookup(nfs, root, "acme", "demo")
  const file = await lookup(nfs, folder, "hello.txt")
  const reply = await nfs.call(NFS, 15, [file, folder, opaque("again.txt")])
  // RFC 1813 LINK3resfail: status, post_op_attr of the file, wcc_data of the directory.
  assert.equal(reply.length, 4 + (4 + 84) + (4 + 4 + 84))
  assert.equal(reply.readUInt32BE(0), 10004, "NFS3ERR_NOTSUPP")
  assert.deepEqual([reply.readUInt32BE(4), reply.readUInt32BE(8)], [1, 1], "attributes of a regular file")
  assert.equal(reply.readUInt32BE(92), 0, "no attributes from before")
  assert.deepEqual([reply.readUInt32BE(96), reply.readUInt32BE(100)], [1, 2], "attributes of a directory")
})

test("tokens come from the environment or a private file, and stay out of ps", async () => {
  const hub = await startHub()
  const secrets = { hub: "hub-secret-5b1f", ctl: "ctl-secret-90ac" }
  const file = (name, text, mode = 0o600) => { const path = join(dir, name); writeFileSync(path, text, { mode }); return path }
  const files = { hub: file("hub-token", `${secrets.hub}\n`), ctl: file("ctl-token", `${secrets.ctl}\n`) }
  const cli = (args, env = {}) => promisify(execFile)(binary, args, { env, timeout: 5000, killSignal: "SIGKILL" })
  for (const { args = [], env = {} } of [
    { env: { SFS_TOKEN: secrets.hub, SFS_CTL_TOKEN: secrets.ctl } },
    { args: ["--token-file", files.hub, "--ctl-token-file", files.ctl], env: { SFS_TOKEN: "stale", SFS_CTL_TOKEN: "stale" } }
  ]) {
    const daemon = await startDaemon(["--hub", hub.url, ...args], { env })
    assert(daemon.ready, daemon.stderr)
    assert.equal(hub.requests.at(-1).headers.authorization, `Bearer ${secrets.hub}`)
    const shown = execFileSync("ps", ["-ww", "-o", "args=", "-p", String(daemon.child.pid)], { encoding: "utf8" })
    assert(shown.includes("--hub") && !shown.includes("secret"), shown)
    const ctl = ["stats", "--ctl", `http://127.0.0.1:${daemon.ready.ctlPort}`]
    await assert.rejects(cli(ctl), (error) => error.stdout.includes("unauthorized"))
    await cli(ctl, { SFS_CTL_TOKEN: secrets.ctl })
    await cli([...ctl, "--ctl-token-file", files.ctl], { SFS_CTL_TOKEN: "stale" })
  }
  const daemon = ["daemon", "--hub", hub.url, "--cache", join(dir, "refused")]
  for (const [args, env, message] of [
    [[...daemon, "--token", secrets.hub], {}, /--token is refused.*SFS_TOKEN.*--token-file/],
    [[...daemon, `--token=${secrets.hub}`], {}, /--token is refused/],
    [[...daemon, "--ctl-token", secrets.ctl], {}, /--ctl-token is refused.*SFS_CTL_TOKEN.*--ctl-token-file/],
    [["stats", "--ctl-token", secrets.ctl], {}, /--ctl-token is refused/],
    [[...daemon, "--token-file", file("open", secrets.hub, 0o644)], {}, /chmod 600/],
    [[...daemon, "--token-file", join(dir, "missing")], { SFS_TOKEN: secrets.hub }, /not a file this user can read/],
    [[...daemon, "--token-file"], {}, /take a path/],
    [[...daemon, `--token-file=${files.hub}`], {}, /take a path/],
    [daemon, { SFS_TOKEN: "" }, /SFS_TOKEN: holds no secret/],
    [["stats"], { SFS_CTL_TOKEN: "" }, /SFS_CTL_TOKEN: holds no secret/]
  ]) {
    await assert.rejects(cli(args, env), (error) => error.code === 2 && message.test(error.stderr) && !error.stderr.includes("secret-"), String(message))
  }
})

test("the daemon talks to an https Hub it can verify, and to no other", async () => {
  const pem = (name) => join(dir, `${name}.pem`)
  for (const name of ["hub", "stranger"]) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
      "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", pem(`${name}-key`), "-out", pem(name)], { stdio: "ignore" })
  }
  const hub = await startHub({ key: readFileSync(pem("hub-key")), cert: readFileSync(pem("hub")) })
  const env = { SFS_TOKEN: "hub-secret-77aa" }
  const daemon = await startDaemon(["--hub", hub.url, "--ca-file", pem("hub")], { env })
  assert(daemon.ready, daemon.stderr)
  const nfs = await connectNfs(daemon.ready.nfsPort)
  const root = handleIn(await nfs.call(MOUNT, 1, [opaque(daemon.ready.nfsExport)]))
  const folder = await lookup(nfs, root, "acme", "demo")
  assert((await nfs.call(NFS, 6, [await lookup(nfs, folder, "hello.txt"), u32(0, 0, 4096)])).includes(hello))
  // CREATE, unchecked, setting only the size, to zero.
  assert.equal((await nfs.call(NFS, 8, [folder, opaque("new.txt"), u32(0, 0, 0, 0, 1, 0, 0, 0, 0)])).readUInt32BE(0), 0)
  assert.deepEqual(await flush(daemon), [200, { flushed: 1, generation: 2 }])
  const sent = hub.requests.map(({ method, url }) => `${method} ${url}`)
  for (const want of ["POST /api/hub/v1/sandboxes", "PUT /api/hub/v1/sandboxes/sbx/overlay"]) assert(sent.includes(want), sent.join("\n"))
  for (const { headers } of hub.requests) {
    assert.equal(headers.authorization, `Bearer ${env.SFS_TOKEN}`)
    assert.equal(headers["x-smithers-actor"], undefined)
  }

  const before = hub.requests.length
  for (const [args, reason] of [
    [["--hub", hub.url], "TlsCertificate"],
    [["--hub", hub.url, "--ca-file", pem("stranger")], "TlsCertificate"],
    [["--hub", hub.url, "--ca-file", pem("hub-key")], "CaLoadFailed"],
    // 192.0.2.1 is reserved for documentation. The refusal comes before any connection.
    [["--hub", "http://192.0.2.1:7780"], "PlaintextBearer"],
    [["--hub", "ftp://localhost"], "InvalidUrl"]
  ]) {
    const start = Date.now()
    const refused = await startDaemon(args, { env })
    assert.equal(refused.ready, undefined)
    assert.deepEqual([(await refused.exited).code, JSON.parse(refused.stderr).error], [1, reason])
    assert(Date.now() - start < 3000, `${reason} took ${Date.now() - start} ms`)
  }
  assert.equal(hub.requests.length, before, "no refused daemon reached the Hub")
})

test("a flush is sent once, and only one that may have arrived keeps its next generation", async () => {
  const mountIndexes = (daemon) => readdirSync(join(daemon.home, "overlay")).filter((name) => name.startsWith("mounts-")).length
  const mounted = async (hub) => {
    const daemon = await startDaemon(["--hub", hub.url])
    const nfs = await connectNfs(daemon.ready.nfsPort)
    await lookup(nfs, handleIn(await nfs.call(MOUNT, 1, [opaque(daemon.ready.nfsExport)])), "acme", "demo", "hello.txt")
    return daemon
  }
  const isFlush = ({ method, url }) => method === "PUT" && url.endsWith("/overlay")

  const dropping = await startHub()
  dropping.fault = (request) => (isFlush(request) ? "drop" : undefined)
  const unsure = await mounted(dropping)
  assert.deepEqual(await flush(unsure), [500, { error: "flush_failed", reason: "Truncated" }])
  assert.equal(dropping.requests.filter(isFlush).length, 1)
  assert.equal(mountIndexes(unsure), 2, "this generation and the next")

  const gone = await startHub()
  const sure = await mounted(gone)
  gone.close()
  assert.deepEqual(await flush(sure), [500, { error: "flush_failed", reason: "ConnectFailed" }])
  assert.equal(mountIndexes(sure), 1, "this generation only")
})

let failed = 0
for (const [name, body] of tests) {
  try {
    await body()
    console.log(`ok   ${name}`)
  } catch (error) {
    failed += 1
    console.log(`FAIL ${name}\n     ${error.stack}`)
  }
}
cleanUp()
clearTimeout(watchdog)
console.log(`${tests.length - failed} of ${tests.length} daemon tests passed`)
process.exit(failed ? 1 : 0)
