// Runs the real `sfs daemon` against a fake Hub and speaks NFS to it over a plain TCP socket.
// Nothing here mounts a file system.
// usage: zig build && node scripts/test-daemon.mjs [zig-out/bin/sfs]
import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import http from "node:http"
import net from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"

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

/** `state.stall(request)` returning true leaves that request without an answer. */
async function startHub() {
  const state = { requests: [], generation: 1, stall: () => false }
  const answer = (request, response) => {
    const chunks = []
    request.on("data", (chunk) => chunks.push(chunk))
    request.on("end", () => {
      const seen = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) }
      state.requests.push(seen)
      if (state.stall(seen)) return
      const json = (status, body) => response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body))
      const path = request.url.replace(/^\/base/, "")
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
  const server = http.createServer(answer)
  const sockets = new Set()
  server.on("connection", (socket) => {
    sockets.add(socket)
    socket.on("error", () => {})
    socket.on("close", () => sockets.delete(socket))
  })
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready))
  cleanups.push(() => { for (const socket of sockets) socket.destroy(); server.close() })
  state.url = `http://127.0.0.1:${server.address().port}`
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
  const daemon = { child, stdout: "", stderr: "" }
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
