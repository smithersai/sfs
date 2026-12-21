// TLS tests for src/hub_http.zig. Certificates are made in a temporary directory and deleted.
// usage: zig build probe-https && node scripts/test-https-client.mjs [zig-out/bin/sfs-https-probe]
import assert from "node:assert/strict"
import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import https from "node:https"
import net from "node:net"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import tls from "node:tls"

const probe = resolve(process.argv[2] ?? "zig-out/bin/sfs-https-probe")
const dir = mkdtempSync(join(tmpdir(), "sfs-https-"))
const cleanups = [() => rmSync(dir, { recursive: true, force: true })]
const watchdog = setTimeout(() => { console.error("test timed out"); process.exit(1) }, 120_000)

const file = (name) => join(dir, name)
const pem = (name) => readFileSync(file(name))
const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "ignore", "pipe"] })
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex")

/** Creates NAME.key and NAME.crt. Without an issuer the certificate signs itself. */
function certificate(name, { issuer, key = "ec", extensions, from, until }) {
  const algorithm = key === "rsa" ? ["-newkey", "rsa:2048"] : ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]
  openssl("req", "-new", ...algorithm, "-nodes", "-subj", `/CN=${name}`, "-keyout", `${name}.key`, "-out", `${name}.csr`)
  writeFileSync(file(`${name}.ext`), extensions.join("\n"))
  const signer = issuer ? ["-CA", `${issuer}.crt`, "-CAkey", `${issuer}.key`] : ["-signkey", `${name}.key`]
  const dates = from ? ["-not_before", from, "-not_after", until] : ["-days", "2"]
  openssl("x509", "-req", "-in", `${name}.csr`, ...signer, "-extfile", `${name}.ext`, ...dates, "-sha256", "-out", `${name}.crt`)
}

function run(url, path, options = {}) {
  return new Promise((done, fail) => {
    const child = spawn(probe, [url, path, ...Object.entries(options).map(([k, v]) => `${k}=${v}`)])
    let output = ""
    child.stderr.on("data", (chunk) => { output += chunk })
    child.on("error", fail)
    child.on("close", (code) => {
      if (code !== 0) return fail(new Error(`probe exited ${code}: ${output}`))
      const lines = output.trim().split("\n")
      const ms = lines.at(-1).startsWith("ms ") ? Number(lines.pop().slice(3)) : 0
      done({ lines, ms })
    })
  })
}

async function listen(server) {
  const sockets = new Set()
  server.on("connection", (socket) => {
    sockets.add(socket)
    socket.on("error", () => {})
    socket.on("close", () => sockets.delete(socket))
  })
  server.on("tlsClientError", () => {})
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready))
  cleanups.push(() => { for (const socket of sockets) socket.destroy(); server.close() })
  return server.address().port
}

const chain = (leaf, ...rest) => ({ key: pem(`${leaf}.key`), cert: Buffer.concat([leaf, ...rest].map((name) => pem(`${name}.crt`))) })

/** An https server that echoes the request, and counts connections. */
async function hub(options) {
  const state = { connections: 0, requests: [] }
  const server = https.createServer(options, (request, response) => {
    const chunks = []
    request.on("data", (chunk) => chunks.push(chunk))
    request.on("end", () => {
      const body = Buffer.concat(chunks)
      state.requests.push({ url: request.url, method: request.method, headers: request.headers, sni: request.socket.servername, body: sha256(body) })
      if (request.url.endsWith("/big")) return response.end(big)
      if (request.url.endsWith("/chunked")) { response.write("hel"); return setTimeout(() => response.end("lo"), 20) }
      if (request.url.endsWith("/redirect")) return response.writeHead(302, { location: "https://example.com/", "content-length": 0 }).end()
      response.setHeader("content-length", 5)
      response.end("hello")
    })
  })
  server.on("secureConnection", () => { state.connections += 1 })
  state.port = await listen(server)
  state.url = `https://localhost:${state.port}/api/hub`
  return state
}

/** A TLS server that writes raw bytes, then ends with or without close_notify. */
async function raw(options, bytes, clean) {
  const server = tls.createServer(options)
  const sockets = []
  server.on("connection", (socket) => sockets.push(socket))
  server.on("secureConnection", (socket) => {
    socket.on("error", () => {})
    socket.once("data", () => socket.write(bytes, () => (clean ? socket.end() : setTimeout(() => sockets.at(-1).end(), 50))))
  })
  return `https://localhost:${await listen(server)}`
}

const big = Buffer.alloc(9 * 1024 * 1024 + 7, "sfs blob ")
const hello = `ok 200 5 ${sha256("hello")}`
const tests = []
const test = (name, body) => tests.push([name, body])

const ca = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"]
const local = ["basicConstraints=CA:FALSE", "subjectAltName=DNS:localhost,IP:127.0.0.1"]
certificate("root", { extensions: ca })
certificate("stranger", { extensions: ca })
certificate("mid", { issuer: "root", key: "rsa", extensions: ca })
certificate("leaf", { issuer: "mid", extensions: local })
certificate("rsa-leaf", { issuer: "root", key: "rsa", extensions: local })
certificate("untrusted", { issuer: "stranger", extensions: local })
certificate("other-host", { issuer: "root", extensions: ["subjectAltName=DNS:other.example"] })
certificate("expired", { issuer: "root", extensions: local, from: "20200101000000Z", until: "20200201000000Z" })
certificate("future", { issuer: "root", extensions: local, from: "20900101000000Z", until: "20910101000000Z" })
// An ordinary, valid certificate for some other site, whose owner signs one for our host.
certificate("site", { issuer: "root", extensions: ["basicConstraints=CA:FALSE", "subjectAltName=DNS:other.example"] })
certificate("forged", { issuer: "site", extensions: local })
certificate("bare-site", { issuer: "root", extensions: ["subjectAltName=DNS:other.example"] })
certificate("bare-forged", { issuer: "bare-site", extensions: local })
const root = { ca: file("root.crt") }

test("a valid chain succeeds under the base path and reuses one connection", async () => {
  const server = await hub(chain("leaf", "mid"))
  const { lines } = await run(server.url, "/v1/blobs/x", { ...root, count: 6, token: "tok" })
  assert.deepEqual(lines, Array(6).fill(hello))
  assert.equal(server.connections, 1)
  assert.equal(server.requests[0].url, "/api/hub/v1/blobs/x")
  assert.equal(server.requests[0].headers.authorization, "Bearer tok")
  assert.equal(server.requests[0].headers.host, `localhost:${server.port}`)
  assert.equal(server.requests[0].sni, "localhost")
})

test("non-idempotent requests open a connection each", async () => {
  const server = await hub(chain("leaf", "mid"))
  const { lines } = await run(server.url, "/v1/commits", { ...root, count: 3, method: "POST", idempotent: 0, body: 100, actor: "ada" })
  assert.deepEqual(lines, Array(3).fill(hello))
  assert.equal(server.connections, 3)
  assert.equal(server.requests[0].headers["x-smithers-actor"], "ada")
})

test("large bodies cross intact both ways, and chunked and redirect responses are returned", async () => {
  const server = await hub(chain("rsa-leaf"))
  assert.deepEqual((await run(server.url, "/big", root)).lines, [`ok 200 ${big.length} ${sha256(big)}`])
  assert.deepEqual((await run(server.url, "/chunked", root)).lines, [hello])
  assert.match((await run(server.url, "/redirect", root)).lines[0], /^ok 302 0 /)
  const size = 5_000_001
  assert.deepEqual((await run(server.url, "/put", { ...root, method: "PUT", body: size })).lines, [hello])
  assert.equal(server.requests.at(-1).body, sha256(Uint8Array.from({ length: size }, (_, i) => (i * 31) & 255)))
  assert.deepEqual((await run(server.url, "/big", { ...root, max: 1000 })).lines, ["error ResponseTooLarge"])
})

test("every TLS 1.3 cipher suite node offers works", async () => {
  for (const ciphers of ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]) {
    const server = await hub({ ...chain("leaf", "mid"), ciphers })
    assert.deepEqual((await run(server.url, "/x", { ...root, count: 2 })).lines, [hello, hello], ciphers)
  }
})

test("an IP address is checked against the certificate's IP names", async () => {
  const server = await hub(chain("leaf", "mid"))
  assert.deepEqual((await run(`https://127.0.0.1:${server.port}`, "/x", root)).lines, [hello])
})

test("bad certificates fail, and no request reaches the server", async () => {
  for (const [name, options] of Object.entries({
    "wrong host name": chain("other-host"),
    "untrusted CA": chain("untrusted", "stranger"),
    expired: chain("expired"),
    "not yet valid": chain("future"),
    "missing intermediate": chain("leaf"),
    "issued by a non-CA certificate": chain("forged", "site"),
    "issued by a certificate without basicConstraints": chain("bare-forged", "bare-site"),
  })) {
    const server = await hub(options)
    assert.deepEqual((await run(server.url, "/x", { ...root, token: "tok" })).lines, ["error TlsCertificate"], name)
    assert.equal(server.requests.length, 0, name)
  }
  const server = await hub(chain("leaf", "mid"))
  assert.deepEqual((await run(server.url, "/x")).lines, ["error TlsCertificate"], "without ca_file")
})

test("an unusable ca_file is a startup error", async () => {
  writeFileSync(file("empty.pem"), "not a certificate")
  for (const name of ["empty.pem", "missing.pem", "expired.crt"]) {
    assert.deepEqual((await run("https://localhost:1", "/x", { ca: file(name) })).lines, ["init CaLoadFailed"], name)
  }
})

test("a server without TLS 1.3, or without TLS, fails cleanly", async () => {
  const old = await hub({ ...chain("rsa-leaf"), maxVersion: "TLSv1.2" })
  assert.deepEqual((await run(old.url, "/x", root)).lines, ["error TlsFailed"])
  const plain = await listen(net.createServer((socket) => socket.end("HTTP/1.1 400 Bad Request\r\n\r\n")))
  assert.deepEqual((await run(`https://localhost:${plain}`, "/x", root)).lines, ["error TlsFailed"])
})

test("a hostile ServerHello cannot crash the client", async () => {
  for (const length of [0, 33, 253, 255]) {
    const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([length]), Buffer.alloc(300)])
    const record = Buffer.concat([Buffer.from([22, 3, 3, (body.length + 4) >> 8, (body.length + 4) & 255, 2, 0, body.length >> 8, body.length & 255]), body])
    const port = await listen(net.createServer((socket) => socket.once("data", () => socket.end(record))))
    assert.deepEqual((await run(`https://localhost:${port}`, "/x", root)).lines, ["error TlsFailed"])
  }
})

test("truncation without close_notify is an error", async () => {
  const head = "HTTP/1.1 200 OK\r\n"
  const options = chain("leaf", "mid")
  assert.deepEqual((await run(await raw(options, `${head}\r\nhello`, true), "/x", root)).lines, [hello])
  assert.deepEqual((await run(await raw(options, `${head}\r\nhello`, false), "/x", root)).lines, ["error Truncated"])
  assert.deepEqual((await run(await raw(options, `${head}Content-Length: 9\r\n\r\nhello`, true), "/x", root)).lines, ["error Truncated"])
  assert.deepEqual((await run(await raw(options, `${head}Content-Length: 5\r\n\r\nhello`, false), "/x", root)).lines, [hello])
})

test("a server that accepts and never replies hits the timeout", async () => {
  const tcp = await listen(net.createServer(() => {}))
  const handshake = await run(`https://localhost:${tcp}`, "/x", { ...root, io: 400 })
  assert.deepEqual(handshake.lines, ["error Timeout"])
  assert.ok(handshake.ms >= 390 && handshake.ms < 2000, `${handshake.ms} ms`)
  const silent = await listen(tls.createServer(chain("leaf", "mid"), (socket) => socket.on("error", () => {}).resume()))
  const reply = await run(`https://localhost:${silent}`, "/x", { ...root, io: 10_000, total: 500 })
  assert.deepEqual(reply.lines, ["error Timeout"])
  assert.ok(reply.ms >= 490 && reply.ms < 2000, `${reply.ms} ms`)
})

test("40 threads share one client", async () => {
  const server = await hub(chain("leaf", "mid"))
  const { lines } = await run(server.url, "/x", { ...root, threads: 40, count: 10 })
  assert.equal(lines.length, 400)
  assert.ok(lines.every((line) => line === hello), lines.find((line) => line !== hello))
  assert.ok(server.connections >= 1 && server.connections < 400, `${server.connections} connections`)
  console.log(`   400 requests over ${server.connections} connections`)
})

let failed = 0
try {
  for (const [name, body] of tests) {
    try {
      await body()
      console.log(`ok ${name}`)
    } catch (error) {
      failed += 1
      console.error(`FAILED ${name}\n${error.stack}`)
    }
  }
} finally {
  for (const cleanup of cleanups.reverse()) cleanup()
  clearTimeout(watchdog)
}
console.log(`${tests.length - failed} passed, ${failed} failed`)
process.exitCode = failed ? 1 : 0
