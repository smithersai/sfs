import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { createServer } from "node:http"
import { once } from "node:events"
import { promisify } from "node:util"
const execute = promisify(execFile)
const binary = process.argv[2]
assert(binary, "Pass the native SFS binary")
const oid = "0123456789abcdef0123456789abcdef01234567"
let requests = []
let status = 201
const server = createServer(async (req, res) => {
  let raw = ""
  for await (const chunk of req) raw += chunk
  requests.push({ path: req.url, body: JSON.parse(raw) })
  res.writeHead(status, { "Content-Type": "application/json" })
  res.end(status === 201 ? '{"commitId":"fixture"}' : '{"error":"not_found"}')
})
server.listen(0, "127.0.0.1")
await once(server, "listening")
const args = ["commit", "--ctl", `http://127.0.0.1:${server.address().port}`, "acme/demo", "-m", 'subject " quoted']
try {
  await execute(binary, [...args, "--expected-git-tree-oid", oid], { timeout: 3000 })
  assert.deepEqual(requests.pop(), { path: "/ctl/commit-verified/acme/demo", body: { message: 'subject " quoted', expectedGitTreeOid: oid } })
  await execute(binary, args, { timeout: 3000 })
  assert.deepEqual(requests.pop(), { path: "/ctl/commit/acme/demo", body: { message: 'subject " quoted' } })
  for (const invalid of ["", "abc", oid.toUpperCase(), oid + "0", "g" + oid.slice(1)]) {
    await assert.rejects(execute(binary, [...args, "--expected-git-tree-oid", invalid]), e => e.code === 2)
  }
  await assert.rejects(execute(binary, [...args, "--expected-git-tree-oid"]), e => e.code === 2)
  assert.equal(requests.length, 0, "invalid identities never reach control transport")
  status = 404 // An older daemon does not implement the verified route.
  await assert.rejects(execute(binary, [...args, "--expected-git-tree-oid", oid]), e => e.code === 1)
  assert.equal(requests.length, 1, "no downgrade retry to the unguarded route")
  assert.equal(requests[0].path, "/ctl/commit-verified/acme/demo")
  console.log("Native verified commit CLI: canonical identity, message escaping, legacy path and mixed-version fail-closed verified.")
} finally { await new Promise(resolve => server.close(resolve)) }
