import assert from "node:assert/strict"
import { execFile } from "node:child_process"
import { once } from "node:events"
import { createServer } from "node:net"
import { promisify } from "node:util"

const binary = process.argv[2]
if (!binary) throw new Error("Pass the path to a native sfs binary")
const execute = promisify(execFile)
const body = '{"ready":true}'
const delay = () => new Promise((resume) => setTimeout(resume, 5))
const chunked = `4;extension=yes\r\n${body.slice(0, 4)}\r\na\r\n${body.slice(4)}\r\n0\r\nExample: test\r\nOther: trailer\r\n\r\n`

const cases = [
  { name: "content length, peer stays open", header: `Content-Length: ${body.length}\r\n`, parts: [body] },
  { name: "split length body", header: `Content-Length: ${body.length}\r\n`, parts: [...body] },
  { name: "zero length, peer stays open", header: "Content-Length: 0\r\n", parts: [], expected: "" },
  { name: "split chunk sizes/data/extensions/trailers", header: "Transfer-Encoding: chunked\r\n", parts: [...chunked] },
  { name: "mixed-case Chunked with split trailers, peer stays open", header: "TrAnSfEr-EnCoDiNg: ChUnKeD\r\n", parts: [...chunked] },
  { name: "unsupported coding substring", header: "Transfer-Encoding: unchunked\r\n", parts: [], bad: true },
  { name: "unsupported coding before final chunked", header: "Transfer-Encoding: gzip, Chunked\r\n", parts: [], bad: true },
  { name: "nonfinal chunked", header: "Transfer-Encoding: Chunked, gzip\r\n", parts: [], bad: true },
  { name: "empty chunked body", header: "Transfer-Encoding: chunked\r\n", parts: ["0\r\n", "\r", "\n"], expected: "" },
  { name: "split headers", header: `Content-Length: ${body.length}\r\n`, parts: [body], splitHeader: true },
  { name: "close-delimited fallback", header: "", parts: [...body], end: true },
  { name: "truncated length", header: `Content-Length: ${body.length + 1}\r\n`, parts: [body], end: true, bad: true },
  { name: "truncated chunk trailer", header: "Transfer-Encoding: chunked\r\n", parts: ["1\r\nx\r\n0\r\nExample: incomplete\r\n"], end: true, bad: true },
  { name: "invalid chunk size", header: "Transfer-Encoding: chunked\r\n", parts: ["x\r\n"], bad: true },
  { name: "conflicting lengths", header: "Content-Length: 1\r\nContent-Length: 2\r\n", parts: [], bad: true },
]
for (const fixture of cases) {
  const peers = new Set()
  const server = createServer((socket) => {
    peers.add(socket)
    socket.on("error", () => {})
    socket.on("close", () => peers.delete(socket))
    socket.once("data", async () => {
      const header = `HTTP/1.1 200 OK\r\n${fixture.header}\r\n`
      const headers = fixture.splitHeader ? [...header] : [header]
      for (const part of [...headers, ...fixture.parts]) {
        if (socket.destroyed) break
        socket.write(part)
        await delay()
      }
      // Explicit framing must finish even when this peer never closes.
      if (fixture.end) socket.end()
    })
  })
  server.listen(0, "127.0.0.1")
  await once(server, "listening")
  try {
    const run = execute(binary, ["stats", "--ctl", `http://127.0.0.1:${server.address().port}`], { timeout: 3000 })
    if (fixture.bad) {
      await assert.rejects(run, (error) => !error.killed && error.stderr.includes("BadResponse"), fixture.name)
    } else {
      const { stdout } = await run
      assert.equal(stdout.trim(), fixture.expected ?? body, fixture.name)
    }
  } finally {
    for (const socket of peers) socket.destroy()
    await new Promise((resolve) => server.close(resolve))
  }
}
console.log(`${cases.length} native CLI response-framing cases verified against real TCP peers, including mixed-case Chunked, split trailers and peers kept open.`)
