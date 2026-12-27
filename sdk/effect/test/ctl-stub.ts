import * as nodeHttp from "node:http"

export interface CtlStub {
  readonly url: string
  /** `METHOD /path` for every request received. */
  readonly requests: Array<string>
  close(): Promise<void>
}

/** Control-plane stub: listed paths return fixed 200 bodies; everything else returns 403. */
export async function startCtlStub(): Promise<CtlStub> {
  const requests: Array<string> = []
  const status = { repoId: "org/repo", ref: "main", baseCommitId: "c1", clock: 1, writable: true }
  const bodies: Record<string, string> = {
    "/ctl/status/org/array": "[]",
    "/ctl/status/org/empty": "{}",
    "/ctl/status/org/null-dirty": JSON.stringify({ ...status, dirty: null }),
    "/ctl/status/org/bad-entry": JSON.stringify({ ...status, dirty: [{ path: "x", op: "foo", size: 1 }] }),
    "/ctl/status/org/incomplete": JSON.stringify({ dirty: [] }),
    "/ctl/status/org/repo": JSON.stringify({ ...status, dirty: [{ path: "x", op: "put", size: 1 }] }),
    "/ctl/rebind": JSON.stringify({ rebound: true, hydrated: 1, generation: 2 }),
    "/ctl/flush": JSON.stringify({ flushed: 1 }),
    "/ctl/prefetch/org/repo": JSON.stringify({ prefetched: 4 }),
    "/ctl/commit/org/incomplete": JSON.stringify({ commitId: "c1", gitTreeOid: 5 }),
    "/ctl/commit/org/repo": JSON.stringify({ commitId: "c1" })
  }
  const server = nodeHttp.createServer((req, res) => {
    const path = (req.url ?? "").split("?")[0] ?? ""
    requests.push(`${req.method} ${req.url}`)
    const body = bodies[path]
    res.writeHead(body === undefined ? 403 : 200, { "content-type": "application/json" })
    res.end(body ?? JSON.stringify({ error: "forbidden" }))
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
  const { port } = server.address() as { port: number }
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve()))
  }
}
