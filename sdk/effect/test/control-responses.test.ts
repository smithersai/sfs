import { Effect } from "effect"
import { afterEach, describe, expect, it, vi } from "vitest"
import { SfsControl, SfsControlHttp } from "../src/index.ts"

const stats = {
  sandboxId: "sbx_unit", actor: "will", instanceId: 7, generation: 2, hydratedOk: true,
  mountedRepos: 1, cacheHits: 3, cacheMisses: 1, cacheEvictions: 0, cacheCorruptions: 0,
  cacheSkips: 0, fetchErrors: 0, batchPrefetches: 0, manifestsLoaded: 1, activeViews: 2
}

function request<T, E>(payload: unknown, call: (client: SfsControl) => Effect.Effect<T, E>) {
  vi.stubGlobal("fetch", async () => Response.json(payload))
  return Effect.runPromise(Effect.flatMap(SfsControl, call).pipe(
    Effect.provide(SfsControlHttp("http://localhost"))
  ))
}

describe("control response validation", () => {
  afterEach(() => vi.unstubAllGlobals())

  it.each([
    { payload: [] },
    { payload: {} },
    { payload: { ...stats, generation: "2" } },
    { payload: { ...stats, publicationFrozen: "false" } },
    { payload: { ...stats, commitPending: 0 } },
    { payload: { ...stats, flushOutcomeUnknown: null } }
  ])("rejects invalid stats $payload", async ({ payload }) => {
    await expect(request(payload, (client) => client.stats())).rejects.toMatchObject({
      _tag: "SfsProtocolError", operation: "GET /ctl/stats"
    })
  })

  it("preserves extra fields sent by a newer daemon", async () => {
    await expect(request(stats, (client) => client.stats())).resolves.toEqual(stats)
  })

  it("validates nested dirty operations", async () => {
    const status = {
      repoId: "acme/demo", ref: "main", baseCommitId: "base", writable: true, clock: 1,
      dirty: [{ path: "README.md", op: "put", size: 7 }]
    }
    await expect(request(status, (client) => client.status("acme/demo"))).resolves.toEqual(status)
    const bad = { ...status, dirty: [{ path: "README.md", op: "unknown", size: 7 }] }
    await expect(request(bad, (client) => client.status("acme/demo"))).rejects.toMatchObject({
      _tag: "SfsProtocolError", operation: "GET /ctl/status/acme/demo"
    })
  })

  it("accepts complete commit receipts and optional counters", async () => {
    const commit = {
      repoId: "acme/demo", commitId: "next", manifestSha256: "manifest",
      gitTreeOid: "tree", gitCommitOid: "commit", message: "msg"
    }
    await expect(request(commit, (client) => client.commit("acme/demo", "msg"))).resolves.toEqual(commit)
    await expect(request({ flushed: 0 }, (client) => client.flush())).resolves.toEqual({ flushed: 0 })
    await expect(request({ prefetched: 2 }, (client) => client.prefetch("acme/demo")))
      .resolves.toEqual({ prefetched: 2 })
    await expect(request({ rebound: true }, (client) => client.rebind("next"))).resolves.toEqual({ rebound: true })
  })

  it("checks each write response against its own contract", async () => {
    await expect(request({ commitId: "only" }, (client) => client.commit("acme/demo", "msg")))
      .rejects.toMatchObject({ _tag: "SfsProtocolError", operation: "POST /ctl/commit/acme/demo" })
    await expect(request({ prefetched: 2 }, (client) => client.flush()))
      .rejects.toMatchObject({ _tag: "SfsProtocolError", operation: "POST /ctl/flush" })
    await expect(request({ flushed: 1 }, (client) => client.prefetch("acme/demo")))
      .rejects.toMatchObject({ _tag: "SfsProtocolError", operation: "POST /ctl/prefetch/acme/demo" })
    await expect(request({ rebound: true, generation: "2" }, (client) => client.rebind("next")))
      .rejects.toMatchObject({ _tag: "SfsProtocolError", operation: "POST /ctl/rebind" })
  })
})
