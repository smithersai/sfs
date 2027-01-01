import { describe, expect, it } from "vitest"
import {
  decodeCommit, decodeFlush, decodePrefetch, decodeRebind, decodeStats, decodeStatus,
  type Decoder
} from "../src/Responses.ts"

// JSON.stringify omits undefined keys, but keeps null, false and zero distinct.
const requiredCounts = new Set<unknown>([0, 7])
const optionalCounts = new Set([...requiredCounts, undefined])
const counts = [...optionalCounts, null, "0", false]

function checkResponse(decode: Decoder<unknown>, text: string, accepted: boolean) {
  if (!accepted) {
    expect(() => decode(text), text).toThrow("Unexpected control response shape")
    return
  }
  let decoded: unknown
  try {
    decoded = decode(text)
  } catch (cause) {
    throw new Error(`Rejected valid control response ${text}`, { cause })
  }
  expect(decoded, text).toStrictEqual(JSON.parse(text))
}

const status = {
  repoId: "acme/demo", ref: "main", baseCommitId: "base", clock: 7, writable: false
}

describe("control wire contracts", () => {
  it.each([
    {
      name: "stats",
      decode: decodeStats,
      payload: {
        sandboxId: "sbx", actor: "will", instanceId: 1, generation: 0, hydratedOk: false,
        mountedRepos: 1, cacheHits: Number.MAX_SAFE_INTEGER, cacheMisses: 2, cacheEvictions: 3,
        cacheCorruptions: 4, cacheSkips: 5, fetchErrors: 6, batchPrefetches: 7, manifestsLoaded: 8
      }
    },
    {
      name: "commit",
      decode: decodeCommit,
      payload: {
        repoId: "acme/demo", commitId: "next", manifestSha256: "manifest",
        gitTreeOid: "tree", gitCommitOid: "commit", message: "rename λ.ts\n\nUpdate \"docs\""
      }
    },
    { name: "status", decode: decodeStatus, payload: { ...status, dirty: [] } }
  ])("requires each $name field even when extensions are present", ({ decode, payload }) => {
    const extended = { ...payload, extra: { counters: [0, 1], next: null } }
    checkResponse(decode, JSON.stringify(extended), true)
    for (const [key, value] of Object.entries(payload)) {
      const wrongType = typeof value === "string" ? 0 : JSON.stringify(value)
      for (const replacement of [undefined, null, wrongType]) {
        checkResponse(decode, JSON.stringify({ ...extended, [key]: replacement }), false)
      }
    }
  })

  it("accepts a status exactly when every entry and both optional counters are valid", () => {
    expect.assertions((1 + 12 + 12 ** 2) * 6 ** 2)
    const valid = new Set<unknown>([
      { path: "src/λ.ts", op: "put", size: 7, mode: 0o755 },
      { path: "docs", op: "mkdir", size: 0 },
      { path: "link", op: "symlink", size: 3, target: "src" },
      { path: "old", op: "tombstone", size: 0 }
    ])
    const entries = [
      ...valid, null,
      { path: "x", size: 0 },
      { path: "x", op: "delete", size: 0 },
      { path: "x", op: 1, size: 0 },
      { op: "put", size: 0 },
      { path: 1, op: "put", size: 0 },
      { path: "x", op: "put" },
      { path: "x", op: "put", size: "0" }
    ]
    // All ordered lists of length 0..2, including repetitions and either error position.
    const lists: unknown[][] = [[]]
    for (const first of entries) {
      lists.push([first])
      for (const second of entries) lists.push([first, second])
    }

    for (const dirty of lists) {
      const validList = dirty.every(entry => valid.has(entry))
      for (const instanceId of counts) {
        for (const lastDeleteClock of counts) {
          const text = JSON.stringify({ ...status, instanceId, lastDeleteClock, dirty })
          const validCounters = optionalCounts.has(instanceId) && optionalCounts.has(lastDeleteClock)
          checkResponse(decodeStatus, text, validList && validCounters)
        }
      }
    }
  })

  it("rejects the whole status when a middle edit is malformed", () => {
    const first = { path: "src", op: "mkdir", size: 0 }
    const middle = { path: "src/file", op: "put", size: 7 }
    const last = { path: "old", op: "tombstone", size: 0 }
    const wire = (edit: unknown) => JSON.stringify({ ...status, dirty: [first, edit, last] })
    checkResponse(decodeStatus, wire(middle), true)
    checkResponse(decodeStatus, wire({ ...middle, size: null }), false)
  })

  it("validates only each endpoint's own fields and preserves the rest", () => {
    expect.assertions(3 * 6 ** 5)
    const pairs = counts.flatMap(a => counts.map(b => [a, b] as const))
    for (const [flushed, prefetched] of pairs) {
      for (const [hydrated, generation] of pairs) {
        for (const rebound of [undefined, false, true, null, 0, "false"]) {
          const text = JSON.stringify({ flushed, prefetched, hydrated, generation, rebound })
          const validGeneration = optionalCounts.has(generation)
          const validRebound = rebound === false || rebound === true
          checkResponse(decodeFlush, text, requiredCounts.has(flushed) && validGeneration)
          checkResponse(decodePrefetch, text, requiredCounts.has(prefetched))
          checkResponse(decodeRebind, text, validRebound && optionalCounts.has(hydrated) && validGeneration)
        }
      }
    }
  })
})
