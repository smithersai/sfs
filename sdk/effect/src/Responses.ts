import { Schema } from "effect"

const stats = Schema.Struct({
  sandboxId: Schema.String,
  actor: Schema.String,
  instanceId: Schema.Number,
  generation: Schema.Number,
  hydratedOk: Schema.Boolean,
  // Older daemons omit recovery flags. An absent value means unknown.
  publicationFrozen: Schema.optionalKey(Schema.Boolean),
  commitPending: Schema.optionalKey(Schema.Boolean),
  flushOutcomeUnknown: Schema.optionalKey(Schema.Boolean),
  mountedRepos: Schema.Number,
  cacheHits: Schema.Number,
  cacheMisses: Schema.Number,
  cacheEvictions: Schema.Number,
  cacheCorruptions: Schema.Number,
  cacheSkips: Schema.Number,
  fetchErrors: Schema.Number,
  batchPrefetches: Schema.Number,
  manifestsLoaded: Schema.Number
})

const dirtyEntry = Schema.Struct({
  path: Schema.String,
  op: Schema.Literals(["put", "mkdir", "symlink", "tombstone"]),
  size: Schema.Number
})

const status = Schema.Struct({
  repoId: Schema.String,
  ref: Schema.String,
  baseCommitId: Schema.String,
  instanceId: Schema.optionalKey(Schema.Number),
  clock: Schema.Number,
  lastDeleteClock: Schema.optionalKey(Schema.Number),
  writable: Schema.Boolean,
  dirty: Schema.Array(dirtyEntry)
})

const commit = Schema.Struct({
  commitId: Schema.String,
  repoId: Schema.String,
  manifestSha256: Schema.String,
  gitTreeOid: Schema.String,
  gitCommitOid: Schema.String,
  message: Schema.String
})

const flush = Schema.Struct({ flushed: Schema.Number, generation: Schema.optionalKey(Schema.Number) })
const prefetch = Schema.Struct({ prefetched: Schema.Number })
const rebind = Schema.Struct({
  rebound: Schema.Boolean,
  hydrated: Schema.optionalKey(Schema.Number),
  generation: Schema.optionalKey(Schema.Number)
})

export type SfsStats = typeof stats.Type
export type SfsDirtyEntry = typeof dirtyEntry.Type
export type SfsRepoStatus = typeof status.Type
export type SfsCommitResult = typeof commit.Type

export type Decoder<T> = (text: string) => T

function decoder<S extends Schema.Constraint>(schema: S): Decoder<S["Type"]> {
  const matches = Schema.is(schema)
  return (text: string): S["Type"] => {
    const value: unknown = JSON.parse(text)
    if (!matches(value)) throw new Error("Unexpected control response shape")
    // Keep fields introduced by newer daemons, including unmodeled stats counters.
    return value
  }
}

export const decodeStats = decoder(stats)
export const decodeStatus = decoder(status)
export const decodeCommit = decoder(commit)
export const decodeFlush = decoder(flush)
export const decodePrefetch = decoder(prefetch)
export const decodeRebind = decoder(rebind)
