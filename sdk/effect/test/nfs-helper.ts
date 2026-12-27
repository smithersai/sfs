import * as nodeChild from "node:child_process"
import * as nodeNet from "node:net"
import * as nodePath from "node:path"

export const SFS_BIN = nodePath.resolve(import.meta.dirname, "../../../zig-out/bin/sfs")
export const SFSD_BIN = nodePath.resolve(import.meta.dirname, "../../../zig-out/bin/sfsd")
export const WASM_PATH = nodePath.resolve(import.meta.dirname, "../../../zig-out/bin/sfs_core.wasm")
export const LINUX_SFSD_BIN = nodePath.resolve(import.meta.dirname, "../../../zig-out-linux/bin/sfsd")

function xdrPad(len: number): number {
  return (len + 3) & ~3
}
function u32be(v: number): Buffer {
  const b = Buffer.alloc(4)
  b.writeUInt32BE(v >>> 0, 0)
  return b
}
function u64be(v: bigint): Buffer {
  const b = Buffer.alloc(8)
  b.writeBigUInt64BE(v, 0)
  return b
}
function xdrOpaque(data: Buffer | string): Buffer {
  const raw = typeof data === "string" ? Buffer.from(data) : data
  const pad = xdrPad(raw.length) - raw.length
  return Buffer.concat([u32be(raw.length), raw, Buffer.alloc(pad)])
}
function authSysCred(): Buffer {
  const uid = typeof process.getuid === "function" ? process.getuid() : 0
  const gid = typeof process.getgid === "function" ? process.getgid() : 0
  const body = Buffer.concat([
    u32be(0), // stamp
    xdrOpaque("localhost"), // machinename
    u32be(uid),
    u32be(gid),
    u32be(0) // aux gids
  ])
  return Buffer.concat([u32be(1), xdrOpaque(body)])
}
function rpcCall(xid: number, prog: number, vers: number, proc: number, args: Buffer[]): Buffer {
  const body = Buffer.concat([
    u32be(xid),
    u32be(0),
    u32be(2),
    u32be(prog),
    u32be(vers),
    u32be(proc),
    authSysCred(),
    u32be(0),
    u32be(0),
    ...args
  ])
  const mark = u32be((body.length | 0x80000000) >>> 0)
  return Buffer.concat([mark, body])
}

export class LiveNfsClient {
  private readonly sock: nodeNet.Socket
  private readonly nfsExport: string
  private buf: Buffer = Buffer.alloc(0)
  private xid = 1
  private pending: { resolve: (pkt: Buffer) => void; reject: (err: Error) => void } | null = null
  private failure: Error | null = null

  private constructor(sock: nodeNet.Socket, nfsExport: string) {
    this.sock = sock
    this.nfsExport = nfsExport
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk])
      if (this.buf.length >= 4) {
        const mark = this.buf.readUInt32BE(0)
        const len = mark & 0x7fffffff
        if (this.buf.length >= 4 + len) {
          const pkt = this.buf.subarray(4, 4 + len)
          this.buf = this.buf.subarray(4 + len)
          const cb = this.pending
          this.pending = null
          if (cb) cb.resolve(pkt)
        }
      }
    })
    sock.on("error", (err) => this.fail(err))
    sock.on("close", () => this.fail(new Error("NFS connection closed")))
  }

  private fail(err: Error): void {
    this.failure ??= err
    const cb = this.pending
    this.pending = null
    if (cb) cb.reject(this.failure)
  }

  static connect(daemon: Pick<SpawnedSfsd, "nfsPort" | "nfsExport">): Promise<LiveNfsClient> {
    return new Promise((resolve, reject) => {
      const sock = nodeNet.createConnection({ host: "127.0.0.1", port: daemon.nfsPort }, () => resolve(new LiveNfsClient(sock, daemon.nfsExport)))
      sock.once("error", reject)
    })
  }

  close(): void {
    this.sock.destroy()
  }

  call(prog: number, vers: number, proc: number, args: Buffer[]): Promise<Buffer> {
    if (this.failure !== null) return Promise.reject(this.failure)
    if (this.pending !== null) return Promise.reject(new Error("NFS call already pending"))
    const id = this.xid++
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject }
      this.sock.write(rpcCall(id, prog, vers, proc, args))
    })
  }

  async mountRoot(): Promise<Buffer> {
    const rep = await this.call(100005, 3, 1, [xdrOpaque(this.nfsExport)])
    const status = rep.readUInt32BE(24)
    if (status !== 0) throw new Error(`MOUNT failed: ${status}`)
    const fhLen = rep.readUInt32BE(28)
    return rep.subarray(32, 32 + fhLen)
  }

  async lookup(dirFh: Buffer, name: string): Promise<{ status: number; fh: Buffer }> {
    const rep = await this.call(100003, 3, 3, [xdrOpaque(dirFh), xdrOpaque(name)])
    const status = rep.readUInt32BE(24)
    if (status !== 0) return { status, fh: Buffer.alloc(0) }
    const fhLen = rep.readUInt32BE(28)
    return { status: 0, fh: rep.subarray(32, 32 + fhLen) }
  }

  async read(fh: Buffer): Promise<{ status: number; data: Buffer }> {
    const rep = await this.call(100003, 3, 6, [xdrOpaque(fh), u64be(0n), u32be(1024 * 1024)])
    const status = rep.readUInt32BE(24)
    if (status !== 0) return { status, data: Buffer.alloc(0) }
    let off = 28
    if (rep.readUInt32BE(off) === 1) off += 4 + 84
    else off += 4
    off += 8
    const len = rep.readUInt32BE(off)
    off += 4
    return { status: 0, data: rep.subarray(off, off + len) }
  }

  async create(dirFh: Buffer, name: string, mode = 0o644): Promise<{ status: number; fh: Buffer }> {
    const rep = await this.call(100003, 3, 8, [
      xdrOpaque(dirFh),
      xdrOpaque(name),
      u32be(0),
      u32be(1),
      u32be(mode),
      u32be(0),
      u32be(0),
      u32be(0),
      u32be(0),
      u32be(0)
    ])
    const status = rep.readUInt32BE(24)
    if (status !== 0) return { status, fh: Buffer.alloc(0) }
    const fhPresent = rep.readUInt32BE(28)
    if (fhPresent !== 1) return { status: 0, fh: Buffer.alloc(0) }
    const fhLen = rep.readUInt32BE(32)
    return { status: 0, fh: rep.subarray(36, 36 + fhLen) }
  }

  async mkdir(dirFh: Buffer, name: string, mode = 0o755): Promise<{ status: number; fh: Buffer }> {
    const rep = await this.call(100003, 3, 9, [
      xdrOpaque(dirFh),
      xdrOpaque(name),
      u32be(1),
      u32be(mode),
      u32be(0),
      u32be(0),
      u32be(0),
      u32be(0),
      u32be(0)
    ])
    const status = rep.readUInt32BE(24)
    if (status !== 0) return { status, fh: Buffer.alloc(0) }
    const fhLen = rep.readUInt32BE(32)
    return { status: 0, fh: rep.subarray(36, 36 + fhLen) }
  }

  async write(fh: Buffer, offset: bigint, data: Buffer | string): Promise<number> {
    const raw = typeof data === "string" ? Buffer.from(data) : data
    const rep = await this.call(100003, 3, 7, [
      xdrOpaque(fh),
      u64be(offset),
      u32be(raw.length),
      u32be(2),
      xdrOpaque(raw)
    ])
    return rep.readUInt32BE(24)
  }

  async readdir(dirFh: Buffer): Promise<string[]> {
    const rep = await this.call(100003, 3, 16, [
      xdrOpaque(dirFh),
      u64be(0n),
      u64be(0n),
      u32be(65536)
    ])
    const status = rep.readUInt32BE(24)
    if (status !== 0) throw new Error(`READDIR failed: ${status}`)
    let off = 28
    if (rep.readUInt32BE(off) === 1) off += 4 + 84
    else off += 4
    off += 8
    const names: string[] = []
    while (rep.readUInt32BE(off) === 1) {
      off += 4
      off += 8
      const nlen = rep.readUInt32BE(off)
      off += 4
      names.push(rep.subarray(off, off + nlen).toString("utf8"))
      off += xdrPad(nlen)
      off += 8
    }
    return names
  }
}

export interface SpawnedSfsd {
  readonly proc: nodeChild.ChildProcess
  readonly nfsPort: number
  /** The path to ask MOUNT for. Random in each run. */
  readonly nfsExport: string
  readonly ctlPort: number
  readonly ctlUrl: string
  readonly hydratedOverlayEntries: number
  stop(): Promise<void>
}

export function spawnSfsd(opts: {
  readonly hubUrl: string
  readonly actor: string
  readonly token?: string | undefined
  readonly sandboxId: string
  readonly cacheDir: string
  readonly overlayDir?: string | undefined
  readonly cacheMaxBytes?: number | undefined
  readonly binPath?: string | undefined
}): Promise<SpawnedSfsd> {
  return new Promise((resolve, reject) => {
    const args = [
      "daemon",
      "--hub",
      opts.hubUrl,
      "--actor",
      opts.actor,
      "--sandbox",
      opts.sandboxId,
      "--cache",
      opts.cacheDir,
      "--nfs-port",
      "0",
      "--ctl-port",
      "0"
    ]
    if (opts.overlayDir !== undefined) args.push("--overlay-dir", opts.overlayDir)
    if (opts.cacheMaxBytes !== undefined) args.push("--cache-max-bytes", String(opts.cacheMaxBytes))
    const proc = nodeChild.spawn(opts.binPath ?? SFSD_BIN, args, {
      env: opts.token === undefined ? process.env : { ...process.env, SFS_TOKEN: opts.token }
    })
    let stdout = ""
    let stderr = ""
    let settled = false
    proc.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8")
      const nl = stdout.indexOf("\n")
      if (!settled && nl !== -1) {
        settled = true
        const ready = JSON.parse(stdout.slice(0, nl)) as {
          nfsPort: number
          nfsExport: string
          ctlPort: number
          hydratedOverlayEntries: number
        }
        resolve({
          proc,
          nfsPort: ready.nfsPort,
          nfsExport: ready.nfsExport,
          ctlPort: ready.ctlPort,
          ctlUrl: `http://127.0.0.1:${ready.ctlPort}`,
          hydratedOverlayEntries: ready.hydratedOverlayEntries,
          stop: () =>
            new Promise<void>((res) => {
              if (proc.exitCode !== null) return res()
              proc.once("exit", () => res())
              proc.kill("SIGTERM")
              setTimeout(() => {
                if (proc.exitCode === null) proc.kill("SIGKILL")
                res()
              }, 2000)
            })
        })
      }
    })
    proc.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8")
    })
    proc.once("error", (err) => {
      if (!settled) {
        settled = true
        reject(new Error(`failed to start sfsd: ${err.message}`))
      }
    })
    proc.once("exit", (code) => {
      if (!settled) {
        settled = true
        reject(new Error(`sfsd exited early (${code}): ${stderr}`))
      }
    })
  })
}
