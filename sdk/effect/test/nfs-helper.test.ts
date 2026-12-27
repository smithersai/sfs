import * as nodeNet from "node:net"
import * as nodePath from "node:path"
import { describe, expect, it } from "vitest"
import { LiveNfsClient, spawnSfsd } from "./nfs-helper.ts"

describe("E2E helper failure reporting", () => {
  it("rejects when the sfsd binary cannot be started", async () => {
    await expect(
      spawnSfsd({
        hubUrl: "http://127.0.0.1:1",
        actor: "test",
        sandboxId: "test",
        cacheDir: "unused",
        binPath: nodePath.join(import.meta.dirname, "no-such-sfsd")
      })
    ).rejects.toThrow(/failed to start sfsd/)
  }, 5_000)

  it("rejects pending and later calls when the connection is lost", async () => {
    const server = nodeNet.createServer((socket) => {
      socket.on("error", () => undefined)
      socket.once("data", () => socket.destroy())
    })
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
    const { port } = server.address() as nodeNet.AddressInfo
    try {
      const nfs = await LiveNfsClient.connect({ nfsPort: port, nfsExport: "/" })
      const first = nfs.mountRoot()
      await expect(nfs.mountRoot()).rejects.toThrow(/already pending/)
      await expect(first).rejects.toThrow()
      await expect(nfs.mountRoot()).rejects.toThrow()
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()))
    }
  }, 5_000)
})
