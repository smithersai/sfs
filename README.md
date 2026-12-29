# SFS

SFS gives each coding agent a writable copy of a project while sharing unchanged files.

## Try it

From the repo root, run this [in-memory example](docs/copies.zig) with Zig 0.17.1 on macOS or Linux.

```sh
zig run --dep sfs -Mroot=docs/copies.zig -Msfs=src/core/mod.zig
```

Both copies read `message.txt`. Only the second changes it.

```text
Before  hello / hello
After   hello / goodbye
Source reads  1
Export  message.txt = goodbye
```

## Use it

Follow the [local setup](docs/copies.md#try-two-local-copies) for NFS on macOS or FUSE on Linux.
Use `sfs copy` to capture a folder once, then fork a copy for each agent.

Copies last one daemon session. Run `sfs changes` before stopping it.
Check the export for ignored files before sharing it.

[Build and operations](docs/operations.md) · [How it works](docs/architecture.md) · [MIT license](LICENSE)
