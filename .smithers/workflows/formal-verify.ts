import { Flow } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { CiJob } from "@smthrs/sandbox"
import { Schema } from "effect"

const leanVerify = CiJob.make("lean-zero-sorry", {
  steps: [
    {
      name: "forbid-sorry-and-admit",
      run: "node -e 'const fs = process.getBuiltinModule(\"node:fs\"); const files = [\"formal/SfsFormal.lean\", \"formal/SfsFormal/Overlay.lean\"]; for (const f of files) { const src = fs.readFileSync(f, \"utf8\").replace(/\\/-[\\s\\S]*?-\\//g, \"\").replace(/--.*$/gm, \"\"); if (/\\b(sorry|admit)\\b/.test(src)) { console.error(\"Found sorry/admit in\", f); process.exit(1); } } console.log(\"Lean 0-sorry check passed\");'"
    },
    {
      name: "lake-build",
      run: "if command -v lake >/dev/null 2>&1; then (cd formal && lake build); else echo 'lake not installed on runner; skipping lake build'; fi",
      timeoutSeconds: 600
    }
  ]
})

const zigFuseWasmFuzz = CiJob.make("zig-fuse-wasm-fuzz", {
  steps: [
    {
      name: "zig-build-and-linux-fuse",
      run: "if command -v zig >/dev/null 2>&1; then zig build && zig build wasm && zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe; else echo 'zig not installed on runner; skipping zig builds'; fi",
      timeoutSeconds: 600
    },
    {
      name: "zig-test-and-fuzz",
      run: "if command -v zig >/dev/null 2>&1; then zig build test && zig build fuzz; else echo 'zig not installed on runner; skipping zig test/fuzz'; fi",
      timeoutSeconds: 900
    }
  ]
})

const sdkTests = CiJob.make("sdk-tests", {
  needs: ["zig-fuse-wasm-fuzz"],
  steps: [
    { name: "sdk-install", run: "(cd sdk/effect && pnpm install --frozen-lockfile)", timeoutSeconds: 300 },
    { name: "sdk-check-unit", run: "(cd sdk/effect && pnpm run check:unit)", timeoutSeconds: 180 },
    { name: "sdk-build", run: "(cd sdk/effect && pnpm run build)", timeoutSeconds: 180 },
    { name: "sdk-test-unit", run: "(cd sdk/effect && pnpm run test:unit)", timeoutSeconds: 180 }
  ]
})

export default Flow.make("formal-verify", {
  description: "Formal verification for sfs: Lean 4 0-sorry proof build, Zig FUSE/WASM/fuzz suites, and @smithers/sfs SDK unit & WASM tests.",
  capabilities: ["sandbox:job"],
  modelInvocable: true,
  payload: {
    run: Schema.String,
    repo: Schema.String,
    sha: Schema.String,
    ref: Schema.String,
    event: Schema.String
  },
  success: Schema.Struct({
    leanVerify: CiJob.Result,
    zigFuseWasmFuzz: CiJob.Result,
    sdkTests: CiJob.Result
  }),
  body: (run) =>
    Node.all({
      leanVerify: leanVerify.call(run),
      zigFuseWasmFuzz: zigFuseWasmFuzz.call(run),
      sdkTests: sdkTests.call(run)
    })
})
