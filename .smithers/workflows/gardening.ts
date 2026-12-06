import { Flow } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { CiJob } from "@smthrs/sandbox"
import { Schema } from "effect"

const promptCheck = CiJob.make("gardening-prompt", {
  steps: [
    {
      name: "verify-prompt",
      run: "test -s .smithers/prompts/gardening.md && head -n 5 .smithers/prompts/gardening.md"
    }
  ]
})

const leanFormal = CiJob.make("lean-formal-check", {
  steps: [
    {
      name: "forbid-sorry",
      run: "node -e 'const fs = process.getBuiltinModule(\"node:fs\"); const files = [\"formal/SfsFormal.lean\", \"formal/SfsFormal/Overlay.lean\"]; for (const f of files) { const src = fs.readFileSync(f, \"utf8\").replace(/\\/-[\\s\\S]*?-\\//g, \"\").replace(/--.*$/gm, \"\"); if (/\\b(sorry|admit)\\b/.test(src)) { console.error(\"Found sorry/admit in\", f); process.exit(1); } } console.log(\"Lean 0-sorry check passed\");'"
    },
    {
      name: "lake-build",
      run: "if command -v lake >/dev/null 2>&1; then (cd formal && lake build); else echo 'lake not installed on runner; skipping lake build'; fi",
      timeoutSeconds: 600
    }
  ]
})

const zigCore = CiJob.make("zig-core", {
  steps: [
    {
      name: "zig-build-wasm-test",
      run: "if command -v zig >/dev/null 2>&1; then zig fmt --check src build.zig && zig build && zig build wasm && zig build test; else echo 'zig not installed on runner; skipping zig build/test'; fi",
      timeoutSeconds: 600
    }
  ]
})

const sdkUnit = CiJob.make("sdk-unit", {
  needs: ["zig-core"],
  steps: [
    { name: "sdk-install", run: "(cd sdk/effect && pnpm install --frozen-lockfile)", timeoutSeconds: 300 },
    { name: "sdk-check-build-test", run: "(cd sdk/effect && pnpm run check:unit && pnpm run build && pnpm run test:unit)", timeoutSeconds: 300 }
  ]
})

export default Flow.make("gardening", {
  description: "Daily sfs gardening: verify prompt, Lean 0-sorry formal proofs, Zig build/WASM/tests, and @smithers/sfs SDK unit tests.",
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
    promptCheck: CiJob.Result,
    leanFormal: CiJob.Result,
    zigCore: CiJob.Result,
    sdkUnit: CiJob.Result
  }),
  body: (run) =>
    Node.all({
      promptCheck: promptCheck.call(run),
      leanFormal: leanFormal.call(run),
      zigCore: zigCore.call(run),
      sdkUnit: sdkUnit.call(run)
    })
})
