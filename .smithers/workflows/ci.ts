import { Flow } from "@smthrs/flow"
import { Node } from "@smthrs/plan"
import { CiJob } from "@smthrs/sandbox"
import { Schema } from "effect"

// The checks of .github/workflows/ci.yml and verify.yml. The job image has no Zig or Z3, so each job installs the
// hash-pinned ones in scripts/ci-requirements.txt. A missing tool fails the job; nothing is skipped.
const toolchain = {
  name: "toolchain",
  run: "python3 -m pip install --quiet --disable-pip-version-check --no-deps --only-binary :all: --require-hashes --target .ci-env -r scripts/ci-requirements.txt && .ci-env/ziglang/zig version && .ci-env/bin/z3 --version",
  timeoutSeconds: 300
}
const env = 'export PATH="$PWD/.ci-env/ziglang:$PWD/.ci-env/bin:$PATH" && '
const pnpm = "cd sdk/effect && npx --yes pnpm@12.30.1 "

// One job, since the CLI and SDK tests read the binaries and the WASM core built before them.
const zigAndSdk = CiJob.make("zig-and-sdk", {
  steps: [
    toolchain,
    { name: "zig-fmt", run: env + "zig fmt --check src build.zig" },
    { name: "build", run: env + "zig build && zig build wasm", timeoutSeconds: 600 },
    {
      name: "build-linux-musl",
      run: env + "zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-linux",
      timeoutSeconds: 600
    },
    { name: "test", run: env + "zig build test", timeoutSeconds: 600 },
    { name: "fuzz", run: env + "zig build fuzz", timeoutSeconds: 600 },
    { name: "bench", run: env + "zig build bench", timeoutSeconds: 600 },
    {
      name: "cli",
      run: "node scripts/test-http-completion.mjs zig-out/bin/sfs && node scripts/test-verified-commit.mjs zig-out/bin/sfs && node scripts/test-daemon.mjs zig-out/bin/sfs",
      timeoutSeconds: 300
    },
    { name: "sdk-install", run: pnpm + "install --frozen-lockfile", timeoutSeconds: 300 },
    {
      name: "sdk",
      run: `(${pnpm}run check:unit) && (${pnpm}run build) && (${pnpm}run test:unit)`,
      timeoutSeconds: 600
    }
  ]
})

const models = CiJob.make("models", {
  steps: [
    toolchain,
    { name: "memory-audit", run: "python3 scripts/check-memory-audit.py" },
    { name: "smt", run: env + "python3 verify/smt/run_smt_suite.py", timeoutSeconds: 600 }
  ]
})

export default Flow.make("ci", {
  description: "Build, test, fuzz and benchmark sfs in Zig, check its SMT models and memory audit, and test the SDK.",
  capabilities: ["sandbox:job"],
  modelInvocable: false,
  payload: {
    run: Schema.String,
    repo: Schema.String,
    sha: Schema.String,
    ref: Schema.String,
    event: Schema.String
  },
  success: Schema.Struct({ zigAndSdk: CiJob.Result, models: CiJob.Result }),
  body: (run) => Node.all({ zigAndSdk: zigAndSdk.call(run), models: models.call(run) })
})
