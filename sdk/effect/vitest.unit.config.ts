import vibelang from "vibelang-vite"
import { configDefaults, defineConfig } from "vitest/config"

export default defineConfig({
  plugins: [vibelang({ project: "tsconfig.unit.json" })],
  test: {
    environment: "node",
    testTimeout: 30_000,
    hookTimeout: 30_000,
    include: [...configDefaults.include, "test/**/*.test.vibe"],
    exclude: [...configDefaults.exclude, "test/e2e.test.vibe"]
  }
})
