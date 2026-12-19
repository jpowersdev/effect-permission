import { defineConfig, mergeConfig, type ViteUserConfig } from "vitest/config"

const exclude = [
  "**/.*/**",
  "**/node_modules/**",
  "**/dist/**",
  "**/typetest/**",
  "**/*.d.ts",
  "**/*.config.*",
  "**/vitest.*"
]

const shared: ViteUserConfig = {
  resolve: {
    tsconfigPaths: true
  },
  test: {
    exclude,
    passWithNoTests: true,
    sequence: {
      concurrent: true
    },
    include: ["test/**/*.test.ts"]
  }
}

const project = (name: string, directory: string, config: ViteUserConfig = {}) =>
  mergeConfig(shared, mergeConfig({ root: directory, test: { name } }, config))

export default defineConfig({
  test: {
    passWithNoTests: true,
    projects: [
      project("@jpowersdev/effect-permission", "packages/permission"),
      project("@jpowersdev/effect-permission-sql", "packages/sql"),
      project("@examples/rpc-app", "examples/rpc-app"),
      project("@examples/http-api", "examples/http-api")
    ]
  }
})
