import preset, { vitestTestOverride } from "@jpowersdev/effect-library-kit/oxlint"
import { defineConfig, type OxlintConfig } from "oxlint"

const testRules = vitestTestOverride.overrides?.[0]?.rules

const config: OxlintConfig = defineConfig({
  extends: [preset, vitestTestOverride],
  ignorePatterns: ["**/dist/**", "node_modules", "site"],
  overrides: [
    {
      files: ["packages/*/src/**"],
      excludeFiles: ["packages/*/src/internal/**", "packages/*/src/index.ts", "packages/*/src/**/index.ts"],
      rules: {
        "effecttsgo/api-stability-leak": "error"
      }
    },
    {
      files: ["packages/*/test/**", "examples/*/test/**"],
      rules: {
        ...testRules
      }
    },
    {
      files: ["packages/*/typetest/**"],
      rules: {
        ...testRules,
        "effecttsgo/floating-effect": "off",
        "effecttsgo/unnecessary-effect-gen": "off",
        "typescript/unbound-method": "off"
      }
    },
    {
      files: ["scripts/**"],
      rules: {
        "effecttsgo/global-json": "off",
        "effecttsgo/strict-boolean-expressions": "off"
      }
    }
  ]
})

export default config
