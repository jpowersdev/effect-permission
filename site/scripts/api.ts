// Writes the API reference pages from the JSDoc model that `pnpm jsdocs`
// writes to ../.data/jsdocs.json: one page per module, exports grouped by
// @category, following effect.website and effect-office.
import * as cp from "node:child_process"
import * as fs from "node:fs"
import * as path from "node:path"

const root = path.resolve(import.meta.dirname, "..", "..")
const out = path.resolve(import.meta.dirname, "..", "src", "content", "docs", "api")
const dprintBin = path.join(root, "node_modules", ".bin", "dprint")
const dprintConfig = path.resolve(import.meta.dirname, "dprint.api.json")
const base = "/effect-permission/api"
const repo = "https://github.com/jpowersdev/effect-permission/blob/main"
const pkg = "@jpowersdev/effect-permission"
const srcDir = "packages/permission/src"

interface Description {
  readonly short: string
  readonly whenToUse: string | null
  readonly details: string | null
  readonly gotchas: string | null
}

interface Api {
  readonly kind: "root-declaration" | "namespace" | "namespace-declaration" | "member"
  readonly moduleName: string
  readonly apiName: string
  readonly localName: string
  readonly signature: string | null
  readonly parentApiName: string | null
  readonly source: { readonly file: string; readonly range: readonly [number, number] }
  readonly description: Description
  readonly examples: ReadonlyArray<{ readonly title: string; readonly body: string | null; readonly code: string }>
  readonly tags: {
    readonly category: string | null
    readonly since: string | null
    readonly stability: string | null
    readonly deprecated: string | null
    readonly default: string | null
  }
  readonly see: ReadonlyArray<{ readonly text: string }>
  readonly importGuidance: { readonly importDeclaration: string; readonly usage: string } | null
}

interface Model {
  readonly files: ReadonlyArray<{
    readonly file: string
    readonly moduleJSDoc: { readonly raw: string } | null
  }>
  readonly apis: ReadonlyArray<Api>
}

const modelPath = path.join(root, ".data", "jsdocs.json")
if (!fs.existsSync(modelPath)) {
  console.error(`${modelPath} is missing. Run \`pnpm jsdocs\` in the repository root first.`)
  process.exit(1)
}
const model: Model = JSON.parse(fs.readFileSync(modelPath, "utf8"))

const isPublicModule = (moduleName: string): boolean => moduleName.startsWith(`${pkg}/`)
const pageOf = (moduleName: string): string => moduleName.slice(pkg.length + 1)
const urlPathOf = (moduleName: string): string => pageOf(moduleName).toLowerCase()
const shortName = (moduleName: string): string => moduleName.slice(moduleName.lastIndexOf("/") + 1)

const modules = [
  ...new Set(
    model.apis
      .filter((api) => api.kind === "root-declaration" && isPublicModule(api.moduleName))
      .map((api) => api.moduleName)
  )
].sort((a, b) => a.localeCompare(b))

const anchors = new Map<string, string>()
const byModule = new Map<string, Map<string, Array<Api>>>()
for (const moduleName of modules) {
  const categories = new Map<string, Array<Api>>()
  for (const api of model.apis) {
    if (api.kind !== "root-declaration" || api.moduleName !== moduleName) continue
    const category = api.tags.category ?? "other"
    categories.set(category, [...(categories.get(category) ?? []), api])
  }
  const sorted = new Map([...categories].sort(([a], [b]) => a.localeCompare(b)))
  for (const apis of sorted.values()) apis.sort((a, b) => a.apiName.localeCompare(b.apiName))
  byModule.set(moduleName, sorted)
  const seen = new Map<string, number>()
  const slug = (text: string) => {
    const s = text.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/\s/g, "-")
    const n = seen.get(s) ?? 0
    seen.set(s, n + 1)
    return n === 0 ? s : `${s}-${n}`
  }
  for (const [category, apis] of sorted) {
    slug(category)
    for (const api of apis) anchors.set(`${moduleName}.${api.apiName}`, slug(api.apiName))
  }
}

const urlOf = (moduleName: string, apiName: string): string | undefined => {
  const anchor = anchors.get(`${moduleName}.${apiName}`)
  return anchor === undefined ? undefined : `${base}/${urlPathOf(moduleName)}/#${anchor}`
}

const link = (text: string, moduleName: string): string =>
  text.replace(
    /(?<!\[)`([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?`(?!\])/g,
    (whole, first: string, second?: string) => {
      const target = modules.find((m) => shortName(m) === first)
      if (target !== undefined) {
        const url = second === undefined ? `${base}/${urlPathOf(target)}/` : urlOf(target, second)
        if (url !== undefined) return `[${whole}](${url})`
      }
      if (second === undefined) {
        const url = urlOf(moduleName, first)
        if (url !== undefined) return `[${whole}](${url})`
      }
      return whole
    }
  )

const resolveJsdocLinks = (text: string): string =>
  text.replace(/\{@link\s+([^\s}]+)(?:\s+([^}]+))?\}/g, (_whole, target: string, label?: string) => {
    const clean = target.replace(/^["']|["']$/g, "")
    return label ? `${label.trim()} (\`${clean}\`)` : `\`${clean}\``
  })

const moduleProse = (raw: string): string =>
  resolveJsdocLinks(
    raw
      .replace(/^\/\*\*\s*\n?/, "")
      .replace(/\s*\*\/\s*$/, "")
      .split("\n")
      .map((line) => line.replace(/^\s*\* ?/, ""))
      .filter((line) => !line.startsWith("@"))
      .join("\n")
      .trim()
  )

const lineOf = (file: string, offset: number): number =>
  fs.readFileSync(path.join(root, file), "utf8").slice(0, offset).split("\n").length

const yaml = (text: string): string => JSON.stringify(text.replace(/\s+/g, " "))

const firstSentence = (text: string): string => {
  const flat = text.replace(/\s+/g, " ").replace(/`/g, "")
  const end = flat.search(/[.:](\s|$)/)
  return end === -1 ? flat : `${flat.slice(0, end)}.`
}

const formatBatch = (snippets: ReadonlyArray<string>, virtualFile: string): ReadonlyArray<string> => {
  if (snippets.length === 0 || !fs.existsSync(dprintBin)) return snippets
  const marker = (i: number) => `// __EP_FMT_${i}__`
  const joined = snippets.map((code, i) => `${marker(i)}\n${code}`).join("\n\n")
  try {
    const formatted = cp.execFileSync(
      dprintBin,
      ["fmt", "--stdin", virtualFile, "--config", dprintConfig],
      { input: joined, encoding: "utf8", cwd: root }
    )
    const parts = formatted.split(/^\/\/ __EP_FMT_(\d+)__\n/m)
    if ((parts.length - 1) / 2 === snippets.length) {
      return snippets.map((_, i) => parts[i * 2 + 2].trim())
    }
  } catch {
    // Fall back to formatting individually if any snippet isn't valid standalone TS
  }
  return snippets.map((code) => {
    try {
      return cp.execFileSync(
        dprintBin,
        ["fmt", "--stdin", virtualFile, "--config", dprintConfig],
        { input: code, encoding: "utf8", cwd: root }
      ).trim()
    } catch {
      return code
    }
  })
}

const formattedSignatures = new Map<Api, string>()
const formattedExamples = new Map<Api["examples"][number], string>()
{
  const rootApis = model.apis.filter((api) => api.kind === "root-declaration" && isPublicModule(api.moduleName))
  const withSig = rootApis.filter((api) => api.signature !== null)
  const sigOut = formatBatch(withSig.map((api) => api.signature!), "api.d.ts")
  withSig.forEach((api, i) => formattedSignatures.set(api, sigOut[i]))

  const allExamples = rootApis.flatMap((api) => api.examples)
  const exOut = formatBatch(allExamples.map((ex) => ex.code), "examples.ts")
  allExamples.forEach((ex, i) => formattedExamples.set(ex, exOut[i]))
}

const renderApi = (api: Api): string => {
  const parts: Array<string> = []
  const name = api.tags.deprecated === null ? api.apiName : `~~${api.apiName}~~`
  parts.push(`### ${name}`)
  if (api.tags.deprecated !== null) {
    parts.push(`:::caution[Deprecated]\n${link(api.tags.deprecated, api.moduleName)}\n:::`)
  }
  const signature = formattedSignatures.get(api) ?? api.signature
  if (signature !== null) {
    const spaced = signature.replace(/\n+(?=declare function )/g, "\n\n")
    parts.push("```ts wrap\n" + spaced + "\n```")
  }
  parts.push(link(api.description.short, api.moduleName))
  const sections: ReadonlyArray<[string, string | null]> = [
    ["When to use", api.description.whenToUse],
    ["Details", api.description.details],
    ["Gotchas", api.description.gotchas]
  ]
  for (const [title, text] of sections) {
    if (text !== null) parts.push(`**${title}**\n\n${link(text, api.moduleName)}`)
  }
  for (const example of api.examples) {
    parts.push(`**Example** (${example.title})`)
    if (example.body !== null) parts.push(link(example.body, api.moduleName))
    parts.push("```ts\n" + (formattedExamples.get(example) ?? example.code) + "\n```")
  }
  const members = model.apis.filter(
    (member) => member.kind === "member" && member.moduleName === api.moduleName && member.parentApiName === api.apiName
  )
  if (members.length > 0) {
    parts.push(
      "**Members**\n\n" +
        members
          .map((member) => {
            const text = [member.description.short, member.description.details, member.description.gotchas]
              .filter((t): t is string => t !== null && t !== "")
              .join(" ")
              .replace(/\s+/g, " ")
            const fallback = member.tags.default === null ? "" : ` Defaults to \`${member.tags.default}\`.`
            return `- \`${member.localName}\`${text === "" ? "" : `: ${link(text, api.moduleName)}`}${fallback}`
          })
          .join("\n")
    )
  }
  if (api.see.length > 0) {
    parts.push(
      "**See also**\n\n" + api.see.map((see) => `- ${link(see.text.replace(/\s+/g, " "), api.moduleName)}`).join("\n")
    )
  }
  const line = lineOf(api.source.file, api.source.range[0])
  parts.push(`<small>Since ${api.tags.since ?? "?"} · [Source](${repo}/${api.source.file}#L${line})</small>`)
  return parts.join("\n\n")
}

fs.rmSync(out, { recursive: true, force: true })

const formatCategory = (category: string): string => category.replace(/\b\w/g, (c) => c.toUpperCase())

const indexRows: Array<string> = []
modules.forEach((moduleName, order) => {
  const file = model.files.find((f) => f.file === `${srcDir}/${pageOf(moduleName)}.ts`)
  const prose = file?.moduleJSDoc ? moduleProse(file.moduleJSDoc.raw) : ""
  const first = model.apis.find((api) => api.moduleName === moduleName && api.importGuidance !== null)
  const importLine = first?.importGuidance?.importDeclaration ??
    `import { ${shortName(moduleName)} } from "${pkg}"`
  const categories = byModule.get(moduleName)!
  const body = [
    "---",
    `title: ${shortName(moduleName)}`,
    `description: ${yaml(firstSentence(prose))}`,
    `sidebar:\n  order: ${order + 1}`,
    "---",
    "",
    link(prose, moduleName),
    "",
    "<div class=\"api-import\">",
    "",
    "```ts\n" + importLine + "\n```",
    "",
    "</div>",
    "",
    ...[...categories].flatMap(([category, apis]) => [
      `## ${formatCategory(category)}`,
      "",
      ...apis.flatMap((api) => [renderApi(api), ""])
    ])
  ].join("\n")
  const target = path.join(out, `${pageOf(moduleName)}.md`)
  fs.mkdirSync(path.dirname(target), { recursive: true })
  fs.writeFileSync(target, body)
  const count = [...categories.values()].reduce((n, apis) => n + apis.length, 0)
  indexRows.push(
    `| [${shortName(moduleName)}](${base}/${urlPathOf(moduleName)}/) | ${count} | ${firstSentence(prose)} |`
  )
})

fs.writeFileSync(
  path.join(out, "index.md"),
  [
    "---",
    "title: API reference",
    `description: "Every export of ${pkg}, generated from its JSDoc."`,
    "sidebar:\n  order: 0\n  label: Overview",
    "tableOfContents: false",
    "---",
    "",
    `### \`${pkg}\``,
    "",
    "| Module | Exports | |",
    "| --- | --- | --- |",
    ...indexRows,
    ""
  ].join("\n")
)

console.log(`Wrote ${modules.length} module pages to ${path.relative(root, out)}`)
