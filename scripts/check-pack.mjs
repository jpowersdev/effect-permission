// Packs both built packages and uses them from fresh npm projects, the way an
// app installing them from npm would: type-checks consumers against the
// published declarations and runs them against the published JavaScript.
import { execFileSync } from "node:child_process"
import * as Fs from "node:fs"
import * as Os from "node:os"
import * as Path from "node:path"

const root = Path.resolve(import.meta.dirname, "..")
const rootPkg = JSON.parse(Fs.readFileSync(Path.join(root, "package.json"), "utf8"))
const permissionDir = Path.join(root, "packages/permission")
const sqlDir = Path.join(root, "packages/sql")
const permissionPkg = JSON.parse(Fs.readFileSync(Path.join(permissionDir, "package.json"), "utf8"))
const sqlPkg = JSON.parse(Fs.readFileSync(Path.join(sqlDir, "package.json"), "utf8"))

const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] })

const tsconfig = JSON.stringify({
  compilerOptions: {
    target: "ES2022",
    module: "NodeNext",
    strict: true,
    exactOptionalPropertyTypes: true,
    declaration: true,
    emitDeclarationOnly: true,
    types: []
  },
  include: ["consumer.ts"]
})

const dir = Fs.mkdtempSync(Path.join(Os.tmpdir(), "effect-permission-dist-"))
try {
  const packDir = Path.join(dir, "tarballs")
  Fs.mkdirSync(packDir, { recursive: true })

  // `--ignore-scripts`, so `prepack` doesn't rebuild what was just built and checked
  const permissionPacked = JSON.parse(
    run("pnpm", ["pack", "--json", "--ignore-scripts", "--pack-destination", packDir], permissionDir)
  )
  const sqlPacked = JSON.parse(
    run("pnpm", ["pack", "--json", "--ignore-scripts", "--pack-destination", packDir], sqlDir)
  )

  const permissionTarball = Path.basename(permissionPacked.filename)
  const sqlTarball = Path.basename(sqlPacked.filename)

  // 1. Standalone core package consumer (zero SQL dependencies)
  const coreConsumerDir = Path.join(dir, "consumer-core")
  Fs.mkdirSync(coreConsumerDir, { recursive: true })
  Fs.writeFileSync(
    Path.join(coreConsumerDir, "package.json"),
    JSON.stringify({
      name: "consumer-core",
      private: true,
      type: "module",
      dependencies: {
        [permissionPkg.name]: `file:../tarballs/${permissionTarball}`,
        effect: rootPkg.devDependencies.effect
      }
    })
  )
  Fs.writeFileSync(Path.join(coreConsumerDir, "tsconfig.json"), tsconfig)
  Fs.writeFileSync(
    Path.join(coreConsumerDir, "consumer.ts"),
    `import { Context, Effect, Schema } from "effect"
import * as PermissionPkg from "${permissionPkg.name}"
import { Authorizer, Condition, Permission, PermissionMap, PermissionMiddleware, Principal, Relation } from "${permissionPkg.name}"
import * as PermissionError from "${permissionPkg.name}/PermissionError"
import * as PermissionMapSubpath from "${permissionPkg.name}/PermissionMap"

if ("PermissionSql" in PermissionPkg) {
  throw new Error("core package unexpectedly exported PermissionSql")
}
const internalRefSpecifier: string = "${permissionPkg.name}/internal/ref"
try {
  await import(internalRefSpecifier)
  throw new Error("internal/ref should not be importable")
} catch (err) {
  if (typeof err !== "object" || err === null || !("code" in err) || err.code !== "ERR_PACKAGE_PATH_NOT_EXPORTED") {
    throw err
  }
}

export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly isAdmin: boolean }>
>()("consumer/CurrentPrincipal") {}

export class Document extends Schema.Class<Document>("Document")({
  id: Schema.String,
  ownerId: Schema.String
}) {}

const { resource } = Condition.refs<unknown, Document>()
const ref = Condition.refPath(resource.ownerId)
if (ref.source !== "resource" || ref.path.join(".") !== "ownerId") {
  throw new Error(\`unexpected refPath: \${JSON.stringify(ref)}\`)
}

export const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource: document }) => ({
  read: Condition.or(principal.attributes.isAdmin, Condition.eq(document.ownerId, principal.subject.id))
}))

export class Collaborator extends Relation.Service<Collaborator, string, string>()("document:collaborator") {}

export const SharedDocumentRules = Permission.resource(CurrentPrincipal, "shared-documents", Document, ({ principal, resource: document }) => ({
  read: Condition.related(Collaborator, principal.subject.id, document.id)
}))

export const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
  diagnostics: principal.attributes.isAdmin
}))

export class Policy extends Permission.Service<Policy>()("consumer/Policy", {
  principal: CurrentPrincipal,
  rules: [DocumentRules, OpsRules]
}) {}

export class AuthorizeHttpMiddleware extends PermissionMiddleware.HttpApi<AuthorizeHttpMiddleware>()(
  "consumer/AuthorizeHttpMiddleware",
  Policy
) {}

export class AuthorizeRpcMiddleware extends PermissionMiddleware.Rpc<AuthorizeRpcMiddleware>()(
  "consumer/AuthorizeRpcMiddleware",
  Policy
) {}

const mapJson = PermissionMap.format(PermissionMapSubpath.describe(Policy), { format: "json" })
if (!mapJson.includes("documents:read")) throw new Error(\`unexpected mapJson: \${mapJson}\`)

const program = Effect.gen(function*() {
  const policy = yield* Policy
  const own = yield* policy.can("documents:read", new Document({ id: "d-1", ownerId: "u-1" }))
  const other = yield* policy.can("documents:read", new Document({ id: "d-2", ownerId: "u-2" }))
  const diag = yield* policy.can("ops:diagnostics")
  const decision = yield* policy.decide("documents:read", new Document({ id: "d-1", ownerId: "u-1" }))
  const denied = yield* Effect.flip(policy.require("documents:read", new Document({ id: "d-2", ownerId: "u-2" })))
  return [own, other, diag, denied instanceof PermissionError.PermissionDenied, Authorizer.isAllow(decision)].join(" ")
}).pipe(
  Effect.provideService(CurrentPrincipal, Principal.make({ subject: "u-1", attributes: { isAdmin: false } })),
  Effect.provide(Policy.layer)
)

const result = await Effect.runPromise(program)
if (result !== "true false false true true") throw new Error(\`unexpected result: \${result}\`)
console.log(result)
`
  )
  run("npm", ["install", "--silent", "--no-audit", "--no-fund"], coreConsumerDir)
  run(Path.join(root, "node_modules/.bin/tsc"), ["-p", "tsconfig.json"], coreConsumerDir)
  // A consumer's own declarations can only name exported paths; an internal one silently becomes `any` downstream
  const coreDeclarations = Fs.readFileSync(Path.join(coreConsumerDir, "consumer.d.ts"), "utf8")
  const internalImport = coreDeclarations.match(/import\("[^"]*\/internal\/[^"]*"\)\.\w+/)
  if (internalImport) throw new Error(`consumer declarations name an unexported path: ${internalImport[0]}`)
  const coreOutput = run("node", ["consumer.ts"], coreConsumerDir).trim()
  console.log(
    `dist OK: ${permissionTarball} (${permissionPacked.files.length} files), core consumer printed "${coreOutput}"`
  )

  // 2. Core + SQL companion package consumer
  const sqlConsumerDir = Path.join(dir, "consumer-sql")
  Fs.mkdirSync(sqlConsumerDir, { recursive: true })
  Fs.writeFileSync(
    Path.join(sqlConsumerDir, "package.json"),
    JSON.stringify({
      name: "consumer-sql",
      private: true,
      type: "module",
      dependencies: {
        [permissionPkg.name]: `file:../tarballs/${permissionTarball}`,
        [sqlPkg.name]: `file:../tarballs/${sqlTarball}`,
        "@effect/sql-sqlite-node": rootPkg.devDependencies["@effect/sql-sqlite-node"],
        effect: rootPkg.devDependencies.effect
      }
    })
  )
  Fs.writeFileSync(Path.join(sqlConsumerDir, "tsconfig.json"), tsconfig)
  Fs.writeFileSync(
    Path.join(sqlConsumerDir, "consumer.ts"),
    `import { SqliteClient } from "@effect/sql-sqlite-node"
import { Context, Effect, Layer, Schema } from "effect"
import { SqlClient } from "effect/sql"
import { Condition, Permission, Principal } from "${permissionPkg.name}"
import { PermissionSql } from "${sqlPkg.name}"
import * as PermissionSqlSubpath from "${sqlPkg.name}/PermissionSql"

export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly isAdmin: boolean }>
>()("consumer/CurrentPrincipal") {}

export class Document extends Schema.Class<Document>("Document")({
  id: Schema.String,
  ownerId: Schema.String,
  title: Schema.String
}) {}

export const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource: document }) => ({
  read: Condition.or(principal.attributes.isAdmin, Condition.eq(document.ownerId, principal.subject.id))
}))

export class Policy extends Permission.Service<Policy>()("consumer/Policy", {
  principal: CurrentPrincipal,
  rules: [DocumentRules]
}) {}

export class PermissionsSql extends PermissionSql.Service<PermissionsSql>()("consumer/PermissionsSql", {
  policy: Policy,
  tables: [PermissionSqlSubpath.table(Document, "documents", { ownerId: "owner_id" })]
}) {}

const program = Effect.gen(function*() {
  const sql = yield* SqlClient.SqlClient
  const permissions = yield* PermissionsSql
  yield* sql\`CREATE TABLE documents (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL)\`
  yield* sql\`INSERT INTO documents VALUES ('d-1', 'u-1', 'Shift schedule'), ('d-2', 'u-2', 'Budget')\`
  const visible = yield* permissions.filter("documents:read")
  const rows = yield* sql<{ readonly title: string }>\`SELECT title FROM documents WHERE \${visible}\`
  return rows.map((row) => row.title).join(",")
}).pipe(
  Effect.provideService(CurrentPrincipal, Principal.make({ subject: "u-1", attributes: { isAdmin: false } })),
  Effect.provide(PermissionsSql.layer.pipe(Layer.provideMerge(Policy.layer))),
  Effect.provide(SqliteClient.layer({ filename: ":memory:" }))
)

const result = await Effect.runPromise(program)
if (result !== "Shift schedule") throw new Error(\`unexpected result: \${result}\`)
console.log(result)
`
  )
  run("npm", ["install", "--silent", "--no-audit", "--no-fund"], sqlConsumerDir)
  // Verify workspace:^ peerDependency was rewritten to a real semver range in the packed tarball
  const installedSqlPkg = JSON.parse(
    Fs.readFileSync(Path.join(sqlConsumerDir, "node_modules", sqlPkg.name, "package.json"), "utf8")
  )
  const peerRange = installedSqlPkg.peerDependencies?.[permissionPkg.name]
  if (!peerRange || peerRange.startsWith("workspace:")) {
    throw new Error(`packed ${sqlPkg.name} has invalid peerDependency range for ${permissionPkg.name}: ${peerRange}`)
  }
  run(Path.join(root, "node_modules/.bin/tsc"), ["-p", "tsconfig.json"], sqlConsumerDir)
  const sqlOutput = run("node", ["consumer.ts"], sqlConsumerDir).trim()
  console.log(`dist OK: ${sqlTarball} (${sqlPacked.files.length} files), sql consumer printed "${sqlOutput}"`)
} finally {
  Fs.rmSync(dir, { recursive: true, force: true })
}
