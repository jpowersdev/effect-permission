# @jpowersdev/effect-permission-sql

SQL query compiler and relation store for [`@jpowersdev/effect-permission`](https://github.com/jpowersdev/effect-permission/tree/main/packages/permission).

Compiles simplified `Condition` plans into parameterized `effect/sql` `Statement.Fragment` `WHERE` clauses and answers `Authorizer.Relations` lookups from SQL tables with automatic request batching.

## Status

This package is currently marked `"private": true` in this workspace and is not published to npm yet.

Requires `effect` 4.1.2 or later and `@jpowersdev/effect-permission`.

## Usage

```ts
import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { PermissionSql } from "@jpowersdev/effect-permission-sql"
import { Context, Effect, Layer, Schema } from "effect"
import { SqlClient } from "effect/sql"

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly isAdmin: boolean }>
>()("app/CurrentPrincipal") {}

class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
  id: Schema.String,
  ownerId: Schema.String,
  title: Schema.String
}) {}

const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource: doc }) => ({
  read: Condition.or(principal.attributes.isAdmin, Condition.eq(doc.ownerId, principal.subject.id))
}))

class Policy extends Permission.Service<Policy>()("app/Policy", {
  principal: CurrentPrincipal,
  rules: [DocumentRules]
}) {}

class PermissionsSql extends PermissionSql.Service<PermissionsSql>()("app/PermissionsSql", {
  policy: Policy,
  tables: [PermissionSql.table(Document, "documents", { ownerId: "owner_id" })]
}) {}

// Provide layerRelations (from SqlClient) to Policy.layer, then Policy to PermissionsSql.layer:
export const PolicyLive = Policy.layer.pipe(Layer.provide(PermissionsSql.layerRelations))
export const PermissionsSqlLive = PermissionsSql.layer.pipe(Layer.provideMerge(PolicyLive))

export const listDocuments = Effect.gen(function*() {
  const sql = yield* SqlClient.SqlClient
  const permissions = yield* PermissionsSql
  const visible = yield* permissions.filter("documents:read")
  return yield* sql`SELECT title FROM documents WHERE ${visible}`
})
```

## License

MIT
