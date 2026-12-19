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
import { Context, Effect, Schema } from "effect"
import { SqlClient } from "effect/sql"

class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly isAdmin: boolean }>
>()("app/CurrentPrincipal") {}

class Document extends Schema.Class<Document>("Document")({
  id: Schema.String,
  ownerId: Schema.String,
  title: Schema.String
}) {}

const DocumentRules = Permission.rules(CurrentPrincipal, Document)
  .action("documents:read", {
    check: ({ principal, resource: document }) =>
      Condition.or(principal.attributes.isAdmin, Condition.eq(document.ownerId, principal.subject.id))
  })

const Permissions = Permission.make(CurrentPrincipal, { rules: [DocumentRules] })

class PermissionsSql extends PermissionSql.Service<PermissionsSql>()("app/PermissionsSql", {
  permissions: Permissions,
  tables: [PermissionSql.table(Document, "documents", { ownerId: "owner_id" })]
}) {}

export const listDocuments = Effect.gen(function*() {
  const sql = yield* SqlClient.SqlClient
  const visible = yield* (yield* PermissionsSql).filter("documents:read")
  return yield* sql`SELECT title FROM documents WHERE ${visible}`
})
```

## License

MIT
