/**
 * The smallest complete use of `@jpowersdev/effect-permission` in a single
 * file: define a principal, declare rules once, and enforce them with
 * `require`, `guard`, `filter`, and `can`.
 *
 * Run it with `pnpm example` (or `node examples/getting-started.ts`).
 */
import * as NodeRuntime from "@effect/platform-node/NodeRuntime"
import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { Array as Arr, Context, Effect, Schema } from "effect"

// 1. The caller, as rules see them. Attributes belong to the application.
/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly isAdmin: boolean }>
>()("examples/getting-started/CurrentPrincipal") {}

// 2. The resource protected by rules.
class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
  id: Schema.String,
  ownerId: Schema.String,
  title: Schema.String,
  archived: Schema.Boolean
}) {}

// 3. Rules written once as data over principal and resource references.
const DocumentRules = Permission.resource(
  CurrentPrincipal,
  "documents",
  Document,
  ({ principal, resource: document }) => {
    const read = Condition.or(
      principal.attributes.isAdmin,
      Condition.eq(document.ownerId, principal.subject.id)
    )
    return {
      read,
      edit: read.pipe(Condition.and(Condition.eq(document.archived, false)))
    }
  }
)

class Policy extends Permission.Service<Policy>()("examples/getting-started/Policy", {
  principal: CurrentPrincipal,
  rules: [DocumentRules]
}) {}

const documents = [
  Document.make({ id: "doc-1", ownerId: "user-1", title: "Q4 Roadmap", archived: false }),
  Document.make({ id: "doc-2", ownerId: "user-2", title: "Hiring Plan", archived: false }),
  Document.make({ id: "doc-3", ownerId: "user-1", title: "2025 Retro", archived: true })
]

const alice = Principal.make({
  subject: "user-1",
  attributes: { isAdmin: false }
})

const program = Effect.gen(function*() {
  const policy = yield* Policy

  const renameDocument = (document: Document, title: string) =>
    Effect.succeed(
      Document.make({
        id: document.id,
        ownerId: document.ownerId,
        title,
        archived: document.archived
      })
    ).pipe(
      policy.guard("documents:edit", document)
    )

  // Check a single record: fails with PermissionDenied if not allowed
  const authorized = yield* policy.require("documents:read", documents[0])
  yield* Effect.log(`alice may read: ${authorized.title}`)

  // Filter a list in memory using the same rule
  const visible = yield* policy.filter("documents:read", documents)
  yield* Effect.log(`alice sees: ${Arr.join(Arr.map(visible, (document) => document.title), ", ")}`)

  // Guard an Effect function with policy.guard
  const renamed = yield* renameDocument(documents[0], "Q4 Roadmap (Final)")
  yield* Effect.log(`alice renamed to: ${renamed.title}`)

  // Archived document is denied for editing
  const archivedEdit = yield* Effect.flip(renameDocument(documents[2], "Edited"))
  yield* Effect.log(
    `editing archived doc failed with: ${archivedEdit._tag} (${
      archivedEdit._tag === "PermissionDenied" ? archivedEdit.reason : ""
    })`
  )

  // Guests fail with Unauthenticated (401)
  const guestRead = yield* Effect.flip(
    policy.require("documents:read", documents[0]).pipe(
      Effect.provideService(CurrentPrincipal, Principal.guest)
    )
  )
  yield* Effect.log(`guest read failed with: ${guestRead._tag}`)
}).pipe(
  Effect.provideService(CurrentPrincipal, alice),
  // oxlint-disable-next-line effecttsgo/strict-effect-provide -- application entry point
  Effect.provide(Policy.layer)
)

NodeRuntime.runMain(program)
