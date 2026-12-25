<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/logo.svg" />
    <img src="./assets/logo.svg" alt="effect-permission logo" width="128" height="128" />
  </picture>
</p>

<h1 align="center">@jpowersdev/effect-permission</h1>

<p align="center">
  Authorization for <a href="https://effect.website">Effect</a>. Rules you can compose, enforce, and audit.
</p>

<p align="center">
  <a href="https://jpowersdev.github.io/effect-permission/">Docs</a> &middot;
  <a href="https://jpowersdev.github.io/effect-permission/getting-started/">Getting started</a> &middot;
  <a href="https://jpowersdev.github.io/effect-permission/api/">API reference</a>
</p>

Declare rules once over a standard `Principal`, enforce them with `HttpApi` and `Rpc` middleware, pipeable `Effect` guards, and typed record checks, and export them as a human-readable permission map or `permissions.json`.

> [!NOTE]
> This is an unofficial, experimental package. Expect breaking changes between `0.x` versions.

## Install

```sh
npm install @jpowersdev/effect-permission effect
```

Requires `effect` `4.1.2` or later.

Each module can be imported from `@jpowersdev/effect-permission` or directly from its subpath (for example, `@jpowersdev/effect-permission/Principal`).

## Modules at a glance

| Module                                                              | Purpose                                                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`Principal`](#principal)                                           | The caller (authenticated user/service, guest, or system) with app-defined attributes, lazy lookups, and credential limits                                                                                                                                                                              |
| [`Condition`](#condition)                                           | Inspectable expressions rules are written in (comparisons, combinators, relations, and custom effectful checks)                                                                                                                                                                                         |
| [`Permission`](#permission)                                         | Resource (with optional tagged `views`), scoped, and capability rules plus the `Policy` `Context.Service` (`guard`, `require`, `authenticated`, `can`, `decide`, `explain`, `preflight`, `requirePreflight`, `allowed`, `allowedOn`, `allowedOnEach`, `requireAll`, `filter`, `watch`, `plan`, `limit`) |
| [`Relation`](#relations)                                            | Facts that live outside the principal and resource, such as memberships, each declared as its own service                                                                                                                                                                                               |
| [`Authorizer`](#authorizer)                                         | The decision service, tracing spans, and test/custom engine layers                                                                                                                                                                                                                                      |
| [`PermissionError`](#permissionerror)                               | `Unauthenticated` (401), `PermissionDenied` (403), and `PermissionUnavailable` (503) schema errors                                                                                                                                                                                                      |
| [`PermissionMap`](#printing-an-apps-permission-map-permissionsjson) | `Schema`-validated permission map introspection (`describe`, `format`) as text, Markdown, or `permissions.json`                                                                                                                                                                                         |
| [`PermissionMiddleware`](#permissionmiddleware)                     | `HttpApi` and `Rpc` authorization middleware with startup coverage validation                                                                                                                                                                                                                           |

---

## `Principal`

A principal is who is making the request: an `Authenticated` user or service, a `Guest`, or the `System`.

Define a `Context.Service` for your application's principal with your own attribute shape (and optional branded subject id):

```ts
import { Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, Schema } from "effect"

class Member extends Schema.Class<Member>("app/Member")({
  orgId: Schema.String,
  role: Schema.Literals(["owner", "member"]),
  isAdmin: Schema.Boolean,
  isImpersonating: Schema.Boolean
}) {}

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member>
>()("app/CurrentPrincipal") {}
```

Create principals in your authentication middleware or background jobs:

```ts
// Authenticated user (a string subject defaults to { kind: "user", id })
const alice = Principal.make({
  subject: "user_1",
  attributes: Member.make({ orgId: "org_1", role: "member", isAdmin: false, isImpersonating: false })
})

// Authenticated service
const syncWorker = Principal.make({
  subject: { kind: "service", id: "svc_sync" },
  attributes: Member.make({ orgId: "org_1", role: "owner", isAdmin: true, isImpersonating: false })
})

// Anonymous caller (denied every protected action with 401 Unauthenticated)
const guest = Principal.guest

// Internal job acting on the application's own authority (bypasses all rules,
// limits, `Permission.scoped` checks, and `forbid` rules)
const nightlyJob = Principal.system("nightly-cleanup")
```

### Lazy attributes

Expensive lookups can be wrapped with `Principal.lazy`. The effect runs only if a rule or handler reaches that attribute, then caches the result for the life of the principal (so build a fresh principal per request):

```ts
declare const loadTeamIds: (userId: string) => Effect.Effect<ReadonlyArray<string>>

const principal = Principal.make({
  subject: "user_1",
  attributes: {
    orgId: "org_1",
    isAdmin: false,
    teamIds: Principal.lazy(loadTeamIds("user_1"))
  }
})

// Handlers can read a lazy attribute directly with `yield*`
const program = Effect.gen(function*() {
  const teams = yield* principal.attributes.teamIds
  return teams
})
```

In a rule like `Condition.or(principal.attributes.isAdmin, Condition.contains(principal.attributes.teamIds, resource.teamId))`, admins short-circuit before `teamIds` is ever loaded. Put lazy attributes after the plain comparisons. Both run in the order you write them, so a lazy attribute that comes first is loaded even when a later comparison would have been enough. If a lazy load fails, it is logged and fails the check with `PermissionUnavailable` (503).

### Credential limits

Use `Policy.limit` to narrow a credential like a read-only API key or single-purpose token:

```ts
import { pipe } from "effect"

// Limits intersect: adding another limit can only narrow access further
// (`Policy` and the "documents:readonly" alias are defined under Permission below)
const readOnly = pipe(alice, Policy.limit(["documents:readonly"]))
```

When the limits are stored with a token, decode them with `Schema.Array(Policy.LimitName)`, which accepts every action and alias name.

### Shared principal predicates

Use `Principal.refs(CurrentPrincipal)` to define reusable principal predicates once at module level instead of rebuilding them inside every resource callback:

```ts
import { Condition } from "@jpowersdev/effect-permission"

const { attributes: caller } = Principal.refs(CurrentPrincipal)

const isAdmin = caller.isAdmin
const isNotImpersonating = Condition.not(caller.isImpersonating)
```

Type guards `Principal.isAuthenticated`, `Principal.isGuest`, and `Principal.isSystem` narrow a `Principal` when handlers need to inspect it. If your app supports impersonation, model it directly in your `Principal` attributes (for example `isImpersonating: boolean` or `impersonation?: { readonly accountId: AccountId }`) so you keep your own ID types and can attach audit metadata like reason or ticket IDs.

---

## `Condition`

Rules are written with inspectable `Condition` expressions rather than opaque predicates. Inside `Permission.resource` and `Permission.capabilities`, `principal` and `resource` are typed `Refs` whose properties record field paths instead of reading values immediately.

When a resource is a union, `resource` has the fields of every member. Check the tag along with a field that only some members have:

```ts
Condition.and(
  Condition.eq(openShift._tag, "Requested"),
  Condition.eq(openShift.requestedBy.id, principal.subject.id)
)
```

Without the tag check, the comparison is unknown for the other members, so `Condition.not` of it denies them too.

Conditions follow SQL three-valued logic so in-memory checks and query compilers agree: comparing `null` or `undefined` produces unknown, `not(unknown)` is unknown, and unknown never passes (including `forbid` rules, which fail closed when unknown). Comparisons reject mismatched branded IDs at compile time while still accepting plain literals.

`forbid` doesn't accept an optional flag directly: a missing flag is unknown, so it would deny everyone who doesn't have it set. Use `Condition.isTrue(principal.attributes.isReadOnly)` when missing means false. The compiler can't see inside `Condition.or` and other combinators, so wrap optional flags there too.

### Comparisons and combinators

```ts
import { Condition } from "@jpowersdev/effect-permission"

// Built-in operators:
//   eq, notEq, lt, lte, gt, gte, oneOf, isNull, isNotNull, isTrue
//   and, or (binary duals), all, any (iterables), not, always, never
// Boolean Refs can be passed directly without wrapping in `eq(..., true)`.
const canEdit = ({ principal, resource }: {
  readonly principal: Condition.Refs<{ readonly id: string; readonly isAdmin: boolean; readonly orgId: string }>
  readonly resource: Condition.Refs<{
    readonly ownerId: string
    readonly orgId: string
    readonly status: "draft" | "published" | "archived"
    readonly deletedAt: Date | null
  }>
}) =>
  Condition.all([
    Condition.eq(resource.orgId, principal.orgId),
    Condition.isNull(resource.deletedAt),
    Condition.or(
      principal.isAdmin,
      Condition.and(
        Condition.eq(resource.ownerId, principal.id),
        Condition.oneOf(resource.status, ["draft", "published"])
      )
    )
  ])
```

`Condition.and` and `Condition.or` are binary dual combinators (usable inline or with `.pipe(...)`), and `Condition.all` and `Condition.any` take any iterable. Direct same-tag children flatten automatically, so `a.pipe(Condition.and(b), Condition.and(c))` builds the same tree as `Condition.all([a, b, c])`.

### Relations

Declare each subject-to-object relationship as its own service with `Relation.Service` and check it in rules with `Condition.related`:

```ts
import { Relation } from "@jpowersdev/effect-permission"

class WorkspaceMember extends Relation.Service<WorkspaceMember, string, string>()("workspace:member") {}

// Inside a rule:
// Condition.related(WorkspaceMember, principal.subject.id, resource.workspaceId)
```

Rules only name the relation. Where its facts live is up to the layer you provide: see [Providing relations](#providing-relations). `Policy.layer` requires every relation its rules use, so forgetting one is a compile-time error.

### Custom effectful conditions

When a rule needs an Effect service or logic that cannot be expressed as data, use the contextually typed `custom` helper passed into `Permission.resource`, `Permission.scoped`, and `Permission.capabilities` callbacks (or `Condition.custom` directly):

```ts
class FeatureFlags extends Context.Service<
  FeatureFlags,
  { readonly isEnabled: (flag: string, orgId: string) => Effect.Effect<boolean> }
>()("app/FeatureFlags") {}

// Inside Permission.resource(CurrentPrincipal, "documents", Document, ({ custom }) => ({ ... }))
const betaEnabled = custom(
  "beta-enabled",
  ({ principal }) =>
    Effect.gen(function*() {
      const flags = yield* FeatureFlags
      return yield* flags.isEnabled("beta", principal.attributes.orgId)
    })
)
```

Services required by custom conditions and `Condition.related` propagate automatically to `Policy.layer`. If a custom condition fails, it becomes a `CustomConditionError` (which `Authorizer` logs and turns into `PermissionUnavailable`).

### Evaluating, simplifying, and inspecting directly

`Condition.evaluate`, `Condition.explain`, and `Condition.simplify` are dual functions (usable data-first or in `.pipe(...)`):

```ts
const { principal, resource } = Condition.refs<{ readonly orgId: string }, { readonly orgId: string }>()
const sameOrg = Condition.eq(resource.orgId, principal.orgId)

const inspect = Effect.gen(function*() {
  // Evaluate against real values (runs cheap checks first, then relations, then custom)
  const allowed = yield* sameOrg.pipe(
    Condition.evaluate({
      principal: { orgId: "org_1" },
      resource: { orgId: "org_1" }
    })
  )

  // Partially evaluate once the principal is known, leaving a condition over resource fields only
  const residual = yield* sameOrg.pipe(Condition.simplify({ orgId: "org_1" }))
  return { allowed, residual }
})
```

External query compilers can traverse a simplified `Condition` AST using `Condition.isRef`, `Condition.refPath`, `Condition.isAlways`, `Condition.isNever`, and `Condition.hasCustom`. Use `Condition.format` to print a condition as a readable expression, and `Condition.explain` + `Condition.formatExplanation` to trace which clauses held, failed, were unknown, or were skipped by short-circuiting.

---

## `Permission`

`Permission.resource` declares namespaced actions for a resource schema (`"documents:read"`, `"documents:edit"`), `Permission.scoped` builds a reusable `resource` helper with a shared base scope (such as tenant isolation), and `Permission.capabilities` declares namespaced capability grants not tied to an entity schema (`"ops:diagnostics"`). `Permission.Service` combines rule sets into the application's typed `Policy` `Context.Service`. Action keys are arbitrary strings; nothing is special-cased.

### Declaring rules

```ts
import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, Schema } from "effect"

class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
  id: Schema.String,
  orgId: Schema.String,
  ownerId: Schema.String,
  archived: Schema.Boolean
}) {}

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly orgId: string; readonly isAdmin: boolean; readonly isImpersonating: boolean }>
>()("app/CurrentPrincipal") {}

// Resource-bound rules: keys become "documents:read", "documents:edit", "documents:delete"
const DocumentRules = Permission.resource(
  CurrentPrincipal,
  "documents",
  Document,
  ({ principal, resource: doc }) => {
    const read = Condition.eq(doc.orgId, principal.attributes.orgId)
    const isOwner = Condition.eq(doc.ownerId, principal.subject.id)

    return {
      read,
      edit: read.pipe(
        Condition.and(Condition.eq(doc.archived, false)),
        Condition.and(Condition.or(principal.attributes.isAdmin, isOwner))
      ),
      // Use `{ check, forbid }` when an action also has an override denial rule
      delete: {
        check: read.pipe(Condition.and(principal.attributes.isAdmin)),
        forbid: principal.attributes.isImpersonating
      }
    }
  }
)

// Capability rules (no schema required): key becomes "ops:diagnostics"
const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
  diagnostics: principal.attributes.isAdmin
}))

class Policy extends Permission.Service<Policy>()("app/Policy", {
  principal: CurrentPrincipal,
  rules: [DocumentRules, OpsRules],
  aliases: {
    "documents:readonly": ["documents:read"]
  }
}) {}
```

Pipe a rule set into `Permission.forbid` when most of its actions share the same `forbid`. Actions added later are covered too, unless they're listed in `except`:

```ts
const { attributes: caller } = Principal.refs(CurrentPrincipal)

const ProjectRules = Permission.resource(CurrentPrincipal, "projects", Project, ({ resource: project }) => ({
  read: Condition.eq(project.orgId, caller.orgId),
  update: Condition.eq(project.orgId, caller.orgId),
  delete: Condition.and(Condition.eq(project.orgId, caller.orgId), caller.isAdmin)
})).pipe(
  Permission.forbid(caller.isImpersonating, { except: ["read"] })
)
```

If a `forbid` has no exceptions, such as a suspended account, put it on `Permission.scoped` so it covers every action on every resource in the scope. An action's own `forbid` and the scope's still apply to actions listed in `except`.

### Enforcing rules in services and handlers

Yield `Policy` once when constructing a domain service or handler group (`const policy = yield* Policy`). The underlying `Authorizer` is captured during layer construction, so every check method requires only `CurrentPrincipal` in `R`:

```ts
const makeDocumentService = Effect.gen(function*() {
  const policy = yield* Policy

  // 1. Pipeable Effect guard: runs the effect only when allowed
  const renameDocument = (doc: Document, title: string) =>
    Effect.log(`Renaming ${doc.id} to ${title}`).pipe(
      policy.guard("documents:edit", doc)
    )

  // Works for resource-less capabilities too
  const runDiagnostics = Effect.succeed({ status: "ok" as const }).pipe(
    policy.guard("ops:diagnostics")
  )

  // 2. Explicit check returning a type-branded `Authorized<Action, Resource>`
  const deleteFromRepo = (doc: Permission.Authorized<"documents:delete", Document>) => Effect.log(`Deleting ${doc.id}`)

  const deleteDocument = Effect.fn("deleteDocument")(function*(doc: Document) {
    const authorized = yield* policy.require("documents:delete", doc)
    yield* deleteFromRepo(authorized)
  })

  // Data-last `require` and `filter` pipe directly after a fetch (also supported on `can`, `decide`, and `explain`)
  const getAuthorizedDocument = (id: string) => fetchDocument(id).pipe(Effect.flatMap(policy.require("documents:read")))
  const listVisibleDocuments = Effect.succeed(allDocs).pipe(Effect.flatMap(policy.filter("documents:read")))

  const handler = Effect.gen(function*() {
    // Resolve the signed-in principal in a handler (rejects guests & system with Unauthenticated)
    const caller = yield* policy.authenticated

    // 3. Boolean / decision / explanation checks (never fail on deny)
    const mayEdit = yield* policy.can("documents:edit", doc)
    const decision = yield* policy.decide("documents:delete", doc) // Allow | Deny (with reason)
    const explanation = yield* policy.explain("documents:delete", doc) // per-clause trace
    console.log(Authorizer.formatExplanation(explanation))
    // Conservative for resource rules: returns true unless the rule is provably never satisfiable
    const showAdminNav = yield* policy.preflight("ops:diagnostics")

    // 4. Filter an in-memory collection using the same rule (sequential by default; pass { concurrency } to fan out)
    const visibleDocs = yield* policy.filter("documents:read", allDocs)
    // ...or fail unless every item is allowed
    const editableDocs = yield* policy.requireAll("documents:edit", allDocs)

    // 5. Inspect the simplified Condition AST for custom query compilers
    const readFilter = yield* policy.plan("documents:read")

    // 6. Narrow a principal's credential with compile-time checked action/alias names (static helper)
    const scopedPrincipal = pipe(caller, Policy.limit(["documents:readonly"]))
    return { mayEdit, decision, showAdminNav, visibleDocs, editableDocs, readFilter, scopedPrincipal }
  })

  return { renameDocument, runDiagnostics, deleteDocument, getAuthorizedDocument, listVisibleDocuments, handler }
})
```

For tables too large to load in full, see [Large lists and pages](https://jpowersdev.github.io/effect-permission/guides/large-lists/).

### Telling a client what to show

`policy.allowed` lists every action the caller could perform, and `Policy.ActionName` is the schema for their names. Together they make an endpoint a UI can use to decide which screens and buttons to offer:

```ts
class Permissions extends Schema.Class<Permissions>("Permissions")({
  allowed: Schema.Array(Policy.ActionName)
}) {}

const getPermissions = policy.allowed.pipe(
  Effect.map((allowed) => Permissions.make({ allowed }))
)
```

Each action passes the same check as `policy.preflight`, so a listed action may still be denied on a particular record. Keep checking each request on the server.

To show which buttons work on one record, send `policy.allowedOn` along with it. It lists only the actions the caller may perform on that record:

```ts
const allowed = yield * policy.allowedOn("documents", doc) // ["documents:read", "documents:edit"]
```

For a list, use `policy.allowedOnEach`. It returns one list of actions per item, in the same order, and looks up a relation once for all the items that need the same answer:

```ts
const allowed = yield * policy.allowedOnEach("documents", docs)
const rows = Arr.zipWith(docs, allowed, (document, allowed) => ({ document, allowed }))
```

### Ending long-lived streams when access is revoked

A stream checks permissions when it opens, and its principal keeps the lazy attributes it loaded, so a caller who loses access keeps receiving events. `policy.watch` repeats a check with a principal it builds again each time, and fails once the check does. Pass it to `Stream.interruptWhen` to end the stream with that error:

```ts
const documentEvents = (token: string, doc: Document) =>
  changesFor(doc.id).pipe(
    Stream.interruptWhen(
      policy.watch(policy.require("documents:read", doc), {
        principal: sessions.resolve(token),
        interval: "5 minutes"
      })
    )
  )
```

The first check runs immediately, and each wait is 80 to 100% of `interval`. `principal` must load the caller again rather than return one that is already built. A failure to load it also ends the stream, so retry inside it if short outages shouldn't.

For a stream that covers many resources, watch `policy.requirePreflight("documents:read")`. It fails once the caller could no longer read any document, without needing one to check.

When a stream filters each event with `policy.can`, refresh the principal those checks read as well:

```ts
const visibleChanges = Effect.fnUntraced(function*(token: string) {
  const currentPrincipal = yield* Effect.cachedWithTTL(sessions.resolve(token), "1 minute")
  return changes.pipe(
    Stream.filterEffect((doc) =>
      policy.can("documents:read", doc).pipe(Effect.provideServiceEffect(CurrentPrincipal, currentPrincipal))
    )
  )
})
```

### Resource views (projected disclosures)

When different callers should receive different fields of the same record, declare ordered `views` on a `Permission.resource` or `Permission.scoped` action (most privileged first). `policy.require` and `policy.filter` project each allowed resource into the first matching tagged view instead of returning the raw record:

```ts
import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, Match, Schema, Struct } from "effect"

class Patient extends Schema.TaggedClass<Patient, { readonly brand: unique symbol }>()("Patient", {
  id: Schema.String,
  hospitalId: Schema.String,
  initials: Schema.String,
  dob: Schema.String,
  ssn: Schema.String,
  clinicalNotes: Schema.String
}) {}

const PatientClinical = Schema.TaggedStruct(
  "PatientClinical",
  Struct.pick(Patient.fields, ["id", "initials", "dob", "clinicalNotes"])
)
const PatientSummary = Schema.TaggedStruct(
  "PatientSummary",
  Struct.pick(Patient.fields, ["id", "initials"])
)
const PatientView = Schema.Union([PatientClinical, PatientSummary])

/** @effect-leakable-service */
class StaffPrincipal extends Context.Service<
  StaffPrincipal,
  Principal.Principal<{ readonly hospitalId: string; readonly isClinician: boolean }>
>()("app/StaffPrincipal") {}

const PatientRules = Permission.resource(StaffPrincipal, "patients", Patient, ({ principal, resource: patient }) => ({
  read: {
    check: Condition.eq(patient.hospitalId, principal.attributes.hospitalId),
    views: [
      { schema: PatientClinical, when: principal.attributes.isClinician },
      { schema: PatientSummary, when: Condition.always }
    ]
  }
}))

class PatientPolicy extends Permission.Service<PatientPolicy>()("app/PatientPolicy", {
  principal: StaffPrincipal,
  rules: [PatientRules]
}) {}

// policy.require returns Authorized<"patients:read", PatientClinical | PatientSummary>; map to a label string
const readPatientLabel = (patient: Patient) =>
  PatientPolicy.use((policy) => policy.require("patients:read", patient)).pipe(
    Effect.map(
      Match.type<typeof PatientView.Type>().pipe(
        Match.tag("PatientClinical", (v) => `${v.initials}: ${v.clinicalNotes}`),
        Match.tag("PatientSummary", (v) => v.initials),
        Match.exhaustive
      )
    )
  )
```

- Each view schema must expose `fields` and `make`, declare a required single-literal string `_tag` unique within the action and distinct from the resource's `_tag`, and pick a compatible subset of `resource.fields`.
- `policy.guard` rejects view-bearing actions at compile time and runtime so handlers must consume the projected view via `require` or `filter`.
- Views are evaluated in order after `forbid` and `check` pass; `false` and `unknown` (`null`) fall through to later views, and overlapping roles need an explicit combined view declared first. `Principal.system` selects `views[0]` for `check` and `explain`, and `Authorizer.layerUnsafeAllowAll` fails view-bearing checks with `PermissionUnavailable`.
- Projected fields (and nested struct/class fields) must be own data properties; nested structs (including `Schema.Struct({})`) and `Schema.Class` fields are stripped/reconstructed to their declared keys, while opaque fields (`Schema.Unknown`, `Schema.Any`) pass through as declared.
- Rows fetched with `policy.plan` are still raw records and must be passed through `policy.filter` or `policy.require` to project. Custom authorizers return `Authorizer.allowView(action, viewTag)` from `check`.

---

## `Authorizer`

`Authorizer` is the low-level engine that makes decisions (`check`, `plan`, and optional `explain`). Application services yield `Policy` rather than `Authorizer` directly; `Policy.layer` and `Policy.fromAuthorizer` capture the engine once at layer construction so you can swap or decorate it without changing callers.

### Default in-process policy layer

`Policy.layer` builds `Policy` from the in-process `Authorizer.layer(Policy)` engine and records tracing spans (`Authorizer.check`, `Authorizer.plan`, `Authorizer.explain`) with `permission.action`, `permission.decision`, `permission.reason`, and `permission.view` attributes:

```ts
const PolicyLive = Policy.layer
```

### Opt-in server-side denial logging and audit hooks

To log per-clause denial traces on the server without leaking rule details over the wire (`PermissionDenied` exposes the action and denial reason without the rule tree), decorate `Authorizer.layer(Policy)` with `Authorizer.logDenials` or `Authorizer.tap` and bind it to `Policy` with `Policy.fromAuthorizer`:

```ts
// Logs formatted denial trees at "Debug" (zero explanation overhead when Debug is disabled)
const LoggedPolicyLive = Authorizer.layer(Policy).pipe(
  Authorizer.logDenials(),
  Policy.fromAuthorizer
)

// Or log at another level, or forward structured explanations to a custom audit sink
const AuditedPolicyLive = Authorizer.layer(Policy).pipe(
  Authorizer.tap((explanation) =>
    explanation.decision._tag === "Deny"
      ? Effect.logWarning(Authorizer.formatExplanation(explanation))
      : Effect.void
  ),
  Policy.fromAuthorizer
)
```

Both wrappers delegate `check` to `explain` once when active, so relations and custom conditions are never evaluated twice.

Methods that only ask a question (`can`, `filter`, `plan`, `preflight`, `allowed`, `allowedOn`, and `allowedOnEach`) aren't reported to `logDenials` or `tap`. See [What gets reported](https://jpowersdev.github.io/effect-permission/guides/maps-and-debugging/#what-gets-reported).

### Providing relations

Each relation your rules use needs a layer. `layer` answers from your database or another service, and `layerMemory` answers from a fixed list for tests and small apps:

```ts
const WorkspaceMemberLive = WorkspaceMember.layer((userId, workspaceId) =>
  WorkspacesRepo.use((workspaces) => workspaces.isMember(userId, workspaceId))
)

const WorkspaceMemberTest = WorkspaceMember.layerMemory([["user_1", "ws_1"]])

const PolicyLive = Policy.layer.pipe(Layer.provide(WorkspaceMemberLive))
```

The lookup gets the subject and object types the relation declares, and services it needs become requirements of the layer. A failed lookup is logged and becomes `PermissionUnavailable`, never an allow or a deny.

Each policy call asks about a subject and object once, however many items or rules need the answer. Nothing is kept between calls, so the next check, including each `policy.watch` check, sees a changed fact.

`policy.filter` still looks up each distinct object. When a caller has only a few memberships, load them once as a [lazy attribute](#lazy-attributes) and check it with `Condition.contains` instead.

### Test layers and custom engines

```ts
// Built-in test layers bound to Policy
const DenyEverything = Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)
const AllowEverything = Authorizer.layerUnsafeAllowAll.pipe(Policy.fromAuthorizer) // tests & prototypes only

// Swap in a remote or custom authorization engine
const RemotePolicy = Layer.succeed(Authorizer.Authorizer, {
  check: ({ action, principal }) =>
    Effect.succeed(
      principal._tag === "Authenticated"
        ? Authorizer.allow(action)
        : Authorizer.deny(action, "Unauthenticated")
    ),
  plan: ({ action, principal }) =>
    Effect.succeed(
      principal._tag === "Authenticated"
        ? Authorizer.allow(action)
        : Authorizer.deny(action, "Unauthenticated")
    )
}).pipe(Policy.fromAuthorizer)
```

---

## `PermissionError`

Permission failures are `Schema.TaggedError` classes with HTTP status codes and OpenAPI identifiers:

| Error                                   | Status | Fields               | Meaning                                                                             |
| --------------------------------------- | ------ | -------------------- | ----------------------------------------------------------------------------------- |
| `PermissionError.Unauthenticated`       | `401`  | `{ action? }`        | Caller is `Principal.guest` (or `Principal.system` in `policy.authenticated`)       |
| `PermissionError.PermissionDenied`      | `403`  | `{ action, reason }` | Caller is signed in, denied by `"NoPermission"`, `"Forbidden"`, or `"Limit"`        |
| `PermissionError.PermissionUnavailable` | `503`  | `{}`                 | Decision could not be made (lazy load, relation lookup, or custom condition failed) |

`PermissionMiddleware.HttpApi` and `PermissionMiddleware.Rpc` wire these error schemas onto your middleware automatically (preserving `401`, `403`, and `503` HTTP status codes). `PermissionError.PermissionError` is also exported as a single `Schema.Union` for places that take one error schema (such as individual RPC definitions).

Handle permission failures with `Effect.catchTags`:

```ts
const handled = policy.require("documents:delete", doc).pipe(
  Effect.catchTags({
    Unauthenticated: () => Effect.succeed("redirect to sign-in"),
    PermissionDenied: (err) => Effect.succeed(`denied (${err.reason}) for ${err.action}`),
    PermissionUnavailable: () => Effect.succeed("authorization temporarily unavailable")
  })
)
```

---

## `PermissionMiddleware`

`PermissionMiddleware` gates `HttpApi` endpoints and `Rpc` procedures before handlers run, and always validates at startup that every endpoint or RPC is explicitly annotated (and guarded unless `Policy.Public`). Provide `Policy.layer` (or your decorated policy layer) once across both the middleware and your handlers/services.

For resource-bound actions, the middleware checks whether the principal could perform the action at all (via the policy's `plan`); handlers then yield `Policy` during construction and perform entity-specific checks once records are loaded. For resource-less capability actions, the middleware evaluates the rule completely.

### HttpApi middleware

```ts
import { PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Layer, Schema } from "effect"
import { HttpApi, HttpApiEndpoint, HttpApiGroup, HttpApiMiddleware } from "effect/http-api"

// 1. Declare auth + authorization middleware
class SessionMiddleware extends HttpApiMiddleware.Service<
  SessionMiddleware,
  { provides: CurrentPrincipal }
>()("app/SessionMiddleware") {}

class AuthorizeMiddleware extends PermissionMiddleware.HttpApi<AuthorizeMiddleware>()(
  "app/AuthorizeMiddleware",
  Policy
) {}

// 2. Annotate endpoints or entire groups with `Policy.Required` (or `Policy.Public`)
const HealthGroup = HttpApiGroup.make("Health")
  .add(
    HttpApiEndpoint.get("check", "/health", { success: Schema.String })
      .annotate(Policy.Required, Policy.Public)
  )
  .middleware(AuthorizeMiddleware)
  .middleware(SessionMiddleware)

const DocumentsGroup = HttpApiGroup.make("Documents")
  .add(
    HttpApiEndpoint.get("get", "/documents/:id", {
      params: { id: Schema.String },
      success: Document
    }).annotate(Policy.Required, "documents:read")
  )
  .middleware(AuthorizeMiddleware)
  .middleware(SessionMiddleware)

// Group-level capability: every endpoint in OpsGroup inherits "ops:diagnostics"
const OpsGroup = HttpApiGroup.make("Ops")
  .add(
    HttpApiEndpoint.get("diagnostics", "/ops/diagnostics", { success: Schema.String })
  )
  .annotate(Policy.Required, "ops:diagnostics")
  .middleware(AuthorizeMiddleware)
  .middleware(SessionMiddleware)

const Api = HttpApi.make("Api").add(HealthGroup).add(DocumentsGroup).add(OpsGroup)

// 3. Implement the middleware (requires Policy) and validate every endpoint at startup
const AuthorizeLive = PermissionMiddleware.layer(AuthorizeMiddleware, Api)

// Provide Policy.layer once to both AuthorizeLive and your handler/service layers.
// You can also run validation directly in unit tests:
const problems = PermissionMiddleware.validate(AuthorizeMiddleware, Api)
```

### Rpc middleware

```ts
import { PermissionError, PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Layer, Schema } from "effect"
import { Rpc, RpcGroup, RpcMiddleware } from "effect/rpc"

class SessionRpcMiddleware extends RpcMiddleware.Service<
  SessionRpcMiddleware,
  { provides: CurrentPrincipal }
>()("app/SessionRpcMiddleware") {}

class AuthorizeRpcMiddleware extends PermissionMiddleware.Rpc<AuthorizeRpcMiddleware>()(
  "app/AuthorizeRpcMiddleware",
  Policy
) {}

const DocumentRpcs = RpcGroup.make(
  Rpc.make("Ping", { success: Schema.Literal("pong") })
    .annotate(Policy.Required, Policy.Public),
  Rpc.make("GetDocument", {
    payload: { id: Schema.String },
    success: Document,
    error: PermissionError.PermissionError
  }).annotate(Policy.Required, "documents:read")
)
  .middleware(AuthorizeRpcMiddleware)
  .middleware(SessionRpcMiddleware)

// Push a single group-level capability down to every RPC in the group
const OpsRpcs = RpcGroup.make(
  Rpc.make("Diagnostics", { success: Schema.String })
)
  .annotateRpcs(Policy.Required, "ops:diagnostics")
  .middleware(AuthorizeRpcMiddleware)
  .middleware(SessionRpcMiddleware)

const AuthorizeRpcLive = PermissionMiddleware.layer(AuthorizeRpcMiddleware, [DocumentRpcs, OpsRpcs])

// Provide Policy.layer once across AuthorizeRpcLive and your RPC handler layers.
// Or check coverage directly in tests:
const rpcProblems = PermissionMiddleware.validate(AuthorizeRpcMiddleware, [DocumentRpcs, OpsRpcs])
```

> [!TIP]
> On `effect` `4.1.2`, an RPC whose handler calls `policy.require` or `policy.guard` must also include `PermissionError.PermissionError` in its `error` schema. From `effect` `4.1.3` onward, handlers may fail with their middleware's errors automatically ([Effect-TS/effect#10418](https://github.com/Effect-TS/effect/pull/10418)).

### Adding it to an existing app

Two options let an app that already has endpoints, clients, and its own checks move over a few endpoints at a time.

**Keep your own errors.** Clients may already handle errors your API declares. Give the middleware those schemas with `error`, and convert to them with `mapError`, which also receives the principal:

```ts
class AuthorizeMiddleware extends PermissionMiddleware.HttpApi<AuthorizeMiddleware>()(
  "app/AuthorizeMiddleware",
  Policy,
  { error: [SignInRequired, NotAllowed, ServiceUnavailable] }
) {}

const AuthorizeLive = PermissionMiddleware.layer(AuthorizeMiddleware, Api, {
  mapError: (error, principal) => {
    switch (error._tag) {
      case "Unauthenticated":
        return SignInRequired.make({})
      case "PermissionDenied":
        return NotAllowed.make({ userId: Principal.isAuthenticated(principal) ? principal.subject.id : null })
      case "PermissionUnavailable":
        return ServiceUnavailable.make({})
    }
  }
})
```

`mapError` only receives the middleware's errors. Convert errors from `policy.require` in the handler that calls it. `PermissionMiddleware.Rpc` takes one schema, so pass `error: Schema.Union([...])`.

**List what hasn't moved yet.** Name the endpoints that have no annotation in `unannotated`, as `"group.endpoint"`, or by tag for RPCs:

```ts
const unannotated = ["Documents.remove", "Ops.diagnostics"] as const

const AuthorizeLive = PermissionMiddleware.layer(AuthorizeMiddleware, Api, { unannotated })
const problems = PermissionMiddleware.validate(AuthorizeMiddleware, Api, { unannotated })
```

The middleware checks nothing on a listed endpoint, so keep its old check until you annotate it. An unannotated endpoint that isn't listed still stops startup, and so does an entry whose endpoint is now annotated or gone. Nothing stops someone adding a new endpoint and listing it in the same change, so watch for additions to the list in code review.

---

## RBAC and tenant-scoped RBAC

`Principal` leaves attribute shapes to your application so you can model global roles, multi-role sets, or multi-tenant memberships with the same primitives.

### Global RBAC (single or multiple roles)

For plain RBAC, put `role` or `roles` on your principal attributes and check them with `Condition.eq`, `Condition.oneOf`, or `Condition.contains`:

```ts
// Single role per caller
type Role = "viewer" | "editor" | "admin"
// Inside Permission.resource / Permission.capabilities:
const read = Condition.oneOf(principal.attributes.role, ["viewer", "editor", "admin"])
const edit = Condition.oneOf(principal.attributes.role, ["editor", "admin"])
const remove = Condition.eq(principal.attributes.role, "admin")

// Multiple roles per caller (`roles: ReadonlyArray<Role>` or `ReadonlySet<Role>`)
const isAdmin = Condition.contains(principal.attributes.roles, "admin")
```

Choose a tenancy model based on how many tenants each request can access:

### 1. Active tenant per request (`Permission.scoped`)

When each request targets a single tenant (from a header, subdomain, route param, or session) and auth middleware resolves the caller's role for that tenant, use `Permission.scoped` so no action declared through it can omit tenant isolation:

```ts
const TenantOwned = Schema.Struct({ tenantId: TenantId })

const TenantPermission = Permission.scoped(
  CurrentPrincipal,
  TenantOwned,
  ({ principal, resource }) => Condition.eq(resource.tenantId, principal.attributes.tenantId)
)

// Compile-time error if a schema lacks `tenantId: TenantId`.
// Every action declared through `TenantPermission` combines with the tenant check via `Condition.and`.
const ConnectionRules = TenantPermission.resource("connections", Connection, ({ principal }) => ({
  read: Condition.oneOf(principal.attributes.role, ["viewer", "operator", "tenant_admin"]),
  update: Condition.eq(principal.attributes.role, "tenant_admin")
}))
```

### 2. Different roles per tenant in one request (`Principal.lazy` + `Condition.contains`)

When a single caller can hold different roles across multiple tenants or connections (for example, `admin` on connection A and `viewer` on connection B) and a request may touch records across them, bucket tenant IDs by role in a `Principal.lazy` attribute:

```ts
interface StaffMember {
  readonly isSuperAdmin: boolean
  readonly rolesByConnection: Principal.Lazy<{
    readonly admin: ReadonlyArray<ConnectionId>
    readonly viewer: ReadonlyArray<ConnectionId>
  }>
}

const ConnectionRules = Permission.resource(
  CurrentPrincipal,
  "connections",
  Connection,
  ({ principal, resource: conn }) => ({
    read: Condition.any([
      principal.attributes.isSuperAdmin,
      Condition.contains(principal.attributes.rolesByConnection.viewer, conn.id),
      Condition.contains(principal.attributes.rolesByConnection.admin, conn.id)
    ]),
    update: Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.contains(principal.attributes.rolesByConnection.admin, conn.id)
    )
  })
)
```

Because `Condition.simplify` folds `Condition.contains([], conn.id)` to `Condition.never`, `PermissionMiddleware` rejects a viewer-only caller's `update` requests (`admin: []`) at the route boundary with `403` before the handler loads anything, while super-admins short-circuit before `rolesByConnection` is ever loaded.

### 3. Large or dynamic tenant memberships (`Relation.Service`)

If a user can belong to too many tenants to load into an array on `Principal`, declare a relation per role instead and look them up on demand:

```ts
class ConnectionAdmin extends Relation.Service<ConnectionAdmin, UserId, ConnectionId>()("connection:admin") {}
class ConnectionViewer extends Relation.Service<ConnectionViewer, UserId, ConnectionId>()("connection:viewer") {}

// Inside `Permission.resource`:
// update: Condition.related(ConnectionAdmin, principal.subject.id, conn.id)
```

---

## Printing an app's permission map (`permissions.json`)

`PermissionMap` exports declared rules and `Policy.Required` annotations as text, Markdown, or versioned, `Schema`-validated JSON (`permissions.json`):

```ts
import { PermissionMap, PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Schema } from "effect"

// 1. Print rules and aliases as natural-language trees, Markdown, or JSON
console.log(PermissionMap.format(Policy))
console.log(PermissionMap.format(Policy, { format: "markdown" }))
console.log(PermissionMap.format(Policy, { format: "json" }))

// 2. Include HttpApi endpoints (with optional app metadata; guard status comes from the middleware)
const httpMap = PermissionMiddleware.describe(AuthorizeMiddleware, Api, {
  app: "my-api",
  description: "Multi-tenant HTTP API."
})
console.log(PermissionMap.format(httpMap, { format: "markdown" }))

// 3. Include RPC groups
const rpcMap = PermissionMiddleware.describe(AuthorizeRpcMiddleware, [DocumentRpcs, OpsRpcs], {
  app: "my-rpc"
})

// 4. Fail CI when the checked-in `permissions.json` drifts
await expect(`${PermissionMap.format(httpMap, { format: "json" })}\n`).toMatchFileSnapshot("../permissions.json")

// 5. Generate a JSON Schema for `permissions.json`
const jsonSchema = Schema.toJsonSchemaDocument(PermissionMap.PermissionMap)
```

For the `Document` and `Ops` example above, `PermissionMap.format(httpMap)` prints:

```text
my-api
Multi-tenant HTTP API.

Endpoints
  GET  /health           Health.check     -> Public
  GET  /documents/:id    Documents.get    -> documents:read
  GET  /ops/diagnostics  Ops.diagnostics  -> ops:diagnostics

Actions
  documents:read (Document)
    allow when document.orgId is attributes.orgId

  documents:edit (Document)
    allow when all of:
      document.orgId is attributes.orgId
      document.archived is false
      any of:
        attributes.isAdmin
        document.ownerId is subject.id

  documents:delete (Document)
    allow when all of:
      document.orgId is attributes.orgId
      attributes.isAdmin
    forbid when attributes.isImpersonating

  ops:diagnostics
    allow when attributes.isAdmin

Aliases
  documents:readonly  -> documents:read
```

Because this output comes directly from the `Condition` AST and middleware annotations, `PERMISSIONS.md` and `permissions.json` snapshots stay in sync with declared rules and endpoint/RPC boundaries. Handler-level `policy.require` calls and custom condition implementations are not included. See [`examples/http-api/permissions.json`](examples/http-api/permissions.json) and [`examples/rpc-app/permissions.json`](examples/rpc-app/permissions.json) for generated examples verified in CI.

---

## Examples

Three complete, runnable examples live in [`examples/`](examples/) and are type-checked and tested in CI:

1. **Single-file quick start** ([`examples/getting-started.ts`](examples/getting-started.ts)): defines a principal and rules once, then enforces them with `require`, `guard`, `filter`, and guests.
2. **Multi-group Rpc app** ([`examples/rpc-app`](examples/rpc-app)): project and release management RPC server using layered `RpcMiddleware`, org isolation, workspace membership relations, lazy attributes, scoped `Policy.limit` tokens, and support impersonation `forbid` rules.
3. **Multi-group HttpApi service** ([`examples/http-api`](examples/http-api)): multi-tenant integrations HTTP API (`Health`, `Connections`, `SyncJobs`, `Webhooks`, `Ops`) with `HttpApiMiddleware`, group-level capability grants, real HTTP status codes (401/403/404), OpenAPI schemas, tenant switching, and scoped API keys.

Run all three examples:

```sh
pnpm example
```

## Development

```sh
pnpm check         # type-check packages, tests, type tests, and examples
pnpm lint          # run oxlint, dprint formatting check, and elk sync check
pnpm test          # run unit tests across packages and examples
pnpm test-types    # run tstyche type tests
pnpm build         # compile packages and annotate pure calls
pnpm jsdocs --check # verify public API JSDoc
pnpm example       # run all three runnable examples
pnpm validate      # run the full validation suite
```

## License

MIT
