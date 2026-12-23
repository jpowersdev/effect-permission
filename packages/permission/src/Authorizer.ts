/**
 * The service that makes permission decisions.
 *
 * `Authorizer` is the swap point of the permission modules: {@link layer}
 * evaluates an application's rules in process, and an adapter for a remote
 * engine is just another layer for the same service. Handlers and domain
 * services never call it directly; they yield the policy service built by
 * `Permission.Service`, which captures its authorizer at layer construction.
 *
 * A decision is {@link Allow} or {@link Deny}. Failing to decide, for example
 * because a relation lookup failed, is a `PermissionUnavailable` failure and
 * never an allow or a deny.
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import { dual } from "effect/Function"
import * as Layer from "effect/Layer"
import * as LogLevel from "effect/LogLevel"
import type * as Schema from "effect/Schema"
import * as Str from "effect/String"
import * as Condition from "./Condition.ts"
import { RelationsKey } from "./internal/relations.ts"
import type * as Permission from "./Permission.ts"
import * as PermissionError from "./PermissionError.ts"
import type * as Principal from "./Principal.ts"

/**
 * An allowed request.
 *
 * **Details**
 *
 * - For `plan`, `condition` is what a resource must satisfy and `view` is
 *   omitted (`undefined`).
 * - For `check` and `explain`, `condition` is `Condition.always`, and when
 *   the action declares `views`, `view` names the selected view tag.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Allow {
  readonly _tag: "Allow"
  readonly action: string
  readonly condition: Condition.Condition<any>
  readonly view?: string | undefined
}

/**
 * Why a request was denied in a decision: a signed-in caller's
 * `PermissionError.DenyReason`, or `"Unauthenticated"` when the caller is a
 * guest.
 *
 * @stability experimental
 * @category models
 * @since 0.4.0
 */
export type Reason = PermissionError.DenyReason | "Unauthenticated"

/**
 * A denied request, with the reason.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Deny {
  readonly _tag: "Deny"
  readonly action: string
  readonly reason: Reason
}

/**
 * The outcome of a permission check.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Decision = Allow | Deny

/**
 * Creates an {@link Allow} decision.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const allow = (action: string, condition: Condition.Condition<any> = Condition.always): Decision => ({
  _tag: "Allow",
  action,
  condition
})

/**
 * Creates an {@link Allow} decision selecting a named resource view.
 *
 * **When to use**
 *
 * Use when implementing a custom or remote {@link Authorizer} that allows an
 * action declaring `views`.
 *
 * @see {@link allow}
 * @stability experimental
 * @category constructors
 * @since 0.3.0
 */
export const allowView = (action: string, view: string): Decision => ({
  _tag: "Allow",
  action,
  condition: Condition.always,
  view
})

/**
 * Creates a {@link Deny} decision.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const deny = (action: string, reason: Reason): Decision => ({
  _tag: "Deny",
  action,
  reason
})

/**
 * Returns `true` when a decision allows the request.
 *
 * @see {@link isDeny}
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isAllow = (self: Decision): self is Allow => self._tag === "Allow"

/**
 * Returns `true` when a decision denies the request.
 *
 * @see {@link isAllow}
 * @stability experimental
 * @category guards
 * @since 0.3.0
 */
export const isDeny = (self: Decision): self is Deny => self._tag === "Deny"

/**
 * Converts a denial into the error to fail with: `Unauthenticated` (401) for
 * guests, `PermissionDenied` (403) otherwise.
 *
 * @stability experimental
 * @category conversions
 * @since 0.1.0
 */
export const toError = (self: Deny): PermissionError.Unauthenticated | PermissionError.PermissionDenied =>
  self.reason === "Unauthenticated"
    ? PermissionError.Unauthenticated.make({ action: self.action })
    : PermissionError.PermissionDenied.make({ action: self.action, reason: self.reason })

/**
 * A request to check one resource or resource-less action.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Request {
  readonly principal: Principal.Principal<unknown>
  readonly action: string
  readonly resource: unknown
}

/**
 * Where an {@link Authorizer} decision was reached.
 *
 * **Details**
 *
 * - `"guest"`: caller is a guest (`Unauthenticated`).
 * - `"system"`: caller is a system principal (always allowed).
 * - `"unknown-action"`: action is not declared in the permissions object.
 * - `"limit"`: one of the principal's credential limits excluded the action.
 * - `"forbid"`: the action's `forbid` rule matched or evaluated to `"unknown"`
 *   (fail-closed).
 * - `"check"`: the action's `check` rule decided the outcome.
 * - `"views"`: the action's ordered `views` list decided the outcome (selecting
 *   the first matching view or denying when no view matched).
 * - `"plan"`: decided during a preflight `plan` check (before loading a
 *   resource).
 * - `"authorizer"`: produced by an authorizer that does not expose a
 *   clause-level `explain` method.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ExplanationSource =
  | "guest"
  | "system"
  | "unknown-action"
  | "limit"
  | "forbid"
  | "check"
  | "views"
  | "plan"
  | "authorizer"

/**
 * Evaluation outcome for one declared view in an {@link Explanation}.
 *
 * **Details**
 *
 * - `"selected"`: the view's `when` evaluated to `true` and this view was
 *   chosen.
 * - `"not-matched"`: the view's `when` evaluated to `false` or `"unknown"`,
 *   so evaluation continued to later views.
 * - `"skipped"`: an earlier view was already selected.
 *
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export interface ViewExplanation {
  readonly view: string
  readonly outcome: "selected" | "not-matched" | "skipped"
  readonly when?: Condition.Explanation | undefined
}

/**
 * A JSON-serializable explanation of why an {@link Authorizer} allowed or
 * denied a request.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Explanation {
  readonly decision: Decision
  readonly source: ExplanationSource
  readonly forbid?: Condition.Explanation | undefined
  readonly check?: Condition.Explanation | undefined
  readonly views?: ReadonlyArray<ViewExplanation> | undefined
}

/**
 * Formats an {@link Explanation} as a multi-line summary showing the decision,
 * where it stopped, and per-clause outcomes for `forbid`, `check`, and `views`.
 *
 * **When to use**
 *
 * Use to print denial traces in logs, admin tools, or tests.
 *
 * @see {@link Explanation}
 * @stability experimental
 * @category formatting
 * @since 0.1.0
 */
export const formatExplanation = (self: Explanation): string => {
  const header = self.decision._tag === "Allow"
    ? self.decision.view !== undefined
      ? `ALLOW ${self.decision.action} [${self.decision.view}]`
      : `ALLOW ${self.decision.action}`
    : `DENY ${self.decision.action} (${self.decision.reason})`
  const lines: Array<string> = [header]
  if (self.forbid !== undefined) {
    lines.push("  forbid:")
    lines.push(Condition.formatExplanation(self.forbid, { indent: 2 }))
  }
  if (self.check !== undefined) {
    lines.push("  check:")
    lines.push(Condition.formatExplanation(self.check, { indent: 2 }))
  }
  if (self.views !== undefined) {
    lines.push("  views:")
    for (const view of self.views) {
      lines.push(`    [${view.outcome}] ${view.view}`)
      if (view.when !== undefined) {
        lines.push(Condition.formatExplanation(view.when, { indent: 3 }))
      }
    }
  }
  if (self.forbid === undefined && self.check === undefined && self.views === undefined) {
    switch (self.source) {
      case "guest":
        lines.push("  caller is a guest")
        break
      case "system":
        lines.push("  caller is a system principal")
        break
      case "unknown-action":
        lines.push("  action is not declared")
        break
      case "limit":
        lines.push("  action is excluded by principal limits")
        break
      case "plan":
        lines.push(
          self.decision._tag === "Allow"
            ? "  allowed during preflight plan (no resource loaded)"
            : "  denied during preflight plan (no resource loaded)"
        )
        break
      case "authorizer":
        lines.push("  decided by authorizer (no rule breakdown available)")
        break
      case "forbid":
      case "check":
      case "views":
        break
    }
  }
  return Arr.join(lines, "\n")
}

/**
 * The permission decision service.
 *
 * **Details**
 *
 * - `check` decides whether the principal may perform the action on a resource
 *   (or a resource-less capability), using the action's `forbid`, `check`, and
 *   ordered `views` rules. For view-bearing actions, an allowed decision
 *   identifies the selected view by its `_tag` string (`Allow.view`).
 * - `plan` decides whether the principal may perform the action at all. For
 *   resource-bound actions, an allowed plan carries a simplified condition
 *   referring only to resource fields (including `Condition.any` of view
 *   predicates when the action declares `views`) and omits `Allow.view`; for
 *   resource-less actions, `plan` evaluates the rule completely, including
 *   relations and custom conditions.
 * - `explain` is optional and returns a structured {@link Explanation} with
 *   per-clause evaluation outcomes. Custom or remote authorizers may omit it.
 *
 * @stability experimental
 * @category services
 * @since 0.1.0
 */
export class Authorizer extends Context.Service<
  Authorizer,
  {
    readonly check: (request: Request) => Effect.Effect<Decision, PermissionError.PermissionUnavailable>
    readonly plan: (request: {
      readonly principal: Principal.Principal<unknown>
      readonly action: string
    }) => Effect.Effect<Decision, PermissionError.PermissionUnavailable>
    readonly explain?:
      | ((request: Request) => Effect.Effect<Explanation, PermissionError.PermissionUnavailable>)
      | undefined
  }
>()("@jpowersdev/effect-permission/Authorizer") {}

// -----------------------------------------------------------------------------
// Relations
// -----------------------------------------------------------------------------

/**
 * Answers relation lookups for {@link layer}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface RelationStore {
  readonly has: (
    relation: Condition.Relation<any, any>,
    subject: unknown,
    object: unknown
  ) => Effect.Effect<boolean, PermissionError.PermissionUnavailable>
}

/**
 * The relation store service required by {@link layer} whenever rules use
 * `Condition.related`.
 *
 * **Details**
 *
 * Provide one with {@link layerRelations}, or {@link layerRelationsMemory} in
 * tests. Rules that do not use `Condition.related` do not require this service.
 *
 * @stability experimental
 * @category services
 * @since 0.1.0
 */
export class Relations extends Context.Service<Relations, RelationStore>()(
  // @effect-diagnostics-next-line deterministicKeys:off
  RelationsKey
) {}

/**
 * Provides a relation store that answers each relation with its own lookup,
 * such as a database query.
 *
 * **Details**
 *
 * - Lookups receive the subject and object types the relation declares.
 * - A failed lookup is logged and becomes `PermissionUnavailable`.
 * - Looking up a relation that has no resolver is a defect, and so is listing
 *   one twice.
 *
 * **Example** (Answering a relation from a service)
 *
 * ```ts
 * import { Context, Effect, Layer } from "effect"
 * import { Authorizer, Condition } from "@jpowersdev/effect-permission"
 *
 * const UnitMembership = Condition.relation<string, string>("unit:member")
 *
 * class UnitsRepo extends Context.Service<UnitsRepo, {
 *   readonly isMember: (staffId: string, unitId: string) => Effect.Effect<boolean>
 * }>()("app/UnitsRepo") {}
 *
 * const RelationsLive = Layer.unwrap(Effect.map(UnitsRepo, (units) =>
 *   Authorizer.layerRelations([
 *     UnitMembership.resolve((staffId, unitId) => units.isMember(staffId, unitId))
 *   ])))
 * ```
 *
 * @see {@link layerRelationsMemory}
 * @stability experimental
 * @category layers
 * @since 0.11.0
 */
export const layerRelations = <const Resolvers extends ReadonlyArray<Condition.RelationResolver<any>>>(
  resolvers: Resolvers
): Layer.Layer<Relations, never, Effect.Services<ReturnType<Resolvers[number]["has"]>>> => {
  type R = Effect.Services<ReturnType<Resolvers[number]["has"]>>
  const byRelation = new Map<Condition.Relation<any, any>, Condition.RelationResolver<R>["has"]>()
  for (const { has, relation } of resolvers) {
    if (byRelation.has(relation)) {
      throw new Error(`Authorizer.layerRelations: "${relation.name}" is resolved twice`)
    }
    byRelation.set(relation, has)
  }
  return Effect.context<R>().pipe(
    Effect.map((context) => ({
      has: (relation: Condition.Relation<any, any>, subject: unknown, object: unknown) => {
        const has = byRelation.get(relation)
        return has === undefined
          ? Effect.die(new Error(`Authorizer.layerRelations: no resolver for relation "${relation.name}"`))
          : Effect.provideContext(has(subject, object), context)
      }
    })),
    Layer.effect(Relations)
  )
}

/**
 * Provides a relation store that holds a fixed set of facts in memory, for
 * tests and small applications.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerRelationsMemory = (tuples: Iterable<Condition.RelationTuple>): Layer.Layer<Relations> => {
  const facts = new Map<Condition.Relation<any, any>, Map<unknown, Set<unknown>>>()
  for (const tuple of tuples) {
    let subjects = facts.get(tuple.relation)
    if (subjects === undefined) {
      subjects = new Map()
      facts.set(tuple.relation, subjects)
    }
    let objects = subjects.get(tuple.subject)
    if (objects === undefined) {
      objects = new Set()
      subjects.set(tuple.subject, objects)
    }
    objects.add(tuple.object)
  }
  return Layer.succeed(Relations, {
    has: (relation, subject, object) => Effect.succeed(facts.get(relation)?.get(subject)?.has(object) ?? false)
  })
}

// -----------------------------------------------------------------------------
// In-process authorizer
// -----------------------------------------------------------------------------

const expand = (
  groups: ReadonlyMap<string, ReadonlyArray<string>>,
  names: ReadonlyArray<string>
): ReadonlySet<string> => {
  const out = new Set<string>()
  const visit = (name: string) => {
    if (out.has(name)) return
    out.add(name)
    for (const member of groups.get(name) ?? []) visit(member)
  }
  Arr.forEach(names, visit)
  return out
}

const schemaVarName = (schema: Schema.Top | undefined): string => {
  if (schema === undefined) return "resource"
  const annotations = schema.ast.annotations
  const name = typeof annotations?.identifier === "string"
    ? annotations.identifier
    : typeof annotations?.title === "string"
    ? annotations.title
    : null
  if (name === null) return "resource"
  const parts = Str.split("/")(name)
  const leaf = parts[parts.length - 1]
  if (leaf.length === 0) return "resource"
  return `${Str.toLowerCase(leaf[0])}${Str.slice(1)(leaf)}`
}

/**
 * Creates an authorizer that evaluates the rules of a `Permission.Service`
 * policy in process.
 *
 * **Details**
 *
 * - Guests are denied (`Unauthenticated`). System principals are allowed every
 *   action; for view-bearing actions, `check` and `explain` select the first
 *   declared view (`views[0]`, the widest view) while `plan` returns a bare
 *   `allow`.
 * - Each of the principal's limits is expanded through the aliases and must
 *   include the action.
 * - `forbid` overrides `check` and `views`, and fails closed on unknown
 *   (`null`).
 * - When an action declares `views` (ordered most privileged to least
 *   privileged), `views` are evaluated in declaration order after `forbid` and
 *   `check` pass. The first view whose `when` evaluates to `true` wins;
 *   `false` and `unknown` (`null`) fall through to later views. If no view
 *   matches, the request is denied with reason `"NoPermission"`
 *   (`source: "views"`).
 * - Every decision is recorded on the current span as `permission.action`,
 *   `permission.decision`, `permission.reason`, and `permission.view`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const make = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policy: Permission.Policy<I, A, Id, U, Aliases>
): Effect.Effect<Authorizer["Service"], never, Permission.ServicesOf<U>> =>
  Effect.gen(function*() {
    const context = yield* Effect.context<Permission.ServicesOf<U>>()

    const runCondition = <X>(
      effect: Effect.Effect<
        X,
        Condition.CustomConditionError | PermissionError.PermissionUnavailable,
        Permission.ServicesOf<U>
      >
    ): Effect.Effect<X, PermissionError.PermissionUnavailable> =>
      effect.pipe(
        Effect.catchTag(
          "CustomConditionError",
          (error) =>
            Effect.logWarning(`Custom condition "${error.condition}" failed`, error.cause).pipe(
              Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
            )
        ),
        Effect.provideContext(context)
      )

    const evaluateTruth = (
      condition: Condition.Condition<Permission.ServicesOf<U>>,
      principal: unknown,
      resource: unknown
    ): Effect.Effect<boolean | null, PermissionError.PermissionUnavailable> =>
      runCondition(Condition.evaluateTruth(condition, { principal, resource }))

    const explainCondition = (
      condition: Condition.Condition<Permission.ServicesOf<U>>,
      principal: unknown,
      resource: unknown,
      resourceLabel: string
    ): Effect.Effect<Condition.Explanation, PermissionError.PermissionUnavailable> =>
      condition.pipe(Condition.explain({ principal, resource, resourceLabel }), runCondition)

    const precheck = (
      principal: Principal.Principal<unknown>,
      action: string,
      forPlan: boolean
    ): { readonly decision: Decision; readonly source: ExplanationSource } | Permission.Action => {
      switch (principal._tag) {
        case "Guest":
          return { decision: deny(action, "Unauthenticated"), source: "guest" }
        case "System": {
          if (forPlan) return { decision: allow(action), source: "system" }
          const entry = policy.actions.get(action)
          if (entry?.views !== undefined && entry.views.length > 0) {
            return { decision: allowView(action, entry.views[0].name), source: "system" }
          }
          return { decision: allow(action), source: "system" }
        }
      }
      const entry = policy.actions.get(action)
      if (entry === undefined) {
        return { decision: deny(action, "NoPermission"), source: "unknown-action" }
      }
      for (const limit of principal.limits) {
        if (!expand(policy.aliases, limit).has(action)) {
          return { decision: deny(action, "Limit"), source: "limit" }
        }
      }
      return entry
    }

    // Shared ordered evaluation used by both `decide` and `explain` so logging
    // wrappers can never select a different view than the unlogged path.
    const selectView = <Traced extends boolean>(
      action: string,
      views: ReadonlyArray<Permission.ActionView>,
      principal: unknown,
      resource: unknown,
      resourceLabel: string,
      traced: Traced
    ): Effect.Effect<
      {
        readonly decision: Decision
        readonly views: Traced extends true ? ReadonlyArray<ViewExplanation> : undefined
      },
      PermissionError.PermissionUnavailable
    > =>
      Effect.gen(function*() {
        const trace: Array<ViewExplanation> | undefined = traced ? [] : undefined
        for (let i = 0; i < views.length; i++) {
          const view = views[i]
          if (traced) {
            const when = yield* explainCondition(view.when, principal, resource, resourceLabel)
            if (when.outcome === "true") {
              trace!.push({ view: view.name, outcome: "selected", when })
              for (let j = i + 1; j < views.length; j++) {
                trace!.push({ view: views[j].name, outcome: "skipped" })
              }
              return { decision: allowView(action, view.name), views: trace as any }
            }
            trace!.push({ view: view.name, outcome: "not-matched", when })
          } else {
            const matched = yield* evaluateTruth(view.when, principal, resource)
            if (matched === true) {
              return { decision: allowView(action, view.name), views: undefined as any }
            }
          }
        }
        return { decision: deny(action, "NoPermission"), views: trace as any }
      })

    const decide = (
      request: Request
    ): Effect.Effect<Decision, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action, false)
        if ("decision" in entry) {
          return entry.decision
        }
        // Fail closed on forbid: unknown (`null`) denies just like `true`, matching `plan`'s `check AND NOT forbid`
        if (entry.forbid !== undefined) {
          const forbidden = yield* evaluateTruth(entry.forbid, request.principal, request.resource)
          if (forbidden !== false) {
            return deny(request.action, "Forbidden")
          }
        }
        const allowed = (yield* evaluateTruth(entry.check, request.principal, request.resource)) === true
        if (!allowed) {
          return deny(request.action, "NoPermission")
        }
        if (entry.views !== undefined) {
          const selected = yield* selectView(
            request.action,
            entry.views,
            request.principal,
            request.resource,
            "",
            false
          )
          return selected.decision
        }
        return allow(request.action)
      })

    const explain = (
      request: Request
    ): Effect.Effect<Explanation, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action, false)
        if ("decision" in entry) {
          return entry
        }
        const resourceLabel = schemaVarName(entry.resource)
        let forbid: Condition.Explanation | undefined
        if (entry.forbid !== undefined) {
          forbid = yield* explainCondition(entry.forbid, request.principal, request.resource, resourceLabel)
          if (forbid.outcome !== "false") {
            return {
              decision: deny(request.action, "Forbidden"),
              source: "forbid",
              forbid
            }
          }
        }
        const check = yield* explainCondition(entry.check, request.principal, request.resource, resourceLabel)
        if (check.outcome !== "true") {
          return {
            decision: deny(request.action, "NoPermission"),
            source: "check",
            ...(forbid !== undefined ? { forbid } : {}),
            check
          }
        }
        if (entry.views !== undefined) {
          const selected = yield* selectView(
            request.action,
            entry.views,
            request.principal,
            request.resource,
            resourceLabel,
            true
          )
          return {
            decision: selected.decision,
            source: "views",
            ...(forbid !== undefined ? { forbid } : {}),
            check,
            views: selected.views
          }
        }
        return {
          decision: allow(request.action),
          source: "check",
          ...(forbid !== undefined ? { forbid } : {}),
          check
        }
      })

    const plan = (request: {
      readonly principal: Principal.Principal<unknown>
      readonly action: string
    }): Effect.Effect<Decision, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action, true)
        if ("decision" in entry) {
          return entry.decision
        }
        // Resource-less actions have no entity check later in the handler, so
        // evaluate them completely (including relations and custom conditions).
        if (entry.resource === undefined) {
          return yield* decide({ principal: request.principal, action: request.action, resource: undefined })
        }
        if (entry.forbid !== undefined) {
          const simplifiedForbid = yield* Condition.simplify(entry.forbid, request.principal)
          if (simplifiedForbid._tag === "Literal" && simplifiedForbid.value !== false) {
            return deny(request.action, "Forbidden")
          }
        }
        const clauses: Array<Condition.Condition<any>> = [entry.check]
        if (entry.forbid !== undefined) {
          clauses.push(Condition.not(entry.forbid))
        }
        if (entry.views !== undefined) {
          clauses.push(Condition.any(Arr.map(entry.views, (view) => view.when)))
        }
        const residual = yield* Condition.simplify(Condition.all(clauses), request.principal)
        if (!Condition.isNever(residual)) {
          return allow(request.action, residual)
        }
        return deny(request.action, "NoPermission")
      })

    const record = <X, E>(
      effect: Effect.Effect<X, E>,
      getDecision: (value: X) => Decision,
      name: string,
      action: string
    ) =>
      effect.pipe(
        Effect.tap((value) => {
          const decision = getDecision(value)
          return Effect.annotateCurrentSpan({
            "permission.decision": decision._tag,
            "permission.reason": decision._tag === "Deny" ? decision.reason : undefined,
            "permission.view": decision._tag === "Allow" ? decision.view : undefined
          })
        }),
        Effect.withSpan(name, { attributes: { "permission.action": action } })
      )

    return Authorizer.of({
      check: (request) => record(decide(request), (decision) => decision, "Authorizer.check", request.action),
      plan: (request) => record(plan(request), (decision) => decision, "Authorizer.plan", request.action),
      explain: (request) =>
        record(explain(request), (explanation) => explanation.decision, "Authorizer.explain", request.action)
    })
  })

/**
 * Provides an authorizer that evaluates the rules of a `Permission.Service`
 * class in process. Combine with `Policy.fromAuthorizer` after decorating with
 * {@link tap} or {@link logDenials}, or use `Policy.layer` directly when no
 * customization is needed.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layer = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policy: Permission.Policy<I, A, Id, U, Aliases>
): Layer.Layer<Authorizer, never, Permission.ServicesOf<U>> => Layer.effect(Authorizer, make(policy))

/**
 * Provides an authorizer that denies every request.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerDenyAll: Layer.Layer<Authorizer> = Layer.succeed(Authorizer, {
  check: (request) => Effect.succeed(deny(request.action, "NoPermission")),
  plan: (request) => Effect.succeed(deny(request.action, "NoPermission"))
})

/**
 * Provides an authorizer that allows every request.
 *
 * **Gotchas**
 *
 * Only for tests and prototypes. Nothing is checked. View-bearing actions fail
 * closed with `PermissionUnavailable` under this layer because it does not
 * select a view tag; use `Policy.layer` with `Principal.system` to test
 * view-bearing actions as a privileged caller.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerUnsafeAllowAll: Layer.Layer<Authorizer> = Layer.succeed(Authorizer, {
  check: (request) => Effect.succeed(allow(request.action)),
  plan: (request) => Effect.succeed(allow(request.action))
})

const CheckExplainSymbol: unique symbol = Symbol.for("@jpowersdev/effect-permission/Authorizer/checkExplain")

type CheckExplainFn = (request: Request) => Effect.Effect<Explanation, PermissionError.PermissionUnavailable>

const explainOf = (base: Authorizer["Service"]): CheckExplainFn => (request) =>
  base.explain !== undefined
    ? base.explain(request)
    : base.check(request).pipe(Effect.map((decision): Explanation => ({ decision, source: "authorizer" })))

const checkExplainOf = (base: Authorizer["Service"]): CheckExplainFn => {
  const stacked = (base as unknown as { readonly [CheckExplainSymbol]?: CheckExplainFn })[CheckExplainSymbol]
  return stacked ?? explainOf(base)
}

const attachCheckExplain = (
  service: Authorizer["Service"],
  checkExplain: CheckExplainFn
): Authorizer["Service"] => {
  Object.defineProperty(service, CheckExplainSymbol, {
    value: checkExplain,
    enumerable: false
  })
  return service
}

/**
 * Whether `tap` and `logDenials` report the current decision. `false` for policy
 * methods that ask a question, where a `Deny` is an answer and not a refusal.
 *
 * @internal
 */
export const IsReported = Context.Reference<boolean>("@jpowersdev/effect-permission/Authorizer/IsReported", {
  defaultValue: () => true
})

const planExplanation = (decision: Decision): Explanation => {
  if (decision._tag === "Allow") {
    return { decision, source: "plan" }
  }
  const source: ExplanationSource = decision.reason === "Unauthenticated"
    ? "guest"
    : decision.reason === "Limit"
    ? "limit"
    : "plan"
  return { decision, source }
}

/**
 * Wraps an {@link Authorizer} layer so `check` and `plan` decisions invoke
 * `onExplanation` with a structured {@link Explanation}, without changing the
 * returned `Decision` or wire errors. Policy methods that only ask a question
 * (`can`, `filter`, `plan`, `preflight`, and `allowed`) don't invoke it.
 *
 * **When to use**
 *
 * Use to forward decision traces to an audit sink, metrics, or custom logger
 * without double-evaluating rules.
 *
 * **Details**
 *
 * When the underlying authorizer implements `explain`, `check` delegates to
 * `explain` once and returns `explanation.decision`, so relations and custom
 * conditions are never evaluated twice. Calling `explain` directly does not
 * invoke `onExplanation` (even when the base authorizer omits `explain`).
 * Multiple `tap` and {@link logDenials} layers compose cleanly in any order;
 * custom `Authorizer` wrappers that override `check` must also override or
 * omit `explain` so `tap` and `logDenials` do not bypass the overridden
 * decision.
 *
 * @see {@link logDenials}
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const tap: {
  <R2 = never>(
    onExplanation: (explanation: Explanation, request: Request) => Effect.Effect<void, never, R2>
  ): <E, R>(self: Layer.Layer<Authorizer, E, R>) => Layer.Layer<Authorizer, E, R | R2>
  <E, R, R2 = never>(
    self: Layer.Layer<Authorizer, E, R>,
    onExplanation: (explanation: Explanation, request: Request) => Effect.Effect<void, never, R2>
  ): Layer.Layer<Authorizer, E, R | R2>
} = dual(
  2,
  <E, R, R2 = never>(
    self: Layer.Layer<Authorizer, E, R>,
    onExplanation: (explanation: Explanation, request: Request) => Effect.Effect<void, never, R2>
  ): Layer.Layer<Authorizer, E, R | R2> =>
    Layer.effect(
      Authorizer,
      Effect.gen(function*() {
        const base = yield* Authorizer
        const baseCheckExplain = checkExplainOf(base)
        const baseExplain = explainOf(base)
        const context = yield* Effect.context<R2>()
        const notify = (explanation: Explanation, request: Request) =>
          onExplanation(explanation, request).pipe(Effect.provideContext(context))

        const checkExplain: CheckExplainFn = (request) =>
          Effect.gen(function*() {
            const explanation = yield* baseCheckExplain(request)
            yield* notify(explanation, request)
            return explanation
          })

        return attachCheckExplain(
          Authorizer.of({
            check: (request) =>
              Effect.gen(function*() {
                if (!(yield* IsReported)) return yield* base.check(request)
                const explanation = yield* checkExplain(request)
                return explanation.decision
              }),
            plan: (request) =>
              Effect.gen(function*() {
                const decision = yield* base.plan(request)
                if (!(yield* IsReported)) return decision
                yield* notify(planExplanation(decision), {
                  principal: request.principal,
                  action: request.action,
                  resource: undefined
                })
                return decision
              }),
            explain: baseExplain
          }),
          checkExplain
        )
      })
    ).pipe(Layer.provide(self))
)

/**
 * Wraps an {@link Authorizer} layer so denied checks and plans are logged on
 * the server with their formatted {@link Explanation}, while wire errors
 * (`PermissionDenied`, `Unauthenticated`) remain unchanged. Policy methods that
 * only ask a question (`can`, `filter`, `plan`, `preflight`, and `allowed`) log
 * nothing.
 *
 * **When to use**
 *
 * Use to surface per-clause denial traces in server logs during development or
 * debugging without exposing rule details to clients.
 *
 * **Details**
 *
 * Defaults to log level `"Debug"`. Checks `LogLevel.isEnabled(level)` before
 * running `explain`, so when the configured level is disabled on the current
 * fiber, `check` runs the fast path with zero explanation overhead. Each
 * logged denial is annotated with `permission.action`, `permission.reason`,
 * and `permission.source`.
 *
 * @see {@link tap}
 * @see {@link formatExplanation}
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const logDenials: {
  (options?: { readonly level?: LogLevel.Severity | undefined }): <E, R>(
    self: Layer.Layer<Authorizer, E, R>
  ) => Layer.Layer<Authorizer, E, R>
  <E, R>(
    self: Layer.Layer<Authorizer, E, R>,
    options?: { readonly level?: LogLevel.Severity | undefined }
  ): Layer.Layer<Authorizer, E, R>
} = dual(
  (args) => Layer.isLayer(args[0]),
  <E, R>(
    self: Layer.Layer<Authorizer, E, R>,
    options?: { readonly level?: LogLevel.Severity | undefined }
  ): Layer.Layer<Authorizer, E, R> => {
    const level: LogLevel.Severity = options?.level ?? "Debug"
    const log = (explanation: Explanation) =>
      explanation.decision._tag === "Deny"
        ? Effect.logWithLevel(level)(formatExplanation(explanation)).pipe(
          Effect.annotateLogs({
            "permission.action": explanation.decision.action,
            "permission.reason": explanation.decision.reason,
            "permission.source": explanation.source
          })
        )
        : Effect.void

    return Layer.effect(
      Authorizer,
      Effect.gen(function*() {
        const base = yield* Authorizer
        const baseCheckExplain = checkExplainOf(base)
        const baseExplain = explainOf(base)

        const checkExplain: CheckExplainFn = (request) =>
          Effect.gen(function*() {
            const explanation = yield* baseCheckExplain(request)
            const enabled = yield* LogLevel.isEnabled(level)
            if (enabled) {
              yield* log(explanation)
            }
            return explanation
          })

        return attachCheckExplain(
          Authorizer.of({
            check: (request) =>
              Effect.gen(function*() {
                const enabled = (yield* IsReported) && (yield* LogLevel.isEnabled(level))
                if (!enabled) {
                  return yield* base.check(request)
                }
                const explanation = yield* baseCheckExplain(request)
                yield* log(explanation)
                return explanation.decision
              }),
            plan: (request) =>
              Effect.gen(function*() {
                const decision = yield* base.plan(request)
                if (decision._tag === "Deny" && (yield* IsReported)) {
                  const enabled = yield* LogLevel.isEnabled(level)
                  if (enabled) {
                    yield* log(planExplanation(decision))
                  }
                }
                return decision
              }),
            explain: baseExplain
          }),
          checkExplain
        )
      })
    ).pipe(Layer.provide(self))
  }
)
