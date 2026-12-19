/**
 * The service that makes permission decisions.
 *
 * `Authorizer` is the swap point of the permission modules: {@link layer}
 * evaluates an application's rules in process, and an adapter for a remote
 * engine is just another layer for the same service. Handlers never call it
 * directly; they go through the typed object built by `Permission.make`.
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
import type * as Permission from "./Permission.ts"
import * as PermissionError from "./PermissionError.ts"
import type * as Principal from "./Principal.ts"

/**
 * An allowed request. For plans, `condition` is what a resource must satisfy;
 * for checks on a single resource or resource-less action it is always
 * `Condition.always`.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Allow {
  readonly _tag: "Allow"
  readonly action: string
  readonly condition: Condition.Condition<any>
}

/**
 * Why a request was denied: a signed-in caller's reason, or `Unauthenticated`
 * when the caller is a guest.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type DenyReason = PermissionError.DenyReason | "Unauthenticated"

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
  readonly reason: DenyReason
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
 * Creates a {@link Deny} decision.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const deny = (action: string, reason: DenyReason): Decision => ({
  _tag: "Deny",
  action,
  reason
})

/**
 * Returns `true` when a decision allows the request.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isAllow = (self: Decision): self is Allow => self._tag === "Allow"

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
  | "plan"
  | "authorizer"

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
}

/**
 * Formats an {@link Explanation} as a multi-line summary showing the decision,
 * where it stopped, and per-clause outcomes for `forbid` and `check`.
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
    ? `ALLOW ${self.decision.action}`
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
  if (self.forbid === undefined && self.check === undefined) {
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
 *   (or a resource-less capability), using the action's `check` and `forbid`
 *   rules.
 * - `plan` decides whether the principal may perform the action at all. For
 *   resource-bound actions, an allowed plan carries a simplified condition
 *   referring only to resource fields; for resource-less actions, `plan`
 *   evaluates the rule completely, including relations and custom conditions.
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
export type RelationStore = Condition.RelationStore

/**
 * The relation store service required by {@link layer} whenever rules use
 * `Condition.related`.
 *
 * **Details**
 *
 * Provide one with {@link layerRelationsMemory} or a backend store such as
 * `@jpowersdev/effect-permission-sql`. Rules that do not use
 * `Condition.related` do not require this service.
 *
 * @stability experimental
 * @category services
 * @since 0.1.0
 */
export type Relations = Condition.Relations

/**
 * The relation store service required by {@link layer} whenever rules use
 * `Condition.related`.
 *
 * **Details**
 *
 * Provide one with {@link layerRelationsMemory} or a backend store such as
 * `@jpowersdev/effect-permission-sql`. Rules that do not use
 * `Condition.related` do not require this service.
 *
 * @stability experimental
 * @category services
 * @since 0.1.0
 */
export const Relations: typeof Condition.Relations = Condition.Relations

/**
 * Provides a relation store that holds a fixed set of facts in memory, for
 * tests and small applications.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerRelationsMemory = (tuples: Iterable<Condition.RelationTuple>): Layer.Layer<Condition.Relations> => {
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
  return Layer.succeed(Condition.Relations, {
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
 * Creates an authorizer that evaluates the rules of a `Permission.make`
 * object in process.
 *
 * **Details**
 *
 * - Guests are denied and system principals are allowed every action.
 * - Each of the principal's limits is expanded through the aliases and must
 *   include the action.
 * - `forbid` overrides `check`.
 * - Every decision is recorded on the current span as `permission.action`,
 *   `permission.decision`, and `permission.reason`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const make = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  permissions: Permission.Permissions<I, A, Id, U, Aliases>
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
      action: string
    ): { readonly decision: Decision; readonly source: ExplanationSource } | Permission.Action => {
      switch (principal._tag) {
        case "Guest":
          return { decision: deny(action, "Unauthenticated"), source: "guest" }
        case "System":
          return { decision: allow(action), source: "system" }
      }
      const entry = permissions.actions.get(action)
      if (entry === undefined) {
        return { decision: deny(action, "NoPermission"), source: "unknown-action" }
      }
      for (const limit of principal.limits) {
        if (!expand(permissions.aliases, limit).has(action)) {
          return { decision: deny(action, "Limit"), source: "limit" }
        }
      }
      return entry
    }

    const decide = (
      request: Request
    ): Effect.Effect<Decision, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action)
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
        return (yield* evaluateTruth(entry.check, request.principal, request.resource)) === true
          ? allow(request.action)
          : deny(request.action, "NoPermission")
      })

    const explain = (
      request: Request
    ): Effect.Effect<Explanation, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action)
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
        const decision = check.outcome === "true"
          ? allow(request.action)
          : deny(request.action, "NoPermission")
        return {
          decision,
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
        const entry = precheck(request.principal, request.action)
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
        const residual = yield* Condition.simplify(
          entry.forbid === undefined ? entry.check : Condition.and(entry.check, Condition.not(entry.forbid)),
          request.principal
        )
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
            "permission.reason": decision._tag === "Deny" ? decision.reason : undefined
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
 * Provides an authorizer that evaluates the rules of a `Permission.make`
 * object in process. `Permissions.layer` is a shorthand for this.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layer = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  permissions: Permission.Permissions<I, A, Id, U, Aliases>
): Layer.Layer<Authorizer, never, Permission.ServicesOf<U>> => Layer.effect(Authorizer, make(permissions))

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
 * Only for tests and prototypes. Nothing is checked.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerUnsafeAllowAll: Layer.Layer<Authorizer> = Layer.succeed(Authorizer, {
  check: (request) => Effect.succeed(allow(request.action)),
  plan: (request) => Effect.succeed(allow(request.action))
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
 * Wraps an {@link Authorizer} layer so every `check` and `plan` decision
 * invokes `onExplanation` with a structured {@link Explanation}, without
 * changing the returned `Decision` or wire errors.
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
 * invoke `onExplanation`.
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
        const context = yield* Effect.context<R2>()
        const notify = (explanation: Explanation, request: Request) =>
          onExplanation(explanation, request).pipe(Effect.provideContext(context))

        return Authorizer.of({
          check: (request) =>
            Effect.gen(function*() {
              const explanation: Explanation = base.explain !== undefined
                ? yield* base.explain(request)
                : { decision: yield* base.check(request), source: "authorizer" }
              yield* notify(explanation, request)
              return explanation.decision
            }),
          plan: (request) =>
            Effect.gen(function*() {
              const decision = yield* base.plan(request)
              yield* notify(planExplanation(decision), {
                principal: request.principal,
                action: request.action,
                resource: undefined
              })
              return decision
            }),
          ...(base.explain !== undefined ? { explain: base.explain } : {})
        })
      })
    ).pipe(Layer.provide(self))
)

/**
 * Wraps an {@link Authorizer} layer so denied checks and plans are logged on
 * the server with their formatted {@link Explanation}, while wire errors
 * (`PermissionDenied`, `Unauthenticated`) remain unchanged.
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
        return Authorizer.of({
          check: (request) =>
            Effect.gen(function*() {
              const enabled = yield* LogLevel.isEnabled(level)
              if (!enabled) {
                return yield* base.check(request)
              }
              const explanation: Explanation = base.explain !== undefined
                ? yield* base.explain(request)
                : { decision: yield* base.check(request), source: "authorizer" }
              yield* log(explanation)
              return explanation.decision
            }),
          plan: (request) =>
            Effect.gen(function*() {
              const decision = yield* base.plan(request)
              if (decision._tag === "Deny") {
                const enabled = yield* LogLevel.isEnabled(level)
                if (enabled) {
                  yield* log(planExplanation(decision))
                }
              }
              return decision
            }),
          ...(base.explain !== undefined ? { explain: base.explain } : {})
        })
      })
    ).pipe(Layer.provide(self))
  }
)
