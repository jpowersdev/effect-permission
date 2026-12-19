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
import * as Layer from "effect/Layer"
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

    const evaluateTruth = (
      condition: Condition.Condition<Permission.ServicesOf<U>>,
      principal: unknown,
      resource: unknown
    ): Effect.Effect<boolean | null, PermissionError.PermissionUnavailable> =>
      Condition.evaluateTruth(condition, { principal, resource }).pipe(
        Effect.catchTag(
          "CustomConditionError",
          (error) =>
            Effect.logWarning(`Custom condition "${error.condition}" failed`, error.cause).pipe(
              Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
            )
        ),
        Effect.provideContext(context)
      )

    const precheck = (
      principal: Principal.Principal<unknown>,
      action: string
    ): Decision | Permission.Action => {
      switch (principal._tag) {
        case "Guest":
          return deny(action, "Unauthenticated")
        case "System":
          return allow(action)
      }
      const entry = permissions.actions.get(action)
      if (entry === undefined) {
        return deny(action, "NoPermission")
      }
      for (const limit of principal.limits) {
        if (!expand(permissions.aliases, limit).has(action)) {
          return deny(action, "Limit")
        }
      }
      return entry
    }

    const decide = (
      request: Request
    ): Effect.Effect<Decision, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action)
        if ("_tag" in entry) {
          return entry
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

    const plan = (request: {
      readonly principal: Principal.Principal<unknown>
      readonly action: string
    }): Effect.Effect<Decision, PermissionError.PermissionUnavailable> =>
      Effect.gen(function*() {
        const entry = precheck(request.principal, request.action)
        if ("_tag" in entry) {
          return entry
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

    const record = <E>(effect: Effect.Effect<Decision, E>, name: string, action: string) =>
      effect.pipe(
        Effect.tap((decision) =>
          Effect.annotateCurrentSpan({
            "permission.decision": decision._tag,
            "permission.reason": decision._tag === "Deny" ? decision.reason : undefined
          })
        ),
        Effect.withSpan(name, { attributes: { "permission.action": action } })
      )

    return Authorizer.of({
      check: (request) => record(decide(request), "Authorizer.check", request.action),
      plan: (request) => record(plan(request), "Authorizer.plan", request.action)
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
