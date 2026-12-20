/**
 * The caller a permission check is about.
 *
 * A principal is authenticated, a guest, or the system. Authenticated
 * principals carry a subject, the application's own attributes (roles,
 * memberships, capabilities, impersonation metadata), and optional limits on
 * which actions the request may use.
 *
 * Applications provide the principal as their own `Context.Service`, so the
 * attribute type is theirs and handlers that check permissions require it. The
 * subject id type can be the application's own too, such as a branded id.
 *
 * An attribute that costs a lookup can be {@link lazy}: it is loaded the first
 * time a rule or handler reads it, then kept for the life of the principal.
 *
 * **Example** (Declaring the application's principal)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import type { Principal } from "@jpowersdev/effect-permission"
 *
 * class Member extends Schema.Class<Member>("app/Member")({
 *   orgId: Schema.String,
 *   role: Schema.Literals(["owner", "member"])
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<Member>
 * >()("app/CurrentPrincipal") {}
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import type * as Brand from "effect/Brand"
import type * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Effectable from "effect/Effectable"
import { dual, identity } from "effect/Function"
import * as Predicate from "effect/Predicate"
import type * as Types from "effect/Types"
import type * as Condition from "./Condition.ts"
import { makeRef } from "./internal/ref.ts"
import * as PermissionError from "./PermissionError.ts"

const LazyTypeId = "~@jpowersdev/effect-permission/Principal/Lazy" as const

/**
 * Who a principal is: a user or a service, identified by an id.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Subject<out Id extends string = string> {
  readonly kind: "user" | "service"
  readonly id: Id
}

/**
 * A signed-in principal with application-defined attributes.
 *
 * **Details**
 *
 * - `limits` restricts which actions this request may use, whatever the rules
 *   allow. Every limit must include the action. Use it for credentials that are
 *   narrower than the person, such as links sent by text message or API keys.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Authenticated<out A, out Id extends string = string> {
  readonly _tag: "Authenticated"
  readonly subject: Subject<Id>
  readonly attributes: A
  readonly limits: ReadonlyArray<ReadonlyArray<string>>
}

/**
 * An anonymous principal. Guests are denied every action.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Guest {
  readonly _tag: "Guest"
}

/**
 * The application acting on its own authority, for background jobs and
 * internal tasks. System principals are allowed every action.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface System {
  readonly _tag: "System"
  readonly name: string
}

/**
 * The caller a permission check is about.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Principal<A, Id extends string = string> = Authenticated<A, Id> | Guest | System

/**
 * The fields of an authenticated principal that rules can reference.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Fields<A, Id extends string = string> {
  readonly subject: Subject<Id>
  readonly attributes: A
}

/**
 * References to the fields of an authenticated principal, as received by rule
 * definitions.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Refs<A, Id extends string = string> = Condition.Refs<Fields<A, Id>>

/**
 * Creates typed principal field references for defining shared predicates
 * outside individual `Permission.resource`, `Permission.scoped`, or
 * `Permission.capabilities` callbacks.
 *
 * **When to use**
 *
 * Use when several resources or rules share the same principal checks (such as
 * `isAdmin`, role checks, or impersonation forbids) and you want to define them
 * once at module level.
 *
 * **Example** (Sharing principal predicates across rule sets)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Principal } from "@jpowersdev/effect-permission"
 *
 * class Member extends Schema.Class<Member>("app/Member")({
 *   role: Schema.Literals(["admin", "member"]),
 *   isSuperAdmin: Schema.Boolean
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<Member>
 * >()("app/CurrentPrincipal") {}
 *
 * const { attributes: caller } = Principal.refs(CurrentPrincipal)
 *
 * const isAdmin = Condition.or(
 *   caller.isSuperAdmin,
 *   Condition.eq(caller.role, "admin")
 * )
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.4.0
 */
export const refs = <I, A, Id extends string = string>(
  _principal: Context.Key<I, Principal<A, Id>>
): Refs<A, Id> => makeRef("principal", [])

/**
 * An attribute created with {@link lazy}. It is loaded the first time
 * something reads it, then kept for the life of the principal.
 *
 * **Details**
 *
 * A lazy attribute is an effect, so handlers read it with `yield*`. Rules
 * refer to it like any other attribute, and the authorizer loads it only when
 * a condition reaches it: for a super admin,
 * `Condition.or(principal.attributes.isSuperAdmin, ...)` never loads what comes
 * after.
 *
 * Callers that read it at the same time share one load. A load that fails is
 * logged and fails with `PermissionUnavailable`, and that failure is kept too,
 * so every check in a request gets the same answer.
 *
 * **Gotchas**
 *
 * The value is kept as long as the principal is. Build a principal for each
 * request, as authentication middleware does, so a change to the attribute
 * shows up on the next request.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Lazy<out A> extends Effect.Effect<A, PermissionError.PermissionUnavailable> {
  readonly [LazyTypeId]: {
    readonly _A: Types.Covariant<A>
  }
}

/**
 * The value of an attribute: what a {@link Lazy} attribute loads, or the
 * attribute itself.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
// Matching on the one property is much cheaper than matching `Lazy`, which
// would compare every member of `Effect`
export type Loaded<A> = A extends { readonly [LazyTypeId]: { readonly _A: Types.Covariant<infer B> } } ? B : A

/**
 * The type an attribute given to {@link make} as a bare effect must have
 * instead, so the error names the attribute. Wrap the effect with
 * {@link lazy}.
 *
 * @stability experimental
 * @category type-level errors
 * @since 0.1.0
 */
export interface NotLazy<Key extends PropertyKey> {
  readonly "is an effect, so wrap it with Principal.lazy": Key
}

// Rejects attributes, or a top-level attribute, that are an effect but not
// lazy, which conditions would read as a plain value
type LazyOnly<A> = A extends { readonly [LazyTypeId]: unknown } ? unknown
  : A extends Effect.Effect<any, any, any> ? NotLazy<"attributes">
  : {
    readonly [K in keyof A]: A[K] extends { readonly [LazyTypeId]: unknown } ? unknown
      : A[K] extends Effect.Effect<any, any, any> ? NotLazy<K>
      : unknown
  }

class LazyImpl<A> extends Effectable.Class<A, PermissionError.PermissionUnavailable> {
  readonly [LazyTypeId] = { _A: identity }
  readonly load: Effect.Effect<A, PermissionError.PermissionUnavailable>
  cached: Effect.Effect<A, PermissionError.PermissionUnavailable> | undefined
  constructor(load: Effect.Effect<A, PermissionError.PermissionUnavailable>) {
    super()
    this.load = load
  }
  asEffect(): Effect.Effect<A, PermissionError.PermissionUnavailable> {
    // Two first reads may each make a cached effect, but only the first one
    // kept is ever run
    return Effect.suspend(() =>
      this.cached ?? this.load.pipe(Effect.cached, Effect.flatMap((cached) => (this.cached ??= cached)))
    )
  }
  override toJSON() {
    return { _id: "Principal.Lazy" }
  }
}

/**
 * Creates an attribute that runs `load` the first time something reads it,
 * then keeps the result.
 *
 * **Details**
 *
 * A lazy attribute can be at any depth of the attributes, such as
 * `org: { plan: Principal.lazy(loadPlan(orgId)) }`. It can also be the whole
 * attributes object, loaded the first time a rule or handler reads any of it:
 * `Principal.lazy(Effect.all({ ... }))`. `load` can't require services, so
 * close over them where the principal is built.
 *
 * **Example** (Loading an attribute only when a rule needs it)
 *
 * ```ts
 * import { Effect } from "effect"
 * import { Principal } from "@jpowersdev/effect-permission"
 *
 * declare const managedUnitIds: (profileId: string) => Effect.Effect<ReadonlyArray<string>>
 *
 * const principal = Principal.make({
 *   subject: "profile_1",
 *   attributes: {
 *     isSuperAdmin: false,
 *     managedUnitIds: Principal.lazy(managedUnitIds("profile_1"))
 *   }
 * })
 *
 * const program = Effect.gen(function*() {
 *   const unitIds = yield* principal.attributes.managedUnitIds
 *   yield* Effect.log(unitIds)
 * })
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const lazy = <A, E>(load: Effect.Effect<A, E>): Lazy<A> =>
  new LazyImpl(load.pipe(
    Effect.catch((cause) =>
      Effect.logWarning("A lazy principal attribute failed to load", cause).pipe(
        Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
      )
    )
  ))

/** @internal */
export const isLazy = (u: unknown): u is Lazy<unknown> => Predicate.hasProperty(u, LazyTypeId)

const toSubject = <Id extends string>(subject: Subject<Id> | Id): Subject<Id> =>
  typeof subject === "string" ? { kind: "user", id: subject } : subject

// A literal subject widens to `string`, like `let`; a branded id keeps its brand
type IdOf<Id extends string> = Id extends Brand.Brand<any> ? Id : string

/**
 * Creates an authenticated principal. A string subject is a user id. A
 * branded subject id, such as a `Schema.brand` id, becomes the principal's id
 * type; any other id is a `string`.
 *
 * **Gotchas**
 *
 * An attribute that is an effect must be wrapped with {@link lazy}, or
 * conditions would read the effect itself as the value.
 *
 * **Example** (Creating a principal)
 *
 * ```ts
 * import { Principal } from "@jpowersdev/effect-permission"
 *
 * const principal = Principal.make({
 *   subject: "profile_1",
 *   attributes: { orgId: "org_1", role: "member" as const }
 * })
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const make = <A, Id extends string = string>(options: {
  readonly subject: Subject<Id> | Id
  readonly attributes: A & LazyOnly<A>
  readonly limit?: never
}): Authenticated<A, IdOf<Id>> => {
  if ("limit" in options && (options as { readonly limit?: unknown }).limit !== undefined) {
    throw new Error(
      "Principal.make: the untyped `limit` option was removed; pipe the principal into `Policy.limit(...)` (or `Principal.withLimit(...)` for dynamic scopes) instead."
    )
  }
  return {
    _tag: "Authenticated",
    subject: toSubject(options.subject as Subject<IdOf<Id>> | IdOf<Id>),
    attributes: options.attributes,
    limits: []
  }
}

/**
 * The anonymous principal.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const guest: Guest = { _tag: "Guest" }

/**
 * Creates a system principal for work the application does on its own
 * authority. The name identifies the job in decision logs.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const system = (name: string): System => ({ _tag: "System", name })

/**
 * Returns `true` when a principal is authenticated.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isAuthenticated = <A, Id extends string>(self: Principal<A, Id>): self is Authenticated<A, Id> =>
  self._tag === "Authenticated"

/**
 * Returns `true` when a principal is a guest.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isGuest = <A, Id extends string>(self: Principal<A, Id>): self is Guest => self._tag === "Guest"

/**
 * Returns `true` when a principal is the system.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isSystem = <A, Id extends string>(self: Principal<A, Id>): self is System => self._tag === "System"

/**
 * Adds a limit to an authenticated principal. Limits only narrow: the request
 * may use an action only if every limit includes it.
 *
 * **When to use**
 *
 * Use when narrowing a principal with dynamic action or alias names decoded at
 * runtime (such as scopes from a JWT or database). Prefer `Policy.limit` when
 * action names are known at compile time so typos are caught by TypeScript.
 *
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const withLimit: {
  (limit: Iterable<string>): <A, Id extends string>(self: Authenticated<A, Id>) => Authenticated<A, Id>
  <A, Id extends string>(self: Authenticated<A, Id>, limit: Iterable<string>): Authenticated<A, Id>
} = dual(2, <A, Id extends string>(self: Authenticated<A, Id>, limit: Iterable<string>): Authenticated<A, Id> => ({
  ...self,
  limits: [...self.limits, Array.from(limit)]
}))
