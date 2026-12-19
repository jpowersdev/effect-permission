/**
 * Permission rules, guards, and the typed object handlers use to enforce them.
 *
 * {@link resource} declares namespaced actions for one resource schema,
 * {@link scoped} builds a reusable `resource` helper with a shared base scope
 * (such as tenant isolation), and {@link actions} declares namespaced
 * resource-less capability actions. {@link make} combines rule sets into the
 * application's typed `Permissions` object:
 *
 * - `can` returns `boolean` without failing, for conditionals and UI checks.
 * - `decide` returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason).
 * - `canAny` returns whether the principal could perform the action at all.
 * - `require` fails unless allowed (`Unauthenticated` for guests,
 *   `PermissionDenied` otherwise) and brands resources as {@link Authorized}.
 * - `guard` wraps any `Effect` with a `require` check in a pipeline.
 * - `filter` keeps only the items in an iterable that the principal may act on.
 * - `plan` returns the simplified `Condition` AST for external query compilers.
 * - `limit` narrows an authenticated principal with compile-time checked action
 *   and alias names.
 * - `Required` is the annotation key that the HttpApi and RPC middleware read.
 *
 * **Example** (Declaring rules and guarding an effect)
 *
 * ```ts
 * import { Context, Effect, Schema } from "effect"
 * import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
 *
 * class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
 *   id: Schema.String,
 *   ownerId: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly admin: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource }) => ({
 *   read: Condition.or(principal.attributes.admin, Condition.eq(resource.ownerId, principal.subject.id))
 * }))
 *
 * const Permissions = Permission.make(CurrentPrincipal, { rules: [DocumentRules] })
 *
 * const doc = Document.make({ id: "d1", ownerId: "u1" })
 * const program = Effect.succeed(doc.id).pipe(
 *   Permissions.guard("documents:read", doc),
 *   Effect.provideService(CurrentPrincipal, Principal.make({ subject: "u1", attributes: { admin: false } })),
 *   Effect.provide(Permissions.layer)
 * )
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import { dual, pipe } from "effect/Function"
import type * as Layer from "effect/Layer"
import * as Predicate from "effect/Predicate"
import * as Record from "effect/Record"
import * as Schema from "effect/Schema"
import * as Str from "effect/String"
import type * as Types from "effect/Types"
import * as Authorizer from "./Authorizer.ts"
import * as Condition from "./Condition.ts"
import type * as PermissionError from "./PermissionError.ts"
import * as Principal from "./Principal.ts"

const RulesTypeId = "~@jpowersdev/effect-permission/Permission/Rules" as const
const PermissionsTypeId = "~@jpowersdev/effect-permission/Permission" as const
const AuthorizedTypeId = "~@jpowersdev/effect-permission/Permission/Authorized" as const

/**
 * Marks an endpoint or RPC as needing no permission, so the authorization
 * middleware lets it through.
 *
 * **Example** (Marking a health check public)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { HttpApiEndpoint } from "effect/http-api"
 * import { Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * class CurrentPrincipal extends Context.Service<CurrentPrincipal, Principal.Principal<{}>>()("app/CurrentPrincipal") {}
 * const Permissions = Permission.make(CurrentPrincipal, { rules: [] })
 *
 * const health = HttpApiEndpoint.get("health", "/health", { success: Schema.String })
 *   .annotate(Permissions.Required, Permission.Public)
 * ```
 *
 * @stability experimental
 * @category annotations
 * @since 0.1.0
 */
export const Public: unique symbol = Symbol.for("@jpowersdev/effect-permission/Permission/Public")

/**
 * The type of {@link Public}.
 *
 * @stability experimental
 * @category annotations
 * @since 0.1.0
 */
export type Public = typeof Public

// -----------------------------------------------------------------------------
// Type-level errors
// -----------------------------------------------------------------------------

/**
 * The parameter type of `Permissions.plan` when the action is declared without
 * a resource schema, so the error names the action.
 *
 * @stability experimental
 * @category type-level errors
 * @since 0.1.0
 */
export interface HasNoResource<Action extends string> {
  readonly "has no resource": Action
}

// -----------------------------------------------------------------------------
// Rules
// -----------------------------------------------------------------------------

/**
 * What a {@link resource} rule builder receives: typed references to the
 * principal's and resource's fields.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface ResourceInput<A, Id extends string, Resource> {
  readonly principal: Principal.Refs<A, Id>
  readonly resource: Condition.Refs<Resource>
}

/**
 * What an {@link actions} rule builder receives: typed references to the
 * principal's fields.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface ActionsInput<A, Id extends string> {
  readonly principal: Principal.Refs<A, Id>
}

/**
 * The definition of one action inside {@link resource} or {@link actions}:
 * either a condition directly, or `{ check, forbid? }` when the action also
 * has an override denial rule.
 *
 * **Details**
 *
 * - `check`: whether the principal may perform the action.
 * - `forbid`: when the action is denied regardless of `check` (fails with
 *   reason `"Forbidden"`).
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Rule<R = any> =
  | Condition.Input<R>
  | {
    readonly check: Condition.Input<R>
    readonly forbid?: Condition.Input<R> | undefined
  }

/**
 * One compiled action: its optional resource schema and its conditions.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Action {
  readonly name: string
  readonly resource: Schema.Top | undefined
  readonly check: Condition.Condition<any>
  readonly forbid: Condition.Condition<any> | undefined
}

type IgnoreAny<R> = 0 extends 1 & R ? never : R

type RuleServices<D> = D extends { readonly check: infer C } ? IgnoreAny<
    Condition.Services<C> | Condition.Services<D extends { readonly forbid?: infer F } ? F : never>
  >
  : IgnoreAny<Condition.Services<D>>

type RulesServices<Actions> = RuleServices<Actions[keyof Actions]>

/**
 * The rules for one resource schema, created by {@link resource}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface ResourceRules<
  A,
  Id extends string,
  S extends Schema.Top,
  Actions extends string,
  R
> {
  readonly [RulesTypeId]: {
    readonly _A: Types.Invariant<A>
    readonly _Id: Types.Invariant<Id>
    readonly _S: Types.Covariant<S>
    readonly _Actions: Types.Covariant<Actions>
    readonly _Globals: Types.Covariant<never>
    readonly _R: Types.Covariant<R>
  }
  readonly name: string
  readonly resource: S
  readonly actions: ReadonlyMap<string, Action>
}

/**
 * Resource-less capability rules created by {@link actions}, for conceptual
 * grants that are not tied to an entity schema.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface ActionRules<
  A,
  Id extends string,
  Actions extends string,
  R
> {
  readonly [RulesTypeId]: {
    readonly _A: Types.Invariant<A>
    readonly _Id: Types.Invariant<Id>
    readonly _S: Types.Covariant<undefined>
    readonly _Actions: Types.Covariant<Actions>
    readonly _Globals: Types.Covariant<Actions>
    readonly _R: Types.Covariant<R>
  }
  readonly name: string
  readonly resource: undefined
  readonly actions: ReadonlyMap<string, Action>
}

/**
 * Any rule set for a given principal attribute and subject id type.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type RulesFor<A, Id extends string> =
  | ResourceRules<A, Id, any, any, any>
  | ActionRules<A, Id, any, any>

/**
 * Any rule set.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Any = RulesFor<any, any>

/**
 * The action names declared by a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ActionsOf<U> = U extends { readonly [RulesTypeId]: { readonly _Actions: Types.Covariant<infer Actions> } }
  ? Actions
  : never

/**
 * The names of the resource-less actions declared by a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type GlobalActionsOf<U> = U extends ActionRules<any, any, infer Actions, any> ? Actions : never

/**
 * The names of the resource-bound actions declared by a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ResourceActionsOf<U> = Exclude<ActionsOf<U>, GlobalActionsOf<U>>

/**
 * The resource type of an action.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ResourceOf<U, Action extends string> = U extends
  ResourceRules<any, any, infer S extends Schema.Top, infer Actions, any> ? [Action] extends [Actions] ? S["Type"]
  : never
  : never

/**
 * The services required by custom conditions in a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ServicesOf<U> = U extends { readonly [RulesTypeId]: { readonly _R: Types.Covariant<infer R> } } ? R
  : never

const toCondition = (input: Condition.Input<any>): Condition.Condition<any> =>
  Condition.isRef(input) ? Condition.and(input) : input

const normalizeRule = (
  actionName: string,
  rule: Rule
): { readonly check: Condition.Condition<any>; readonly forbid: Condition.Condition<any> | undefined } => {
  if (Condition.isCondition(rule) || Condition.isRef(rule)) {
    return { check: toCondition(rule), forbid: undefined }
  }
  if (rule === null || typeof rule !== "object" || !("check" in rule) || rule.check === undefined) {
    throw new Error(`Permission: "${actionName}" needs a condition or { check, forbid? }`)
  }
  return {
    check: toCondition(rule.check),
    forbid: rule.forbid === undefined ? undefined : toCondition(rule.forbid)
  }
}

const RulesVariance = {
  _A: (_: any) => _,
  _Id: (_: any) => _,
  _S: (_: never) => _,
  _Actions: (_: never) => _,
  _Globals: (_: never) => _,
  _R: (_: never) => _
}

const compileActions = (
  caller: string,
  name: string,
  schema: Schema.Top | undefined,
  defined: Readonly<Record<string, Rule>>
): ReadonlyMap<string, Action> => {
  if (name.length === 0) {
    throw new Error(`Permission.${caller}: name must not be empty`)
  }
  const compiled = new Map<string, Action>()
  for (const [key, rule] of Record.toEntries(defined)) {
    if (key.length === 0) {
      throw new Error(`Permission.${caller}: action key under "${name}" must not be empty`)
    }
    const actionName = `${name}:${key}`
    const { check, forbid } = normalizeRule(actionName, rule)
    compiled.set(actionName, {
      name: actionName,
      resource: schema,
      check,
      forbid
    })
  }
  return compiled
}

/**
 * Declares namespaced permission rules for one resource schema.
 *
 * **Details**
 *
 * Each key in the object returned by `define` becomes a `${name}:${key}`
 * action (for example, `"projects:read"` and `"projects:delete"`). `define` is
 * called once with typed references to the principal's and resource's fields,
 * so shared conditions can be bound to local variables and reused directly.
 *
 * Simple rules can return a condition or boolean reference directly; use
 * `{ check, forbid }` when an action also has an override denial rule.
 *
 * **Example** (Declaring resource rules)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * class Project extends Schema.Class<Project, { readonly brand: unique symbol }>("Project")({
 *   id: Schema.String,
 *   orgId: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly orgId: string; readonly isAdmin: boolean; readonly isImpersonating: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const ProjectRules = Permission.resource(CurrentPrincipal, "projects", Project, ({ principal, resource: project }) => {
 *   const read = Condition.eq(project.orgId, principal.attributes.orgId)
 *   return {
 *     read,
 *     delete: {
 *       check: Condition.and(read, principal.attributes.isAdmin),
 *       forbid: principal.attributes.isImpersonating
 *     }
 *   }
 * })
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const resource = <
  I,
  A,
  Id extends string,
  const Name extends string,
  S extends Schema.Top,
  const Actions extends { readonly [K in keyof Actions]: Rule }
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  name: Name,
  schema: S,
  define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
): ResourceRules<A, Id, S, `${Name}:${keyof Actions & string}`, RulesServices<Actions>> => {
  const refs = Condition.refs<unknown, unknown>()
  const compiled = compileActions("resource", name, schema, define(refs as any))
  return {
    [RulesTypeId]: RulesVariance as any,
    name,
    resource: schema,
    actions: compiled
  }
}

/**
 * A scoped resource rule builder created by {@link scoped}. Every resource
 * declared through it must satisfy the base schema and automatically inherits
 * the base scope condition on every action.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Scoped<A, Id extends string, Base extends Schema.Top, BaseR = never> {
  /**
   * Declares namespaced permission rules for a resource schema that extends
   * the base scope schema, applying the base scope to every action.
   */
  readonly resource: <
    const Name extends string,
    S extends Schema.Top & { readonly Type: Base["Type"] },
    const Actions extends { readonly [K in keyof Actions]: Rule }
  >(
    name: Name,
    schema: S,
    define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
  ) => ResourceRules<A, Id, S, `${Name}:${keyof Actions & string}`, BaseR | RulesServices<Actions>>
}

/**
 * Creates a reusable resource rule builder that applies a shared base scope
 * (such as tenant isolation or soft-delete filtering) to every action declared
 * through it.
 *
 * **When to use**
 *
 * Use when many resource schemas share a common isolation boundary (such as a
 * `tenantId` or `orgId` field) so no action can accidentally omit it.
 *
 * **Details**
 *
 * Every action declared via `builder.resource(...)` gets its `check` combined
 * with the base scope via `Condition.and`. If the base scope also specifies a
 * `forbid`, it is combined with each action's `forbid` via `Condition.or`.
 *
 * The returned rule sets are ordinary {@link ResourceRules} and mix freely
 * with unscoped {@link resource} and {@link actions} rule sets in
 * {@link make}.
 *
 * **Example** (Enforcing tenant isolation across resources)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * const TenantOwned = Schema.Struct({ tenantId: Schema.String })
 *
 * class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
 *   id: Schema.String,
 *   tenantId: Schema.String,
 *   title: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly tenantId: string; readonly role: "viewer" | "admin" }>
 * >()("app/CurrentPrincipal") {}
 *
 * const TenantPermission = Permission.scoped(
 *   CurrentPrincipal,
 *   TenantOwned,
 *   ({ principal, resource }) => Condition.eq(resource.tenantId, principal.attributes.tenantId)
 * )
 *
 * const DocumentRules = TenantPermission.resource("documents", Document, ({ principal }) => ({
 *   read: Condition.oneOf(principal.attributes.role, ["viewer", "admin"]),
 *   delete: Condition.eq(principal.attributes.role, "admin")
 * }))
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const scoped = <
  I,
  A,
  Id extends string,
  Base extends Schema.Top,
  const Scope extends Rule
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  _base: Base,
  defineScope: (input: ResourceInput<A, Id, Base["Type"]>) => Scope
): Scoped<A, Id, Base, RuleServices<Scope>> => {
  const scopeRefs = Condition.refs<unknown, unknown>()
  const baseRule = normalizeRule("scope", defineScope(scopeRefs as any))
  return {
    resource: <
      const Name extends string,
      S extends Schema.Top & { readonly Type: Base["Type"] },
      const Actions extends { readonly [K in keyof Actions]: Rule }
    >(
      name: Name,
      schema: S,
      define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
    ): ResourceRules<A, Id, S, `${Name}:${keyof Actions & string}`, RuleServices<Scope> | RulesServices<Actions>> => {
      const refs = Condition.refs<unknown, unknown>()
      const raw = compileActions("resource", name, schema, define(refs as any))
      const merged = new Map<string, Action>()
      for (const [actionName, action] of raw) {
        const forbid = baseRule.forbid === undefined
          ? action.forbid
          : action.forbid === undefined
          ? baseRule.forbid
          : Condition.or(baseRule.forbid, action.forbid)
        merged.set(actionName, {
          name: action.name,
          resource: action.resource,
          check: Condition.and(baseRule.check, action.check),
          forbid
        })
      }
      return {
        [RulesTypeId]: RulesVariance as any,
        name,
        resource: schema,
        actions: merged
      }
    }
  }
}

/**
 * Declares namespaced resource-less capability rules for conceptual or
 * group-level grants that are not tied to an entity schema.
 *
 * **Details**
 *
 * Each key in the object returned by `define` becomes a `${name}:${key}`
 * action (for example, `"ops:diagnostics"`). `define` is called once with
 * typed references to the principal's fields.
 *
 * **Example** (Declaring resource-less capability rules)
 *
 * ```ts
 * import { Context } from "effect"
 * import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly isAdmin: boolean; readonly isImpersonating: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const OpsRules = Permission.actions(CurrentPrincipal, "ops", ({ principal }) => ({
 *   diagnostics: principal.attributes.isAdmin,
 *   bustCache: {
 *     check: principal.attributes.isAdmin,
 *     forbid: principal.attributes.isImpersonating
 *   }
 * }))
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const actions = <
  I,
  A,
  Id extends string,
  const Name extends string,
  const Actions extends { readonly [K in keyof Actions]: Rule }
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  name: Name,
  define: (input: ActionsInput<A, Id>) => Actions
): ActionRules<A, Id, `${Name}:${keyof Actions & string}`, RulesServices<Actions>> => {
  const refs = Condition.refs<unknown, unknown>()
  const compiled = compileActions("actions", name, undefined, define({ principal: refs.principal } as any))
  return {
    [RulesTypeId]: RulesVariance as any,
    name,
    resource: undefined,
    actions: compiled
  }
}

// -----------------------------------------------------------------------------
// Permissions
// -----------------------------------------------------------------------------

/**
 * A resource that passed a permission check for an action.
 *
 * **When to use**
 *
 * Use to type functions that must only run after a check, such as a
 * repository method that writes or deletes a record.
 *
 * **Gotchas**
 *
 * The brand exists only in types. Values are not copied or marked at runtime.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Authorized<Action extends string, A> = A & {
  readonly [AuthorizedTypeId]: { readonly [K in Action]: true }
}

type HasResource<U, Ac extends string> = Ac extends GlobalActionsOf<U> ? HasNoResource<Ac> : Ac

/**
 * The typed object created by {@link make}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Permissions<I, A, Id extends string, U extends Any, Aliases extends string = never> {
  readonly [PermissionsTypeId]: typeof PermissionsTypeId
  /**
   * The application's principal service.
   */
  readonly principal: Context.Key<I, Principal.Principal<A, Id>>
  /**
   * The annotation key for the action an endpoint or RPC requires, or
   * {@link Public}.
   */
  readonly Required: Context.Reference<ActionsOf<U> | Public | undefined>
  /**
   * Every action, by name.
   */
  readonly actions: ReadonlyMap<string, Action>
  /**
   * The actions each alias stands for, by alias.
   */
  readonly aliases: ReadonlyMap<string, ReadonlyArray<string>>
  /**
   * An in-process authorizer for these rules.
   */
  readonly layer: Layer.Layer<Authorizer.Authorizer, never, ServicesOf<U>>
  /**
   * Returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason) for
   * a resource-less action, without failing on a deny.
   */
  decide<Ac extends GlobalActionsOf<U>>(
    action: Ac
  ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason) for
   * an action on a resource, without failing on a deny.
   */
  decide<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Returns `true` when the principal may perform a resource-less action.
   */
  can<Ac extends GlobalActionsOf<U>>(
    action: Ac
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Returns `true` when the principal may perform the action on the resource.
   */
  can<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Returns `true` when the principal could perform the action at all (useful
   * for UI affordances and capability checks before loading a resource).
   */
  canAny<Ac extends ActionsOf<U>>(
    action: Ac
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Fails unless the principal may perform a resource-less action:
   * `Unauthenticated` for guests, `PermissionDenied` otherwise.
   */
  require<Ac extends GlobalActionsOf<U>>(
    action: Ac
  ): Effect.Effect<void, PermissionError.PermissionError, I | Authorizer.Authorizer>
  /**
   * Fails unless the principal may perform the action on the resource:
   * `Unauthenticated` for guests, `PermissionDenied` otherwise.
   */
  require<Ac extends ResourceActionsOf<U>, Resource extends ResourceOf<U, Ac>>(
    action: Ac,
    resource: Resource
  ): Effect.Effect<Authorized<Ac, Resource>, PermissionError.PermissionError, I | Authorizer.Authorizer>
  /**
   * Guards an `Effect` with a resource-less permission check, running the
   * effect only when allowed.
   */
  guard<Ac extends GlobalActionsOf<U>>(
    action: Ac
  ): <X, E, R>(
    effect: Effect.Effect<X, E, R>
  ) => Effect.Effect<X, E | PermissionError.PermissionError, R | I | Authorizer.Authorizer>
  /**
   * Guards an `Effect` with a resource permission check, running the effect
   * only when allowed.
   */
  guard<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): <X, E, R>(
    effect: Effect.Effect<X, E, R>
  ) => Effect.Effect<X, E | PermissionError.PermissionError, R | I | Authorizer.Authorizer>
  /**
   * Filters an iterable of resources, keeping only those the principal may
   * perform the action on.
   */
  filter<Ac extends ResourceActionsOf<U>, Resource extends ResourceOf<U, Ac>>(
    action: Ac,
    items: Iterable<Resource>,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): Effect.Effect<Array<Resource>, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Returns the condition a resource must satisfy for the principal to perform
   * the action, with the principal's values filled in. A denied plan returns
   * `Condition.never`.
   */
  plan<Ac extends ActionsOf<U>>(
    action: HasResource<U, Ac>
  ): Effect.Effect<Condition.Condition<ServicesOf<U>>, PermissionError.PermissionUnavailable, I | Authorizer.Authorizer>
  /**
   * Narrows an authenticated principal to the given action or alias names,
   * checked at compile time.
   */
  readonly limit: {
    (
      actions: Iterable<ActionsOf<U> | Aliases>
    ): (self: Principal.Authenticated<A, Id>) => Principal.Authenticated<A, Id>
    (
      self: Principal.Authenticated<A, Id>,
      actions: Iterable<ActionsOf<U> | Aliases>
    ): Principal.Authenticated<A, Id>
  }
}

/**
 * Combines rule sets into the application's typed `Permissions` object.
 *
 * **Details**
 *
 * Every rule set must match the `principal` passed to `make`.
 *
 * `aliases` names lists of actions for principal limits: if a limit includes
 * an alias, it includes every action the alias stands for. Aliases may stand
 * for other aliases.
 *
 * Declaring the same action in two rule sets is a defect.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const make = <
  I,
  A,
  Id extends string,
  const Rs extends ReadonlyArray<RulesFor<A, Id>>,
  const Aliases extends Readonly<Record<string, ReadonlyArray<string>>> = {}
>(
  principal: Context.Key<I, Principal.Principal<A, Id>>,
  options: {
    readonly rules: Rs
    readonly aliases?: Aliases | undefined
  }
): Permissions<I, A, Id, Rs[number], keyof Aliases & string> => {
  const actionsMap = new Map<string, Action>()
  for (const ruleSet of options.rules) {
    for (const [name, action] of ruleSet.actions) {
      if (actionsMap.has(name)) throw new Error(`Permission.make: "${name}" is declared twice`)
      actionsMap.set(name, action)
    }
  }
  const aliases = new Map(Record.toEntries(options.aliases ?? {}))

  const decideImpl = Effect.fnUntraced(function*(action: string, resource: unknown) {
    const authorizer = yield* Authorizer.Authorizer
    const current = yield* principal
    return yield* authorizer.check({ principal: current, action, resource })
  })

  const planDecision = Effect.fnUntraced(function*(action: string) {
    const authorizer = yield* Authorizer.Authorizer
    const current = yield* principal
    return yield* authorizer.plan({ principal: current, action })
  })

  const orDeny = (decision: Authorizer.Decision) =>
    decision._tag === "Deny" ? Effect.fail(Authorizer.toError(decision)) : Effect.void

  const canImpl = (action: string, resource?: unknown) =>
    decideImpl(action, resource).pipe(Effect.map(Authorizer.isAllow))

  const requireImpl = (action: string, resource?: unknown) =>
    decideImpl(action, resource).pipe(
      Effect.flatMap(orDeny),
      Effect.as(resource)
    )

  const self: Permissions<I, A, Id, Rs[number], keyof Aliases & string> = {
    [PermissionsTypeId]: PermissionsTypeId,
    principal,
    Required: Context.Reference<any>(`${principal.key}/Required`, { defaultValue: () => undefined }),
    actions: actionsMap,
    aliases,
    get layer() {
      return Authorizer.layer(self)
    },
    decide: ((action: string, resource?: unknown) => decideImpl(action, resource)) as any,
    can: canImpl as any,
    canAny: (action) => planDecision(action).pipe(Effect.map(Authorizer.isAllow)),
    require: requireImpl as any,
    guard:
      ((action: string, resource?: unknown) => <X, E, R>(effect: Effect.Effect<X, E, R>) =>
        requireImpl(action, resource).pipe(Effect.andThen(effect))) as any,
    filter: (action, items, filterOptions) =>
      Effect.filter(items, (item) => canImpl(action, item), {
        concurrency: filterOptions?.concurrency ?? "unbounded"
      }),
    plan: Effect.fnUntraced(function*(action: string) {
      const decision = yield* planDecision(action)
      return decision._tag === "Allow" ? decision.condition : Condition.never
    }) as any,
    limit: dual(
      2,
      (target: Principal.Authenticated<A, Id>, allowed: Iterable<string>) => Principal.withLimit(target, allowed)
    )
  }
  return self
}

// -----------------------------------------------------------------------------
// Introspection & formatting
// -----------------------------------------------------------------------------

/**
 * Schema for one declared action in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const ActionDescription = Schema.Struct({
  name: Schema.String,
  resource: Schema.NullOr(Schema.String),
  allow: Schema.String,
  forbid: Schema.NullOr(Schema.String),
  relations: Schema.String.pipe(Schema.Array, Schema.optionalKey),
  customChecks: Schema.String.pipe(Schema.Array, Schema.optionalKey)
}).annotate({ identifier: "ActionDescription" })

/**
 * A JSON-serializable summary of one declared action in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ActionDescription = typeof ActionDescription.Type

/**
 * Schema for one `HttpApi` endpoint's permission requirement in a
 * {@link PermissionMap}. `required` is an action name, `"Public"`, or `null`
 * when unannotated.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const EndpointDescription = Schema.Struct({
  api: Schema.String,
  group: Schema.String,
  endpoint: Schema.String,
  method: Schema.String,
  path: Schema.String,
  required: Schema.NullOr(Schema.String),
  guarded: Schema.optionalKey(Schema.Boolean)
}).annotate({ identifier: "EndpointDescription" })

/**
 * A JSON-serializable summary of one `HttpApi` endpoint's permission
 * requirement in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type EndpointDescription = typeof EndpointDescription.Type

/**
 * Schema for one RPC's permission requirement in a {@link PermissionMap}.
 * `required` is an action name, `"Public"`, or `null` when unannotated.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const RpcDescription = Schema.Struct({
  rpc: Schema.String,
  required: Schema.NullOr(Schema.String),
  guarded: Schema.optionalKey(Schema.Boolean)
}).annotate({ identifier: "RpcDescription" })

/**
 * A JSON-serializable summary of one RPC's permission requirement in a
 * {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type RpcDescription = typeof RpcDescription.Type

/**
 * Schema for a versioned, JSON-serializable map of the actions, aliases, and
 * optional HTTP endpoints or RPCs enforced by an application (for checked-in
 * `permissions.json` files, agent inspection, and JSON Schema generation via
 * `Schema.toJsonSchemaDocument`).
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const PermissionMap = Schema.Struct({
  version: Schema.Literal("1"),
  app: Schema.optionalKey(Schema.String),
  description: Schema.optionalKey(Schema.String),
  actions: Schema.Array(ActionDescription),
  aliases: Schema.Record(Schema.String, Schema.Array(Schema.String)),
  endpoints: EndpointDescription.pipe(Schema.Array, Schema.optionalKey),
  rpcs: RpcDescription.pipe(Schema.Array, Schema.optionalKey)
}).annotate({ identifier: "PermissionMap" })

/**
 * A versioned, JSON-serializable map of the actions, aliases, and optional
 * HTTP endpoints or RPCs enforced by an application.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type PermissionMap = typeof PermissionMap.Type

const RawActionsSymbol = Symbol.for("@jpowersdev/effect-permission/Permission/RawActions")

const schemaName = (schema: Schema.Top | undefined): string | null => {
  if (schema === undefined) return null
  const annotations = schema.ast.annotations
  if (typeof annotations?.identifier === "string") return annotations.identifier
  if (typeof annotations?.title === "string") return annotations.title
  return "Resource"
}

const schemaVarName = (name: string | null): string => {
  if (name === null) return "resource"
  const parts = Str.split("/")(name)
  const leaf = parts[parts.length - 1]
  if (leaf.length === 0) return "resource"
  return `${Str.toLowerCase(leaf[0])}${Str.slice(1)(leaf)}`
}

const collectRefs = (
  condition: Condition.Condition<any> | undefined,
  relations: Array<string>,
  customChecks: Array<string>
): void => {
  if (condition === undefined) return
  switch (condition._tag) {
    case "Related":
      relations.push(condition.relation.name)
      return
    case "Custom":
      customChecks.push(condition.name)
      return
    case "And":
    case "Or":
      for (const child of condition.conditions) collectRefs(child, relations, customChecks)
      return
    case "Not":
      collectRefs(condition.condition, relations, customChecks)
      return
    default:
      return
  }
}

const isPermissions = (u: unknown): u is Permissions<any, any, any, any, any> =>
  Predicate.hasProperty(u, PermissionsTypeId)

/**
 * Builds a versioned, JSON-serializable {@link PermissionMap} describing every
 * action and alias in `permissions`, optionally combined with app metadata and
 * endpoint or RPC descriptions.
 *
 * **When to use**
 *
 * Use to export an application's permission rules into a checked-in
 * `permissions.json` file, feed admin or audit tooling, or pass the result to
 * {@link format}.
 *
 * @stability experimental
 * @category inspection
 * @since 0.1.0
 */
export const describe = <I, A, Id extends string, U extends Any, Aliases extends string>(
  permissions: Permissions<I, A, Id, U, Aliases>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
    readonly endpoints?: ReadonlyArray<EndpointDescription> | undefined
    readonly rpcs?: ReadonlyArray<RpcDescription> | undefined
  }
): PermissionMap => {
  const actionList: Array<ActionDescription> = []
  for (const action of permissions.actions.values()) {
    const resourceLabel = schemaName(action.resource)
    const resourceVar = schemaVarName(resourceLabel)
    const rawRelations: Array<string> = []
    const rawCustomChecks: Array<string> = []
    collectRefs(action.check, rawRelations, rawCustomChecks)
    collectRefs(action.forbid, rawRelations, rawCustomChecks)
    const relations = Arr.dedupe(rawRelations)
    const customChecks = Arr.dedupe(rawCustomChecks)
    actionList.push({
      name: action.name,
      resource: resourceLabel,
      allow: Condition.format(action.check, { resource: resourceVar }),
      forbid: action.forbid === undefined ? null : Condition.format(action.forbid, { resource: resourceVar }),
      ...(relations.length > 0 ? { relations } : {}),
      ...(customChecks.length > 0 ? { customChecks } : {})
    })
  }
  const aliasRecord: Record<string, ReadonlyArray<string>> = {}
  for (const [alias, members] of permissions.aliases) {
    aliasRecord[alias] = [...members]
  }
  const map: PermissionMap = {
    version: "1",
    ...(options?.app !== undefined ? { app: options.app } : {}),
    ...(options?.description !== undefined ? { description: options.description } : {}),
    actions: actionList,
    aliases: aliasRecord,
    ...(options?.endpoints !== undefined ? { endpoints: options.endpoints } : {}),
    ...(options?.rpcs !== undefined ? { rpcs: options.rpcs } : {})
  }
  Object.defineProperty(map, RawActionsSymbol, {
    value: permissions.actions,
    enumerable: false
  })
  return map
}

const escapeMarkdownCell = (value: string): string => pipe(value, Str.replace(/\|/g, "\\|"), Str.replace(/\n/g, " "))

const markdownCode = (value: string): string => `\`${escapeMarkdownCell(value)}\``

const formatRequiredText = (required: string | null): string => required === null ? "(missing)" : required

const formatRequiredMarkdown = (required: string | null): string =>
  required === null ? "*(missing)*" : required === "Public" ? "Public" : markdownCode(required)

const maxLen = <A>(items: ReadonlyArray<A>, lengthOf: (item: A) => number): number =>
  Arr.reduce(items, 0, (max, item) => {
    const len = lengthOf(item)
    return len > max ? len : max
  })

const rawActionsOf = (map: PermissionMap): ReadonlyMap<string, Action> | undefined =>
  (map as { readonly [RawActionsSymbol]?: ReadonlyMap<string, Action> })[RawActionsSymbol]

const formatClause = (
  label: "allow" | "forbid",
  condition: Condition.Condition<any> | undefined,
  fallback: string,
  resourceVar: string,
  baseIndent: number
): string => {
  const pad = Str.repeat(baseIndent)("  ")
  if (condition === undefined) {
    return `${pad}${label} when ${fallback}`
  }
  const rendered = Condition.format(condition, { style: "tree", resource: resourceVar, indent: baseIndent })
  return `${pad}${label} when ${Str.trimStart(rendered)}`
}

const formatActionTree = (
  action: ActionDescription,
  raw: Action | undefined,
  baseIndent: number
): string => {
  const pad = Str.repeat(baseIndent)("  ")
  const resourceVar = schemaVarName(action.resource)
  const header = action.resource === null ? `${pad}${action.name}` : `${pad}${action.name} (${action.resource})`
  const allowBlock = formatClause("allow", raw?.check, action.allow, resourceVar, baseIndent + 1)
  if (action.forbid === null) {
    return `${header}\n${allowBlock}`
  }
  const forbidBlock = formatClause("forbid", raw?.forbid, action.forbid, resourceVar, baseIndent + 1)
  return `${header}\n${allowBlock}\n${forbidBlock}`
}

const formatText = (map: PermissionMap): string => {
  const sections: Array<string> = []
  const rawActions = rawActionsOf(map)

  if (map.app !== undefined) {
    sections.push(map.description === undefined ? map.app : `${map.app}\n${map.description}`)
  } else if (map.description !== undefined) {
    sections.push(map.description)
  }

  if (map.endpoints !== undefined && map.endpoints.length > 0) {
    const methodWidth = maxLen(map.endpoints, (e) => e.method.length)
    const pathWidth = maxLen(map.endpoints, (e) => e.path.length)
    const labelWidth = maxLen(map.endpoints, (e) => `${e.group}.${e.endpoint}`.length)
    const lines = Arr.map(map.endpoints, (e) => {
      const label = `${e.group}.${e.endpoint}`
      const guardSuffix = e.guarded === false ? " [unguarded]" : ""
      return `  ${Str.padEnd(methodWidth)(e.method)}  ${Str.padEnd(pathWidth)(e.path)}  ${
        Str.padEnd(labelWidth)(label)
      }  -> ${formatRequiredText(e.required)}${guardSuffix}`
    })
    sections.push(`Endpoints\n${Arr.join(lines, "\n")}`)
  }

  if (map.rpcs !== undefined && map.rpcs.length > 0) {
    const nameWidth = maxLen(map.rpcs, (r) => r.rpc.length)
    const lines = Arr.map(map.rpcs, (r) => {
      const guardSuffix = r.guarded === false ? " [unguarded]" : ""
      return `  ${Str.padEnd(nameWidth)(r.rpc)}  -> ${formatRequiredText(r.required)}${guardSuffix}`
    })
    sections.push(`RPCs\n${Arr.join(lines, "\n")}`)
  }

  const actionBlocks = map.actions.length === 0
    ? ["  (none)"]
    : Arr.map(map.actions, (action) => formatActionTree(action, rawActions?.get(action.name), 1))
  sections.push(`Actions\n${Arr.join(actionBlocks, "\n\n")}`)

  const aliasEntries = Record.toEntries(map.aliases)
  if (aliasEntries.length > 0) {
    const aliasWidth = maxLen(aliasEntries, ([alias]) => alias.length)
    const lines = Arr.map(
      aliasEntries,
      ([alias, members]) => `  ${Str.padEnd(aliasWidth)(alias)}  -> ${Arr.join(members, ", ")}`
    )
    sections.push(`Aliases\n${Arr.join(lines, "\n")}`)
  }

  return Arr.join(sections, "\n\n")
}

const formatMarkdown = (map: PermissionMap): string => {
  const sections: Array<string> = []
  const rawActions = rawActionsOf(map)

  if (map.app !== undefined) {
    sections.push(map.description === undefined ? `# ${map.app}` : `# ${map.app}\n\n${map.description}`)
  } else if (map.description !== undefined) {
    sections.push(map.description)
  }

  if (map.endpoints !== undefined && map.endpoints.length > 0) {
    const showGuarded = Arr.some(map.endpoints, (e) => e.guarded !== undefined)
    const header = showGuarded
      ? "| API | Group | Endpoint | Method | Path | Required | Guarded |\n| --- | --- | --- | --- | --- | --- | --- |"
      : "| API | Group | Endpoint | Method | Path | Required |\n| --- | --- | --- | --- | --- | --- |"
    const rows = Arr.map(map.endpoints, (e) => {
      const base = `| ${escapeMarkdownCell(e.api)} | ${escapeMarkdownCell(e.group)} | ${
        escapeMarkdownCell(e.endpoint)
      } | ${escapeMarkdownCell(e.method)} | ${markdownCode(e.path)} | ${formatRequiredMarkdown(e.required)} |`
      return showGuarded ? `${base} ${e.guarded === true ? "yes" : "no"} |` : base
    })
    sections.push(`## Endpoints\n\n${header}\n${Arr.join(rows, "\n")}`)
  }

  if (map.rpcs !== undefined && map.rpcs.length > 0) {
    const showGuarded = Arr.some(map.rpcs, (r) => r.guarded !== undefined)
    const header = showGuarded
      ? "| RPC | Required | Guarded |\n| --- | --- | --- |"
      : "| RPC | Required |\n| --- | --- |"
    const rows = Arr.map(map.rpcs, (r) => {
      const base = `| ${markdownCode(r.rpc)} | ${formatRequiredMarkdown(r.required)} |`
      return showGuarded ? `${base} ${r.guarded === true ? "yes" : "no"} |` : base
    })
    sections.push(`## RPCs\n\n${header}\n${Arr.join(rows, "\n")}`)
  }

  if (map.actions.length === 0) {
    sections.push("## Actions\n\n*(none)*")
  } else {
    const blocks = Arr.map(map.actions, (action) => formatActionTree(action, rawActions?.get(action.name), 0))
    sections.push(`## Actions\n\n\`\`\`\n${Arr.join(blocks, "\n\n")}\n\`\`\``)
  }

  const aliasEntries = Record.toEntries(map.aliases)
  if (aliasEntries.length > 0) {
    const aliasHeader = "| Alias | Actions |\n| --- | --- |"
    const aliasRows = Arr.map(
      aliasEntries,
      ([alias, members]) => `| ${markdownCode(alias)} | ${Arr.join(Arr.map(members, markdownCode), ", ")} |`
    )
    sections.push(`## Aliases\n\n${aliasHeader}\n${Arr.join(aliasRows, "\n")}`)
  }

  return Arr.join(sections, "\n\n")
}

const quoteJson = (value: string): string =>
  `"${
    pipe(
      value,
      Str.replace(/\\/g, "\\\\"),
      Str.replace(/"/g, "\\\""),
      Str.replace(/\n/g, "\\n"),
      Str.replace(/\r/g, "\\r"),
      Str.replace(/\t/g, "\\t")
    )
  }"`

const formatJsonValue = (value: unknown, indent: number): string => {
  if (value === null) return "null"
  if (typeof value === "boolean" || typeof value === "number") return String(value)
  if (typeof value === "string") return quoteJson(value)
  const pad = Str.repeat(indent)("  ")
  const childPad = Str.repeat(indent + 1)("  ")
  if (Arr.isArray(value)) {
    if (value.length === 0) return "[]"
    const items = Arr.map(value, (item) => `${childPad}${formatJsonValue(item, indent + 1)}`)
    return `[\n${Arr.join(items, ",\n")}\n${pad}]`
  }
  const entries = Arr.filter(
    Record.toEntries(value as Record<string, unknown>),
    ([, v]) => v !== undefined
  )
  if (entries.length === 0) return "{}"
  const props = Arr.map(entries, ([k, v]) => `${childPad}${quoteJson(k)}: ${formatJsonValue(v, indent + 1)}`)
  return `{\n${Arr.join(props, ",\n")}\n${pad}}`
}

const encodePrettyJson = (map: PermissionMap): string => formatJsonValue(map, 0)

/**
 * Formats a `Permissions` object or {@link PermissionMap} as readable text,
 * Markdown tables, or pretty-printed JSON.
 *
 * **When to use**
 *
 * Use to print an application's enforced permissions in a CLI, generate
 * documentation, or snapshot-test permission changes in pull requests.
 *
 * **Example** (Printing a permission map as Markdown)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
 *   id: Schema.String,
 *   ownerId: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly isAdmin: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource }) => ({
 *   read: Condition.or(principal.attributes.isAdmin, Condition.eq(resource.ownerId, principal.subject.id))
 * }))
 *
 * const Permissions = Permission.make(CurrentPrincipal, { rules: [DocumentRules] })
 * const markdown = Permission.format(Permissions, { format: "markdown" })
 * ```
 *
 * @stability experimental
 * @category formatting
 * @since 0.1.0
 */
export const format = (
  target: Permissions<any, any, any, any, any> | PermissionMap,
  options?: {
    readonly format?: "text" | "markdown" | "json" | undefined
  }
): string => {
  const map = isPermissions(target) ? describe(target) : target
  switch (options?.format ?? "text") {
    case "markdown":
      return formatMarkdown(map)
    case "json":
      return encodePrettyJson(map)
    case "text":
      return formatText(map)
  }
}
