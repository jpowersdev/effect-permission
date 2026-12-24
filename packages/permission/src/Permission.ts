/**
 * Permission rules, guards, and the typed service applications use to enforce
 * them.
 *
 * {@link resource} declares namespaced actions for one resource schema,
 * {@link scoped} builds a reusable `resource` helper with a shared base scope
 * (such as tenant isolation), and {@link capabilities} declares namespaced
 * capability actions that are not tied to an entity schema. {@link Service}
 * combines rule sets into the application's typed `Context.Service` class.
 * Yield the service once in a layer or service constructor (`const policy =
 * yield* Policy`) to get a bound {@link Shape} whose request-time checks
 * require only the principal service:
 *
 * - `can` returns `boolean` (never failing on deny; may still fail with
 *   `PermissionUnavailable`), for conditionals and UI checks.
 * - `decide` returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason).
 * - `preflight` returns whether the principal could perform the action at all
 *   without loading a resource (exact for capabilities; conservative preflight
 *   check for resource-bound actions).
 * - `requirePreflight` is `preflight` that fails instead of returning `false`.
 * - `allowed` lists every action whose `preflight` passes, for telling a UI what
 *   to show.
 * - `planDecision` returns the full `Authorizer.Decision` for planning an action
 *   (`Allow` with the residual condition, or `Deny` with its reason).
 * - `allowedOn` lists the actions the principal may perform on one resource.
 * - `allowedOnEach` is `allowedOn` for a list, with one list of actions per item.
 * - `require` fails unless allowed (`Unauthenticated` for guests,
 *   `PermissionDenied` otherwise) and brands resources as {@link Authorized}
 *   (supports data-first and data-last for resource actions). Actions that
 *   declare `views` return the projected view rather than the raw resource.
 * - `requireAll` is `require` for a list: it fails unless every item is allowed.
 * - `authenticated` reads the current `Principal.Authenticated` or fails with
 *   `Unauthenticated`.
 * - `watch` repeats a check with a fresh principal and fails once access is
 *   gone, for ending long-lived streams.
 * - `guard` wraps any `Effect` with a `require` check in a pipeline (disabled
 *   for view-bearing actions so handlers must consume the projection via
 *   `require`).
 * - `filter` keeps only the items in an iterable that the principal may act
 *   on, projecting each item for view-bearing actions.
 * - `plan` returns the simplified `Condition` AST for external query compilers
 *   (rows fetched with a plan for a view-bearing action are still raw and must
 *   be passed through `filter` or `require` to project).
 *
 * Static members on the declared class carry pure metadata and wiring:
 *
 * - `limit` narrows an authenticated principal with compile-time checked action
 *   and alias names.
 * - `Required` is the annotation key that the HttpApi and RPC middleware read,
 *   and `Public` marks an endpoint or RPC as requiring no permission.
 * - `layer` provides the in-process policy service, and `fromAuthorizer` wraps
 *   a custom or decorated `Authorizer` layer into a layer for the policy.
 *
 * **Example** (Declaring a policy service and guarding an effect)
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
 * class Policy extends Permission.Service<Policy>()("app/Policy", {
 *   principal: CurrentPrincipal,
 *   rules: [DocumentRules]
 * }) {}
 *
 * const doc = Document.make({ id: "d1", ownerId: "u1" })
 * const program = Effect.gen(function*() {
 *   const policy = yield* Policy
 *   return yield* Effect.succeed(doc.id).pipe(policy.guard("documents:read", doc))
 * }).pipe(
 *   Effect.provideService(CurrentPrincipal, Principal.make({ subject: "u1", attributes: { admin: false } })),
 *   Effect.provide(Policy.layer)
 * )
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import { dual } from "effect/Function"
import * as Layer from "effect/Layer"
import * as Num from "effect/Number"
import { type Pipeable, pipeArguments } from "effect/Pipeable"
import * as Predicate from "effect/Predicate"
import * as Random from "effect/Random"
import * as Record from "effect/Record"
import * as Schema from "effect/Schema"
import * as SchemaAST from "effect/SchemaAST"
import type * as Types from "effect/Types"
import * as Authorizer from "./Authorizer.ts"
import * as Condition from "./Condition.ts"
import * as RelationMemory from "./internal/relationMemory.ts"
import * as PermissionError from "./PermissionError.ts"
import * as Principal from "./Principal.ts"
import type * as Relation from "./Relation.ts"

const RulesTypeId = "~@jpowersdev/effect-permission/Permission/Rules" as const
const PolicyTypeId = "~@jpowersdev/effect-permission/Permission/Policy" as const
const AuthorizedTypeId = "~@jpowersdev/effect-permission/Permission/Authorized" as const

const PolicyVariance = {
  _Rules: (_: never) => _,
  _Aliases: (_: never) => _
}

/** @internal */
export const isPolicy = (u: unknown): u is Policy<any, any, any, any, any> => Predicate.hasProperty(u, PolicyTypeId)

const PublicSymbol: unique symbol = Symbol.for("@jpowersdev/effect-permission/Permission/Public")

/**
 * The type of `Policy.Public`, the marker that annotates an endpoint or RPC as
 * needing no permission.
 *
 * @stability experimental
 * @category annotations
 * @since 0.1.0
 */
export type Public = typeof PublicSymbol

// -----------------------------------------------------------------------------
// Type-level errors
// -----------------------------------------------------------------------------

/**
 * The parameter type of `policy.plan` when the action is declared without
 * a resource schema, so the error names the action.
 *
 * @stability experimental
 * @category type-level errors
 * @since 0.1.0
 */
export interface HasNoResource<Action extends string> {
  readonly "has no resource": Action
}

/**
 * The value type for an alias entry in `Permission.Service` when the alias name
 * collides with a declared action name.
 *
 * @stability experimental
 * @category type-level errors
 * @since 0.1.0
 */
export interface AliasCollidesWithAction<Name extends string> {
  readonly "alias name collides with action": Name
}

/**
 * The parameter type of a rule's `forbid` when it is given an optional flag
 * directly, so the error names the fix.
 *
 * @stability experimental
 * @category type-level errors
 * @since 0.10.0
 */
export interface OptionalFlagInForbid {
  readonly "a missing flag would forbid everyone, use Condition.isTrue(flag)": true
}

// -----------------------------------------------------------------------------
// Rules
// -----------------------------------------------------------------------------

/**
 * What a {@link resource} or {@link scoped} rule builder receives: typed
 * references to the principal's and resource's fields, plus a contextually
 * typed `custom` helper for effectful checks.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface ResourceInput<A, Id extends string, Resource> {
  readonly principal: Principal.Refs<A, Id>
  readonly resource: Condition.Refs<Resource>
  /**
   * Creates a {@link Condition.custom} condition with the rule's real
   * principal and resource types already inferred.
   */
  readonly custom: <R = never>(
    name: string,
    evaluate: (input: {
      readonly principal: Principal.Authenticated<A, Id>
      readonly resource: Resource
    }) => Effect.Effect<boolean, unknown, R>
  ) => Condition.Condition<R>
}

/**
 * What a {@link capabilities} rule builder receives: typed references to the
 * principal's fields, plus a contextually typed `custom` helper for effectful
 * checks.
 *
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export interface CapabilitiesInput<A, Id extends string> {
  readonly principal: Principal.Refs<A, Id>
  /**
   * Creates a {@link Condition.custom} condition with the rule's real
   * principal type already inferred.
   */
  readonly custom: <R = never>(
    name: string,
    evaluate: (input: {
      readonly principal: Principal.Authenticated<A, Id>
    }) => Effect.Effect<boolean, unknown, R>
  ) => Condition.Condition<R>
}

/**
 * The definition of one action inside {@link capabilities} or the base scope
 * of {@link scoped}: either a condition directly, or `{ check, forbid? }` when
 * the action also has an override denial rule.
 *
 * **Details**
 *
 * - `check`: whether the principal may perform the action.
 * - `forbid`: when the action is denied regardless of `check` (fails with
 *   reason `"Forbidden"`). Fails closed on unknown (`null`).
 *
 * @see {@link ResourceRule}
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Rule<R = any> =
  | Condition.Input<R>
  | {
    readonly check: Condition.Input<R>
    readonly forbid?: Condition.Condition<R> | Condition.Ref<boolean> | undefined
    readonly views?: never
  }

/**
 * One projected view entry on a {@link ResourceRule}: a tagged projection
 * schema and the condition under which that view is selected.
 *
 * **Details**
 *
 * Order views from most privileged (widest) to least privileged (narrowest).
 * `when` conditions are evaluated in declaration order and the first view
 * whose `when` evaluates to `true` wins. `false` and `unknown` (`null`) do not
 * match and fall through to later views.
 *
 * @see {@link ResourceRule}
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export interface View<S extends Schema.Top = Schema.Top, R = any> {
  readonly schema: S
  readonly when: Condition.Input<R>
}

/**
 * The definition of one action inside {@link resource} (and
 * {@link Scoped.resource}): a condition directly, `{ check, forbid? }`, or
 * `{ check?, forbid?, views }` for ordered tagged projections.
 *
 * **Details**
 *
 * - `check`: whether the principal may perform the action (defaults to
 *   `Condition.always` when `views` is provided).
 * - `forbid`: when the action is denied regardless of `check` or `views`
 *   (fails with reason `"Forbidden"`). Fails closed on unknown (`null`).
 * - `views`: non-empty ordered list of `{ schema, when }` projections, ordered
 *   from most privileged (widest) to least privileged (narrowest). Each view
 *   schema must expose `fields` and `make`, declare a required single-literal
 *   string `_tag` (via `Schema.TaggedClass`, `Schema.TaggedStruct`, or
 *   `Schema.Struct({ _tag: Schema.Literal(...) })`) unique within the action
 *   and distinct from the resource's `_tag`, and declare data fields that are
 *   a compatible subset of `resource.fields`.
 * - Views are evaluated in declaration order after `forbid` and `check` pass;
 *   only `true` matches a view, while `false` and `unknown` (`null`) fall
 *   through to later views. If no view matches, the request is denied with
 *   reason `"NoPermission"` (`source: "views"`).
 * - Overlapping roles (for example a principal with both clinical and billing
 *   access) need an explicit combined view declared ahead of the narrower
 *   views, because only the first matching view is selected.
 * - `Principal.system` bypasses `when` conditions and always receives the
 *   first view (`views[0]`).
 *
 * **Gotchas**
 *
 * - Resources passed to view-bearing actions must expose projected fields (and
 *   nested struct/class fields) as own data properties (accessors, missing
 *   required properties, non-object values for struct/class fields, and invalid
 *   values die with a sanitized defect containing no resource values).
 * - Nested structs (including empty `Schema.Struct({})`) and nested
 *   `Schema.Class` / `Schema.TaggedClass` values are reconstructed from their
 *   declared own data properties so undeclared, subclass, and extra own
 *   properties are stripped. Non-class declarations (such as `Schema.Option` or
 *   `Schema.Result`) wrapping a struct, class, array, or object union,
 *   multi-object unions containing an empty struct or class, and structs with
 *   multiple string index signatures wrapping objects are rejected at
 *   construction. View field ASTs (including `Schema.suspend` thunks) are
 *   inspected at rule-construction time. Opaque or open field schemas such as
 *   `Schema.Unknown`, `Schema.Any`, `Schema.ObjectKeyword`, or `Schema.Record`
 *   with `Unknown` values pass nested values through as declared.
 *
 * @see {@link View}
 * @see {@link resource}
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export type ResourceRule<R = any> =
  | Condition.Input<R>
  | {
    readonly check: Condition.Input<R>
    readonly forbid?: Condition.Condition<R> | Condition.Ref<boolean> | undefined
    readonly views?: undefined
  }
  | {
    readonly check?: Condition.Input<R> | undefined
    readonly forbid?: Condition.Condition<R> | Condition.Ref<boolean> | undefined
    readonly views: readonly [View<Schema.Top, R>, ...ReadonlyArray<View<Schema.Top, R>>]
  }

/**
 * One compiled view on an {@link Action}: its tag name, projection schema,
 * exposed data fields, selection condition, and precompiled projector.
 *
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export interface ActionView {
  readonly name: string
  readonly schema: Schema.Top
  readonly fields: ReadonlyArray<string>
  readonly when: Condition.Condition<any>
  readonly project: (resource: unknown) => unknown
}

/**
 * One compiled action: its optional resource schema, its conditions, and any
 * ordered resource views.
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
  readonly views: ReadonlyArray<ActionView> | undefined
}

type IgnoreAny<R> = 0 extends 1 & R ? never : R

type ViewServices<Vs> = Vs extends ReadonlyArray<{ readonly when: infer W }> ? IgnoreAny<Condition.Services<W>>
  : never

type RuleServices<D> =
  | (D extends { readonly check: infer C } ? IgnoreAny<Condition.Services<C>> : never)
  | (D extends { readonly forbid?: infer F } ? IgnoreAny<Condition.Services<F>> : never)
  | (D extends { readonly views: infer Vs } ? ViewServices<Vs> : never)
  | (D extends Condition.Input<any> ? IgnoreAny<Condition.Services<D>> : never)

type RulesServices<Actions> = RuleServices<Actions[keyof Actions]>

type IsUnion<T, Copy = T> = T extends any ? ([Copy] extends [T] ? false : true) : never

type HasFields = Schema.Top & {
  readonly fields: Schema.Struct.Fields
  readonly make: (...args: ReadonlyArray<any>) => any
}

type LiteralTagOf<S> = S extends {
  readonly fields: { readonly _tag: unknown }
  readonly Type: { readonly _tag: infer Tag extends string }
} ? string extends Tag ? never
  : IsUnion<Tag> extends true ? never
  : Tag
  : never

type DataKeysOf<S extends HasFields> = Exclude<keyof S["fields"] & string, "_tag">

type CompatibleViewFields<S extends HasFields, V extends HasFields> =
  [Exclude<DataKeysOf<V>, keyof S["fields"] & string>] extends [never]
    ? Pick<Schema.Struct.Type<S["fields"]>, DataKeysOf<V> & keyof Schema.Struct.Type<S["fields"]>> extends
      Omit<Schema.Struct.Type<V["fields"]>, "_tag"> ? true
    : false
    : false

type ValidViewEntry<S extends Schema.Top, Entry, SeenTags extends string> = S extends HasFields
  ? Entry extends { readonly schema: infer V; readonly when: Condition.Input<any> }
    ? V extends HasFields
      ? [LiteralTagOf<V>] extends [never]
        ? { readonly schema: { readonly "view schema must declare a required single literal string _tag": true } }
      : LiteralTagOf<V> extends LiteralTagOf<S>
        ? { readonly schema: { readonly "view _tag must differ from resource _tag": true } }
      : LiteralTagOf<V> extends SeenTags ? { readonly schema: { readonly "duplicate view _tag": true } }
      : CompatibleViewFields<S, V> extends true ? View<V, any>
      : { readonly schema: { readonly "view fields must be a compatible subset of the resource schema": true } }
    : { readonly schema: { readonly "view schema must expose fields and make": true } }
  : View<any, any>
  : { readonly schema: { readonly "views require a resource schema with fields": true } }

type ValidViewTuple<S extends Schema.Top, Vs extends ReadonlyArray<unknown>, SeenTags extends string = never> =
  Vs extends readonly [infer Head, ...infer Tail] ? readonly [
      ValidViewEntry<S, Head, SeenTags>,
      ...ValidViewTuple<S, Tail, SeenTags | (Head extends { readonly schema: infer V } ? LiteralTagOf<V> : never)>
    ]
    : readonly []

type HasOptionalForbid<R> = R extends { readonly forbid: infer F } ? F extends Condition.Ref<boolean> ? false
  : F extends Condition.Ref<boolean | null | undefined> ? true
  : false
  : false

// Lets `scoped` infer the rule, so `ValidRule` can reject it by name
type WithOptionalForbid = {
  readonly check: Condition.Input<any>
  readonly forbid?: Condition.Ref<boolean | null | undefined> | undefined
  readonly views?: never
}

type OptionalForbidError = {
  readonly check?: Condition.Input<any> | undefined
  readonly forbid: OptionalFlagInForbid
  readonly views?: unknown
}

type ValidRule<R> = [HasOptionalForbid<R>] extends [true] ? OptionalForbidError : Rule

type ValidResourceRule<S extends Schema.Top, R> = [HasOptionalForbid<R>] extends [true] ? OptionalForbidError
  : R extends Condition.Input<any>
    ? [Extract<keyof R, "check" | "forbid" | "views">] extends [never] ? Condition.Input<any>
    : { readonly "cannot combine a Condition or Ref directly with check, forbid, or views": true }
  : R extends object
    ? [Exclude<keyof R, "check" | "forbid" | "views">] extends [never]
      ? R extends { readonly views: infer Vs extends ReadonlyArray<unknown> }
        ? Vs extends readonly [unknown, ...ReadonlyArray<unknown>] ? {
            readonly check?: Condition.Input<any> | undefined
            readonly forbid?: Condition.Condition<any> | Condition.Ref<boolean> | undefined
            readonly views: ValidViewTuple<S, Vs>
          }
        : ResourceRule
      : ResourceRule
    : { readonly "rule objects may only declare check, forbid, and views": true }
  : ResourceRule

type RuleHasViews<Rule> = [Extract<Rule, { readonly views: ReadonlyArray<{ readonly schema: Schema.Top }> }>] extends
  [never] ? false : true

type RuleOutput<Rule, Resource> = Rule extends {
  readonly views: ReadonlyArray<{ readonly schema: infer V extends Schema.Top }>
} ? V["Type"]
  : Resource

type ViewOutputs<Name extends string, Actions, Resource> = [
  {
    readonly [
      K in keyof Actions & string as RuleHasViews<Actions[K]> extends true ? `${Name}:${K}` : never
    ]: RuleOutput<Actions[K], Resource>
  }
] extends [infer Out extends Partial<Record<string, unknown>>] ? [keyof Out] extends [never] ? {} : Out
  : {}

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
  R,
  Views extends Partial<Record<string, unknown>> = {},
  Name extends string = string
> extends Pipeable {
  readonly [RulesTypeId]: {
    readonly _A: Types.Invariant<A>
    readonly _Id: Types.Invariant<Id>
    readonly _S: Types.Covariant<S>
    readonly _Actions: Types.Covariant<Actions>
    readonly _Capabilities: Types.Covariant<never>
    readonly _R: Types.Covariant<R>
    readonly _Views: Types.Invariant<Views>
  }
  readonly name: Name
  readonly resource: S
  readonly actions: ReadonlyMap<string, Action>
}

/**
 * Capability rules created by {@link capabilities}, for grants that are not
 * tied to an entity schema.
 *
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export interface CapabilityRules<
  A,
  Id extends string,
  Actions extends string,
  R,
  Name extends string = string
> extends Pipeable {
  readonly [RulesTypeId]: {
    readonly _A: Types.Invariant<A>
    readonly _Id: Types.Invariant<Id>
    readonly _S: Types.Covariant<undefined>
    readonly _Actions: Types.Covariant<Actions>
    readonly _Capabilities: Types.Covariant<Actions>
    readonly _R: Types.Covariant<R>
  }
  readonly name: Name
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
  | ResourceRules<A, Id, any, any, any, any>
  | CapabilityRules<A, Id, any, any>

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
 * The names of the capability actions declared by a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.3.0
 */
export type CapabilityActionsOf<U> = U extends CapabilityRules<any, any, infer Actions, any> ? Actions : never

/**
 * The names of the resource-bound actions declared by a union of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ResourceActionsOf<U> = Exclude<ActionsOf<U>, CapabilityActionsOf<U>>

/**
 * The resource type of an action.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ResourceOf<U, Action extends string> = U extends
  ResourceRules<any, any, infer S extends Schema.Top, infer Actions, any, any> ? [Action] extends [Actions] ? S["Type"]
  : never
  : never

/**
 * The names of the resource rule sets in a union, such as `"documents"`.
 *
 * @stability experimental
 * @category utility types
 * @since 0.11.0
 */
export type ResourceNamesOf<U> = U extends ResourceRules<any, any, any, any, any, any, infer Name> ? Name : never

type RulesNamed<U, Name extends string> = U extends { readonly name: infer N } ? [N] extends [Name] ? U : never : never

/**
 * The names of the resource actions that declare projected `views`.
 *
 * @stability experimental
 * @category utility types
 * @since 0.3.0
 */
export type ViewActionsOf<U> = U extends ResourceRules<any, any, any, any, any, infer Views> ? keyof Views & string
  : never

/**
 * The names of the resource actions that do not declare projected `views`.
 *
 * @stability experimental
 * @category utility types
 * @since 0.3.0
 */
export type PlainResourceActionsOf<U> = Exclude<ResourceActionsOf<U>, ViewActionsOf<U>>

type OutputOfMember<U, Action extends string, Resource> = U extends
  ResourceRules<any, any, any, infer Actions, any, infer Views>
  ? Action extends Actions ? Action extends keyof Views ? Views[Action] : Resource : never
  : never

/**
 * The output type produced by `require` and `filter` for an action: the union
 * of declared view types for view-bearing actions, or the input resource type
 * for ordinary resource actions.
 *
 * @stability experimental
 * @category utility types
 * @since 0.3.0
 */
export type OutputOf<U, Action extends string, Resource = ResourceOf<U, Action>> = Action extends string
  ? OutputOfMember<U, Action, Resource>
  : never

/**
 * The services required by relation lookups and custom conditions in a union
 * of rule sets.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type ServicesOf<U> = U extends { readonly [RulesTypeId]: { readonly _R: Types.Covariant<infer R> } } ? R
  : never

const toCondition = (input: Condition.Input<any>): Condition.Condition<any> =>
  Condition.isRef(input) ? Condition.all([input]) : input

const extractTagLiteral = (schema: Schema.Top | undefined): string | undefined => {
  if (schema === undefined) return undefined
  const fields = (schema as { readonly fields?: Record<string, unknown> }).fields
  if (fields === undefined || fields === null || typeof fields !== "object") return undefined
  const tagField = fields._tag as { readonly ast?: SchemaAST.AST } | undefined
  const ast = tagField?.ast
  if (ast === undefined || SchemaAST.isOptional(ast)) return undefined
  if (SchemaAST.isLiteral(ast) && typeof ast.literal === "string") {
    return ast.literal
  }
  return undefined
}

const isEmptyObjectsAst = (ast: SchemaAST.AST): boolean =>
  SchemaAST.isObjects(ast) && ast.propertySignatures.length === 0 && ast.indexSignatures.length === 0

const isClassDeclaration = (ast: SchemaAST.AST): boolean =>
  SchemaAST.isDeclaration(ast) &&
  ast.typeParameters.length === 1 &&
  SchemaAST.isObjects(ast.typeParameters[0]) &&
  typeof (ast.annotations as Record<string, unknown> | undefined)?.["~constructor"] === "function"

const acceptsNonNullObject = (
  ast: SchemaAST.AST,
  memo: Map<SchemaAST.AST, boolean> = new Map(),
  visiting: Set<SchemaAST.AST> = new Set()
): boolean => {
  const cached = memo.get(ast)
  if (cached !== undefined) return cached
  if (visiting.has(ast)) return true
  visiting.add(ast)
  let result: boolean
  if (SchemaAST.isSuspend(ast)) {
    result = acceptsNonNullObject(ast.thunk(), memo, visiting)
  } else if (SchemaAST.isUnion(ast)) {
    result = Arr.some(ast.types, (member) => acceptsNonNullObject(member, memo, visiting))
  } else {
    result = SchemaAST.isObjects(ast) ||
      SchemaAST.isArrays(ast) ||
      SchemaAST.isDeclaration(ast) ||
      SchemaAST.isObjectKeyword(ast) ||
      SchemaAST.isAny(ast) ||
      SchemaAST.isUnknown(ast)
  }
  visiting.delete(ast)
  memo.set(ast, result)
  return result
}

const isOpaqueAst = (ast: SchemaAST.AST): boolean =>
  SchemaAST.isUnknown(ast) || SchemaAST.isAny(ast) || SchemaAST.isObjectKeyword(ast)

const directChildrenOf = (ast: SchemaAST.AST): ReadonlyArray<SchemaAST.AST> => {
  if (SchemaAST.isSuspend(ast)) return [ast.thunk()]
  if (SchemaAST.isObjects(ast)) {
    const children: Array<SchemaAST.AST> = []
    for (const prop of ast.propertySignatures) children.push(prop.type)
    for (const idx of ast.indexSignatures) children.push(idx.type)
    return children
  }
  if (SchemaAST.isArrays(ast)) return [...ast.elements, ...ast.rest]
  if (SchemaAST.isDeclaration(ast)) return ast.typeParameters
  if (SchemaAST.isUnion(ast)) return ast.types
  return []
}

const flattenUnionLeaves = (
  ast: SchemaAST.AST,
  out: Array<SchemaAST.AST> = [],
  seen: Set<SchemaAST.AST> = new Set()
): ReadonlyArray<SchemaAST.AST> => {
  if (seen.has(ast)) return out
  seen.add(ast)
  if (SchemaAST.isSuspend(ast)) {
    flattenUnionLeaves(ast.thunk(), out, seen)
  } else if (SchemaAST.isUnion(ast)) {
    for (const member of ast.types) flattenUnionLeaves(member, out, seen)
  } else {
    out.push(ast)
  }
  return out
}

const acceptsSymbolKey = (ast: SchemaAST.AST, seen: Set<SchemaAST.AST> = new Set()): boolean => {
  if (seen.has(ast)) return false
  seen.add(ast)
  if (SchemaAST.isSuspend(ast)) return acceptsSymbolKey(ast.thunk(), seen)
  if (SchemaAST.isUnion(ast)) return Arr.some(ast.types, (member) => acceptsSymbolKey(member, seen))
  return SchemaAST.isSymbol(ast) || SchemaAST.isUniqueSymbol(ast)
}

const flattenAllUnionLeaves = (asts: ReadonlyArray<SchemaAST.AST>): ReadonlyArray<SchemaAST.AST> => {
  const out: Array<SchemaAST.AST> = []
  const seen = new Set<SchemaAST.AST>()
  for (const ast of asts) flattenUnionLeaves(ast, out, seen)
  return out
}

const validateNoOpaqueOverlap = (
  asts: ReadonlyArray<SchemaAST.AST>,
  hasStructural: ReadonlyMap<SchemaAST.AST, boolean>,
  actionName: string,
  tag: string,
  fieldName: string,
  visitedSets: Set<string> = new Set(),
  astIds: Map<SchemaAST.AST, number> = new Map()
): void => {
  const leaves = flattenAllUnionLeaves(asts)
  if (leaves.length < 2) return
  const ids = Arr.map(leaves, (l) => {
    let id = astIds.get(l)
    if (id === undefined) {
      id = astIds.size
      astIds.set(l, id)
    }
    return id
  })
  const key = Arr.join(Arr.map(Arr.sort(ids, Num.Order), String), ",")
  if (visitedSets.has(key)) return
  visitedSets.add(key)

  const structural = Arr.filter(leaves, (l) => hasStructural.get(l) === true)
  if (structural.length === 0) return
  if (Arr.some(leaves, isOpaqueAst)) {
    throw new Error(
      `Permission: "${actionName}" view "${tag}" field "${fieldName}" cannot combine a struct, class, or array with an opaque schema (Unknown, Any, or ObjectKeyword) in a union`
    )
  }

  const objBranches = Arr.filter(structural, SchemaAST.isObjects)
  if (objBranches.length > 1) {
    const propTypes = new Map<PropertyKey, Array<SchemaAST.AST>>()
    const indexTypes: Array<SchemaAST.AST> = []
    for (const branch of objBranches) {
      for (const prop of branch.propertySignatures) {
        let list = propTypes.get(prop.name)
        if (list === undefined) {
          list = []
          propTypes.set(prop.name, list)
        }
        list.push(prop.type)
      }
      for (const idx of branch.indexSignatures) {
        if (!SchemaAST.isSymbol(idx.parameter)) indexTypes.push(idx.type)
      }
    }
    for (const types of propTypes.values()) {
      const merged = indexTypes.length > 0 ? [...types, ...indexTypes] : types
      validateNoOpaqueOverlap(merged, hasStructural, actionName, tag, fieldName, visitedSets, astIds)
    }
    if (indexTypes.length > 1) {
      validateNoOpaqueOverlap(indexTypes, hasStructural, actionName, tag, fieldName, visitedSets, astIds)
    }
  }

  const arrBranches = Arr.filter(structural, SchemaAST.isArrays)
  if (arrBranches.length > 1) {
    const allItemTypes: Array<SchemaAST.AST> = []
    for (const branch of arrBranches) {
      for (const elem of branch.elements) allItemTypes.push(elem)
      for (const rest of branch.rest) allItemTypes.push(rest)
    }
    validateNoOpaqueOverlap(allItemTypes, hasStructural, actionName, tag, fieldName, visitedSets, astIds)
  }
}

interface FieldAstAnalysis {
  readonly needsSanitize: ReadonlyMap<SchemaAST.AST, boolean>
  readonly hasStructural: ReadonlyMap<SchemaAST.AST, boolean>
  readonly primitiveBranchGuards: ReadonlyMap<SchemaAST.AST, ReadonlyArray<(u: unknown) => boolean>>
  readonly declarationGuards: ReadonlyMap<SchemaAST.AST, (u: unknown) => boolean>
}

const analyzeFieldAst = (
  rootAst: SchemaAST.AST,
  actionName: string,
  tag: string,
  fieldName: string
): FieldAstAnalysis => {
  // Collect all reachable AST nodes (cycle-safe, DAG-safe)
  const nodes: Array<SchemaAST.AST> = []
  const visited = new Set<SchemaAST.AST>()
  const collect = (ast: SchemaAST.AST): void => {
    if (visited.has(ast)) return
    visited.add(ast)
    nodes.push(ast)
    for (const child of directChildrenOf(ast)) collect(child)
  }
  collect(rootAst)

  // Compute exact least fixed points:
  // - needsSanitize: empty Objects (Effect's make returns them untouched) or Class declarations
  //   (Effect's make short-circuits instanceof checks, which would preserve subclass/extra fields).
  // - hasStructural: any Objects, Class, or Arrays (must enforce own-data-property reads so
  //   nested getters cannot execute during viewSchema.make).
  const needsSanitize = new Map<SchemaAST.AST, boolean>()
  const hasStructural = new Map<SchemaAST.AST, boolean>()
  for (const node of nodes) {
    const emptyOrClass = isEmptyObjectsAst(node) || isClassDeclaration(node)
    needsSanitize.set(node, emptyOrClass)
    hasStructural.set(node, emptyOrClass || SchemaAST.isObjects(node) || SchemaAST.isArrays(node))
  }
  let changed = true
  while (changed) {
    changed = false
    for (const node of nodes) {
      const children = directChildrenOf(node)
      if (needsSanitize.get(node) !== true && Arr.some(children, (c) => needsSanitize.get(c) === true)) {
        needsSanitize.set(node, true)
        changed = true
      }
      if (hasStructural.get(node) !== true && Arr.some(children, (c) => hasStructural.get(c) === true)) {
        hasStructural.set(node, true)
        changed = true
      }
    }
  }

  const primitiveBranchGuards = new Map<SchemaAST.AST, ReadonlyArray<(u: unknown) => boolean>>()
  const declarationGuards = new Map<SchemaAST.AST, (u: unknown) => boolean>()

  // Reject unsupported container shapes and precompile exact primitive/declaration guards
  for (const node of nodes) {
    if (SchemaAST.isDeclaration(node) && !isClassDeclaration(node)) {
      if (Arr.some(node.typeParameters, (tp) => hasStructural.get(tp) === true)) {
        throw new Error(
          `Permission: "${actionName}" view "${tag}" field "${fieldName}" wraps a struct, class, or array inside an unsupported declaration; use Schema.Struct, Schema.Class, Schema.Array, Schema.Tuple, Schema.Record, or Schema.NullOr`
        )
      }
      declarationGuards.set(node, Schema.is(Schema.make(node)))
    } else if (SchemaAST.isUnion(node)) {
      const leaves = flattenUnionLeaves(node)
      if (needsSanitize.get(node) === true) {
        let objectBranchCount = 0
        const primGuards: Array<(u: unknown) => boolean> = []
        for (const leaf of leaves) {
          if (acceptsNonNullObject(leaf)) {
            objectBranchCount++
          } else {
            primGuards.push(Schema.is(Schema.make(leaf)))
          }
        }
        if (objectBranchCount > 1) {
          throw new Error(
            `Permission: "${actionName}" view "${tag}" field "${fieldName}" cannot combine an empty struct or class with another object type in a union`
          )
        }
        primitiveBranchGuards.set(node, primGuards)
      } else if (hasStructural.get(node) === true) {
        validateNoOpaqueOverlap(leaves, hasStructural, actionName, tag, fieldName)
      }
    } else if (SchemaAST.isObjects(node) && node.indexSignatures.length > 0) {
      let stringIndexCount = 0
      let stringIndexAcceptsObject = false
      for (const idx of node.indexSignatures) {
        if (acceptsSymbolKey(idx.parameter)) {
          throw new Error(
            `Permission: "${actionName}" view "${tag}" field "${fieldName}" must not declare symbol index signatures`
          )
        }
        stringIndexCount++
        if (needsSanitize.get(idx.type) === true || acceptsNonNullObject(idx.type)) {
          stringIndexAcceptsObject = true
        }
      }
      if (stringIndexCount > 1 && stringIndexAcceptsObject) {
        throw new Error(
          `Permission: "${actionName}" view "${tag}" field "${fieldName}" cannot combine multiple string index signatures when any accepts object values`
        )
      }
    }
  }

  return { needsSanitize, hasStructural, primitiveBranchGuards, declarationGuards }
}

const arrayItemAstAt = (ast: SchemaAST.Arrays, index: number, length: number): SchemaAST.AST | undefined => {
  const leading = ast.elements.length
  if (index < leading) return ast.elements[index]
  const trailing = ast.rest.length > 1 ? ast.rest.length - 1 : 0
  const trailingStart = Math.max(leading, length - trailing)
  if (trailing > 0 && index >= trailingStart) {
    return ast.rest[1 + (index - trailingStart)]
  }
  return ast.rest[0]
}

const readArrayElement = (arr: ReadonlyArray<unknown>, index: number): unknown => {
  const desc = Object.getOwnPropertyDescriptor(arr, index)
  if (desc === undefined) {
    throw new Error("Sparse array element cannot be projected")
  }
  if (!("value" in desc)) {
    throw new Error("Accessor array element cannot be projected")
  }
  return desc.value
}

const sanitizeObjectsNode = (
  ast: SchemaAST.Objects,
  value: object,
  analysis: FieldAstAnalysis
): Record<PropertyKey, unknown> => {
  const out: Record<PropertyKey, unknown> = {}
  const handled = new Set<PropertyKey>()
  for (const prop of ast.propertySignatures) {
    handled.add(prop.name)
    const desc = Object.getOwnPropertyDescriptor(value, prop.name)
    if (desc === undefined) {
      if (!SchemaAST.isOptional(prop.type)) {
        throw new Error("Missing required nested property")
      }
      continue
    }
    if (!("value" in desc)) {
      throw new Error("Accessor property cannot be projected")
    }
    Object.defineProperty(out, prop.name, {
      value: sanitizeNested(prop.type, desc.value, analysis),
      enumerable: true,
      writable: true,
      configurable: true
    })
  }
  if (ast.indexSignatures.length > 0) {
    const stringIndices = Arr.filter(ast.indexSignatures, (idx) => !SchemaAST.isSymbol(idx.parameter))
    if (stringIndices.length > 0) {
      const valueType = stringIndices.length === 1 ? stringIndices[0].type : undefined
      for (const key of Record.keys(value as Record<string, unknown>)) {
        if (handled.has(key)) continue
        const desc = Object.getOwnPropertyDescriptor(value, key)
        if (desc !== undefined) {
          if (!("value" in desc)) {
            throw new Error("Accessor property cannot be projected")
          }
          Object.defineProperty(out, key, {
            value: valueType !== undefined ? sanitizeNested(valueType, desc.value, analysis) : desc.value,
            enumerable: true,
            writable: true,
            configurable: true
          })
        }
      }
    }
  }
  return out
}

const assertNoAccessorsInNested = (types: ReadonlyArray<SchemaAST.AST>, nested: unknown): void => {
  if (nested === null || typeof nested !== "object") return
  const leaves = flattenAllUnionLeaves(types)
  if (Arr.isArray(nested)) {
    const arrLeaves = Arr.filter(leaves, SchemaAST.isArrays)
    if (arrLeaves.length > 0) {
      assertNoAccessorsForArrayBranches(arrLeaves, nested)
    }
    return
  }
  const objLeaves = Arr.filter(leaves, SchemaAST.isObjects)
  if (objLeaves.length > 0) {
    assertNoAccessorsForObjectBranches(objLeaves, nested)
  }
}

const assertNoAccessorsForArrayBranches = (
  branches: ReadonlyArray<SchemaAST.Arrays>,
  value: ReadonlyArray<unknown>
): void => {
  for (let i = 0; i < value.length; i++) {
    const elem = readArrayElement(value, i)
    const itemAsts: Array<SchemaAST.AST> = []
    for (const branch of branches) {
      const itemAst = arrayItemAstAt(branch, i, value.length)
      if (itemAst !== undefined) itemAsts.push(itemAst)
    }
    if (itemAsts.length > 0) {
      assertNoAccessorsInNested(itemAsts, elem)
    }
  }
}

const assertNoAccessorsForObjectBranches = (
  branches: ReadonlyArray<SchemaAST.Objects>,
  value: object
): void => {
  const propTypes = new Map<PropertyKey, Array<SchemaAST.AST>>()
  let hasStringIndex = false
  const indexTypes: Array<SchemaAST.AST> = []
  for (const branch of branches) {
    for (const prop of branch.propertySignatures) {
      let list = propTypes.get(prop.name)
      if (list === undefined) {
        list = []
        propTypes.set(prop.name, list)
      }
      list.push(prop.type)
    }
    for (const idx of branch.indexSignatures) {
      if (!SchemaAST.isSymbol(idx.parameter)) {
        hasStringIndex = true
        indexTypes.push(idx.type)
      }
    }
  }
  for (const [name, types] of propTypes) {
    const desc = Object.getOwnPropertyDescriptor(value, name)
    if (desc === undefined) {
      // `in` checks the prototype chain without invoking getters, preventing inherited accessors
      // from executing if Effect's struct branch inspects this key.
      if (name in value) {
        throw new Error("Inherited property matching sibling struct branch cannot be projected")
      }
      continue
    }
    if (!("value" in desc)) {
      throw new Error("Accessor property cannot be projected")
    }
    assertNoAccessorsInNested(hasStringIndex ? [...types, ...indexTypes] : types, desc.value)
  }
  if (hasStringIndex) {
    for (const key of Record.keys(value as Record<string, unknown>)) {
      if (propTypes.has(key)) continue
      const desc = Object.getOwnPropertyDescriptor(value, key)
      if (desc === undefined) continue
      if (!("value" in desc)) {
        throw new Error("Accessor property cannot be projected")
      }
      assertNoAccessorsInNested(indexTypes, desc.value)
    }
  }
}

const sanitizeAcross = (
  asts: ReadonlyArray<SchemaAST.AST>,
  val: unknown,
  analysis: FieldAstAnalysis
): unknown => {
  const leaves = flattenAllUnionLeaves(asts)
  const structural = Arr.filter(leaves, (a) => analysis.hasStructural.get(a) === true)
  if (structural.length === 0) return val
  if (val === null || typeof val !== "object") {
    if (structural.length === leaves.length && structural.length === 1) {
      return sanitizeNested(structural[0], val, analysis)
    }
    return val
  }
  const objBranches = Arr.filter(structural, SchemaAST.isObjects)
  const arrBranches = Arr.filter(structural, SchemaAST.isArrays)
  for (const leaf of leaves) {
    const declGuard = analysis.declarationGuards.get(leaf)
    if (declGuard !== undefined && declGuard(val)) {
      if (Arr.isArray(val) && arrBranches.length > 0) {
        assertNoAccessorsForArrayBranches(arrBranches, val)
      }
      if (objBranches.length > 0) {
        assertNoAccessorsForObjectBranches(objBranches, val)
      }
      return val
    }
  }
  if (Arr.isArray(val)) {
    if (arrBranches.length === 1) return sanitizeNested(arrBranches[0], val, analysis)
    if (arrBranches.length > 1) return sanitizeCleanArrayUnion(arrBranches, val, analysis)
    return val
  }
  if (objBranches.length === 1 && structural.length === leaves.length) {
    return sanitizeNested(objBranches[0], val, analysis)
  }
  if (objBranches.length > 0) return sanitizeCleanObjectUnion(objBranches, val, analysis)
  return val
}

const sanitizeCleanArrayUnion = (
  branches: ReadonlyArray<SchemaAST.Arrays>,
  value: ReadonlyArray<unknown>,
  analysis: FieldAstAnalysis
): Array<unknown> => {
  const out: Array<unknown> = []
  for (let i = 0; i < value.length; i++) {
    const elem = readArrayElement(value, i)
    const itemAsts: Array<SchemaAST.AST> = []
    for (const branch of branches) {
      const itemAst = arrayItemAstAt(branch, i, value.length)
      if (itemAst !== undefined) itemAsts.push(itemAst)
    }
    out.push(itemAsts.length > 0 ? sanitizeAcross(itemAsts, elem, analysis) : elem)
  }
  return out
}

const sanitizeCleanObjectUnion = (
  branches: ReadonlyArray<SchemaAST.Objects>,
  value: object,
  analysis: FieldAstAnalysis
): Record<PropertyKey, unknown> => {
  const out: Record<PropertyKey, unknown> = {}
  const propTypes = new Map<PropertyKey, Array<SchemaAST.AST>>()
  let hasStringIndex = false
  const indexTypes: Array<SchemaAST.AST> = []
  for (const branch of branches) {
    for (const prop of branch.propertySignatures) {
      let list = propTypes.get(prop.name)
      if (list === undefined) {
        list = []
        propTypes.set(prop.name, list)
      }
      list.push(prop.type)
    }
    for (const idx of branch.indexSignatures) {
      if (!SchemaAST.isSymbol(idx.parameter)) {
        hasStringIndex = true
        indexTypes.push(idx.type)
      }
    }
  }
  for (const [name, types] of propTypes) {
    const desc = Object.getOwnPropertyDescriptor(value, name)
    if (desc === undefined) continue
    if (!("value" in desc)) {
      throw new Error("Accessor property cannot be projected")
    }
    Object.defineProperty(out, name, {
      value: sanitizeAcross(hasStringIndex ? [...types, ...indexTypes] : types, desc.value, analysis),
      enumerable: true,
      writable: true,
      configurable: true
    })
  }
  if (hasStringIndex) {
    for (const key of Record.keys(value as Record<string, unknown>)) {
      if (propTypes.has(key)) continue
      const desc = Object.getOwnPropertyDescriptor(value, key)
      if (desc === undefined) continue
      if (!("value" in desc)) {
        throw new Error("Accessor property cannot be projected")
      }
      Object.defineProperty(out, key, {
        value: sanitizeAcross(indexTypes, desc.value, analysis),
        enumerable: true,
        writable: true,
        configurable: true
      })
    }
  }
  return out
}

const sanitizeNested = (
  ast: SchemaAST.AST,
  value: unknown,
  analysis: FieldAstAnalysis
): unknown => {
  if (analysis.hasStructural.get(ast) !== true) return value
  if (SchemaAST.isSuspend(ast)) return sanitizeNested(ast.thunk(), value, analysis)
  if (isEmptyObjectsAst(ast)) {
    if (value === null || typeof value !== "object") {
      throw new Error("Non-object value cannot be projected into empty struct")
    }
    return {}
  }
  if (SchemaAST.isDeclaration(ast) && isClassDeclaration(ast)) {
    if (value === null || typeof value !== "object") {
      throw new Error("Non-object value cannot be projected into class")
    }
    const inner = ast.typeParameters[0] as SchemaAST.Objects
    if (isEmptyObjectsAst(inner)) return {}
    if (Arr.isArray(value)) {
      throw new Error("Array value cannot be projected into class")
    }
    return sanitizeObjectsNode(inner, value, analysis)
  }
  if (SchemaAST.isObjects(ast)) {
    if (value === null || typeof value !== "object" || Arr.isArray(value)) {
      throw new Error("Non-object value cannot be projected into struct")
    }
    return sanitizeObjectsNode(ast, value, analysis)
  }
  if (SchemaAST.isArrays(ast)) {
    if (!Arr.isArray(value)) return value
    const out: Array<unknown> = []
    for (let i = 0; i < value.length; i++) {
      const elem = readArrayElement(value, i)
      const itemAst = arrayItemAstAt(ast, i, value.length)
      out.push(itemAst !== undefined ? sanitizeNested(itemAst, elem, analysis) : elem)
    }
    return out
  }
  if (SchemaAST.isUnion(ast)) {
    if (analysis.needsSanitize.get(ast) === true) {
      if (value === null || typeof value !== "object") {
        // Validate against exact compiled primitive leaf branches (including nested unions & refinements)
        const primGuards = analysis.primitiveBranchGuards.get(ast) ?? []
        if (Arr.some(primGuards, (guard) => guard(value))) {
          return value
        }
        throw new Error("Non-object value cannot be projected into union with empty struct or class")
      }
      // Guaranteed at most one object-accepting leaf by analyzeFieldAst
      for (const leaf of flattenUnionLeaves(ast)) {
        if (acceptsNonNullObject(leaf)) {
          return sanitizeNested(leaf, value, analysis)
        }
      }
      return value
    }
    return sanitizeAcross(flattenUnionLeaves(ast), value, analysis)
  }
  return value
}

interface CompiledViewField {
  readonly name: string
  readonly isOptional: boolean
  readonly sanitize: ((value: unknown) => unknown) | undefined
}

const compileViews = (
  actionName: string,
  resourceSchema: Schema.Top | undefined,
  rawViews: ReadonlyArray<View<any, any>>
): ReadonlyArray<ActionView> => {
  if (resourceSchema === undefined) {
    throw new Error(`Permission: "${actionName}" cannot declare views without a resource schema`)
  }
  const resourceFields = (resourceSchema as { readonly fields?: Record<string, unknown> }).fields
  if (resourceFields === undefined || resourceFields === null || typeof resourceFields !== "object") {
    throw new Error(`Permission: "${actionName}" uses views, so its resource schema must expose fields`)
  }
  if (!Arr.isArray(rawViews) || rawViews.length === 0) {
    throw new Error(`Permission: "${actionName}" views must be a non-empty array`)
  }
  const resourceTag = extractTagLiteral(resourceSchema)
  const seenTags = new Set<string>()
  const compiled: Array<ActionView> = []
  for (let i = 0; i < rawViews.length; i++) {
    const entry = rawViews[i]
    if (entry === null || typeof entry !== "object" || entry.schema === undefined || entry.when === undefined) {
      throw new Error(`Permission: "${actionName}" view at index ${i} needs { schema, when }`)
    }
    const viewSchema = entry.schema as HasFields
    const viewFields = (viewSchema as { readonly fields?: Record<string, unknown> }).fields
    if (
      viewFields === undefined ||
      viewFields === null ||
      typeof viewFields !== "object" ||
      typeof viewSchema.make !== "function"
    ) {
      throw new Error(`Permission: "${actionName}" view at index ${i} schema must expose fields and make`)
    }
    if (Object.getOwnPropertySymbols(viewFields).length > 0) {
      throw new Error(`Permission: "${actionName}" view at index ${i} must not declare symbol fields`)
    }
    const tag = extractTagLiteral(viewSchema)
    if (tag === undefined) {
      throw new Error(
        `Permission: "${actionName}" view at index ${i} must declare a required literal string _tag (use Schema.TaggedClass or Schema.TaggedStruct)`
      )
    }
    if (resourceTag !== undefined && tag === resourceTag) {
      throw new Error(`Permission: "${actionName}" view "${tag}" must not reuse resource _tag "${resourceTag}"`)
    }
    if (seenTags.has(tag)) {
      throw new Error(`Permission: "${actionName}" declares duplicate view _tag "${tag}"`)
    }
    seenTags.add(tag)
    const dataFields = Arr.filter(Record.keys(viewFields), (key) => key !== "_tag")
    const compiledFields: Array<CompiledViewField> = []
    for (const field of dataFields) {
      if (!Record.has(resourceFields, field)) {
        throw new Error(
          `Permission: "${actionName}" view "${tag}" references field "${field}" not present on resource schema`
        )
      }
      const fieldSchema = viewFields[field] as { readonly ast?: SchemaAST.AST } | undefined
      const fieldAst = fieldSchema?.ast
      const isOptional = fieldAst !== undefined && SchemaAST.isOptional(fieldAst)
      const analysis = fieldAst !== undefined ? analyzeFieldAst(fieldAst, actionName, tag, field) : undefined
      const needsCheck = fieldAst !== undefined && analysis?.hasStructural.get(fieldAst) === true
      compiledFields.push({
        name: field,
        isOptional,
        sanitize: needsCheck && fieldAst !== undefined && analysis !== undefined
          ? (value) => sanitizeNested(fieldAst, value, analysis)
          : undefined
      })
    }
    if (!Condition.isCondition(entry.when) && !Condition.isRef(entry.when)) {
      throw new Error(`Permission: "${actionName}" view "${tag}" needs a condition or boolean ref for "when"`)
    }
    const when = toCondition(entry.when)
    const project = (resource: unknown): unknown => {
      if (resource === null || typeof resource !== "object") {
        throw new Error(`Permission: cannot project view "${tag}" for action "${actionName}" from non-object resource`)
      }
      const input: Record<string, unknown> = {}
      Object.defineProperty(input, "_tag", {
        value: tag,
        enumerable: true,
        writable: true,
        configurable: true
      })
      for (const field of compiledFields) {
        let desc: PropertyDescriptor | undefined
        try {
          desc = Object.getOwnPropertyDescriptor(resource, field.name)
        } catch {
          throw new Error(
            `Permission: failed to read property "${field.name}" while projecting view "${tag}" for action "${actionName}"`
          )
        }
        if (desc === undefined) {
          if (!field.isOptional) {
            throw new Error(
              `Permission: view "${tag}" for action "${actionName}" missing required property "${field.name}"`
            )
          }
          continue
        }
        if (!("value" in desc)) {
          throw new Error(
            `Permission: view "${tag}" for action "${actionName}" cannot read accessor property "${field.name}"`
          )
        }
        let value: unknown = desc.value
        if (field.sanitize !== undefined) {
          try {
            value = field.sanitize(value)
          } catch {
            throw new Error(
              `Permission: failed to sanitize field "${field.name}" for view "${tag}" on action "${actionName}"`
            )
          }
        }
        Object.defineProperty(input, field.name, {
          value,
          enumerable: true,
          writable: true,
          configurable: true
        })
      }
      let result: unknown
      try {
        result = viewSchema.make(input)
      } catch {
        throw new Error(`Permission: failed to project view "${tag}" for action "${actionName}"`)
      }
      if (result === null || typeof result !== "object") {
        throw new Error(`Permission: view "${tag}" for action "${actionName}" produced a non-object value`)
      }
      let resultTag: PropertyDescriptor | undefined
      try {
        resultTag = Object.getOwnPropertyDescriptor(result, "_tag")
      } catch {
        throw new Error(`Permission: failed to verify _tag for view "${tag}" on action "${actionName}"`)
      }
      if (resultTag === undefined || !("value" in resultTag) || resultTag.value !== tag) {
        throw new Error(`Permission: view "${tag}" for action "${actionName}" produced unexpected _tag`)
      }
      return result
    }
    compiled.push({
      name: tag,
      schema: viewSchema,
      fields: dataFields,
      when,
      project
    })
  }
  return compiled
}

const normalizeRule = (
  actionName: string,
  rule: unknown,
  resourceSchema: Schema.Top | undefined,
  allowViews: boolean
): {
  readonly check: Condition.Condition<any>
  readonly forbid: Condition.Condition<any> | undefined
  readonly views: ReadonlyArray<ActionView> | undefined
} => {
  if (rule === null || typeof rule !== "object") {
    throw new Error(`Permission: "${actionName}" needs a condition or rule object`)
  }
  if (Condition.isCondition(rule) || Condition.isRef(rule)) {
    if ("check" in rule || "forbid" in rule || "views" in rule) {
      throw new Error(
        `Permission: "${actionName}" cannot mix a Condition or Ref directly with rule object properties (check, forbid, views)`
      )
    }
    return { check: toCondition(rule as Condition.Input<any>), forbid: undefined, views: undefined }
  }
  const obj = rule as Record<string, unknown>
  for (const key of Record.keys(obj)) {
    if (key !== "check" && key !== "forbid" && key !== "views") {
      throw new Error(
        `Permission: "${actionName}" rule object has unexpected property "${key}"; expected only check, forbid, or views`
      )
    }
  }
  const hasViews = obj.views !== undefined
  if (hasViews && !allowViews) {
    throw new Error(`Permission: "${actionName}" cannot declare views in this rule builder`)
  }
  const hasCheck = obj.check !== undefined
  if (!hasCheck && !hasViews) {
    throw new Error(`Permission: "${actionName}" needs a condition, { check, forbid? }, or { check?, forbid?, views }`)
  }
  const views = hasViews
    ? compileViews(actionName, resourceSchema, obj.views as ReadonlyArray<View<any, any>>)
    : undefined
  return {
    check: hasCheck ? toCondition(obj.check as Condition.Input<any>) : Condition.always,
    forbid: obj.forbid === undefined ? undefined : toCondition(obj.forbid as Condition.Input<any>),
    views
  }
}

const RulesVariance = {
  _A: (_: any) => _,
  _Id: (_: any) => _,
  _S: (_: never) => _,
  _Actions: (_: never) => _,
  _Capabilities: (_: never) => _,
  _R: (_: never) => _,
  _Views: (_: never) => _
}

const makeRules = (
  name: string,
  resource: Schema.Top | undefined,
  actions: ReadonlyMap<string, Action>
): any => ({
  [RulesTypeId]: RulesVariance,
  name,
  resource,
  actions,
  pipe() {
    return pipeArguments(this, arguments)
  }
})

const mergeForbid = (
  added: Condition.Condition<any> | undefined,
  own: Condition.Condition<any> | undefined
): Condition.Condition<any> | undefined =>
  added === undefined ? own : own === undefined ? added : Condition.or(added, own)

const compileActions = (
  caller: string,
  name: string,
  schema: Schema.Top | undefined,
  defined: Readonly<Record<string, unknown>>,
  allowViews: boolean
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
    const { check, forbid, views } = normalizeRule(actionName, rule, schema, allowViews)
    compiled.set(actionName, {
      name: actionName,
      resource: schema,
      check,
      forbid,
      views
    })
  }
  return compiled
}

const makeResourceInput = (): ResourceInput<any, any, any> => ({
  ...(Condition.refs<unknown, unknown>() as any),
  custom: Condition.custom
})

const makeCapabilitiesInput = (): CapabilitiesInput<any, any> => ({
  principal: Condition.refs<unknown, unknown>().principal as any,
  // oxlint-disable-next-line effecttsgo/any-unknown-in-error-context -- custom conditions accept any caller error and wrap it in CustomConditionError
  custom: (name, evaluate) => Condition.custom(name, ({ principal }) => evaluate({ principal }))
})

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
 * `{ check, forbid }` when an action also has an override denial rule, or a
 * {@link ResourceRule} with `{ check?, forbid?, views }` to project the
 * resource into an ordered union of tagged view schemas (widest to narrowest).
 *
 * View-bearing actions return the matched view from `policy.require` and
 * `policy.filter`, and are disallowed on `policy.guard` so handlers must
 * consume the projected value instead of the raw resource.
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
  const Actions extends { readonly [K in keyof Actions]: ValidResourceRule<S, Actions[K]> }
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  name: Name,
  schema: S,
  define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
): ResourceRules<
  A,
  Id,
  S,
  `${Name}:${keyof Actions & string}`,
  RulesServices<Actions>,
  ViewOutputs<Name, Actions, S["Type"]>,
  Name
> => {
  const compiled = compileActions("resource", name, schema, define(makeResourceInput() as any), true)
  return makeRules(name, schema, compiled)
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
    const Actions extends { readonly [K in keyof Actions]: ValidResourceRule<S, Actions[K]> }
  >(
    name: Name,
    schema: S,
    define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
  ) => ResourceRules<
    A,
    Id,
    S,
    `${Name}:${keyof Actions & string}`,
    BaseR | RulesServices<Actions>,
    ViewOutputs<Name, Actions, S["Type"]>,
    Name
  >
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
 * `forbid`, it is combined with each action's `forbid` via `Condition.or`. Any
 * `views` declared on an action are preserved and evaluated only after the
 * combined `forbid` and `check` succeed. The base scope itself uses {@link Rule}
 * and cannot declare `views`.
 *
 * The returned rule sets are ordinary {@link ResourceRules} and mix freely
 * with unscoped {@link resource} and {@link capabilities} rule sets in
 * {@link Service}.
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
  const Scope extends Rule | WithOptionalForbid
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  _base: Base,
  defineScope: (input: ResourceInput<A, Id, Base["Type"]>) => Scope & ValidRule<Scope>
): Scoped<A, Id, Base, RuleServices<Scope>> => {
  const baseRule = normalizeRule("scope", defineScope(makeResourceInput() as any), undefined, false)
  return {
    resource: <
      const Name extends string,
      S extends Schema.Top & { readonly Type: Base["Type"] },
      const Actions extends { readonly [K in keyof Actions]: ValidResourceRule<S, Actions[K]> }
    >(
      name: Name,
      schema: S,
      define: (input: ResourceInput<A, Id, S["Type"]>) => Actions
    ): ResourceRules<
      A,
      Id,
      S,
      `${Name}:${keyof Actions & string}`,
      RuleServices<Scope> | RulesServices<Actions>,
      ViewOutputs<Name, Actions, S["Type"]>,
      Name
    > => {
      const raw = compileActions("resource", name, schema, define(makeResourceInput() as any), true)
      const merged = new Map<string, Action>()
      for (const [actionName, action] of raw) {
        merged.set(actionName, {
          ...action,
          check: Condition.and(baseRule.check, action.check),
          forbid: mergeForbid(baseRule.forbid, action.forbid)
        })
      }
      return makeRules(name, schema, merged)
    }
  }
}

/**
 * Declares namespaced capability rules for grants that are not tied to an
 * entity schema.
 *
 * **Details**
 *
 * Each key in the object returned by `define` becomes a `${name}:${key}`
 * action (for example, `"ops:diagnostics"`). `define` is called once with
 * typed references to the principal's fields.
 *
 * **Example** (Declaring capability rules)
 *
 * ```ts
 * import { Context } from "effect"
 * import { Permission, type Principal } from "@jpowersdev/effect-permission"
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly isAdmin: boolean; readonly isImpersonating: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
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
 * @since 0.3.0
 */
export const capabilities = <
  I,
  A,
  Id extends string,
  const Name extends string,
  const Actions extends { readonly [K in keyof Actions]: ValidRule<Actions[K]> }
>(
  _principal: Context.Key<I, Principal.Principal<A, Id>>,
  name: Name,
  define: (input: CapabilitiesInput<A, Id>) => Actions
): CapabilityRules<A, Id, `${Name}:${keyof Actions & string}`, RulesServices<Actions>, Name> => {
  const compiled = compileActions("capabilities", name, undefined, define(makeCapabilitiesInput() as any), false)
  return makeRules(name, undefined, compiled)
}

type KeysOf<U> = U extends { readonly name: infer Name extends string }
  ? ActionsOf<U> extends infer Action ? Action extends `${Name}:${infer Key}` ? Key : never : never
  : never

type DeclaresExcept<U, Except extends string> = [Exclude<Except, KeysOf<U>>] extends [never] ? unknown
  : { readonly "except lists an action that is not declared": Exclude<Except, KeysOf<U>> }

type WithServices<U, R> = U extends
  ResourceRules<infer A, infer Id, infer S extends Schema.Top, infer Actions, infer R0, infer Views, infer Name>
  ? ResourceRules<A, Id, S, Actions, R0 | R, Views, Name>
  : U extends CapabilityRules<infer A, infer Id, infer Actions, infer R0, infer Name>
    ? CapabilityRules<A, Id, Actions, R0 | R, Name>
  : never

/**
 * Adds a `forbid` to every action in a rule set, apart from the ones listed in
 * `except`.
 *
 * **When to use**
 *
 * Use when most actions on a resource share the same denial, such as blocking
 * writes while support staff impersonates a user. An action added later is
 * covered too, unless it is listed in `except`.
 *
 * **Details**
 *
 * The condition is combined with an action's own `forbid`, and any `forbid`
 * from {@link scoped}, via `Condition.or`. `except` only skips the condition
 * added here. Like any `forbid`, it fails closed on unknown (`null`).
 *
 * The condition can read the principal through `Principal.refs`. A denial that
 * depends on the resource belongs in the action's own rule.
 *
 * **Example** (Blocking writes while impersonating)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
 *
 * class Project extends Schema.Class<Project, { readonly brand: unique symbol }>("Project")({
 *   id: Schema.String,
 *   orgId: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly orgId: string; readonly isImpersonating: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const { attributes: caller } = Principal.refs(CurrentPrincipal)
 *
 * const ProjectRules = Permission.resource(CurrentPrincipal, "projects", Project, ({ resource: project }) => ({
 *   read: Condition.eq(project.orgId, caller.orgId),
 *   update: Condition.eq(project.orgId, caller.orgId),
 *   delete: Condition.eq(project.orgId, caller.orgId)
 * })).pipe(
 *   Permission.forbid(caller.isImpersonating, { except: ["read"] })
 * )
 * ```
 *
 * @see {@link scoped} for a `forbid` with no exceptions, shared by every resource in the scope
 * @stability experimental
 * @category combinators
 * @since 0.10.0
 */
export const forbid =
  <
    C extends Condition.Condition<any> | Condition.Ref<boolean | null | undefined>,
    const Except extends string = never
  >(
    condition: C & ([HasOptionalForbid<{ readonly forbid: C }>] extends [true] ? OptionalFlagInForbid : unknown),
    options?: { readonly except: ReadonlyArray<Except> }
  ) =>
  <U extends Any>(self: U & DeclaresExcept<U, Except>): WithServices<U, IgnoreAny<Condition.Services<C>>> => {
    const added = toCondition(condition)
    const except = new Set(Arr.map(options?.except ?? [], (key) => `${self.name}:${key}`))
    for (const actionName of except) {
      if (!self.actions.has(actionName)) {
        throw new Error(`Permission.forbid: except lists "${actionName}", which is not a declared action`)
      }
    }
    const actions = new Map<string, Action>()
    for (const [actionName, action] of self.actions) {
      actions.set(
        actionName,
        except.has(actionName) ? action : { ...action, forbid: mergeForbid(added, action.forbid) }
      )
    }
    return makeRules(self.name, self.resource, actions)
  }

// -----------------------------------------------------------------------------
// Permissions
// -----------------------------------------------------------------------------

/**
 * A resource that passed a permission check for an action. Distributive over
 * action unions, so checking `"a" | "b"` produces `Authorized<"a", A> |
 * Authorized<"b", A>` rather than certifying both.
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
export type Authorized<Action extends string, A> = Action extends string
  ? A & { readonly [AuthorizedTypeId]: { readonly [K in Action]: true } }
  : never

type HasResource<U, Ac extends string> = Ac extends CapabilityActionsOf<U> ? HasNoResource<Ac> : Ac

type AuthorizedOutput<U, Ac extends string, Resource> = Ac extends string ? Authorized<Ac, OutputOf<U, Ac, Resource>>
  : never

type RequireAllOutput<U, Ac extends string, Resource> = Ac extends string
  ? Array<Authorized<Ac, OutputOf<U, Ac, Resource>>>
  : never

type FilterOutput<U, Ac extends string, Resource> = Ac extends string ? Array<OutputOf<U, Ac, Resource>> : never

type ValidAliases<Actions extends string, Aliases extends Readonly<Record<string, ReadonlyArray<string>>>> = {
  readonly [K in keyof Aliases]: K extends Actions ? AliasCollidesWithAction<K & string>
    : ReadonlyArray<Actions | (keyof Aliases & string)>
}

/**
 * Static metadata, annotations, and pure helpers of a policy declared with
 * {@link Service}.
 *
 * @see {@link Shape}
 * @see {@link ServiceClass}
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Policy<I, A, Id extends string, U extends Any, Aliases extends string = never> {
  readonly [PolicyTypeId]: {
    readonly _Rules: Types.Covariant<U>
    readonly _Aliases: Types.Covariant<Aliases>
  }
  /**
   * The application's principal service.
   */
  readonly principal: Context.Key<I, Principal.Principal<A, Id>>
  /**
   * The annotation key for the action an endpoint or RPC requires, or
   * `Policy.Public`.
   */
  readonly Required: Context.Reference<ActionsOf<U> | Public | undefined>
  /**
   * Marks an endpoint or RPC as needing no permission so authorization
   * middleware lets it through.
   */
  readonly Public: Public
  /**
   * Every action, by name.
   */
  readonly actions: ReadonlyMap<string, Action>
  /**
   * The actions each alias stands for, by alias.
   */
  readonly aliases: ReadonlyMap<string, ReadonlyArray<string>>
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
 * Bound policy operations returned when yielding a policy declared with
 * {@link Service}.
 *
 * **Details**
 *
 * The underlying `Authorizer` is captured once during layer construction, so
 * every request-time method requires only the principal service `I` (never
 * `Authorizer.Authorizer`).
 *
 * **Gotchas**
 *
 * On a widened shape type (`Shape<any, any, any, any>`), single-argument calls
 * to `require`, `can`, `decide`, and `explain` cannot distinguish capability
 * actions from resource actions statically: resource actions return a
 * data-last function at runtime. Keep the concrete policy class from
 * {@link Service}.
 *
 * @see {@link Service}
 * @see {@link ServiceClass}
 * @stability experimental
 * @category models
 * @since 0.5.0
 */
export interface Shape<I, A, Id extends string, U extends Any> {
  /**
   * Reads the current authenticated principal, failing with `Unauthenticated`
   * for guests or system principals. It checks no permission; use `require` for
   * that.
   */
  readonly authenticated: Effect.Effect<Principal.Authenticated<A, Id>, PermissionError.Unauthenticated, I>
  /**
   * Returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason) for
   * a capability action, without failing on a deny.
   */
  decide<Ac extends CapabilityActionsOf<U>>(
    action: Ac
  ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I>
  /**
   * Returns the full `Authorizer.Decision` (`Allow` or `Deny` with reason) for
   * an action on a resource, without failing on a deny.
   */
  decide<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I>
  /**
   * Data-last form of `decide` for resource actions, for piping after loading a
   * record.
   */
  decide<Ac extends ResourceActionsOf<U>>(
    action: Ac
  ): (
    resource: ResourceOf<U, Ac>
  ) => Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I>
  /**
   * Evaluates a capability action and returns a structured
   * `Authorizer.Explanation` showing why it was allowed or denied, without
   * failing on a deny.
   */
  explain<Ac extends CapabilityActionsOf<U>>(
    action: Ac
  ): Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, I>
  /**
   * Evaluates an action on a resource and returns a structured
   * `Authorizer.Explanation` showing why it was allowed or denied, without
   * failing on a deny.
   */
  explain<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, I>
  /**
   * Data-last form of `explain` for resource actions, for piping after loading
   * a record.
   */
  explain<Ac extends ResourceActionsOf<U>>(
    action: Ac
  ): (
    resource: ResourceOf<U, Ac>
  ) => Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, I>
  /**
   * Returns `true` when the principal may perform a capability action.
   */
  can<Ac extends CapabilityActionsOf<U>>(
    action: Ac
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I>
  /**
   * Returns `true` when the principal may perform the action on the resource.
   */
  can<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I>
  /**
   * Data-last form of `can` for resource actions, for piping after loading a
   * record.
   */
  can<Ac extends ResourceActionsOf<U>>(
    action: Ac
  ): (
    resource: ResourceOf<U, Ac>
  ) => Effect.Effect<boolean, PermissionError.PermissionUnavailable, I>
  /**
   * Runs a preflight check via `Authorizer.plan` and returns `true` when the
   * principal could perform the action at all. Exact for capability actions;
   * conservative preflight check for resource-bound actions (relations and
   * custom conditions are not evaluated without a resource).
   */
  preflight<Ac extends ActionsOf<U>>(
    action: Ac
  ): Effect.Effect<boolean, PermissionError.PermissionUnavailable, I>
  /**
   * Fails when `preflight` would return `false`: `Unauthenticated` for guests,
   * `PermissionDenied` otherwise. Use it to gate work that covers many
   * resources, such as opening a stream or watching one with `watch`.
   *
   * **Gotchas**
   *
   * Passing means the principal could perform the action on some resource, not
   * on any particular one. Check each resource with `require` or `filter`.
   */
  requirePreflight<Ac extends ActionsOf<U>>(
    action: Ac
  ): Effect.Effect<void, PermissionError.PermissionError, I>
  /**
   * Lists the actions whose `preflight` passes for the principal, in the order
   * the rules declare them. Send it to a client so it can show only what the
   * principal could use; `ServiceClass.ActionName` is the matching schema.
   *
   * **Gotchas**
   *
   * A listed action may still be denied on a particular resource, so the server
   * must check each one.
   */
  readonly allowed: Effect.Effect<ReadonlyArray<ActionsOf<U>>, PermissionError.PermissionUnavailable, I>
  /**
   * Lists the actions the principal may perform on one resource, in the order
   * the rules declare them. Send it along with a record so a client can show
   * only the buttons that would work.
   *
   * **Details**
   *
   * `name` is the one the rules were declared with, such as `"documents"`.
   */
  allowedOn<Name extends ResourceNamesOf<U>>(
    name: Name,
    resource: ResourceOf<RulesNamed<U, Name>, ActionsOf<RulesNamed<U, Name>>>
  ): Effect.Effect<ReadonlyArray<ActionsOf<RulesNamed<U, Name>>>, PermissionError.PermissionUnavailable, I>
  /**
   * Data-last form of `allowedOn`, for piping after loading a record.
   */
  allowedOn<Name extends ResourceNamesOf<U>>(
    name: Name
  ): (
    resource: ResourceOf<RulesNamed<U, Name>, ActionsOf<RulesNamed<U, Name>>>
  ) => Effect.Effect<ReadonlyArray<ActionsOf<RulesNamed<U, Name>>>, PermissionError.PermissionUnavailable, I>
  /**
   * Lists the actions the principal may perform on each item, as `allowedOn`
   * would, in the order of the items. Items are checked one at a time; pass
   * `{ concurrency }` to check them concurrently.
   *
   * **When to use**
   *
   * Use when a page lists several resources. Items that need the same relation
   * answer share one lookup, unlike calling `allowedOn` in a loop.
   */
  allowedOnEach<Name extends ResourceNamesOf<U>>(
    name: Name,
    items: Iterable<ResourceOf<RulesNamed<U, Name>, ActionsOf<RulesNamed<U, Name>>>>,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): Effect.Effect<
    ReadonlyArray<ReadonlyArray<ActionsOf<RulesNamed<U, Name>>>>,
    PermissionError.PermissionUnavailable,
    I
  >
  /**
   * Data-last form of `allowedOnEach`, for piping after loading a list.
   */
  allowedOnEach<Name extends ResourceNamesOf<U>>(
    name: Name,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): (
    items: Iterable<ResourceOf<RulesNamed<U, Name>, ActionsOf<RulesNamed<U, Name>>>>
  ) => Effect.Effect<
    ReadonlyArray<ReadonlyArray<ActionsOf<RulesNamed<U, Name>>>>,
    PermissionError.PermissionUnavailable,
    I
  >
  /**
   * Fails unless the principal may perform a capability action:
   * `Unauthenticated` for guests, `PermissionDenied` otherwise.
   */
  require<Ac extends CapabilityActionsOf<U>>(
    action: Ac
  ): Effect.Effect<void, PermissionError.PermissionError, I>
  /**
   * Fails unless the principal may perform the action on the resource:
   * `Unauthenticated` for guests, `PermissionDenied` otherwise. Actions that
   * declare `views` return the projected view rather than the raw resource.
   */
  require<Ac extends ResourceActionsOf<U>, Resource extends ResourceOf<U, Ac>>(
    action: Ac,
    resource: Resource
  ): Effect.Effect<
    AuthorizedOutput<U, Ac, Resource>,
    PermissionError.PermissionError,
    I
  >
  /**
   * Data-last form of `require` for resource actions, for piping after loading
   * a record (e.g. `store.get(id).pipe(Effect.flatMap(policy.require("docs:read")))`).
   */
  require<Ac extends ResourceActionsOf<U>>(
    action: Ac
  ): <Resource extends ResourceOf<U, Ac>>(
    resource: Resource
  ) => Effect.Effect<
    AuthorizedOutput<U, Ac, Resource>,
    PermissionError.PermissionError,
    I
  >
  /**
   * Fails unless the principal may perform the action on every item, with the
   * error of the first denied item. Returns the items as `require` would,
   * projected for actions that declare `views`. Checks run one at a time;
   * pass `{ concurrency }` to run them concurrently.
   *
   * **Gotchas**
   *
   * An empty list has nothing to deny, so it succeeds for anyone, guests
   * included.
   */
  requireAll<Ac extends ResourceActionsOf<U>, Resource extends ResourceOf<U, Ac>>(
    action: Ac,
    items: Iterable<Resource>,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): Effect.Effect<
    RequireAllOutput<U, Ac, Resource>,
    PermissionError.PermissionError,
    I
  >
  /**
   * Data-last form of `requireAll`, for piping after loading a list (e.g.
   * `store.list().pipe(Effect.flatMap(policy.requireAll("docs:read")))`).
   */
  requireAll<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): <Resource extends ResourceOf<U, Ac>>(
    items: Iterable<Resource>
  ) => Effect.Effect<
    RequireAllOutput<U, Ac, Resource>,
    PermissionError.PermissionError,
    I
  >
  /**
   * Repeats a check for as long as it passes, building a new principal each
   * time, and fails with the first error. It never succeeds, so
   * `Stream.interruptWhen(policy.watch(...))` ends a stream once access is
   * revoked.
   *
   * **Details**
   *
   * The first check runs immediately. Each wait is 80 to 100% of `interval`,
   * so sessions opened together don't all check together.
   *
   * **Gotchas**
   *
   * - `principal` must load the caller again. A principal that is already built
   *   keeps the lazy attributes it loaded, so it never sees a revoked
   *   permission. Apply any `Policy.limit` inside it too.
   * - A failure to load the principal also ends the watch. Retry inside
   *   `principal` to ride out short outages.
   */
  watch<X, E, R, E2, R2>(
    check: Effect.Effect<X, E, R>,
    options: {
      readonly principal: Effect.Effect<Principal.Principal<A, Id>, E2, R2>
      readonly interval: Duration.Input
    }
  ): Effect.Effect<never, E | E2, Exclude<R, I> | R2>
  /**
   * Guards an `Effect` with a capability permission check, running the effect
   * only when allowed.
   */
  guard<Ac extends CapabilityActionsOf<U>>(
    action: Ac
  ): <X, E, R>(
    effect: Effect.Effect<X, E, R>
  ) => Effect.Effect<X, E | PermissionError.PermissionError, R | I>
  /**
   * Guards an `Effect` with a resource permission check, running the effect
   * only when allowed. Not available for view-bearing actions (use `require`
   * so the projected view is consumed instead of the raw resource).
   */
  guard<Ac extends PlainResourceActionsOf<U>>(
    action: Ac,
    resource: ResourceOf<U, Ac>
  ): <X, E, R>(
    effect: Effect.Effect<X, E, R>
  ) => Effect.Effect<X, E | PermissionError.PermissionError, R | I>
  /**
   * Filters an iterable of resources, keeping only those the principal may
   * perform the action on. Actions that declare `views` project each allowed
   * resource into its matched view (an unprojectable item dies with a
   * sanitized defect rather than leaking a raw item). Defaults to sequential
   * evaluation (`concurrency: 1`); pass `{ concurrency }` to run checks
   * concurrently.
   */
  filter<Ac extends ResourceActionsOf<U>, Resource extends ResourceOf<U, Ac>>(
    action: Ac,
    items: Iterable<Resource>,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): Effect.Effect<
    FilterOutput<U, Ac, Resource>,
    PermissionError.PermissionUnavailable,
    I
  >
  /**
   * Data-last form of `filter` for resource actions, for piping after loading a
   * list (e.g. `store.list().pipe(Effect.flatMap(policy.filter("docs:read")))`).
   */
  filter<Ac extends ResourceActionsOf<U>>(
    action: Ac,
    options?: { readonly concurrency?: Types.Concurrency | undefined }
  ): <Resource extends ResourceOf<U, Ac>>(
    items: Iterable<Resource>
  ) => Effect.Effect<
    FilterOutput<U, Ac, Resource>,
    PermissionError.PermissionUnavailable,
    I
  >
  /**
   * Returns the condition a resource must satisfy for the principal to perform
   * the action, with the principal's values filled in. A denied plan returns
   * `Condition.never`. For actions that declare `views`, the condition
   * includes `Condition.any` of the view predicates, and rows fetched with the
   * plan are still raw resources that must be passed through `filter` or
   * `require` to project.
   */
  plan<Ac extends ActionsOf<U>>(
    action: HasResource<U, Ac>
  ): Effect.Effect<Condition.Condition<ServicesOf<U>>, PermissionError.PermissionUnavailable, I>
  /**
   * Returns the full `Authorizer.Decision` for planning `action` (`Allow` with
   * the simplified residual condition, or `Deny` with its reason). Used by
   * `PermissionMiddleware` at HTTP and RPC boundaries to distinguish
   * `Unauthenticated` from `PermissionDenied`, and available directly when
   * callers need the denial reason for a preflight check.
   */
  planDecision<Ac extends ActionsOf<U>>(
    action: Ac
  ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, I>
}

/**
 * A policy `Context.Service` class created by {@link Service}.
 *
 * @see {@link Service}
 * @see {@link Shape}
 * @see {@link Policy}
 * @stability experimental
 * @category models
 * @since 0.5.0
 */
export type ServiceClass<
  Self,
  Key extends string,
  I,
  A,
  Id extends string,
  U extends Any,
  Aliases extends string = never
> =
  & Context.ServiceClass<Self, Key, Shape<I, A, Id, U>>
  & Policy<I, A, Id, U, Aliases>
  & {
    /**
     * Schema for the names of the declared actions, for sending them over the
     * wire. Aliases are not included.
     */
    readonly ActionName: Schema.Literals<ReadonlyArray<ActionsOf<U>>>
    /**
     * Schema for the names `limit` accepts: every action and alias. Use it to
     * decode the limits stored with an API key or token.
     */
    readonly LimitName: Schema.Literals<ReadonlyArray<ActionsOf<U> | Aliases>>
    /**
     * A memoized in-process policy layer for these rules.
     */
    readonly layer: Layer.Layer<Self, never, ServicesOf<U>>
    /**
     * Wraps a custom or decorated `Authorizer` layer into a layer providing
     * this policy service.
     */
    readonly fromAuthorizer: <E, R>(
      authorizer: Layer.Layer<Authorizer.Authorizer, E, R>
    ) => Layer.Layer<Self, E, R>
  }

const validateAliases = (
  actionsMap: ReadonlyMap<string, Action>,
  aliases: ReadonlyMap<string, ReadonlyArray<string>>
): void => {
  for (const [alias, members] of aliases) {
    if (actionsMap.has(alias)) {
      throw new Error(`Permission.Service: alias "${alias}" collides with declared action "${alias}"`)
    }
    for (const member of members) {
      if (!actionsMap.has(member) && !aliases.has(member)) {
        throw new Error(`Permission.Service: alias "${alias}" refers to unknown action or alias "${member}"`)
      }
    }
  }
  const visited = new Set<string>()
  const visiting = new Set<string>()
  const checkCycle = (name: string): void => {
    if (visited.has(name)) return
    if (visiting.has(name)) {
      throw new Error(`Permission.Service: alias "${name}" contains a cycle`)
    }
    visiting.add(name)
    for (const member of aliases.get(name) ?? []) {
      if (aliases.has(member)) checkCycle(member)
    }
    visiting.delete(name)
    visited.add(name)
  }
  for (const alias of aliases.keys()) checkCycle(alias)
}

// Relations with the same name share a service key, so one's facts would
// answer for the other
const validateRelations = (actionsMap: ReadonlyMap<string, Action>): void => {
  const relations = new Map<string, Relation.Relation<any, any, any>>()
  const visit = (condition: Condition.Condition<any>): void => {
    switch (condition._tag) {
      case "Related": {
        const { relation } = condition
        const existing = relations.get(relation.identifier)
        if (existing !== undefined && existing !== relation) {
          throw new Error(`Permission.Service: two relations are named "${relation.identifier}"`)
        }
        relations.set(relation.identifier, relation)
        return
      }
      case "And":
      case "Or":
        return Arr.forEach(condition.conditions, visit)
      case "Not":
        return visit(condition.condition)
    }
  }
  for (const action of actionsMap.values()) {
    visit(action.check)
    if (action.forbid !== undefined) visit(action.forbid)
    for (const view of action.views ?? []) visit(view.when)
  }
}

/**
 * Declares the application's typed policy as a `Context.Service` class.
 *
 * **When to use**
 *
 * Use to declare the application's typed policy service once per principal so
 * domain services and handlers can yield it during construction
 * (`const policy = yield* Policy`).
 *
 * **Details**
 *
 * Every rule set must match `options.principal`. Yielding the service returns a
 * bound {@link Shape} whose underlying `Authorizer` is captured during layer
 * construction, so authorization calls require only `options.principal` in `R`.
 *
 * `aliases` names lists of actions for principal limits: if a limit includes an
 * alias, it includes every action the alias stands for. Aliases may stand for
 * other aliases, may not collide with declared action names, and may not form
 * cycles.
 *
 * Declaring the same action in two rule sets, using two relations with the same
 * name, or passing invalid aliases is a defect.
 *
 * @see {@link Shape}
 * @see {@link ServiceClass}
 * @stability experimental
 * @category constructors
 * @since 0.5.0
 */
export const Service =
  <Self>() =>
  <
    const Key extends string,
    I,
    A,
    Id extends string,
    const Rs extends ReadonlyArray<RulesFor<A, Id>>,
    const Aliases extends Readonly<Record<string, ReadonlyArray<string>>> = {}
  >(
    id: Key,
    options: {
      readonly principal: Context.Key<I, Principal.Principal<A, Id>>
      readonly rules: Rs
      readonly aliases?: (Aliases & ValidAliases<ActionsOf<Rs[number]>, Aliases>) | undefined
    }
  ): ServiceClass<Self, Key, I, A, Id, Rs[number], keyof Aliases & string> => {
    const principal = options.principal
    const actionsMap = new Map<string, Action>()
    const resourceActions = new Map<string, ReadonlyArray<string>>()
    for (const ruleSet of options.rules) {
      if (ruleSet.resource !== undefined) {
        resourceActions.set(ruleSet.name, [...(resourceActions.get(ruleSet.name) ?? []), ...ruleSet.actions.keys()])
      }
      for (const [name, action] of ruleSet.actions) {
        if (actionsMap.has(name)) throw new Error(`Permission.Service: "${name}" is declared twice`)
        actionsMap.set(name, action)
      }
    }
    const aliases = new Map(Record.toEntries(options.aliases ?? {}))
    validateAliases(actionsMap, aliases)
    validateRelations(actionsMap)
    const ActionName = Schema.Literals(Arr.fromIterable(actionsMap.keys()) as ReadonlyArray<any>)
    const LimitName = Schema.Literals([...actionsMap.keys(), ...aliases.keys()] as ReadonlyArray<any>)

    const validateDecision = (
      action: string,
      decision: Authorizer.Decision
    ): Effect.Effect<
      { readonly decision: Authorizer.Decision; readonly view: ActionView | undefined },
      PermissionError.PermissionUnavailable
    > => {
      if (decision._tag === "Deny") {
        return Effect.succeed({ decision, view: undefined })
      }
      if (decision.action !== action) {
        return Effect.logError("Authorizer allowed a different action than requested", {
          expectedAction: action,
          actualAction: decision.action
        }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
      }
      const entry = actionsMap.get(action)
      if (entry?.views === undefined) {
        if (decision.view !== undefined) {
          return Effect.logError("Authorizer selected a view for an action that does not declare views", {
            action,
            view: decision.view
          }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
        }
        return Effect.succeed({ decision, view: undefined })
      }
      if (decision.view === undefined) {
        return Effect.logError("Authorizer allowed a view-bearing action without selecting a view", {
          action
        }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
      }
      const matched = Arr.findFirst(entry.views, (v) => v.name === decision.view)
      if (matched._tag === "None") {
        return Effect.logError("Authorizer selected an unknown view for action", {
          action,
          view: decision.view
        }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
      }
      return Effect.succeed({ decision, view: matched.value })
    }

    const validatePlanDecision = (
      action: string,
      decision: Authorizer.Decision
    ): Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable> => {
      if (decision._tag === "Deny") {
        return Effect.succeed(decision)
      }
      if (decision.action !== action) {
        return Effect.logError("Authorizer allowed a different action than planned", {
          expectedAction: action,
          actualAction: decision.action
        }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
      }
      if (decision.view !== undefined) {
        return Effect.logError("Authorizer selected a view on a plan decision", {
          action,
          view: decision.view
        }).pipe(Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make())))
      }
      return Effect.succeed(decision)
    }

    const authenticated = Effect.gen(function*() {
      const current = yield* principal
      if (!Principal.isAuthenticated(current)) {
        return yield* PermissionError.Unauthenticated.make({})
      }
      return current
    })

    const makeResourceDual =
      <R>(fn: (action: string, resource: unknown) => R) => (action: string, ...args: Array<unknown>): any => {
        if (args.length === 0) {
          const entry = actionsMap.get(action)
          if (entry !== undefined && entry.resource !== undefined) {
            return (resource: unknown) => fn(action, resource)
          }
          return fn(action, undefined)
        }
        return fn(action, args[0])
      }

    const isIterable = (u: unknown): u is Iterable<unknown> =>
      typeof u === "object" && u !== null && typeof (u as Record<PropertyKey, unknown>)[Symbol.iterator] === "function"

    const bindAuthorizer = (
      authorizer: Authorizer.Authorizer["Service"]
    ): Shape<I, A, Id, Rs[number]> => {
      // `reported` covers only the authorizer call, and is always set, so a
      // custom condition that calls a policy itself reports as usual.
      const checkWithView = Effect.fnUntraced(function*(action: string, resource: unknown, reported: boolean) {
        const current = yield* principal
        const decision = yield* authorizer.check({ principal: current, action, resource }).pipe(
          Effect.provideService(Authorizer.IsReported, reported)
        )
        return yield* validateDecision(action, decision)
      })

      const decideImpl = (action: string, resource: unknown) =>
        checkWithView(action, resource, true).pipe(Effect.map(({ decision }) => decision))

      const explainImpl = Effect.fnUntraced(function*(action: string, resource: unknown) {
        const current = yield* principal
        const request: Authorizer.Request = { principal: current, action, resource }
        const explanation = authorizer.explain !== undefined
          ? yield* authorizer.explain(request)
          : ({ decision: yield* authorizer.check(request), source: "authorizer" } satisfies Authorizer.Explanation)
        yield* validateDecision(action, explanation.decision)
        return explanation
      })

      const planWith = Effect.fnUntraced(function*(action: string, reported: boolean) {
        const current = yield* principal
        const decision = yield* authorizer.plan({ principal: current, action }).pipe(
          Effect.provideService(Authorizer.IsReported, reported)
        )
        return yield* validatePlanDecision(action, decision)
      })

      const planDecisionImpl = (action: string) => planWith(action, true)

      const preflightImpl = (action: string) => planWith(action, false).pipe(Effect.map(Authorizer.isAllow))

      const canImpl = (action: string, resource?: unknown) =>
        checkWithView(action, resource, false).pipe(Effect.map(({ decision }) => Authorizer.isAllow(decision)))

      const allowedOnImpl = (name: string, resource: unknown) =>
        Effect.filter(resourceActions.get(name) ?? [], (action) => canImpl(action, resource), { concurrency: 1 })

      const requireImpl = (action: string, resource?: unknown) =>
        checkWithView(action, resource, true).pipe(
          Effect.flatMap(({ decision, view }) => {
            if (decision._tag === "Deny") {
              return Effect.fail(Authorizer.toError(decision))
            }
            return Effect.succeed(view !== undefined ? view.project(resource) : resource)
          })
        )

      type ListOptions = { readonly concurrency?: Types.Concurrency | undefined }

      const filterImpl = (
        action: string,
        items: Iterable<unknown>,
        filterOptions?: ListOptions
      ) => {
        const entry = actionsMap.get(action)
        const concurrency = filterOptions?.concurrency ?? 1
        if (entry?.views === undefined) {
          return Effect.filter(items, (item) => canImpl(action, item), { concurrency }) as any
        }
        return Effect.forEach(
          items,
          (item) =>
            checkWithView(action, item, false).pipe(
              Effect.map(({ decision, view }) =>
                decision._tag === "Allow" && view !== undefined
                  ? { _tag: "Some" as const, value: view.project(item) }
                  : { _tag: "None" as const }
              )
            ),
          { concurrency }
        ).pipe(
          Effect.map((results) => {
            const kept: Array<any> = []
            for (const result of results) {
              if (result._tag === "Some") kept.push(result.value)
            }
            return kept
          })
        ) as any
      }

      const requireAllImpl = (action: string, items: Iterable<unknown>, options?: ListOptions) =>
        Effect.forEach(items, (item) => requireImpl(action, item), { concurrency: options?.concurrency ?? 1 })

      const allowedOnEachImpl = (name: string, items: Iterable<unknown>, options?: ListOptions) =>
        Effect.forEach(items, (item) => allowedOnImpl(name, item), { concurrency: options?.concurrency ?? 1 })

      // Accepts `(action, items, options?)` and `(action, options?) => (items)`
      const makeListDual =
        <R>(fn: (action: string, items: Iterable<unknown>, options?: ListOptions) => R) =>
        (action: string, ...args: Array<unknown>): any =>
          isIterable(args[0])
            ? fn(action, args[0], args[1] as ListOptions | undefined)
            : (items: Iterable<unknown>) => fn(action, items, args[0] as ListOptions | undefined)

      const watch = <X, E, R, E2, R2>(
        check: Effect.Effect<X, E, R>,
        options: {
          readonly principal: Effect.Effect<Principal.Principal<A, Id>, E2, R2>
          readonly interval: Duration.Input
        }
      ): Effect.Effect<never, E | E2, Exclude<R, I> | R2> => {
        const interval = Duration.toMillis(options.interval)
        const wait = Random.nextBetween(0.8, 1).pipe(Effect.flatMap((jitter) => Effect.sleep(interval * jitter)))
        return check.pipe(
          Effect.provideServiceEffect(principal, options.principal),
          Effect.andThen(wait),
          Effect.forever
        )
      }

      // Relation answers last for one call, so a later call sees a changed fact.
      const allowedOnce = RelationMemory.remember(allowedOnImpl)
      const requireOnce = RelationMemory.remember(requireImpl)
      const planOnce = RelationMemory.remember(planDecisionImpl)

      const shape: Shape<I, A, Id, Rs[number]> = {
        authenticated: authenticated as any,
        decide: makeResourceDual(RelationMemory.remember(decideImpl)) as any,
        explain: makeResourceDual(RelationMemory.remember(explainImpl)) as any,
        can: makeResourceDual(RelationMemory.remember(canImpl)) as any,
        preflight: RelationMemory.remember(preflightImpl),
        requirePreflight: (action) =>
          planOnce(action).pipe(
            Effect.flatMap((decision) =>
              Authorizer.isDeny(decision) ? Effect.fail(Authorizer.toError(decision)) : Effect.void
            )
          ),
        allowed: RelationMemory.remember(() => Effect.filter(ActionName.literals, preflightImpl, { concurrency: 1 }))(),
        allowedOn: ((name: string, ...args: Array<unknown>) =>
          args.length === 0
            ? (resource: unknown) => allowedOnce(name, resource)
            : allowedOnce(name, args[0])) as any,
        allowedOnEach: makeListDual(RelationMemory.remember(allowedOnEachImpl)) as any,
        require: makeResourceDual(requireOnce) as any,
        guard: ((action: string, resource?: unknown) => <X, E, R>(effect: Effect.Effect<X, E, R>) => {
          const entry = actionsMap.get(action)
          if (entry?.views !== undefined) {
            return Effect.die(
              new Error(
                `Permission.guard: action "${action}" declares views and cannot be used with guard; use policy.require so the projected view is consumed`
              )
            )
          }
          return requireOnce(action, resource).pipe(Effect.andThen(effect))
        }) as any,
        filter: makeListDual(RelationMemory.remember(filterImpl)) as any,
        requireAll: makeListDual(RelationMemory.remember(requireAllImpl)) as any,
        watch,
        plan: RelationMemory.remember(Effect.fnUntraced(function*(action: string) {
          const decision = yield* planWith(action, false)
          return decision._tag === "Allow" ? decision.condition : Condition.never
        })) as any,
        planDecision: planOnce as any
      }

      return shape
    }

    /** @effect-expect-leaking I */
    // @effect-diagnostics-next-line classSelfMismatch:off
    class PolicyService extends Context.Service<Self, Shape<I, A, Id, Rs[number]>>()(id) {}

    const fromAuthorizer = <E, R>(
      authorizerLayer: Layer.Layer<Authorizer.Authorizer, E, R>
    ): Layer.Layer<Self, E, R> =>
      Layer.effect(
        PolicyService,
        Authorizer.Authorizer.pipe(Effect.map(bindAuthorizer))
      ).pipe(Layer.provide(authorizerLayer)) as any

    const Required = Context.Reference<any>(`${id}/Required`, { defaultValue: () => undefined })
    const limit = dual(
      2,
      (target: Principal.Authenticated<A, Id>, allowed: Iterable<string>): Principal.Authenticated<A, Id> => ({
        ...target,
        limits: [...target.limits, Array.from(allowed)]
      })
    )

    let cachedLayer: Layer.Layer<Self, never, ServicesOf<Rs[number]>> | undefined
    const service = Object.assign(PolicyService, {
      [PolicyTypeId]: PolicyVariance,
      principal,
      Required,
      Public: PublicSymbol,
      actions: actionsMap,
      ActionName,
      LimitName,
      aliases,
      limit,
      fromAuthorizer
    })
    return Object.defineProperty(service, "layer", {
      get() {
        return (cachedLayer ??= fromAuthorizer(Authorizer.layer(service as any)))
      },
      enumerable: true
    }) as any
  }
