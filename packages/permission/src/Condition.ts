/**
 * Conditions are the inspectable expressions permission rules are written in.
 *
 * A condition is data, not a function: `Condition.eq(unit.hospitalId,
 * principal.attributes.homeHospitalId)` records which fields are compared
 * instead of comparing them. That is what lets the same condition be checked
 * against one record in memory, simplified once the principal is known, and
 * compiled into a backend filter such as a SQL `WHERE` clause.
 *
 * Fields are referenced through {@link Refs}, typed views of the principal and
 * the resource whose properties are references rather than values. A
 * reference to a `Principal.Lazy` attribute is a reference to its value, and
 * evaluating or simplifying a condition loads the attribute only if it gets
 * that far.
 *
 * **Details**
 *
 * Conditions use SQL's three-valued logic so that in-memory checks and compiled
 * filters agree: comparing a missing (`null` or `undefined`) value is unknown,
 * `not` of unknown is unknown, and a condition that ends up unknown does not
 * pass.
 *
 * **Gotchas**
 *
 * - {@link custom} conditions run arbitrary effects. They work for checks on a
 *   single record, but cannot be compiled to SQL.
 * - References are proxies: any property name except `then` and `toJSON` reads
 *   as a nested field.
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import type * as Brand from "effect/Brand"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import { dual, pipe } from "effect/Function"
import * as Inspectable from "effect/Inspectable"
import { type Pipeable, pipeArguments } from "effect/Pipeable"
import * as Predicate from "effect/Predicate"
import * as Schema from "effect/Schema"
import * as Str from "effect/String"
import type * as Types from "effect/Types"
import type * as Authorizer from "./Authorizer.ts"
import * as InternalRef from "./internal/ref.ts"
import { RelationsKey } from "./internal/relations.ts"
import * as PermissionError from "./PermissionError.ts"
import * as Principal from "./Principal.ts"

const TypeId = "~@jpowersdev/effect-permission/Condition" as const
const RefTypeId = InternalRef.RefTypeId
const RelationTypeId = "~@jpowersdev/effect-permission/Condition/Relation" as const
const makeRef = InternalRef.makeRef

// -----------------------------------------------------------------------------
// References
// -----------------------------------------------------------------------------

/**
 * Where a reference points: the principal making the request, or the resource
 * being accessed.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Source = InternalRef.Source

/**
 * A reference to a field of the principal or the resource, used as an operand
 * in a condition instead of a value.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Ref<out A> {
  readonly [RefTypeId]: {
    readonly _A: Types.Covariant<A>
    readonly source: Source
    readonly path: ReadonlyArray<string>
  }
}

type Leaf =
  | string
  | number
  | boolean
  | bigint
  | symbol
  | null
  | undefined
  | Date
  | ReadonlyArray<any>
  | ReadonlySet<any>
  | ReadonlyMap<any, any>
  | ((...args: ReadonlyArray<any>) => any)

/**
 * A typed view of a value whose fields are {@link Ref}s instead of values.
 *
 * **Details**
 *
 * Objects expose one reference per field, recursively. Primitives, arrays,
 * sets, maps, dates, and functions are leaves. A `Principal.Lazy` field is
 * referenced as the value it loads.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Refs<A> = [NonNullable<A>] extends [Leaf] ? Ref<A>
  : [NonNullable<A>] extends [object] ? ObjectRefs<A>
  : Ref<A>

/**
 * The {@link Refs} of an object: a {@link Ref} to the object, with one
 * reference per field.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
// One mapped type rather than an intersection, so errors show the object's
// fields instead of expanding every nested reference
export type ObjectRefs<A> = {
  readonly [K in (keyof NonNullable<A> & string) | typeof RefTypeId]: K extends typeof RefTypeId ?
    Ref<A>[typeof RefTypeId]
    : Refs<Principal.Loaded<NonNullable<A>[K & keyof NonNullable<A>]> | Extract<A, null | undefined>>
}

/**
 * A condition operand: either a literal value or a {@link Ref} to a field.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Operand<A> = A | Ref<A>

type Present<A> = Exclude<A, null | undefined>

type Unbrand<A> = A extends Brand.Brand<any> ? Brand.Brand.Unbranded<A> : A

type ComparableType<A, B> = [Present<B>] extends [never] ? A
  : [Present<B>] extends [Present<A>] ? B
  : Present<B> extends Brand.Brand<any> ? A
  : Present<A> extends Brand.Brand<any> ? Unbrand<Present<A>> | Extract<B, null | undefined>
  : A

/**
 * Returns `true` when a value is a {@link Ref}.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isRef = (u: unknown): u is Ref<unknown> => Predicate.hasProperty(u, RefTypeId)

/**
 * Extracts the source (`"principal"` or `"resource"`) and field path from a
 * {@link Ref}, for query compilers that translate conditions into backend
 * filters.
 *
 * @stability experimental
 * @category inspection
 * @since 0.1.0
 */
export const refPath = (ref: Ref<unknown>): { readonly source: Source; readonly path: ReadonlyArray<string> } =>
  ref[RefTypeId]

/**
 * Creates root references for writing conditions outside `Permission.resource`
 * or `Permission.capabilities`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const refs = <Principal, Resource>(): {
  readonly principal: Refs<Principal>
  readonly resource: Refs<Resource>
} => ({ principal: makeRef("principal", []), resource: makeRef("resource", []) })

// -----------------------------------------------------------------------------
// Relations
// -----------------------------------------------------------------------------

/**
 * A named relationship between a subject and an object, such as "profile is a
 * member of unit".
 *
 * **Details**
 *
 * A relation says nothing about where its facts are stored. The relation store
 * provided to the authorizer answers lookups, for example from a SQL table.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Relation<in out Subject, in out Object> {
  readonly [RelationTypeId]: {
    readonly _Subject: Types.Invariant<Subject>
    readonly _Object: Types.Invariant<Object>
  }
  readonly name: string
  /**
   * Creates one fact of this relation, for in-memory relation stores and
   * tests.
   */
  of(subject: Subject, object: Object): RelationTuple
  /**
   * Answers this relation with a lookup, for `Authorizer.layerRelations`.
   *
   * **Details**
   *
   * A failure is logged and becomes `PermissionUnavailable`, never an allow or
   * a deny.
   */
  resolve<E, R>(
    has: (subject: Subject, object: Object) => Effect.Effect<boolean, E, R>
  ): RelationResolver<R>
}

/**
 * One fact of a {@link Relation}: this subject is related to this object.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface RelationTuple {
  readonly relation: Relation<any, any>
  readonly subject: unknown
  readonly object: unknown
}

/**
 * How to answer lookups of one {@link Relation}, created by its `resolve`
 * method.
 *
 * @stability experimental
 * @category models
 * @since 0.11.0
 */
export interface RelationResolver<out R = never> {
  readonly relation: Relation<any, any>
  readonly has: (
    subject: unknown,
    object: unknown
  ) => Effect.Effect<boolean, PermissionError.PermissionUnavailable, R>
}

// `Authorizer.Relations`, looked up by key: importing the class would be a
// runtime import cycle.
// @effect-diagnostics-next-line serviceNotAsClass:off
const Relations = Context.Service<Authorizer.Relations, Authorizer.RelationStore>(RelationsKey)

/**
 * Declares a relation between subjects and objects.
 *
 * **Example** (Declaring a membership relation)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const UnitMembership = Condition.relation<string, string>("unit:member")
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const relation = <Subject, Object>(name: string): Relation<Subject, Object> => {
  const self: Relation<Subject, Object> = {
    [RelationTypeId]: { _Subject: (_) => _, _Object: (_) => _ },
    name,
    of: (subject, object) => ({ relation: self, subject, object }),
    resolve: (has) => ({
      relation: self,
      has: (subject, object) =>
        // Subjects and objects of this relation, as `related` only accepts those
        has(subject as Subject, object as Object).pipe(
          Effect.catch((error) =>
            Effect.logWarning(`Relation "${name}" lookup failed`, error).pipe(
              Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
            )
          )
        )
    })
  }
  return self
}

// -----------------------------------------------------------------------------
// Models
// -----------------------------------------------------------------------------

interface Proto<R> extends Pipeable {
  readonly [TypeId]: {
    readonly _R: Types.Covariant<R>
  }
}

/**
 * A condition that is always true, always false, or unknown (`null`).
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Literal extends Proto<never> {
  readonly _tag: "Literal"
  readonly value: boolean | null
}

/**
 * A condition that holds when a boolean field is `true`.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Truthy extends Proto<never> {
  readonly _tag: "Truthy"
  readonly value: Operand<unknown>
}

/**
 * Comparison operators supported by {@link Compare}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Operator = "eq" | "neq" | "lt" | "lte" | "gt" | "gte"

/**
 * A condition that compares two operands.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Compare extends Proto<never> {
  readonly _tag: "Compare"
  readonly operator: Operator
  readonly left: Operand<unknown>
  readonly right: Operand<unknown>
}

/**
 * A condition that holds when a value is one of a list of values.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface OneOf extends Proto<never> {
  readonly _tag: "OneOf"
  readonly value: Operand<unknown>
  readonly list: ReadonlyArray<Operand<unknown>> | Ref<unknown>
}

/**
 * A condition that holds when a value is `null` or `undefined`.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface IsNull extends Proto<never> {
  readonly _tag: "IsNull"
  readonly value: Operand<unknown>
}

/**
 * A condition that holds when every condition holds.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface And<R> extends Proto<R> {
  readonly _tag: "And"
  readonly conditions: ReadonlyArray<Condition<R>>
}

/**
 * A condition that holds when at least one condition holds.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Or<R> extends Proto<R> {
  readonly _tag: "Or"
  readonly conditions: ReadonlyArray<Condition<R>>
}

/**
 * A condition that holds when another condition is false.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Not<R> extends Proto<R> {
  readonly _tag: "Not"
  readonly condition: Condition<R>
}

/**
 * A condition that holds when a {@link Relation} fact exists between a subject
 * and an object.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Related extends Proto<never> {
  readonly _tag: "Related"
  readonly relation: Relation<any, any>
  readonly subject: Operand<unknown>
  readonly object: Operand<unknown>
}

/**
 * A condition that runs an effect against the real principal and resource.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Custom<R> extends Proto<R> {
  readonly _tag: "Custom"
  readonly name: string
  readonly evaluate: (input: {
    readonly principal: any
    readonly resource: any
  }) => Effect.Effect<boolean, unknown, R>
}

/**
 * An inspectable condition over the principal and the resource. `R` is the
 * services required by any {@link related} or {@link custom} conditions it
 * contains.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Condition<R = never> =
  | Literal
  | Truthy
  | Compare
  | OneOf
  | IsNull
  | And<R>
  | Or<R>
  | Not<R>
  | Related
  | Custom<R>

/**
 * A value accepted wherever a condition is expected: a condition, or a
 * reference to a boolean field.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type Input<R = never> = Condition<R> | Ref<boolean> | Ref<boolean | null | undefined>

/**
 * Extracts the services required by a condition.
 *
 * @stability experimental
 * @category utility types
 * @since 0.1.0
 */
export type Services<C> = C extends { readonly [TypeId]: { readonly _R: Types.Covariant<infer R> } } ? R : never

/**
 * Returns `true` when a value is a {@link Condition}.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isCondition = (u: unknown): u is Condition<unknown> => Predicate.hasProperty(u, TypeId)

const variance = { _R: (_: never) => _ }

const ConditionProto = {
  [TypeId]: variance,
  pipe() {
    return pipeArguments(this, arguments)
  }
}

const make = <C extends Condition<any>>(node: Omit<C, typeof TypeId | "pipe">): C =>
  Object.assign(Object.create(ConditionProto), node) as C

const normalize = <R>(input: Input<R>): Condition<R> =>
  isRef(input) ? make<Truthy>({ _tag: "Truthy", value: input }) : input

// -----------------------------------------------------------------------------
// Constructors
// -----------------------------------------------------------------------------

/**
 * A condition that always holds.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const always: Condition = make<Literal>({ _tag: "Literal", value: true })

/**
 * A condition that never holds.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const never: Condition = make<Literal>({ _tag: "Literal", value: false })

const unknown: Condition = make<Literal>({ _tag: "Literal", value: null })

const literal = (value: boolean | null): Condition => value === true ? always : value === false ? never : unknown

const compare = (operator: Operator) => (left: Operand<unknown>, right: Operand<unknown>): Condition =>
  make<Compare>({ _tag: "Compare", operator, left, right })

/**
 * Creates a condition that holds when two operands are equal.
 *
 * **Example** (Matching the owner)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<{ readonly id: string }, { readonly ownerId: string }>()
 * const isOwner = Condition.eq(resource.ownerId, principal.id)
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const eq: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("eq")

/**
 * Creates a condition that holds when two operands are not equal.
 *
 * **Gotchas**
 *
 * Like SQL `<>`, comparing a missing value is unknown, not true.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const notEq: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("neq")

/**
 * Creates a condition that holds when the left operand is less than the right.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const lt: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("lt")

/**
 * Creates a condition that holds when the left operand is less than or equal
 * to the right.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const lte: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("lte")

/**
 * Creates a condition that holds when the left operand is greater than the
 * right.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const gt: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("gt")

/**
 * Creates a condition that holds when the left operand is greater than or
 * equal to the right.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const gte: <A, B = NoInfer<A>>(
  left: Operand<A>,
  right: Operand<B> & Operand<NoInfer<ComparableType<A, B>>>
) => Condition = compare("gte")

/**
 * Creates a condition that holds when a value is one of a list of values. The
 * list can be literal operands or a reference to an array or set field.
 *
 * **Details**
 *
 * Follows SQL `IN` three-valued logic: if the value is not found and the list
 * contains a `null` or `undefined` entry, the result is unknown rather than
 * false.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const oneOf = <A, B = NoInfer<A>>(
  value: Operand<A>,
  list:
    | ReadonlyArray<Operand<B> & Operand<NoInfer<ComparableType<A, B>>>>
    | Ref<
      | ReadonlyArray<B & NoInfer<ComparableType<A, B>>>
      | ReadonlySet<B & NoInfer<ComparableType<A, B>>>
      | null
      | undefined
    >
): Condition => make<OneOf>({ _tag: "OneOf", value, list: list as OneOf["list"] })

/**
 * Creates a condition that holds when a collection contains a value. Equivalent
 * to {@link oneOf} with the collection first and value second, producing the
 * same {@link OneOf} AST node.
 *
 * **When to use**
 *
 * Use when checking membership against a collection reference such as
 * `principal.attributes.roles` (for example
 * `Condition.contains(principal.attributes.roles, "admin")`). Use {@link oneOf}
 * when testing a scalar value against a list of allowed literals.
 *
 * **Details**
 *
 * Follows SQL `IN` three-valued logic: if the value is not found and the
 * collection contains a `null` or `undefined` entry, the result is unknown
 * rather than false.
 *
 * @see {@link oneOf}
 * @stability experimental
 * @category constructors
 * @since 0.3.0
 */
export const contains = <A, B = NoInfer<A>>(
  list:
    | Ref<ReadonlyArray<A> | ReadonlySet<A> | null | undefined>
    | ReadonlyArray<Operand<A>>,
  value: Operand<B> & Operand<[NoInfer<A>] extends [never] ? B : NoInfer<ComparableType<A, B>>>
): Condition => make<OneOf>({ _tag: "OneOf", value, list: list as OneOf["list"] })

/**
 * Creates a condition that holds when a value is `null` or `undefined`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const isNull = (value: Operand<unknown>): Condition => make<IsNull>({ _tag: "IsNull", value })

/**
 * Creates a condition that holds when a value is neither `null` nor
 * `undefined`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const isNotNull = (value: Operand<unknown>): Condition => not(isNull(value))

/**
 * Creates a condition that holds only when a boolean reference is `true`,
 * counting a missing value as `false`.
 *
 * **When to use**
 *
 * Use when a `forbid` rule reads an optional flag, and a missing flag means the
 * restriction doesn't apply.
 *
 * **Details**
 *
 * A bare optional reference is unknown when it is missing, and `forbid` treats
 * unknown as forbidden, so an unset flag would deny everyone. `forbid` rejects
 * one at compile time, but not when it is inside a combinator such as `or`. This
 * is SQL's `IS TRUE`, which is never unknown.
 *
 * **Example** (Forbidding on an optional flag)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal } = Condition.refs<{ readonly isReadOnly?: boolean }, unknown>()
 *
 * // Callers without the flag aren't forbidden
 * const forbid = Condition.isTrue(principal.isReadOnly)
 * ```
 *
 * @see {@link isNotNull} for testing only whether a value is present
 * @stability experimental
 * @category constructors
 * @since 0.7.0
 */
export const isTrue = (value: Ref<boolean> | Ref<boolean | null | undefined>): Condition => and(isNotNull(value), value)

const appendFlattened = (
  target: Array<Condition<any>>,
  tag: "And" | "Or",
  condition: Condition<any>
): void => {
  if (condition._tag === tag) {
    for (const child of condition.conditions) {
      target.push(child)
    }
  } else {
    target.push(condition)
  }
}

const combine = <I extends Input<any>>(tag: "And" | "Or", inputs: Iterable<I>): Condition<Services<I>> => {
  let first: Condition<any> | undefined = undefined
  let conditions: Array<Condition<any>> | undefined = undefined
  for (const input of inputs) {
    const normalized = normalize(input)
    if (conditions !== undefined) {
      appendFlattened(conditions, tag, normalized)
    } else if (first === undefined) {
      first = normalized
    } else {
      conditions = []
      appendFlattened(conditions, tag, first)
      appendFlattened(conditions, tag, normalized)
    }
  }
  if (conditions !== undefined) {
    if (conditions.length === 0) return tag === "And" ? always : never
    if (conditions.length === 1) return conditions[0]
    return make<And<any> | Or<any>>({ _tag: tag, conditions })
  }
  if (first !== undefined) return first
  return tag === "And" ? always : never
}

const makeBinary = (
  name: "and" | "or",
  tag: "And" | "Or",
  collectionName: "all" | "any"
) =>
  function(...args: ReadonlyArray<Input<any>>): any {
    if (args.length === 1) {
      const right = args[0]
      return (self: Input<any>) => combine(tag, [self, right])
    }
    if (args.length >= 2 && !(args.length > 2 && (isCondition(args[2]) || isRef(args[2])))) {
      return combine(tag, [args[0], args[1]])
    }
    throw new RangeError(
      `Condition.${name} expects 1 or 2 arguments (got ${args.length}); use Condition.${collectionName}([...]) to combine multiple conditions`
    )
  }

/**
 * Combines two conditions so both must hold.
 *
 * **When to use**
 *
 * Use to extend an existing condition with `.pipe(Condition.and(...))` or to
 * combine two conditions inline.
 *
 * **Details**
 *
 * Direct `and` children are flattened into a single conjunction, so chaining
 * `.pipe(Condition.and(b), Condition.and(c))` produces the same condition tree
 * as {@link all}.
 *
 * **Gotchas**
 *
 * Passing zero arguments or more than two conditions throws a `RangeError` at
 * runtime; use {@link all} for an iterable of conditions.
 *
 * **Example** (Refining a rule with `.pipe`)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<
 *   { readonly id: string; readonly orgId: string },
 *   { readonly ownerId: string; readonly orgId: string }
 * >()
 *
 * const sameOrg = Condition.eq(resource.orgId, principal.orgId)
 * const canEdit = sameOrg.pipe(
 *   Condition.and(Condition.eq(resource.ownerId, principal.id))
 * )
 * ```
 *
 * @see {@link all} for combining an iterable of conditions.
 * @see {@link or}
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const and: {
  <Right extends Input<any>>(
    right: Right
  ): <Self extends Input<any>>(self: Self) => Condition<Services<Self> | Services<Right>>
  <Self extends Input<any>, Right extends Input<any>>(
    self: Self,
    right: Right
  ): Condition<Services<Self> | Services<Right>>
} = makeBinary("and", "And", "all")

/**
 * Combines two conditions so at least one must hold.
 *
 * **When to use**
 *
 * Use to add an alternative branch with `.pipe(Condition.or(...))` or to
 * combine two conditions inline.
 *
 * **Details**
 *
 * Direct `or` children are flattened into a single disjunction, so chaining
 * `.pipe(Condition.or(b), Condition.or(c))` produces the same condition tree as
 * {@link any}.
 *
 * **Gotchas**
 *
 * Passing zero arguments or more than two conditions throws a `RangeError` at
 * runtime; use {@link any} for an iterable of conditions.
 *
 * **Example** (Adding an admin override with `.pipe`)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<
 *   { readonly id: string; readonly isAdmin: boolean },
 *   { readonly ownerId: string }
 * >()
 *
 * const canEdit = Condition.eq(resource.ownerId, principal.id).pipe(
 *   Condition.or(principal.isAdmin)
 * )
 * ```
 *
 * @see {@link any} for combining an iterable of conditions.
 * @see {@link and}
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const or: {
  <Right extends Input<any>>(
    right: Right
  ): <Self extends Input<any>>(self: Self) => Condition<Services<Self> | Services<Right>>
  <Self extends Input<any>, Right extends Input<any>>(
    self: Self,
    right: Right
  ): Condition<Services<Self> | Services<Right>>
} = makeBinary("or", "Or", "any")

/**
 * Creates a condition that holds when every input holds. With an empty iterable
 * it always holds.
 *
 * **When to use**
 *
 * Use when combining three or more conditions or a dynamic collection of
 * conditions.
 *
 * **Details**
 *
 * Direct `and` children are flattened into one conjunction. An empty iterable
 * returns {@link always}, and a single-element iterable returns that condition
 * (normalizing a boolean {@link Ref}).
 *
 * **Example** (Combining multiple conditions)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<
 *   { readonly id: string; readonly orgId: string; readonly isActive: boolean },
 *   { readonly ownerId: string; readonly orgId: string }
 * >()
 *
 * const canEdit = Condition.all([
 *   principal.isActive,
 *   Condition.eq(resource.orgId, principal.orgId),
 *   Condition.eq(resource.ownerId, principal.id)
 * ])
 * ```
 *
 * @see {@link and} for combining two conditions or piping.
 * @see {@link any}
 * @stability experimental
 * @category combinators
 * @since 0.2.0
 */
export const all = <I extends Input<any>>(inputs: Iterable<I>): Condition<Services<I>> => combine("And", inputs)

/**
 * Creates a condition that holds when at least one input holds. With an empty
 * iterable it never holds.
 *
 * **When to use**
 *
 * Use when combining three or more alternatives or a dynamic collection of
 * conditions.
 *
 * **Details**
 *
 * Direct `or` children are flattened into one disjunction. An empty iterable
 * returns {@link never}, and a single-element iterable returns that condition
 * (normalizing a boolean {@link Ref}).
 *
 * **Example** (Allowing any matching role or owner)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<
 *   { readonly id: string; readonly isAdmin: boolean; readonly isAuditor: boolean },
 *   { readonly ownerId: string }
 * >()
 *
 * const canRead = Condition.any([
 *   principal.isAdmin,
 *   principal.isAuditor,
 *   Condition.eq(resource.ownerId, principal.id)
 * ])
 * ```
 *
 * @see {@link or} for combining two conditions or piping.
 * @see {@link all}
 * @stability experimental
 * @category combinators
 * @since 0.2.0
 */
export const any = <I extends Input<any>>(inputs: Iterable<I>): Condition<Services<I>> => combine("Or", inputs)

/**
 * Creates a condition that holds when the input is false.
 *
 * **Gotchas**
 *
 * Like SQL `NOT`, negating an unknown result is still unknown.
 *
 * @stability experimental
 * @category combinators
 * @since 0.1.0
 */
export const not = <I extends Input<any>>(input: I): Condition<Services<I>> =>
  make<Not<any>>({ _tag: "Not", condition: normalize(input) })

/**
 * Creates a condition that holds when a relation fact exists between a subject
 * and an object.
 *
 * **Example** (Checking unit membership)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const UnitMembership = Condition.relation<string, string>("unit:member")
 * const { principal, resource } = Condition.refs<{ readonly id: string }, { readonly unitId: string }>()
 *
 * const isMember = Condition.related(UnitMembership, principal.id, resource.unitId)
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const related = <Subject, Object, S = NoInfer<Subject>, O = NoInfer<Object>>(
  relation: Relation<Subject, Object>,
  subject: Operand<S> & Operand<NoInfer<ComparableType<Subject, S>>>,
  object: Operand<O> & Operand<NoInfer<ComparableType<Object, O>>>
): Condition<Authorizer.Relations> => make<Related>({ _tag: "Related", relation, subject, object })

/**
 * Creates a condition from an effect that receives the real principal and
 * resource values.
 *
 * **When to use**
 *
 * Use when a rule cannot be expressed as data, such as a check that calls
 * another service.
 *
 * **Gotchas**
 *
 * - Custom conditions cannot be compiled to SQL, so avoid them on actions
 *   used to filter lists.
 * - A failure becomes a `CustomConditionError`, never an allow or a deny.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const custom = <Principal = any, Resource = any, R = never>(
  name: string,
  evaluate: (
    input: { readonly principal: Principal; readonly resource: Resource }
  ) => Effect.Effect<boolean, unknown, R>
): Condition<R> => make<Custom<R>>({ _tag: "Custom", name, evaluate })

// -----------------------------------------------------------------------------
// Inspection
// -----------------------------------------------------------------------------

/**
 * Returns `true` when a condition is the literal {@link always}.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isAlways = (self: Condition<any>): boolean => self._tag === "Literal" && self.value === true

/**
 * Returns `true` when a condition can never hold: it is the literal
 * {@link never} or the unknown literal.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const isNever = (self: Condition<any>): boolean => self._tag === "Literal" && self.value !== true

/**
 * Returns `true` when a condition contains a {@link custom} condition.
 *
 * @stability experimental
 * @category guards
 * @since 0.1.0
 */
export const hasCustom = (self: Condition<any>): boolean => {
  switch (self._tag) {
    case "Custom":
      return true
    case "And":
    case "Or":
      return Arr.some(self.conditions, hasCustom)
    case "Not":
      return hasCustom(self.condition)
    default:
      return false
  }
}

const operatorPhrase: Record<Operator, string> = {
  eq: "is",
  neq: "is not",
  lt: "is less than",
  lte: "is at most",
  gt: "is greater than",
  gte: "is at least"
}

const quoteString = (value: string): string => {
  const escaped = pipe(
    value,
    Str.replace(/\\/g, "\\\\"),
    Str.replace(/"/g, "\\\""),
    Str.replace(/\n/g, "\\n"),
    Str.replace(/\r/g, "\\r"),
    Str.replace(/\t/g, "\\t")
  )
  return `"${escaped}"`
}

interface FormatContext {
  readonly principal: string | undefined
  readonly resource: string
}

const formatRef = (source: Source, path: ReadonlyArray<string>, ctx: FormatContext): string => {
  if (source === "resource") {
    return path.length === 0 ? ctx.resource : `${ctx.resource}.${Arr.join(path, ".")}`
  }
  if ((path[0] === "attributes" || path[0] === "subject") && path.length > 1) {
    return ctx.principal === undefined ? Arr.join(path, ".") : `${ctx.principal}.${Arr.join(path, ".")}`
  }
  const root = ctx.principal ?? "principal"
  return path.length === 0 ? root : `${root}.${Arr.join(path, ".")}`
}

const formatOperand = (operand: Operand<unknown>, ctx: FormatContext): string => {
  if (isRef(operand)) {
    const { path, source } = refPath(operand)
    return formatRef(source, path, ctx)
  }
  if (operand === null) return "null"
  if (operand === undefined) return "undefined"
  if (typeof operand === "string") return quoteString(operand)
  if (typeof operand === "number" || typeof operand === "boolean") return String(operand)
  if (typeof operand === "bigint") return `${operand}n`
  if (operand instanceof Date) return quoteString(operand.toISOString())
  if (Arr.isArray(operand)) return `[${Arr.join(Arr.map(operand, (item) => formatOperand(item, ctx)), ", ")}]`
  if (operand instanceof Set) {
    return `[${Arr.join(Arr.map(Array.from(operand), (item) => formatOperand(item, ctx)), ", ")}]`
  }
  return Inspectable.toStringUnknown(operand)
}

const flatten = (tag: "And" | "Or", conditions: ReadonlyArray<Condition<any>>): ReadonlyArray<Condition<any>> =>
  Arr.flatMap(conditions, (child) => child._tag === tag ? flatten(tag, child.conditions) : [child])

const dedupeNonCustom = (
  items: ReadonlyArray<Condition<any>>,
  render: (item: Condition<any>) => string
): ReadonlyArray<string> => {
  const seen = new Set<string>()
  const out: Array<string> = []
  for (const item of items) {
    const text = render(item)
    if (item._tag === "Custom" || !seen.has(text)) {
      if (item._tag !== "Custom") seen.add(text)
      out.push(text)
    }
  }
  return out
}

const formatInline = (self: Condition<any>, ctx: FormatContext): string => {
  switch (self._tag) {
    case "Literal":
      return self.value === true ? "always" : self.value === false ? "never" : "unknown"
    case "Truthy":
      return formatOperand(self.value, ctx)
    case "Compare":
      return `${formatOperand(self.left, ctx)} ${operatorPhrase[self.operator]} ${formatOperand(self.right, ctx)}`
    case "OneOf": {
      if (isRef(self.list)) {
        return `${formatOperand(self.value, ctx)} is in ${formatOperand(self.list, ctx)}`
      }
      if (self.list.length === 0) {
        return `${formatOperand(self.value, ctx)} is one of []`
      }
      return `${formatOperand(self.value, ctx)} is one of ${
        Arr.join(Arr.map(self.list, (item) => formatOperand(item, ctx)), ", ")
      }`
    }
    case "IsNull":
      return `${formatOperand(self.value, ctx)} is missing`
    case "Not": {
      if (self.condition._tag === "IsNull") {
        return `${formatOperand(self.condition.value, ctx)} is set`
      }
      if (self.condition._tag === "Truthy") {
        return `not ${formatOperand(self.condition.value, ctx)}`
      }
      return `not (${formatInline(self.condition, ctx)})`
    }
    case "And": {
      const items = flatten("And", self.conditions)
      if (items.length === 0) return "always"
      if (items.length === 1) return formatInline(items[0], ctx)
      const rendered = dedupeNonCustom(
        items,
        (item) => item._tag === "Or" ? `(${formatInline(item, ctx)})` : formatInline(item, ctx)
      )
      return Arr.join(rendered, " and ")
    }
    case "Or": {
      const items = flatten("Or", self.conditions)
      if (items.length === 0) return "never"
      if (items.length === 1) return formatInline(items[0], ctx)
      const rendered = dedupeNonCustom(
        items,
        (item) => item._tag === "And" ? `(${formatInline(item, ctx)})` : formatInline(item, ctx)
      )
      return Arr.join(rendered, " or ")
    }
    case "Related":
      return `${formatOperand(self.subject, ctx)} has ${quoteString(self.relation.name)} on ${
        formatOperand(self.object, ctx)
      }`
    case "Custom":
      return `custom check ${quoteString(self.name)}`
  }
}

const formatTree = (self: Condition<any>, ctx: FormatContext, depth: number): string => {
  const pad = Str.repeat(depth)("  ")
  switch (self._tag) {
    case "And":
    case "Or": {
      const items = flatten(self._tag, self.conditions)
      if (items.length === 0) return `${pad}${self._tag === "And" ? "always" : "never"}`
      if (items.length === 1) return formatTree(items[0], ctx, depth)
      const label = self._tag === "And" ? "all of:" : "any of:"
      const children = dedupeNonCustom(items, (item) => formatTree(item, ctx, depth + 1))
      return `${pad}${label}\n${Arr.join(children, "\n")}`
    }
    case "Not": {
      if (self.condition._tag === "And" || self.condition._tag === "Or") {
        return `${pad}not:\n${formatTree(self.condition, ctx, depth + 1)}`
      }
      return `${pad}${formatInline(self, ctx)}`
    }
    default:
      return `${pad}${formatInline(self, ctx)}`
  }
}

/**
 * Formats a condition as natural-language prose (`"inline"`) or an indented
 * tree (`"tree"`), for printing permission maps, audit logs, and snapshot
 * tests.
 *
 * **Details**
 *
 * Principal references print `attributes.*` and `subject.*` directly (or
 * `principal.*` when referencing a flat principal outside `Permission.*`). Pass
 * `resource` or `principal` to customize the root prefixes.
 *
 * **Example** (Formatting a condition)
 *
 * ```ts
 * import { Condition } from "@jpowersdev/effect-permission"
 *
 * const { principal, resource } = Condition.refs<
 *   { readonly isAdmin: boolean; readonly orgId: string },
 *   { readonly orgId: string }
 * >()
 *
 * const text = Condition.format(
 *   Condition.or(principal.isAdmin, Condition.eq(resource.orgId, principal.orgId)),
 *   { resource: "project" }
 * )
 * // "principal.isAdmin or project.orgId is principal.orgId"
 * ```
 *
 * @stability experimental
 * @category formatting
 * @since 0.1.0
 */
export const format = (
  self: Condition<any>,
  options?: {
    readonly style?: "inline" | "tree" | undefined
    readonly principal?: string | undefined
    readonly resource?: string | undefined
    readonly indent?: number | undefined
  }
): string => {
  const ctx: FormatContext = {
    principal: options?.principal,
    resource: options?.resource ?? "resource"
  }
  return options?.style === "tree"
    ? formatTree(self, ctx, options.indent ?? 0)
    : formatInline(self, ctx)
}

// -----------------------------------------------------------------------------
// Evaluation
// -----------------------------------------------------------------------------

type Truth = boolean | null

// Reads a field, loading any `Principal.Lazy` attribute on the way
const getPath = (
  root: unknown,
  path: ReadonlyArray<string>
): Effect.Effect<unknown, PermissionError.PermissionUnavailable> => {
  let current = root
  for (let index = 0; index < path.length; index++) {
    if (Principal.isLazy(current)) {
      const rest = path.slice(index)
      return Effect.flatMap(current, (value) => getPath(value, rest))
    }
    if (current === null || current === undefined) return Effect.undefined
    current = (current as Record<string, unknown>)[path[index]]
  }
  return Principal.isLazy(current) ? current : Effect.succeed(current)
}

const isMissing = (u: unknown): u is null | undefined => u === null || u === undefined

const compareValues = (operator: Operator, left: unknown, right: unknown): Truth => {
  if (isMissing(left) || isMissing(right)) return null
  const l = left instanceof Date ? left.getTime() : left
  const r = right instanceof Date ? right.getTime() : right
  switch (operator) {
    case "eq":
      return l === r
    case "neq":
      return l !== r
    case "lt":
      return (l as any) < (r as any)
    case "lte":
      return (l as any) <= (r as any)
    case "gt":
      return (l as any) > (r as any)
    case "gte":
      return (l as any) >= (r as any)
  }
}

const toList = (value: unknown): ReadonlyArray<unknown> | undefined =>
  Arr.isArray(value) ? value : value instanceof Set ? Array.from(value) : undefined

const oneOfValues = (value: unknown, list: ReadonlyArray<unknown> | undefined): Truth => {
  if (isMissing(value) || list === undefined) return null
  let sawMissing = false
  for (const item of list) {
    if (isMissing(item)) {
      sawMissing = true
    } else if (compareValues("eq", value, item) === true) {
      return true
    }
  }
  return sawMissing ? null : false
}

const truthyValue = (value: unknown): Truth => value === true ? true : isMissing(value) ? null : false

const andTruth = (values: ReadonlyArray<Truth>): Truth =>
  Arr.some(values, (value) => value === false) ? false : Arr.some(values, (value) => value === null) ? null : true

const orTruth = (values: ReadonlyArray<Truth>): Truth =>
  Arr.some(values, (value) => value === true) ? true : Arr.some(values, (value) => value === null) ? null : false

const cost = (self: Condition<any>): number => {
  switch (self._tag) {
    case "Custom":
      return 2
    case "Related":
      return 1
    case "And":
    case "Or":
      return Arr.reduce(self.conditions, 0, (max, child) => Math.max(max, cost(child)))
    case "Not":
      return cost(self.condition)
    default:
      return 0
  }
}

const byCost = (conditions: ReadonlyArray<Condition<any>>): ReadonlyArray<Condition<any>> =>
  Arr.map(
    Arr.map(conditions, (condition, index) => ({ condition, index, cost: cost(condition) }))
      .sort((a, b) => a.cost - b.cost || a.index - b.index),
    ({ condition }) => condition
  )

/**
 * The failure of a {@link custom} condition's effect.
 *
 * @stability experimental
 * @category errors
 * @since 0.1.0
 */
export class CustomConditionError extends Schema.TaggedError<CustomConditionError, { readonly brand: unique symbol }>(
  "@jpowersdev/effect-permission/CustomConditionError"
)("CustomConditionError", {
  condition: Schema.String,
  cause: Schema.Unknown
}) {}

/** @internal */
export const evaluateTruth = <R, E = never, R2 = never>(
  self: Condition<R>,
  options: {
    readonly principal: unknown
    readonly resource: unknown
    readonly related?:
      | ((relation: Relation<any, any>, subject: unknown, object: unknown) => Effect.Effect<boolean, E, R2>)
      | undefined
  }
): Effect.Effect<
  boolean | null,
  NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
  R | NoInfer<R2>
> => {
  type Failure = E | CustomConditionError | PermissionError.PermissionUnavailable
  const resolve = (operand: Operand<unknown>): Effect.Effect<unknown, PermissionError.PermissionUnavailable> => {
    if (!isRef(operand)) return Effect.succeed(operand)
    const { path, source } = refPath(operand)
    return getPath(source === "principal" ? options.principal : options.resource, path)
  }
  // Resolves both operands, skipping the second when the first is missing
  const both = (
    first: Operand<unknown>,
    second: Operand<unknown>,
    f: (first: unknown, second: unknown) => Effect.Effect<Truth, Failure, R | R2>
  ): Effect.Effect<Truth, Failure, R | R2> =>
    Effect.flatMap(
      resolve(first),
      (a) => isMissing(a) ? Effect.succeed(null) : Effect.flatMap(resolve(second), (b) => f(a, b))
    )
  const go = (condition: Condition<any>): Effect.Effect<Truth, Failure, R | R2> => {
    switch (condition._tag) {
      case "Literal":
        return Effect.succeed(condition.value)
      case "Truthy":
        return Effect.map(resolve(condition.value), truthyValue)
      case "Compare":
        return both(
          condition.left,
          condition.right,
          (left, right) => Effect.succeed(compareValues(condition.operator, left, right))
        )
      case "OneOf": {
        const { list } = condition
        return Effect.flatMap(resolve(condition.value), (value) => {
          if (isMissing(value)) return Effect.succeed(null)
          return isRef(list)
            ? Effect.map(resolve(list), (items) => oneOfValues(value, toList(items)))
            : Effect.map(Effect.forEach(list, resolve, { concurrency: 1 }), (items) => oneOfValues(value, items))
        })
      }
      case "IsNull":
        return Effect.map(resolve(condition.value), isMissing)
      case "Not":
        return go(condition.condition).pipe(Effect.map((value) => value === null ? null : !value))
      case "And":
      case "Or": {
        const stop = condition._tag !== "And"
        const combine = condition._tag === "And" ? andTruth : orTruth
        return Effect.suspend(() => {
          const results: Array<Truth> = []
          const conditions = byCost(condition.conditions)
          const loop = (index: number): Effect.Effect<Truth, Failure, R | R2> =>
            index === conditions.length ?
              Effect.succeed(combine(results)) :
              go(conditions[index]).pipe(
                Effect.flatMap((value) => {
                  if (value === stop) return Effect.succeed(stop)
                  results.push(value)
                  return loop(index + 1)
                })
              )
          return loop(0)
        })
      }
      case "Related": {
        const { relation } = condition
        return both(condition.subject, condition.object, (subject, object) => {
          if (isMissing(object)) return Effect.succeed(null)
          if (options.related !== undefined) {
            return options.related(relation, subject, object)
          }
          return Effect.flatMap(Relations, (store) => store.has(relation, subject, object)) as any
        })
      }
      case "Custom":
        // oxlint-disable-next-line effecttsgo/any-unknown-in-error-context -- custom conditions wrap any caller error into CustomConditionError
        return condition.evaluate({ principal: options.principal, resource: options.resource }).pipe(
          Effect.mapError((cause) => CustomConditionError.make({ condition: condition.name, cause }))
        )
    }
  }
  return go(self)
}

/**
 * Evaluates a condition against a real principal and resource.
 *
 * **Details**
 *
 * Inexpensive comparisons run first, then relation lookups, then custom
 * conditions, stopping as soon as the result is known. Relation lookups use
 * `options.related` when provided, or the `Authorizer.Relations` service from
 * the Effect context otherwise.
 *
 * A `Principal.Lazy` attribute is loaded when evaluation reaches it, so one
 * that comes after the result is known is never loaded. A failed load is a
 * `PermissionUnavailable` failure.
 *
 * @stability experimental
 * @category evaluation
 * @since 0.1.0
 */
export const evaluate: {
  <E = never, R2 = never>(options: {
    readonly principal: unknown
    readonly resource: unknown
    readonly related: (relation: Relation<any, any>, subject: unknown, object: unknown) => Effect.Effect<boolean, E, R2>
  }): <R>(
    self: Condition<R>
  ) => Effect.Effect<
    boolean,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    Exclude<R, Authorizer.Relations> | NoInfer<R2>
  >
  (options: {
    readonly principal: unknown
    readonly resource: unknown
    readonly related?: undefined
  }): <R>(
    self: Condition<R>
  ) => Effect.Effect<
    boolean,
    CustomConditionError | PermissionError.PermissionUnavailable,
    R
  >
  <R, E = never, R2 = never>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related: (
        relation: Relation<any, any>,
        subject: unknown,
        object: unknown
      ) => Effect.Effect<boolean, E, R2>
    }
  ): Effect.Effect<
    boolean,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    Exclude<R, Authorizer.Relations> | NoInfer<R2>
  >
  <R>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related?: undefined
    }
  ): Effect.Effect<
    boolean,
    CustomConditionError | PermissionError.PermissionUnavailable,
    R
  >
} = dual(
  2,
  <R, E = never, R2 = never>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related?:
        | ((relation: Relation<any, any>, subject: unknown, object: unknown) => Effect.Effect<boolean, E, R2>)
        | undefined
    }
  ): Effect.Effect<
    boolean,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    any
  > => Effect.map(evaluateTruth(self, options), (value) => value === true)
)

/**
 * The kind of clause represented by a node in a {@link Explanation}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ExplanationKind = Condition<any>["_tag"]

/**
 * The evaluation outcome of one clause in a {@link Explanation}.
 *
 * **Details**
 *
 * - `"true"`: the clause held.
 * - `"false"`: the clause did not hold.
 * - `"unknown"`: an operand was missing (`null` or `undefined`), following SQL
 *   three-valued logic.
 * - `"skipped"`: short-circuiting decided an enclosing `and` or `or` before
 *   this clause ran, so lazy attributes, relations, and custom checks inside
 *   it were not evaluated.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ExplanationOutcome = "true" | "false" | "unknown" | "skipped"

/**
 * A JSON-serializable trace of evaluating a {@link Condition} against a
 * principal and resource.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Explanation {
  readonly kind: ExplanationKind
  readonly expression: string
  readonly outcome: ExplanationOutcome
  readonly children?: ReadonlyArray<Explanation> | undefined
}

const truthToOutcome = (truth: Truth): "true" | "false" | "unknown" =>
  truth === true ? "true" : truth === false ? "false" : "unknown"

const outcomeToTruth = (outcome: "true" | "false" | "unknown"): Truth =>
  outcome === "true" ? true : outcome === "false" ? false : null

/**
 * Evaluates a condition and returns a structured {@link Explanation} showing
 * which clauses held, failed, were unknown, or were skipped by
 * short-circuiting.
 *
 * **When to use**
 *
 * Use to debug denials, power admin diagnostics, or record per-clause traces
 * without paying tracing overhead on hot {@link evaluate} calls.
 *
 * **Details**
 *
 * Uses the same cost ordering, short-circuiting, lazy attribute loading, and
 * three-valued logic as {@link evaluate}. Branches after a deciding clause in
 * `and` or `or` are recorded with outcome `"skipped"` without running them.
 *
 * @see {@link evaluate}
 * @see {@link formatExplanation}
 * @stability experimental
 * @category evaluation
 * @since 0.1.0
 */
export const explain: {
  <E = never, R2 = never>(options: {
    readonly principal: unknown
    readonly resource: unknown
    readonly related: (relation: Relation<any, any>, subject: unknown, object: unknown) => Effect.Effect<boolean, E, R2>
    readonly principalLabel?: string | undefined
    readonly resourceLabel?: string | undefined
  }): <R>(
    self: Condition<R>
  ) => Effect.Effect<
    Explanation,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    Exclude<R, Authorizer.Relations> | NoInfer<R2>
  >
  (options: {
    readonly principal: unknown
    readonly resource: unknown
    readonly related?: undefined
    readonly principalLabel?: string | undefined
    readonly resourceLabel?: string | undefined
  }): <R>(
    self: Condition<R>
  ) => Effect.Effect<
    Explanation,
    CustomConditionError | PermissionError.PermissionUnavailable,
    R
  >
  <R, E = never, R2 = never>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related: (
        relation: Relation<any, any>,
        subject: unknown,
        object: unknown
      ) => Effect.Effect<boolean, E, R2>
      readonly principalLabel?: string | undefined
      readonly resourceLabel?: string | undefined
    }
  ): Effect.Effect<
    Explanation,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    Exclude<R, Authorizer.Relations> | NoInfer<R2>
  >
  <R>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related?: undefined
      readonly principalLabel?: string | undefined
      readonly resourceLabel?: string | undefined
    }
  ): Effect.Effect<
    Explanation,
    CustomConditionError | PermissionError.PermissionUnavailable,
    R
  >
} = dual(
  2,
  <R, E = never, R2 = never>(
    self: Condition<R>,
    options: {
      readonly principal: unknown
      readonly resource: unknown
      readonly related?:
        | ((relation: Relation<any, any>, subject: unknown, object: unknown) => Effect.Effect<boolean, E, R2>)
        | undefined
      readonly principalLabel?: string | undefined
      readonly resourceLabel?: string | undefined
    }
  ): Effect.Effect<
    Explanation,
    NoInfer<E> | CustomConditionError | PermissionError.PermissionUnavailable,
    any
  > => {
    type Failure = E | CustomConditionError | PermissionError.PermissionUnavailable
    const ctx: FormatContext = {
      principal: options.principalLabel,
      resource: options.resourceLabel ?? "resource"
    }
    const resolve = (operand: Operand<unknown>): Effect.Effect<unknown, PermissionError.PermissionUnavailable> => {
      if (!isRef(operand)) return Effect.succeed(operand)
      const { path, source } = refPath(operand)
      return getPath(source === "principal" ? options.principal : options.resource, path)
    }
    const both = (
      first: Operand<unknown>,
      second: Operand<unknown>,
      f: (first: unknown, second: unknown) => Effect.Effect<Truth, Failure, R | R2>
    ): Effect.Effect<Truth, Failure, R | R2> =>
      Effect.flatMap(
        resolve(first),
        (a) => isMissing(a) ? Effect.succeed(null) : Effect.flatMap(resolve(second), (b) => f(a, b))
      )
    const leaf = (condition: Condition<any>, truth: Truth): Explanation => ({
      kind: condition._tag,
      expression: formatInline(condition, ctx),
      outcome: truthToOutcome(truth)
    })
    const skipped = (condition: Condition<any>): Explanation => ({
      kind: condition._tag,
      expression: formatInline(condition, ctx),
      outcome: "skipped"
    })
    const go = (condition: Condition<any>): Effect.Effect<Explanation, Failure, R | R2> => {
      switch (condition._tag) {
        case "Literal":
          return Effect.succeed(leaf(condition, condition.value))
        case "Truthy":
          return Effect.map(resolve(condition.value), (value) => leaf(condition, truthyValue(value)))
        case "Compare":
          return both(
            condition.left,
            condition.right,
            (left, right) => Effect.succeed(compareValues(condition.operator, left, right))
          ).pipe(Effect.map((truth) => leaf(condition, truth)))
        case "OneOf": {
          const { list } = condition
          return Effect.flatMap(resolve(condition.value), (value) => {
            if (isMissing(value)) return Effect.succeed(leaf(condition, null))
            const result = isRef(list)
              ? Effect.map(resolve(list), (items) => oneOfValues(value, toList(items)))
              : Effect.map(Effect.forEach(list, resolve, { concurrency: 1 }), (items) => oneOfValues(value, items))
            return Effect.map(result, (truth) => leaf(condition, truth))
          })
        }
        case "IsNull":
          return Effect.map(resolve(condition.value), (value) => leaf(condition, isMissing(value)))
        case "Not":
          return go(condition.condition).pipe(
            Effect.map((child) => {
              const inner = child.outcome === "skipped" ? null : outcomeToTruth(child.outcome)
              return {
                kind: "Not",
                expression: formatInline(condition, ctx),
                outcome: truthToOutcome(inner === null ? null : !inner),
                children: [child]
              }
            })
          )
        case "And":
        case "Or": {
          const stop = condition._tag !== "And"
          const combine = condition._tag === "And" ? andTruth : orTruth
          return Effect.suspend(() => {
            const truths: Array<Truth> = []
            const children: Array<Explanation> = []
            const conditions = byCost(condition.conditions)
            const loop = (index: number): Effect.Effect<Explanation, Failure, R | R2> =>
              index === conditions.length ?
                Effect.succeed({
                  kind: condition._tag,
                  expression: formatInline(condition, ctx),
                  outcome: truthToOutcome(combine(truths)),
                  children
                }) :
                go(conditions[index]).pipe(
                  Effect.flatMap((child) => {
                    children.push(child)
                    const truth = child.outcome === "skipped" ? null : outcomeToTruth(child.outcome)
                    if (truth === stop) {
                      for (let rest = index + 1; rest < conditions.length; rest++) {
                        children.push(skipped(conditions[rest]))
                      }
                      return Effect.succeed({
                        kind: condition._tag,
                        expression: formatInline(condition, ctx),
                        outcome: truthToOutcome(stop),
                        children
                      })
                    }
                    truths.push(truth)
                    return loop(index + 1)
                  })
                )
            return loop(0)
          })
        }
        case "Related": {
          const { relation } = condition
          return both(condition.subject, condition.object, (subject, object) => {
            if (isMissing(object)) return Effect.succeed(null)
            if (options.related !== undefined) {
              return options.related(relation, subject, object)
            }
            return Effect.flatMap(Relations, (store) => store.has(relation, subject, object)) as any
          }).pipe(Effect.map((truth) => leaf(condition, truth)))
        }
        case "Custom":
          // oxlint-disable-next-line effecttsgo/any-unknown-in-error-context -- custom conditions wrap any caller error into CustomConditionError
          return condition.evaluate({ principal: options.principal, resource: options.resource }).pipe(
            Effect.mapBoth({
              onFailure: (cause) => CustomConditionError.make({ condition: condition.name, cause }),
              onSuccess: (truth) => leaf(condition, truth)
            })
          )
      }
    }
    return go(self)
  }
)

const flattenExplanation = (
  kind: "And" | "Or",
  children: ReadonlyArray<Explanation>
): ReadonlyArray<Explanation> =>
  Arr.flatMap(
    children,
    (child) =>
      child.kind === kind && child.outcome !== "skipped" && child.children !== undefined
        ? flattenExplanation(kind, child.children)
        : [child]
  )

const formatExplanationNode = (node: Explanation, depth: number): string => {
  const pad = Str.repeat(depth)("  ")
  if (node.outcome === "skipped" || node.children === undefined) {
    return `${pad}[${node.outcome}] ${node.expression}`
  }
  if (node.kind === "And" || node.kind === "Or") {
    const items = flattenExplanation(node.kind, node.children)
    if (items.length === 0) {
      return `${pad}[${node.outcome}] ${node.kind === "And" ? "always" : "never"}`
    }
    if (items.length === 1) {
      return formatExplanationNode(items[0], depth)
    }
    const label = node.kind === "And" ? "all of:" : "any of:"
    const rendered = Arr.map(items, (child) => formatExplanationNode(child, depth + 1))
    return `${pad}[${node.outcome}] ${label}\n${Arr.join(rendered, "\n")}`
  }
  if (node.kind === "Not" && node.children.length === 1) {
    const child = node.children[0]
    if (child.kind === "And" || child.kind === "Or" || child.kind === "Not") {
      return `${pad}[${node.outcome}] not:\n${formatExplanationNode(child, depth + 1)}`
    }
    return `${pad}[${node.outcome}] ${node.expression}`
  }
  return `${pad}[${node.outcome}] ${node.expression}`
}

/**
 * Formats a {@link Explanation} as an indented tree with per-clause outcomes
 * (`[true]`, `[false]`, `[unknown]`, `[skipped]`).
 *
 * **When to use**
 *
 * Use to print a human-readable trace in logs, tests, or debugging output.
 *
 * @see {@link explain}
 * @stability experimental
 * @category formatting
 * @since 0.1.0
 */
export const formatExplanation = (
  self: Explanation,
  options?: { readonly indent?: number | undefined }
): string => formatExplanationNode(self, options?.indent ?? 0)

/**
 * Substitutes the principal's values into a condition and folds whatever
 * becomes known, leaving a condition over resource fields only.
 *
 * **When to use**
 *
 * Use to prepare a condition for compiling to SQL, or to ask whether a
 * principal could ever pass: a result of {@link never} means no resource
 * qualifies.
 *
 * **Details**
 *
 * Relation lookups and custom conditions are kept as they are, with the
 * principal's values filled in.
 *
 * Conditions in an `and` or `or` are simplified in the order they are written,
 * stopping at the first one that decides the result, so a `Principal.Lazy`
 * attribute after it is never loaded. A failed load is a
 * `PermissionUnavailable` failure.
 *
 * @stability experimental
 * @category evaluation
 * @since 0.1.0
 */
export const simplify: {
  (principal: unknown): <R>(self: Condition<R>) => Effect.Effect<Condition<R>, PermissionError.PermissionUnavailable>
  <R>(self: Condition<R>, principal: unknown): Effect.Effect<Condition<R>, PermissionError.PermissionUnavailable>
} = dual(
  2,
  <R>(
    self: Condition<R>,
    principal: unknown
  ): Effect.Effect<Condition<R>, PermissionError.PermissionUnavailable> => {
    type Simplified = Effect.Effect<Condition<any>, PermissionError.PermissionUnavailable>
    const substitute = (
      operand: Operand<unknown>
    ): Effect.Effect<Operand<unknown>, PermissionError.PermissionUnavailable> => {
      if (!isRef(operand)) return Effect.succeed(operand)
      const { path, source } = refPath(operand)
      return source === "principal" ? getPath(principal, path) : Effect.succeed(operand)
    }
    const go = (condition: Condition<any>, negated: boolean): Simplified => {
      switch (condition._tag) {
        case "Literal":
        case "Custom":
          return Effect.succeed(condition)
        case "Truthy":
          return Effect.map(
            substitute(condition.value),
            (value) => isRef(value) ? condition : literal(truthyValue(value))
          )
        case "Compare":
          return Effect.flatMap(substitute(condition.left), (left) => {
            if (!isRef(left) && isMissing(left)) return Effect.succeed(unknown)
            return Effect.map(substitute(condition.right), (right) => {
              if (!isRef(left) && !isRef(right)) return literal(compareValues(condition.operator, left, right))
              if (!isRef(right) && isMissing(right)) return unknown
              return make<Compare>({ _tag: "Compare", operator: condition.operator, left, right })
            })
          })
        case "OneOf":
          return Effect.flatMap(substitute(condition.value), (value) => {
            if (!isRef(value) && isMissing(value)) return Effect.succeed(unknown)
            const listOperand = isRef(condition.list)
              ? substitute(condition.list)
              : Effect.forEach(condition.list, substitute, { concurrency: 1 })
            return Effect.map(listOperand, (listOperand) => {
              const list = isRef(listOperand) ? listOperand : toList(listOperand)
              if (list === undefined) return unknown
              if (isRef(list)) return make<OneOf>({ _tag: "OneOf", value, list })
              const known = Arr.filter(list, (item) => !isRef(item))
              const pending = Arr.filter(list, isRef)
              if (!isRef(value) && pending.length === 0) return literal(oneOfValues(value, known))
              if (isRef(value) && pending.length === 0) {
                if (known.length === 0) {
                  // Under `not`, a null ref evaluates to unknown (deny), so preserve `oneOf(ref, [])`
                  return negated ? make<OneOf>({ _tag: "OneOf", value, list: [] }) : never
                }
                if (Arr.every(known, isMissing)) return unknown
              }
              return make<OneOf>({ _tag: "OneOf", value, list })
            })
          })
        case "IsNull":
          return Effect.map(
            substitute(condition.value),
            (value) => isRef(value) ? make<IsNull>({ _tag: "IsNull", value }) : literal(isMissing(value))
          )
        case "Not":
          return Effect.map(
            go(condition.condition, !negated),
            (inner) => inner._tag === "Literal" ? literal(inner.value === null ? null : !inner.value) : not(inner)
          )
        case "And":
        case "Or": {
          const isAnd = condition._tag === "And"
          const decided = isAnd ? never : always
          return Effect.suspend(() => {
            const parts: Array<Condition<any>> = []
            const loop = (index: number): Simplified => {
              if (index === condition.conditions.length) {
                const rest = Arr.filter(parts, (part) => !(part._tag === "Literal" && part.value === isAnd))
                if (rest.length === 0) return Effect.succeed(isAnd ? always : never)
                if (!negated && isAnd && Arr.some(rest, (part) => part._tag === "Literal" && part.value === null)) {
                  return Effect.succeed(unknown)
                }
                if (!negated && !isAnd) {
                  const nonNull = Arr.filter(rest, (part) => !(part._tag === "Literal" && part.value === null))
                  if (nonNull.length === 0) return Effect.succeed(unknown)
                  if (nonNull.length === 1) return Effect.succeed(nonNull[0])
                  return Effect.succeed(any(nonNull))
                }
                if (rest.length === 1) return Effect.succeed(rest[0])
                return Effect.succeed(isAnd ? all(rest) : any(rest))
              }
              return Effect.flatMap(go(condition.conditions[index], negated), (simplified) => {
                if (simplified._tag === "Literal" && simplified.value === !isAnd) return Effect.succeed(decided)
                if (!negated && isAnd && simplified._tag === "Literal" && simplified.value === null) {
                  return Effect.succeed(unknown)
                }
                if (simplified._tag === condition._tag) {
                  for (const child of simplified.conditions) {
                    parts.push(child)
                  }
                } else {
                  parts.push(simplified)
                }
                return loop(index + 1)
              })
            }
            return loop(0)
          })
        }
        case "Related":
          return Effect.flatMap(
            substitute(condition.subject),
            (subject) =>
              Effect.map(
                substitute(condition.object),
                (object) => make<Related>({ _tag: "Related", relation: condition.relation, subject, object })
              )
          )
      }
    }
    return go(self, false)
  }
)
