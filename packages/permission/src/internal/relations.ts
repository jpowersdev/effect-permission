import * as Context from "effect/Context"
import type * as Effect from "effect/Effect"
import type * as Types from "effect/Types"
import type * as PermissionError from "../PermissionError.ts"

export const RelationTypeId = "~@jpowersdev/effect-permission/Condition/Relation" as const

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
 * Answers relation lookups for `Authorizer.layer`.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface RelationStore {
  readonly has: (
    relation: Relation<any, any>,
    subject: unknown,
    object: unknown
  ) => Effect.Effect<boolean, PermissionError.PermissionUnavailable>
}

/**
 * The relation store service required by `Authorizer.layer` whenever rules use
 * `Condition.related`.
 *
 * **Details**
 *
 * Provide one with `Authorizer.layerRelationsMemory` or your own
 * database-backed store. Rules that do not use `Condition.related` do not
 * require this service.
 *
 * @stability experimental
 * @category services
 * @since 0.1.0
 */
export class Relations extends Context.Service<Relations, RelationStore>()(
  // @effect-diagnostics-next-line deterministicKeys:off
  "@jpowersdev/effect-permission/Authorizer/Relations"
) {}
