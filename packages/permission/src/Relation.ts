/**
 * Named relationships between a subject and an object, such as "this person is
 * a member of this unit", whose facts live outside the principal and the
 * resource.
 *
 * {@link Service} declares a relation as its own service. Rules check it with
 * `Condition.related`, which makes the relation a requirement of the policy's
 * layer, so forgetting to provide it is a compile-time error. Each relation's
 * `layer` answers lookups from a database or another service, and
 * `layerMemory` answers from a fixed list in tests.
 *
 * @stability experimental
 * @since 0.12.0
 */
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Layer from "effect/Layer"
import type * as Types from "effect/Types"
import * as PermissionError from "./PermissionError.ts"

const TypeId = "~@jpowersdev/effect-permission/Relation" as const

/**
 * The operations of a relation service.
 *
 * @stability experimental
 * @category models
 * @since 0.12.0
 */
export interface Shape<in Subject, in Object> {
  /**
   * Returns whether the subject is related to the object.
   */
  readonly has: (subject: Subject, object: Object) => Effect.Effect<boolean, PermissionError.PermissionUnavailable>
}

/**
 * A relation declared with {@link Service}, as accepted by
 * `Condition.related`.
 *
 * @stability experimental
 * @category models
 * @since 0.12.0
 */
export interface Relation<out Self, in out Subject, in out Object> extends Context.Key<Self, Shape<Subject, Object>> {
  readonly [TypeId]: {
    readonly _Subject: Types.Invariant<Subject>
    readonly _Object: Types.Invariant<Object>
  }
  /**
   * The name the relation was declared with, such as `"unit:member"`, as shown
   * in permission maps and explanations.
   */
  readonly identifier: string
}

/**
 * A relation `Context.Service` class created by {@link Service}.
 *
 * @see {@link Service}
 * @stability experimental
 * @category models
 * @since 0.12.0
 */
export type ServiceClass<Self, Name extends string, Subject, Object> =
  & Context.ServiceClass<Self, `@jpowersdev/effect-permission/Relation/${Name}`, Shape<Subject, Object>>
  & Relation<Self, Subject, Object>
  & {
    /**
     * Answers the relation with a lookup, such as a database query.
     *
     * **Details**
     *
     * Services the lookup needs become requirements of the layer. A failed
     * lookup is logged and becomes `PermissionUnavailable`, never an allow or a
     * deny.
     */
    readonly layer: <E, R>(
      has: (subject: Subject, object: Object) => Effect.Effect<boolean, E, R>
    ) => Layer.Layer<Self, never, R>
    /**
     * Answers the relation from a fixed list of related pairs, for tests and
     * small applications. Pass an empty list when nothing is related.
     *
     * **Gotchas**
     *
     * Subjects and objects are compared by identity, so use primitive IDs.
     */
    readonly layerMemory: (facts: Iterable<readonly [subject: Subject, object: Object]>) => Layer.Layer<Self>
  }

/**
 * Declares a relation as a `Context.Service` class.
 *
 * **Details**
 *
 * The name appears in permission maps and explanations.
 *
 * **Gotchas**
 *
 * The name also identifies the service, so two relations with the same name
 * would answer for each other. `Permission.Service` throws when its rules use
 * both.
 *
 * **Example** (Answering a relation from a service)
 *
 * ```ts
 * import { Context, Effect } from "effect"
 * import { Condition, Relation } from "@jpowersdev/effect-permission"
 *
 * class UnitMembership extends Relation.Service<UnitMembership, string, string>()("unit:member") {}
 *
 * const { principal, resource } = Condition.refs<{ readonly id: string }, { readonly unitId: string }>()
 * const isMember = Condition.related(UnitMembership, principal.id, resource.unitId)
 *
 * class UnitsRepo extends Context.Service<UnitsRepo, {
 *   readonly isMember: (staffId: string, unitId: string) => Effect.Effect<boolean>
 * }>()("app/UnitsRepo") {}
 *
 * const UnitMembershipLive = UnitMembership.layer((staffId, unitId) =>
 *   UnitsRepo.use((units) => units.isMember(staffId, unitId))
 * )
 * const UnitMembershipTest = UnitMembership.layerMemory([["maya", "icu"]])
 * ```
 *
 * @stability experimental
 * @category constructors
 * @since 0.12.0
 */
export const Service =
  <Self, Subject, Object>() => <const Name extends string>(name: Name): ServiceClass<Self, Name, Subject, Object> => {
    /** @effect-diagnostics-next-line classSelfMismatch:off */
    class RelationService extends Context.Service<Self, Shape<Subject, Object>>()(
      // @effect-diagnostics-next-line deterministicKeys:off
      `@jpowersdev/effect-permission/Relation/${name}`
    ) {}

    const layer = <E, R>(
      has: (subject: Subject, object: Object) => Effect.Effect<boolean, E, R>
    ): Layer.Layer<Self, never, R> =>
      Effect.context<R>().pipe(
        Effect.map((context) => ({
          has: (subject: Subject, object: Object) =>
            has(subject, object).pipe(
              Effect.catch((error) =>
                Effect.logWarning(`Relation "${name}" lookup failed`, error).pipe(
                  Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
                )
              ),
              Effect.provideContext(context)
            )
        })),
        Layer.effect(RelationService)
      )

    const layerMemory = (facts: Iterable<readonly [subject: Subject, object: Object]>): Layer.Layer<Self> => {
      const objects = new Map<Subject, Set<Object>>()
      for (const [subject, object] of facts) {
        const related = objects.get(subject)
        if (related === undefined) objects.set(subject, new Set([object]))
        else related.add(object)
      }
      return Layer.succeed(RelationService, {
        has: (subject, object) => Effect.succeed(objects.get(subject)?.has(object) ?? false)
      })
    }

    return Object.assign(RelationService, {
      [TypeId]: { _Subject: (_: Subject) => _, _Object: (_: Object) => _ },
      identifier: name,
      layer,
      layerMemory
    }) as any
  }
