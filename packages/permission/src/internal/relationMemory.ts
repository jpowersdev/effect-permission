import * as Context from "effect/Context"
import * as Duration from "effect/Duration"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import type * as PermissionError from "../PermissionError.ts"
import type * as Relation from "../Relation.ts"

type Answer = Effect.Effect<boolean, PermissionError.PermissionUnavailable>

// Keyed by the relation's service instance, then subject, then object
type Memory = Map<Relation.Shape<any, any>, Map<unknown, Map<unknown, Answer>>>

/**
 * The relation answers of the current policy call, or `undefined` outside one.
 *
 * @internal
 */
export const CurrentMemory = Context.Reference<Memory | undefined>(
  "@jpowersdev/effect-permission/internal/relationMemory/CurrentMemory",
  { defaultValue: () => undefined }
)

const getOrMake = <K, V>(map: Map<K, V>, key: K, make: () => V): V => {
  const existing = map.get(key)
  if (existing !== undefined) return existing
  const value = make()
  map.set(key, value)
  return value
}

/**
 * Makes each run of a policy method remember its own relation answers.
 *
 * @internal
 */
export const remember =
  <Args extends Array<any>, A, E, R>(method: (...args: Args) => Effect.Effect<A, E, R>) =>
  (...args: Args): Effect.Effect<A, E, R> =>
    Effect.suspend(() => Effect.provideService(method(...args), CurrentMemory, new Map()))

/**
 * Asks a relation, reusing the current policy call's answer when it has one.
 * Failed lookups are not remembered.
 *
 * @internal
 */
export const ask = <Subject, Object>(
  relation: Relation.Shape<Subject, Object>,
  subject: Subject,
  object: Object
): Answer =>
  Effect.flatMap(CurrentMemory, (memory) => {
    if (memory === undefined) return relation.has(subject, object)
    const subjects = getOrMake(memory, relation, () => new Map<unknown, Map<unknown, Answer>>())
    const answers = getOrMake(subjects, subject, () => new Map<unknown, Answer>())
    const known = answers.get(object)
    if (known !== undefined) return known
    return relation.has(subject, object).pipe(
      Effect.cachedWithTTL((exit) => Exit.isSuccess(exit) ? Duration.infinity : Duration.zero),
      // Another fiber may have asked in the meantime, so keep the first
      Effect.flatMap((answer) => getOrMake(answers, object, () => answer))
    )
  })
