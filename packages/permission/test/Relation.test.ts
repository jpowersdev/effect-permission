import { assert, describe, it } from "@effect/vitest"
import { Condition, Permission, Relation } from "@jpowersdev/effect-permission"
import { Context, Effect, Layer } from "effect"
import { CurrentPrincipal, Unit } from "./utils.ts"

class Membership extends Relation.Service<Membership, string, string>()("relation-test:member") {}

const isMember = (subject: string, object: string) => Membership.use((relation) => relation.has(subject, object))

describe("Relation", () => {
  it.effect("answers with a lookup that uses the layer's services", () =>
    Effect.gen(function*() {
      class Members extends Context.Service<Members, {
        readonly names: ReadonlyArray<string>
      }>()("@jpowersdev/effect-permission/test/Relation.test/Members") {}
      const layer = Membership.layer((subject, object) =>
        Effect.map(Members, ({ names }) => names.includes(`${subject}@${object}`))
      ).pipe(Layer.provide(Layer.succeed(Members, { names: ["maya@icu"] })))
      const member = yield* isMember("maya", "icu").pipe(Effect.provide(layer))
      const stranger = yield* isMember("maya", "er").pipe(Effect.provide(layer))
      assert.isTrue(member)
      assert.isFalse(stranger)
    }))

  it.effect("turns a failed lookup into PermissionUnavailable", () =>
    Effect.gen(function*() {
      const error = yield* isMember("maya", "icu").pipe(
        Effect.provide(Membership.layer(() => Effect.fail("database down"))),
        Effect.flip
      )
      assert.strictEqual(error._tag, "PermissionUnavailable")
    }))

  it.effect("answers from a list of pairs in memory", () =>
    Effect.gen(function*() {
      const layer = Membership.layerMemory([["maya", "icu"], ["maya", "er"]])
      const member = yield* isMember("maya", "er").pipe(Effect.provide(layer))
      const stranger = yield* isMember("sam", "icu").pipe(Effect.provide(layer))
      assert.isTrue(member)
      assert.isFalse(stranger)
    }))

  it("rejects a policy that uses two relations with the same name", () => {
    class SameName extends Relation.Service<SameName, string, string>()("relation-test:member") {}
    assert.throws(
      () =>
        Permission.Service<any>()("test/SameNamePolicy", {
          principal: CurrentPrincipal,
          rules: [
            Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
              read: Condition.related(Membership, principal.subject.id, unit.id),
              update: {
                check: Condition.always,
                forbid: Condition.not(Condition.related(SameName, principal.subject.id, unit.id))
              }
            }))
          ]
        }),
      /two relations are named "relation-test:member"/
    )
  })
})
