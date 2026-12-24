import { assert, describe, it } from "@effect/vitest"
import { Authorizer, Condition, Permission, Principal, Relation } from "@jpowersdev/effect-permission"
import { Context, Effect, Layer, Schema } from "effect"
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

  describe("within a policy", () => {
    class Shift extends Schema.Class<Shift, { readonly brand: unique symbol }>("Shift")({
      id: Schema.String,
      unitId: Schema.String
    }) {}

    class ShiftPolicy extends Permission.Service<ShiftPolicy>()("test/Relation/ShiftPolicy", {
      principal: CurrentPrincipal,
      rules: [
        Permission.resource(CurrentPrincipal, "shifts", Shift, ({ principal, resource: shift }) => {
          const member = Condition.related(Membership, principal.subject.id, shift.unitId)
          return { read: member, claim: member }
        })
      ]
    }) {}

    const icu1 = Shift.make({ id: "1", unitId: "icu" })
    const icu2 = Shift.make({ id: "2", unitId: "icu" })
    const er = Shift.make({ id: "3", unitId: "er" })

    const maya = Effect.provideService(
      CurrentPrincipal,
      Principal.make({
        subject: "maya",
        attributes: {
          homeHospitalId: "h1",
          isSuperAdmin: false,
          managesUnits: false,
          managesSwaps: false,
          isImpersonating: false
        }
      })
    )

    it.effect("asks about each pair once per call, even concurrently", () => {
      const asked: Array<string> = []
      const layer = Membership.layer((subject, object) =>
        Effect.sync(() => asked.push(`${subject}@${object}`)).pipe(
          Effect.andThen(Effect.yieldNow),
          Effect.as(object === "icu")
        )
      )
      return Effect.gen(function*() {
        const policy = yield* ShiftPolicy
        const visible = yield* policy.filter("shifts:read", [icu1, er, icu2], { concurrency: "unbounded" })
        assert.deepStrictEqual(visible, [icu1, icu2])
        assert.deepStrictEqual(asked, ["maya@icu", "maya@er"])

        asked.length = 0
        const actions = yield* policy.allowedOn("shifts", icu1)
        assert.deepStrictEqual(actions, ["shifts:read", "shifts:claim"])
        assert.deepStrictEqual(asked, ["maya@icu"])

        asked.length = 0
        const each = yield* policy.allowedOnEach("shifts", [icu1, er, icu2])
        assert.deepStrictEqual(each, [actions, [], actions])
        assert.deepStrictEqual(asked, ["maya@icu", "maya@er"])
      }).pipe(maya, Effect.provide(ShiftPolicy.layer.pipe(Layer.provide(layer))))
    })

    it.effect("asks again on the next run, so a removed member loses access", () => {
      let member = true
      const layer = Membership.layer(() => Effect.sync(() => member))
      return Effect.gen(function*() {
        const policy = yield* ShiftPolicy
        const canRead = policy.can("shifts:read", icu1)
        const before = yield* canRead
        member = false
        const after = yield* canRead
        assert.isTrue(before)
        assert.isFalse(after)
      }).pipe(maya, Effect.provide(ShiftPolicy.layer.pipe(Layer.provide(layer))))
    })

    it.effect("asks again from a policy that was built during another policy's call", () => {
      let member = true
      const shifts = ShiftPolicy.layer.pipe(Layer.provide(Membership.layer(() => Effect.sync(() => member))))
      let built: ShiftPolicy["Service"] | undefined
      class Outer extends Permission.Service<Outer>()("test/Relation/Outer", {
        principal: CurrentPrincipal,
        rules: [
          Permission.capabilities(CurrentPrincipal, "outer", () => ({
            build: Condition.custom("builds a policy", () =>
              ShiftPolicy.pipe(
                Effect.provide(shifts),
                Effect.map((policy) => {
                  built = policy
                  return true
                })
              ))
          }))
        ]
      }) {}
      return Effect.gen(function*() {
        const outer = yield* Outer
        yield* outer.require("outer:build")
        const before = yield* built!.can("shifts:read", icu1)
        member = false
        const after = yield* built!.can("shifts:read", icu1)
        assert.isTrue(before)
        assert.isFalse(after)
      }).pipe(maya, Effect.provide(Outer.layer))
    })

    it.effect("does not remember a failed lookup", () => {
      let attempts = 0
      const relation = Membership.layer(() =>
        Effect.suspend(() => ++attempts === 1 ? Effect.fail("database down") : Effect.succeed(true))
      )
      const retrying = Layer.effect(
        Authorizer.Authorizer,
        Authorizer.Authorizer.pipe(Effect.map((base) => ({
          check: (request: Authorizer.Request) => Effect.retry(base.check(request), { times: 1 }),
          plan: base.plan
        })))
      ).pipe(Layer.provide(Authorizer.layer(ShiftPolicy)), Layer.provide(relation))
      return Effect.gen(function*() {
        const policy = yield* ShiftPolicy
        const allowed = yield* policy.can("shifts:read", icu1)
        assert.isTrue(allowed)
        assert.strictEqual(attempts, 2)
      }).pipe(maya, Effect.provide(ShiftPolicy.fromAuthorizer(retrying)))
    })
  })
})
