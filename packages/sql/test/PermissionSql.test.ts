import { assert, describe, it } from "@effect/vitest"
import { Authorizer, Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { PermissionSql } from "@jpowersdev/effect-permission-sql"
import { Context, Effect, Exit, Layer, Schema } from "effect"
import * as Statement from "effect/sql/Statement"

class Unit extends Schema.Class<Unit, { readonly brand: unique symbol }>("Unit")({
  id: Schema.String,
  hospitalId: Schema.String,
  name: Schema.String
}) {}

interface Member {
  readonly homeHospitalId: string
  readonly isSuperAdmin: boolean
}

class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member>
>()("@jpowersdev/effect-permission-sql/test/PermissionSql.test/CurrentPrincipal") {}

const UnitMembership = Condition.relation<string, string>("unit:member")

const UnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
  read: Condition.any([
    principal.attributes.isSuperAdmin,
    Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId),
    Condition.related(UnitMembership, principal.subject.id, unit.id)
  ])
}))

const Policy = Permission.policy(CurrentPrincipal, {
  rules: [UnitRules]
})

const nurse = Principal.make({
  subject: "p-nurse",
  attributes: { homeHospitalId: "h-1", isSuperAdmin: false }
})
const admin = Principal.make({
  subject: "p-admin",
  attributes: { homeHospitalId: "h-1", isSuperAdmin: true }
})

const UnitTable = PermissionSql.table(Unit, "unit", { hospitalId: "hospital_id" })
const Memberships = PermissionSql.relation(UnitMembership, {
  table: "profile_unit",
  subject: "profile_id",
  object: "unit_id"
})

const TestLayer = Policy.layer.pipe(
  Layer.provide(Authorizer.layerRelationsMemory([UnitMembership.of("p-nurse", "u-1")]))
)

const compile = (fragment: Statement.Fragment) => Statement.makeCompilerSqlite().compile(fragment, false)

const plan = (principal: typeof nurse) =>
  Policy.plan("units:read").pipe(Effect.provideService(CurrentPrincipal, principal))

describe("PermissionSql", () => {
  it.effect("compiles a plan into a qualified, parameterized fragment", () =>
    Effect.gen(function*() {
      const nursePlan = yield* plan(nurse)
      const fragment = yield* PermissionSql.where(nursePlan, UnitTable, { relations: [Memberships] })
      assert.deepStrictEqual(compile(fragment), [
        `("unit"."hospital_id" = ? OR EXISTS (SELECT 1 FROM "profile_unit" AS "permission_relation_0" WHERE "permission_relation_0"."profile_id" = ? AND "permission_relation_0"."unit_id" = "unit"."id"))`,
        ["h-1", "p-nurse"]
      ])
    }).pipe(Effect.provide(TestLayer)))

  it.effect("compiles an unconditional plan to 1=1", () =>
    Effect.gen(function*() {
      const adminPlan = yield* plan(admin)
      const fragment = yield* PermissionSql.where(adminPlan, UnitTable)
      assert.deepStrictEqual(compile(fragment), ["1=1", []])
    }).pipe(Effect.provide(TestLayer)))

  it.effect("denies by default when nothing can match", () =>
    Effect.gen(function*() {
      const neverFrag = yield* PermissionSql.where(Condition.never, UnitTable)
      const emptyOrFrag = yield* PermissionSql.where(Condition.any([]), UnitTable)
      assert.deepStrictEqual(compile(neverFrag), ["1=0", []])
      assert.deepStrictEqual(compile(emptyOrFrag), ["1=0", []])
      const { resource } = Condition.refs<unknown, Unit>()
      const emptyOneOfFrag = yield* PermissionSql.where(Condition.oneOf(resource.id, []), UnitTable)
      assert.deepStrictEqual(compile(emptyOneOfFrag), [
        "1=0",
        []
      ])
    }))

  it.effect("compiles a piped chain as a single flat SQL conjunction", () =>
    Effect.gen(function*() {
      const { resource } = Condition.refs<unknown, Unit>()
      const piped = Condition.eq(resource.hospitalId, "h-1").pipe(
        Condition.and(Condition.eq(resource.name, "ICU")),
        Condition.and(Condition.notEq(resource.id, "u-0"))
      )
      const fragment = yield* PermissionSql.where(piped, UnitTable)
      assert.deepStrictEqual(compile(fragment), [
        `("unit"."hospital_id" = ? AND "unit"."name" = ? AND "unit"."id" <> ?)`,
        ["h-1", "ICU", "u-0"]
      ])
    }))

  it.effect("refuses to compile custom conditions and principal references", () =>
    Effect.gen(function*() {
      const rules = Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource }) => ({
        audit: Condition.custom("audit", () => Effect.succeed(true)),
        raw: Condition.eq(resource.hospitalId, principal.attributes.homeHospitalId)
      }))
      for (const action of ["units:audit", "units:raw"]) {
        const exit = yield* rules.actions.get(action)!.check.pipe(PermissionSql.where(UnitTable), Effect.exit)
        assert.isTrue(Exit.hasDies(exit), action)
      }
    }))

  it.effect("supports data-last where in a pipeline", () =>
    Effect.gen(function*() {
      const fragment = yield* plan(nurse).pipe(
        Effect.flatMap(PermissionSql.where(UnitTable, { relations: [Memberships] }))
      )
      assert.deepStrictEqual(compile(fragment), [
        `("unit"."hospital_id" = ? OR EXISTS (SELECT 1 FROM "profile_unit" AS "permission_relation_0" WHERE "permission_relation_0"."profile_id" = ? AND "permission_relation_0"."unit_id" = "unit"."id"))`,
        ["h-1", "p-nurse"]
      ])
    }).pipe(Effect.provide(TestLayer)))
})
