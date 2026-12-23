import { assert, describe, it } from "@effect/vitest"
import { Condition, Permission, Principal, Relation } from "@jpowersdev/effect-permission"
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

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member>
>()("@jpowersdev/effect-permission-sql/test/PermissionSql.test/CurrentPrincipal") {}

class UnitMembership extends Relation.Service<UnitMembership, string, string>()("unit:member") {}

const UnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
  read: Condition.any([
    principal.attributes.isSuperAdmin,
    Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId),
    Condition.related(UnitMembership, principal.subject.id, unit.id)
  ])
}))

class Policy extends Permission.Service<Policy>()("@jpowersdev/effect-permission-sql/test/PermissionSql.test/Policy", {
  principal: CurrentPrincipal,
  rules: [UnitRules]
}) {}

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
  Layer.provide(UnitMembership.layerMemory([["p-nurse", "u-1"]]))
)

const compile = (fragment: Statement.Fragment) => Statement.makeCompilerSqlite().compile(fragment, false)

const plan = (principal: typeof nurse) =>
  Policy.use((policy) => policy.plan("units:read")).pipe(Effect.provideService(CurrentPrincipal, principal))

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

  it.effect("compiles a view-bearing action plan to a row predicate and projects returned rows via policy.filter", () =>
    Effect.gen(function*() {
      const UnitSummary = Schema.TaggedStruct("UnitSummary", {
        id: Schema.String,
        name: Schema.String
      })
      const UnitAdminView = Schema.TaggedStruct("UnitAdmin", {
        id: Schema.String,
        hospitalId: Schema.String,
        name: Schema.String
      })
      class ViewPolicy extends Permission.Service<ViewPolicy>()(
        "@jpowersdev/effect-permission-sql/test/PermissionSql.test/ViewPolicy",
        {
          principal: CurrentPrincipal,
          rules: [
            Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
              read: {
                check: Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId),
                views: [
                  { schema: UnitAdminView, when: principal.attributes.isSuperAdmin },
                  { schema: UnitSummary, when: Condition.always }
                ]
              }
            }))
          ]
        }
      ) {}
      const viewPlan = yield* ViewPolicy.use((policy) => policy.plan("units:read")).pipe(
        Effect.provideService(CurrentPrincipal, nurse),
        Effect.provide(ViewPolicy.layer)
      )
      const fragment = yield* PermissionSql.where(viewPlan, UnitTable)
      assert.deepStrictEqual(compile(fragment), [`"unit"."hospital_id" = ?`, ["h-1"]])

      const rows = [Unit.make({ id: "u-1", hospitalId: "h-1", name: "ICU" })]
      const projected = yield* ViewPolicy.use((policy) => policy.filter("units:read", rows)).pipe(
        Effect.provideService(CurrentPrincipal, nurse),
        Effect.provide(ViewPolicy.layer)
      )
      assert.deepStrictEqual(projected, [{ _tag: "UnitSummary", id: "u-1", name: "ICU" }])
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

  it.effect("snapshots generator iterables in standalone PermissionSql.make so the effect can run repeatedly", () =>
    Effect.gen(function*() {
      function* genTables() {
        yield UnitTable
      }
      function* genRelations() {
        yield Memberships
      }
      const makeSql = PermissionSql.make(Policy, {
        tables: genTables(),
        relations: genRelations()
      })
      const first = yield* makeSql.pipe(
        Effect.flatMap((sql) => sql.filter("units:read")),
        Effect.provideService(CurrentPrincipal, nurse)
      )
      const second = yield* makeSql.pipe(
        Effect.flatMap((sql) => sql.filter("units:read")),
        Effect.provideService(CurrentPrincipal, nurse)
      )
      assert.deepStrictEqual(compile(first), compile(second))
      assert.include(compile(second)[0], "profile_unit")
    }).pipe(Effect.provide(TestLayer)))
})
