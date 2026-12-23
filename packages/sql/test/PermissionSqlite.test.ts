import { SqliteClient } from "@effect/sql-sqlite-node"
import { assert, describe, it } from "@effect/vitest"
import { Condition, Permission, Principal, Relation } from "@jpowersdev/effect-permission"
import { PermissionSql } from "@jpowersdev/effect-permission-sql"
import { Context, Deferred, Effect, Fiber, Layer, Schema } from "effect"
import { Reactivity } from "effect/reactivity"
import * as SqlClient from "effect/sql/SqlClient"
import * as SqlSchema from "effect/sql/SqlSchema"
import * as Statement from "effect/sql/Statement"

class Unit extends Schema.Class<Unit, { readonly brand: unique symbol }>("Unit")({
  id: Schema.String,
  hospitalId: Schema.String
}) {}

interface Member {
  readonly homeHospitalId: string
  readonly isSuperAdmin: boolean
}

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member>
>()("@jpowersdev/effect-permission-sql/test/PermissionSqlite.test/CurrentPrincipal") {}

class UnitMembership extends Relation.Service<UnitMembership, string, string>()("unit:member") {}

class Policy
  extends Permission.Service<Policy>()("@jpowersdev/effect-permission-sql/test/PermissionSqlite.test/Policy", {
    principal: CurrentPrincipal,
    rules: [
      Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
        read: Condition.any([
          principal.attributes.isSuperAdmin,
          Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId),
          Condition.related(UnitMembership, principal.subject.id, unit.id)
        ])
      }))
    ]
  })
{}

const units = [
  Unit.make({ id: "u-1", hospitalId: "h-1" }),
  Unit.make({ id: "u-2", hospitalId: "h-2" }),
  Unit.make({ id: "u-3", hospitalId: "h-3" })
]

const principals = [
  Principal.make({ subject: "p-nurse", attributes: { homeHospitalId: "h-1", isSuperAdmin: false } }),
  Principal.make({ subject: "p-float", attributes: { homeHospitalId: "h-9", isSuperAdmin: false } }),
  Principal.make({ subject: "p-admin", attributes: { homeHospitalId: "h-9", isSuperAdmin: true } })
]

const Seeded = Layer.effectDiscard(Effect.gen(function*() {
  const sql = yield* SqlClient.SqlClient
  yield* sql`CREATE TABLE unit (id TEXT PRIMARY KEY, hospital_id TEXT NOT NULL)`
  yield* sql`CREATE TABLE profile_unit (profile_id TEXT NOT NULL, unit_id TEXT NOT NULL)`
  for (const unit of units) {
    yield* sql`INSERT INTO unit ${sql.insert({ id: unit.id, hospital_id: unit.hospitalId })}`
  }
  yield* sql`INSERT INTO profile_unit ${
    sql.insert([
      { profile_id: "p-nurse", unit_id: "u-2" },
      { profile_id: "p-float", unit_id: "u-3" }
    ])
  }`
}))

// Generator iterables verify PermissionSql materializes tables and relations once
function* makeTables() {
  yield PermissionSql.table(Unit, "unit", { hospitalId: "hospital_id" })
}

function* makeRelations() {
  yield PermissionSql.relation(UnitMembership, { table: "profile_unit", subject: "profile_id", object: "unit_id" })
}

class PermissionsSql extends PermissionSql.Service<PermissionsSql>()("test/PermissionsSql", {
  policy: Policy,
  tables: makeTables(),
  relations: makeRelations()
}) {}

const PolicyLive = Policy.layer.pipe(
  Layer.provide(PermissionsSql.layerRelations)
)

const TestLayer = PermissionsSql.layer.pipe(
  Layer.provideMerge(PolicyLive),
  Layer.provideMerge(Seeded),
  Layer.provideMerge(SqliteClient.layer({ filename: ":memory:" })),
  Layer.provide(Reactivity.layer)
)

const visibleUnitIds = Effect.gen(function*() {
  const sql = yield* SqlClient.SqlClient
  const permissionsSql = yield* PermissionsSql
  const visible = yield* permissionsSql.filter("units:read")
  const findIds = SqlSchema.findAll({
    Request: Schema.Void,
    Result: Schema.Struct({ id: Schema.String }),
    execute: () => sql`SELECT id FROM unit WHERE ${visible} ORDER BY id`
  })
  const rows = yield* findIds(undefined)
  return rows.map((row) => row.id)
})

// Runs an effect, recording the relation lookups it sends to the database
const lookups = Effect.fnUntraced(function*<A, E, R>(effect: Effect.Effect<A, E, R>) {
  const statements: Array<string> = []
  const result = yield* effect.pipe(
    Effect.provideService(Statement.CurrentTransformer, (self) =>
      Effect.sync(() => {
        const [text] = self.compile()
        if (text.includes("profile_unit")) statements.push(text)
        return self
      }))
  )
  return [result, statements.length] as const
})

const canRead = (principal: Principal.Principal<Member>, unit: Unit) =>
  Policy.use((policy) => policy.can("units:read", unit)).pipe(
    Effect.provideService(CurrentPrincipal, principal)
  )

describe("Permission with SQLite", () => {
  it.effect("returns only the rows the principal may see", () =>
    Effect.gen(function*() {
      const [nurse, float, admin] = principals
      const nurseIds = yield* visibleUnitIds.pipe(Effect.provideService(CurrentPrincipal, nurse))
      const floatIds = yield* visibleUnitIds.pipe(Effect.provideService(CurrentPrincipal, float))
      const adminIds = yield* visibleUnitIds.pipe(Effect.provideService(CurrentPrincipal, admin))
      const guestIds = yield* visibleUnitIds.pipe(Effect.provideService(CurrentPrincipal, Principal.guest))
      assert.deepStrictEqual(nurseIds, ["u-1", "u-2"])
      assert.deepStrictEqual(floatIds, ["u-3"])
      assert.deepStrictEqual(adminIds, ["u-1", "u-2", "u-3"])
      assert.deepStrictEqual(guestIds, [])
    }).pipe(Effect.provide(TestLayer)))

  it.effect("agrees with the single-record check, which looks relations up in SQL", () =>
    Effect.gen(function*() {
      for (const principal of principals) {
        const visible = yield* visibleUnitIds.pipe(Effect.provideService(CurrentPrincipal, principal))
        for (const unit of units) {
          const allowed = yield* Policy.use((policy) => policy.can("units:read", unit)).pipe(
            Effect.provideService(CurrentPrincipal, principal)
          )
          assert.strictEqual(
            allowed,
            visible.includes(unit.id),
            `${principal.subject.id} on ${unit.id}`
          )
        }
      }
    }).pipe(Effect.provide(TestLayer)))

  it.effect("batches the relation lookups of checks that run at the same time", () =>
    Effect.gen(function*() {
      // Each unit needs a relation lookup, since the float nurse's home hospital matches none
      const float = principals[1]
      const check = (unit: Unit) => canRead(float, unit)
      const concurrent = yield* lookups(Effect.forEach(units, check, { concurrency: "unbounded" }))
      assert.deepStrictEqual(concurrent, [[false, false, true], 1])
      const sequential = yield* lookups(Effect.forEach(units, check, { concurrency: 1 }))
      assert.deepStrictEqual(sequential, [[false, false, true], 3])
    }).pipe(Effect.provide(TestLayer)))

  it.effect("keeps a lookup inside a transaction apart from one outside it", () =>
    Effect.gen(function*() {
      const sql = yield* SqlClient.SqlClient
      const [nurse] = principals
      const oncology = units[2]
      const gate = yield* Deferred.make<void>()
      // Waits for the transaction's write, so both lookups are pending at once
      const outside = yield* Effect.forkChild(gate.pipe(Deferred.await, Effect.andThen(canRead(nurse, oncology))))
      const inside = yield* sql.withTransaction(Effect.gen(function*() {
        yield* sql`INSERT INTO profile_unit ${sql.insert({ profile_id: "p-nurse", unit_id: "u-3" })}`
        yield* Deferred.succeed(gate, undefined)
        // Rolls the write back
        const result = yield* canRead(nurse, oncology)
        return yield* Effect.fail(result)
      })).pipe(Effect.flip)
      assert.isTrue(inside)
      const outsideResult = yield* Fiber.join(outside)
      assert.isFalse(outsideResult)
    }).pipe(Effect.provide(TestLayer)))
})
