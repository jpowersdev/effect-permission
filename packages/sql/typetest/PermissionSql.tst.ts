import {
  type Authorizer,
  Condition,
  Permission,
  type PermissionError,
  type Principal
} from "@jpowersdev/effect-permission"
import { PermissionSql } from "@jpowersdev/effect-permission-sql"
import { Context, type Effect, type Layer, Schema } from "effect"
import type { SqlClient, Statement } from "effect/sql"
import { describe, expect, it } from "tstyche"

class Unit extends Schema.Class<Unit, { readonly brand: unique symbol }>("Unit")({
  id: Schema.String,
  hospitalId: Schema.String
}) {}

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<{ readonly hospitalId: string }>
>()("@jpowersdev/effect-permission-sql/typetest/PermissionSql.tst/CurrentPrincipal") {}

const UnitMembership = Condition.relation<string, string>("unit:member")

const UnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
  read: Condition.or(
    Condition.eq(unit.hospitalId, principal.attributes.hospitalId),
    Condition.related(UnitMembership, principal.subject.id, unit.id)
  )
}))

const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", () => ({
  status: Condition.always
}))

class Policy
  extends Permission.Service<Policy>()("@jpowersdev/effect-permission-sql/typetest/PermissionSql.tst/Policy", {
    principal: CurrentPrincipal,
    rules: [UnitRules, OpsRules]
  })
{}

class PermissionsSql extends PermissionSql.Service<PermissionsSql>()(
  "@jpowersdev/effect-permission-sql/typetest/PermissionSql.tst/PermissionsSql",
  {
    policy: Policy,
    tables: [PermissionSql.table(Unit, "unit", { hospitalId: "hospital_id" })],
    relations: [
      PermissionSql.relation(UnitMembership, {
        table: "profile_unit",
        subject: "profile_id",
        object: "unit_id"
      })
    ]
  }
) {}

declare const sqlPermissions: PermissionsSql["Service"]

describe("PermissionSql", () => {
  it("types split layerRelations and layer requirements without a cycle", () => {
    expect(PermissionsSql.layerRelations).type.toBe<
      Layer.Layer<Authorizer.Relations, never, SqlClient.SqlClient>
    >()
    expect(Policy.layer).type.toBe<Layer.Layer<Policy, never, Authorizer.Relations>>()
    expect(PermissionsSql.layer).type.toBe<Layer.Layer<PermissionsSql, never, Policy>>()

    expect(
      PermissionSql.make(Policy, {
        tables: [PermissionSql.table(Unit, "unit", { hospitalId: "hospital_id" })]
      })
    ).type.toBe<
      Effect.Effect<
        PermissionSql.Shape<CurrentPrincipal, typeof UnitRules | typeof OpsRules>,
        never,
        Policy
      >
    >()
  })

  it("types filter with principal-only R and rejects capability actions", () => {
    expect(sqlPermissions.filter("units:read")).type.toBe<
      Effect.Effect<Statement.Fragment, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(sqlPermissions.where(Condition.always, Unit)).type.toBe<Effect.Effect<Statement.Fragment>>()
    // @ts-expect-error Argument of type '"ops:status"' is not assignable to parameter of type '"units:read"'
    sqlPermissions.filter("ops:status")
  })
})
