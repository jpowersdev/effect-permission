import { Condition, Permission, Principal, Relation } from "@jpowersdev/effect-permission"
import { Context, Schema } from "effect"

export class Unit extends Schema.Class<Unit, { readonly brand: unique symbol }>("Unit")({
  id: Schema.String,
  hospitalId: Schema.String,
  name: Schema.String
}) {}

export class SwapRequest extends Schema.Class<SwapRequest, { readonly brand: unique symbol }>("SwapRequest")({
  id: Schema.String,
  unitId: Schema.String,
  requesterId: Schema.String,
  recipientId: Schema.String,
  status: Schema.Literals(["pending", "accepted", "approved"])
}) {}

export interface Member {
  readonly homeHospitalId: string
  readonly isSuperAdmin: boolean
  readonly managesUnits: boolean
  readonly managesSwaps: boolean
  readonly isImpersonating: boolean
}

/** @effect-leakable-service */
export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member>
>()("@jpowersdev/effect-permission/test/utils/CurrentPrincipal") {}

export class UnitMembership extends Relation.Service<UnitMembership, string, string>()("unit:member") {}

export const UnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ principal, resource: unit }) => {
  const read = Condition.any([
    principal.attributes.isSuperAdmin,
    Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId),
    Condition.related(UnitMembership, principal.subject.id, unit.id)
  ])
  return {
    read,
    update: read.pipe(Condition.and(principal.attributes.managesUnits))
  }
})

export const SwapRules = Permission.resource(
  CurrentPrincipal,
  "swaps",
  SwapRequest,
  ({ principal, resource: swap }) => ({
    read: Condition.any([
      Condition.eq(swap.requesterId, principal.subject.id),
      Condition.eq(swap.recipientId, principal.subject.id),
      Condition.and(
        principal.attributes.managesSwaps,
        Condition.related(UnitMembership, principal.subject.id, swap.unitId)
      )
    ]),
    accept: Condition.and(
      Condition.eq(swap.recipientId, principal.subject.id),
      Condition.eq(swap.status, "pending")
    ),
    approve: {
      check: Condition.all([
        Condition.eq(swap.status, "accepted"),
        Condition.notEq(swap.requesterId, principal.subject.id),
        principal.attributes.managesSwaps,
        Condition.related(UnitMembership, principal.subject.id, swap.unitId)
      ]),
      // Support staff can look while impersonating, but not approve
      forbid: principal.attributes.isImpersonating
    }
  })
)

export class Policy extends Permission.Service<Policy>()("@jpowersdev/effect-permission/test/utils/Policy", {
  principal: CurrentPrincipal,
  rules: [UnitRules, SwapRules],
  aliases: {
    "swaps:respond": ["swaps:read", "swaps:accept"]
  }
}) {}

const member = (overrides: Partial<Member>): Member => ({
  homeHospitalId: "h-1",
  isSuperAdmin: false,
  managesUnits: false,
  managesSwaps: false,
  isImpersonating: false,
  ...overrides
})

export const nurse = Principal.make({ subject: "p-nurse", attributes: member({}) })
export const otherNurse = Principal.make({ subject: "p-other", attributes: member({ homeHospitalId: "h-2" }) })
export const manager = Principal.make({
  subject: "p-manager",
  attributes: member({ managesUnits: true, managesSwaps: true })
})
export const admin = Principal.make({
  subject: "p-admin",
  attributes: member({ homeHospitalId: "h-9", isSuperAdmin: true })
})

export const units = [
  Unit.make({ id: "u-1", hospitalId: "h-1", name: "ICU" }),
  Unit.make({ id: "u-2", hospitalId: "h-2", name: "Cardiology" }),
  Unit.make({ id: "u-3", hospitalId: "h-3", name: "Oncology" })
]

export const memberships: ReadonlyArray<readonly [string, string]> = [
  ["p-nurse", "u-2"],
  ["p-manager", "u-1"],
  ["p-other", "u-1"]
]

export const swap = (overrides: Partial<SwapRequest>): SwapRequest =>
  SwapRequest.make({
    id: "s-1",
    unitId: "u-1",
    requesterId: "p-other",
    recipientId: "p-nurse",
    status: "pending",
    ...overrides
  })
