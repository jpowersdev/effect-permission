import { assert, describe, it } from "@effect/vitest"
import { Authorizer, Condition, Permission, type PermissionError, Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, Layer, pipe, Schema } from "effect"
import {
  admin,
  CurrentPrincipal,
  manager,
  type Member,
  memberships,
  nurse,
  Permissions,
  swap,
  Unit,
  units
} from "./utils.ts"

const TestLayer = Permissions.layer.pipe(Layer.provide(Authorizer.layerRelationsMemory(memberships)))

const as =
  (principal: Principal.Principal<Member>) =>
  <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>): Effect.Effect<A, E> =>
    effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(TestLayer))

const denial = <A>(effect: Effect.Effect<A, PermissionError.PermissionError>) =>
  Effect.flip(effect).pipe(
    Effect.map((error) => error._tag === "PermissionDenied" ? `${error._tag}:${error.reason}` : error._tag)
  )

describe("Permission", () => {
  describe("require", () => {
    it.effect("allows through attributes, relations, or a super-admin flag", () =>
      Effect.gen(function*() {
        const [u1, u2, u3] = units
        const r1 = yield* Permissions.require("units:read", u1).pipe(as(nurse))
        const r2 = yield* Permissions.require("units:read", u2).pipe(as(nurse))
        const d3 = yield* denial(Permissions.require("units:read", u3).pipe(as(nurse)))
        const r3 = yield* Permissions.require("units:read", u3).pipe(as(admin))
        assert.strictEqual(r1, u1) // home hospital
        assert.strictEqual(r2, u2) // unit membership
        assert.strictEqual(d3, "PermissionDenied:NoPermission")
        assert.strictEqual(r3, u3)
      }))

    it.effect("denies guests and allows the system", () =>
      Effect.gen(function*() {
        const [u1] = units
        const guestDenial = yield* denial(Permissions.require("units:read", u1).pipe(as(Principal.guest)))
        const systemAllowed = yield* Permissions.require("units:read", u1).pipe(as(Principal.system("nightly-sync")))
        assert.strictEqual(guestDenial, "Unauthenticated")
        assert.strictEqual(systemAllowed, u1)
      }))

    it.effect("lets forbid override check", () =>
      Effect.gen(function*() {
        const accepted = swap({ status: "accepted" })
        yield* Permissions.require("swaps:approve", accepted).pipe(as(manager))
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const result = yield* denial(Permissions.require("swaps:approve", accepted).pipe(as(impersonating)))
        assert.strictEqual(result, "PermissionDenied:Forbidden")
      }))

    it.effect("applies typed limits, expanded through aliases", () =>
      Effect.gen(function*() {
        const viaText = Permissions.limit(nurse, ["swaps:respond"])
        yield* Permissions.require("swaps:accept", swap({})).pipe(as(viaText))
        const nurseLimit = yield* denial(Permissions.require("units:read", units[0]).pipe(as(viaText)))
        assert.strictEqual(nurseLimit, "PermissionDenied:Limit")
        const managerViaText = pipe(manager, Permissions.limit(["swaps:respond"]))
        const managerLimit = yield* denial(
          Permissions.require("swaps:approve", swap({ status: "accepted" })).pipe(as(managerViaText))
        )
        assert.strictEqual(managerLimit, "PermissionDenied:Limit")
      }))
  })

  describe("can, decide, and canAny", () => {
    it.effect("returns boolean from can and full Decision from decide", () =>
      Effect.gen(function*() {
        const allowed = yield* Permissions.can("units:read", units[0]).pipe(as(nurse))
        const denied = yield* Permissions.can("units:read", units[2]).pipe(as(nurse))
        const decision = yield* Permissions.decide("units:read", units[2]).pipe(as(nurse))
        assert.isTrue(allowed)
        assert.isFalse(denied)
        assert.deepStrictEqual(decision, Authorizer.deny("units:read", "NoPermission"))
      }))

    it.effect("checks whether a principal could perform an action at all via canAny", () =>
      Effect.gen(function*() {
        const nurseCanUpdate = yield* Permissions.canAny("units:update").pipe(as(nurse))
        const managerCanUpdate = yield* Permissions.canAny("units:update").pipe(as(manager))
        const guestCanRead = yield* Permissions.canAny("units:read").pipe(as(Principal.guest))
        assert.isFalse(nurseCanUpdate)
        assert.isTrue(managerCanUpdate)
        assert.isFalse(guestCanRead)
      }))
  })

  describe("guard", () => {
    it.effect("runs the guarded effect only when allowed", () =>
      Effect.gen(function*() {
        let calls = 0
        const effect = Effect.sync(() => {
          calls++
          return "ran"
        })

        const allowed = yield* effect.pipe(Permissions.guard("units:read", units[0]), as(nurse))
        assert.strictEqual(allowed, "ran")
        assert.strictEqual(calls, 1)

        const denied = yield* denial(effect.pipe(Permissions.guard("units:read", units[2]), as(nurse)))
        assert.strictEqual(denied, "PermissionDenied:NoPermission")
        assert.strictEqual(calls, 1)
      }))
  })

  describe("filter and plan", () => {
    it.effect("filters an iterable of resources in memory", () =>
      Effect.gen(function*() {
        const visible = yield* Permissions.filter("units:read", units).pipe(as(nurse))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
      }))

    it.effect("plans the simplified condition a resource must satisfy", () =>
      Effect.gen(function*() {
        const condition = yield* Permissions.plan("units:read").pipe(as(nurse))
        const visible = yield* Effect.filter(units, (unit) =>
          Condition.evaluate(condition, {
            principal: undefined,
            resource: unit,
            related: (_relation, subject, object) =>
              Effect.succeed(memberships.some((m) => m.subject === subject && m.object === object))
          }))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
        const adminPlan = yield* Permissions.plan("units:read").pipe(as(admin))
        assert.isTrue(Condition.isAlways(adminPlan))
      }))

    it.effect("returns never when the principal could never pass", () =>
      Effect.gen(function*() {
        const nurseUpdate = yield* Permissions.plan("units:update").pipe(as(nurse))
        const guestRead = yield* Permissions.plan("units:read").pipe(as(Principal.guest))
        assert.isTrue(Condition.isNever(nurseUpdate))
        assert.isTrue(Condition.isNever(guestRead))
      }))
  })

  describe("lazy attributes", () => {
    interface LazyMember {
      readonly isSuperAdmin: boolean
      readonly homeHospitalId: Principal.Lazy<string>
    }

    class LazyPrincipal extends Context.Service<
      LazyPrincipal,
      Principal.Principal<LazyMember>
    >()("@jpowersdev/effect-permission/test/Permission.test/LazyPrincipal") {}

    const LazyPermissions = Permission.make(LazyPrincipal, {
      rules: [
        Permission.resource(LazyPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
          read: Condition.or(
            principal.attributes.isSuperAdmin,
            Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId)
          )
        }))
      ]
    })

    const signIn = <E>(isSuperAdmin: boolean, homeHospitalId: Effect.Effect<string, E>) => {
      const loads = { count: 0 }
      const principal = Principal.make({
        subject: "p-1",
        attributes: {
          isSuperAdmin,
          homeHospitalId: Principal.lazy(Effect.suspend(() => {
            loads.count++
            return homeHospitalId
          }))
        }
      })
      const run = <A, E2>(effect: Effect.Effect<A, E2, LazyPrincipal | Authorizer.Authorizer>) =>
        effect.pipe(Effect.provideService(LazyPrincipal, principal), Effect.provide(LazyPermissions.layer))
      return { principal, loads, run }
    }

    it.effect("loads an attribute once per principal, and only for rules that reach it", () =>
      Effect.gen(function*() {
        const [u1, u2] = units
        const admin = signIn(true, Effect.succeed("h-9"))
        yield* admin.run(LazyPermissions.require("units:read", u2))
        const adminPlan = yield* admin.run(LazyPermissions.plan("units:read"))
        assert.isTrue(Condition.isAlways(adminPlan))
        assert.strictEqual(admin.loads.count, 0)

        const nurse = signIn(false, Effect.succeed("h-1"))
        yield* nurse.run(LazyPermissions.require("units:read", u1))
        const nurseDenial = yield* denial(nurse.run(LazyPermissions.require("units:read", u2)))
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
        const plan = yield* nurse.run(LazyPermissions.plan("units:read"))
        assert.strictEqual(plan._tag === "Compare" && plan.right, "h-1")
        const homeHospitalId = yield* nurse.principal.attributes.homeHospitalId
        assert.strictEqual(homeHospitalId, "h-1")
        assert.strictEqual(nurse.loads.count, 1)
      }))

    it.effect("fails with PermissionUnavailable when an attribute can't load", () =>
      Effect.gen(function*() {
        const nurse = signIn(false, Effect.fail("database down"))
        const requireDenial = yield* denial(nurse.run(LazyPermissions.require("units:read", units[0])))
        assert.strictEqual(requireDenial, "PermissionUnavailable")
        const planDenial = yield* denial(nurse.run(LazyPermissions.plan("units:read")))
        assert.strictEqual(planDenial, "PermissionUnavailable")
        assert.strictEqual(nurse.loads.count, 1)
      }))
  })

  describe("rule validation", () => {
    it("rejects empty resource or action names", () => {
      assert.throws(
        () => Permission.resource(CurrentPrincipal, "", Unit, () => ({ read: Condition.always })),
        /name must not be empty/
      )
      assert.throws(
        () => Permission.actions(CurrentPrincipal, "ops", () => ({ "": Condition.always })),
        /action key under "ops" must not be empty/
      )
    })

    it("rejects duplicate action names across rule sets", () => {
      const a = Permission.resource(CurrentPrincipal, "units", Unit, () => ({ read: Condition.always }))
      const b = Permission.resource(CurrentPrincipal, "units", Unit, () => ({ read: Condition.always }))
      assert.throws(
        () => Permission.make(CurrentPrincipal, { rules: [a, b] }),
        /declared twice/
      )
    })
  })

  describe("resource-less rules", () => {
    const OpsGrant = Condition.relation<string, string>("ops:grant")

    const OpsRules = Permission.actions(CurrentPrincipal, "ops", ({ principal }) => {
      const diagnostics = principal.attributes.isSuperAdmin
      return {
        diagnostics,
        "bust-cache": {
          check: diagnostics,
          forbid: principal.attributes.isImpersonating
        },
        deploy: Condition.related(OpsGrant, principal.subject.id, "prod")
      }
    })

    const OpsPermissions = Permission.make(CurrentPrincipal, {
      rules: [OpsRules],
      aliases: {
        "ops:readonly": ["ops:diagnostics"]
      }
    })

    const OpsLayer = OpsPermissions.layer.pipe(
      Layer.provide(Authorizer.layerRelationsMemory([OpsGrant.of("p-manager", "prod")]))
    )

    const asOps =
      (principal: Principal.Principal<Member>) =>
      <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>): Effect.Effect<A, E> =>
        effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(OpsLayer))

    it.effect("checks and guards capabilities with a single action argument", () =>
      Effect.gen(function*() {
        const adminCan = yield* OpsPermissions.can("ops:diagnostics").pipe(asOps(admin))
        const nurseCan = yield* OpsPermissions.can("ops:diagnostics").pipe(asOps(nurse))
        const nurseDecision = yield* OpsPermissions.decide("ops:diagnostics").pipe(asOps(nurse))
        assert.isTrue(adminCan)
        assert.isFalse(nurseCan)
        assert.deepStrictEqual(nurseDecision, Authorizer.deny("ops:diagnostics", "NoPermission"))

        const allowed = yield* OpsPermissions.require("ops:bust-cache").pipe(asOps(admin))
        assert.isUndefined(allowed)
        const guarded = yield* Effect.succeed("busted").pipe(OpsPermissions.guard("ops:bust-cache"), asOps(admin))
        assert.strictEqual(guarded, "busted")
        const nurseDenial = yield* denial(
          Effect.succeed("busted").pipe(OpsPermissions.guard("ops:bust-cache"), asOps(nurse))
        )
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
      }))

    it.effect("evaluates relations during plan/canAny for resource-less actions", () =>
      Effect.gen(function*() {
        // Manager has the OpsGrant relation, nurse does not
        const managerCanDeploy = yield* OpsPermissions.canAny("ops:deploy").pipe(asOps(manager))
        const nurseCanDeploy = yield* OpsPermissions.canAny("ops:deploy").pipe(asOps(nurse))
        assert.isTrue(managerCanDeploy)
        assert.isFalse(nurseCanDeploy)
      }))

    it.effect("enforces forbid, limits, guest, and system on resource-less rules", () =>
      Effect.gen(function*() {
        const impersonating = Principal.make({
          subject: admin.subject,
          attributes: { ...admin.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(OpsPermissions.require("ops:bust-cache").pipe(asOps(impersonating)))
        assert.strictEqual(forbidden, "PermissionDenied:Forbidden")

        const limited = OpsPermissions.limit(admin, ["ops:readonly"])
        yield* OpsPermissions.require("ops:diagnostics").pipe(asOps(limited))
        const limitDenial = yield* denial(OpsPermissions.require("ops:bust-cache").pipe(asOps(limited)))
        assert.strictEqual(limitDenial, "PermissionDenied:Limit")

        const guestDenial = yield* denial(OpsPermissions.require("ops:diagnostics").pipe(asOps(Principal.guest)))
        assert.strictEqual(guestDenial, "Unauthenticated")
        yield* OpsPermissions.require("ops:bust-cache").pipe(asOps(Principal.system("cron")))
      }))
  })

  describe("scoped and tenant-scoped RBAC", () => {
    it.effect("applies a shared base scope and forbid across all actions of a scoped resource", () =>
      Effect.gen(function*() {
        const HospitalOwned = Schema.Struct({ hospitalId: Schema.String })
        const HospitalPermission = Permission.scoped(
          CurrentPrincipal,
          HospitalOwned,
          ({ principal, resource }) => ({
            check: Condition.eq(resource.hospitalId, principal.attributes.homeHospitalId),
            forbid: principal.attributes.isImpersonating
          })
        )
        const ScopedUnitRules = HospitalPermission.resource("units", Unit, ({ principal }) => ({
          read: Condition.always,
          update: principal.attributes.managesUnits
        }))
        const ScopedPermissions = Permission.make(CurrentPrincipal, { rules: [ScopedUnitRules] })
        const run =
          (principal: Principal.Principal<Member>) =>
          <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(ScopedPermissions.layer))

        // Same hospital allowed, other hospital denied automatically
        yield* ScopedPermissions.require("units:read", units[0]).pipe(run(nurse))
        const crossTenant = yield* denial(ScopedPermissions.require("units:read", units[1]).pipe(run(nurse)))
        assert.strictEqual(crossTenant, "PermissionDenied:NoPermission")

        // Action rule still applies on top of the scope
        const nonManager = yield* denial(ScopedPermissions.require("units:update", units[0]).pipe(run(nurse)))
        assert.strictEqual(nonManager, "PermissionDenied:NoPermission")
        yield* ScopedPermissions.require("units:update", units[0]).pipe(run(manager))

        // Base forbid applies across actions
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(ScopedPermissions.require("units:read", units[0]).pipe(run(impersonating)))
        assert.strictEqual(forbidden, "PermissionDenied:Forbidden")
      }))

    it.effect("supports per-tenant roles across multiple tenants with lazy role buckets", () =>
      Effect.gen(function*() {
        class Connection extends Schema.Class<Connection, { readonly brand: unique symbol }>("Connection")({
          id: Schema.String,
          name: Schema.String
        }) {}

        interface Staff {
          readonly isSuperAdmin: boolean
          readonly rolesByConnection: Principal.Lazy<{
            readonly admin: ReadonlyArray<string>
            readonly viewer: ReadonlyArray<string>
          }>
        }

        class StaffPrincipal extends Context.Service<
          StaffPrincipal,
          Principal.Principal<Staff>
        >()("@jpowersdev/effect-permission/test/Permission.test/StaffPrincipal") {}

        const ConnectionRules = Permission.resource(
          StaffPrincipal,
          "connections",
          Connection,
          ({ principal, resource: conn }) => ({
            read: Condition.or(
              principal.attributes.isSuperAdmin,
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.viewer),
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.admin)
            ),
            update: Condition.or(
              principal.attributes.isSuperAdmin,
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.admin)
            )
          })
        )
        const StaffPermissions = Permission.make(StaffPrincipal, { rules: [ConnectionRules] })

        const connA = Connection.make({ id: "conn-a", name: "North EHR" })
        const connB = Connection.make({ id: "conn-b", name: "South EHR" })
        const connC = Connection.make({ id: "conn-c", name: "West EHR" })

        const runAs =
          (principal: Principal.Principal<Staff>) =>
          <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(StaffPrincipal, principal), Effect.provide(StaffPermissions.layer))

        // Admin in conn-a, viewer in conn-b, no access to conn-c
        const mixedStaff = Principal.make({
          subject: "staff-1",
          attributes: {
            isSuperAdmin: false,
            rolesByConnection: Principal.lazy(Effect.succeed({ admin: ["conn-a"], viewer: ["conn-b"] }))
          }
        })

        // Can read both A and B, denied on C
        const readable = yield* StaffPermissions.filter("connections:read", [connA, connB, connC]).pipe(
          runAs(mixedStaff)
        )
        assert.deepStrictEqual(readable.map((c) => c.id), ["conn-a", "conn-b"])

        // Can update A, denied on B (viewer only)
        yield* StaffPermissions.require("connections:update", connA).pipe(runAs(mixedStaff))
        const viewerUpdate = yield* denial(
          StaffPermissions.require("connections:update", connB).pipe(runAs(mixedStaff))
        )
        assert.strictEqual(viewerUpdate, "PermissionDenied:NoPermission")

        // Viewer-only user is rejected at plan/canAny before loading any connection
        const viewerOnly = Principal.make({
          subject: "staff-2",
          attributes: {
            isSuperAdmin: false,
            rolesByConnection: Principal.lazy(Effect.succeed({ admin: [], viewer: ["conn-b"] }))
          }
        })
        const canUpdateAny = yield* StaffPermissions.canAny("connections:update").pipe(runAs(viewerOnly))
        assert.isFalse(canUpdateAny)

        // Super-admin short-circuits before loading rolesByConnection
        let loads = 0
        const superAdmin = Principal.make({
          subject: "staff-admin",
          attributes: {
            isSuperAdmin: true,
            rolesByConnection: Principal.lazy(Effect.sync(() => {
              loads++
              return { admin: [], viewer: [] }
            }))
          }
        })
        yield* StaffPermissions.require("connections:update", connC).pipe(runAs(superAdmin))
        assert.strictEqual(loads, 0)
      }))
  })

  describe("introspection", () => {
    it("describes actions, relations, custom checks, and aliases as a Schema-validated PermissionMap", () => {
      const map = Permission.describe(Permissions, {
        app: "hospital-api",
        description: "Shift swap and unit authorization rules."
      })
      assert.strictEqual(map.version, "1")
      assert.strictEqual(map.app, "hospital-api")
      assert.deepStrictEqual(map.actions.map((a) => a.name), [
        "units:read",
        "units:update",
        "swaps:read",
        "swaps:accept",
        "swaps:approve"
      ])
      assert.strictEqual(map.actions[0].resource, "Unit")
      assert.deepStrictEqual(map.actions[0].relations, ["unit:member"])
      assert.isUndefined(map.actions[3].relations)
      assert.strictEqual(map.actions[4].forbid, "caller.isImpersonating")
      assert.deepStrictEqual(map.aliases, { "swaps:respond": ["swaps:read", "swaps:accept"] })

      const json = Permission.format(map, { format: "json" })
      const decoded = Schema.decodeSync(Schema.fromJsonString(Permission.PermissionMap))(json)
      assert.deepStrictEqual(decoded, map)

      const jsonSchema = Schema.toJsonSchemaDocument(Permission.PermissionMap)
      assert.strictEqual(jsonSchema.dialect, "draft-2020-12")
    })

    it("extracts customChecks from custom conditions in Permission.describe", () => {
      const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, () => ({
        audit: Condition.custom("audit-window", () => Effect.succeed(true))
      }))
      const CustomPermissions = Permission.make(CurrentPrincipal, { rules: [CustomRules] })
      const map = Permission.describe(CustomPermissions)
      assert.deepStrictEqual(map.actions[0].customChecks, ["audit-window"])
    })

    it("formats permission maps as indented trees in text and Markdown", () => {
      const text = Permission.format(Permissions)
      assert.include(text, "Actions\n  units:read (Unit)")
      assert.include(text, "    allow when any of:\n      caller.isSuperAdmin")
      assert.include(text, "    forbid when caller.isImpersonating")
      assert.include(text, "Aliases\n  swaps:respond  -> swaps:read, swaps:accept")

      const markdown = Permission.format(Permissions, { format: "markdown" })
      assert.include(markdown, "## Actions\n\n```")
      assert.include(markdown, "units:read (Unit)\n  allow when any of:\n    caller.isSuperAdmin")
      assert.include(markdown, "  forbid when caller.isImpersonating")
      assert.include(markdown, "## Aliases")
      assert.include(markdown, "| `swaps:respond` | `swaps:read`, `swaps:accept` |")
    })
  })
})
