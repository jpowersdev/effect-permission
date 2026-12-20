import { assert, describe, it } from "@effect/vitest"
import {
  Authorizer,
  Condition,
  Permission,
  PermissionError,
  PermissionMap,
  Principal
} from "@jpowersdev/effect-permission"
import { Context, Effect, Layer, Logger, pipe, References, Schema } from "effect"
import {
  admin,
  CurrentPrincipal,
  manager,
  type Member,
  memberships,
  nurse,
  Policy,
  swap,
  Unit,
  units
} from "./utils.ts"

const TestLayer = Policy.layer.pipe(Layer.provide(Authorizer.layerRelationsMemory(memberships)))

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
        const r1 = yield* Policy.require("units:read", u1).pipe(as(nurse))
        const r2 = yield* Policy.require("units:read", u2).pipe(as(nurse))
        const d3 = yield* denial(Policy.require("units:read", u3).pipe(as(nurse)))
        const r3 = yield* Policy.require("units:read", u3).pipe(as(admin))
        assert.strictEqual(r1, u1) // home hospital
        assert.strictEqual(r2, u2) // unit membership
        assert.strictEqual(d3, "PermissionDenied:NoPermission")
        assert.strictEqual(r3, u3)
      }))

    it.effect("denies guests and allows the system", () =>
      Effect.gen(function*() {
        const [u1] = units
        const guestDenial = yield* denial(Policy.require("units:read", u1).pipe(as(Principal.guest)))
        const systemAllowed = yield* Policy.require("units:read", u1).pipe(as(Principal.system("nightly-sync")))
        assert.strictEqual(guestDenial, "Unauthenticated")
        assert.strictEqual(systemAllowed, u1)
      }))

    it.effect("lets forbid override check", () =>
      Effect.gen(function*() {
        const accepted = swap({ status: "accepted" })
        yield* Policy.require("swaps:approve", accepted).pipe(as(manager))
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const result = yield* denial(Policy.require("swaps:approve", accepted).pipe(as(impersonating)))
        assert.strictEqual(result, "PermissionDenied:Forbidden")
      }))

    it.effect("applies typed limits, expanded through aliases", () =>
      Effect.gen(function*() {
        const viaText = Policy.limit(nurse, ["swaps:respond"])
        yield* Policy.require("swaps:accept", swap({})).pipe(as(viaText))
        const nurseLimit = yield* denial(Policy.require("units:read", units[0]).pipe(as(viaText)))
        assert.strictEqual(nurseLimit, "PermissionDenied:Limit")
        const managerViaText = pipe(manager, Policy.limit(["swaps:respond"]))
        const managerLimit = yield* denial(
          Policy.require("swaps:approve", swap({ status: "accepted" })).pipe(as(managerViaText))
        )
        assert.strictEqual(managerLimit, "PermissionDenied:Limit")
      }))

    it.effect("supports data-last require, filter, can, decide, and explain for piping fetched resources", () =>
      Effect.gen(function*() {
        const [u1, u2, u3] = units
        const authorized = yield* Effect.succeed(u1).pipe(
          Effect.flatMap(Policy.require("units:read")),
          as(nurse)
        )
        assert.strictEqual(authorized, u1)
        const denied = yield* denial(
          Effect.succeed(u3).pipe(Effect.flatMap(Policy.require("units:read")), as(nurse))
        )
        assert.strictEqual(denied, "PermissionDenied:NoPermission")

        const filtered = yield* Effect.succeed(units).pipe(
          Effect.flatMap(Policy.filter("units:read")),
          as(nurse)
        )
        assert.deepStrictEqual(filtered.map((unit) => unit.id), [u1.id, u2.id])

        const filteredConcurrent = yield* Effect.succeed(units).pipe(
          Effect.flatMap(Policy.filter("units:read", { concurrency: 2 })),
          as(nurse)
        )
        assert.deepStrictEqual(filteredConcurrent.map((unit) => unit.id), [u1.id, u2.id])

        const filteredWithUndefinedOpts = yield* Effect.succeed(units).pipe(
          Effect.flatMap(Policy.filter("units:read", undefined)),
          as(nurse)
        )
        assert.deepStrictEqual(filteredWithUndefinedOpts.map((unit) => unit.id), [u1.id, u2.id])

        const filteredSet = yield* Policy.filter("units:read", new Set(units), undefined).pipe(as(nurse))
        assert.deepStrictEqual(filteredSet.map((unit) => unit.id), [u1.id, u2.id])

        function* genUnits() {
          for (const unit of units) yield unit
        }
        const filteredGen = yield* Policy.filter("units:read", genUnits()).pipe(as(nurse))
        assert.deepStrictEqual(filteredGen.map((unit) => unit.id), [u1.id, u2.id])

        const canRead = yield* Effect.succeed(u1).pipe(
          Effect.flatMap(Policy.can("units:read")),
          as(nurse)
        )
        assert.isTrue(canRead)

        const decision = yield* Effect.succeed(u3).pipe(
          Effect.flatMap(Policy.decide("units:read")),
          as(nurse)
        )
        assert.isTrue(Authorizer.isDeny(decision))

        const explanation = yield* Effect.succeed(u3).pipe(
          Effect.flatMap(Policy.explain("units:read")),
          as(nurse)
        )
        assert.isTrue(Authorizer.isDeny(explanation.decision))
        assert.strictEqual(explanation.source, "check")
      }))

    it.effect("resolves the authenticated principal and rejects guests via authenticated", () =>
      Effect.gen(function*() {
        const authed = yield* Policy.authenticated().pipe(as(nurse))
        assert.strictEqual(authed.subject.id, "p-nurse")

        const guestNoAction = yield* Effect.flip(Policy.authenticated().pipe(as(Principal.guest)))
        assert.strictEqual(guestNoAction._tag, "Unauthenticated")
        assert.isUndefined(guestNoAction.action)
        const encoded = yield* Schema.encodeEffect(PermissionError.Unauthenticated)(guestNoAction)
        assert.deepStrictEqual(encoded, { _tag: "Unauthenticated" })
        assert.isFalse("action" in encoded)

        const guestErr = yield* Effect.flip(Policy.authenticated("units:read").pipe(as(Principal.guest)))
        assert.strictEqual(guestErr._tag, "Unauthenticated")
        assert.strictEqual(guestErr.action, "units:read")

        const systemErr = yield* Effect.flip(
          Policy.authenticated("units:read").pipe(as(Principal.system("cron")))
        )
        assert.strictEqual(systemErr._tag, "Unauthenticated")
        assert.strictEqual(systemErr.action, "units:read")
      }))

    it.effect("supports sharing principal predicates via Principal.refs", () =>
      Effect.gen(function*() {
        const { attributes: caller, subject } = Principal.refs(CurrentPrincipal)
        const isSuperAdmin = caller.isSuperAdmin
        const isSameHospital = (resourceHospitalId: Condition.Ref<string>) =>
          Condition.eq(resourceHospitalId, caller.homeHospitalId)

        const SharedUnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ resource: unit }) => ({
          read: Condition.or(isSuperAdmin, isSameHospital(unit.hospitalId)),
          inspect: Condition.eq(subject.kind, "user")
        }))
        const SharedPolicy = Permission.policy(CurrentPrincipal, { rules: [SharedUnitRules] })
        const run =
          (principal: Principal.Principal<Member>) =>
          <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(SharedPolicy.layer))

        const own = yield* SharedPolicy.can("units:read", units[0]).pipe(run(nurse))
        const other = yield* SharedPolicy.can("units:read", units[2]).pipe(run(nurse))
        const inspect = yield* SharedPolicy.can("units:inspect", units[0]).pipe(run(nurse))
        assert.isTrue(own)
        assert.isFalse(other)
        assert.isTrue(inspect)
      }))

    it("rejects legacy limit property on Principal.make at runtime", () => {
      const legacyOptions = {
        subject: "p-1",
        attributes: { homeHospitalId: "h-1" },
        limit: [] as ReadonlyArray<string>
      }
      assert.throws(() => Principal.make(legacyOptions as any), /Principal\.make/)
    })

    it.effect("checks capability-only policies with can and no resource", () =>
      Effect.gen(function*() {
        const CapPolicy = Permission.policy(CurrentPrincipal, {
          rules: [
            Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
              status: principal.attributes.isSuperAdmin
            }))
          ]
        })
        const allowed = yield* CapPolicy.can("ops:status").pipe(
          Effect.provideService(CurrentPrincipal, admin),
          Effect.provide(CapPolicy.layer)
        )
        const denied = yield* CapPolicy.can("ops:status").pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(CapPolicy.layer)
        )
        assert.isTrue(allowed)
        assert.isFalse(denied)
      }))

    it.effect("provides a contextually typed custom helper in rule callbacks", () =>
      Effect.gen(function*() {
        const CustomUnitRules = Permission.resource(
          CurrentPrincipal,
          "units",
          Unit,
          ({ custom }) => ({
            read: custom(
              "same-hospital-fn",
              ({ principal, resource: unit }) => Effect.succeed(unit.hospitalId === principal.attributes.homeHospitalId)
            )
          })
        )
        const CustomPerms = Permission.policy(CurrentPrincipal, { rules: [CustomUnitRules] })
        const run =
          (principal: Principal.Principal<Member>) =>
          <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(CustomPerms.layer))

        const sameHospital = yield* CustomPerms.can("units:read", units[0]).pipe(run(nurse))
        const otherHospital = yield* CustomPerms.can("units:read", units[1]).pipe(run(nurse))
        assert.isTrue(sameHospital)
        assert.isFalse(otherHospital)
      }))
  })

  describe("can, decide, and preflight", () => {
    it.effect("returns boolean from can and full Decision from decide", () =>
      Effect.gen(function*() {
        const allowed = yield* Policy.can("units:read", units[0]).pipe(as(nurse))
        const denied = yield* Policy.can("units:read", units[2]).pipe(as(nurse))
        const allowDecision = yield* Policy.decide("units:read", units[0]).pipe(as(nurse))
        const decision = yield* Policy.decide("units:read", units[2]).pipe(as(nurse))
        assert.isTrue(allowed)
        assert.isFalse(denied)
        assert.isTrue(Authorizer.isAllow(allowDecision))
        assert.isFalse(Authorizer.isDeny(allowDecision))
        assert.isTrue(Authorizer.isDeny(decision))
        assert.isFalse(Authorizer.isAllow(decision))
        assert.deepStrictEqual(decision, Authorizer.deny("units:read", "NoPermission"))
      }))

    it.effect("checks whether a principal could perform an action at all via preflight", () =>
      Effect.gen(function*() {
        const nurseCanUpdate = yield* Policy.preflight("units:update").pipe(as(nurse))
        const managerCanUpdate = yield* Policy.preflight("units:update").pipe(as(manager))
        const guestCanRead = yield* Policy.preflight("units:read").pipe(as(Principal.guest))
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

        const allowed = yield* effect.pipe(Policy.guard("units:read", units[0]), as(nurse))
        assert.strictEqual(allowed, "ran")
        assert.strictEqual(calls, 1)

        const denied = yield* denial(effect.pipe(Policy.guard("units:read", units[2]), as(nurse)))
        assert.strictEqual(denied, "PermissionDenied:NoPermission")
        assert.strictEqual(calls, 1)
      }))
  })

  describe("filter and plan", () => {
    it.effect("filters an iterable of resources in memory", () =>
      Effect.gen(function*() {
        const visible = yield* Policy.filter("units:read", units).pipe(as(nurse))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
      }))

    it.effect("plans the simplified condition a resource must satisfy", () =>
      Effect.gen(function*() {
        const condition = yield* Policy.plan("units:read").pipe(as(nurse))
        const visible = yield* Effect.filter(units, (unit) =>
          Condition.evaluate(condition, {
            principal: undefined,
            resource: unit,
            related: (_relation, subject, object) =>
              Effect.succeed(memberships.some((m) => m.subject === subject && m.object === object))
          }))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
        const adminPlan = yield* Policy.plan("units:read").pipe(as(admin))
        assert.isTrue(Condition.isAlways(adminPlan))
      }))

    it.effect("returns never when the principal could never pass", () =>
      Effect.gen(function*() {
        const nurseUpdate = yield* Policy.plan("units:update").pipe(as(nurse))
        const guestRead = yield* Policy.plan("units:read").pipe(as(Principal.guest))
        assert.isTrue(Condition.isNever(nurseUpdate))
        assert.isTrue(Condition.isNever(guestRead))
      }))

    it.effect("matches check and plan across three-valued logic edge cases including forbid", () =>
      Effect.gen(function*() {
        class Doc extends Schema.Class<Doc, { readonly brand: unique symbol }>("Doc")({
          id: Schema.String,
          blocked: Schema.UndefinedOr(Schema.Boolean),
          tag: Schema.UndefinedOr(Schema.String)
        }) {}

        interface UserAttrs {
          readonly mfaVerified: boolean | undefined
        }

        class UserPrincipal extends Context.Service<
          UserPrincipal,
          Principal.Principal<UserAttrs>
        >()("@jpowersdev/effect-permission/test/Permission.test/UserPrincipal") {}

        const DocRules = Permission.resource(UserPrincipal, "docs", Doc, ({ principal, resource: doc }) => ({
          read: {
            check: Condition.always,
            forbid: doc.blocked
          },
          write: {
            check: Condition.always,
            forbid: Condition.not(principal.attributes.mfaVerified)
          },
          tag: Condition.not(Condition.oneOf(doc.tag, []))
        }))
        const DocPerms = Permission.policy(UserPrincipal, { rules: [DocRules] })

        const callers = [
          Principal.make({ subject: "u-true", attributes: { mfaVerified: true } }),
          Principal.make({ subject: "u-false", attributes: { mfaVerified: false } }),
          Principal.make({ subject: "u-undef", attributes: { mfaVerified: undefined } })
        ]
        const docs = [
          Doc.make({ id: "d-1", blocked: false, tag: "a" }),
          Doc.make({ id: "d-2", blocked: true, tag: undefined }),
          Doc.make({ id: "d-3", blocked: undefined, tag: "b" })
        ]
        const actions = ["docs:read", "docs:write", "docs:tag"] as const

        for (const caller of callers) {
          for (const action of actions) {
            const planned = yield* DocPerms.plan(action).pipe(
              Effect.provideService(UserPrincipal, caller),
              Effect.provide(DocPerms.layer)
            )
            for (const doc of docs) {
              const checked = yield* DocPerms.can(action, doc).pipe(
                Effect.provideService(UserPrincipal, caller),
                Effect.provide(DocPerms.layer)
              )
              const fromPlan = yield* Condition.evaluate(planned, { principal: undefined, resource: doc })
              assert.strictEqual(
                checked,
                fromPlan,
                `mismatch for ${caller.subject.id} / ${action} / ${doc.id}: check=${checked}, plan=${fromPlan}`
              )
            }
          }
        }

        // Specifically verify fail-closed forbid when blocked or mfaVerified is undefined
        const undefBlocked = yield* DocPerms.decide("docs:read", docs[2]).pipe(
          Effect.provideService(UserPrincipal, callers[0]),
          Effect.provide(DocPerms.layer)
        )
        assert.deepStrictEqual(undefBlocked, Authorizer.deny("docs:read", "Forbidden"))

        const undefMfa = yield* DocPerms.decide("docs:write", docs[0]).pipe(
          Effect.provideService(UserPrincipal, callers[2]),
          Effect.provide(DocPerms.layer)
        )
        assert.deepStrictEqual(undefMfa, Authorizer.deny("docs:write", "Forbidden"))
      }))

    it("memoizes Policy.layer so repeated accesses return the same layer instance", () => {
      assert.strictEqual(Policy.layer, Policy.layer)
    })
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

    const LazyPolicy = Permission.policy(LazyPrincipal, {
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
        effect.pipe(Effect.provideService(LazyPrincipal, principal), Effect.provide(LazyPolicy.layer))
      return { principal, loads, run }
    }

    it.effect("loads an attribute once per principal, and only for rules that reach it", () =>
      Effect.gen(function*() {
        const [u1, u2] = units
        const admin = signIn(true, Effect.succeed("h-9"))
        yield* admin.run(LazyPolicy.require("units:read", u2))
        const adminPlan = yield* admin.run(LazyPolicy.plan("units:read"))
        assert.isTrue(Condition.isAlways(adminPlan))
        assert.strictEqual(admin.loads.count, 0)

        const nurse = signIn(false, Effect.succeed("h-1"))
        yield* nurse.run(LazyPolicy.require("units:read", u1))
        const nurseDenial = yield* denial(nurse.run(LazyPolicy.require("units:read", u2)))
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
        const plan = yield* nurse.run(LazyPolicy.plan("units:read"))
        assert.strictEqual(plan._tag === "Compare" && plan.right, "h-1")
        const homeHospitalId = yield* nurse.principal.attributes.homeHospitalId
        assert.strictEqual(homeHospitalId, "h-1")
        assert.strictEqual(nurse.loads.count, 1)
      }))

    it.effect("fails with PermissionUnavailable when an attribute can't load", () =>
      Effect.gen(function*() {
        const nurse = signIn(false, Effect.fail("database down"))
        const requireDenial = yield* denial(nurse.run(LazyPolicy.require("units:read", units[0])))
        assert.strictEqual(requireDenial, "PermissionUnavailable")
        const planDenial = yield* denial(nurse.run(LazyPolicy.plan("units:read")))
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
        () => Permission.capabilities(CurrentPrincipal, "ops", () => ({ "": Condition.always })),
        /action key under "ops" must not be empty/
      )
    })

    it("rejects duplicate action names across rule sets", () => {
      const a = Permission.resource(CurrentPrincipal, "units", Unit, () => ({ read: Condition.always }))
      const b = Permission.resource(CurrentPrincipal, "units", Unit, () => ({ read: Condition.always }))
      assert.throws(
        () => Permission.policy(CurrentPrincipal, { rules: [a, b] }),
        /declared twice/
      )
    })

    it("rejects aliases that collide with actions, reference unknown entries, or form cycles", () => {
      const a = Permission.resource(CurrentPrincipal, "units", Unit, () => ({
        read: Condition.always,
        update: Condition.always
      }))
      assert.throws(
        () =>
          Permission.policy(CurrentPrincipal, {
            rules: [a],
            aliases: { "units:read": ["units:update"] } as any
          }),
        /collides with declared action/
      )
      assert.throws(
        () =>
          Permission.policy(CurrentPrincipal, {
            rules: [a],
            aliases: { "units:all": ["units:missing"] } as any
          }),
        /unknown action or alias/
      )
      assert.throws(
        () =>
          Permission.policy(CurrentPrincipal, {
            rules: [a],
            aliases: {
              "units:a": ["units:b"],
              "units:b": ["units:a"]
            } as any
          }),
        /contains a cycle/
      )
    })
  })

  describe("resource-less rules", () => {
    const OpsGrant = Condition.relation<string, string>("ops:grant")

    const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => {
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

    const OpsPolicy = Permission.policy(CurrentPrincipal, {
      rules: [OpsRules],
      aliases: {
        "ops:readonly": ["ops:diagnostics"]
      }
    })

    const OpsLayer = OpsPolicy.layer.pipe(
      Layer.provide(Authorizer.layerRelationsMemory([OpsGrant.of("p-manager", "prod")]))
    )

    const asOps =
      (principal: Principal.Principal<Member>) =>
      <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>): Effect.Effect<A, E> =>
        effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(OpsLayer))

    it.effect("checks and guards capabilities with a single action argument", () =>
      Effect.gen(function*() {
        const adminCan = yield* OpsPolicy.can("ops:diagnostics").pipe(asOps(admin))
        const nurseCan = yield* OpsPolicy.can("ops:diagnostics").pipe(asOps(nurse))
        const nurseDecision = yield* OpsPolicy.decide("ops:diagnostics").pipe(asOps(nurse))
        assert.isTrue(adminCan)
        assert.isFalse(nurseCan)
        assert.deepStrictEqual(nurseDecision, Authorizer.deny("ops:diagnostics", "NoPermission"))

        const allowed = yield* OpsPolicy.require("ops:bust-cache").pipe(asOps(admin))
        assert.isUndefined(allowed)
        const guarded = yield* Effect.succeed("busted").pipe(OpsPolicy.guard("ops:bust-cache"), asOps(admin))
        assert.strictEqual(guarded, "busted")
        const nurseDenial = yield* denial(
          Effect.succeed("busted").pipe(OpsPolicy.guard("ops:bust-cache"), asOps(nurse))
        )
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
      }))

    it.effect("evaluates relations during plan/preflight for capability actions", () =>
      Effect.gen(function*() {
        // Manager has the OpsGrant relation, nurse does not
        const managerCanDeploy = yield* OpsPolicy.preflight("ops:deploy").pipe(asOps(manager))
        const nurseCanDeploy = yield* OpsPolicy.preflight("ops:deploy").pipe(asOps(nurse))
        assert.isTrue(managerCanDeploy)
        assert.isFalse(nurseCanDeploy)
      }))

    it.effect("enforces forbid, limits, guest, and system on resource-less rules", () =>
      Effect.gen(function*() {
        const impersonating = Principal.make({
          subject: admin.subject,
          attributes: { ...admin.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(OpsPolicy.require("ops:bust-cache").pipe(asOps(impersonating)))
        assert.strictEqual(forbidden, "PermissionDenied:Forbidden")

        const limited = OpsPolicy.limit(admin, ["ops:readonly"])
        yield* OpsPolicy.require("ops:diagnostics").pipe(asOps(limited))
        const limitDenial = yield* denial(OpsPolicy.require("ops:bust-cache").pipe(asOps(limited)))
        assert.strictEqual(limitDenial, "PermissionDenied:Limit")

        const guestDenial = yield* denial(OpsPolicy.require("ops:diagnostics").pipe(asOps(Principal.guest)))
        assert.strictEqual(guestDenial, "Unauthenticated")
        yield* OpsPolicy.require("ops:bust-cache").pipe(asOps(Principal.system("cron")))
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
        const ScopedPolicy = Permission.policy(CurrentPrincipal, { rules: [ScopedUnitRules] })
        const run =
          (principal: Principal.Principal<Member>) =>
          <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(ScopedPolicy.layer))

        // Same hospital allowed, other hospital denied automatically
        yield* ScopedPolicy.require("units:read", units[0]).pipe(run(nurse))
        const crossTenant = yield* denial(ScopedPolicy.require("units:read", units[1]).pipe(run(nurse)))
        assert.strictEqual(crossTenant, "PermissionDenied:NoPermission")

        // Action rule still applies on top of the scope
        const nonManager = yield* denial(ScopedPolicy.require("units:update", units[0]).pipe(run(nurse)))
        assert.strictEqual(nonManager, "PermissionDenied:NoPermission")
        yield* ScopedPolicy.require("units:update", units[0]).pipe(run(manager))

        // Base forbid applies across actions
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(ScopedPolicy.require("units:read", units[0]).pipe(run(impersonating)))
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
            read: Condition.any([
              principal.attributes.isSuperAdmin,
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.viewer),
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.admin)
            ]),
            update: Condition.or(
              principal.attributes.isSuperAdmin,
              Condition.oneOf(conn.id, principal.attributes.rolesByConnection.admin)
            )
          })
        )
        const StaffPolicy = Permission.policy(StaffPrincipal, { rules: [ConnectionRules] })

        const connA = Connection.make({ id: "conn-a", name: "North EHR" })
        const connB = Connection.make({ id: "conn-b", name: "South EHR" })
        const connC = Connection.make({ id: "conn-c", name: "West EHR" })

        const runAs =
          (principal: Principal.Principal<Staff>) =>
          <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(StaffPrincipal, principal), Effect.provide(StaffPolicy.layer))

        // Admin in conn-a, viewer in conn-b, no access to conn-c
        const mixedStaff = Principal.make({
          subject: "staff-1",
          attributes: {
            isSuperAdmin: false,
            rolesByConnection: Principal.lazy(Effect.succeed({ admin: ["conn-a"], viewer: ["conn-b"] }))
          }
        })

        // Can read both A and B, denied on C
        const readable = yield* StaffPolicy.filter("connections:read", [connA, connB, connC]).pipe(
          runAs(mixedStaff)
        )
        assert.deepStrictEqual(readable.map((c) => c.id), ["conn-a", "conn-b"])

        // Can update A, denied on B (viewer only)
        yield* StaffPolicy.require("connections:update", connA).pipe(runAs(mixedStaff))
        const viewerUpdate = yield* denial(
          StaffPolicy.require("connections:update", connB).pipe(runAs(mixedStaff))
        )
        assert.strictEqual(viewerUpdate, "PermissionDenied:NoPermission")

        // Viewer-only user is rejected at plan/preflight before loading any connection
        const viewerOnly = Principal.make({
          subject: "staff-2",
          attributes: {
            isSuperAdmin: false,
            rolesByConnection: Principal.lazy(Effect.succeed({ admin: [], viewer: ["conn-b"] }))
          }
        })
        const canUpdateAny = yield* StaffPolicy.preflight("connections:update").pipe(runAs(viewerOnly))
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
        yield* StaffPolicy.require("connections:update", connC).pipe(runAs(superAdmin))
        assert.strictEqual(loads, 0)
      }))
  })

  describe("introspection", () => {
    it("describes actions, relations, custom checks, and aliases as a Schema-validated PermissionMap", () => {
      const map = PermissionMap.describe(Policy, {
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
      assert.strictEqual(map.actions[4].forbid, "attributes.isImpersonating")
      assert.deepStrictEqual(map.aliases, { "swaps:respond": ["swaps:read", "swaps:accept"] })

      const json = PermissionMap.format(map, { format: "json" })
      const decoded = Schema.decodeSync(Schema.fromJsonString(PermissionMap.PermissionMap))(json)
      assert.deepStrictEqual(decoded, map)

      const jsonSchema = Schema.toJsonSchemaDocument(PermissionMap.PermissionMap)
      assert.strictEqual(jsonSchema.dialect, "draft-2020-12")
    })

    it("escapes control characters cleanly in JSON output", () => {
      const map = PermissionMap.describe(Policy, {
        app: "ctrl\b\f\u0001app",
        description: "Line 1\nLine 2\t\"quoted\""
      })
      const json = PermissionMap.format(map, { format: "json" })
      const decoded = Schema.decodeSync(Schema.fromJsonString(PermissionMap.PermissionMap))(json)
      assert.deepStrictEqual(decoded, map)
    })

    it("extracts customChecks from custom conditions in PermissionMap.describe", () => {
      const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, () => ({
        audit: Condition.custom("audit-window", () => Effect.succeed(true))
      }))
      const CustomPolicy = Permission.policy(CurrentPrincipal, { rules: [CustomRules] })
      const map = PermissionMap.describe(CustomPolicy)
      assert.deepStrictEqual(map.actions[0].customChecks, ["audit-window"])
    })

    it("formats permission maps as indented trees in text and Markdown", () => {
      const text = PermissionMap.format(Policy)
      assert.include(text, "Actions\n  units:read (Unit)")
      assert.include(text, "    allow when any of:\n      attributes.isSuperAdmin")
      assert.include(text, "    forbid when attributes.isImpersonating")
      assert.include(text, "Aliases\n  swaps:respond  -> swaps:read, swaps:accept")

      const markdown = PermissionMap.format(Policy, { format: "markdown" })
      assert.include(markdown, "## Actions\n\n```")
      assert.include(markdown, "units:read (Unit)\n  allow when any of:\n    attributes.isSuperAdmin")
      assert.include(markdown, "  forbid when attributes.isImpersonating")
      assert.include(markdown, "## Aliases")
      assert.include(markdown, "| `swaps:respond` | `swaps:read`, `swaps:accept` |")
    })
  })

  describe("explain", () => {
    it.effect("explains allowed and denied resource checks with forbid and check clause traces", () =>
      Effect.gen(function*() {
        const acceptedSwap = swap({ status: "accepted" })

        // Allowed swap approval (forbid clear, check passed)
        const allowed = yield* Policy.explain("swaps:approve", acceptedSwap).pipe(as(manager))
        assert.strictEqual(allowed.decision._tag, "Allow")
        assert.strictEqual(allowed.source, "check")
        assert.strictEqual(allowed.forbid?.outcome, "false")
        assert.strictEqual(allowed.check?.outcome, "true")
        assert.include(Authorizer.formatExplanation(allowed), "ALLOW swaps:approve")
        assert.include(Authorizer.formatExplanation(allowed), "[false] attributes.isImpersonating")

        // Denied by check (NoPermission)
        const noPerm = yield* Policy.explain("swaps:approve", acceptedSwap).pipe(as(nurse))
        assert.deepStrictEqual(noPerm.decision, Authorizer.deny("swaps:approve", "NoPermission"))
        assert.strictEqual(noPerm.source, "check")
        assert.strictEqual(noPerm.forbid?.outcome, "false")
        assert.strictEqual(noPerm.check?.outcome, "false")
        assert.include(Authorizer.formatExplanation(noPerm), "DENY swaps:approve (NoPermission)")

        // Denied by forbid (stops before evaluating check)
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const forbidden = yield* Policy.explain("swaps:approve", acceptedSwap).pipe(as(impersonating))
        assert.deepStrictEqual(forbidden.decision, Authorizer.deny("swaps:approve", "Forbidden"))
        assert.strictEqual(forbidden.source, "forbid")
        assert.strictEqual(forbidden.forbid?.outcome, "true")
        assert.isUndefined(forbidden.check)
        assert.strictEqual(
          Authorizer.formatExplanation(forbidden),
          [
            "DENY swaps:approve (Forbidden)",
            "  forbid:",
            "    [true] attributes.isImpersonating"
          ].join("\n")
        )
      }))

    it.effect("explains fail-closed unknown forbid, prechecks, resource-less rules, and custom authorizer fallback", () =>
      Effect.gen(function*() {
        // Prechecks: guest, system, limit
        const guest = yield* Policy.explain("units:read", units[0]).pipe(as(Principal.guest))
        assert.strictEqual(guest.source, "guest")
        assert.deepStrictEqual(guest.decision, Authorizer.deny("units:read", "Unauthenticated"))
        assert.include(Authorizer.formatExplanation(guest), "caller is a guest")

        const sys = yield* Policy.explain("units:update", units[0]).pipe(as(Principal.system("worker")))
        assert.strictEqual(sys.source, "system")
        assert.strictEqual(sys.decision._tag, "Allow")
        assert.include(Authorizer.formatExplanation(sys), "caller is a system principal")

        const limited = Policy.limit(manager, ["units:read"])
        const limitDenied = yield* Policy.explain("units:update", units[0]).pipe(as(limited))
        assert.strictEqual(limitDenied.source, "limit")
        assert.deepStrictEqual(limitDenied.decision, Authorizer.deny("units:update", "Limit"))
        assert.include(Authorizer.formatExplanation(limitDenied), "action is excluded by principal limits")

        // Fail-closed unknown forbid
        class FlaggedDoc extends Schema.Class<FlaggedDoc, { readonly brand: unique symbol }>("FlaggedDoc")({
          locked: Schema.NullOr(Schema.Boolean)
        }) {}
        const FlaggedRules = Permission.resource(CurrentPrincipal, "docs", FlaggedDoc, ({ resource: doc }) => ({
          delete: { check: Condition.always, forbid: doc.locked }
        }))
        const FlaggedPolicy = Permission.policy(CurrentPrincipal, { rules: [FlaggedRules] })
        const unknownForbid = yield* FlaggedPolicy.explain(
          "docs:delete",
          FlaggedDoc.make({ locked: null })
        ).pipe(
          Effect.provideService(CurrentPrincipal, admin),
          Effect.provide(FlaggedPolicy.layer)
        )
        assert.strictEqual(unknownForbid.source, "forbid")
        assert.deepStrictEqual(unknownForbid.decision, Authorizer.deny("docs:delete", "Forbidden"))
        assert.strictEqual(unknownForbid.forbid?.outcome, "unknown")

        // Resource-less capability
        const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
          diagnostics: principal.attributes.isSuperAdmin
        }))
        const OpsPolicy = Permission.policy(CurrentPrincipal, { rules: [OpsRules] })
        const opsExplanation = yield* OpsPolicy.explain("ops:diagnostics").pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(OpsPolicy.layer)
        )
        assert.strictEqual(opsExplanation.source, "check")
        assert.strictEqual(opsExplanation.check?.outcome, "false")
        assert.strictEqual(opsExplanation.check?.expression, "attributes.isSuperAdmin")

        // Fallback when Authorizer implementation does not provide explain (e.g. layerDenyAll)
        const fallback = yield* Policy.explain("units:read", units[0]).pipe(
          Effect.provideService(CurrentPrincipal, admin),
          Effect.provide(Authorizer.layerDenyAll)
        )
        assert.strictEqual(fallback.source, "authorizer")
        assert.deepStrictEqual(fallback.decision, Authorizer.deny("units:read", "NoPermission"))
        assert.include(Authorizer.formatExplanation(fallback), "no rule breakdown available")
      }))

    it.effect("logs denial explanations via Authorizer.logDenials without changing wire errors or double-evaluating", () =>
      Effect.gen(function*() {
        let customRuns = 0
        const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ custom }) => ({
          check: custom("expensive", () =>
            Effect.sync(() => {
              customRuns++
              return false
            })),
          read: Condition.always
        }))
        const CustomPolicy = Permission.policy(CurrentPrincipal, { rules: [CustomRules] })

        const logs: Array<{
          readonly level: string
          readonly text: string
          readonly annotations: Record<string, unknown>
        }> = []
        const captureLogger = Logger.make((options) => {
          logs.push({
            level: options.logLevel,
            text: Array.isArray(options.message) ? String(options.message[0]) : String(options.message),
            annotations: options.fiber.getRef(References.CurrentLogAnnotations)
          })
        })

        const LoggedLayer = Layer.merge(
          CustomPolicy.layer.pipe(Authorizer.logDenials()),
          Logger.layer([captureLogger])
        )
        const runWithLevel =
          (level: "Debug" | "Info") => <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(
              Effect.provideService(CurrentPrincipal, nurse),
              Effect.provide(LoggedLayer),
              Effect.provideService(References.MinimumLogLevel, level)
            )

        // When Debug is enabled: logs formatted denial with annotations, runs custom check once, wire error unchanged
        const error = yield* Effect.flip(CustomPolicy.require("units:check", units[0])).pipe(
          runWithLevel("Debug")
        )
        assert.strictEqual(error._tag, "PermissionDenied")
        assert.strictEqual(customRuns, 1)
        assert.strictEqual(logs.length, 1)
        assert.strictEqual(logs[0].level, "Debug")
        assert.include(logs[0].text, "DENY units:check (NoPermission)")
        assert.include(logs[0].text, `[false] custom check "expensive"`)
        assert.deepStrictEqual(logs[0].annotations, {
          "permission.action": "units:check",
          "permission.reason": "NoPermission",
          "permission.source": "check"
        })

        // Allowed checks do not log
        yield* CustomPolicy.require("units:read", units[0]).pipe(runWithLevel("Debug"))
        assert.strictEqual(logs.length, 1)

        // When MinimumLogLevel disables Debug: fast path runs, nothing is logged, custom check runs once
        yield* Effect.flip(CustomPolicy.require("units:check", units[0])).pipe(runWithLevel("Info"))
        assert.strictEqual(customRuns, 2)
        assert.strictEqual(logs.length, 1)

        // Custom level + plan denial (e.g. guest hitting preflight plan)
        const WarnLayer = Layer.merge(
          CustomPolicy.layer.pipe(Authorizer.logDenials({ level: "Warn" })),
          Logger.layer([captureLogger])
        )
        const preflight = yield* CustomPolicy.preflight("units:read").pipe(
          Effect.provideService(CurrentPrincipal, Principal.guest),
          Effect.provide(WarnLayer),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.isFalse(preflight)
        assert.strictEqual(logs.length, 2)
        assert.strictEqual(logs[1].level, "Warn")
        assert.include(logs[1].text, "DENY units:read (Unauthenticated)")
        assert.include(logs[1].text, "caller is a guest")
        assert.strictEqual(logs[1].annotations["permission.source"], "guest")
      }))

    it.effect("forwards explanations to Authorizer.tap with Effect service access and skips direct explain calls", () =>
      Effect.gen(function*() {
        class AuditSink extends Context.Service<
          AuditSink,
          { readonly record: (entry: Authorizer.Explanation) => Effect.Effect<void> }
        >()("@jpowersdev/effect-permission/test/Permission.test/AuditSink") {}

        const recorded: Array<Authorizer.Explanation> = []
        const sinkLayer = Layer.succeed(AuditSink, {
          record: (entry) =>
            Effect.sync(() => {
              recorded.push(entry)
            })
        })

        const TappedLayer = TestLayer.pipe(
          Authorizer.tap((explanation) => Effect.flatMap(AuditSink, (sink) => sink.record(explanation))),
          Layer.provide(sinkLayer)
        )
        const run =
          (principal: Principal.Principal<Member>) =>
          <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | Authorizer.Authorizer>) =>
            effect.pipe(Effect.provideService(CurrentPrincipal, principal), Effect.provide(TappedLayer))

        // Check invokes tap once with full explanation
        const decision = yield* Policy.decide("swaps:approve", swap({ status: "accepted" })).pipe(run(nurse))
        assert.strictEqual(decision._tag, "Deny")
        assert.strictEqual(recorded.length, 1)
        assert.strictEqual(recorded[0].source, "check")
        assert.strictEqual(recorded[0].check?.outcome, "false")

        // Plan invokes tap once
        const canUpdate = yield* Policy.preflight("units:update").pipe(run(nurse))
        assert.isFalse(canUpdate)
        assert.strictEqual(recorded.length, 2)
        assert.strictEqual(recorded[1].source, "plan")

        // Direct Policy.explain does not re-trigger tap
        yield* Policy.explain("swaps:approve", swap({ status: "accepted" })).pipe(run(nurse))
        assert.strictEqual(recorded.length, 2)
      }))
  })
})
