import { assert, describe, it } from "@effect/vitest"
import {
  Authorizer,
  Condition,
  Permission,
  PermissionError,
  PermissionMap,
  Principal
} from "@jpowersdev/effect-permission"
import { Context, Effect, Exit, Fiber, Layer, Logger, pipe, Queue, References, Schema, Stream } from "effect"
import { TestClock } from "effect/testing"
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
  UnitMembership,
  units
} from "./utils.ts"

const TestLayer = Policy.layer.pipe(Layer.provide(Authorizer.layerRelationsMemory(memberships)))

const as =
  (principal: Principal.Principal<Member>) =>
  <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal>): Effect.Effect<A, E> =>
    Effect.provideService(effect, CurrentPrincipal, principal)

const denial = <A>(effect: Effect.Effect<A, PermissionError.PermissionError>) =>
  Effect.flip(effect).pipe(
    Effect.map((error) => error._tag === "PermissionDenied" ? `${error._tag}:${error.reason}` : error._tag)
  )

describe("Permission", () => {
  describe("require", () => {
    it.effect("allows through attributes, relations, or a super-admin flag", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const [u1, u2, u3] = units
        const r1 = yield* policy.require("units:read", u1).pipe(as(nurse))
        const r2 = yield* policy.require("units:read", u2).pipe(as(nurse))
        const d3 = yield* denial(policy.require("units:read", u3).pipe(as(nurse)))
        const r3 = yield* policy.require("units:read", u3).pipe(as(admin))
        assert.strictEqual(r1, u1) // home hospital
        assert.strictEqual(r2, u2) // unit membership
        assert.strictEqual(d3, "PermissionDenied:NoPermission")
        assert.strictEqual(r3, u3)
      }).pipe(Effect.provide(TestLayer)))

    it.effect("denies guests and allows the system", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const [u1] = units
        const guestDenial = yield* denial(policy.require("units:read", u1).pipe(as(Principal.guest)))
        const systemAllowed = yield* policy.require("units:read", u1).pipe(as(Principal.system("nightly-sync")))
        assert.strictEqual(guestDenial, "Unauthenticated")
        assert.strictEqual(systemAllowed, u1)
      }).pipe(Effect.provide(TestLayer)))

    it.effect("lets forbid override check", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const accepted = swap({ status: "accepted" })
        yield* policy.require("swaps:approve", accepted).pipe(as(manager))
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const result = yield* denial(policy.require("swaps:approve", accepted).pipe(as(impersonating)))
        assert.strictEqual(result, "PermissionDenied:Forbidden")
      }).pipe(Effect.provide(TestLayer)))

    it.effect("applies typed limits, expanded through aliases", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const viaText = Policy.limit(nurse, ["swaps:respond"])
        yield* policy.require("swaps:accept", swap({})).pipe(as(viaText))
        const nurseLimit = yield* denial(policy.require("units:read", units[0]).pipe(as(viaText)))
        assert.strictEqual(nurseLimit, "PermissionDenied:Limit")
        const managerViaText = pipe(manager, Policy.limit(["swaps:respond"]))
        const managerLimit = yield* denial(
          policy.require("swaps:approve", swap({ status: "accepted" })).pipe(as(managerViaText))
        )
        assert.strictEqual(managerLimit, "PermissionDenied:Limit")
      }).pipe(Effect.provide(TestLayer)))

    it.effect("supports data-last require, filter, can, decide, and explain for piping fetched resources", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const [u1, u2, u3] = units
        const authorized = yield* Effect.succeed(u1).pipe(
          Effect.flatMap(policy.require("units:read")),
          as(nurse)
        )
        assert.strictEqual(authorized, u1)
        const denied = yield* denial(
          Effect.succeed(u3).pipe(Effect.flatMap(policy.require("units:read")), as(nurse))
        )
        assert.strictEqual(denied, "PermissionDenied:NoPermission")

        const filtered = yield* Effect.succeed(units).pipe(
          Effect.flatMap(policy.filter("units:read")),
          as(nurse)
        )
        assert.deepStrictEqual(filtered.map((unit) => unit.id), [u1.id, u2.id])

        const filteredConcurrent = yield* Effect.succeed(units).pipe(
          Effect.flatMap(policy.filter("units:read", { concurrency: 2 })),
          as(nurse)
        )
        assert.deepStrictEqual(filteredConcurrent.map((unit) => unit.id), [u1.id, u2.id])

        const filteredWithUndefinedOpts = yield* Effect.succeed(units).pipe(
          Effect.flatMap(policy.filter("units:read", undefined)),
          as(nurse)
        )
        assert.deepStrictEqual(filteredWithUndefinedOpts.map((unit) => unit.id), [u1.id, u2.id])

        const filteredSet = yield* policy.filter("units:read", new Set(units), undefined).pipe(as(nurse))
        assert.deepStrictEqual(filteredSet.map((unit) => unit.id), [u1.id, u2.id])

        function* genUnits() {
          for (const unit of units) yield unit
        }
        const filteredGen = yield* policy.filter("units:read", genUnits()).pipe(as(nurse))
        assert.deepStrictEqual(filteredGen.map((unit) => unit.id), [u1.id, u2.id])

        const canRead = yield* Effect.succeed(u1).pipe(
          Effect.flatMap(policy.can("units:read")),
          as(nurse)
        )
        assert.isTrue(canRead)

        const decision = yield* Effect.succeed(u3).pipe(
          Effect.flatMap(policy.decide("units:read")),
          as(nurse)
        )
        assert.isTrue(Authorizer.isDeny(decision))

        const explanation = yield* Effect.succeed(u3).pipe(
          Effect.flatMap(policy.explain("units:read")),
          as(nurse)
        )
        assert.isTrue(Authorizer.isDeny(explanation.decision))
        assert.strictEqual(explanation.source, "check")
      }).pipe(Effect.provide(TestLayer)))

    it.effect("resolves the authenticated principal and rejects guests via authenticated", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const authed = yield* policy.authenticated.pipe(as(nurse))
        assert.strictEqual(authed.subject.id, "p-nurse")

        const guestErr = yield* Effect.flip(policy.authenticated.pipe(as(Principal.guest)))
        assert.strictEqual(guestErr._tag, "Unauthenticated")
        assert.isUndefined(guestErr.action)
        const encoded = yield* Schema.encodeEffect(PermissionError.Unauthenticated)(guestErr)
        assert.deepStrictEqual(encoded, { _tag: "Unauthenticated" })
        assert.isFalse("action" in encoded)

        const systemErr = yield* Effect.flip(policy.authenticated.pipe(as(Principal.system("cron"))))
        assert.strictEqual(systemErr._tag, "Unauthenticated")
      }).pipe(Effect.provide(TestLayer)))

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
        class SharedPolicy extends Permission.Service<SharedPolicy>()("test/SharedPolicy", {
          principal: CurrentPrincipal,
          rules: [SharedUnitRules]
        }) {}

        const policy = yield* SharedPolicy.use((p) => Effect.succeed(p)).pipe(Effect.provide(SharedPolicy.layer))
        const own = yield* policy.can("units:read", units[0]).pipe(as(nurse))
        const other = yield* policy.can("units:read", units[2]).pipe(as(nurse))
        const inspect = yield* policy.can("units:inspect", units[0]).pipe(as(nurse))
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
        class CapPolicy extends Permission.Service<CapPolicy>()("test/CapPolicy", {
          principal: CurrentPrincipal,
          rules: [
            Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
              status: principal.attributes.isSuperAdmin
            }))
          ]
        }) {}
        const allowed = yield* CapPolicy.use((p) => p.can("ops:status")).pipe(
          Effect.provideService(CurrentPrincipal, admin),
          Effect.provide(CapPolicy.layer)
        )
        const denied = yield* CapPolicy.use((p) => p.can("ops:status")).pipe(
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
        class CustomPerms extends Permission.Service<CustomPerms>()("test/CustomPerms", {
          principal: CurrentPrincipal,
          rules: [CustomUnitRules]
        }) {}
        const policy = yield* CustomPerms.use((p) => Effect.succeed(p)).pipe(Effect.provide(CustomPerms.layer))

        const sameHospital = yield* policy.can("units:read", units[0]).pipe(as(nurse))
        const otherHospital = yield* policy.can("units:read", units[1]).pipe(as(nurse))
        assert.isTrue(sameHospital)
        assert.isFalse(otherHospital)
      }))
  })

  describe("can, decide, and preflight", () => {
    it.effect("returns boolean from can and full Decision from decide", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const allowed = yield* policy.can("units:read", units[0]).pipe(as(nurse))
        const denied = yield* policy.can("units:read", units[2]).pipe(as(nurse))
        const allowDecision = yield* policy.decide("units:read", units[0]).pipe(as(nurse))
        const decision = yield* policy.decide("units:read", units[2]).pipe(as(nurse))
        assert.isTrue(allowed)
        assert.isFalse(denied)
        assert.isTrue(Authorizer.isAllow(allowDecision))
        assert.isFalse(Authorizer.isDeny(allowDecision))
        assert.isTrue(Authorizer.isDeny(decision))
        assert.isFalse(Authorizer.isAllow(decision))
        assert.deepStrictEqual(decision, Authorizer.deny("units:read", "NoPermission"))
      }).pipe(Effect.provide(TestLayer)))

    it.effect("checks whether a principal could perform an action at all via preflight", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const nurseCanUpdate = yield* policy.preflight("units:update").pipe(as(nurse))
        const managerCanUpdate = yield* policy.preflight("units:update").pipe(as(manager))
        const guestCanRead = yield* policy.preflight("units:read").pipe(as(Principal.guest))
        assert.isFalse(nurseCanUpdate)
        assert.isTrue(managerCanUpdate)
        assert.isFalse(guestCanRead)
      }).pipe(Effect.provide(TestLayer)))

    it.effect("lists the actions a principal could perform", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const forNurse = yield* policy.allowed.pipe(as(nurse))
        const forLimited = yield* policy.allowed.pipe(as(Policy.limit(nurse, ["units:read"])))
        const forGuest = yield* policy.allowed.pipe(as(Principal.guest))
        assert.deepStrictEqual(forNurse, ["units:read", "swaps:read", "swaps:accept"])
        assert.deepStrictEqual(forLimited, ["units:read"])
        assert.deepStrictEqual(forGuest, [])
      }).pipe(Effect.provide(TestLayer)))

    it.effect("lists the actions a principal may perform on one resource", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const pending = swap({ status: "pending" })
        const accepted = swap({ status: "accepted" })
        const recipient = yield* policy.allowedOn("swaps", pending).pipe(as(nurse))
        const approver = yield* Effect.succeed(accepted).pipe(
          Effect.flatMap(policy.allowedOn("swaps")),
          as(manager)
        )
        const guest = yield* policy.allowedOn("swaps", pending).pipe(as(Principal.guest))
        assert.deepStrictEqual(recipient, ["swaps:read", "swaps:accept"])
        assert.deepStrictEqual(approver, ["swaps:read", "swaps:approve"])
        assert.deepStrictEqual(guest, [])
      }).pipe(Effect.provide(TestLayer)))

    it("exposes the declared action names as a schema, without aliases", () => {
      assert.deepStrictEqual(Policy.ActionName.literals, [
        "units:read",
        "units:update",
        "swaps:read",
        "swaps:accept",
        "swaps:approve"
      ])
      assert.isFalse(Schema.is(Policy.ActionName)("swaps:respond"))
    })

    it.effect("fails via requirePreflight when a principal could never perform an action", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        yield* policy.requirePreflight("units:update").pipe(as(manager))
        const nurseUpdate = yield* denial(policy.requirePreflight("units:update").pipe(as(nurse)))
        const guestRead = yield* denial(policy.requirePreflight("units:read").pipe(as(Principal.guest)))
        assert.strictEqual(nurseUpdate, "PermissionDenied:NoPermission")
        assert.strictEqual(guestRead, "Unauthenticated")
      }).pipe(Effect.provide(TestLayer)))
  })

  describe("layerRelations", () => {
    const readSecondUnit = Policy.use((policy) => policy.can("units:read", units[1]).pipe(as(nurse)))

    it.effect("answers a relation with its resolver, using the layer's services", () =>
      Effect.gen(function*() {
        const Members = Context.Reference<ReadonlyArray<string>>("test/Members", { defaultValue: () => [] })
        const relations = Authorizer.layerRelations([
          UnitMembership.resolve((subject, unit) =>
            Effect.map(Members, (members) => members.includes(`${subject}@${unit}`))
          )
        ])
        const can = (members: ReadonlyArray<string>) =>
          readSecondUnit.pipe(
            Effect.provide(Policy.layer.pipe(
              Layer.provide(relations),
              Layer.provide(Layer.succeed(Members, members))
            ))
          )
        const member = yield* can(["p-nurse@u-2"])
        const stranger = yield* can([])
        assert.isTrue(member)
        assert.isFalse(stranger)
      }))

    it.effect("turns a failed lookup into PermissionUnavailable", () =>
      Effect.gen(function*() {
        const relations = Authorizer.layerRelations([
          UnitMembership.resolve(() => Effect.fail("database down"))
        ])
        const error = yield* readSecondUnit.pipe(
          Effect.provide(Policy.layer.pipe(Layer.provide(relations))),
          Effect.flip
        )
        assert.strictEqual(error._tag, "PermissionUnavailable")
      }))

    it.effect("dies on a relation with no resolver", () =>
      Effect.gen(function*() {
        const exit = yield* readSecondUnit.pipe(
          Effect.provide(Policy.layer.pipe(Layer.provide(Authorizer.layerRelations([])))),
          Effect.exit
        )
        assert.isTrue(Exit.hasDies(exit))
      }))

    it("rejects two resolvers for one relation", () => {
      const resolver = UnitMembership.resolve(() => Effect.succeed(true))
      assert.throws(() => Authorizer.layerRelations([resolver, resolver]), /"unit:member" is resolved twice/)
    })
  })

  describe("guard", () => {
    it.effect("runs the guarded effect only when allowed", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        let calls = 0
        const effect = Effect.sync(() => {
          calls++
          return "ran"
        })

        const allowed = yield* effect.pipe(policy.guard("units:read", units[0]), as(nurse))
        assert.strictEqual(allowed, "ran")
        assert.strictEqual(calls, 1)

        const denied = yield* denial(effect.pipe(policy.guard("units:read", units[2]), as(nurse)))
        assert.strictEqual(denied, "PermissionDenied:NoPermission")
        assert.strictEqual(calls, 1)
      }).pipe(Effect.provide(TestLayer)))
  })

  describe("requireAll", () => {
    it.effect("returns every item, or fails when one is denied", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const [u1, u2] = units
        const allowed = yield* policy.requireAll("units:read", [u1, u2]).pipe(as(nurse))
        const denied = yield* denial(policy.requireAll("units:read", units).pipe(as(nurse)))
        const guest = yield* denial(policy.requireAll("units:read", units).pipe(as(Principal.guest)))
        assert.deepStrictEqual(allowed.map((unit) => unit.id), ["u-1", "u-2"])
        assert.strictEqual(denied, "PermissionDenied:NoPermission")
        assert.strictEqual(guest, "Unauthenticated")
      }).pipe(Effect.provide(TestLayer)))

    it.effect("pipes data-last with and without options", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const load = Effect.succeed(units)
        const plain = yield* load.pipe(Effect.flatMap(policy.requireAll("units:read")), as(admin))
        const concurrent = yield* load.pipe(
          Effect.flatMap(policy.requireAll("units:read", { concurrency: 2 })),
          as(admin)
        )
        assert.strictEqual(plain.length, units.length)
        assert.strictEqual(concurrent.length, units.length)
      }).pipe(Effect.provide(TestLayer)))

    it.effect("allows an empty list", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const none = yield* policy.requireAll("units:read", []).pipe(as(Principal.guest))
        assert.deepStrictEqual(none, [])
      }).pipe(Effect.provide(TestLayer)))
  })

  describe("watch", () => {
    it.effect("ends a stream with the denial once a fresh principal loses access", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        let current: Principal.Principal<Member> = nurse
        const events = yield* Queue.unbounded<string>()
        const received: Array<string> = []
        const session = yield* Stream.fromQueue(events).pipe(
          Stream.interruptWhen(policy.watch(policy.require("units:read", units[0]), {
            principal: Effect.sync(() => current),
            interval: "5 minutes"
          })),
          Stream.runForEach((event) => Effect.sync(() => received.push(event))),
          Effect.forkChild({ startImmediately: true })
        )

        yield* TestClock.adjust("5 minutes")
        yield* Queue.offer(events, "after a passing check")
        yield* TestClock.adjust(0)
        assert.deepStrictEqual(received, ["after a passing check"])

        current = Principal.guest
        yield* TestClock.adjust("5 minutes")
        const result = yield* session.pipe(Fiber.join, denial)
        assert.strictEqual(result, "Unauthenticated")
      }).pipe(Effect.provide(TestLayer)))

    it.effect("fails when the principal can't be loaded", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const error = yield* policy.watch(policy.require("units:read", units[0]), {
          principal: Effect.fail("session expired" as const),
          interval: "5 minutes"
        }).pipe(Effect.flip)
        assert.strictEqual(error, "session expired")
      }).pipe(Effect.provide(TestLayer)))
  })

  describe("filter and plan", () => {
    it.effect("filters an iterable of resources in memory", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const visible = yield* policy.filter("units:read", units).pipe(as(nurse))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
      }).pipe(Effect.provide(TestLayer)))

    it.effect("plans the simplified condition a resource must satisfy", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const condition = yield* policy.plan("units:read").pipe(as(nurse))
        const visible = yield* Effect.filter(units, (unit) =>
          Condition.evaluate(condition, {
            principal: undefined,
            resource: unit,
            related: (_relation, subject, object) =>
              Effect.succeed(memberships.some((m) => m.subject === subject && m.object === object))
          }))
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
        const adminPlan = yield* policy.plan("units:read").pipe(as(admin))
        assert.isTrue(Condition.isAlways(adminPlan))
      }).pipe(Effect.provide(TestLayer)))

    it.effect("returns never when the principal could never pass", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const nurseUpdate = yield* policy.plan("units:update").pipe(as(nurse))
        const guestRead = yield* policy.plan("units:read").pipe(as(Principal.guest))
        assert.isTrue(Condition.isNever(nurseUpdate))
        assert.isTrue(Condition.isNever(guestRead))
      }).pipe(Effect.provide(TestLayer)))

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

        /** @effect-leakable-service */
        class UserPrincipal extends Context.Service<
          UserPrincipal,
          Principal.Principal<UserAttrs>
        >()("@jpowersdev/effect-permission/test/Permission.test/UserPrincipal") {}

        const DocRules = Permission.resource(UserPrincipal, "docs", Doc, ({ principal, resource: doc }) => ({
          read: {
            check: Condition.always,
            forbid: Condition.notEq(doc.blocked, false)
          },
          write: {
            check: Condition.always,
            forbid: Condition.not(principal.attributes.mfaVerified)
          },
          tag: Condition.not(Condition.oneOf(doc.tag, []))
        }))
        class DocPerms extends Permission.Service<DocPerms>()("test/DocPerms", {
          principal: UserPrincipal,
          rules: [DocRules]
        }) {}

        const policy = yield* DocPerms.use((p) => Effect.succeed(p)).pipe(Effect.provide(DocPerms.layer))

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
            const planned = yield* policy.plan(action).pipe(
              Effect.provideService(UserPrincipal, caller)
            )
            for (const doc of docs) {
              const checked = yield* policy.can(action, doc).pipe(
                Effect.provideService(UserPrincipal, caller)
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
        const undefBlocked = yield* policy.decide("docs:read", docs[2]).pipe(
          Effect.provideService(UserPrincipal, callers[0])
        )
        assert.deepStrictEqual(undefBlocked, Authorizer.deny("docs:read", "Forbidden"))

        const undefMfa = yield* policy.decide("docs:write", docs[0]).pipe(
          Effect.provideService(UserPrincipal, callers[2])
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

    /** @effect-leakable-service */
    class LazyPrincipal extends Context.Service<
      LazyPrincipal,
      Principal.Principal<LazyMember>
    >()("@jpowersdev/effect-permission/test/Permission.test/LazyPrincipal") {}

    class LazyPolicy extends Permission.Service<LazyPolicy>()("test/LazyPolicy", {
      principal: LazyPrincipal,
      rules: [
        Permission.resource(LazyPrincipal, "units", Unit, ({ principal, resource: unit }) => ({
          read: Condition.or(
            principal.attributes.isSuperAdmin,
            Condition.eq(unit.hospitalId, principal.attributes.homeHospitalId)
          )
        }))
      ]
    }) {}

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
      const run = <A, E2>(effect: Effect.Effect<A, E2, LazyPrincipal>) =>
        Effect.provideService(effect, LazyPrincipal, principal)
      return { principal, loads, run }
    }

    it.effect("loads an attribute once per principal, and only for rules that reach it", () =>
      Effect.gen(function*() {
        const policy = yield* LazyPolicy
        const [u1, u2] = units
        const admin = signIn(true, Effect.succeed("h-9"))
        yield* admin.run(policy.require("units:read", u2))
        const adminPlan = yield* admin.run(policy.plan("units:read"))
        assert.isTrue(Condition.isAlways(adminPlan))
        assert.strictEqual(admin.loads.count, 0)

        const nurse = signIn(false, Effect.succeed("h-1"))
        yield* nurse.run(policy.require("units:read", u1))
        const nurseDenial = yield* denial(nurse.run(policy.require("units:read", u2)))
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
        const plan = yield* nurse.run(policy.plan("units:read"))
        assert.strictEqual(plan._tag === "Compare" && plan.right, "h-1")
        const homeHospitalId = yield* nurse.principal.attributes.homeHospitalId
        assert.strictEqual(homeHospitalId, "h-1")
        assert.strictEqual(nurse.loads.count, 1)
      }).pipe(Effect.provide(LazyPolicy.layer)))

    it.effect("fails with PermissionUnavailable when an attribute can't load", () =>
      Effect.gen(function*() {
        const policy = yield* LazyPolicy
        const nurse = signIn(false, Effect.fail("database down"))
        const requireDenial = yield* denial(nurse.run(policy.require("units:read", units[0])))
        assert.strictEqual(requireDenial, "PermissionUnavailable")
        const planDenial = yield* denial(nurse.run(policy.plan("units:read")))
        assert.strictEqual(planDenial, "PermissionUnavailable")
        assert.strictEqual(nurse.loads.count, 1)
      }).pipe(Effect.provide(LazyPolicy.layer)))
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
        () => {
          class DupPolicy extends Permission.Service<DupPolicy>()("test/DupPolicy", {
            principal: CurrentPrincipal,
            rules: [a, b]
          }) {}
          return DupPolicy
        },
        /declared twice/
      )
    })

    it("rejects aliases that collide with actions, reference unknown entries, or form cycles", () => {
      const a = Permission.resource(CurrentPrincipal, "units", Unit, () => ({
        read: Condition.always,
        update: Condition.always
      }))
      assert.throws(
        () => {
          class CollidePolicy extends Permission.Service<CollidePolicy>()("test/CollidePolicy", {
            principal: CurrentPrincipal,
            rules: [a],
            aliases: { "units:read": ["units:update"] } as any
          }) {}
          return CollidePolicy
        },
        /collides with declared action/
      )
      assert.throws(
        () => {
          class UnknownPolicy extends Permission.Service<UnknownPolicy>()("test/UnknownPolicy", {
            principal: CurrentPrincipal,
            rules: [a],
            aliases: { "units:all": ["units:missing"] } as any
          }) {}
          return UnknownPolicy
        },
        /unknown action or alias/
      )
      assert.throws(
        () => {
          class CyclePolicy extends Permission.Service<CyclePolicy>()("test/CyclePolicy", {
            principal: CurrentPrincipal,
            rules: [a],
            aliases: {
              "units:a": ["units:b"],
              "units:b": ["units:a"]
            } as any
          }) {}
          return CyclePolicy
        },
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

    class OpsPolicy extends Permission.Service<OpsPolicy>()("test/OpsPolicy", {
      principal: CurrentPrincipal,
      rules: [OpsRules],
      aliases: {
        "ops:readonly": ["ops:diagnostics"]
      }
    }) {}

    const OpsLayer = OpsPolicy.layer.pipe(
      Layer.provide(Authorizer.layerRelationsMemory([OpsGrant.of("p-manager", "prod")]))
    )

    it.effect("checks and guards capabilities with a single action argument", () =>
      Effect.gen(function*() {
        const policy = yield* OpsPolicy
        const adminCan = yield* policy.can("ops:diagnostics").pipe(as(admin))
        const nurseCan = yield* policy.can("ops:diagnostics").pipe(as(nurse))
        const nurseDecision = yield* policy.decide("ops:diagnostics").pipe(as(nurse))
        assert.isTrue(adminCan)
        assert.isFalse(nurseCan)
        assert.deepStrictEqual(nurseDecision, Authorizer.deny("ops:diagnostics", "NoPermission"))

        const allowed = yield* policy.require("ops:bust-cache").pipe(as(admin))
        assert.isUndefined(allowed)
        const guarded = yield* Effect.succeed("busted").pipe(policy.guard("ops:bust-cache"), as(admin))
        assert.strictEqual(guarded, "busted")
        const nurseDenial = yield* denial(
          Effect.succeed("busted").pipe(policy.guard("ops:bust-cache"), as(nurse))
        )
        assert.strictEqual(nurseDenial, "PermissionDenied:NoPermission")
      }).pipe(Effect.provide(OpsLayer)))

    it.effect("evaluates relations during plan/preflight for capability actions", () =>
      Effect.gen(function*() {
        const policy = yield* OpsPolicy
        // Manager has the OpsGrant relation, nurse does not
        const managerCanDeploy = yield* policy.preflight("ops:deploy").pipe(as(manager))
        const nurseCanDeploy = yield* policy.preflight("ops:deploy").pipe(as(nurse))
        assert.isTrue(managerCanDeploy)
        assert.isFalse(nurseCanDeploy)
      }).pipe(Effect.provide(OpsLayer)))

    it.effect("enforces forbid, limits, guest, and system on resource-less rules", () =>
      Effect.gen(function*() {
        const policy = yield* OpsPolicy
        const impersonating = Principal.make({
          subject: admin.subject,
          attributes: { ...admin.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(policy.require("ops:bust-cache").pipe(as(impersonating)))
        assert.strictEqual(forbidden, "PermissionDenied:Forbidden")

        const limited = OpsPolicy.limit(admin, ["ops:readonly"])
        yield* policy.require("ops:diagnostics").pipe(as(limited))
        const limitDenial = yield* denial(policy.require("ops:bust-cache").pipe(as(limited)))
        assert.strictEqual(limitDenial, "PermissionDenied:Limit")

        const guestDenial = yield* denial(policy.require("ops:diagnostics").pipe(as(Principal.guest)))
        assert.strictEqual(guestDenial, "Unauthenticated")
        yield* policy.require("ops:bust-cache").pipe(as(Principal.system("cron")))
      }).pipe(Effect.provide(OpsLayer)))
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
        class ScopedPolicy extends Permission.Service<ScopedPolicy>()("test/ScopedPolicy", {
          principal: CurrentPrincipal,
          rules: [ScopedUnitRules]
        }) {}
        const policy = yield* ScopedPolicy.use((p) => Effect.succeed(p)).pipe(Effect.provide(ScopedPolicy.layer))

        // Same hospital allowed, other hospital denied automatically
        yield* policy.require("units:read", units[0]).pipe(as(nurse))
        const crossTenant = yield* denial(policy.require("units:read", units[1]).pipe(as(nurse)))
        assert.strictEqual(crossTenant, "PermissionDenied:NoPermission")

        // Action rule still applies on top of the scope
        const nonManager = yield* denial(policy.require("units:update", units[0]).pipe(as(nurse)))
        assert.strictEqual(nonManager, "PermissionDenied:NoPermission")
        yield* policy.require("units:update", units[0]).pipe(as(manager))

        // Base forbid applies across actions
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        const forbidden = yield* denial(policy.require("units:read", units[0]).pipe(as(impersonating)))
        assert.strictEqual(forbidden, "PermissionDenied:Forbidden")
      }))

    it.effect("Permission.forbid covers every action except the listed ones", () =>
      Effect.gen(function*() {
        const { attributes: caller } = Principal.refs(CurrentPrincipal)
        const ForbidUnitRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ resource }) => ({
          read: Condition.always,
          audit: { check: Condition.always, forbid: caller.managesUnits },
          update: { check: Condition.always, forbid: Condition.eq(resource.id, units[1].id) }
        })).pipe(
          Permission.forbid(caller.isImpersonating, { except: ["read", "audit"] })
        )
        class ForbidPolicy extends Permission.Service<ForbidPolicy>()("test/ForbidPolicy", {
          principal: CurrentPrincipal,
          rules: [ForbidUnitRules]
        }) {}
        const policy = yield* ForbidPolicy.use((p) => Effect.succeed(p)).pipe(Effect.provide(ForbidPolicy.layer))
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })

        yield* policy.require("units:read", units[0]).pipe(as(impersonating))
        yield* policy.require("units:update", units[0]).pipe(as(manager))
        const added = yield* denial(policy.require("units:update", units[0]).pipe(as(impersonating)))
        assert.strictEqual(added, "PermissionDenied:Forbidden")

        // An action's own forbid still applies, listed in `except` or not
        const own = yield* denial(policy.require("units:update", units[1]).pipe(as(manager)))
        assert.strictEqual(own, "PermissionDenied:Forbidden")
        const ownExcepted = yield* denial(policy.require("units:audit", units[0]).pipe(as(manager)))
        assert.strictEqual(ownExcepted, "PermissionDenied:Forbidden")
      }))

    it.effect("Permission.forbid's except does not loosen the scope's forbid", () =>
      Effect.gen(function*() {
        const { attributes: caller } = Principal.refs(CurrentPrincipal)
        const ScopedRules = Permission.scoped(
          CurrentPrincipal,
          Schema.Struct({ hospitalId: Schema.String }),
          () => ({ check: Condition.always, forbid: caller.isImpersonating })
        ).resource("units", Unit, () => ({ read: Condition.always })).pipe(
          Permission.forbid(caller.managesUnits, { except: ["read"] })
        )
        class ScopedForbidPolicy extends Permission.Service<ScopedForbidPolicy>()("test/ScopedForbidPolicy", {
          principal: CurrentPrincipal,
          rules: [ScopedRules]
        }) {}
        const policy = yield* ScopedForbidPolicy.use((p) => Effect.succeed(p)).pipe(
          Effect.provide(ScopedForbidPolicy.layer)
        )
        const impersonating = Principal.make({
          subject: manager.subject,
          attributes: { ...manager.attributes, isImpersonating: true }
        })
        yield* policy.require("units:read", units[0]).pipe(as(manager))
        const scoped = yield* denial(policy.require("units:read", units[0]).pipe(as(impersonating)))
        assert.strictEqual(scoped, "PermissionDenied:Forbidden")
      }))

    it("Permission.forbid rejects an except name that is not a declared action", () => {
      const rules = Permission.resource(CurrentPrincipal, "units", Unit, () => ({ read: Condition.always }))
      assert.throws(
        () => rules.pipe(Permission.forbid(Condition.always, { except: ["raed" as "read"] })),
        /except lists "units:raed"/
      )
    })

    it.effect("Permission.forbid matches except keys when the resource name contains a colon", () =>
      Effect.gen(function*() {
        const { attributes: caller } = Principal.refs(CurrentPrincipal)
        class ColonPolicy extends Permission.Service<ColonPolicy>()("test/ColonPolicy", {
          principal: CurrentPrincipal,
          rules: [
            Permission.resource(CurrentPrincipal, "org:units", Unit, () => ({
              read: Condition.always,
              update: Condition.always
            })).pipe(Permission.forbid(caller.managesUnits, { except: ["read"] }))
          ]
        }) {}
        const policy = yield* ColonPolicy.use((p) => Effect.succeed(p)).pipe(Effect.provide(ColonPolicy.layer))
        const allowed = yield* policy.allowedOn("org:units", units[0]).pipe(as(manager))
        assert.deepStrictEqual(allowed, ["org:units:read"])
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

        /** @effect-leakable-service */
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
        class StaffPolicy extends Permission.Service<StaffPolicy>()("test/StaffPolicy", {
          principal: StaffPrincipal,
          rules: [ConnectionRules]
        }) {}

        const policy = yield* StaffPolicy.use((p) => Effect.succeed(p)).pipe(Effect.provide(StaffPolicy.layer))

        const connA = Connection.make({ id: "conn-a", name: "North EHR" })
        const connB = Connection.make({ id: "conn-b", name: "South EHR" })
        const connC = Connection.make({ id: "conn-c", name: "West EHR" })

        const runAs = (principal: Principal.Principal<Staff>) => <A, E>(effect: Effect.Effect<A, E, StaffPrincipal>) =>
          Effect.provideService(effect, StaffPrincipal, principal)

        // Admin in conn-a, viewer in conn-b, no access to conn-c
        const mixedStaff = Principal.make({
          subject: "staff-1",
          attributes: {
            isSuperAdmin: false,
            rolesByConnection: Principal.lazy(Effect.succeed({ admin: ["conn-a"], viewer: ["conn-b"] }))
          }
        })

        // Can read both A and B, denied on C
        const readable = yield* policy.filter("connections:read", [connA, connB, connC]).pipe(
          runAs(mixedStaff)
        )
        assert.deepStrictEqual(readable.map((c) => c.id), ["conn-a", "conn-b"])

        // Can update A, denied on B (viewer only)
        yield* policy.require("connections:update", connA).pipe(runAs(mixedStaff))
        const viewerUpdate = yield* denial(
          policy.require("connections:update", connB).pipe(runAs(mixedStaff))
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
        const canUpdateAny = yield* policy.preflight("connections:update").pipe(runAs(viewerOnly))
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
        yield* policy.require("connections:update", connC).pipe(runAs(superAdmin))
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
      class CustomPolicy extends Permission.Service<CustomPolicy>()("test/CustomPolicyDescribe", {
        principal: CurrentPrincipal,
        rules: [CustomRules]
      }) {}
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
        const policy = yield* Policy
        const acceptedSwap = swap({ status: "accepted" })

        // Allowed swap approval (forbid clear, check passed)
        const allowed = yield* policy.explain("swaps:approve", acceptedSwap).pipe(as(manager))
        assert.strictEqual(allowed.decision._tag, "Allow")
        assert.strictEqual(allowed.source, "check")
        assert.strictEqual(allowed.forbid?.outcome, "false")
        assert.strictEqual(allowed.check?.outcome, "true")
        assert.include(Authorizer.formatExplanation(allowed), "ALLOW swaps:approve")
        assert.include(Authorizer.formatExplanation(allowed), "[false] attributes.isImpersonating")

        // Denied by check (NoPermission)
        const noPerm = yield* policy.explain("swaps:approve", acceptedSwap).pipe(as(nurse))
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
        const forbidden = yield* policy.explain("swaps:approve", acceptedSwap).pipe(as(impersonating))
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
      }).pipe(Effect.provide(TestLayer)))

    it.effect("explains fail-closed unknown forbid, prechecks, resource-less rules, and custom authorizer fallback", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        // Prechecks: guest, system, limit
        const guest = yield* policy.explain("units:read", units[0]).pipe(as(Principal.guest))
        assert.strictEqual(guest.source, "guest")
        assert.deepStrictEqual(guest.decision, Authorizer.deny("units:read", "Unauthenticated"))
        assert.include(Authorizer.formatExplanation(guest), "caller is a guest")

        const sys = yield* policy.explain("units:update", units[0]).pipe(as(Principal.system("worker")))
        assert.strictEqual(sys.source, "system")
        assert.strictEqual(sys.decision._tag, "Allow")
        assert.include(Authorizer.formatExplanation(sys), "caller is a system principal")

        const limited = Policy.limit(manager, ["units:read"])
        const limitDenied = yield* policy.explain("units:update", units[0]).pipe(as(limited))
        assert.strictEqual(limitDenied.source, "limit")
        assert.deepStrictEqual(limitDenied.decision, Authorizer.deny("units:update", "Limit"))
        assert.include(Authorizer.formatExplanation(limitDenied), "action is excluded by principal limits")

        // Fail-closed unknown forbid
        class FlaggedDoc extends Schema.Class<FlaggedDoc, { readonly brand: unique symbol }>("FlaggedDoc")({
          locked: Schema.NullOr(Schema.Boolean)
        }) {}
        const FlaggedRules = Permission.resource(CurrentPrincipal, "docs", FlaggedDoc, ({ resource: doc }) => ({
          delete: { check: Condition.always, forbid: Condition.notEq(doc.locked, false) }
        }))
        class FlaggedPolicy extends Permission.Service<FlaggedPolicy>()("test/FlaggedPolicy", {
          principal: CurrentPrincipal,
          rules: [FlaggedRules]
        }) {}
        const unknownForbid = yield* FlaggedPolicy.use((p) =>
          p.explain("docs:delete", FlaggedDoc.make({ locked: null }))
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
        class OpsPolicy extends Permission.Service<OpsPolicy>()("test/OpsExplainPolicy", {
          principal: CurrentPrincipal,
          rules: [OpsRules]
        }) {}
        const opsExplanation = yield* OpsPolicy.use((p) => p.explain("ops:diagnostics")).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(OpsPolicy.layer)
        )
        assert.strictEqual(opsExplanation.source, "check")
        assert.strictEqual(opsExplanation.check?.outcome, "false")
        assert.strictEqual(opsExplanation.check?.expression, "attributes.isSuperAdmin")

        // Fallback when Authorizer implementation does not provide explain (e.g. layerDenyAll)
        const fallback = yield* Policy.use((p) => p.explain("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, admin),
          Effect.provide(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer))
        )
        assert.strictEqual(fallback.source, "authorizer")
        assert.deepStrictEqual(fallback.decision, Authorizer.deny("units:read", "NoPermission"))
        assert.include(Authorizer.formatExplanation(fallback), "no rule breakdown available")
      }).pipe(Effect.provide(TestLayer)))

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
        class CustomPolicy extends Permission.Service<CustomPolicy>()("test/CustomPolicyLog", {
          principal: CurrentPrincipal,
          rules: [CustomRules]
        }) {}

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
          Authorizer.layer(CustomPolicy).pipe(Authorizer.logDenials(), CustomPolicy.fromAuthorizer),
          Logger.layer([captureLogger])
        )
        const runWithLevel =
          (level: "Debug" | "Info") => <A, E>(effect: Effect.Effect<A, E, CurrentPrincipal | CustomPolicy>) =>
            effect.pipe(
              Effect.provideService(CurrentPrincipal, nurse),
              Effect.provide(LoggedLayer),
              Effect.provideService(References.MinimumLogLevel, level)
            )

        // When Debug is enabled: logs formatted denial with annotations, runs custom check once, wire error unchanged
        const error = yield* Effect.flip(CustomPolicy.use((p) => p.require("units:check", units[0]))).pipe(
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
        yield* CustomPolicy.use((p) => p.require("units:read", units[0])).pipe(runWithLevel("Debug"))
        assert.strictEqual(logs.length, 1)

        // When MinimumLogLevel disables Debug: fast path runs, nothing is logged, custom check runs once
        yield* Effect.flip(CustomPolicy.use((p) => p.require("units:check", units[0]))).pipe(runWithLevel("Info"))
        assert.strictEqual(customRuns, 2)
        assert.strictEqual(logs.length, 1)

        // Custom level + plan denial (e.g. guest failing requirePreflight)
        const WarnLayer = Layer.merge(
          Authorizer.layer(CustomPolicy).pipe(Authorizer.logDenials({ level: "Warn" }), CustomPolicy.fromAuthorizer),
          Logger.layer([captureLogger])
        )
        const refused = yield* CustomPolicy.use((p) => p.requirePreflight("units:read")).pipe(
          Effect.provideService(CurrentPrincipal, Principal.guest),
          Effect.provide(WarnLayer),
          Effect.provideService(References.MinimumLogLevel, "Info"),
          denial
        )
        assert.strictEqual(refused, "Unauthenticated")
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

        const TappedLayer = Authorizer.layer(Policy).pipe(
          Authorizer.tap((explanation) => Effect.flatMap(AuditSink, (sink) => sink.record(explanation))),
          Policy.fromAuthorizer,
          Layer.provide(sinkLayer),
          Layer.provide(Authorizer.layerRelationsMemory(memberships))
        )
        const policy = yield* Policy.use((p) => Effect.succeed(p)).pipe(Effect.provide(TappedLayer))

        // Check invokes tap once with full explanation
        const decision = yield* policy.decide("swaps:approve", swap({ status: "accepted" })).pipe(as(nurse))
        assert.strictEqual(decision._tag, "Deny")
        assert.strictEqual(recorded.length, 1)
        assert.strictEqual(recorded[0].source, "check")
        assert.strictEqual(recorded[0].check?.outcome, "false")

        // Plan invokes tap once
        const plan = yield* policy.planDecision("units:update").pipe(as(nurse))
        assert.strictEqual(plan._tag, "Deny")
        assert.strictEqual(recorded.length, 2)
        assert.strictEqual(recorded[1].source, "plan")

        // Direct policy.explain does not re-trigger tap
        yield* policy.explain("swaps:approve", swap({ status: "accepted" })).pipe(as(nurse))
        assert.strictEqual(recorded.length, 2)
      }))

    it.effect("stacks Authorizer.tap and Authorizer.logDenials in either order while evaluating custom checks once", () =>
      Effect.gen(function*() {
        let customRuns = 0
        const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ custom }) => ({
          check: custom("counted", () =>
            Effect.sync(() => {
              customRuns++
              return false
            }))
        }))
        class StackPolicy extends Permission.Service<StackPolicy>()("test/StackPolicy", {
          principal: CurrentPrincipal,
          rules: [CustomRules]
        }) {}

        const logs: Array<string> = []
        const tapped: Array<Authorizer.Explanation> = []
        const captureLogger = Logger.make((options) => {
          logs.push(Array.isArray(options.message) ? String(options.message[0]) : String(options.message))
        })

        const tapFirst = Layer.merge(
          Authorizer.layer(StackPolicy).pipe(
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            Authorizer.logDenials({ level: "Info" }),
            StackPolicy.fromAuthorizer
          ),
          Logger.layer([captureLogger])
        )

        const logFirst = Layer.merge(
          Authorizer.layer(StackPolicy).pipe(
            Authorizer.logDenials({ level: "Info" }),
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            StackPolicy.fromAuthorizer
          ),
          Logger.layer([captureLogger])
        )

        yield* StackPolicy.use((p) => p.decide("units:check", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(tapFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(customRuns, 1)
        assert.strictEqual(tapped.length, 1)
        assert.strictEqual(logs.length, 1)

        yield* StackPolicy.use((p) => p.decide("units:check", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(logFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(customRuns, 2)
        assert.strictEqual(tapped.length, 2)
        assert.strictEqual(logs.length, 2)
      }))

    it.effect("runs inner tap and skips logging when logDenials level is disabled", () =>
      Effect.gen(function*() {
        let customRuns = 0
        const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ custom }) => ({
          check: custom("counted", () =>
            Effect.sync(() => {
              customRuns++
              return false
            }))
        }))
        class StackPolicy extends Permission.Service<StackPolicy>()("test/StackPolicyDisabledLog", {
          principal: CurrentPrincipal,
          rules: [CustomRules]
        }) {}

        const logs: Array<string> = []
        const tapped: Array<Authorizer.Explanation> = []
        const captureLogger = Logger.make((options) => {
          logs.push(Array.isArray(options.message) ? String(options.message[0]) : String(options.message))
        })

        const tapFirst = Layer.merge(
          Authorizer.layer(StackPolicy).pipe(
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            Authorizer.logDenials({ level: "Info" }),
            StackPolicy.fromAuthorizer
          ),
          Logger.layer([captureLogger])
        )

        yield* StackPolicy.use((p) => p.decide("units:check", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(tapFirst),
          Effect.provideService(References.MinimumLogLevel, "Warn")
        )
        assert.strictEqual(customRuns, 1)
        assert.strictEqual(tapped.length, 1)
        assert.strictEqual(logs.length, 0)
      }))

    it.effect("reports refusals, but not answers to questions", () =>
      Effect.gen(function*() {
        const tapped: Array<string> = []
        const logged: Array<unknown> = []
        const layer = Authorizer.layer(Policy).pipe(
          Authorizer.tap((explanation) => Effect.sync(() => void tapped.push(explanation.decision.action))),
          Authorizer.logDenials({ level: "Info" }),
          Policy.fromAuthorizer,
          Layer.provide(Authorizer.layerRelationsMemory(memberships)),
          Layer.provideMerge(Logger.layer([Logger.make(({ message }) => void logged.push(message))]))
        )
        yield* Effect.gen(function*() {
          const policy = yield* Policy
          const allowed = yield* policy.allowed.pipe(as(nurse))
          assert.notInclude(allowed, "units:update")
          const mayUpdate = yield* policy.preflight("units:update").pipe(as(nurse))
          assert.isFalse(mayUpdate)
          const canRead = yield* policy.can("units:read", units[2]).pipe(as(nurse))
          assert.isFalse(canRead)
          const readable = yield* policy.filter("units:read", units).pipe(as(nurse))
          assert.strictEqual(readable.length, 2)
          yield* policy.plan("units:update").pipe(as(nurse))
          assert.deepStrictEqual([tapped, logged], [[], []])

          yield* denial(policy.requirePreflight("units:update").pipe(as(nurse)))
          yield* denial(policy.require("units:read", units[2]).pipe(as(nurse)))
          assert.deepStrictEqual(tapped, ["units:update", "units:read"])
          assert.strictEqual(logged.length, 2)
        }).pipe(Effect.provide(layer))
      }))

    it.effect("notifies both tap and logDenials on stacked plan denials", () =>
      Effect.gen(function*() {
        const logs: Array<string> = []
        const tapped: Array<Authorizer.Explanation> = []
        const captureLogger = Logger.make((options) => {
          logs.push(Array.isArray(options.message) ? String(options.message[0]) : String(options.message))
        })

        const stacked = Layer.merge(
          Authorizer.layer(Policy).pipe(
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            Authorizer.logDenials({ level: "Info" }),
            Policy.fromAuthorizer,
            Layer.provide(Authorizer.layerRelationsMemory(memberships))
          ),
          Logger.layer([captureLogger])
        )

        yield* Policy.use((p) => p.planDecision("units:read")).pipe(
          Effect.provideService(CurrentPrincipal, Principal.guest),
          Effect.provide(stacked),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(tapped.length, 1)
        assert.strictEqual(tapped[0].source, "guest")
        assert.strictEqual(logs.length, 1)
      }))

    it.effect("stacks multiple Authorizer.tap layers in inner-to-outer order with single evaluation", () =>
      Effect.gen(function*() {
        let customRuns = 0
        const CustomRules = Permission.resource(CurrentPrincipal, "units", Unit, ({ custom }) => ({
          check: custom("counted", () =>
            Effect.sync(() => {
              customRuns++
              return false
            }))
        }))
        class StackPolicy extends Permission.Service<StackPolicy>()("test/StackPolicyTapOnTap", {
          principal: CurrentPrincipal,
          rules: [CustomRules]
        }) {}

        const tapOrder: Array<string> = []
        const tapOnTap = Authorizer.layer(StackPolicy).pipe(
          Authorizer.tap(() =>
            Effect.sync(() => {
              tapOrder.push("inner")
            })
          ),
          Authorizer.tap(() =>
            Effect.sync(() => {
              tapOrder.push("outer")
            })
          ),
          StackPolicy.fromAuthorizer
        )
        yield* StackPolicy.use((p) => p.decide("units:check", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(tapOnTap)
        )
        assert.strictEqual(customRuns, 1)
        assert.deepStrictEqual(tapOrder, ["inner", "outer"])
      }))

    it.effect("preserves the authorizer receiver when decorating an explain method that uses this", () =>
      Effect.gen(function*() {
        class ReceiverAuthorizer {
          readonly reason = "Forbidden" as const
          check(request: Authorizer.Request) {
            return Effect.succeed(Authorizer.deny(request.action, this.reason))
          }
          plan(request: { readonly principal: Principal.Principal<unknown>; readonly action: string }) {
            return Effect.succeed(Authorizer.deny(request.action, this.reason))
          }
          explain(request: Authorizer.Request) {
            return this.check(request).pipe(
              Effect.map((decision): Authorizer.Explanation => ({ decision, source: "forbid" }))
            )
          }
        }

        const tapped: Array<Authorizer.Explanation> = []
        const layer = Layer.succeed(Authorizer.Authorizer, new ReceiverAuthorizer()).pipe(
          Authorizer.tap((entry) =>
            Effect.sync(() => {
              tapped.push(entry)
            })
          ),
          Authorizer.logDenials({ level: "Info" }),
          Policy.fromAuthorizer
        )

        const decision = yield* Policy.use((p) => p.decide("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(layer),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.deepStrictEqual(decision, Authorizer.deny("units:read", "Forbidden"))
        assert.strictEqual(tapped.length, 1)
        assert.strictEqual(tapped[0].source, "forbid")

        const direct = yield* Policy.use((p) => p.explain("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(layer),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(direct.source, "forbid")
        assert.strictEqual(tapped.length, 1)
      }))

    it.effect("does not trigger tap or logDenials on direct policy.explain even when base Authorizer lacks explain", () =>
      Effect.gen(function*() {
        let baseChecks = 0
        const checkOnlyLayer = Layer.succeed(Authorizer.Authorizer, {
          check: (request) =>
            Effect.sync(() => {
              baseChecks++
              return Authorizer.deny(request.action, "NoPermission")
            }),
          plan: (request) => Effect.succeed(Authorizer.deny(request.action, "NoPermission"))
        })

        const logs: Array<string> = []
        const tapped: Array<Authorizer.Explanation> = []
        const captureLogger = Logger.make((options) => {
          logs.push(Array.isArray(options.message) ? String(options.message[0]) : String(options.message))
        })

        const tapFirst = Layer.merge(
          checkOnlyLayer.pipe(
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            Authorizer.logDenials({ level: "Info" }),
            Policy.fromAuthorizer
          ),
          Logger.layer([captureLogger])
        )

        const logFirst = Layer.merge(
          checkOnlyLayer.pipe(
            Authorizer.logDenials({ level: "Info" }),
            Authorizer.tap((entry) =>
              Effect.sync(() => {
                tapped.push(entry)
              })
            ),
            Policy.fromAuthorizer
          ),
          Logger.layer([captureLogger])
        )

        // Direct explain on tapFirst: runs base.check once, triggers neither observer
        const exp1 = yield* Policy.use((p) => p.explain("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(tapFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(exp1.source, "authorizer")
        assert.strictEqual(baseChecks, 1)
        assert.strictEqual(tapped.length, 0)
        assert.strictEqual(logs.length, 0)

        // Direct explain on logFirst: runs base.check once, triggers neither observer
        const exp2 = yield* Policy.use((p) => p.explain("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(logFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(exp2.source, "authorizer")
        assert.strictEqual(baseChecks, 2)
        assert.strictEqual(tapped.length, 0)
        assert.strictEqual(logs.length, 0)

        // Normal decide on both orders triggers both observers once with single base.check
        yield* Policy.use((p) => p.decide("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(tapFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(baseChecks, 3)
        assert.strictEqual(tapped.length, 1)
        assert.strictEqual(logs.length, 1)

        yield* Policy.use((p) => p.decide("units:read", units[0])).pipe(
          Effect.provideService(CurrentPrincipal, nurse),
          Effect.provide(logFirst),
          Effect.provideService(References.MinimumLogLevel, "Info")
        )
        assert.strictEqual(baseChecks, 4)
        assert.strictEqual(tapped.length, 2)
        assert.strictEqual(logs.length, 2)
      }))

    it.effect("captures Authorizer at layer construction so local Authorizer overrides have no effect", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const allowed = yield* policy.can("units:read", units[0]).pipe(
          Effect.provideService(Authorizer.Authorizer, {
            check: (request) => Effect.succeed(Authorizer.deny(request.action, "NoPermission")),
            plan: (request) => Effect.succeed(Authorizer.deny(request.action, "NoPermission"))
          }),
          as(nurse)
        )
        assert.isTrue(allowed)
      }).pipe(Effect.provide(TestLayer)))

    it.effect("returns full plan decisions from policy.planDecision", () =>
      Effect.gen(function*() {
        const policy = yield* Policy
        const guestDecision = yield* policy.planDecision("units:read").pipe(as(Principal.guest))
        assert.deepStrictEqual(guestDecision, Authorizer.deny("units:read", "Unauthenticated"))

        const nurseUpdate = yield* policy.planDecision("units:update").pipe(as(nurse))
        assert.deepStrictEqual(nurseUpdate, Authorizer.deny("units:update", "NoPermission"))

        const nurseRead = yield* policy.planDecision("units:read").pipe(as(nurse))
        assert.strictEqual(nurseRead._tag, "Allow")
      }).pipe(Effect.provide(TestLayer)))
  })
})
