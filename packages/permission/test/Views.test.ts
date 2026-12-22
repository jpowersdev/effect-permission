import { assert, describe, it } from "@effect/vitest"
import {
  Authorizer,
  Condition,
  Permission,
  PermissionError,
  PermissionMap,
  PermissionMiddleware,
  Principal
} from "@jpowersdev/effect-permission"
import { Context, Effect, Exit, FileSystem, Layer, Logger, Path, References, Schema, Struct } from "effect"
import { Etag, HttpPlatform } from "effect/http"
import { HttpApi, HttpApiBuilder, HttpApiEndpoint, HttpApiGroup, HttpApiTest } from "effect/http-api"

const ContactFull = Schema.Struct({
  phone: Schema.String,
  secretNote: Schema.String
})

const ContactPublic = Schema.Struct({
  phone: Schema.String
})

class Patient extends Schema.TaggedClass<Patient, { readonly brand: unique symbol }>()("Patient", {
  id: Schema.String,
  hospitalId: Schema.String,
  unitId: Schema.String,
  initials: Schema.String,
  dob: Schema.String,
  ssn: Schema.String,
  clinicalNotes: Schema.String,
  psychNotes: Schema.String,
  contact: ContactFull,
  nickname: Schema.optionalKey(Schema.String)
}) {}

class PatientClinical extends Schema.TaggedClass<PatientClinical, { readonly brand: unique symbol }>()("Clinical", {
  id: Schema.String,
  unitId: Schema.String,
  initials: Schema.String,
  dob: Schema.String,
  clinicalNotes: Schema.String,
  contact: ContactPublic,
  nickname: Schema.optionalKey(Schema.String)
}) {}

const PatientBilling = Schema.TaggedStruct("Billing", {
  ...Struct.pick(Patient.fields, ["id", "unitId", "initials", "dob", "ssn"])
})

const PatientSummary = Schema.TaggedStruct("Summary", {
  ...Struct.pick(Patient.fields, ["id", "unitId", "initials"])
})

interface Staff {
  readonly hospitalId: string
  readonly roles: ReadonlyArray<"nurse" | "billing" | "frontdesk">
  readonly isImpersonating: boolean
  readonly clearanceLevel?: number | undefined
}

/** @effect-leakable-service */
class StaffPrincipal extends Context.Service<
  StaffPrincipal,
  Principal.Principal<Staff>
>()("@jpowersdev/effect-permission/test/Views.test/StaffPrincipal") {}

const TreatingProvider = Condition.relation<string, string>("patient:treating")

const HospitalScope = Permission.scoped(
  StaffPrincipal,
  Schema.Struct({ hospitalId: Schema.String }),
  ({ principal, resource }) => ({
    check: Condition.eq(resource.hospitalId, principal.attributes.hospitalId),
    forbid: principal.attributes.isImpersonating
  })
)

const PatientRules = HospitalScope.resource(
  "patients",
  Patient,
  ({ principal, resource: patient }) => {
    const isNurse = Condition.oneOf("nurse", principal.attributes.roles)
    const isBilling = Condition.oneOf("billing", principal.attributes.roles)
    const isTreating = Condition.related(TreatingProvider, principal.subject.id, patient.id)
    return {
      read: {
        views: [
          { schema: PatientClinical, when: isNurse.pipe(Condition.and(isTreating)) },
          { schema: PatientBilling, when: isBilling },
          { schema: PatientSummary, when: Condition.always }
        ]
      },
      readStrict: {
        views: [
          { schema: PatientClinical, when: isNurse.pipe(Condition.and(isTreating)) },
          { schema: PatientBilling, when: isBilling }
        ]
      }
    }
  }
)

class PatientPolicy
  extends Permission.Service<PatientPolicy>()("@jpowersdev/effect-permission/test/Views.test/PatientPolicy", {
    principal: StaffPrincipal,
    rules: [PatientRules]
  })
{}

const makeStaff = (subject: string, overrides: Partial<Staff> = {}): Principal.Authenticated<Staff> =>
  Principal.make({
    subject,
    attributes: {
      hospitalId: "h-1",
      roles: ["frontdesk"] as ReadonlyArray<"nurse" | "billing" | "frontdesk">,
      isImpersonating: false,
      ...overrides
    } satisfies Staff
  })

const patient1 = Patient.make({
  id: "pat-1",
  hospitalId: "h-1",
  unitId: "u-1",
  initials: "A.B.",
  dob: "1985-04-12",
  ssn: "999-00-1111",
  clinicalNotes: "Post-op stable",
  psychNotes: "CONFIDENTIAL_PSYCH_NOTE",
  contact: { phone: "555-0100", secretNote: "HIDDEN_CONTACT_NOTE" }
})

const patient2 = Patient.make({
  id: "pat-2",
  hospitalId: "h-1",
  unitId: "u-2",
  initials: "C.D.",
  dob: "1990-08-22",
  ssn: "999-00-2222",
  clinicalNotes: "Routine follow-up",
  psychNotes: "CONFIDENTIAL_PSYCH_NOTE_2",
  contact: { phone: "555-0200", secretNote: "HIDDEN_CONTACT_NOTE_2" },
  nickname: "Chris"
})

const patientOtherHospital = Patient.make({
  id: "pat-3",
  hospitalId: "h-2",
  unitId: "u-9",
  initials: "E.F.",
  dob: "1977-01-03",
  ssn: "999-00-3333",
  clinicalNotes: "External",
  psychNotes: "CONFIDENTIAL_PSYCH_NOTE_3",
  contact: { phone: "555-0300", secretNote: "HIDDEN_CONTACT_NOTE_3" }
})

const TestLayer = PatientPolicy.layer.pipe(
  Layer.provide(Authorizer.layerRelationsMemory([TreatingProvider.of("u-nurse", "pat-1")]))
)

const runAs =
  (principal: Principal.Principal<Staff>) => <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | PatientPolicy>) =>
    effect.pipe(Effect.provideService(StaffPrincipal, principal), Effect.provide(TestLayer))

describe("Resource views", () => {
  it.effect("projects the first matching TaggedClass or TaggedStruct view and strips unlisted and nested fields", () =>
    Effect.gen(function*() {
      const nurse = makeStaff("u-nurse", { roles: ["nurse", "billing"] })
      const billing = makeStaff("u-billing", { roles: ["billing"] })
      const desk = makeStaff("u-desk", { roles: ["frontdesk"] })

      // Nurse treating pat-1 matches Clinical first (even though also billing), preserving class identity & stripping nested excess
      const clinicalView = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(runAs(nurse))
      assert.strictEqual(clinicalView._tag, "Clinical")
      assert.isTrue(clinicalView instanceof PatientClinical)
      assert.isFalse("ssn" in clinicalView)
      assert.isFalse("psychNotes" in clinicalView)
      assert.isFalse(Object.hasOwn(clinicalView, "nickname"))
      if (clinicalView._tag === "Clinical") {
        assert.deepStrictEqual(clinicalView.contact, { phone: "555-0100" })
        assert.isFalse("secretNote" in clinicalView.contact)
      }

      // Curried data-last require projects identically and preserves present optionalKey
      const nurseOnPat2 = makeStaff("u-nurse2", { roles: ["nurse"] })
      const withRel = PatientPolicy.layer.pipe(
        Layer.provide(Authorizer.layerRelationsMemory([TreatingProvider.of("u-nurse2", "pat-2")]))
      )
      const withOptional = yield* PatientPolicy.use((p) =>
        Effect.succeed(patient2).pipe(Effect.flatMap(p.require("patients:read")))
      ).pipe(
        Effect.provideService(StaffPrincipal, nurseOnPat2),
        Effect.provide(withRel)
      )
      assert.strictEqual(withOptional._tag, "Clinical")
      if (withOptional._tag === "Clinical") {
        assert.strictEqual(withOptional.nickname, "Chris")
      }

      // Billing gets Billing struct without clinicalNotes or psychNotes, with normal Object.prototype
      const billingView = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(runAs(billing))
      assert.strictEqual(billingView._tag, "Billing")
      assert.strictEqual(Object.getPrototypeOf(billingView), Object.prototype)
      assert.strictEqual(typeof billingView.hasOwnProperty, "function")
      assert.isTrue(Object.prototype.hasOwnProperty.call(billingView, "id"))
      assert.deepStrictEqual(billingView as unknown, {
        _tag: "Billing",
        id: "pat-1",
        unitId: "u-1",
        initials: "A.B.",
        dob: "1985-04-12",
        ssn: "999-00-1111"
      })

      // Frontdesk falls through to Summary
      const summaryView = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(runAs(desk))
      assert.strictEqual(summaryView._tag, "Summary")
      assert.deepStrictEqual(summaryView as unknown, {
        _tag: "Summary",
        id: "pat-1",
        unitId: "u-1",
        initials: "A.B."
      })
    }))

  it.effect("enforces scoped base check and forbid before view selection, and denies when no view matches", () =>
    Effect.gen(function*() {
      const nurse = makeStaff("u-nurse", { roles: ["nurse"] })
      const impersonating = makeStaff("u-nurse", { roles: ["nurse"], isImpersonating: true })
      const desk = makeStaff("u-desk", { roles: ["frontdesk"] })

      // Different hospital fails scoped base check
      const wrongHospital = yield* PatientPolicy.use((p) => p.require("patients:read", patientOtherHospital)).pipe(
        Effect.flip,
        runAs(nurse)
      )
      assert.strictEqual(wrongHospital._tag, "PermissionDenied")
      if (wrongHospital._tag === "PermissionDenied") {
        assert.strictEqual(wrongHospital.reason, "NoPermission")
      }

      // Scoped forbid overrides views
      const forbidden = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.flip,
        runAs(impersonating)
      )
      assert.strictEqual(forbidden._tag, "PermissionDenied")
      if (forbidden._tag === "PermissionDenied") {
        assert.strictEqual(forbidden.reason, "Forbidden")
      }

      // Strict views without fallback denies frontdesk
      const noMatch = yield* PatientPolicy.use((p) => p.require("patients:readStrict", patient1)).pipe(
        Effect.flip,
        runAs(desk)
      )
      assert.strictEqual(noMatch._tag, "PermissionDenied")
      if (noMatch._tag === "PermissionDenied") {
        assert.strictEqual(noMatch.reason, "NoPermission")
      }
      const canStrict = yield* PatientPolicy.use((p) => p.can("patients:readStrict", patient1)).pipe(runAs(desk))
      assert.isFalse(canStrict)
    }))

  it.effect("supports data-last filter for piping viewed resource lists", () =>
    Effect.gen(function*() {
      const nurse = makeStaff("u-nurse", { roles: ["nurse"] })
      const projected = yield* PatientPolicy.use((p) =>
        Effect.succeed([patient1, patient2, patientOtherHospital]).pipe(Effect.flatMap(p.filter("patients:read")))
      ).pipe(runAs(nurse))
      assert.deepStrictEqual(
        projected.map((item) => ({ _tag: item._tag, id: item.id })),
        [
          { _tag: "Clinical", id: "pat-1" },
          { _tag: "Summary", id: "pat-2" }
        ]
      )
    }))

  it.effect("falls through on unknown view conditions, skips later views on match, and propagates operational failures", () =>
    Effect.gen(function*() {
      let secondViewRuns = 0
      const DynamicRules = Permission.resource(
        StaffPrincipal,
        "patients",
        Patient,
        ({ custom, principal }) => ({
          unknownFallback: {
            views: [
              // clearanceLevel is undefined -> SQL 3VL unknown -> falls through to Summary
              { schema: PatientBilling, when: Condition.gte(principal.attributes.clearanceLevel, 5) },
              { schema: PatientSummary, when: Condition.always }
            ]
          },
          shortCircuit: {
            views: [
              { schema: PatientSummary, when: Condition.always },
              {
                schema: PatientBilling,
                when: custom("should-not-run", () =>
                  Effect.sync(() => {
                    secondViewRuns++
                    return true
                  }))
              }
            ]
          },
          failingEarlier: {
            views: [
              {
                schema: PatientBilling,
                when: custom("broken-service", () => Effect.fail("upstream-down"))
              },
              { schema: PatientSummary, when: Condition.always }
            ]
          }
        })
      )
      class DynamicPolicy
        extends Permission.Service<DynamicPolicy>()("@jpowersdev/effect-permission/test/Views.test/DynamicPolicy", {
          principal: StaffPrincipal,
          rules: [DynamicRules]
        })
      {}
      const caller = makeStaff("u-1")
      const run = <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | DynamicPolicy>) =>
        effect.pipe(Effect.provideService(StaffPrincipal, caller), Effect.provide(DynamicPolicy.layer))

      const fallback = yield* DynamicPolicy.use((p) => p.require("patients:unknownFallback", patient1)).pipe(run)
      assert.strictEqual(fallback._tag, "Summary")

      const skipped = yield* DynamicPolicy.use((p) => p.require("patients:shortCircuit", patient1)).pipe(run)
      assert.strictEqual(skipped._tag, "Summary")
      assert.strictEqual(secondViewRuns, 0)

      // Operational error in earlier view propagates instead of silently falling back
      const unavailable = yield* DynamicPolicy.use((p) => p.require("patients:failingEarlier", patient1)).pipe(
        Effect.flip,
        run
      )
      assert.strictEqual(unavailable._tag, "PermissionUnavailable")
    }))

  it.effect("filters and projects heterogeneous rows in one authorizer call per item", () =>
    Effect.gen(function*() {
      const nurse = makeStaff("u-nurse", { roles: ["nurse"] })
      let checks = 0
      const BaseAuthorizerLayer = Authorizer.layer(PatientPolicy).pipe(
        Layer.provide(Authorizer.layerRelationsMemory([TreatingProvider.of("u-nurse", "pat-1")]))
      )
      const CountingLayer = Authorizer.Authorizer.pipe(
        Effect.map((base) =>
          Authorizer.Authorizer.of({
            ...base,
            check: (req) => {
              checks++
              return base.check(req)
            }
          })
        ),
        Layer.effect(Authorizer.Authorizer),
        Layer.provide(BaseAuthorizerLayer),
        PatientPolicy.fromAuthorizer
      )

      const results = yield* PatientPolicy.use((p) =>
        p.filter("patients:read", [patient1, patientOtherHospital, patient2], { concurrency: 2 })
      ).pipe(
        Effect.provideService(StaffPrincipal, nurse),
        Effect.provide(CountingLayer)
      )

      assert.strictEqual(checks, 3)
      assert.strictEqual(results.length, 2)
      // pat-1 is treated by u-nurse -> Clinical; pat-3 dropped; pat-2 same hospital -> Summary
      assert.strictEqual(results[0]._tag, "Clinical")
      assert.strictEqual(results[0].id, "pat-1")
      assert.strictEqual(results[1]._tag, "Summary")
      assert.strictEqual(results[1].id, "pat-2")
    }))

  it.effect("selects the first view for Principal.system and fails closed for malformed custom authorizers and layerUnsafeAllowAll", () =>
    Effect.gen(function*() {
      const sys = Principal.system("nightly-export")
      const sysView = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(runAs(sys))
      assert.strictEqual(sysView._tag, "Clinical")
      assert.isFalse("psychNotes" in sysView)

      const sysPlan = yield* PatientPolicy.use((p) => p.plan("patients:read")).pipe(runAs(sys))
      assert.isTrue(Condition.isAlways(sysPlan))

      // layerUnsafeAllowAll returns bare allow without view -> fails closed with PermissionUnavailable
      const desk = makeStaff("u-desk")
      const unsafeErr = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.flip,
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(Authorizer.layerUnsafeAllowAll.pipe(PatientPolicy.fromAuthorizer))
      )
      assert.strictEqual(unsafeErr._tag, "PermissionUnavailable")

      // Custom authorizer selecting a valid view works
      const ValidCustom = Layer.succeed(Authorizer.Authorizer, {
        check: ({ action }) => Effect.succeed(Authorizer.allowView(action, "Summary")),
        plan: ({ action }) => Effect.succeed(Authorizer.allow(action))
      }).pipe(PatientPolicy.fromAuthorizer)
      const customOk = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(ValidCustom)
      )
      assert.strictEqual(customOk._tag, "Summary")

      // Unknown view name fails closed across require, can, decide, filter, and explain
      const BadViewCustom = Layer.succeed(Authorizer.Authorizer, {
        check: ({ action }) => Effect.succeed(Authorizer.allowView(action, "NonExistent")),
        plan: ({ action }) => Effect.succeed(Authorizer.allow(action))
      }).pipe(PatientPolicy.fromAuthorizer)
      const badOps: ReadonlyArray<
        Effect.Effect<void, PermissionError.PermissionError, StaffPrincipal | PatientPolicy>
      > = [
        PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(Effect.asVoid),
        PatientPolicy.use((p) => p.can("patients:read", patient1)).pipe(Effect.asVoid),
        PatientPolicy.use((p) => p.decide("patients:read", patient1)).pipe(Effect.asVoid),
        PatientPolicy.use((p) => p.filter("patients:read", [patient1])).pipe(Effect.asVoid),
        PatientPolicy.use((p) => p.explain("patients:read", patient1)).pipe(Effect.asVoid)
      ]
      for (const op of badOps) {
        const err = yield* op.pipe(
          Effect.flip,
          Effect.provideService(StaffPrincipal, desk),
          Effect.provide(BadViewCustom)
        )
        assert.strictEqual(err._tag, "PermissionUnavailable")
      }

      // Wrong action in Allow fails closed
      const WrongActionCustom = Layer.succeed(Authorizer.Authorizer, {
        check: () => Effect.succeed(Authorizer.allowView("patients:readStrict", "Summary")),
        plan: ({ action }) => Effect.succeed(Authorizer.allow(action))
      }).pipe(PatientPolicy.fromAuthorizer)
      const wrongActionErr = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.flip,
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(WrongActionCustom)
      )
      assert.strictEqual(wrongActionErr._tag, "PermissionUnavailable")
    }))

  it.effect("rejects policy.guard at runtime for view-bearing actions", () =>
    Effect.gen(function*() {
      const exit = yield* PatientPolicy.use((p) => {
        const policyAny = p as unknown as {
          readonly guard: (
            action: string,
            resource: Patient
          ) => <X, E, R>(effect: Effect.Effect<X, E, R>) => Effect.Effect<X, E, R>
        }
        return Effect.succeed(patient1).pipe(policyAny.guard("patients:read", patient1))
      }).pipe(
        runAs(makeStaff("u-desk")),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(exit))
      if (Exit.isFailure(exit)) {
        assert.include(String(exit.cause), "declares views")
      }
    }))

  it.effect("includes views in plan so preflight rejects callers who cannot match any view", () =>
    Effect.gen(function*() {
      const desk = makeStaff("u-desk", { roles: ["frontdesk"] })
      const billing = makeStaff("u-billing", { roles: ["billing"] })

      // readStrict has only nurse+treating and billing -> frontdesk folds to Condition.never
      const deskStrictPlan = yield* PatientPolicy.use((p) => p.plan("patients:readStrict")).pipe(runAs(desk))
      const deskPreflight = yield* PatientPolicy.use((p) => p.preflight("patients:readStrict")).pipe(runAs(desk))
      assert.isTrue(Condition.isNever(deskStrictPlan))
      assert.isFalse(deskPreflight)

      // Billing matches Billing view -> plan folds to hospitalId === "h-1"
      const billingStrictPlan = yield* PatientPolicy.use((p) => p.plan("patients:readStrict")).pipe(runAs(billing))
      const billingPreflight = yield* PatientPolicy.use((p) => p.preflight("patients:readStrict")).pipe(runAs(billing))
      assert.isFalse(Condition.isNever(billingStrictPlan))
      assert.isTrue(billingPreflight)
    }))

  it.effect("explains view selection and keeps decisions identical with Authorizer.tap and logDenials", () =>
    Effect.gen(function*() {
      const billing = makeStaff("u-billing", { roles: ["billing"] })
      const desk = makeStaff("u-desk", { roles: ["frontdesk"] })

      const allowedExp = yield* PatientPolicy.use((p) => p.explain("patients:read", patient1)).pipe(runAs(billing))
      assert.strictEqual(allowedExp.source, "views")
      assert.strictEqual(allowedExp.decision._tag, "Allow")
      if (allowedExp.decision._tag === "Allow") {
        assert.strictEqual(allowedExp.decision.view, "Billing")
      }
      assert.deepStrictEqual(
        allowedExp.views?.map((v) => [v.view, v.outcome]),
        [
          ["Clinical", "not-matched"],
          ["Billing", "selected"],
          ["Summary", "skipped"]
        ]
      )
      const formattedAllow = Authorizer.formatExplanation(allowedExp)
      assert.include(formattedAllow, "ALLOW patients:read [Billing]")
      assert.include(formattedAllow, "[selected] Billing")
      assert.include(formattedAllow, "[skipped] Summary")

      // Denied because no view matched
      const deniedExp = yield* PatientPolicy.use((p) => p.explain("patients:readStrict", patient1)).pipe(runAs(desk))
      assert.strictEqual(deniedExp.source, "views")
      assert.strictEqual(deniedExp.decision._tag, "Deny")
      assert.deepStrictEqual(
        deniedExp.views?.map((v) => [v.view, v.outcome]),
        [
          ["Clinical", "not-matched"],
          ["Billing", "not-matched"]
        ]
      )
      assert.include(Authorizer.formatExplanation(deniedExp), "DENY patients:readStrict (NoPermission)")

      // logDenials and tap keep exact same view selection and do not leak PHI values in logs
      const logs: Array<string> = []
      const captureLogger = Logger.make(({ message }) => {
        logs.push(Array.isArray(message) ? message.map(String).join(" ") : String(message))
      })
      const LoggedLayer = Layer.mergeAll(
        Authorizer.layer(PatientPolicy).pipe(
          Authorizer.logDenials({ level: "Warn" }),
          PatientPolicy.fromAuthorizer,
          Layer.provide(Authorizer.layerRelationsMemory([TreatingProvider.of("u-nurse", "pat-1")]))
        ),
        Logger.layer([captureLogger])
      )
      const billingLogged = yield* PatientPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.provideService(StaffPrincipal, billing),
        Effect.provide(LoggedLayer),
        Effect.provideService(References.MinimumLogLevel, "Info")
      )
      assert.strictEqual(billingLogged._tag, "Billing")
      assert.strictEqual(logs.length, 0)

      const deniedLogged = yield* PatientPolicy.use((p) => p.require("patients:readStrict", patient1)).pipe(
        Effect.flip,
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(LoggedLayer),
        Effect.provideService(References.MinimumLogLevel, "Info")
      )
      assert.strictEqual(deniedLogged._tag, "PermissionDenied")
      assert.strictEqual(logs.length, 1)
      assert.include(logs[0], "DENY patients:readStrict (NoPermission)")
      assert.isFalse(logs[0].includes("CONFIDENTIAL_PSYCH_NOTE"))
      assert.isFalse(logs[0].includes("999-00-1111"))
    }))

  it.effect("dies with a sanitized error without PHI when projecting from an invalid resource or accessor", () =>
    Effect.gen(function*() {
      const withGetter = {
        id: patient1.id,
        hospitalId: patient1.hospitalId,
        unitId: patient1.unitId,
        get initials() {
          return "LEAK_VALUE"
        }
      }
      const getterExit = yield* PatientPolicy.use((p) => p.require("patients:read", withGetter as any)).pipe(
        runAs(makeStaff("u-desk")),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(getterExit))
      if (Exit.isFailure(getterExit)) {
        assert.include(String(getterExit.cause), "accessor property")
        assert.isFalse(String(getterExit.cause).includes("LEAK_VALUE"))
      }

      // Nested getter on ordinary nested struct dies without executing the getter
      let nestedGetterRan = false
      const nestedGetterPatient = Object.assign({}, patient1, {
        contact: {
          secretNote: "NESTED_GETTER_SECRET",
          get phone() {
            nestedGetterRan = true
            return "NESTED_GETTER_SECRET"
          }
        }
      })
      const nestedGetterExit = yield* PatientPolicy.use((p) => p.require("patients:read", nestedGetterPatient as any))
        .pipe(
          runAs(makeStaff("u-nurse", { roles: ["nurse"] })),
          Effect.exit
        )
      assert.isTrue(Exit.isFailure(nestedGetterExit))
      assert.isFalse(nestedGetterRan)
      if (Exit.isFailure(nestedGetterExit)) {
        assert.isFalse(String(nestedGetterExit.cause).includes("NESTED_GETTER_SECRET"))
      }

      const invalidResource = {
        id: 12345,
        hospitalId: patient1.hospitalId,
        unitId: patient1.unitId,
        initials: patient1.initials,
        ssn: "SUPER_SECRET_SSN"
      }
      const invalidExit = yield* PatientPolicy.use((p) => p.require("patients:read", invalidResource as any)).pipe(
        runAs(makeStaff("u-desk")),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(invalidExit))
      if (Exit.isFailure(invalidExit)) {
        assert.include(String(invalidExit.cause), `failed to project view "Summary"`)
        assert.isFalse(String(invalidExit.cause).includes("SUPER_SECRET_SSN"))
      }
    }))

  it("describes and formats ordered views in PermissionMap (text, markdown, and JSON round-trip)", () => {
    const map = PermissionMap.describe(PatientPolicy)
    const readAction = map.actions.find((a) => a.name === "patients:read")!
    assert.deepStrictEqual(readAction.relations, ["patient:treating"])
    assert.deepStrictEqual(readAction.views, [
      {
        name: "Clinical",
        fields: ["id", "unitId", "initials", "dob", "clinicalNotes", "contact", "nickname"],
        when: `"nurse" is in attributes.roles and subject.id has "patient:treating" on patient.id`
      },
      {
        name: "Billing",
        fields: ["id", "unitId", "initials", "dob", "ssn"],
        when: `"billing" is in attributes.roles`
      },
      {
        name: "Summary",
        fields: ["id", "unitId", "initials"],
        when: "always"
      }
    ])

    const text = PermissionMap.format(PatientPolicy)
    assert.include(text, "views (first match):")
    assert.include(
      text,
      "Clinical (fields: id, unitId, initials, dob, clinicalNotes, contact, nickname) when"
    )
    assert.include(text, "Summary (fields: id, unitId, initials) when always")

    // Compound multi-line `when` keeps fields on the header line, never mixed into condition children
    const CompoundRules = Permission.resource(StaffPrincipal, "patients", Patient, ({ principal, resource }) => ({
      read: {
        views: [
          {
            schema: PatientSummary,
            when: Condition.any([
              Condition.all([
                Condition.oneOf("nurse", principal.attributes.roles),
                Condition.eq(resource.hospitalId, principal.attributes.hospitalId)
              ]),
              Condition.related(TreatingProvider, principal.subject.id, resource.id)
            ])
          }
        ]
      }
    }))
    class CompoundPolicy
      extends Permission.Service<CompoundPolicy>()("@jpowersdev/effect-permission/test/Views.test/CompoundPolicy", {
        principal: StaffPrincipal,
        rules: [CompoundRules]
      })
    {}
    const compoundText = PermissionMap.format(CompoundPolicy)
    assert.include(
      compoundText,
      [
        "    views (first match):",
        "      Summary (fields: id, unitId, initials) when any of:",
        "        all of:",
        `          "nurse" is in attributes.roles`,
        "          patient.hospitalId is attributes.hospitalId",
        `        subject.id has "patient:treating" on patient.id`
      ].join("\n")
    )

    // JSON round-trip validates against PermissionMap schema and formats cleanly without raw actions
    const json = PermissionMap.format(PatientPolicy, { format: "json" })
    const decoded = Schema.decodeUnknownSync(PermissionMap.PermissionMap)(JSON.parse(json))
    const fromJson = PermissionMap.format(decoded)
    assert.include(fromJson, "views (first match):")
    assert.include(
      fromJson,
      `Billing (fields: id, unitId, initials, dob, ssn) when "billing" is in attributes.roles`
    )

    const markdown = PermissionMap.format(PatientPolicy, { format: "markdown" })
    assert.include(markdown, "views (first match):")
    assert.include(markdown, "Summary (fields: id, unitId, initials) when always")
  })

  it.effect("rejects unexpected view selection on plain actions and invalid plan decisions", () =>
    Effect.gen(function*() {
      const PlainRules = Permission.resource(StaffPrincipal, "patients", Patient, () => ({
        archive: Condition.always
      }))
      class PlainPolicy
        extends Permission.Service<PlainPolicy>()("@jpowersdev/effect-permission/test/Views.test/PlainPolicy", {
          principal: StaffPrincipal,
          rules: [PlainRules]
        })
      {}
      const desk = makeStaff("u-desk")

      // View selected for a plain action fails closed across require, filter, guard, can, decide, explain
      const ViewOnPlainAuthorizer = Layer.succeed(Authorizer.Authorizer, {
        check: ({ action }) => Effect.succeed(Authorizer.allowView(action, "Summary")),
        plan: ({ action }) => Effect.succeed(Authorizer.allow(action))
      }).pipe(PlainPolicy.fromAuthorizer)
      const plainOps: ReadonlyArray<
        Effect.Effect<void, PermissionError.PermissionError, StaffPrincipal | PlainPolicy>
      > = [
        PlainPolicy.use((p) => p.require("patients:archive", patient1)).pipe(Effect.asVoid),
        PlainPolicy.use((p) => p.filter("patients:archive", [patient1])).pipe(Effect.asVoid),
        PlainPolicy.use((p) => Effect.void.pipe(p.guard("patients:archive", patient1))),
        PlainPolicy.use((p) => p.can("patients:archive", patient1)).pipe(Effect.asVoid),
        PlainPolicy.use((p) => p.decide("patients:archive", patient1)).pipe(Effect.asVoid),
        PlainPolicy.use((p) => p.explain("patients:archive", patient1)).pipe(Effect.asVoid)
      ]
      for (const op of plainOps) {
        const err = yield* op.pipe(
          Effect.flip,
          Effect.provideService(StaffPrincipal, desk),
          Effect.provide(ViewOnPlainAuthorizer)
        )
        assert.strictEqual(err._tag, "PermissionUnavailable")
      }

      // Wrong-action and view-bearing plan decisions fail closed on plan, preflight, and PermissionMiddleware
      for (
        const badPlan of [
          Authorizer.allow("patients:other"),
          Authorizer.allowView("patients:archive", "Summary")
        ]
      ) {
        const BadPlanPolicyLayer = Layer.succeed(Authorizer.Authorizer, {
          check: ({ action }) => Effect.succeed(Authorizer.allow(action)),
          plan: () => Effect.succeed(badPlan)
        }).pipe(PlainPolicy.fromAuthorizer)
        const planErr = yield* PlainPolicy.use((p) => p.plan("patients:archive")).pipe(
          Effect.flip,
          Effect.provideService(StaffPrincipal, desk),
          Effect.provide(BadPlanPolicyLayer)
        )
        assert.strictEqual(planErr._tag, "PermissionUnavailable")

        const preflightErr = yield* PlainPolicy.use((p) => p.preflight("patients:archive")).pipe(
          Effect.flip,
          Effect.provideService(StaffPrincipal, desk),
          Effect.provide(BadPlanPolicyLayer)
        )
        assert.strictEqual(preflightErr._tag, "PermissionUnavailable")

        class AuthMiddleware extends PermissionMiddleware.HttpApi<AuthMiddleware>()(
          "@jpowersdev/effect-permission/test/Views.test/AuthMiddleware",
          PlainPolicy
        ) {}
        const Api = HttpApi.make("views-test").add(
          HttpApiGroup.make("patients")
            .add(
              HttpApiEndpoint.get("archive", "/archive", { success: Schema.String }).annotate(
                PlainPolicy.Required,
                "patients:archive"
              )
            )
            .middleware(AuthMiddleware)
        )
        const Handlers = HttpApiBuilder.group(
          Api,
          "patients",
          (handlers) => handlers.handle("archive", () => Effect.succeed("ok"))
        )
        const MiddlewareLayer = PermissionMiddleware.layer(AuthMiddleware, Api).pipe(
          Layer.provide(BadPlanPolicyLayer)
        )
        const TestHttpServices = Layer.mergeAll(Path.layer, Etag.layerWeak, HttpPlatform.layer).pipe(
          Layer.provideMerge(FileSystem.layerNoop({}))
        )
        const client = yield* HttpApiTest.groups(Api, ["patients"]).pipe(
          Effect.provide([
            Handlers.pipe(Layer.provideMerge(MiddlewareLayer)),
            TestHttpServices
          ]),
          Effect.provideService(StaffPrincipal, desk)
        )
        const err = yield* client.patients.archive().pipe(Effect.flip)
        assert.strictEqual(err._tag, "PermissionUnavailable")
      }
    }))

  it.effect("handles conditional rules that mix view and plain branches at runtime", () =>
    Effect.gen(function*() {
      const makePolicy = (useViews: boolean) => {
        const views = [{ schema: PatientSummary, when: Condition.always }] as const
        const Rules = Permission.resource(StaffPrincipal, "patients", Patient, () => ({
          read: useViews
            ? { check: Condition.always, views }
            : { check: Condition.always }
        }))
        class CondPolicy extends Permission.Service<CondPolicy>()(
          `@jpowersdev/effect-permission/test/Views.test/CondPolicy/${useViews}`,
          {
            principal: StaffPrincipal,
            rules: [Rules]
          }
        ) {}
        return CondPolicy
      }
      const desk = makeStaff("u-desk")

      const ViewPolicy = makePolicy(true)
      const projected = yield* ViewPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(ViewPolicy.layer)
      )
      assert.strictEqual(projected._tag, "Summary")
      assert.isFalse("ssn" in projected)

      const PlainPolicy = makePolicy(false)
      const raw = yield* PlainPolicy.use((p) => p.require("patients:read", patient1)).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(PlainPolicy.layer)
      )
      assert.strictEqual(raw._tag, "Patient")
      if (raw._tag === "Patient") {
        assert.strictEqual(raw.ssn, patient1.ssn)
      }
    }))

  it.effect("supports Struct({ _tag: Literal }), strips nested empty structs, rejects missing required defaults, and sanitizes throwing proxies", () =>
    Effect.gen(function*() {
      class EmptyClass extends Schema.Class<EmptyClass, { readonly brand: unique symbol }>("EmptyClass")({}) {}
      class ContactPubClass extends Schema.Class<ContactPubClass, { readonly brand: unique symbol }>("ContactPubClass")(
        { phone: Schema.String }
      ) {}
      class ContactFullClass extends ContactPubClass.extend<ContactFullClass, { readonly brand: unique symbol }>(
        "ContactFullClass"
      )({ secretNote: Schema.String }) {}

      const ChoiceUnion = Schema.Union([
        Schema.Struct({ id: Schema.String }),
        Schema.Struct({ name: Schema.String })
      ])

      class RecordWithNested extends Schema.TaggedClass<RecordWithNested, { readonly brand: unique symbol }>()(
        "RecordWithNested",
        {
          id: Schema.String,
          meta: Schema.Struct({ secret: Schema.String }),
          emptyObj: EmptyClass,
          maybeEmpty: Schema.NullOr(Schema.Struct({ secret: Schema.String })),
          listEmpty: Schema.Array(Schema.Struct({ secret: Schema.String })),
          trailingRestA: Schema.TupleWithRest(Schema.Tuple([]), [
            Schema.String,
            Schema.Struct({ secret: Schema.Finite })
          ]),
          trailingRestB: Schema.TupleWithRest(Schema.Tuple([Schema.String]), [
            Schema.Finite,
            Schema.Struct({ secret: Schema.Finite })
          ]),
          siblingUnion: Schema.Struct({
            empty: Schema.Struct({ secret: Schema.String }),
            choice: Schema.Union([
              Schema.Struct({ id: Schema.String, extra: Schema.String }),
              Schema.Struct({ name: Schema.String, extra: Schema.String })
            ])
          }),
          contactSub: ContactFullClass,
          contactExpando: ContactPubClass,
          opaque: Schema.Unknown,
          requiredWithDefault: Schema.String.pipe(Schema.withConstructorDefault(Effect.succeed("FABRICATED")))
        }
      ) {}

      // oxlint-disable-next-line effecttsgo/schema-struct-with-tag -- intentionally testing Schema.Struct({ _tag: Schema.Literal(...) }) support
      const LiteralTagView = Schema.Struct({
        _tag: Schema.Literal("LiteralTagView"),
        id: Schema.String,
        meta: Schema.Struct({}),
        emptyObj: EmptyClass,
        maybeEmpty: Schema.NullOr(Schema.Struct({})),
        listEmpty: Schema.Array(Schema.Struct({})),
        trailingRestA: Schema.TupleWithRest(Schema.Tuple([]), [Schema.String, Schema.Struct({})]),
        trailingRestB: Schema.TupleWithRest(Schema.Tuple([Schema.String]), [Schema.Finite, Schema.Struct({})]),
        siblingUnion: Schema.Struct({
          empty: Schema.Struct({}),
          choice: ChoiceUnion
        }),
        contactSub: ContactPubClass,
        contactExpando: ContactPubClass,
        opaque: Schema.Unknown,
        requiredWithDefault: RecordWithNested.fields.requiredWithDefault
      })

      const NestedRules = Permission.resource(StaffPrincipal, "records", RecordWithNested, () => ({
        read: {
          views: [{ schema: LiteralTagView, when: Condition.always }]
        }
      }))
      class NestedPolicy
        extends Permission.Service<NestedPolicy>()("@jpowersdev/effect-permission/test/Views.test/NestedPolicy", {
          principal: StaffPrincipal,
          rules: [NestedRules]
        })
      {}
      const desk = makeStaff("u-desk")
      const runNested = <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | NestedPolicy>) =>
        effect.pipe(Effect.provideService(StaffPrincipal, desk), Effect.provide(NestedPolicy.layer))

      const rec = RecordWithNested.make({
        id: "r-1",
        meta: { secret: "LEAK1" },
        emptyObj: Object.assign(EmptyClass.make({}), { secret: "LEAK2" }),
        maybeEmpty: { secret: "LEAK3" },
        listEmpty: [{ secret: "LEAK4" }],
        trailingRestA: ["a", { secret: 42 }],
        trailingRestB: ["a", 1, 2, { secret: 99 }],
        siblingUnion: {
          empty: { secret: "LEAK5" },
          choice: { name: "fine", extra: "LEAK6" }
        },
        contactSub: ContactFullClass.make({ phone: "555-0100", secretNote: "SUBCLASS_LEAK" }),
        contactExpando: Object.assign(ContactPubClass.make({ phone: "555-0200" }), { extra: "EXPANDO_LEAK" }),
        opaque: { passthrough: true },
        requiredWithDefault: "REAL"
      })
      const projected = yield* NestedPolicy.use((p) => p.require("records:read", rec)).pipe(runNested)
      assert.strictEqual(projected._tag, "LiteralTagView")
      assert.deepStrictEqual(projected.meta, {})
      assert.isTrue(projected.emptyObj instanceof EmptyClass)
      assert.deepStrictEqual(Object.keys(projected.emptyObj), [])
      assert.deepStrictEqual(projected.maybeEmpty, {})
      assert.deepStrictEqual(projected.listEmpty, [{}])
      assert.deepStrictEqual(projected.trailingRestA, ["a", {}])
      assert.deepStrictEqual(projected.trailingRestB, ["a", 1, 2, {}])
      assert.deepStrictEqual(projected.siblingUnion, { empty: {}, choice: { name: "fine" } })
      assert.isTrue(projected.contactSub instanceof ContactPubClass)
      assert.isFalse(projected.contactSub instanceof ContactFullClass)
      assert.isFalse("secretNote" in projected.contactSub)
      assert.strictEqual(projected.contactSub.phone, "555-0100")
      assert.isTrue(projected.contactExpando instanceof ContactPubClass)
      assert.isFalse("extra" in projected.contactExpando)
      assert.strictEqual(projected.contactExpando.phone, "555-0200")
      assert.deepStrictEqual(projected.opaque, { passthrough: true })
      assert.strictEqual(projected.requiredWithDefault, "REAL")

      // Functions and primitives fail closed when reaching empty structs, classes, or unions with empty structs
      const fnWithSecret = Object.assign(() => "secret", { secret: "FN_SECRET" })
      for (
        const badMeta of [
          Object.assign({}, rec, { meta: fnWithSecret }),
          Object.assign({}, rec, { meta: "LEAK-string" }),
          Object.assign({}, rec, { emptyObj: fnWithSecret }),
          Object.assign({}, rec, { maybeEmpty: 42 }),
          Object.assign({}, rec, { maybeEmpty: fnWithSecret }),
          Object.assign({}, rec, { listEmpty: [fnWithSecret] })
        ]
      ) {
        const badExit = yield* NestedPolicy.use((p) => p.require("records:read", badMeta as any)).pipe(
          runNested,
          Effect.exit
        )
        assert.isTrue(Exit.isFailure(badExit))
        if (Exit.isFailure(badExit)) {
          assert.isFalse(String(badExit.cause).includes("FN_SECRET"))
          assert.isFalse(String(badExit.cause).includes("LEAK-string"))
        }
      }

      // Union([Struct({}), String.check(isMinLength(10))]) enforces primitive refinements (including nested NullOr)
      const UnionHost = Schema.TaggedStruct("UnionHost", {
        id: Schema.String,
        payload: Schema.NullOr(Schema.Union([Schema.Struct({ secret: Schema.String }), Schema.String])),
        tagged: Schema.Union([
          Schema.Struct({ kind: Schema.Literal("a"), data: Schema.Struct({ v: Schema.String, extra: Schema.String }) }),
          Schema.Struct({ kind: Schema.Literal("b"), data: Schema.String.pipe(Schema.NullOr, Schema.optional) })
        ]),
        multiArr: Schema.Union([Schema.Array(ContactFull), Schema.Array(Schema.String), Schema.Array(Schema.Date)]),
        structOrDate: Schema.Union([Schema.Struct({ a: Schema.String, extra: Schema.String }), Schema.Date]),
        recordOverlap: Schema.Union([
          Schema.Struct({ x: Schema.String }),
          Schema.Record(Schema.String, Schema.Struct({ v: Schema.String, extra: Schema.String }))
        ]),
        dateAcross: Schema.Union([
          Schema.Struct({ kind: Schema.Literal("a"), when: Schema.Struct({ x: Schema.String, extra: Schema.String }) }),
          Schema.Struct({ kind: Schema.Literal("b"), when: Schema.Date })
        ]),
        dateInner: Schema.Union([
          Schema.Struct({
            kind: Schema.Literal("a"),
            when: Schema.Union([Schema.Struct({ x: Schema.String, extra: Schema.String }), Schema.Date])
          }),
          Schema.Struct({ kind: Schema.Literal("b") })
        ]),
        dateNested: Schema.Union([
          Schema.Struct({ a: Schema.String, extra: Schema.String }),
          Schema.Union([Schema.Date, Schema.String]),
          Schema.suspend(() => Schema.Date)
        ])
      })
      const UnionEmptyView = Schema.TaggedStruct("UnionEmptyView", {
        id: Schema.String,
        payload: Schema.NullOr(Schema.Union([Schema.Struct({}), Schema.String.check(Schema.isMinLength(10))])),
        tagged: Schema.Union([
          Schema.Struct({ kind: Schema.Literal("a"), data: Schema.Struct({ v: Schema.String }) }),
          Schema.Struct({ kind: Schema.Literal("b"), data: Schema.String.pipe(Schema.NullOr, Schema.optional) })
        ]),
        multiArr: Schema.Union([Schema.Array(ContactPublic), Schema.Array(Schema.String), Schema.Array(Schema.Date)]),
        structOrDate: Schema.Union([Schema.Struct({ a: Schema.String }), Schema.Date]),
        recordOverlap: Schema.Union([
          Schema.Struct({ x: Schema.String }),
          Schema.Record(Schema.String, Schema.Struct({ v: Schema.String }))
        ]),
        dateAcross: Schema.Union([
          Schema.Struct({ kind: Schema.Literal("a"), when: Schema.Struct({ x: Schema.String }) }),
          Schema.Struct({ kind: Schema.Literal("b"), when: Schema.Date })
        ]),
        dateInner: Schema.Union([
          Schema.Struct({
            kind: Schema.Literal("a"),
            when: Schema.Union([Schema.Struct({ x: Schema.String }), Schema.Date])
          }),
          Schema.Struct({ kind: Schema.Literal("b") })
        ]),
        dateNested: Schema.Union([
          Schema.Struct({ a: Schema.String }),
          Schema.Union([Schema.Date, Schema.String]),
          Schema.suspend(() => Schema.Date)
        ])
      })
      const UnionEmptyRules = Permission.resource(StaffPrincipal, "records", UnionHost, () => ({
        read: { views: [{ schema: UnionEmptyView, when: Condition.always }] }
      }))
      class UnionEmptyPolicy extends Permission.Service<UnionEmptyPolicy>()(
        "@jpowersdev/effect-permission/test/Views.test/UnionEmptyPolicy",
        {
          principal: StaffPrincipal,
          rules: [UnionEmptyRules]
        }
      ) {}
      const runUnion = <A, E>(effect: Effect.Effect<A, E, StaffPrincipal | UnionEmptyPolicy>) =>
        effect.pipe(Effect.provideService(StaffPrincipal, desk), Effect.provide(UnionEmptyPolicy.layer))

      const now = new Date("2026-01-01T00:00:00.000Z")
      const baseUnion: typeof UnionHost.Type = {
        _tag: "UnionHost",
        id: "u-1",
        payload: "0123456789",
        tagged: { kind: "b", data: "hello" },
        multiArr: [now],
        structOrDate: now,
        recordOverlap: { x: "ok" },
        dateAcross: { kind: "b", when: now },
        dateInner: { kind: "a", when: now },
        dateNested: now
      }

      // Valid refined string (nested NullOr(Union)), discriminated union, Date across all union shapes all succeed
      const uStr = yield* UnionEmptyPolicy.use((p) => p.require("records:read", baseUnion)).pipe(runUnion)
      assert.strictEqual(uStr.payload, "0123456789")
      assert.deepStrictEqual(uStr.tagged, { kind: "b", data: "hello" })
      assert.deepStrictEqual(uStr.multiArr, [now])
      assert.strictEqual(uStr.structOrDate, now)
      assert.deepStrictEqual(uStr.dateAcross, { kind: "b", when: now })
      assert.deepStrictEqual(uStr.dateInner, { kind: "a", when: now })
      assert.strictEqual(uStr.dateNested, now)

      const uNull = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          payload: null,
          tagged: { kind: "b", data: null },
          structOrDate: { a: "ok", extra: "LEAK" },
          recordOverlap: { x: { v: "ok", extra: "LEAK" } }
        })
      ).pipe(runUnion)
      assert.strictEqual(uNull.payload, null)
      assert.deepStrictEqual(uNull.tagged, { kind: "b", data: null })
      assert.deepStrictEqual(uNull.structOrDate, { a: "ok" })
      assert.deepStrictEqual(uNull.recordOverlap, { x: { v: "ok" } })

      const uUndef = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          tagged: { kind: "b", data: undefined }
        })
      ).pipe(runUnion)
      assert.deepStrictEqual(uUndef.tagged, { kind: "b", data: undefined })

      const uObj = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          payload: { secret: "stripped" },
          tagged: { kind: "a", data: { v: "ok", extra: "LEAK" } }
        })
      ).pipe(runUnion)
      assert.deepStrictEqual(uObj.payload, {})
      assert.deepStrictEqual(uObj.tagged, { kind: "a", data: { v: "ok" } })

      // Short string fails refinement instead of falling into Struct({})
      const shortStrExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          payload: "small"
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(shortStrExit))

      // Function fails closed
      const unionFnExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", { ...baseUnion, payload: fnWithSecret } as any)
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(unionFnExit))

      // Date carrying own or inherited getter for sibling struct key dies without executing getter
      let dateGetterRan = false
      const dateWithGetter = new Date(0)
      Object.defineProperty(dateWithGetter, "a", {
        enumerable: true,
        configurable: true,
        get() {
          dateGetterRan = true
          return "DATE_GETTER_SECRET"
        }
      })
      const dateGetterExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          structOrDate: dateWithGetter
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(dateGetterExit))
      assert.isFalse(dateGetterRan)

      let inheritedDateGetterRan = false
      class DateWithInheritedGetter extends Date {
        get a() {
          inheritedDateGetterRan = true
          return "INHERITED_DATE_SECRET"
        }
      }
      const inheritedDateExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          structOrDate: new DateWithInheritedGetter(0)
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(inheritedDateExit))
      assert.isFalse(inheritedDateGetterRan)

      // Nested inherited getter under a Date declaration passthrough also dies without executing
      let nestedInheritedDateGetterRan = false
      const NestedDateHost = Schema.TaggedStruct("NestedDateHost", {
        id: Schema.String,
        item: Schema.Union([Schema.Struct({ a: Schema.Struct({ v: Schema.String }) }), Schema.Date]),
        arrDecl: Schema.Union([
          Schema.Array(Schema.String),
          Schema.declare((u): u is ReadonlyArray<unknown> => Array.isArray(u))
        ])
      })
      const NestedDateView = Schema.TaggedStruct("NestedDateView", {
        id: Schema.String,
        item: NestedDateHost.fields.item,
        arrDecl: NestedDateHost.fields.arrDecl
      })
      const NestedDateRules = Permission.resource(StaffPrincipal, "nd", NestedDateHost, () => ({
        read: { views: [{ schema: NestedDateView, when: Condition.always }] }
      }))
      class NestedDatePolicy extends Permission.Service<NestedDatePolicy>()(
        "@jpowersdev/effect-permission/test/Views.test/NestedDatePolicy",
        {
          principal: StaffPrincipal,
          rules: [NestedDateRules]
        }
      ) {}
      const dateWithNestedInherited = Object.assign(new Date(0), {
        a: Object.create({
          get v() {
            nestedInheritedDateGetterRan = true
            return "NESTED_INHERITED_SECRET"
          }
        })
      })
      const nestedInheritedExit = yield* NestedDatePolicy.use((p) =>
        p.require("nd:read", {
          _tag: "NestedDateHost",
          id: "1",
          item: dateWithNestedInherited,
          arrDecl: []
        })
      ).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(NestedDatePolicy.layer),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(nestedInheritedExit))
      assert.isFalse(nestedInheritedDateGetterRan)

      // Declaration guard matching an array still enforces array index accessor protection
      let declArrGetterRan = false
      const declArrWithGetter: Array<string> = []
      Object.defineProperty(declArrWithGetter, 0, {
        enumerable: true,
        configurable: true,
        get() {
          declArrGetterRan = true
          return "DECL_ARR_SECRET"
        }
      })
      const declArrExit = yield* NestedDatePolicy.use((p) =>
        p.require("nd:read", {
          _tag: "NestedDateHost",
          id: "2",
          item: now,
          arrDecl: declArrWithGetter
        })
      ).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(NestedDatePolicy.layer),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(declArrExit))
      assert.isFalse(declArrGetterRan)

      // Recursive discriminated union with overlapping recursive keys constructs & projects deep trees cleanly
      interface ExprRaw {
        readonly op: "lit" | "and" | "or"
        readonly v?: string | undefined
        readonly left?: ExprRaw | undefined
        readonly secret?: string | undefined
      }
      interface ExprView {
        readonly op: "lit" | "and" | "or"
        readonly v?: string | undefined
        readonly left?: ExprView | undefined
      }
      const ExprRawSchema: Schema.Schema<ExprRaw> = Schema.Union([
        Schema.Struct({ op: Schema.Literal("lit"), v: Schema.String, secret: Schema.String }),
        Schema.Struct({
          op: Schema.Literal("and"),
          left: Schema.suspend(() => ExprRawSchema),
          secret: Schema.String
        }),
        Schema.Struct({
          op: Schema.Literal("or"),
          left: Schema.suspend(() => ExprRawSchema),
          secret: Schema.String
        })
      ])
      const ExprViewSchema: Schema.Schema<ExprView> = Schema.Union([
        Schema.Struct({ op: Schema.Literal("lit"), v: Schema.String }),
        Schema.Struct({ op: Schema.Literal("and"), left: Schema.suspend(() => ExprViewSchema) }),
        Schema.Struct({ op: Schema.Literal("or"), left: Schema.suspend(() => ExprViewSchema) })
      ])
      const RecursiveHost = Schema.TaggedStruct("RecursiveHost", {
        id: Schema.String,
        expr: ExprRawSchema,
        repeatedPrim: Schema.Union([Schema.Struct({ secret: Schema.String }), Schema.String])
      })
      const RecursiveView = Schema.TaggedStruct("RecursiveView", {
        id: Schema.String,
        expr: ExprViewSchema,
        repeatedPrim: Schema.Union([Schema.Struct({}), Schema.Union([Schema.String, Schema.String])])
      })
      const RecursiveRules = Permission.resource(StaffPrincipal, "rec", RecursiveHost, () => ({
        read: { views: [{ schema: RecursiveView, when: Condition.always }] }
      }))
      class RecursivePolicy
        extends Permission.Service<RecursivePolicy>()("@jpowersdev/effect-permission/test/Views.test/RecursivePolicy", {
          principal: StaffPrincipal,
          rules: [RecursiveRules]
        })
      {}
      let deepExpr: ExprRaw = { op: "lit", v: "leaf", secret: "LEAK" }
      for (let i = 0; i < 25; i++) {
        deepExpr = { op: i % 2 === 0 ? "and" : "or", left: deepExpr, secret: `LEAK_${i}` }
      }
      const projectedRec = yield* RecursivePolicy.use((p) =>
        p.require("rec:read", {
          _tag: "RecursiveHost",
          id: "r-deep",
          expr: deepExpr,
          repeatedPrim: "ok"
        })
      ).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(RecursivePolicy.layer)
      )
      assert.strictEqual(projectedRec.repeatedPrim, "ok")
      assert.isFalse(JSON.stringify(projectedRec.expr).includes("LEAK"))
      let cursor: ExprView | undefined = projectedRec.expr
      let depth = 0
      while (cursor !== undefined && cursor.op !== "lit") {
        depth++
        cursor = cursor.left
      }
      assert.strictEqual(depth, 25)
      assert.strictEqual(cursor?.v, "leaf")

      // Overlapping key between Struct and Record rejects nested getter without executing it
      let recordOverlapGetterRan = false
      const recordOverlapExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          recordOverlap: {
            x: {
              extra: "LEAK",
              get v() {
                recordOverlapGetterRan = true
                return "RECORD_OVERLAP_SECRET"
              }
            }
          }
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(recordOverlapExit))
      assert.isFalse(recordOverlapGetterRan)

      // Array index accessor dies without executing getter
      let arrIndexGetterRan = false
      const arrWithIndexGetter: Array<string> = []
      Object.defineProperty(arrWithIndexGetter, 0, {
        enumerable: true,
        configurable: true,
        get() {
          arrIndexGetterRan = true
          return "ARR_INDEX_SECRET"
        }
      })
      const arrIndexExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          multiArr: arrWithIndexGetter
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(arrIndexExit))
      assert.isFalse(arrIndexGetterRan)

      // Multi-array union rejects nested struct getter without executing it
      let multiArrGetterRan = false
      const multiArrExit = yield* UnionEmptyPolicy.use((p) =>
        p.require("records:read", {
          ...baseUnion,
          multiArr: [{
            secretNote: "MULTI_ARR_SECRET",
            get phone() {
              multiArrGetterRan = true
              return "MULTI_ARR_SECRET"
            }
          }]
        })
      ).pipe(runUnion, Effect.exit)
      assert.isTrue(Exit.isFailure(multiArrExit))
      assert.isFalse(multiArrGetterRan)

      // Missing required property must die instead of fabricating constructorDefault
      const missingRequired = {
        id: "r-2",
        meta: { secret: "x" },
        emptyObj: EmptyClass.make({}),
        maybeEmpty: null,
        listEmpty: [],
        trailingRestA: ["a", { secret: 1 }],
        trailingRestB: ["a", { secret: 1 }],
        siblingUnion: { empty: { secret: "x" }, choice: { name: "ok", extra: "x" } },
        contactSub: ContactFullClass.make({ phone: "555", secretNote: "x" }),
        contactExpando: ContactPubClass.make({ phone: "555" }),
        opaque: null
      }
      const missingExit = yield* NestedPolicy.use((p) => p.require("records:read", missingRequired as any)).pipe(
        runNested,
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(missingExit))
      if (Exit.isFailure(missingExit)) {
        assert.include(String(missingExit.cause), `missing required property "requiredWithDefault"`)
      }

      // Throwing Proxy getOwnPropertyDescriptor trap dies with sanitized message without PHI
      const throwingProxy = new Proxy(rec, {
        getOwnPropertyDescriptor(_target, prop) {
          if (prop === "id") {
            throw new Error("PROXY_PHI_SSN_999_88_7777")
          }
          return Reflect.getOwnPropertyDescriptor(_target, prop)
        }
      })
      const proxyExit = yield* NestedPolicy.use((p) => p.require("records:read", throwingProxy)).pipe(
        runNested,
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(proxyExit))
      if (Exit.isFailure(proxyExit)) {
        assert.include(String(proxyExit.cause), `failed to read property "id"`)
        assert.isFalse(String(proxyExit.cause).includes("PROXY_PHI_SSN_999_88_7777"))
      }

      // Custom view schema whose make produces a wrong _tag dies cleanly
      const BadMakeBase = Schema.TaggedStruct("BadMake", { id: Schema.String })
      const BadMakeSchema = {
        ...BadMakeBase,
        make: (input: Record<string, unknown>) => ({ ...input, _tag: "Tampered" })
      } as unknown as typeof BadMakeBase
      const BadMakeRules = Permission.resource(
        StaffPrincipal,
        "records",
        RecordWithNested,
        () => ({
          read: { views: [{ schema: BadMakeSchema, when: Condition.always }] }
        })
      )
      class BadMakePolicy
        extends Permission.Service<BadMakePolicy>()("@jpowersdev/effect-permission/test/Views.test/BadMakePolicy", {
          principal: StaffPrincipal,
          rules: [BadMakeRules]
        })
      {}
      const badTagExit = yield* BadMakePolicy.use((p) => p.require("records:read", rec)).pipe(
        Effect.provideService(StaffPrincipal, desk),
        Effect.provide(BadMakePolicy.layer),
        Effect.exit
      )
      assert.isTrue(Exit.isFailure(badTagExit))
      if (Exit.isFailure(badTagExit)) {
        assert.include(String(badTagExit.cause), "unexpected _tag")
      }
    }))

  it("rejects invalid view declarations at construction time", () => {
    const Untagged = Schema.Struct({ id: Schema.String })
    const OptionalTag = Schema.Struct({ _tag: Schema.optionalKey(Schema.Literal("Opt")), id: Schema.String })
    const UnionTag = Schema.Struct({ _tag: Schema.Literals(["A", "B"]), id: Schema.String })
    const SameTag = Schema.TaggedStruct("Patient", { id: Schema.String })
    const ExtraField = Schema.TaggedStruct("Extra", { id: Schema.String, bogus: Schema.String })
    const DupA = Schema.TaggedStruct("Dup", { id: Schema.String })
    const DupB = Schema.TaggedStruct("Dup", { id: Schema.String })
    const AmbiguousEmptyUnion = Schema.TaggedStruct("AmbiguousEmpty", {
      id: Schema.String,
      contact: Schema.Union([Schema.Struct({ phone: Schema.String }), Schema.Struct({})])
    })
    const SharedEmpty = Schema.Struct({})
    const SharedEmptyAmbiguous = Schema.TaggedStruct("SharedEmptyAmbiguous", {
      id: Schema.String,
      contact: Schema.Struct({
        a: SharedEmpty,
        b: Schema.Union([Schema.Array(Schema.String), SharedEmpty])
      })
    })
    const OptionWrappingEmpty = Schema.TaggedStruct("OptionEmpty", {
      id: Schema.String,
      contact: Schema.Struct({}).pipe(Schema.Array, Schema.Option)
    })
    const ResultWrappingEmpty = Schema.TaggedStruct("ResultEmpty", {
      id: Schema.String,
      contact: Schema.Result(Schema.Struct({}), Schema.String)
    })
    class NestedClass extends Schema.Class<NestedClass, { readonly brand: unique symbol }>("NestedClass")({
      phone: Schema.String
    }) {}
    const OptionWrappingClass = Schema.TaggedStruct("OptionClass", {
      id: Schema.String,
      contact: Schema.Option(NestedClass)
    })
    const MultiStringIndexWithEmpty = Schema.TaggedStruct("MultiIndexEmpty", {
      id: Schema.String,
      contact: Schema.StructWithRest(Schema.Struct({}), [
        Schema.Record(Schema.TemplateLiteral(["id_", Schema.String]), Schema.String),
        Schema.Record(Schema.TemplateLiteral(["meta_", Schema.String]), Schema.Struct({}))
      ])
    })
    const StructWithUnknownUnion = Schema.TaggedStruct("StructUnknown", {
      id: Schema.String,
      contact: Schema.Union([Schema.Struct({ phone: Schema.String }), Schema.Unknown])
    })
    const DiscriminatedOpaqueOverlap = Schema.TaggedStruct("DiscriminatedOpaque", {
      id: Schema.String,
      contact: Schema.Union([
        Schema.Struct({ kind: Schema.Literal("a"), data: Schema.Struct({ x: Schema.String }) }),
        Schema.Struct({ kind: Schema.Literal("b"), data: Schema.Unknown })
      ])
    })
    const SymbolRecordUnion = Schema.TaggedStruct("SymbolRecordUnion", {
      id: Schema.String,
      contact: Schema.Union([Schema.Record(Schema.Symbol, Schema.String), Schema.Date])
    })
    const SymbolRecordDirect = Schema.TaggedStruct("SymbolRecordDirect", {
      id: Schema.String,
      contact: Schema.Record(Schema.Symbol, Schema.Struct({ v: Schema.String }))
    })

    const badDeclarations: ReadonlyArray<() => unknown> = [
      () => Permission.resource(StaffPrincipal, "p", Patient, (() => ({ read: { views: [] } })) as any),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: Untagged, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: OptionalTag, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: UnionTag, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: SameTag, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: ExtraField, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({
            read: {
              views: [
                { schema: DupA, when: Condition.always },
                { schema: DupB, when: Condition.always }
              ]
            }
          })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: AmbiguousEmptyUnion, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: SharedEmptyAmbiguous, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: OptionWrappingEmpty, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: ResultWrappingEmpty, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: OptionWrappingClass, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: MultiStringIndexWithEmpty, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: StructWithUnknownUnion, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: DiscriminatedOpaqueOverlap, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: SymbolRecordUnion, when: Condition.always }] } })) as any
        ),
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { views: [{ schema: SymbolRecordDirect, when: Condition.always }] } })) as any
        ),
      // Condition carrying views via Object.assign
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({
            read: Object.assign(Condition.eq(1, 1), {
              views: [{ schema: PatientSummary, when: Condition.always }]
            })
          })) as any
        ),
      // Spread Condition mixed into rule object
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({
            read: {
              ...Condition.never,
              views: [{ schema: PatientSummary, when: Condition.always }]
            }
          })) as any
        ),
      // Unknown property on rule object
      () =>
        Permission.resource(
          StaffPrincipal,
          "p",
          Patient,
          (() => ({ read: { check: Condition.always, extra: true } })) as any
        ),
      () =>
        Permission.capabilities(
          StaffPrincipal,
          "ops",
          (() => ({
            bad: { check: Condition.always, views: [{ schema: PatientSummary, when: Condition.always }] }
          })) as any
        ),
      () =>
        Permission.scoped(
          StaffPrincipal,
          Schema.Struct({ hospitalId: Schema.String }),
          (() => ({ check: Condition.always, views: [{ schema: PatientSummary, when: Condition.always }] })) as any
        )
    ]

    for (const run of badDeclarations) {
      assert.throws(run)
    }
  })
})
