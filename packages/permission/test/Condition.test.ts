import { assert, describe, it } from "@effect/vitest"
import { Authorizer, Condition, Principal } from "@jpowersdev/effect-permission"
import { Deferred, Effect, Exit, Fiber, pipe } from "effect"

interface Caller {
  readonly id: string
  readonly admin: boolean
  readonly hospitalId: string | undefined
  readonly unitIds: ReadonlyArray<string>
}

interface Doc {
  readonly id: string
  readonly ownerId: string
  readonly hospitalId: string | undefined
  readonly published: boolean
}

const { principal, resource } = Condition.refs<Caller, Doc>()
const Membership = Condition.relation<string, string>("member")

const caller: Caller = { id: "u1", admin: false, hospitalId: "h1", unitIds: ["d1", "d2"] }
const doc: Doc = { id: "d1", ownerId: "u1", hospitalId: "h1", published: false }

const evaluate = <R>(
  condition: Condition.Condition<R>,
  overrides: { caller?: Partial<Caller>; doc?: Partial<Doc> } = {}
) =>
  Condition.evaluate(condition, {
    principal: { ...caller, ...overrides.caller },
    resource: { ...doc, ...overrides.doc },
    related: (_relation, subject, object) => Effect.succeed(subject === "u1" && object === "d1")
  })

describe("Condition", () => {
  describe("evaluate", () => {
    it.effect("compares fields of the principal and the resource", () =>
      Effect.gen(function*() {
        const isOwner = Condition.eq(resource.ownerId, principal.id)
        const same = yield* evaluate(isOwner)
        const other = yield* evaluate(isOwner, { doc: { ownerId: "u2" } })
        assert.isTrue(same)
        assert.isFalse(other)
      }))

    it.effect("treats a boolean reference as a condition", () =>
      Effect.gen(function*() {
        const condition = Condition.or(principal.admin, resource.published)
        const unpublished = yield* evaluate(condition)
        const published = yield* evaluate(condition, { doc: { published: true } })
        assert.isFalse(unpublished)
        assert.isTrue(published)
      }))

    it.effect("uses SQL three-valued logic for missing values", () =>
      Effect.gen(function*() {
        const sameHospital = Condition.eq(resource.hospitalId, principal.hospitalId)
        const bothMissing = yield* evaluate(sameHospital, {
          caller: { hospitalId: undefined },
          doc: { hospitalId: undefined }
        })
        assert.isFalse(bothMissing)
        // not(unknown) stays unknown, so a missing value never passes by negation
        const negated = yield* evaluate(Condition.not(sameHospital), { caller: { hospitalId: undefined } })
        assert.isFalse(negated)
        const missing = yield* evaluate(Condition.isNull(principal.hospitalId), { caller: { hospitalId: undefined } })
        assert.isTrue(missing)
      }))

    it.effect("checks oneOf against literal lists and list fields with SQL three-valued logic", () =>
      Effect.gen(function*() {
        const inField = yield* evaluate(Condition.oneOf(resource.id, principal.unitIds))
        const notInList = yield* evaluate(Condition.oneOf(resource.id, ["d3", "d4"]))
        const emptyList = yield* evaluate(Condition.oneOf(resource.id, []))
        assert.isTrue(inField)
        assert.isFalse(notInList)
        assert.isFalse(emptyList)

        // Negated empty oneOf is true when the reference is present, unknown (false at boundary) when missing
        const emptyCond = Condition.not(Condition.oneOf(resource.hospitalId, []))
        const negatedEmptyPresent = yield* evaluate(emptyCond)
        const negatedEmptyMissing = yield* evaluate(emptyCond, {
          doc: { hospitalId: undefined }
        })
        assert.isTrue(negatedEmptyPresent)
        assert.isFalse(negatedEmptyMissing)

        // SQL NOT IN with a null element yields unknown, not true
        const listWithNull: ReadonlyArray<string | undefined> = ["h2", undefined]
        const withNullCond = Condition.not(Condition.oneOf(resource.hospitalId, listWithNull))
        const withoutNullCond = Condition.not(Condition.oneOf(resource.hospitalId, ["h2"]))
        const negatedWithNull = yield* evaluate(withNullCond)
        const negatedWithoutNull = yield* evaluate(withoutNullCond)
        assert.isFalse(negatedWithNull)
        assert.isTrue(negatedWithoutNull)
      }))

    it.effect("looks up relations via explicit callback or Authorizer.Relations service", () =>
      Effect.gen(function*() {
        const isMember = Condition.related(Membership, principal.id, resource.id)
        const matching = yield* evaluate(isMember)
        const nonMatching = yield* evaluate(isMember, { doc: { id: "d2" } })
        assert.isTrue(matching)
        assert.isFalse(nonMatching)

        // Omitting `related` reads `Authorizer.Relations` from Effect context
        const fromService = yield* Condition.evaluate(isMember, { principal: caller, resource: doc }).pipe(
          Effect.provide(Authorizer.layerRelationsMemory([Membership.of("u1", "d1")]))
        )
        const missFromService = yield* Condition.evaluate(isMember, {
          principal: caller,
          resource: { ...doc, id: "d2" }
        }).pipe(
          Effect.provide(Authorizer.layerRelationsMemory([Membership.of("u1", "d1")]))
        )
        assert.isTrue(fromService)
        assert.isFalse(missFromService)
      }))

    it.effect("runs custom conditions last and stops early", () =>
      Effect.gen(function*() {
        let runs = 0
        const expensive = Condition.custom("expensive", () => Effect.sync(() => (runs++, true)))
        const shortCircuited = yield* evaluate(Condition.and(expensive, Condition.eq(resource.ownerId, "nobody")))
        assert.isFalse(shortCircuited)
        assert.strictEqual(runs, 0)
        const evaluated = yield* evaluate(Condition.and(expensive, Condition.eq(resource.ownerId, "u1")))
        assert.isTrue(evaluated)
        assert.strictEqual(runs, 1)
      }))

    it.effect("reports custom failures as CustomConditionError", () =>
      Effect.gen(function*() {
        const broken = Condition.custom("broken", () => Effect.fail("boom"))
        const exit = yield* evaluate(broken).pipe(Effect.exit)
        assert.isTrue(Exit.isFailure(exit))
        const error = yield* evaluate(broken).pipe(Effect.flip)
        assert.strictEqual(error._tag, "CustomConditionError")
        if (error._tag === "CustomConditionError") {
          assert.strictEqual(error.condition, "broken")
        }
      }))
  })

  describe("simplify", () => {
    it.effect("fills in the principal and leaves resource fields", () =>
      Effect.gen(function*() {
        const simplified = yield* Condition.simplify(
          Condition.and(Condition.not(principal.admin), Condition.eq(resource.ownerId, principal.id)),
          caller
        )
        assert.strictEqual(simplified._tag, "Compare")
        if (simplified._tag === "Compare") {
          assert.isTrue(Condition.isRef(simplified.left))
          assert.strictEqual(simplified.right, "u1")
        }
      }))

    it.effect("folds conditions that become known", () =>
      Effect.gen(function*() {
        const alwaysTrue = yield* Condition.simplify(Condition.or(principal.admin, resource.published), { admin: true })
        const alwaysFalse = yield* Condition.simplify(
          Condition.and(principal.admin, resource.published),
          { admin: false }
        )
        const emptyOr = yield* Condition.simplify(Condition.or(), caller)
        const emptyAnd = yield* Condition.simplify(Condition.and(), caller)
        assert.isTrue(Condition.isAlways(alwaysTrue))
        assert.isTrue(Condition.isNever(alwaysFalse))
        assert.isTrue(Condition.isNever(emptyOr))
        assert.isTrue(Condition.isAlways(emptyAnd))
      }))

    it.effect("turns a principal list into a literal list", () =>
      Effect.gen(function*() {
        const simplified = yield* Condition.simplify(Condition.oneOf(resource.id, principal.unitIds), caller)
        assert.strictEqual(simplified._tag, "OneOf")
        const empty = yield* Condition.simplify(Condition.oneOf(resource.id, principal.unitIds), { unitIds: [] })
        assert.isTrue(Condition.isNever(empty))
      }))

    it.effect("keeps a missing principal value unknown, so negation and conjunctions stay consistent", () =>
      Effect.gen(function*() {
        const notSameHospital = Condition.not(Condition.eq(resource.hospitalId, principal.hospitalId))
        const simplified = yield* notSameHospital.pipe(
          Condition.simplify({ ...caller, hospitalId: undefined })
        )
        assert.isTrue(Condition.isNever(simplified))

        // Top-level unknown AND residual folds to never
        const unknownAndResidual = yield* Condition.simplify(
          Condition.and(
            Condition.eq(principal.hospitalId, "h1"),
            Condition.eq(resource.ownerId, "u1")
          ),
          { ...caller, hospitalId: undefined }
        )
        assert.isTrue(Condition.isNever(unknownAndResidual))

        // Negated empty oneOf preserves unknown for missing resource values
        const notEmptyOneOf = Condition.not(Condition.oneOf(resource.hospitalId, []))
        const negatedEmpty = yield* notEmptyOneOf.pipe(Condition.simplify(caller))
        const presentResult = yield* Condition.evaluate(negatedEmpty, { principal: undefined, resource: doc })
        const missingResult = yield* Condition.evaluate(negatedEmpty, {
          principal: undefined,
          resource: { ...doc, hospitalId: undefined }
        })
        assert.isTrue(presentResult)
        assert.isFalse(missingResult)
      }))
  })

  describe("lazy attributes", () => {
    // Counts the loads of a lazy attribute
    const signIn = <E>(admin: boolean, unitIds: Effect.Effect<ReadonlyArray<string>, E>) => {
      const loads = { count: 0 }
      const principal = Principal.make({
        subject: "u1",
        attributes: {
          admin,
          unitIds: Principal.lazy(Effect.suspend(() => {
            loads.count++
            return unitIds
          }))
        }
      })
      return { principal, loads }
    }
    const lazy = Condition.refs<ReturnType<typeof signIn>["principal"], Doc>()
    const condition = Condition.or(
      lazy.principal.attributes.admin,
      Condition.oneOf(lazy.resource.id, lazy.principal.attributes.unitIds)
    )

    it.effect("loads an attribute only when a condition reaches it, and only once", () =>
      Effect.gen(function*() {
        const admin = signIn(true, Effect.succeed(["d1"]))
        const adminEval = yield* Condition.evaluate(condition, { principal: admin.principal, resource: doc })
        const adminSimple = yield* Condition.simplify(condition, admin.principal)
        assert.isTrue(adminEval)
        assert.isTrue(Condition.isAlways(adminSimple))
        assert.strictEqual(admin.loads.count, 0)

        const member = signIn(false, Effect.succeed(["d1"]))
        const memberEval = yield* Condition.evaluate(condition, { principal: member.principal, resource: doc })
        assert.isTrue(memberEval)
        const simplified = yield* Condition.simplify(condition, member.principal)
        assert.strictEqual(simplified._tag, "OneOf")
        const loadedIds = yield* member.principal.attributes.unitIds
        assert.deepStrictEqual(loadedIds, ["d1"])
        assert.strictEqual(member.loads.count, 1)
      }))

    it.effect("shares one load between readers at the same time", () =>
      Effect.gen(function*() {
        const gate = yield* Deferred.make<void>()
        const { loads, principal } = signIn(false, gate.pipe(Deferred.await, Effect.as(["d1"])))
        const readers = yield* Effect.forkChild(
          Effect.all([
            principal.attributes.unitIds,
            principal.attributes.unitIds,
            Condition.evaluate(condition, { principal, resource: doc })
          ], { concurrency: "unbounded" })
        )
        yield* Effect.yieldNow
        yield* Deferred.succeed(gate, undefined)
        const results = yield* Fiber.join(readers)
        assert.deepStrictEqual(results, [["d1"], ["d1"], true])
        assert.strictEqual(loads.count, 1)
      }))

    it.effect("fails with PermissionUnavailable when an attribute can't load, and keeps the failure", () =>
      Effect.gen(function*() {
        const { loads, principal } = signIn(false, Effect.fail("down"))
        const error = yield* condition.pipe(Condition.evaluate({ principal, resource: doc }), Effect.flip)
        assert.strictEqual(error._tag, "PermissionUnavailable")
        const simplifyError = yield* condition.pipe(Condition.simplify(principal), Effect.flip)
        assert.strictEqual(simplifyError._tag, "PermissionUnavailable")
        const attrError = yield* Effect.flip(principal.attributes.unitIds)
        assert.strictEqual(attrError._tag, "PermissionUnavailable")
        assert.strictEqual(loads.count, 1)
      }))

    it.effect("loads lazy attributes as a whole the first time any is read", () =>
      Effect.gen(function*() {
        const loads = { count: 0 }
        const principal = Principal.make({
          subject: "u1",
          attributes: Principal.lazy(Effect.sync(() => {
            loads.count++
            return { admin: false, unitIds: ["d1"] }
          }))
        })
        const { principal: refs, resource } = Condition.refs<typeof principal, Doc>()
        const condition = Condition.or(refs.attributes.admin, Condition.oneOf(resource.id, refs.attributes.unitIds))
        const evaluated = yield* Condition.evaluate(condition, { principal, resource: doc })
        assert.isTrue(evaluated)
        const simplified = yield* Condition.simplify(condition, principal)
        assert.strictEqual(simplified._tag, "OneOf")
        const attrs = yield* principal.attributes
        assert.deepStrictEqual(attrs.unitIds, ["d1"])
        assert.strictEqual(loads.count, 1)
      }))

    it.effect("loads a lazy attribute at any depth", () =>
      Effect.gen(function*() {
        const principal = Principal.make({
          subject: "u1",
          attributes: { org: { id: "o1", plan: Principal.lazy(Effect.succeed("pro")) } }
        })
        const { principal: refs } = Condition.refs<typeof principal, Doc>()
        const condition = Condition.eq(refs.attributes.org.plan, "pro")
        const evaluated = yield* Condition.evaluate(condition, { principal, resource: doc })
        assert.isTrue(evaluated)
        const simplified = yield* Condition.simplify(condition, principal)
        assert.isTrue(Condition.isAlways(simplified))
      }))
  })

  describe("refPath", () => {
    it("returns the source and path of a reference", () => {
      const { principal, resource } = Condition.refs<{ readonly attributes: { readonly orgId: string } }, Doc>()
      assert.deepStrictEqual(Condition.refPath(resource.ownerId), { source: "resource", path: ["ownerId"] })
      assert.deepStrictEqual(Condition.refPath(principal.attributes.orgId), {
        source: "principal",
        path: ["attributes", "orgId"]
      })
    })
  })

  describe("pipeable duals", () => {
    it.effect("supports data-last evaluate and simplify via pipe and method .pipe", () =>
      Effect.gen(function*() {
        const isOwner = Condition.eq(resource.ownerId, principal.id)
        const simplified = yield* pipe(isOwner, Condition.simplify(caller))
        const allowed = yield* pipe(simplified, Condition.evaluate({ principal: undefined, resource: doc }))
        assert.isTrue(allowed)

        const viaMethod = yield* isOwner.pipe(Condition.simplify(caller))
        const viaMethodAllowed = yield* viaMethod.pipe(Condition.evaluate({ principal: undefined, resource: doc }))
        assert.isTrue(viaMethodAllowed)
      }))
  })

  describe("format", () => {
    it("formats conditions inline and as indented trees in natural language", () => {
      const Member = Condition.relation<string, string>("org:member")
      assert.strictEqual(Condition.format(Condition.always), "always")
      assert.strictEqual(Condition.format(Condition.never), "never")
      assert.strictEqual(Condition.format(Condition.isNull(resource.hospitalId)), "resource.hospitalId is missing")
      assert.strictEqual(Condition.format(Condition.isNotNull(resource.hospitalId)), "resource.hospitalId is set")
      assert.strictEqual(Condition.format(Condition.not(principal.admin)), "not principal.admin")

      const complex = Condition.and(
        Condition.eq(resource.ownerId, principal.id),
        Condition.and(
          Condition.oneOf(resource.hospitalId, ["h1", "h2"]),
          Condition.or(
            principal.admin,
            Condition.related(Member, principal.id, resource.id)
          )
        )
      )
      assert.strictEqual(
        Condition.format(complex, { resource: "doc" }),
        `doc.ownerId is principal.id and doc.hospitalId is one of "h1", "h2" and (principal.admin or principal.id has "org:member" on doc.id)`
      )
      assert.strictEqual(
        Condition.format(complex, { style: "tree", resource: "doc" }),
        [
          "all of:",
          "  doc.ownerId is principal.id",
          `  doc.hospitalId is one of "h1", "h2"`,
          "  any of:",
          "    principal.admin",
          `    principal.id has "org:member" on doc.id`
        ].join("\n")
      )
      assert.strictEqual(
        Condition.format(Condition.custom("beta-flag", () => Effect.succeed(true))),
        `custom check "beta-flag"`
      )
      // Distinct custom checks sharing a name are not collapsed by formatting
      const duplicateCustom = Condition.and(
        Condition.custom("flag", () => Effect.succeed(true)),
        Condition.custom("flag", () => Effect.succeed(false))
      )
      assert.strictEqual(
        Condition.format(duplicateCustom),
        `custom check "flag" and custom check "flag"`
      )
    })
  })

  describe("explain", () => {
    it.effect("traces per-clause outcomes including 3VL unknown and short-circuited skipped branches", () =>
      Effect.gen(function*() {
        let customRuns = 0
        let lazyLoads = 0
        const { principal: p, resource: r } = Condition.refs<
          { readonly id: string; readonly admin: boolean; readonly orgId: Principal.Lazy<string> },
          { readonly ownerId: string; readonly orgId: string | null }
        >()
        const rule = Condition.and(
          Condition.eq(r.ownerId, p.id),
          Condition.custom("expensive", () =>
            Effect.sync(() => {
              customRuns++
              return true
            })),
          Condition.eq(r.orgId, p.orgId)
        )
        const lazyPrincipal = {
          id: "u-1",
          admin: false,
          orgId: Principal.lazy(Effect.sync(() => {
            lazyLoads++
            return "org-1"
          }))
        }

        // First cheap clause fails -> remaining cheap and custom clauses are skipped without loading lazy or running custom
        const denied = yield* Condition.explain(rule, {
          principal: lazyPrincipal,
          resource: { ownerId: "u-2", orgId: "org-1" },
          resourceLabel: "doc"
        })
        assert.strictEqual(denied.outcome, "false")
        assert.strictEqual(customRuns, 0)
        assert.strictEqual(lazyLoads, 0)
        assert.deepStrictEqual(
          denied.children?.map((c) => [c.expression, c.outcome]),
          [
            ["doc.ownerId is principal.id", "false"],
            ["doc.orgId is principal.orgId", "skipped"],
            [`custom check "expensive"`, "skipped"]
          ]
        )
        assert.strictEqual(
          Condition.formatExplanation(denied),
          [
            "[false] all of:",
            "  [false] doc.ownerId is principal.id",
            "  [skipped] doc.orgId is principal.orgId",
            `  [skipped] custom check "expensive"`
          ].join("\n")
        )

        // Missing resource field yields "unknown" without failing and stays JSON-serializable
        const missingField = yield* rule.pipe(
          Condition.explain({
            principal: lazyPrincipal,
            resource: { ownerId: "u-1", orgId: null },
            resourceLabel: "doc"
          })
        )
        assert.strictEqual(missingField.outcome, "unknown")
        assert.strictEqual(customRuns, 1)
        assert.strictEqual(lazyLoads, 0)
        assert.deepStrictEqual(JSON.parse(JSON.stringify(missingField)), missingField)
        assert.strictEqual(
          Condition.formatExplanation(missingField),
          [
            "[unknown] all of:",
            "  [true] doc.ownerId is principal.id",
            "  [unknown] doc.orgId is principal.orgId",
            `  [true] custom check "expensive"`
          ].join("\n")
        )
      }))

    it.effect("explains not and nested compound conditions with related lookups", () =>
      Effect.gen(function*() {
        const Member = Condition.relation<string, string>("org:member")
        const rule = Condition.not(
          Condition.or(
            principal.admin,
            Condition.related(Member, principal.id, resource.id)
          )
        )
        const explanation = yield* Condition.explain(rule, {
          principal: caller,
          resource: doc,
          resourceLabel: "doc",
          related: () => Effect.succeed(true)
        })
        assert.strictEqual(explanation.outcome, "false")
        assert.strictEqual(
          Condition.formatExplanation(explanation),
          [
            "[false] not:",
            "  [true] any of:",
            "    [false] principal.admin",
            `    [true] principal.id has "org:member" on doc.id`
          ].join("\n")
        )
      }))
  })
})
