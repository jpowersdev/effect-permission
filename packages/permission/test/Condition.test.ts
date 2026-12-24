import { assert, describe, it } from "@effect/vitest"
import { Condition, Principal, Relation } from "@jpowersdev/effect-permission"
import { Array as Arr, BigDecimal, DateTime, Deferred, Duration, Effect, Exit, Fiber, pipe } from "effect"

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
class Membership extends Relation.Service<Membership, string, string>()("member") {}

const caller: Caller = { id: "u1", admin: false, hospitalId: "h1", unitIds: ["d1", "d2"] }
const doc: Doc = { id: "d1", ownerId: "u1", hospitalId: "h1", published: false }

const evaluate = <R>(
  condition: Condition.Condition<R>,
  overrides: { caller?: Partial<Caller>; doc?: Partial<Doc> } = {}
) =>
  Condition.evaluate(condition, {
    principal: { ...caller, ...overrides.caller },
    resource: { ...doc, ...overrides.doc }
  }).pipe(Effect.provide(Membership.layerMemory([["u1", "d1"]])))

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

    it.effect("counts a missing flag as false with isTrue", () =>
      Effect.gen(function*() {
        const { principal } = Condition.refs<{ readonly readOnly?: boolean | null }, unknown>()
        const flagged = Condition.isTrue(principal.readOnly)
        const evaluateFor = Effect.fnUntraced(function*(readOnly: boolean | null | undefined) {
          const principal = { readOnly }
          const holds = yield* flagged.pipe(Condition.evaluate({ principal, resource: undefined }))
          // Unknown would stay unknown under `not`, and so not hold
          const negated = yield* Condition.not(flagged).pipe(Condition.evaluate({ principal, resource: undefined }))
          const plan = yield* flagged.pipe(Condition.simplify(principal))
          return { flagged: holds, negated, planned: Condition.isAlways(plan) }
        })
        const results = yield* Effect.forEach([true, false, null, undefined], evaluateFor, { concurrency: 1 })
        assert.deepStrictEqual(results, [
          { flagged: true, negated: false, planned: true },
          { flagged: false, negated: true, planned: false },
          { flagged: false, negated: true, planned: false },
          { flagged: false, negated: true, planned: false }
        ])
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

    it.effect("checks contains as the collection-first counterpart of oneOf", () =>
      Effect.gen(function*() {
        const cond = Condition.contains(principal.unitIds, resource.id)
        assert.deepStrictEqual(cond, Condition.oneOf(resource.id, principal.unitIds))
        const inField = yield* evaluate(cond)
        const missing = yield* evaluate(Condition.contains(principal.unitIds, "missing"))
        const inList = yield* evaluate(Condition.contains(["d1", "d2"], resource.id))
        const inEmpty = yield* evaluate(Condition.contains([], resource.id))
        assert.isTrue(inField)
        assert.isFalse(missing)
        assert.isTrue(inList)
        assert.isFalse(inEmpty)
      }))

    it.effect("compares dates, durations, and decimals by value", () =>
      Effect.gen(function*() {
        const pairs: ReadonlyArray<readonly [name: string, smaller: () => unknown, larger: () => unknown]> = [
          ["Date", () => new Date("2026-01-01"), () => new Date("2026-06-01")],
          ["DateTime", () => DateTime.makeUnsafe("2026-01-01"), () => DateTime.makeUnsafe("+012026-01-01T00:00:00Z")],
          ["Duration", () => Duration.seconds(90), () => Duration.hours(1)],
          ["BigDecimal", () => BigDecimal.fromStringUnsafe("9"), () => BigDecimal.fromStringUnsafe("10")]
        ]
        for (const [name, smaller, larger] of pairs) {
          const outcomes = yield* Effect.all(
            {
              eqSame: evaluate(Condition.eq(smaller(), smaller())),
              notEqSame: evaluate(Condition.notEq(smaller(), smaller())),
              eqOther: evaluate(Condition.eq(smaller(), larger())),
              lt: evaluate(Condition.lt(smaller(), larger())),
              gt: evaluate(Condition.gt(smaller(), larger())),
              lteSame: evaluate(Condition.lte(smaller(), smaller())),
              gteSame: evaluate(Condition.gte(smaller(), smaller())),
              oneOf: evaluate(Condition.oneOf(smaller(), [larger(), smaller()]))
            },
            { concurrency: 1 }
          )
          assert.deepStrictEqual(outcomes, {
            eqSame: true,
            notEqSame: false,
            eqOther: false,
            lt: true,
            gt: false,
            lteSame: true,
            gteSame: true,
            oneOf: true
          }, name)
        }
      }))

    it.effect("counts the same instant in two time zones as equal", () =>
      Effect.gen(function*() {
        const utc = DateTime.makeUnsafe("2026-01-01T12:00:00Z")
        const zoned = DateTime.makeZonedUnsafe(utc, { timeZone: "America/New_York" })
        const same = yield* evaluate(Condition.eq<DateTime.DateTime>(utc, zoned))
        assert.isTrue(same)
      }))

    it.effect("compares other objects by value, and leaves their order unknown", () =>
      Effect.gen(function*() {
        const less = Condition.lt({ code: 1 }, { code: 2 })
        const equal = yield* evaluate(Condition.eq({ code: 1 }, { code: 1 }))
        const different = yield* evaluate(Condition.notEq({ code: 1 }, { code: 1 }))
        const ordered = yield* evaluate(less)
        const notOrdered = yield* less.pipe(Condition.not, evaluate)
        assert.isTrue(equal)
        assert.isFalse(different)
        assert.isFalse(ordered)
        assert.isFalse(notOrdered)
      }))

    it.effect("compares a field that only one member of a union has", () =>
      Effect.gen(function*() {
        type Slot = { readonly _tag: "Open" } | { readonly _tag: "Taken"; readonly by: { readonly id: string } }
        const { principal, resource } = Condition.refs<Caller, Slot>()
        const isMine = Condition.and(Condition.eq(resource._tag, "Taken"), Condition.eq(resource.by.id, principal.id))
        const holds = (condition: Condition.Condition, slot: Slot) =>
          Condition.evaluate(condition, { principal: caller, resource: slot })
        const mine = yield* holds(isMine, { _tag: "Taken", by: { id: "u1" } })
        const open = yield* holds(isMine, { _tag: "Open" })
        const openIsNotMine = yield* holds(Condition.not(isMine), { _tag: "Open" })
        assert.isTrue(mine)
        assert.isFalse(open)
        assert.isTrue(openIsNotMine)
      }))

    it.effect("looks up relations with their services", () =>
      Effect.gen(function*() {
        const isMember = Condition.related(Membership, principal.id, resource.id)
        const matching = yield* evaluate(isMember)
        const nonMatching = yield* evaluate(isMember, { doc: { id: "d2" } })
        assert.isTrue(matching)
        assert.isFalse(nonMatching)
      }))

    it.effect("runs custom conditions last and stops early", () =>
      Effect.gen(function*() {
        let runs = 0
        const expensive = Condition.custom("expensive", () => Effect.sync(() => (runs++, true)))
        const shortCircuited = yield* expensive.pipe(Condition.and(Condition.eq(resource.ownerId, "nobody")), evaluate)
        assert.isFalse(shortCircuited)
        assert.strictEqual(runs, 0)
        const evaluated = yield* expensive.pipe(Condition.and(Condition.eq(resource.ownerId, "u1")), evaluate)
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
        const simplified = yield* Condition.not(principal.admin).pipe(
          Condition.and(Condition.eq(resource.ownerId, principal.id)),
          Condition.simplify(caller)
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
        const emptyOr = yield* Condition.simplify(Condition.any([]), caller)
        const emptyAnd = yield* Condition.simplify(Condition.all([]), caller)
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
        const unknownAndResidual = yield* Condition.eq(principal.hospitalId, "h1").pipe(
          Condition.and(Condition.eq(resource.ownerId, "u1")),
          Condition.simplify({ ...caller, hospitalId: undefined })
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

  describe("pipeable duals and combinators", () => {
    it.effect("supports data-last and, or, not, evaluate, and simplify via pipe and method .pipe", () =>
      Effect.gen(function*() {
        const isOwner = Condition.eq(resource.ownerId, principal.id)
        const isPublished = resource.published
        const ownerAndPublished = isOwner.pipe(Condition.and(isPublished))
        assert.deepStrictEqual(ownerAndPublished, Condition.and(isOwner, isPublished))
        const ownerAndUnpublishedAllowed = yield* ownerAndPublished.pipe(
          Condition.evaluate({ principal: caller, resource: doc })
        )
        const ownerAndPublishedAllowed = yield* ownerAndPublished.pipe(
          Condition.evaluate({ principal: caller, resource: { ...doc, published: true } })
        )
        assert.isFalse(ownerAndUnpublishedAllowed)
        assert.isTrue(ownerAndPublishedAllowed)

        const adminOrOwner = pipe(principal.admin, Condition.or(isOwner))
        assert.deepStrictEqual(adminOrOwner, Condition.or(principal.admin, isOwner))
        const adminOrOwnerAllowed = yield* adminOrOwner.pipe(
          Condition.evaluate({ principal: caller, resource: doc })
        )
        assert.isTrue(adminOrOwnerAllowed)

        const notOwner = isOwner.pipe(Condition.not)
        assert.deepStrictEqual(notOwner, Condition.not(isOwner))
        const notOwnerAllowed = yield* notOwner.pipe(Condition.evaluate({ principal: caller, resource: doc }))
        assert.isFalse(notOwnerAllowed)

        const simplified = yield* pipe(isOwner, Condition.simplify(caller))
        const allowed = yield* pipe(simplified, Condition.evaluate({ principal: undefined, resource: doc }))
        assert.isTrue(allowed)

        const viaMethod = yield* isOwner.pipe(Condition.simplify(caller))
        const viaMethodAllowed = yield* viaMethod.pipe(Condition.evaluate({ principal: undefined, resource: doc }))
        assert.isTrue(viaMethodAllowed)
      }))

    it.effect("flattens chained and nested same-tag combinators while keeping opposite tags nested", () =>
      Effect.gen(function*() {
        const a = Condition.eq(resource.ownerId, principal.id)
        const b = Condition.eq(resource.hospitalId, principal.hospitalId)
        const c = resource.published
        const d = principal.admin

        const pipedAnd = a.pipe(Condition.and(b), Condition.and(c))
        const rightNestedAnd = Condition.and(a, Condition.and(b, c))
        const allAnd = Condition.all([a, b, c])
        assert.strictEqual(pipedAnd._tag, "And")
        if (pipedAnd._tag === "And") {
          assert.strictEqual(pipedAnd.conditions.length, 3)
        }
        assert.deepStrictEqual(pipedAnd, allAnd)
        assert.deepStrictEqual(rightNestedAnd, allAnd)
        assert.strictEqual(Condition.format(pipedAnd), Condition.format(allAnd))

        const leftAnd = Condition.and(a, b)
        const rightAnd = Condition.and(c, d)
        const bothNestedAnd = Condition.and(leftAnd, rightAnd)
        assert.deepStrictEqual(bothNestedAnd, Condition.all([a, b, c, d]))

        const pipedOr = a.pipe(Condition.or(b), Condition.or(c))
        const rightNestedOr = Condition.or(a, Condition.or(b, c))
        const anyOr = Condition.any([a, b, c])
        assert.strictEqual(pipedOr._tag, "Or")
        if (pipedOr._tag === "Or") {
          assert.strictEqual(pipedOr.conditions.length, 3)
        }
        assert.deepStrictEqual(pipedOr, anyOr)
        assert.deepStrictEqual(rightNestedOr, anyOr)

        const mixed = Condition.and(a, Condition.or(b, c))
        assert.strictEqual(mixed._tag, "And")
        if (mixed._tag === "And") {
          assert.strictEqual(mixed.conditions.length, 2)
          assert.strictEqual(mixed.conditions[1]._tag, "Or")
        }

        const pipedAndUnpublished = yield* Condition.evaluate(pipedAnd, { principal: caller, resource: doc })
        const pipedAndPublished = yield* Condition.evaluate(pipedAnd, {
          principal: caller,
          resource: { ...doc, published: true }
        })
        const pipedOrResult = yield* Condition.evaluate(pipedOr, { principal: caller, resource: doc })
        assert.isFalse(pipedAndUnpublished)
        assert.isTrue(pipedAndPublished)
        assert.isTrue(pipedOrResult)
      }))

    it.effect("returns always/never for empty iterables and preserves identity for single-element iterables", () =>
      Effect.gen(function*() {
        const a = Condition.eq(resource.ownerId, principal.id)
        const b = Condition.eq(resource.hospitalId, principal.hospitalId)
        const existingAnd = Condition.and(a, b)
        const existingOr = Condition.or(a, b)

        assert.isTrue(Condition.isAlways(Condition.all([])))
        assert.isTrue(Condition.isNever(Condition.any([])))
        assert.strictEqual(Condition.all([a]), a)
        assert.strictEqual(Condition.any([a]), a)
        assert.strictEqual(Condition.all([existingAnd]), existingAnd)
        assert.strictEqual(Condition.any([existingOr]), existingOr)
        assert.strictEqual(Condition.all([principal.admin])._tag, "Truthy")

        const emptyAllResult = yield* Condition.evaluate(Condition.all([]), { principal: caller, resource: doc })
        const emptyAnyResult = yield* Condition.evaluate(Condition.any([]), { principal: caller, resource: doc })
        assert.isTrue(emptyAllResult)
        assert.isFalse(emptyAnyResult)
      }))

    it("consumes Set and single-use generator iterables in one pass", () => {
      const a = Condition.eq(resource.ownerId, principal.id)
      const b = Condition.eq(resource.hospitalId, principal.hospitalId)
      const c = resource.published
      function* gen() {
        yield a
        yield b
        yield c
      }

      assert.deepStrictEqual(Condition.all(new Set([a, b, c])), Condition.all([a, b, c]))
      assert.deepStrictEqual(Condition.any(new Set([a, b, c])), Condition.any([a, b, c]))
      assert.deepStrictEqual(Condition.all(gen()), Condition.all([a, b, c]))
      assert.deepStrictEqual(Condition.any(gen()), Condition.any([a, b, c]))
    })

    it("rejects 0-arg and 3+-condition calls on and/or while allowing point-free reduce", () => {
      const andAny = Condition.and as (...args: ReadonlyArray<Condition.Input<any>>) => unknown
      const orAny = Condition.or as (...args: ReadonlyArray<Condition.Input<any>>) => unknown

      assert.throws(() => andAny(), RangeError)
      assert.throws(() => andAny(Condition.always, Condition.always, Condition.never), RangeError)
      assert.throws(() => andAny(Condition.always, Condition.always, principal.admin), RangeError)
      assert.throws(() => orAny(), RangeError)
      assert.throws(() => orAny(Condition.never, Condition.never, Condition.always), RangeError)
      assert.throws(() => orAny(Condition.never, Condition.never, principal.admin), RangeError)

      const clauses = [
        Condition.eq(resource.ownerId, principal.id),
        Condition.eq(resource.hospitalId, principal.hospitalId)
      ]
      assert.deepStrictEqual(
        Arr.reduce(clauses, Condition.always, Condition.and),
        Condition.all([Condition.always, ...clauses])
      )
      assert.deepStrictEqual(
        Arr.reduce(clauses, Condition.never, Condition.or),
        Condition.any([Condition.never, ...clauses])
      )
      assert.deepStrictEqual(
        clauses.reduce(Condition.or, Condition.never),
        Condition.any([Condition.never, ...clauses])
      )
    })

    it.effect("flattens and evaluates large condition trees without overflowing the call stack", () =>
      Effect.gen(function*() {
        const big = Condition.all(Array.from({ length: 150_000 }, () => Condition.always))
        const combined = Condition.and(big, Condition.never)
        assert.strictEqual(combined._tag, "And")
        if (combined._tag === "And") {
          assert.strictEqual(combined.conditions.length, 150_001)
        }
        const evaluated = yield* Condition.evaluate(combined, { principal: caller, resource: doc })
        const simplified = yield* Condition.simplify(combined, caller)
        assert.isFalse(evaluated)
        assert.isTrue(Condition.isNever(simplified))
      }))

    it.effect("explains piped chains as one flat tree with cost-based short-circuiting", () =>
      Effect.gen(function*() {
        let customRuns = 0
        const piped = Condition.custom("expensive", () =>
          Effect.sync(() => {
            customRuns++
            return true
          })).pipe(
            Condition.and(Condition.eq(resource.ownerId, "nobody")),
            Condition.and(Condition.eq(resource.hospitalId, principal.hospitalId))
          )
        const explanation = yield* piped.pipe(
          Condition.explain({ principal: caller, resource: doc, resourceLabel: "doc" })
        )
        assert.strictEqual(explanation.outcome, "false")
        assert.strictEqual(customRuns, 0)
        assert.deepStrictEqual(
          explanation.children?.map((child) => [child.expression, child.outcome]),
          [
            [`doc.ownerId is "nobody"`, "false"],
            ["doc.hospitalId is principal.hospitalId", "skipped"],
            [`custom check "expensive"`, "skipped"]
          ]
        )
      }))
  })

  describe("format", () => {
    it("formats conditions inline and as indented trees in natural language", () => {
      class Member extends Relation.Service<Member, string, string>()("org:member") {}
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
      assert.strictEqual(
        Condition.format(Condition.gt(resource.id, DateTime.makeUnsafe("2026-01-01") as any)),
        `resource.id is greater than "2026-01-01T00:00:00.000Z"`
      )
      assert.strictEqual(
        Condition.format(Condition.lt(resource.id, Duration.minutes(90) as any)),
        "resource.id is less than 1h 30m"
      )
      assert.strictEqual(
        Condition.format(Condition.lt(resource.id, BigDecimal.fromStringUnsafe("9.50") as any)),
        "resource.id is less than 9.5"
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
        const rule = Condition.all([
          Condition.eq(r.ownerId, p.id),
          Condition.custom("expensive", () =>
            Effect.sync(() => {
              customRuns++
              return true
            })),
          Condition.eq(r.orgId, p.orgId)
        ])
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
        class Member extends Relation.Service<Member, string, string>()("org:member") {}
        const rule = Condition.not(
          Condition.or(
            principal.admin,
            Condition.related(Member, principal.id, resource.id)
          )
        )
        const explanation = yield* Condition.explain(rule, {
          principal: caller,
          resource: doc,
          resourceLabel: "doc"
        }).pipe(Effect.provide(Member.layerMemory([["u1", "d1"]])))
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
