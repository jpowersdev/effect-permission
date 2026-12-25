import {
  Authorizer,
  Condition,
  Permission,
  type PermissionError,
  type PermissionMap,
  PermissionMiddleware,
  Principal,
  Relation
} from "@jpowersdev/effect-permission"
import { Context, Effect, type Layer, pipe, Schema } from "effect"
import { HttpApi, HttpApiEndpoint, HttpApiGroup, type HttpApiMiddleware } from "effect/http-api"
import { Rpc, RpcGroup, type RpcMiddleware } from "effect/rpc"
import { describe, expect, it } from "tstyche"

const ProfileId = Schema.String.pipe(Schema.brand("ProfileId"))
type ProfileId = typeof ProfileId.Type

const TenantId = Schema.String.pipe(Schema.brand("TenantId"))
type TenantId = typeof TenantId.Type

class Post extends Schema.Class<Post, { readonly brand: unique symbol }>("Post")({
  id: Schema.Finite,
  authorId: ProfileId,
  status: Schema.Literals(["draft", "live"]),
  title: Schema.String
}) {}

class Note extends Schema.Class<Note, { readonly brand: unique symbol }>("Note")({
  id: Schema.String,
  authorId: Schema.String,
  body: Schema.String
}) {}

interface Member {
  readonly editor: boolean
}

/** @effect-leakable-service */
class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member, ProfileId>
>()("@jpowersdev/effect-permission/typetest/Permission.tst/CurrentPrincipal") {}

interface LazyMember {
  readonly editor: boolean
  readonly teamIds: Principal.Lazy<ReadonlyArray<string>>
}

class LazyPrincipal extends Context.Service<
  LazyPrincipal,
  Principal.Principal<LazyMember, ProfileId>
>()("@jpowersdev/effect-permission/typetest/Permission.tst/LazyPrincipal") {}

class UntypedPrincipal extends Context.Service<
  UntypedPrincipal,
  Principal.Principal<Member>
>()("@jpowersdev/effect-permission/typetest/Permission.tst/UntypedPrincipal") {}

const PostRules = Permission.resource(CurrentPrincipal, "posts", Post, ({ principal, resource: post }) => {
  const read = Condition.eq(post.status, "live")
  return {
    read,
    update: Condition.and(read, Condition.eq(post.authorId, principal.subject.id)),
    approve: principal.attributes.editor
  }
})

const NoteRules = Permission.resource(CurrentPrincipal, "notes", Note, ({ principal, resource: note }) => ({
  edit: Condition.eq(note.authorId, principal.subject.id)
}))

const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => {
  const diagnostics = principal.attributes.editor
  return {
    diagnostics,
    "bust-cache": diagnostics
  }
})

class Policy extends Permission.Service<Policy>()("@jpowersdev/effect-permission/typetest/Permission.tst/Policy", {
  principal: CurrentPrincipal,
  rules: [PostRules, NoteRules, OpsRules],
  aliases: {
    "posts:manage": ["posts:read", "posts:update"]
  }
}) {}

declare const policy: Policy["Service"]
declare const post: Post
declare const note: Note

describe("Principal", () => {
  it("keeps a branded subject id and widens any other", () => {
    expect(Principal.make({ subject: "p-1", attributes: {} })).type.toBe<Principal.Authenticated<{}, string>>()
    expect(Principal.make({ subject: ProfileId.make("p-1"), attributes: {} })).type.toBe<
      Principal.Authenticated<{}, ProfileId>
    >()
  })
})

describe("lazy attributes", () => {
  it("are effects of the value they load", () => {
    expect(Principal.lazy(Effect.succeed(1))).type.toBe<Principal.Lazy<number>>()
    expect(Effect.gen(function*() {
      return yield* Principal.lazy(Effect.fail("down").pipe(Effect.as(1)))
    })).type.toBe<Effect.Effect<number, PermissionError.PermissionUnavailable>>()
    expect(
      Principal.make({
        subject: ProfileId.make("p-1"),
        attributes: { editor: true, teamIds: Principal.lazy(Effect.succeed([])) }
      })
    )
      .type.toBeAssignableTo<Principal.Principal<LazyMember, ProfileId>>()
  })

  it("can't require services", () => {
    // @ts-expect-error Type 'CurrentPrincipal' is not assignable to type 'never'
    // @effect-diagnostics-next-line missingEffectContext:off
    Principal.lazy(CurrentPrincipal.pipe(Effect.as([])))
  })

  it("must be wrapped, so an effect is never read as a value", () => {
    Principal.make({
      subject: "p-1",
      // @ts-expect-error Property '"is an effect, so wrap it with Principal.lazy"' is missing
      attributes: { teamIds: Effect.succeed([]) }
    })
    Principal.make({
      subject: "p-1",
      // @ts-expect-error Property '"is an effect, so wrap it with Principal.lazy"' is missing
      attributes: Effect.succeed({ editor: true })
    })
  })

  it("can be the whole attributes object", () => {
    const principal = Principal.make({
      subject: ProfileId.make("p-1"),
      attributes: Principal.lazy(
        Effect.all(
          { editor: Effect.succeed(true), teamIds: Effect.succeed<ReadonlyArray<string>>([]) },
          { concurrency: 1 }
        )
      )
    })
    expect(principal).type.toBeAssignableTo<Principal.Principal<Principal.Lazy<Member>, ProfileId>>()
    class WholeLazyPrincipal extends Context.Service<
      WholeLazyPrincipal,
      Principal.Principal<Principal.Lazy<Member>, ProfileId>
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/WholeLazyPrincipal") {}
    // Rules refer to its fields as usual
    Permission.resource(WholeLazyPrincipal, "notes", Note, ({ principal }) => ({
      edit: principal.attributes.editor
    }))
  })

  it("are referred to in rules as the value they load", () => {
    Permission.resource(LazyPrincipal, "notes", Note, ({ principal, resource: note }) => ({
      team: Condition.oneOf(note.authorId, principal.attributes.teamIds),
      // @ts-expect-error Type 'readonly string[]' is not assignable to type 'string'
      mine: Condition.eq(note.authorId, principal.attributes.teamIds)
    }))
  })
})

describe("rules", () => {
  it("keeps the other actions when one rule is broken", () => {
    const broken = Permission.resource(CurrentPrincipal, "posts", Post, () => ({
      read: Condition.always,
      // @ts-expect-error Type 'string' is not assignable to type 'ResourceRule<any>'
      broken: "not a condition"
    }))
    expect<Permission.ActionsOf<typeof broken>>().type.toBe<"posts:read" | "posts:broken">()
    class BrokenPolicy extends Permission.Service<BrokenPolicy>()("typetest/BrokenPolicy", {
      principal: CurrentPrincipal,
      rules: [broken]
    }) {}
    expect(BrokenPolicy.layer).type.toBe<Layer.Layer<BrokenPolicy>>()
  })

  it("collects the services custom conditions require", () => {
    class FeatureFlags extends Context.Service<
      FeatureFlags,
      { readonly isEnabled: (flag: string) => Effect.Effect<boolean> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/FeatureFlags") {}

    const rules = Permission.resource(CurrentPrincipal, "notes", Note, () => ({
      gated: Condition.custom("gated", () => Effect.flatMap(FeatureFlags, (flags) => flags.isEnabled("notes")))
    }))
    expect<Permission.ServicesOf<typeof rules>>().type.toBe<FeatureFlags>()
    class FlaggedPolicy extends Permission.Service<FlaggedPolicy>()("typetest/FlaggedPolicy", {
      principal: CurrentPrincipal,
      rules: [rules]
    }) {}
    expect(FlaggedPolicy.layer).type.toBe<Layer.Layer<FlaggedPolicy, never, FeatureFlags>>()
  })

  it("requires each relation that rules use", () => {
    class PostEditor extends Relation.Service<PostEditor, ProfileId, number>()("post:editor") {}
    const relRules = Permission.resource(CurrentPrincipal, "posts", Post, ({ principal, resource: post }) => ({
      edit: Condition.related(PostEditor, principal.subject.id, post.id)
    }))
    expect<Permission.ServicesOf<typeof relRules>>().type.toBe<PostEditor>()
    class RelPolicy extends Permission.Service<RelPolicy>()("typetest/RelPolicy", {
      principal: CurrentPrincipal,
      rules: [relRules]
    }) {}
    expect(RelPolicy.layer).type.toBe<Layer.Layer<RelPolicy, never, PostEditor>>()
  })

  it("types relation lookups and keeps relations with the same shape apart", () => {
    class Admin extends Relation.Service<Admin, ProfileId, TenantId>()("tenant:admin") {}
    class Viewer extends Relation.Service<Viewer, ProfileId, TenantId>()("tenant:viewer") {}
    const refs = Condition.refs<{ readonly id: ProfileId }, { readonly tenantId: TenantId }>()

    const either = Condition.or(
      Condition.related(Admin, refs.principal.id, refs.resource.tenantId),
      Condition.related(Viewer, refs.principal.id, refs.resource.tenantId)
    )
    expect<Condition.Services<typeof either>>().type.toBe<Admin | Viewer>()
    expect<Viewer>().type.not.toBeAssignableTo<Admin>()

    class Directory extends Context.Service<Directory, {
      readonly isAdmin: (id: ProfileId) => Effect.Effect<boolean, "down">
    }>()("@jpowersdev/effect-permission/typetest/Permission.tst/Directory") {}
    const layer = Admin.layer((subject, object) => {
      expect(subject).type.toBe<ProfileId>()
      expect(object).type.toBe<TenantId>()
      return Effect.flatMap(Directory, (directory) => directory.isAdmin(subject))
    })
    expect(layer).type.toBe<Layer.Layer<Admin, never, Directory>>()
    expect(Condition.related).type.not.toBeCallableWith(Admin, refs.resource.tenantId, refs.resource.tenantId)
  })

  it("rejects an optional flag as a bare forbid rule", () => {
    class FlagPrincipal extends Context.Service<
      FlagPrincipal,
      Principal.Principal<{ readonly isReadOnly?: boolean; readonly isImpersonating: boolean }>
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/FlagPrincipal") {}
    const Doc = Schema.Struct({ locked: Schema.NullOr(Schema.Boolean) })

    Permission.resource(FlagPrincipal, "docs", Doc, ({ principal, resource: doc }) => ({
      // @ts-expect-error Property '"a missing flag would forbid everyone, use Condition.isTrue(flag)"' is missing
      optional: { check: Condition.always, forbid: principal.attributes.isReadOnly },
      // @ts-expect-error Property '"a missing flag would forbid everyone, use Condition.isTrue(flag)"' is missing
      nullable: { check: Condition.always, forbid: doc.locked },
      wrapped: { check: Condition.always, forbid: Condition.isTrue(doc.locked) },
      required: { check: Condition.always, forbid: principal.attributes.isImpersonating }
    }))
    Permission.capabilities(FlagPrincipal, "ops", ({ principal }) => ({
      // @ts-expect-error Property '"a missing flag would forbid everyone, use Condition.isTrue(flag)"' is missing
      run: { check: Condition.always, forbid: principal.attributes.isReadOnly }
    }))
    Permission.scoped(FlagPrincipal, Doc, ({ principal }) => ({
      check: Condition.always,
      // @ts-expect-error Property '"a missing flag would forbid everyone, use Condition.isTrue(flag)"' is missing
      forbid: principal.attributes.isReadOnly
    }))
    // @ts-expect-error Property '"a missing flag would forbid everyone, use Condition.isTrue(flag)"' is missing
    Permission.forbid(Principal.refs(FlagPrincipal).attributes.isReadOnly)
  })

  it("rejects mismatched branded IDs in comparisons while allowing plain literals", () => {
    class TenantPost extends Schema.Class<TenantPost, { readonly brand: unique symbol }>("TenantPost")({
      id: Schema.String,
      tenantId: TenantId,
      authorId: ProfileId
    }) {}

    Permission.resource(CurrentPrincipal, "tenant-posts", TenantPost, ({ principal, resource: p }) => ({
      // Same brand works
      byAuthor: Condition.eq(p.authorId, principal.subject.id),
      // Plain literal works
      literal: Condition.eq(p.tenantId, "tenant-1"),
      // @ts-expect-error Property 'TenantId' is missing in type '{ readonly ProfileId: "ProfileId"; }'
      crossBrand: Condition.eq(p.tenantId, principal.subject.id)
    }))
  })

  it("types the custom helper in rule callbacks without manual type parameters", () => {
    Permission.resource(CurrentPrincipal, "posts", Post, ({ custom }) => ({
      read: custom("check-post", ({ principal, resource }) => {
        expect(principal).type.toBe<Principal.Authenticated<Member, ProfileId>>()
        expect(resource).type.toBe<Post>()
        return Effect.succeed(resource.authorId === principal.subject.id)
      })
    }))
  })

  it("rejects alias collisions with action names and unknown alias members", () => {
    Permission.Service<any>()("typetest/AliasCollide", {
      principal: CurrentPrincipal,
      rules: [PostRules],
      aliases: {
        // @ts-expect-error Property '"alias name collides with action"' is missing
        "posts:read": ["posts:update"]
      }
    })
    Permission.Service<any>()("typetest/AliasTypo", {
      principal: CurrentPrincipal,
      rules: [PostRules],
      aliases: {
        // @ts-expect-error Type '"posts:typo"' is not assignable to type '"posts:update" | "posts:read" | "posts:approve" | "posts:bad"'
        "posts:bad": ["posts:typo"]
      }
    })
  })

  it("rejects rule sets built for a different principal type in Permission.Service", () => {
    const OtherRules = Permission.resource(UntypedPrincipal, "other", Note, () => ({
      read: Condition.always
    }))
    Permission.Service<any>()("typetest/WrongPrincipal", {
      principal: CurrentPrincipal,
      // @ts-expect-error Type 'ResourceRules<Member, string, typeof Note, "other:read", never, {}, "other">' is not assignable to type 'RulesFor<Member, string & Brand<"ProfileId">>'
      rules: [OtherRules]
    })
  })

  it("enforces base schema fields and propagates services in Permission.scoped", () => {
    class ScopedFeatureFlags extends Context.Service<
      ScopedFeatureFlags,
      { readonly isEnabled: (flag: string) => Effect.Effect<boolean> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/ScopedFeatureFlags") {}

    class ForbidFlags extends Context.Service<
      ForbidFlags,
      { readonly isFrozen: Effect.Effect<boolean> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/ForbidFlags") {}

    const Authored = Schema.Struct({ authorId: ProfileId })
    const Scoped = Permission.scoped(CurrentPrincipal, Authored, ({ principal, resource }) =>
      Condition.and(
        Condition.eq(resource.authorId, principal.subject.id),
        Condition.custom("flag", () => Effect.flatMap(ScopedFeatureFlags, (flags) => flags.isEnabled("scoped")))
      ))

    const ScopedPostRules = Scoped.resource("posts", Post, () => ({
      edit: Condition.always
    }))
    expect<Permission.ActionsOf<typeof ScopedPostRules>>().type.toBe<"posts:edit">()
    expect<Permission.ServicesOf<typeof ScopedPostRules>>().type.toBe<ScopedFeatureFlags>()

    const Forbidding = Condition.custom("frozen", () => Effect.flatMap(ForbidFlags, (flags) => flags.isFrozen))
    const ForbidPostRules = Scoped.resource("posts", Post, () => ({
      read: Condition.always,
      edit: Condition.always
    }))
    const Forbidden = ForbidPostRules.pipe(Permission.forbid(Forbidding, { except: ["read"] }))
    expect<Permission.ActionsOf<typeof Forbidden>>().type.toBe<"posts:read" | "posts:edit">()
    expect<Permission.ServicesOf<typeof Forbidden>>().type.toBe<ScopedFeatureFlags | ForbidFlags>()
    // @ts-expect-error Property '"except lists an action that is not declared"' is missing
    ForbidPostRules.pipe(Permission.forbid(Condition.always, { except: ["raed"] }))

    // Note.authorId is plain `string`, not branded `ProfileId`
    Scoped.resource(
      "notes",
      // @ts-expect-error Argument of type 'typeof Note' is not assignable to parameter of type 'Top & { readonly Type: { readonly authorId: string & Brand<"ProfileId">; }; }'
      Note,
      () => ({ edit: Condition.always })
    )
  })
})

describe("Policy", () => {
  it("types bound can, decide, preflight, require, guard, filter, plan with principal-only R and static Public and limit", () => {
    expect(policy.can("posts:read", post)).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.decide("posts:read", post)).type.toBe<
      Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.explain("posts:read", post)).type.toBe<
      Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(Policy.Public).type.toBe<Permission.Public>()
    expect(policy.preflight("posts:read")).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.allowedOn("posts", post)).type.toBe<
      Effect.Effect<
        ReadonlyArray<Permission.ActionsOf<typeof PostRules>>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()
    // @ts-expect-error Argument of type '"ops"' is not assignable to parameter of type '"posts" | "notes"'
    policy.allowedOn("ops", post)
    expect(policy.allowedOnEach("posts", [post])).type.toBe<
      Effect.Effect<
        ReadonlyArray<ReadonlyArray<Permission.ActionsOf<typeof PostRules>>>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()
    expect(policy.allowed).type.toBe<
      Effect.Effect<
        ReadonlyArray<Permission.ActionsOf<typeof PostRules | typeof NoteRules | typeof OpsRules>>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()
    expect<typeof Policy.ActionName.Type>().type.toBe<
      Permission.ActionsOf<typeof PostRules | typeof NoteRules | typeof OpsRules>
    >()
    expect<typeof Policy.LimitName.Type>().type.toBe<
      Parameters<typeof Policy.limit>[1] extends Iterable<infer N> ? N : never
    >()
    expect(policy.requirePreflight("posts:read")).type.toBe<
      Effect.Effect<void, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(policy.require("posts:read", post)).type.toBe<
      Effect.Effect<Permission.Authorized<"posts:read", Post>, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(Effect.succeed(post).pipe(Effect.flatMap(policy.require("posts:read")))).type.toBe<
      Effect.Effect<Permission.Authorized<"posts:read", Post>, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(policy.authenticated).type.toBe<
      Effect.Effect<
        Principal.Authenticated<Member, ProfileId>,
        PermissionError.Unauthenticated,
        CurrentPrincipal
      >
    >()
    // Authorized distributes over action unions so a wider action union cannot certify a narrower action
    const savePost = (_post: Permission.Authorized<"posts:update", Post>) => Effect.void
    const dynamicAction = "posts:read" as "posts:read" | "posts:update"
    Effect.gen(function*() {
      const authorized = yield* policy.require(dynamicAction, post)
      // @ts-expect-error Property '"posts:update"' is missing in type '{ readonly "posts:read": true; }'
      return yield* savePost(authorized)
    })
    expect(Effect.succeed(42).pipe(policy.guard("posts:read", post))).type.toBe<
      Effect.Effect<number, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(policy.requireAll("posts:read", [post])).type.toBe<
      Effect.Effect<
        Array<Permission.Authorized<"posts:read", Post>>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(Effect.succeed([post]).pipe(Effect.flatMap(policy.requireAll("posts:read", { concurrency: 2 })))).type.toBe<
      Effect.Effect<
        Array<Permission.Authorized<"posts:read", Post>>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(policy.watch(policy.require("posts:read", post), {
      principal: Effect.fail("expired" as const),
      interval: "5 minutes"
    })).type.toBe<Effect.Effect<never, PermissionError.PermissionError | "expired">>()
    expect(policy.filter("posts:read", [post])).type.toBe<
      Effect.Effect<Array<Post>, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(Effect.succeed([post] as ReadonlyArray<Post>).pipe(Effect.flatMap(policy.filter("posts:read")))).type.toBe<
      Effect.Effect<Array<Post>, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(
      Effect.succeed([post]).pipe(Effect.flatMap(policy.filter("posts:read", { concurrency: 2 })))
    ).type.toBe<
      Effect.Effect<Array<Post>, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(Effect.succeed(post).pipe(Effect.flatMap(policy.can("posts:read")))).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(Effect.succeed(post).pipe(Effect.flatMap(policy.decide("posts:read")))).type.toBe<
      Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(Effect.succeed(post).pipe(Effect.flatMap(policy.explain("posts:read")))).type.toBe<
      Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.plan("posts:read")).type.toBe<
      Effect.Effect<Condition.Condition, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.planDecision("posts:read")).type.toBe<
      Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.planDecision("ops:diagnostics")).type.toBe<
      Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()

    // Request-time verbs live only on the yielded policy shape, not statically on Policy
    expect(Policy).type.not.toHaveProperty("require")
    expect(Policy).type.not.toHaveProperty("filter")
    expect(Policy).type.not.toHaveProperty("can")
    expect(Policy).type.not.toHaveProperty("plan")
    expect(Policy).type.not.toHaveProperty("planDecision")

    const authed = Principal.make({ subject: ProfileId.make("p-1"), attributes: { editor: true } })
    expect(Policy.limit(authed, ["posts:manage", "ops:diagnostics"])).type.toBe<
      Principal.Authenticated<Member, ProfileId>
    >()
    // @ts-expect-error Type '"posts:typo"' is not assignable to type '"posts:update" | "posts:read" | "posts:approve" | "notes:edit" | "ops:diagnostics" | "ops:bust-cache" | "posts:manage"'
    Policy.limit(authed, ["posts:typo"])
  })

  it("supports resource-less capability rules without a schema", () => {
    expect(policy.can("ops:diagnostics")).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.decide("ops:diagnostics")).type.toBe<
      Effect.Effect<Authorizer.Decision, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.explain("ops:diagnostics")).type.toBe<
      Effect.Effect<Authorizer.Explanation, PermissionError.PermissionUnavailable, CurrentPrincipal>
    >()
    expect(policy.require("ops:bust-cache")).type.toBe<
      Effect.Effect<void, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(Effect.succeed("ok").pipe(policy.guard("ops:bust-cache"))).type.toBe<
      Effect.Effect<string, PermissionError.PermissionError, CurrentPrincipal>
    >()
    expect(policy.require("notes:edit", note)).type.toBe<
      Effect.Effect<Permission.Authorized<"notes:edit", Note>, PermissionError.PermissionError, CurrentPrincipal>
    >()
    // @ts-expect-error Argument of type 'string' is not assignable to parameter of type 'HasNoResource<"ops:diagnostics">'
    policy.plan("ops:diagnostics")
  })

  it("types Authorizer.logDenials, Authorizer.tap, and Policy.fromAuthorizer layer combinators", () => {
    class AuditSink extends Context.Service<
      AuditSink,
      { readonly record: (entry: Authorizer.Explanation) => Effect.Effect<void> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/AuditSink") {}

    const baseAuthorizer = Authorizer.layer(Policy)
    expect(baseAuthorizer.pipe(Authorizer.logDenials())).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(baseAuthorizer.pipe(Authorizer.logDenials({ level: "Warn" }))).type.toBe<
      Layer.Layer<Authorizer.Authorizer>
    >()
    expect(Authorizer.logDenials(baseAuthorizer)).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(Authorizer.logDenials(baseAuthorizer, { level: "Warn" })).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(
      baseAuthorizer.pipe(
        Authorizer.tap((explanation) => Effect.flatMap(AuditSink, (sink) => sink.record(explanation)))
      )
    ).type.toBe<Layer.Layer<Authorizer.Authorizer, never, AuditSink>>()
    expect(
      baseAuthorizer.pipe(
        Authorizer.tap((explanation) => Effect.flatMap(AuditSink, (sink) => sink.record(explanation))),
        Policy.fromAuthorizer
      )
    ).type.toBe<Layer.Layer<Policy, never, AuditSink>>()
    expect(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)).type.toBe<Layer.Layer<Policy>>()

    // Policy.fromAuthorizer preserves both E and R from the supplied authorizer layer
    interface CustomEngineError {
      readonly _tag: "CustomEngineError"
    }
    class EngineConfig extends Context.Service<EngineConfig, { readonly url: string }>()(
      "@jpowersdev/effect-permission/typetest/Permission.tst/EngineConfig"
    ) {}
    const fallibleAuthorizer = undefined as unknown as Layer.Layer<
      Authorizer.Authorizer,
      CustomEngineError,
      EngineConfig
    >
    expect(fallibleAuthorizer.pipe(Policy.fromAuthorizer)).type.toBe<
      Layer.Layer<Policy, CustomEngineError, EngineConfig>
    >()
  })
})

describe("references to unions", () => {
  type Slot =
    | { readonly _tag: "Open"; readonly unitId: TenantId }
    | {
      readonly _tag: "Taken"
      readonly unitId: TenantId
      readonly isLocked: boolean
      readonly by: { readonly id: ProfileId }
    }
  const { principal, resource } = Condition.refs<{ readonly id: ProfileId }, Slot>()

  it("exposes the fields of every member, as possibly missing when only some have them", () => {
    expect(resource._tag).type.toBe<Condition.Ref<"Open" | "Taken">>()
    expect(resource.unitId).type.toBe<Condition.Ref<TenantId>>()
    expect(resource.isLocked).type.toBe<Condition.Ref<boolean | undefined>>()
    expect(resource.by.id).type.toBe<Condition.Ref<ProfileId | undefined>>()
    Condition.eq(resource.by.id, principal.id)
  })

  it("still rejects a field no member has, and a mismatched id", () => {
    expect(resource).type.not.toHaveProperty("nope")
    expect(Condition.eq).type.not.toBeCallableWith(resource.by.id, resource.unitId)
  })
})

describe("Condition combinators", () => {
  it("infers services accurately for dual and/or, iterable all/any, and Ref<boolean> inputs", () => {
    class SvcA extends Context.Service<SvcA, { readonly ok: Effect.Effect<boolean> }>()(
      "@jpowersdev/effect-permission/typetest/Permission.tst/SvcA"
    ) {}
    class SvcB extends Context.Service<SvcB, { readonly ok: Effect.Effect<boolean> }>()(
      "@jpowersdev/effect-permission/typetest/Permission.tst/SvcB"
    ) {}

    const { principal, resource } = Condition.refs<
      { readonly isAdmin: boolean; readonly isActive: boolean | null },
      { readonly status: string }
    >()
    const condPure = Condition.eq(resource.status, "live")
    const condA = Condition.custom("a", () => Effect.flatMap(SvcA, (s) => s.ok))
    const condB = Condition.custom("b", () => Effect.flatMap(SvcB, (s) => s.ok))

    // Data-first binary and/or with Ref<boolean> never widens R to unknown
    expect(Condition.and(principal.isAdmin, principal.isActive)).type.toBe<Condition.Condition<never>>()
    expect(Condition.and(principal.isAdmin, condA)).type.toBe<Condition.Condition<SvcA>>()
    expect(Condition.and(condA, principal.isAdmin)).type.toBe<Condition.Condition<SvcA>>()
    expect(Condition.and(condA, condB)).type.toBe<Condition.Condition<SvcA | SvcB>>()
    expect(Condition.or(principal.isAdmin, condA)).type.toBe<Condition.Condition<SvcA>>()
    expect(Condition.or(condA, condB)).type.toBe<Condition.Condition<SvcA | SvcB>>()

    // Data-last .pipe and pipe() propagate R cleanly
    expect(condA.pipe(Condition.and(condB))).type.toBe<Condition.Condition<SvcA | SvcB>>()
    expect(condA.pipe(Condition.and(principal.isAdmin))).type.toBe<Condition.Condition<SvcA>>()
    expect(condA.pipe(Condition.or(condB))).type.toBe<Condition.Condition<SvcA | SvcB>>()
    expect(pipe(principal.isAdmin, Condition.and(condA))).type.toBe<Condition.Condition<SvcA>>()
    expect(pipe(principal.isAdmin, Condition.or(condB))).type.toBe<Condition.Condition<SvcB>>()
    expect(Condition.not(principal.isAdmin)).type.toBe<Condition.Condition<never>>()
    expect(condA.pipe(Condition.not)).type.toBe<Condition.Condition<SvcA>>()

    // Iterable all/any accept tuples, empty arrays, dynamic arrays, generators, Sets, and narrowed members
    expect(Condition.all([])).type.toBe<Condition.Condition<never>>()
    expect(Condition.any([])).type.toBe<Condition.Condition<never>>()
    expect(Condition.all([principal.isAdmin, condPure])).type.toBe<Condition.Condition<never>>()
    expect(Condition.all([condA, condB, principal.isAdmin])).type.toBe<Condition.Condition<SvcA | SvcB>>()
    expect(Condition.any([principal.isAdmin, condA, condB])).type.toBe<Condition.Condition<SvcA | SvcB>>()
    expect(Condition.all(new Set<Condition.Input<SvcA | SvcB>>([condA, condB]))).type.toBe<
      Condition.Condition<SvcA | SvcB>
    >()
    const dynamicConditions: ReadonlyArray<Condition.Condition<SvcA>> = [condA]
    expect(Condition.any(dynamicConditions)).type.toBe<Condition.Condition<SvcA>>()
    const dynamicInputs: Array<Condition.Input<SvcA>> = [condA, principal.isAdmin]
    expect(Condition.all(dynamicInputs)).type.toBe<Condition.Condition<SvcA>>()
    function* inputGenerator(): Generator<Condition.Input<SvcA>> {
      yield condA
      yield principal.isAdmin
    }
    expect(Condition.all(inputGenerator())).type.toBe<Condition.Condition<SvcA>>()
    const compareNode = condPure as Condition.Compare
    expect(Condition.and(compareNode, condA)).type.toBe<Condition.Condition<SvcA>>()

    // Condition.contains checks branded types identically to oneOf
    const brandedRefs = Condition.refs<
      { readonly allowedProfiles: ReadonlyArray<ProfileId>; readonly roles: ReadonlyArray<"admin" | "viewer"> },
      { readonly authorId: ProfileId; readonly tenantId: TenantId }
    >()
    expect(Condition.contains(brandedRefs.principal.allowedProfiles, brandedRefs.resource.authorId)).type.toBe<
      Condition.Condition<never>
    >()
    expect(Condition.contains(brandedRefs.principal.allowedProfiles, "plain-literal")).type.toBe<
      Condition.Condition<never>
    >()
    expect(Condition.contains(brandedRefs.principal.roles, "admin")).type.toBe<Condition.Condition<never>>()
    // @ts-expect-error Property 'ProfileId' is missing
    Condition.contains(brandedRefs.principal.allowedProfiles, brandedRefs.resource.tenantId)

    // Permission.scoped object rules do not leak `any` into services when mixing Ref<boolean>
    const Authored = Schema.Struct({ authorId: ProfileId })
    const PureScoped = Permission.scoped(CurrentPrincipal, Authored, ({ principal: p, resource: r }) => ({
      check: Condition.and(Condition.eq(r.authorId, p.subject.id), p.attributes.editor),
      forbid: Condition.not(p.attributes.editor)
    }))
    const PureScopedPosts = PureScoped.resource("posts", Post, () => ({ edit: Condition.always }))
    expect<Permission.ServicesOf<typeof PureScopedPosts>>().type.toBe<never>()

    const ServiceScoped = Permission.scoped(CurrentPrincipal, Authored, ({ principal: p }) => ({
      check: Condition.and(condA, p.attributes.editor),
      forbid: Condition.or(p.attributes.editor, Condition.not(p.attributes.editor))
    }))
    const ServiceScopedPosts = ServiceScoped.resource("posts", Post, () => ({ edit: Condition.always }))
    expect<Permission.ServicesOf<typeof ServiceScopedPosts>>().type.toBe<SvcA>()

    // Arity errors: and/or are strictly binary
    // @ts-expect-error Expected 1-2 arguments, but got 0
    Condition.and()
    // @ts-expect-error Expected 1-2 arguments, but got 3
    Condition.and(condPure, condA, condB)
    // @ts-expect-error Expected 1-2 arguments, but got 0
    Condition.or()
    // @ts-expect-error Expected 1-2 arguments, but got 3
    Condition.or(condPure, condA, condB)
  })
})

describe("Resource views", () => {
  it("types projected require/filter outputs, disallows guard, propagates view services, and rejects invalid views", () => {
    class ViewSvcA extends Context.Service<ViewSvcA, { readonly ok: Effect.Effect<boolean> }>()(
      "@jpowersdev/effect-permission/typetest/Permission.tst/ViewSvcA"
    ) {}
    class ViewSvcB extends Context.Service<ViewSvcB, { readonly ok: Effect.Effect<boolean> }>()(
      "@jpowersdev/effect-permission/typetest/Permission.tst/ViewSvcB"
    ) {}

    class Patient extends Schema.TaggedClass<Patient, { readonly brand: unique symbol }>()("Patient", {
      id: ProfileId,
      tenantId: TenantId,
      name: Schema.String,
      dob: Schema.optionalKey(Schema.String),
      ssn: Schema.String
    }) {
      get label() {
        return this.name
      }
      helper() {
        return this.id
      }
    }

    class PatientFull extends Schema.TaggedClass<PatientFull, { readonly brand: unique symbol }>()("PatientFull", {
      id: ProfileId,
      name: Schema.String,
      dob: Schema.optionalKey(Schema.String),
      ssn: Schema.String
    }) {}

    const PatientPublic = Schema.TaggedStruct("PatientPublic", {
      id: Schema.String, // widened from branded ProfileId is allowed
      name: Schema.String
    })
    type PatientPublic = typeof PatientPublic.Type

    class ViewRel extends Relation.Service<ViewRel, ProfileId, ProfileId>()("patient:view") {}
    const condA = Condition.custom("a", () => Effect.flatMap(ViewSvcA, (s) => s.ok))
    const condB = Condition.custom("b", () => Effect.flatMap(ViewSvcB, (s) => s.ok))

    const TenantScoped = Permission.scoped(
      CurrentPrincipal,
      Schema.Struct({ tenantId: TenantId }),
      ({ resource }) => Condition.eq(resource.tenantId, "t-1")
    )

    const PatientRules = TenantScoped.resource("patients", Patient, ({ principal, resource: p }) => ({
      read: {
        views: [
          { schema: PatientFull, when: Condition.and(condA, Condition.related(ViewRel, principal.subject.id, p.id)) },
          { schema: PatientPublic, when: condB }
        ]
      },
      archive: principal.attributes.editor
    }))

    expect<Permission.ServicesOf<typeof PatientRules>>().type.toBe<ViewSvcA | ViewSvcB | ViewRel>()
    expect<Permission.ViewActionsOf<typeof PatientRules>>().type.toBe<"patients:read">()
    expect<Permission.PlainResourceActionsOf<typeof PatientRules>>().type.toBe<"patients:archive">()

    class ViewPolicy extends Permission.Service<ViewPolicy>()("typetest/ViewPolicy", {
      principal: CurrentPrincipal,
      rules: [PatientRules]
    }) {}
    const viewPolicy = {} as ViewPolicy["Service"]
    const patient = Patient.make({
      id: ProfileId.make("p-1"),
      tenantId: TenantId.make("t-1"),
      name: "Alice",
      ssn: "999"
    })

    // require (data-first & curried) and filter return projected view union
    expect(viewPolicy.require("patients:read", patient)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:read", PatientFull | PatientPublic>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(Effect.succeed(patient).pipe(Effect.flatMap(viewPolicy.require("patients:read")))).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:read", PatientFull | PatientPublic>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(viewPolicy.requireAll("patients:read", [patient])).type.toBe<
      Effect.Effect<
        Array<Permission.Authorized<"patients:read", PatientFull | PatientPublic>>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(viewPolicy.filter("patients:read", [patient])).type.toBe<
      Effect.Effect<
        Array<PatientFull | PatientPublic>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()
    expect(Effect.succeed([patient]).pipe(Effect.flatMap(viewPolicy.filter("patients:read")))).type.toBe<
      Effect.Effect<
        Array<PatientFull | PatientPublic>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()

    // Ordinary action on the same resource preserves original Patient type
    expect(viewPolicy.require("patients:archive", patient)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:archive", Patient>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()

    // Union action arguments distribute output types per action
    const which = "patients:read" as "patients:read" | "patients:archive"
    expect(viewPolicy.require(which, patient)).type.toBe<
      Effect.Effect<
        | Permission.Authorized<"patients:read", PatientFull | PatientPublic>
        | Permission.Authorized<"patients:archive", Patient>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    expect(viewPolicy.filter(which, [patient])).type.toBe<
      Effect.Effect<
        Array<PatientFull | PatientPublic> | Array<Patient>,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal
      >
    >()

    // Conditional rule mixing plain and view branches infers both outputs and blocks guard
    const flag = true as boolean
    const conditionalViews = [{ schema: PatientPublic, when: Condition.always }] as const
    const ConditionalRules = Permission.resource(CurrentPrincipal, "patients", Patient, () => ({
      conditional: flag
        ? { check: Condition.always, views: conditionalViews }
        : { check: Condition.always },
      plain: Condition.always
    }))
    class ConditionalPolicy extends Permission.Service<ConditionalPolicy>()("typetest/ConditionalPolicy", {
      principal: CurrentPrincipal,
      rules: [ConditionalRules]
    }) {}
    const conditionalPolicy = {} as ConditionalPolicy["Service"]
    expect(conditionalPolicy.require("patients:conditional", patient)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:conditional", PatientPublic | Patient>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    // @ts-expect-error Argument of type '"patients:conditional"' is not assignable to parameter of type '"patients:plain"'
    conditionalPolicy.guard("patients:conditional", patient)

    // Conditional rule-set union does not erase views via covariance
    const ViewedOnlyRules = Permission.resource(CurrentPrincipal, "patients", Patient, () => ({
      read: { views: [{ schema: PatientPublic, when: Condition.always }] }
    }))
    const PlainOnlyRules = Permission.resource(CurrentPrincipal, "patients", Patient, () => ({
      read: Condition.always
    }))
    expect(ViewedOnlyRules).type.not.toBeAssignableTo<typeof PlainOnlyRules>()
    class MixedRuleSetPolicy extends Permission.Service<MixedRuleSetPolicy>()("typetest/MixedRuleSetPolicy", {
      principal: CurrentPrincipal,
      rules: [flag ? ViewedOnlyRules : PlainOnlyRules]
    }) {}
    const mixedRuleSetPolicy = {} as MixedRuleSetPolicy["Service"]
    expect(mixedRuleSetPolicy.require("patients:read", patient)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:read", PatientPublic | Patient>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()
    // @ts-expect-error Argument of type '"patients:read"' is not assignable to parameter of type 'never'
    mixedRuleSetPolicy.guard("patients:read", patient)

    // Schema.Struct with required literal _tag is accepted
    // oxlint-disable-next-line effecttsgo/schema-struct-with-tag -- intentionally testing Schema.Struct({ _tag: Schema.Literal(...) }) support
    const LiteralTagView = Schema.Struct({
      _tag: Schema.Literal("LiteralTagView"),
      id: ProfileId
    })
    type LiteralTagView = typeof LiteralTagView.Type
    const LiteralRules = Permission.resource(CurrentPrincipal, "patients", Patient, () => ({
      read: { views: [{ schema: LiteralTagView, when: Condition.always }] }
    }))
    class LiteralPolicy extends Permission.Service<LiteralPolicy>()("typetest/LiteralPolicy", {
      principal: CurrentPrincipal,
      rules: [LiteralRules]
    }) {}
    const literalPolicy = {} as LiteralPolicy["Service"]
    expect(literalPolicy.require("patients:read", patient)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"patients:read", LiteralTagView>,
        PermissionError.PermissionError,
        CurrentPrincipal
      >
    >()

    // policy.guard rejects view-bearing actions at compile time
    // @ts-expect-error Argument of type '"patients:read"' is not assignable to parameter of type '"patients:archive"'
    viewPolicy.guard("patients:read", patient)

    // Invalid view declarations fail at compile time
    const Untagged = Schema.Struct({ id: ProfileId })
    const OptionalTag = Schema.Struct({ _tag: Schema.optionalKey(Schema.Literal("Opt")), id: ProfileId })
    const UnionTag = Schema.Struct({ _tag: Schema.Literals(["A", "B"]), id: ProfileId })
    const SameTag = Schema.TaggedStruct("Patient", { id: ProfileId })
    const ExtraKey = Schema.TaggedStruct("ExtraKey", { id: ProfileId, nonexistent: Schema.String })
    const NarrowBrand = Schema.TaggedStruct("NarrowBrand", { name: ProfileId })
    const RequiredOptional = Schema.TaggedStruct("RequiredOptional", { dob: Schema.String })
    const GetterField = Schema.TaggedStruct("GetterField", { label: Schema.String })
    const DupView = Schema.TaggedStruct("PatientPublic", { name: Schema.String })

    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      // @ts-expect-error Source has 0 element(s) but target requires 1
      empty: { views: [] }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      untagged: {
        views: [{
          // @ts-expect-error Property '"view schema must declare a required single literal string _tag"' is missing
          schema: Untagged,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      optionalTag: {
        views: [{
          // @ts-expect-error Property '"view schema must declare a required single literal string _tag"' is missing
          schema: OptionalTag,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      unionTag: {
        views: [{
          // @ts-expect-error Property '"view schema must declare a required single literal string _tag"' is missing
          schema: UnionTag,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      sameTag: {
        views: [{
          // @ts-expect-error Property '"view _tag must differ from resource _tag"' is missing
          schema: SameTag,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      extraKey: {
        views: [{
          // @ts-expect-error Property '"view fields must be a compatible subset of the resource schema"' is missing
          schema: ExtraKey,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      narrowBrand: {
        views: [{
          // @ts-expect-error Property '"view fields must be a compatible subset of the resource schema"' is missing
          schema: NarrowBrand,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      requiredOptional: {
        views: [{
          // @ts-expect-error Property '"view fields must be a compatible subset of the resource schema"' is missing
          schema: RequiredOptional,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      getterField: {
        views: [{
          // @ts-expect-error Property '"view fields must be a compatible subset of the resource schema"' is missing
          schema: GetterField,
          when: Condition.always
        }]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      dup: {
        views: [
          { schema: PatientPublic, when: Condition.always },
          {
            // @ts-expect-error Property '"duplicate view _tag"' is missing
            schema: DupView,
            when: Condition.always
          }
        ]
      }
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      // @ts-expect-error Property '"cannot combine a Condition or Ref directly with check, forbid, or views"' is missing
      assigned: Object.assign(Condition.eq(1, 1), {
        views: [{ schema: PatientPublic, when: Condition.always }]
      })
    }))
    Permission.resource(CurrentPrincipal, "p", Patient, () => ({
      spread: {
        ...Condition.never,
        // @ts-expect-error Object literal may only specify known properties, and 'views' does not exist in type
        views: [{ schema: PatientPublic, when: Condition.always }]
      }
    }))
    Permission.capabilities(CurrentPrincipal, "ops", () => ({
      // @ts-expect-error is not assignable to type 'undefined'
      bad: { views: [{ schema: PatientPublic, when: Condition.always }] }
    }))
    Permission.capabilities(CurrentPrincipal, "ops", () => ({
      badWithCheck: {
        check: Condition.always,
        // @ts-expect-error is not assignable to type 'undefined'
        views: [{ schema: PatientPublic, when: Condition.always }]
      }
    }))
    const preboundWithViews = {
      check: Condition.always,
      views: [{ schema: PatientPublic, when: Condition.always }]
    } as const
    Permission.capabilities(CurrentPrincipal, "ops", () => ({
      // @ts-expect-error Types of property 'views' are incompatible
      prebound: preboundWithViews
    }))
    Permission.scoped(CurrentPrincipal, Schema.Struct({ tenantId: TenantId }), () => ({
      check: Condition.always,
      // @ts-expect-error is not assignable to type 'undefined'
      views: [{ schema: PatientPublic, when: Condition.always }]
    }))
    // @ts-expect-error Types of property 'views' are incompatible
    Permission.scoped(CurrentPrincipal, Schema.Struct({ tenantId: TenantId }), () => preboundWithViews)
  })
})

describe("ergonomics and surface contracts", () => {
  it("types Principal.refs with branded ids and unwrapped lazy fields", () => {
    const caller = Principal.refs(CurrentPrincipal)
    expect(caller.subject.id).type.toBe<Condition.Ref<ProfileId>>()
    expect(caller.attributes.editor).type.toBe<Condition.Ref<boolean>>()

    const lazyCaller = Principal.refs(LazyPrincipal)
    expect(lazyCaller.attributes.teamIds).type.toBe<Condition.Ref<ReadonlyArray<string>>>()

    Principal.make({
      subject: ProfileId.make("p-1"),
      attributes: { editor: true },
      // @ts-expect-error Type 'string[]' is not assignable to type 'never'
      limit: ["posts:read"]
    })
    const legacyOpts = {
      subject: ProfileId.make("p-1"),
      attributes: { editor: true },
      limit: [] as ReadonlyArray<string>
    }
    // @ts-expect-error Types of property 'limit' are incompatible
    Principal.make(legacyOpts)
  })

  it("types Authorizer.Reason and optional Unauthenticated.action", () => {
    expect<Authorizer.Reason>().type.toBe<"NoPermission" | "Forbidden" | "Limit" | "Unauthenticated">()
    expect<PermissionError.DenyReason>().type.toBe<"NoPermission" | "Forbidden" | "Limit">()
    expect<PermissionError.Unauthenticated["action"]>().type.toBe<string | undefined>()
  })

  it("types PermissionMiddleware.HttpApi, Rpc, layer, validate, and describe", () => {
    class Authorize extends PermissionMiddleware.HttpApi<Authorize>()("typetest/Authorize", Policy) {}
    class RpcAuthorize extends PermissionMiddleware.Rpc<RpcAuthorize>()("typetest/RpcAuthorize", Policy) {}

    expect(Authorize).type.toBeAssignableTo<PermissionMiddleware.HttpApiService<Authorize>>()
    expect(Authorize).type.toBeAssignableTo<PermissionMiddleware.HttpApiService<Authorize, CurrentPrincipal, Policy>>()
    expect(RpcAuthorize).type.toBeAssignableTo<PermissionMiddleware.RpcService<RpcAuthorize>>()
    expect(RpcAuthorize).type.toBeAssignableTo<
      PermissionMiddleware.RpcService<RpcAuthorize, CurrentPrincipal, Policy>
    >()

    expect<HttpApiMiddleware.Requires<Authorize>>().type.toBe<CurrentPrincipal>()
    expect<HttpApiMiddleware.Provides<Authorize>>().type.toBe<never>()
    expect<HttpApiMiddleware.Error<Authorize>>().type.toBe<PermissionError.PermissionError>()

    expect<RpcMiddleware.Requires<RpcAuthorize>>().type.toBe<CurrentPrincipal>()
    expect<RpcMiddleware.Provides<RpcAuthorize>>().type.toBe<never>()
    expect<RpcMiddleware.Error<RpcAuthorize>>().type.toBe<PermissionError.PermissionError>()

    const Api = HttpApi.make("api").add(
      HttpApiGroup.make("posts")
        .add(
          HttpApiEndpoint.get("list", "/posts", { success: Schema.Array(Post) }).annotate(Policy.Required, "posts:read")
        )
        .middleware(Authorize)
    )
    const Group = RpcGroup.make(
      Rpc.make("ListPosts", { success: Schema.Array(Post) }).annotate(Policy.Required, "posts:read")
    ).middleware(RpcAuthorize)

    expect(PermissionMiddleware.layer(Authorize, Api)).type.toBe<Layer.Layer<Authorize, never, Policy>>()
    expect(PermissionMiddleware.layer(RpcAuthorize, Group)).type.toBe<
      Layer.Layer<RpcAuthorize, never, Policy>
    >()
    expect(PermissionMiddleware.validate(Authorize, Api)).type.toBe<ReadonlyArray<string>>()
    expect(PermissionMiddleware.validate(RpcAuthorize, Group)).type.toBe<ReadonlyArray<string>>()
    expect(PermissionMiddleware.describe(Authorize, Api)).type.toBe<PermissionMap.PermissionMap>()
    expect(PermissionMiddleware.describe(RpcAuthorize, Group)).type.toBe<PermissionMap.PermissionMap>()

    expect(PermissionMiddleware.layer).type.not.toBeCallableWith(Authorize, Group)
    expect(PermissionMiddleware.layer).type.not.toBeCallableWith(RpcAuthorize, Api)
    // @ts-expect-error No overload matches this call
    PermissionMiddleware.validate(Authorize, Group)
    // @ts-expect-error No overload matches this call
    PermissionMiddleware.describe(RpcAuthorize, Api)
  })

  it("PermissionMiddleware custom errors need a matching mapError", () => {
    class NotAllowed extends Schema.TaggedError<NotAllowed, { readonly brand: unique symbol }>()("NotAllowed", {}) {}
    class CustomAuthorize extends PermissionMiddleware.HttpApi<CustomAuthorize>()("app/CustomAuthorize", Policy, {
      error: [NotAllowed]
    }) {}
    class CustomRpcAuthorize extends PermissionMiddleware.Rpc<CustomRpcAuthorize>()("app/CustomRpcAuthorize", Policy, {
      error: NotAllowed
    }) {}
    expect<HttpApiMiddleware.Error<CustomAuthorize>>().type.toBe<NotAllowed>()
    expect<RpcMiddleware.Error<CustomRpcAuthorize>>().type.toBe<NotAllowed>()

    const Api = HttpApi.make("api").add(HttpApiGroup.make("posts").add(HttpApiEndpoint.get("list", "/posts")))
    const Group = RpcGroup.make(Rpc.make("ListPosts"))

    expect(PermissionMiddleware.layer).type.not.toBeCallableWith(CustomAuthorize, Api)
    expect(PermissionMiddleware.layer).type.not.toBeCallableWith(CustomRpcAuthorize, Group)
    expect(PermissionMiddleware.layer).type.not.toBeCallableWith(CustomAuthorize, Api, { mapError: () => "other" })
    expect(
      PermissionMiddleware.layer(CustomAuthorize, Api, {
        mapError: (error, principal) => {
          expect(error).type.toBe<PermissionError.PermissionError>()
          expect(principal).type.toBe<Context.Service.Shape<typeof CurrentPrincipal>>()
          return NotAllowed.make({})
        }
      })
    ).type.toBe<Layer.Layer<CustomAuthorize, never, Policy>>()
  })

  it("PermissionMiddleware unannotated accepts only names that exist", () => {
    class Authorize extends PermissionMiddleware.HttpApi<Authorize>()("app/Authorize", Policy) {}
    class RpcAuthorize extends PermissionMiddleware.Rpc<RpcAuthorize>()("app/RpcAuthorize", Policy) {}
    const Posts = HttpApi.make("posts").add(HttpApiGroup.make("posts").add(HttpApiEndpoint.get("list", "/posts")))
    const Users = HttpApi.make("users").add(HttpApiGroup.make("users").add(HttpApiEndpoint.get("get", "/users")))
    const Group = RpcGroup.make(Rpc.make("ListPosts"))

    expect<PermissionMiddleware.EndpointName<readonly [typeof Posts, typeof Users]>>().type.toBe<
      "posts.list" | "users.get"
    >()
    expect<PermissionMiddleware.RpcName<typeof Group>>().type.toBe<"ListPosts">()
    PermissionMiddleware.layer(Authorize, [Posts, Users], { unannotated: ["posts.list", "users.get"] })
    // @ts-expect-error No overload matches this call
    PermissionMiddleware.layer(Authorize, Posts, { unannotated: ["posts.lst"] })
    // @ts-expect-error No overload matches this call
    PermissionMiddleware.validate(RpcAuthorize, Group, { unannotated: ["ListPost"] })
  })
})
