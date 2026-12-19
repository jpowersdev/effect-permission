import { Authorizer, Condition, Permission, type PermissionError, Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, type Layer, Schema } from "effect"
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

const OpsRules = Permission.actions(CurrentPrincipal, "ops", ({ principal }) => {
  const diagnostics = principal.attributes.editor
  return {
    diagnostics,
    "bust-cache": diagnostics
  }
})

const Permissions = Permission.make(CurrentPrincipal, {
  rules: [PostRules, NoteRules, OpsRules],
  aliases: {
    "posts:manage": ["posts:read", "posts:update"]
  }
})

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
      // @ts-expect-error Type 'string' is not assignable to type 'Rule<any>'
      broken: "not a condition"
    }))
    expect<Permission.ActionsOf<typeof broken>>().type.toBe<"posts:read" | "posts:broken">()
    expect(Permission.make(CurrentPrincipal, { rules: [broken] }).layer).type.toBe<
      Layer.Layer<Authorizer.Authorizer>
    >()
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
    expect(Permission.make(CurrentPrincipal, { rules: [rules] }).layer).type.toBe<
      Layer.Layer<Authorizer.Authorizer, never, FeatureFlags>
    >()
  })

  it("tracks Authorizer.Relations in R when rules use Condition.related", () => {
    const PostEditor = Condition.relation<ProfileId, number>("post:editor")
    const relRules = Permission.resource(CurrentPrincipal, "posts", Post, ({ principal, resource: post }) => ({
      edit: Condition.related(PostEditor, principal.subject.id, post.id)
    }))
    expect<Permission.ServicesOf<typeof relRules>>().type.toBe<Authorizer.Relations>()
    expect(Permission.make(CurrentPrincipal, { rules: [relRules] }).layer).type.toBe<
      Layer.Layer<Authorizer.Authorizer, never, Authorizer.Relations>
    >()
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
    Permission.make(CurrentPrincipal, {
      rules: [PostRules],
      aliases: {
        // @ts-expect-error Property '"alias name collides with action"' is missing
        "posts:read": ["posts:update"]
      }
    })
    Permission.make(CurrentPrincipal, {
      rules: [PostRules],
      aliases: {
        // @ts-expect-error Type '"posts:typo"' is not assignable to type '"posts:update" | "posts:read" | "posts:approve" | "posts:bad"'
        "posts:bad": ["posts:typo"]
      }
    })
  })

  it("rejects rule sets built for a different principal type in Permission.make", () => {
    const OtherRules = Permission.resource(UntypedPrincipal, "other", Note, () => ({
      read: Condition.always
    }))
    Permission.make(CurrentPrincipal, {
      // @ts-expect-error Type 'ResourceRules<Member, string, typeof Note, "other:read", never>' is not assignable to type 'RulesFor<Member, string & Brand<"ProfileId">>'
      rules: [OtherRules]
    })
  })

  it("enforces base schema fields and propagates services in Permission.scoped", () => {
    class ScopedFeatureFlags extends Context.Service<
      ScopedFeatureFlags,
      { readonly isEnabled: (flag: string) => Effect.Effect<boolean> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/ScopedFeatureFlags") {}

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

    // Note.authorId is plain `string`, not branded `ProfileId`
    Scoped.resource(
      "notes",
      // @ts-expect-error Argument of type 'typeof Note' is not assignable to parameter of type 'Top & { readonly Type: { readonly authorId: string & Brand<"ProfileId">; }; }'
      Note,
      () => ({ edit: Condition.always })
    )
  })
})

describe("Permissions", () => {
  it("types can, decide, canAny, require, guard, filter, plan, and limit", () => {
    expect(Permissions.can("posts:read", post)).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.decide("posts:read", post)).type.toBe<
      Effect.Effect<
        Authorizer.Decision,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Permissions.explain("posts:read", post)).type.toBe<
      Effect.Effect<
        Authorizer.Explanation,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Permissions.canAny("posts:read")).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.require("posts:read", post)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"posts:read", Post>,
        PermissionError.PermissionError,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Effect.succeed(post).pipe(Effect.flatMap(Permissions.require("posts:read")))).type.toBe<
      Effect.Effect<
        Permission.Authorized<"posts:read", Post>,
        PermissionError.PermissionError,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Permissions.authenticated("posts:read")).type.toBe<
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
      const authorized = yield* Permissions.require(dynamicAction, post)
      // @ts-expect-error Property '"posts:update"' is missing in type '{ readonly "posts:read": true; }'
      return yield* savePost(authorized)
    })
    expect(Effect.succeed(42).pipe(Permissions.guard("posts:read", post))).type.toBe<
      Effect.Effect<number, PermissionError.PermissionError, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.filter("posts:read", [post])).type.toBe<
      Effect.Effect<Array<Post>, PermissionError.PermissionUnavailable, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.plan("posts:read")).type.toBe<
      Effect.Effect<
        Condition.Condition,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()

    const authed = Principal.make({ subject: ProfileId.make("p-1"), attributes: { editor: true } })
    expect(Permissions.limit(authed, ["posts:manage", "ops:diagnostics"])).type.toBe<
      Principal.Authenticated<Member, ProfileId>
    >()
    // @ts-expect-error Type '"posts:typo"' is not assignable to type '"posts:update" | "posts:read" | "posts:approve" | "notes:edit" | "ops:diagnostics" | "ops:bust-cache" | "posts:manage"'
    Permissions.limit(authed, ["posts:typo"])
  })

  it("supports resource-less capability rules without a schema", () => {
    expect(Permissions.can("ops:diagnostics")).type.toBe<
      Effect.Effect<boolean, PermissionError.PermissionUnavailable, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.decide("ops:diagnostics")).type.toBe<
      Effect.Effect<
        Authorizer.Decision,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Permissions.explain("ops:diagnostics")).type.toBe<
      Effect.Effect<
        Authorizer.Explanation,
        PermissionError.PermissionUnavailable,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    expect(Permissions.require("ops:bust-cache")).type.toBe<
      Effect.Effect<void, PermissionError.PermissionError, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Effect.succeed("ok").pipe(Permissions.guard("ops:bust-cache"))).type.toBe<
      Effect.Effect<string, PermissionError.PermissionError, CurrentPrincipal | Authorizer.Authorizer>
    >()
    expect(Permissions.require("notes:edit", note)).type.toBe<
      Effect.Effect<
        Permission.Authorized<"notes:edit", Note>,
        PermissionError.PermissionError,
        CurrentPrincipal | Authorizer.Authorizer
      >
    >()
    // @ts-expect-error Argument of type 'string' is not assignable to parameter of type 'HasNoResource<"ops:diagnostics">'
    Permissions.plan("ops:diagnostics")
  })

  it("types Authorizer.logDenials and Authorizer.tap layer combinators", () => {
    class AuditSink extends Context.Service<
      AuditSink,
      { readonly record: (entry: Authorizer.Explanation) => Effect.Effect<void> }
    >()("@jpowersdev/effect-permission/typetest/Permission.tst/AuditSink") {}

    expect(Permissions.layer.pipe(Authorizer.logDenials())).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(Permissions.layer.pipe(Authorizer.logDenials({ level: "Warn" }))).type.toBe<
      Layer.Layer<Authorizer.Authorizer>
    >()
    expect(Authorizer.logDenials(Permissions.layer)).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(Authorizer.logDenials(Permissions.layer, { level: "Warn" })).type.toBe<Layer.Layer<Authorizer.Authorizer>>()
    expect(
      Permissions.layer.pipe(
        Authorizer.tap((explanation) => Effect.flatMap(AuditSink, (sink) => sink.record(explanation)))
      )
    ).type.toBe<Layer.Layer<Authorizer.Authorizer, never, AuditSink>>()
  })
})
