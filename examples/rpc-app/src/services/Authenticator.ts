import { Principal } from "@jpowersdev/effect-permission"
import { Context, Effect, Layer, pipe, String as Str } from "effect"
import type { Headers } from "effect/http/Headers"
import { OrgId, UserId, WorkspaceId } from "../contracts/Domain.ts"
import { SessionRpcMiddleware } from "../contracts/Middleware.ts"
import { CurrentPrincipal, type Member, Policy } from "../contracts/Policy.ts"

export interface TokenRecord {
  readonly userId: UserId
  readonly orgId: OrgId
  readonly isOrgAdmin: boolean
  readonly canApproveReleases: boolean
  readonly managedWorkspaces: ReadonlyArray<WorkspaceId>
  readonly limit?: ReadonlyArray<"releases:readonly" | "releases:ci"> | undefined
  readonly impersonatedBy?: UserId | undefined
}

export const DemoTokens: Readonly<Record<string, TokenRecord>> = {
  // Regular engineer in org-acme, member of ws-core (cannot manage workspaces or approve)
  "dev-token": {
    userId: UserId.make("user-dev"),
    orgId: OrgId.make("org-acme"),
    isOrgAdmin: false,
    canApproveReleases: false,
    managedWorkspaces: []
  },
  // Tech lead in org-acme: manages ws-core and can approve releases there
  "lead-token": {
    userId: UserId.make("user-lead"),
    orgId: OrgId.make("org-acme"),
    isOrgAdmin: false,
    canApproveReleases: true,
    managedWorkspaces: [WorkspaceId.make("ws-core")]
  },
  // Org admin in org-acme: full access in org-acme; lazy managedWorkspaceIds short-circuits
  "admin-token": {
    userId: UserId.make("user-admin"),
    orgId: OrgId.make("org-acme"),
    isOrgAdmin: true,
    canApproveReleases: true,
    managedWorkspaces: []
  },
  // Member in a different organization (org-beta) for tenant isolation checks
  "beta-admin-token": {
    userId: UserId.make("user-beta"),
    orgId: OrgId.make("org-beta"),
    isOrgAdmin: true,
    canApproveReleases: true,
    managedWorkspaces: []
  },
  // Support engineer impersonating the org-acme lead (can read, forbidden from mutating/approving)
  "support-impersonating-lead": {
    userId: UserId.make("user-lead"),
    orgId: OrgId.make("org-acme"),
    isOrgAdmin: false,
    canApproveReleases: true,
    managedWorkspaces: [WorkspaceId.make("ws-core")],
    impersonatedBy: UserId.make("support-agent-42")
  },
  // Scoped CI token issued by the lead, narrowed to the "releases:ci" alias
  "ci-scoped-token": {
    userId: UserId.make("user-lead"),
    orgId: OrgId.make("org-acme"),
    isOrgAdmin: false,
    canApproveReleases: true,
    managedWorkspaces: [WorkspaceId.make("ws-core")],
    limit: ["releases:ci"]
  }
}

export class Authenticator extends Context.Service<
  Authenticator,
  {
    readonly authenticate: (headers: Headers) => Effect.Effect<Principal.Principal<Member, UserId>>
    readonly managedWorkspaceLoads: Effect.Effect<number>
  }
>()("@examples/rpc-app/services/Authenticator") {}

export const AuthenticatorLive: Layer.Layer<Authenticator> = Layer.sync(Authenticator, () => {
  let loads = 0

  const authenticate = (headers: Headers): Effect.Effect<Principal.Principal<Member, UserId>> =>
    Effect.sync(() => {
      const auth = headers["authorization"]
      if (auth === undefined || !Str.startsWith("Bearer ")(auth)) {
        return Principal.guest
      }
      const token = pipe(auth, Str.slice("Bearer ".length), Str.trim)
      if (token === "system-worker") {
        return Principal.system("release-scheduler")
      }
      const record = DemoTokens[token]
      if (record === undefined) {
        return Principal.guest
      }

      const managedWorkspaceIds = Principal.lazy(
        Effect.sync(() => {
          loads++
          return record.managedWorkspaces
        })
      )

      const principal = Principal.make({
        subject: record.userId,
        attributes: {
          activeOrgId: record.orgId,
          isOrgAdmin: record.isOrgAdmin,
          canApproveReleases: record.canApproveReleases,
          managedWorkspaceIds,
          impersonation: record.impersonatedBy === undefined ? undefined : { by: record.impersonatedBy }
        }
      })

      return record.limit !== undefined
        ? Policy.limit(principal, record.limit)
        : principal
    })

  return {
    authenticate,
    managedWorkspaceLoads: Effect.sync(() => loads)
  }
})

export const SessionRpcMiddlewareLive: Layer.Layer<SessionRpcMiddleware, never, Authenticator> = Layer.effect(
  SessionRpcMiddleware,
  Effect.gen(function*() {
    const authenticator = yield* Authenticator
    return (effect, { headers }) =>
      Effect.provideServiceEffect(effect, CurrentPrincipal, authenticator.authenticate(headers))
  })
)
