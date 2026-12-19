import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
import { Context } from "effect"
import { type OrgId, Project, ReleaseRequest, type UserId, type WorkspaceId } from "./Domain.ts"

/**
 * Caller attributes resolved by session middleware.
 *
 * `managedWorkspaceIds` is lazy: org admins short-circuit before it is ever
 * loaded, while regular leads load it once per request when a rule needs it.
 */
export interface Member {
  readonly activeOrgId: OrgId
  readonly isOrgAdmin: boolean
  readonly canApproveReleases: boolean
  readonly managedWorkspaceIds: Principal.Lazy<ReadonlyArray<WorkspaceId>>
  /** Set when support staff impersonates a user; easy to extend with ticket/reason metadata. */
  readonly impersonation?: { readonly by: UserId } | undefined
}

export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member, UserId>
>()("@examples/rpc-app/contracts/Policy/CurrentPrincipal") {}

/**
 * Membership of a user in a workspace. Facts are answered by `Authorizer.Relations`.
 */
export const WorkspaceMembership = Condition.relation<UserId, WorkspaceId>("workspace:member")

export const ProjectRules = Permission.resource(
  CurrentPrincipal,
  "projects",
  Project,
  ({ principal, resource: project }) => {
    const sameOrg = Condition.eq(project.orgId, principal.attributes.activeOrgId)
    const isWorkspaceManager = Condition.or(
      principal.attributes.isOrgAdmin,
      Condition.oneOf(project.workspaceId, principal.attributes.managedWorkspaceIds)
    )
    const read = Condition.and(
      sameOrg,
      Condition.or(
        principal.attributes.isOrgAdmin,
        Condition.related(WorkspaceMembership, principal.subject.id, project.workspaceId)
      )
    )
    return {
      read,
      create: {
        check: Condition.and(sameOrg, isWorkspaceManager),
        // Support staff impersonating a customer may inspect projects, never mutate them
        forbid: Condition.isNotNull(principal.attributes.impersonation)
      },
      update: {
        check: read.pipe(
          Condition.and(Condition.eq(project.archived, false)),
          Condition.and(isWorkspaceManager)
        ),
        // Support staff impersonating a customer may inspect projects, never mutate them
        forbid: Condition.isNotNull(principal.attributes.impersonation)
      }
    }
  }
)

export const ReleaseRules = Permission.resource(
  CurrentPrincipal,
  "releases",
  ReleaseRequest,
  ({ principal, resource: release }) => {
    const sameOrg = Condition.eq(release.orgId, principal.attributes.activeOrgId)
    const inWorkspace = Condition.or(
      principal.attributes.isOrgAdmin,
      Condition.related(WorkspaceMembership, principal.subject.id, release.workspaceId)
    )
    const read = Condition.and(
      sameOrg,
      Condition.or(
        inWorkspace,
        Condition.eq(release.authorId, principal.subject.id)
      )
    )
    return {
      read,
      create: {
        check: Condition.and(sameOrg, inWorkspace),
        // Support staff impersonating a customer may inspect releases, never create them
        forbid: Condition.isNotNull(principal.attributes.impersonation)
      },
      approve: {
        check: Condition.all([
          read,
          Condition.eq(release.status, "pending_review"),
          Condition.notEq(release.authorId, principal.subject.id),
          principal.attributes.canApproveReleases,
          Condition.or(
            principal.attributes.isOrgAdmin,
            Condition.oneOf(release.workspaceId, principal.attributes.managedWorkspaceIds)
          )
        ]),
        // Approval requires a direct user action, never an impersonated session
        forbid: Condition.isNotNull(principal.attributes.impersonation)
      }
    }
  }
)

export const Policy = Permission.policy(CurrentPrincipal, {
  rules: [ProjectRules, ReleaseRules],
  aliases: {
    "releases:readonly": ["projects:read", "releases:read"],
    "releases:ci": ["projects:read", "releases:read", "releases:create"]
  }
})
