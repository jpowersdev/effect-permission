import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { Context, Schema } from "effect"
import { OrgId, Project, ReleaseRequest, type UserId, type WorkspaceId } from "./Domain.ts"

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

/** @effect-leakable-service */
export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Member, UserId>
>()("@examples/rpc-app/contracts/Policy/CurrentPrincipal") {}

/**
 * Membership of a user in a workspace. Facts are answered by `Authorizer.Relations`.
 */
export const WorkspaceMembership = Condition.relation<UserId, WorkspaceId>("workspace:member")

const { attributes: caller, subject } = Principal.refs(CurrentPrincipal)

// Support staff impersonating a customer may inspect resources, never mutate or approve them
const isImpersonating = Condition.isNotNull(caller.impersonation)

const OrgOwned = Schema.Struct({ orgId: OrgId })

/**
 * Enforces organization isolation on every action declared through `OrgPermission.resource`.
 */
const OrgPermission = Permission.scoped(
  CurrentPrincipal,
  OrgOwned,
  ({ resource }) => Condition.eq(resource.orgId, caller.activeOrgId)
)

const isWorkspaceManager = (workspaceId: Condition.Ref<WorkspaceId>) =>
  Condition.or(
    caller.isOrgAdmin,
    Condition.oneOf(workspaceId, caller.managedWorkspaceIds)
  )

const inWorkspace = (workspaceId: Condition.Ref<WorkspaceId>) =>
  Condition.or(
    caller.isOrgAdmin,
    Condition.related(WorkspaceMembership, subject.id, workspaceId)
  )

export const ProjectRules = OrgPermission.resource(
  "projects",
  Project,
  ({ resource: project }) => {
    const read = inWorkspace(project.workspaceId)
    return {
      read,
      create: {
        check: isWorkspaceManager(project.workspaceId),
        forbid: isImpersonating
      },
      update: {
        check: read.pipe(
          Condition.and(Condition.eq(project.archived, false)),
          Condition.and(isWorkspaceManager(project.workspaceId))
        ),
        forbid: isImpersonating
      }
    }
  }
)

export const ReleaseRules = OrgPermission.resource(
  "releases",
  ReleaseRequest,
  ({ resource: release }) => {
    const memberOfWorkspace = inWorkspace(release.workspaceId)
    const read = Condition.or(
      memberOfWorkspace,
      Condition.eq(release.authorId, subject.id)
    )
    return {
      read,
      create: {
        check: memberOfWorkspace,
        forbid: isImpersonating
      },
      approve: {
        check: Condition.all([
          read,
          Condition.eq(release.status, "pending_review"),
          Condition.notEq(release.authorId, subject.id),
          caller.canApproveReleases,
          isWorkspaceManager(release.workspaceId)
        ]),
        forbid: isImpersonating
      }
    }
  }
)

export class Policy extends Permission.Service<Policy>()("@examples/rpc-app/contracts/Policy", {
  principal: CurrentPrincipal,
  rules: [ProjectRules, ReleaseRules],
  aliases: {
    "releases:readonly": ["projects:read", "releases:read"],
    "releases:ci": ["projects:read", "releases:read", "releases:create"]
  }
}) {}
