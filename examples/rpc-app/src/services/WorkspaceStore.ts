import { type Condition, type Permission } from "@jpowersdev/effect-permission"
import { Array as Arr, Context, Effect, Layer } from "effect"
import {
  OrgId,
  Project,
  ProjectId,
  ProjectNotFound,
  ReleaseId,
  ReleaseNotFound,
  ReleaseRequest,
  UserId,
  WorkspaceId
} from "../contracts/Domain.ts"
import { WorkspaceMembership } from "../contracts/Permissions.ts"

export const initialMemberships: ReadonlyArray<Condition.RelationTuple> = [
  WorkspaceMembership.of(UserId.make("user-dev"), WorkspaceId.make("ws-core")),
  WorkspaceMembership.of(UserId.make("user-lead"), WorkspaceId.make("ws-core")),
  WorkspaceMembership.of(UserId.make("user-lead"), WorkspaceId.make("ws-payments"))
]

const seedProjects = (): ReadonlyArray<Project> => [
  Project.make({
    id: ProjectId.make("proj-api"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-core"),
    name: "Core API",
    archived: false
  }),
  Project.make({
    id: ProjectId.make("proj-billing"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-payments"),
    name: "Billing Engine",
    archived: false
  }),
  Project.make({
    id: ProjectId.make("proj-legacy"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-core"),
    name: "Legacy Portal",
    archived: true
  }),
  Project.make({
    id: ProjectId.make("proj-beta"),
    orgId: OrgId.make("org-beta"),
    workspaceId: WorkspaceId.make("ws-beta"),
    name: "Beta Console",
    archived: false
  })
]

const seedReleases = (): ReadonlyArray<ReleaseRequest> => [
  ReleaseRequest.make({
    id: ReleaseId.make("rel-100"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-core"),
    projectId: ProjectId.make("proj-api"),
    version: "1.4.0",
    authorId: UserId.make("user-dev"),
    status: "pending_review"
  }),
  ReleaseRequest.make({
    id: ReleaseId.make("rel-101"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-core"),
    projectId: ProjectId.make("proj-api"),
    version: "1.4.1",
    authorId: UserId.make("user-lead"),
    status: "pending_review"
  }),
  ReleaseRequest.make({
    id: ReleaseId.make("rel-200"),
    orgId: OrgId.make("org-acme"),
    workspaceId: WorkspaceId.make("ws-payments"),
    projectId: ProjectId.make("proj-billing"),
    version: "2.0.0",
    authorId: UserId.make("user-dev"),
    status: "pending_review"
  })
]

export class WorkspaceStore extends Context.Service<
  WorkspaceStore,
  {
    readonly nextProjectId: Effect.Effect<ProjectId>
    readonly nextReleaseId: Effect.Effect<ReleaseId>
    readonly listProjects: Effect.Effect<ReadonlyArray<Project>>
    readonly getProject: (projectId: ProjectId) => Effect.Effect<Project, ProjectNotFound>
    readonly insertProject: (project: Permission.Authorized<"projects:create", Project>) => Effect.Effect<Project>
    readonly saveProject: (project: Permission.Authorized<"projects:update", Project>) => Effect.Effect<Project>
    readonly listReleases: Effect.Effect<ReadonlyArray<ReleaseRequest>>
    readonly getRelease: (releaseId: ReleaseId) => Effect.Effect<ReleaseRequest, ReleaseNotFound>
    readonly insertRelease: (
      release: Permission.Authorized<"releases:create", ReleaseRequest>
    ) => Effect.Effect<ReleaseRequest>
    readonly approveRelease: (
      release: Permission.Authorized<"releases:approve", ReleaseRequest>
    ) => Effect.Effect<ReleaseRequest>
  }
>()("@examples/rpc-app/services/WorkspaceStore") {}

export const WorkspaceStoreLive: Layer.Layer<WorkspaceStore> = Layer.sync(WorkspaceStore, () => {
  let seq = 0
  const projects = new Map<ProjectId, Project>(Arr.map(seedProjects(), (p) => [p.id, p]))
  const releases = new Map<ReleaseId, ReleaseRequest>(Arr.map(seedReleases(), (r) => [r.id, r]))

  return {
    nextProjectId: Effect.sync(() => ProjectId.make(`proj-${++seq}`)),
    nextReleaseId: Effect.sync(() => ReleaseId.make(`rel-${++seq}`)),
    listProjects: Effect.sync(() => Array.from(projects.values())),
    getProject: (projectId) =>
      Effect.suspend(() => {
        const found = projects.get(projectId)
        return found === undefined ? Effect.fail(ProjectNotFound.make({ projectId })) : Effect.succeed(found)
      }),
    insertProject: (project) =>
      Effect.sync(() => {
        projects.set(project.id, project)
        return project
      }),
    saveProject: (project) =>
      Effect.sync(() => {
        projects.set(project.id, project)
        return project
      }),
    listReleases: Effect.sync(() => Array.from(releases.values())),
    getRelease: (releaseId) =>
      Effect.suspend(() => {
        const found = releases.get(releaseId)
        return found === undefined ? Effect.fail(ReleaseNotFound.make({ releaseId })) : Effect.succeed(found)
      }),
    insertRelease: (release) =>
      Effect.sync(() => {
        releases.set(release.id, release)
        return release
      }),
    approveRelease: (release) =>
      Effect.sync(() => {
        const approved = ReleaseRequest.make({
          id: release.id,
          orgId: release.orgId,
          workspaceId: release.workspaceId,
          projectId: release.projectId,
          version: release.version,
          authorId: release.authorId,
          status: "approved"
        })
        releases.set(approved.id, approved)
        return approved
      })
  }
})
