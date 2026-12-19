import { Effect } from "effect"
import { Project } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { ProjectsRpcs } from "../contracts/ProjectsRpc.ts"
import { WorkspaceStore } from "../services/WorkspaceStore.ts"

export const ProjectsHandlersLive = ProjectsRpcs.toLayer(
  Effect.gen(function*() {
    const store = yield* WorkspaceStore

    return {
      Ping: () => Effect.succeed("pong" as const),

      ListProjects: () =>
        Effect.gen(function*() {
          const all = yield* store.listProjects
          return yield* Policy.filter("projects:read", all)
        }),

      GetProject: ({ projectId }) => store.getProject(projectId).pipe(Effect.flatMap(Policy.require("projects:read"))),

      CreateProject: ({ name, workspaceId }) =>
        Effect.gen(function*() {
          const caller = yield* Policy.authenticated("projects:create")
          const id = yield* store.nextProjectId
          const draft = Project.make({
            id,
            orgId: caller.attributes.activeOrgId,
            workspaceId,
            name,
            archived: false
          })
          const authorized = yield* Policy.require("projects:create", draft)
          return yield* store.insertProject(authorized)
        }),

      RenameProject: ({ name, projectId }) =>
        Effect.gen(function*() {
          const project = yield* store.getProject(projectId)
          yield* Policy.require("projects:update", project)
          const updated = Project.make({
            id: project.id,
            orgId: project.orgId,
            workspaceId: project.workspaceId,
            name,
            archived: project.archived
          })
          const authorized = yield* Policy.require("projects:update", updated)
          return yield* store.saveProject(authorized)
        })
    }
  })
)
