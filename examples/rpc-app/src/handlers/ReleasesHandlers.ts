import { Effect } from "effect"
import { ReleaseRequest } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { ReleasesRpcs } from "../contracts/ReleasesRpc.ts"
import { WorkspaceStore } from "../services/WorkspaceStore.ts"

export const ReleasesHandlersLive = ReleasesRpcs.toLayer(
  Effect.gen(function*() {
    const store = yield* WorkspaceStore

    return {
      ListReleases: () =>
        Effect.gen(function*() {
          const all = yield* store.listReleases
          return yield* Policy.filter("releases:read", all)
        }),

      CreateRelease: ({ projectId, version }) =>
        Effect.gen(function*() {
          const caller = yield* Policy.authenticated("releases:create")
          const project = yield* store.getProject(projectId).pipe(Effect.flatMap(Policy.require("projects:read")))
          const id = yield* store.nextReleaseId
          const draft = ReleaseRequest.make({
            id,
            orgId: project.orgId,
            workspaceId: project.workspaceId,
            projectId: project.id,
            version,
            authorId: caller.subject.id,
            status: "pending_review"
          })
          const authorized = yield* Policy.require("releases:create", draft)
          return yield* store.insertRelease(authorized)
        }),

      ApproveRelease: ({ releaseId }) =>
        Effect.gen(function*() {
          const release = yield* store.getRelease(releaseId)
          const authorized = yield* Policy.require("releases:approve", release)
          return yield* store.approveRelease(authorized)
        })
    }
  })
)
