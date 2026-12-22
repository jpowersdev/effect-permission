import { Effect } from "effect"
import { ReleaseRequest } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { ReleasesRpcs } from "../contracts/ReleasesRpc.ts"
import { WorkspaceStore } from "../services/WorkspaceStore.ts"

export const ReleasesHandlersLive = ReleasesRpcs.toLayer(
  Effect.gen(function*() {
    const store = yield* WorkspaceStore
    const policy = yield* Policy

    return {
      ListReleases: () => store.listReleases.pipe(Effect.flatMap(policy.filter("releases:read"))),

      CreateRelease: ({ projectId, version }) =>
        Effect.gen(function*() {
          const caller = yield* policy.authenticated("releases:create")
          const project = yield* store.getProject(projectId).pipe(Effect.flatMap(policy.require("projects:read")))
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
          const authorized = yield* policy.require("releases:create", draft)
          return yield* store.insertRelease(authorized)
        }),

      ApproveRelease: ({ releaseId }) =>
        Effect.gen(function*() {
          const release = yield* store.getRelease(releaseId)
          const authorized = yield* policy.require("releases:approve", release)
          return yield* store.approveRelease(authorized)
        })
    }
  })
)
