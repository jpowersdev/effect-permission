import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { SyncJob } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const SyncJobsHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "SyncJobs",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore

      return handlers
        .handle("list", () => store.listSyncJobs.pipe(Effect.flatMap(Policy.filter("sync-jobs:read"))))
        .handle(
          "get",
          ({ params }) => store.getSyncJob(params.syncJobId).pipe(Effect.flatMap(Policy.require("sync-jobs:read")))
        )
        .handle("trigger", ({ payload }) =>
          Effect.gen(function*() {
            const caller = yield* Policy.authenticated("sync-jobs:trigger")
            const connection = yield* store.getConnection(payload.connectionId)
            yield* Policy.require("connections:read", connection)
            const id = yield* store.nextSyncJobId
            const draft = SyncJob.make({
              id,
              tenantId: caller.attributes.tenantId,
              connectionId: payload.connectionId,
              mode: payload.mode,
              triggeredBy: caller.subject.id,
              status: "queued"
            })
            const authorized = yield* Policy.require("sync-jobs:trigger", draft)
            return yield* store.insertSyncJob(authorized)
          }))
    })
)
