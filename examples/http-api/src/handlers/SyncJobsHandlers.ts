import { PermissionError, Principal } from "@jpowersdev/effect-permission"
import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { SyncJob } from "../contracts/Domain.ts"
import { CurrentPrincipal, Permissions } from "../contracts/Permissions.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const SyncJobsHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "SyncJobs",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore

      return handlers
        .handle("list", () =>
          Effect.gen(function*() {
            const all = yield* store.listSyncJobs
            return yield* Permissions.filter("sync-jobs:read", all)
          }))
        .handle("get", ({ params }) =>
          Effect.gen(function*() {
            const job = yield* store.getSyncJob(params.syncJobId)
            return yield* Permissions.require("sync-jobs:read", job)
          }))
        .handle("trigger", ({ payload }) =>
          Effect.gen(function*() {
            const caller = yield* CurrentPrincipal
            if (!Principal.isAuthenticated(caller)) {
              return yield* PermissionError.Unauthenticated.make({ action: "sync-jobs:trigger" })
            }
            const connection = yield* store.getConnection(payload.connectionId)
            yield* Permissions.require("connections:read", connection)
            const id = yield* store.nextSyncJobId
            const draft = SyncJob.make({
              id,
              tenantId: caller.attributes.tenantId,
              connectionId: payload.connectionId,
              mode: payload.mode,
              triggeredBy: caller.subject.id,
              status: "queued"
            })
            const authorized = yield* Permissions.require("sync-jobs:trigger", draft)
            return yield* store.insertSyncJob(authorized)
          }))
    })
)
