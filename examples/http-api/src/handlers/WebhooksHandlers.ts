import { PermissionError, Principal } from "@jpowersdev/effect-permission"
import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { WebhookEvent } from "../contracts/Domain.ts"
import { CurrentPrincipal, Permissions } from "../contracts/Permissions.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const WebhooksHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "Webhooks",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore

      return handlers
        .handle("ingest", ({ params, payload }) =>
          Effect.gen(function*() {
            const caller = yield* CurrentPrincipal
            if (!Principal.isAuthenticated(caller)) {
              return yield* PermissionError.Unauthenticated.make({ action: "webhooks:ingest" })
            }
            const id = yield* store.nextWebhookEventId
            const draft = WebhookEvent.make({
              id,
              tenantId: payload.tenantId,
              provider: params.provider,
              eventType: payload.eventType,
              receivedBy: caller.subject.id
            })
            const authorized = yield* Permissions.require("webhooks:ingest", draft)
            return yield* store.insertWebhook(authorized)
          }))
        .handle("listDeliveries", () =>
          Effect.gen(function*() {
            const all = yield* store.listWebhooks
            return yield* Permissions.filter("webhooks:read", all)
          }))
    })
)
