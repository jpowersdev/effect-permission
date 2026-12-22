import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { WebhookEvent } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const WebhooksHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "Webhooks",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore
      const policy = yield* Policy

      return handlers
        .handle("ingest", ({ params, payload }) =>
          Effect.gen(function*() {
            const caller = yield* policy.authenticated("webhooks:ingest")
            const id = yield* store.nextWebhookEventId
            const draft = WebhookEvent.make({
              id,
              tenantId: payload.tenantId,
              provider: params.provider,
              eventType: payload.eventType,
              receivedBy: caller.subject.id
            })
            const authorized = yield* policy.require("webhooks:ingest", draft)
            return yield* store.insertWebhook(authorized)
          }))
        .handle("listDeliveries", () => store.listWebhooks.pipe(Effect.flatMap(policy.filter("webhooks:read"))))
    })
)
