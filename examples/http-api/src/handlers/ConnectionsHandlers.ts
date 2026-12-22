import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { Connection } from "../contracts/Domain.ts"
import { Policy } from "../contracts/Policy.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const ConnectionsHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "Connections",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore
      const policy = yield* Policy

      return handlers
        .handle("list", () => store.listConnections.pipe(Effect.flatMap(policy.filter("connections:read"))))
        .handle(
          "get",
          ({ params }) =>
            store.getConnection(params.connectionId).pipe(Effect.flatMap(policy.require("connections:read")))
        )
        .handle("create", ({ payload }) =>
          Effect.gen(function*() {
            const caller = yield* policy.authenticated("connections:create")
            const id = yield* store.nextConnectionId
            const draft = Connection.make({
              id,
              tenantId: caller.attributes.tenantId,
              provider: payload.provider,
              label: payload.label,
              endpointUrl: payload.endpointUrl,
              status: "active"
            })
            const authorized = yield* policy.require("connections:create", draft)
            return yield* store.insertConnection(authorized)
          }))
        .handle("update", ({ params, payload }) =>
          Effect.gen(function*() {
            const existing = yield* store.getConnection(params.connectionId)
            yield* policy.require("connections:update", existing)
            const updated = Connection.make({
              id: existing.id,
              tenantId: existing.tenantId,
              provider: existing.provider,
              label: payload.label ?? existing.label,
              endpointUrl: payload.endpointUrl ?? existing.endpointUrl,
              status: payload.status ?? existing.status
            })
            const authorized = yield* policy.require("connections:update", updated)
            return yield* store.saveConnection(authorized)
          }))
    })
)
