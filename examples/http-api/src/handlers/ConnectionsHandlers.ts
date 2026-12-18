import { PermissionError, Principal } from "@jpowersdev/effect-permission"
import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { Connection } from "../contracts/Domain.ts"
import { CurrentPrincipal, Permissions } from "../contracts/Permissions.ts"
import { IntegrationStore } from "../services/IntegrationStore.ts"

export const ConnectionsHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "Connections",
  (handlers) =>
    Effect.gen(function*() {
      const store = yield* IntegrationStore

      return handlers
        .handle("list", () =>
          Effect.gen(function*() {
            const all = yield* store.listConnections
            return yield* Permissions.filter("connections:read", all)
          }))
        .handle("get", ({ params }) =>
          Effect.gen(function*() {
            const connection = yield* store.getConnection(params.connectionId)
            return yield* Permissions.require("connections:read", connection)
          }))
        .handle("create", ({ payload }) =>
          Effect.gen(function*() {
            const caller = yield* CurrentPrincipal
            if (!Principal.isAuthenticated(caller)) {
              return yield* PermissionError.Unauthenticated.make({ action: "connections:create" })
            }
            const id = yield* store.nextConnectionId
            const draft = Connection.make({
              id,
              tenantId: caller.attributes.tenantId,
              provider: payload.provider,
              label: payload.label,
              endpointUrl: payload.endpointUrl,
              status: "active"
            })
            const authorized = yield* Permissions.require("connections:create", draft)
            return yield* store.insertConnection(authorized)
          }))
        .handle("update", ({ params, payload }) =>
          Effect.gen(function*() {
            const existing = yield* store.getConnection(params.connectionId)
            yield* Permissions.require("connections:update", existing)
            const updated = Connection.make({
              id: existing.id,
              tenantId: existing.tenantId,
              provider: existing.provider,
              label: payload.label ?? existing.label,
              endpointUrl: payload.endpointUrl ?? existing.endpointUrl,
              status: payload.status ?? existing.status
            })
            const authorized = yield* Permissions.require("connections:update", updated)
            return yield* store.saveConnection(authorized)
          }))
    })
)
