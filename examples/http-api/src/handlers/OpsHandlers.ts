import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { Permissions } from "../contracts/Permissions.ts"

export const OpsHandlersLive = HttpApiBuilder.group(IntegrationsApi, "Ops", (handlers) =>
  handlers
    .handle("bustCache", () => Effect.succeed({ cleared: true }).pipe(Permissions.guard("ops:admin")))
    .handle("diagnostics", () => Effect.succeed({ status: "healthy" as const })))
