import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { Policy } from "../contracts/Policy.ts"

export const OpsHandlersLive = HttpApiBuilder.group(IntegrationsApi, "Ops", (handlers) =>
  handlers
    .handle("bustCache", () => Effect.succeed({ cleared: true }).pipe(Policy.guard("ops:admin")))
    .handle("diagnostics", () => Effect.succeed({ status: "healthy" as const })))
