import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"

export const HealthHandlersLive = HttpApiBuilder.group(
  IntegrationsApi,
  "Health",
  (handlers) => handlers.handle("check", () => Effect.succeed({ status: "ok" as const }))
)
