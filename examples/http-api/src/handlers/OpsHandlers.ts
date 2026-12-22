import { Effect } from "effect"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "../contracts/Api.ts"
import { Policy } from "../contracts/Policy.ts"

export const OpsHandlersLive = HttpApiBuilder.group(IntegrationsApi, "Ops", (handlers) =>
  Effect.gen(function*() {
    const policy = yield* Policy

    return handlers
      .handle("bustCache", () => Effect.succeed({ cleared: true }).pipe(policy.guard("ops:admin")))
      .handle("diagnostics", () => Effect.succeed({ status: "healthy" as const }))
  }))
