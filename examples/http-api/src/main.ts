/**
 * Runnable HttpApi integrations service demo exercising multi-group HttpApi
 * routing, HTTP status codes (200/401/403), tenant isolation, super-admin
 * `x-tenant-id` scoping, read-only API key limits, and webhook service tokens.
 *
 * Run with `pnpm --filter @examples/http-api start`.
 */
import * as NodeRuntime from "@effect/platform-node/NodeRuntime"
import { Array as Arr, Effect, Record } from "effect"
import { OpenApi } from "effect/http-api"
import { makeWebHandler } from "./App.ts"
import { IntegrationsApi } from "./contracts/Api.ts"

const program = Effect.gen(function*() {
  const { dispose, handler } = makeWebHandler()

  try {
    const call = (path: string, init?: RequestInit) =>
      Effect.promise(() => handler(new Request(`http://localhost${path}`, init)))

    const health = yield* call("/health")
    yield* Effect.log(`GET /health (guest) -> ${health.status}`)

    const unauth = yield* call("/api/v1/connections")
    yield* Effect.log(`GET /api/v1/connections (guest) -> ${unauth.status}`)

    const northList = yield* call("/api/v1/connections", {
      headers: { authorization: "Bearer north-operator" }
    })
    const northBody = yield* Effect.promise(() => northList.text())
    yield* Effect.log(`GET /api/v1/connections (north-operator) -> ${northList.status} ${northBody}`)

    const backfillBlocked = yield* call("/api/v1/sync-jobs", {
      method: "POST",
      headers: {
        authorization: "Bearer north-operator",
        "content-type": "application/json"
      },
      body: `{"connectionId":"conn-north-crm","mode":"full_backfill"}`
    })
    yield* Effect.log(`POST /api/v1/sync-jobs full_backfill (north-operator) -> ${backfillBlocked.status}`)

    const webhookOk = yield* call("/api/v1/webhooks/crm", {
      method: "POST",
      headers: {
        authorization: "Bearer north-crm-webhook",
        "content-type": "application/json"
      },
      body: `{"tenantId":"tenant-north","eventType":"deal.closed"}`
    })
    yield* Effect.log(`POST /api/v1/webhooks/crm (north-crm-webhook) -> ${webhookOk.status}`)

    const spec = OpenApi.fromApi(IntegrationsApi)
    yield* Effect.log(`OpenAPI paths: ${Arr.join(Record.keys(spec.paths), ", ")}`)
  } finally {
    yield* Effect.promise(dispose)
  }
})

NodeRuntime.runMain(program)
