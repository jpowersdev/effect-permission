import { assert, describe, expect, it } from "@effect/vitest"
import { PermissionMap, PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Effect } from "effect"
import { OpenApi } from "effect/http-api"
import { makeWebHandler } from "../src/App.ts"
import { IntegrationsApi } from "../src/contracts/Api.ts"
import { AuthorizeHttpMiddleware } from "../src/contracts/Middleware.ts"
import { Permissions } from "../src/contracts/Permissions.ts"

const withHandler = <A, E>(
  f: (call: (path: string, init?: RequestInit) => Effect.Effect<Response>) => Effect.Effect<A, E>
) =>
  Effect.acquireUseRelease(
    Effect.sync(makeWebHandler),
    ({ handler }) => f((path, init) => Effect.promise(() => handler(new Request(`http://localhost${path}`, init)))),
    ({ dispose }) => Effect.promise(dispose)
  )

const jsonRequest = (
  token: string,
  body: unknown,
  method: "POST" | "PATCH" = "POST",
  extra?: Record<string, string>
) => ({
  method,
  headers: {
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
    ...extra
  },
  body: JSON.stringify(body)
})

describe("@examples/http-api", () => {
  it("validates that every endpoint across all groups is annotated and guarded", () => {
    assert.deepStrictEqual(
      PermissionMiddleware.validateHttpApi(AuthorizeHttpMiddleware, Permissions, IntegrationsApi),
      []
    )
  })

  it("emits clean permission error schemas in the OpenAPI document", () => {
    const schemas = Object.keys(OpenApi.fromApi(IntegrationsApi).components.schemas)
    for (const name of ["UnauthenticatedEncoded", "PermissionDeniedEncoded", "PermissionUnavailableEncoded"]) {
      assert.include(schemas, name)
    }
  })

  it.effect("allows public health probes and returns 401 for guests on protected endpoints", () =>
    withHandler((call) =>
      Effect.gen(function*() {
        const health = yield* call("/health")
        assert.strictEqual(health.status, 200)

        const connections = yield* call("/api/v1/connections")
        assert.strictEqual(connections.status, 401)
      })
    ))

  it.effect("isolates tenants and supports super-admin x-tenant-id switching", () =>
    withHandler((call) =>
      Effect.gen(function*() {
        const north = yield* call("/api/v1/connections", {
          headers: { authorization: "Bearer north-operator" }
        })
        assert.strictEqual(north.status, 200)
        const northItems = (yield* Effect.promise(() => north.json())) as Array<{ id: string }>
        assert.deepStrictEqual(northItems.map((c) => c.id), ["conn-north-crm"])

        // North admin cannot read south connection
        const crossTenant = yield* call("/api/v1/connections/conn-south-wh", {
          headers: { authorization: "Bearer north-admin" }
        })
        assert.strictEqual(crossTenant.status, 403)

        // Super-admin switching to tenant-south via x-tenant-id sees south connection
        const superSouth = yield* call("/api/v1/connections", {
          headers: {
            authorization: "Bearer platform-superadmin",
            "x-tenant-id": "tenant-south"
          }
        })
        assert.strictEqual(superSouth.status, 200)
        const southItems = (yield* Effect.promise(() => superSouth.json())) as Array<{ id: string }>
        assert.deepStrictEqual(southItems.map((c) => c.id), ["conn-south-wh"])
      })
    ))

  it.effect("enforces role rules on sync job modes and connection writes", () =>
    withHandler((call) =>
      Effect.gen(function*() {
        // Operator can trigger an incremental sync
        const inc = yield* call(
          "/api/v1/sync-jobs",
          jsonRequest("north-operator", { connectionId: "conn-north-crm", mode: "incremental" })
        )
        assert.strictEqual(inc.status, 200)

        // Operator cannot trigger a full backfill
        const backfill = yield* call(
          "/api/v1/sync-jobs",
          jsonRequest("north-operator", { connectionId: "conn-north-crm", mode: "full_backfill" })
        )
        assert.strictEqual(backfill.status, 403)

        // Tenant admin can create and update connections, and trigger full backfills
        const created = yield* call(
          "/api/v1/connections",
          jsonRequest("north-admin", {
            provider: "billing",
            label: "North Billing",
            endpointUrl: "https://billing.north.example/api"
          })
        )
        assert.strictEqual(created.status, 200)
        const createdBody = (yield* Effect.promise(() => created.json())) as {
          id: string
          tenantId: string
          status: string
        }
        assert.strictEqual(createdBody.tenantId, "tenant-north")
        assert.strictEqual(createdBody.status, "active")

        const patched = yield* call(
          `/api/v1/connections/${createdBody.id}`,
          jsonRequest("north-admin", { status: "paused" }, "PATCH")
        )
        assert.strictEqual(patched.status, 200)
        const patchedBody = (yield* Effect.promise(() => patched.json())) as { status: string }
        assert.strictEqual(patchedBody.status, "paused")
      })
    ))

  it.effect("enforces scoped limits on read-only API keys and webhook service tokens", () =>
    withHandler((call) =>
      Effect.gen(function*() {
        // Read-only key can list connections and sync jobs, but cannot create connections (Limit)
        const readOk = yield* call("/api/v1/connections", {
          headers: { authorization: "Bearer north-readonly-key" }
        })
        assert.strictEqual(readOk.status, 200)

        const writeBlocked = yield* call(
          "/api/v1/connections",
          jsonRequest("north-readonly-key", {
            provider: "crm",
            label: "Nope",
            endpointUrl: "https://nope.example"
          })
        )
        assert.strictEqual(writeBlocked.status, 403)
        const writeBody = (yield* Effect.promise(() => writeBlocked.json())) as { reason: string }
        assert.strictEqual(writeBody.reason, "Limit")

        // CRM webhook token can ingest crm webhooks for tenant-north
        const crmOk = yield* call(
          "/api/v1/webhooks/crm",
          jsonRequest("north-crm-webhook", { tenantId: "tenant-north", eventType: "deal.won" })
        )
        assert.strictEqual(crmOk.status, 200)

        // Rejected for wrong provider (billing) or wrong tenant (tenant-south)
        const wrongProvider = yield* call(
          "/api/v1/webhooks/billing",
          jsonRequest("north-crm-webhook", { tenantId: "tenant-north", eventType: "invoice.paid" })
        )
        assert.strictEqual(wrongProvider.status, 403)

        const wrongTenant = yield* call(
          "/api/v1/webhooks/crm",
          jsonRequest("north-crm-webhook", { tenantId: "tenant-south", eventType: "deal.won" })
        )
        assert.strictEqual(wrongTenant.status, 403)

        // Webhook token cannot read connections (Limit)
        const readBlocked = yield* call("/api/v1/connections", {
          headers: { authorization: "Bearer north-crm-webhook" }
        })
        assert.strictEqual(readBlocked.status, 403)
      })
    ))

  it.effect("enforces a single resource-less group grant across all Ops endpoints", () =>
    withHandler((call) =>
      Effect.gen(function*() {
        // Tenant admin is denied (403) on both Ops endpoints
        const adminBust = yield* call("/api/v1/ops/cache/bust", {
          method: "POST",
          headers: { authorization: "Bearer north-admin" }
        })
        assert.strictEqual(adminBust.status, 403)

        const adminDiag = yield* call("/api/v1/ops/diagnostics", {
          headers: { authorization: "Bearer north-admin" }
        })
        assert.strictEqual(adminDiag.status, 403)

        // Platform super-admin is allowed (200) on both
        const superBust = yield* call("/api/v1/ops/cache/bust", {
          method: "POST",
          headers: { authorization: "Bearer platform-superadmin" }
        })
        assert.strictEqual(superBust.status, 200)

        const superDiag = yield* call("/api/v1/ops/diagnostics", {
          headers: { authorization: "Bearer platform-superadmin" }
        })
        assert.strictEqual(superDiag.status, 200)
      })
    ))

  it("matches the checked-in permissions.json snapshot", async () => {
    const map = PermissionMiddleware.describeHttpApi(Permissions, IntegrationsApi, {
      app: "@examples/http-api",
      description: "Multi-tenant integrations HTTP API (connections, sync jobs, webhooks, and ops).",
      middleware: AuthorizeHttpMiddleware
    })
    await expect(`${PermissionMap.format(map, { format: "json" })}\n`).toMatchFileSnapshot("../permissions.json")
  })
})
