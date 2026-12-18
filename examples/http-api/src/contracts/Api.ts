import { Permission } from "@jpowersdev/effect-permission"
import { Schema } from "effect"
import { HttpApi, HttpApiEndpoint, HttpApiGroup, OpenApi } from "effect/http-api"
import {
  Connection,
  ConnectionId,
  ConnectionNotFound,
  ConnectionStatus,
  Provider,
  SyncJob,
  SyncJobId,
  SyncJobNotFound,
  TenantId,
  WebhookEvent
} from "./Domain.ts"
import { AuthorizeHttpMiddleware, SessionHttpMiddleware } from "./Middleware.ts"
import { Permissions } from "./Permissions.ts"

export const HealthGroup = HttpApiGroup.make("Health")
  .add(
    HttpApiEndpoint.get("check", "/health", {
      success: Schema.Struct({ status: Schema.Literal("ok") })
    }).annotate(Permissions.Required, Permission.Public)
  )
  .middleware(AuthorizeHttpMiddleware)
  .middleware(SessionHttpMiddleware)
  .annotate(OpenApi.Title, "Health")

export const ConnectionsGroup = HttpApiGroup.make("Connections")
  .add(
    HttpApiEndpoint.get("list", "/connections", {
      success: Schema.Array(Connection)
    }).annotate(Permissions.Required, "connections:read"),
    HttpApiEndpoint.get("get", "/connections/:connectionId", {
      params: { connectionId: ConnectionId },
      success: Connection,
      error: ConnectionNotFound
    }).annotate(Permissions.Required, "connections:read"),
    HttpApiEndpoint.post("create", "/connections", {
      payload: Schema.Struct({
        provider: Provider,
        label: Schema.String,
        endpointUrl: Schema.String
      }),
      success: Connection
    }).annotate(Permissions.Required, "connections:create"),
    HttpApiEndpoint.patch("update", "/connections/:connectionId", {
      params: { connectionId: ConnectionId },
      payload: Schema.Struct({
        label: Schema.optional(Schema.String),
        endpointUrl: Schema.optional(Schema.String),
        status: Schema.optional(ConnectionStatus)
      }),
      success: Connection,
      error: ConnectionNotFound
    }).annotate(Permissions.Required, "connections:update")
  )
  .prefix("/api/v1")
  .middleware(AuthorizeHttpMiddleware)
  .middleware(SessionHttpMiddleware)
  .annotate(OpenApi.Title, "Connections")
  .annotate(OpenApi.Description, "Tenant integration connection catalog and lifecycle.")

export const SyncJobsGroup = HttpApiGroup.make("SyncJobs")
  .add(
    HttpApiEndpoint.get("list", "/sync-jobs", {
      success: Schema.Array(SyncJob)
    }).annotate(Permissions.Required, "sync-jobs:read"),
    HttpApiEndpoint.get("get", "/sync-jobs/:syncJobId", {
      params: { syncJobId: SyncJobId },
      success: SyncJob,
      error: SyncJobNotFound
    }).annotate(Permissions.Required, "sync-jobs:read"),
    HttpApiEndpoint.post("trigger", "/sync-jobs", {
      payload: Schema.Struct({
        connectionId: ConnectionId,
        mode: Schema.Literals(["incremental", "full_backfill"])
      }),
      success: SyncJob,
      error: ConnectionNotFound
    }).annotate(Permissions.Required, "sync-jobs:trigger")
  )
  .prefix("/api/v1")
  .middleware(AuthorizeHttpMiddleware)
  .middleware(SessionHttpMiddleware)
  .annotate(OpenApi.Title, "Sync Jobs")
  .annotate(OpenApi.Description, "On-demand incremental and backfill synchronization runs.")

export const WebhooksGroup = HttpApiGroup.make("Webhooks")
  .add(
    HttpApiEndpoint.post("ingest", "/webhooks/:provider", {
      params: { provider: Provider },
      payload: Schema.Struct({
        tenantId: TenantId,
        eventType: Schema.String
      }),
      success: WebhookEvent
    }).annotate(Permissions.Required, "webhooks:ingest"),
    HttpApiEndpoint.get("listDeliveries", "/webhooks/deliveries", {
      success: Schema.Array(WebhookEvent)
    }).annotate(Permissions.Required, "webhooks:read")
  )
  .prefix("/api/v1")
  .middleware(AuthorizeHttpMiddleware)
  .middleware(SessionHttpMiddleware)
  .annotate(OpenApi.Title, "Webhooks")
  .annotate(OpenApi.Description, "Inbound provider webhooks and delivery audit log.")

/**
 * Group-level conceptual grant: every endpoint in `OpsGroup` inherits
 * `ops:admin` from the group without repeating per-endpoint annotations.
 */
export const OpsGroup = HttpApiGroup.make("Ops")
  .add(
    HttpApiEndpoint.post("bustCache", "/cache/bust", {
      success: Schema.Struct({ cleared: Schema.Boolean })
    }),
    HttpApiEndpoint.get("diagnostics", "/diagnostics", {
      success: Schema.Struct({ status: Schema.Literal("healthy") })
    })
  )
  .prefix("/api/v1/ops")
  .annotate(Permissions.Required, "ops:admin")
  .middleware(AuthorizeHttpMiddleware)
  .middleware(SessionHttpMiddleware)
  .annotate(OpenApi.Title, "Ops")
  .annotate(OpenApi.Description, "Platform operator utilities guarded by a single group capability.")

export class IntegrationsApi extends HttpApi.make("IntegrationsApi")
  .add(HealthGroup)
  .add(ConnectionsGroup)
  .add(SyncJobsGroup)
  .add(WebhooksGroup)
  .add(OpsGroup)
  .annotate(OpenApi.Title, "Integrations API")
  .annotate(OpenApi.Description, "Multi-tenant connections, sync jobs, and inbound webhooks.")
{}
