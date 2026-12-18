import { Schema } from "effect"

export const TenantId = Schema.String.pipe(Schema.brand("TenantId"))
export type TenantId = typeof TenantId.Type

export const ConnectionId = Schema.String.pipe(Schema.brand("ConnectionId"))
export type ConnectionId = typeof ConnectionId.Type

export const SyncJobId = Schema.String.pipe(Schema.brand("SyncJobId"))
export type SyncJobId = typeof SyncJobId.Type

export const WebhookEventId = Schema.String.pipe(Schema.brand("WebhookEventId"))
export type WebhookEventId = typeof WebhookEventId.Type

export const Provider = Schema.Literals(["crm", "billing", "warehouse"])
export type Provider = typeof Provider.Type

export const ConnectionStatus = Schema.Literals(["active", "paused"])
export type ConnectionStatus = typeof ConnectionStatus.Type

export class Connection extends Schema.Class<Connection, { readonly brand: unique symbol }>("Connection")({
  id: ConnectionId,
  tenantId: TenantId,
  provider: Provider,
  label: Schema.String,
  endpointUrl: Schema.String,
  status: ConnectionStatus
}) {}

export class SyncJob extends Schema.Class<SyncJob, { readonly brand: unique symbol }>("SyncJob")({
  id: SyncJobId,
  tenantId: TenantId,
  connectionId: ConnectionId,
  mode: Schema.Literals(["incremental", "full_backfill"]),
  triggeredBy: Schema.String,
  status: Schema.Literals(["queued", "running", "completed"])
}) {}

export class WebhookEvent extends Schema.Class<WebhookEvent, { readonly brand: unique symbol }>("WebhookEvent")({
  id: WebhookEventId,
  tenantId: TenantId,
  provider: Provider,
  eventType: Schema.String,
  receivedBy: Schema.String
}) {}

export class ConnectionNotFound extends Schema.TaggedError<ConnectionNotFound, { readonly brand: unique symbol }>(
  "http-api/ConnectionNotFound"
)(
  "ConnectionNotFound",
  { connectionId: ConnectionId },
  { httpApiStatus: 404, identifier: "ConnectionNotFound" }
) {}

export class SyncJobNotFound extends Schema.TaggedError<SyncJobNotFound, { readonly brand: unique symbol }>(
  "http-api/SyncJobNotFound"
)(
  "SyncJobNotFound",
  { syncJobId: SyncJobId },
  { httpApiStatus: 404, identifier: "SyncJobNotFound" }
) {}
