import type { Permission } from "@jpowersdev/effect-permission"
import { Array as Arr, Context, Effect, Layer } from "effect"
import {
  Connection,
  ConnectionId,
  ConnectionNotFound,
  SyncJob,
  SyncJobId,
  SyncJobNotFound,
  TenantId,
  WebhookEvent,
  WebhookEventId
} from "../contracts/Domain.ts"

const seedConnections = (): ReadonlyArray<Connection> => [
  Connection.make({
    id: ConnectionId.make("conn-north-crm"),
    tenantId: TenantId.make("tenant-north"),
    provider: "crm",
    label: "North CRM",
    endpointUrl: "https://crm.north.example/api",
    status: "active"
  }),
  Connection.make({
    id: ConnectionId.make("conn-south-wh"),
    tenantId: TenantId.make("tenant-south"),
    provider: "warehouse",
    label: "South Warehouse",
    endpointUrl: "https://warehouse.south.example/api",
    status: "active"
  })
]

const seedSyncJobs = (): ReadonlyArray<SyncJob> => [
  SyncJob.make({
    id: SyncJobId.make("job-1"),
    tenantId: TenantId.make("tenant-north"),
    connectionId: ConnectionId.make("conn-north-crm"),
    mode: "incremental",
    triggeredBy: "user-op-1",
    status: "completed"
  }),
  SyncJob.make({
    id: SyncJobId.make("job-2"),
    tenantId: TenantId.make("tenant-south"),
    connectionId: ConnectionId.make("conn-south-wh"),
    mode: "full_backfill",
    triggeredBy: "user-admin-2",
    status: "running"
  })
]

const seedWebhooks = (): ReadonlyArray<WebhookEvent> => [
  WebhookEvent.make({
    id: WebhookEventId.make("evt-1"),
    tenantId: TenantId.make("tenant-north"),
    provider: "crm",
    eventType: "contact.updated",
    receivedBy: "svc-crm-webhook"
  })
]

export class IntegrationStore extends Context.Service<
  IntegrationStore,
  {
    readonly nextConnectionId: Effect.Effect<ConnectionId>
    readonly nextSyncJobId: Effect.Effect<SyncJobId>
    readonly nextWebhookEventId: Effect.Effect<WebhookEventId>
    readonly listConnections: Effect.Effect<ReadonlyArray<Connection>>
    readonly getConnection: (connectionId: ConnectionId) => Effect.Effect<Connection, ConnectionNotFound>
    readonly insertConnection: (
      connection: Permission.Authorized<"connections:create", Connection>
    ) => Effect.Effect<Connection>
    readonly saveConnection: (
      connection: Permission.Authorized<"connections:update", Connection>
    ) => Effect.Effect<Connection>
    readonly listSyncJobs: Effect.Effect<ReadonlyArray<SyncJob>>
    readonly getSyncJob: (syncJobId: SyncJobId) => Effect.Effect<SyncJob, SyncJobNotFound>
    readonly insertSyncJob: (job: Permission.Authorized<"sync-jobs:trigger", SyncJob>) => Effect.Effect<SyncJob>
    readonly listWebhooks: Effect.Effect<ReadonlyArray<WebhookEvent>>
    readonly insertWebhook: (
      event: Permission.Authorized<"webhooks:ingest", WebhookEvent>
    ) => Effect.Effect<WebhookEvent>
  }
>()("@examples/http-api/services/IntegrationStore") {}

export const IntegrationStoreLive: Layer.Layer<IntegrationStore> = Layer.sync(IntegrationStore, () => {
  let seq = 0
  const connections = new Map<ConnectionId, Connection>(Arr.map(seedConnections(), (c) => [c.id, c]))
  const syncJobs = new Map<SyncJobId, SyncJob>(Arr.map(seedSyncJobs(), (j) => [j.id, j]))
  const webhooks: Array<WebhookEvent> = [...seedWebhooks()]

  return {
    nextConnectionId: Effect.sync(() => ConnectionId.make(`conn-${++seq}`)),
    nextSyncJobId: Effect.sync(() => SyncJobId.make(`job-${++seq}`)),
    nextWebhookEventId: Effect.sync(() => WebhookEventId.make(`evt-${++seq}`)),
    listConnections: Effect.sync(() => Array.from(connections.values())),
    getConnection: (connectionId) =>
      Effect.suspend(() => {
        const found = connections.get(connectionId)
        return found === undefined
          ? Effect.fail(ConnectionNotFound.make({ connectionId }))
          : Effect.succeed(found)
      }),
    insertConnection: (connection) =>
      Effect.sync(() => {
        connections.set(connection.id, connection)
        return connection
      }),
    saveConnection: (connection) =>
      Effect.sync(() => {
        connections.set(connection.id, connection)
        return connection
      }),
    listSyncJobs: Effect.sync(() => Array.from(syncJobs.values())),
    getSyncJob: (syncJobId) =>
      Effect.suspend(() => {
        const found = syncJobs.get(syncJobId)
        return found === undefined
          ? Effect.fail(SyncJobNotFound.make({ syncJobId }))
          : Effect.succeed(found)
      }),
    insertSyncJob: (job) =>
      Effect.sync(() => {
        syncJobs.set(job.id, job)
        return job
      }),
    listWebhooks: Effect.sync(() => [...webhooks]),
    insertWebhook: (event) =>
      Effect.sync(() => {
        webhooks.push(event)
        return event
      })
  }
})
