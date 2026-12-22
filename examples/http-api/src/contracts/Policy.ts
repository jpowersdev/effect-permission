import { Condition, Permission, Principal } from "@jpowersdev/effect-permission"
import { Context, Schema } from "effect"
import { Connection, SyncJob, TenantId, WebhookEvent } from "./Domain.ts"

/**
 * Caller attributes resolved by `SessionHttpMiddleware` from the bearer token
 * and optional `x-tenant-id` scope header.
 *
 * Works uniformly for human operators (`subject.kind === "user"`), machine API
 * keys (`subject.kind === "service"` with `Policy.limit`), and platform
 * super-admins switching into a tenant via `x-tenant-id`.
 */
export interface Caller {
  readonly tenantId: TenantId
  readonly role: "viewer" | "operator" | "tenant_admin" | "webhook_ingestor"
  readonly isSuperAdmin: boolean
  readonly allowedProviders: ReadonlyArray<Connection["provider"]>
}

/** @effect-leakable-service */
export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Caller>
>()("@examples/http-api/contracts/Policy/CurrentPrincipal") {}

const { attributes: caller, subject } = Principal.refs(CurrentPrincipal)

const isAdmin = Condition.or(
  caller.isSuperAdmin,
  Condition.eq(caller.role, "tenant_admin")
)

const canRead = Condition.or(
  caller.isSuperAdmin,
  Condition.oneOf(caller.role, ["viewer", "operator", "tenant_admin"])
)

const TenantOwned = Schema.Struct({ tenantId: TenantId })

/**
 * Enforces tenant isolation on every action declared through `TenantPermission.resource`,
 * so individual resource actions cannot accidentally omit the `tenantId` check.
 */
const TenantPermission = Permission.scoped(
  CurrentPrincipal,
  TenantOwned,
  ({ resource }) => Condition.eq(resource.tenantId, caller.tenantId)
)

export const ConnectionRules = TenantPermission.resource(
  "connections",
  Connection,
  () => ({
    read: canRead,
    create: isAdmin,
    update: canRead.pipe(Condition.and(isAdmin))
  })
)

export const SyncJobRules = TenantPermission.resource(
  "sync-jobs",
  SyncJob,
  ({ resource: job }) => ({
    read: canRead,
    trigger: Condition.any([
      caller.isSuperAdmin,
      Condition.eq(caller.role, "tenant_admin"),
      // Regular operators may run incremental syncs, never full backfills
      Condition.and(
        Condition.eq(caller.role, "operator"),
        Condition.eq(job.mode, "incremental")
      )
    ])
  })
)

export const WebhookRules = TenantPermission.resource(
  "webhooks",
  WebhookEvent,
  ({ resource: event }) => ({
    read: Condition.or(
      caller.isSuperAdmin,
      Condition.oneOf(caller.role, ["operator", "tenant_admin"])
    ),
    ingest: Condition.all([
      Condition.eq(subject.kind, "service"),
      Condition.eq(caller.role, "webhook_ingestor"),
      Condition.contains(caller.allowedProviders, event.provider)
    ])
  })
)

/**
 * Resource-less operational capability covering an entire admin endpoint group
 * without tying the grant to a specific entity schema.
 */
export const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", () => ({
  admin: caller.isSuperAdmin
}))

export class Policy extends Permission.Service<Policy>()("@examples/http-api/contracts/Policy", {
  principal: CurrentPrincipal,
  rules: [ConnectionRules, SyncJobRules, WebhookRules, OpsRules],
  aliases: {
    "api:readonly": ["connections:read", "sync-jobs:read"],
    "webhooks:sender": ["webhooks:ingest"]
  }
}) {}
