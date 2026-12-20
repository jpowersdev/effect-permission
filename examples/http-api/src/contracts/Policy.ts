import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
import { Context, Schema } from "effect"
import { Connection, SyncJob, TenantId, WebhookEvent } from "./Domain.ts"

/**
 * Caller attributes resolved by `SessionHttpMiddleware` from the bearer token
 * and optional `x-tenant-id` scope header.
 *
 * Works uniformly for human operators (`subject.kind === "user"`), machine API
 * keys (`subject.kind === "service"` with `Principal.withLimit`), and platform
 * super-admins switching into a tenant via `x-tenant-id`.
 */
export interface Caller {
  readonly tenantId: TenantId
  readonly role: "viewer" | "operator" | "tenant_admin" | "webhook_ingestor"
  readonly isSuperAdmin: boolean
  readonly allowedProviders: ReadonlyArray<Connection["provider"]>
}

export class CurrentPrincipal extends Context.Service<
  CurrentPrincipal,
  Principal.Principal<Caller>
>()("@examples/http-api/contracts/Policy/CurrentPrincipal") {}

const TenantOwned = Schema.Struct({ tenantId: TenantId })

/**
 * Enforces tenant isolation on every action declared through `TenantPermission.resource`,
 * so individual resource actions cannot accidentally omit the `tenantId` check.
 */
const TenantPermission = Permission.scoped(
  CurrentPrincipal,
  TenantOwned,
  ({ principal, resource }) => Condition.eq(resource.tenantId, principal.attributes.tenantId)
)

export const ConnectionRules = TenantPermission.resource(
  "connections",
  Connection,
  ({ principal }) => {
    const isAdmin = Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.eq(principal.attributes.role, "tenant_admin")
    )
    const read = Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.oneOf(principal.attributes.role, ["viewer", "operator", "tenant_admin"])
    )
    return {
      read,
      create: isAdmin,
      update: read.pipe(Condition.and(isAdmin))
    }
  }
)

export const SyncJobRules = TenantPermission.resource(
  "sync-jobs",
  SyncJob,
  ({ principal, resource: job }) => ({
    read: Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.oneOf(principal.attributes.role, ["viewer", "operator", "tenant_admin"])
    ),
    trigger: Condition.any([
      principal.attributes.isSuperAdmin,
      Condition.eq(principal.attributes.role, "tenant_admin"),
      // Regular operators may run incremental syncs, never full backfills
      Condition.and(
        Condition.eq(principal.attributes.role, "operator"),
        Condition.eq(job.mode, "incremental")
      )
    ])
  })
)

export const WebhookRules = TenantPermission.resource(
  "webhooks",
  WebhookEvent,
  ({ principal, resource: event }) => ({
    read: Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.oneOf(principal.attributes.role, ["operator", "tenant_admin"])
    ),
    ingest: Condition.all([
      Condition.eq(principal.subject.kind, "service"),
      Condition.eq(principal.attributes.role, "webhook_ingestor"),
      Condition.contains(principal.attributes.allowedProviders, event.provider)
    ])
  })
)

/**
 * Resource-less operational capability covering an entire admin endpoint group
 * without tying the grant to a specific entity schema.
 */
export const OpsRules = Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
  admin: principal.attributes.isSuperAdmin
}))

export const Policy = Permission.policy(CurrentPrincipal, {
  rules: [ConnectionRules, SyncJobRules, WebhookRules, OpsRules],
  aliases: {
    "api:readonly": ["connections:read", "sync-jobs:read"],
    "webhooks:sender": ["webhooks:ingest"]
  }
})
