import { Condition, Permission, type Principal } from "@jpowersdev/effect-permission"
import { Context } from "effect"
import { Connection, SyncJob, type TenantId, WebhookEvent } from "./Domain.ts"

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
>()("@examples/http-api/contracts/Permissions/CurrentPrincipal") {}

export const ConnectionRules = Permission.resource(
  CurrentPrincipal,
  "connections",
  Connection,
  ({ principal, resource: connection }) => {
    const sameTenant = Condition.eq(connection.tenantId, principal.attributes.tenantId)
    const isAdmin = Condition.or(
      principal.attributes.isSuperAdmin,
      Condition.eq(principal.attributes.role, "tenant_admin")
    )
    const read = Condition.and(
      sameTenant,
      Condition.or(
        principal.attributes.isSuperAdmin,
        Condition.oneOf(principal.attributes.role, ["viewer", "operator", "tenant_admin"])
      )
    )
    return {
      read,
      create: Condition.and(sameTenant, isAdmin),
      update: Condition.and(read, isAdmin)
    }
  }
)

export const SyncJobRules = Permission.resource(
  CurrentPrincipal,
  "sync-jobs",
  SyncJob,
  ({ principal, resource: job }) => {
    const sameTenant = Condition.eq(job.tenantId, principal.attributes.tenantId)
    return {
      read: Condition.and(
        sameTenant,
        Condition.or(
          principal.attributes.isSuperAdmin,
          Condition.oneOf(principal.attributes.role, ["viewer", "operator", "tenant_admin"])
        )
      ),
      trigger: Condition.and(
        sameTenant,
        Condition.or(
          principal.attributes.isSuperAdmin,
          Condition.eq(principal.attributes.role, "tenant_admin"),
          // Regular operators may run incremental syncs, never full backfills
          Condition.and(
            Condition.eq(principal.attributes.role, "operator"),
            Condition.eq(job.mode, "incremental")
          )
        )
      )
    }
  }
)

export const WebhookRules = Permission.resource(
  CurrentPrincipal,
  "webhooks",
  WebhookEvent,
  ({ principal, resource: event }) => {
    const sameTenant = Condition.eq(event.tenantId, principal.attributes.tenantId)
    return {
      read: Condition.and(
        sameTenant,
        Condition.or(
          principal.attributes.isSuperAdmin,
          Condition.oneOf(principal.attributes.role, ["operator", "tenant_admin"])
        )
      ),
      ingest: Condition.and(
        sameTenant,
        Condition.eq(principal.subject.kind, "service"),
        Condition.eq(principal.attributes.role, "webhook_ingestor"),
        Condition.oneOf(event.provider, principal.attributes.allowedProviders)
      )
    }
  }
)

/**
 * Resource-less operational capability covering an entire admin endpoint group
 * without tying the grant to a specific entity schema.
 */
export const OpsRules = Permission.actions(CurrentPrincipal, "ops", ({ principal }) => ({
  admin: principal.attributes.isSuperAdmin
}))

export const Permissions = Permission.make(CurrentPrincipal, {
  rules: [ConnectionRules, SyncJobRules, WebhookRules, OpsRules],
  aliases: {
    "api:readonly": ["connections:read", "sync-jobs:read"],
    "webhooks:sender": ["webhooks:ingest"]
  }
})
