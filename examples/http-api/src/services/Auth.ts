import { Principal } from "@jpowersdev/effect-permission"
import { Effect, Layer, pipe, String as Str } from "effect"
import { HttpServerRequest } from "effect/http"
import { type Provider, TenantId } from "../contracts/Domain.ts"
import { SessionHttpMiddleware } from "../contracts/Middleware.ts"
import { type Caller, CurrentPrincipal, Policy } from "../contracts/Policy.ts"

interface Credential {
  readonly subject: Principal.Subject
  readonly tenantId: TenantId
  readonly role: Caller["role"]
  readonly isSuperAdmin: boolean
  readonly allowedProviders: ReadonlyArray<Provider>
  readonly limit?: ReadonlyArray<"api:readonly" | "webhooks:sender"> | undefined
}

const DemoCredentials: Readonly<Record<string, Credential>> = {
  // Tenant operator in tenant-north: can read and trigger incremental syncs, not full backfills or connection edits
  "north-operator": {
    subject: { kind: "user", id: "user-op-1" },
    tenantId: TenantId.make("tenant-north"),
    role: "operator",
    isSuperAdmin: false,
    allowedProviders: []
  },
  // Tenant admin in tenant-north: manages connections and triggers any sync mode for tenant-north
  "north-admin": {
    subject: { kind: "user", id: "user-admin-1" },
    tenantId: TenantId.make("tenant-north"),
    role: "tenant_admin",
    isSuperAdmin: false,
    allowedProviders: []
  },
  // Tenant admin in tenant-south (for cross-tenant isolation tests)
  "south-admin": {
    subject: { kind: "user", id: "user-admin-2" },
    tenantId: TenantId.make("tenant-south"),
    role: "tenant_admin",
    isSuperAdmin: false,
    allowedProviders: []
  },
  // Read-only machine API key scoped via the "api:readonly" alias
  "north-readonly-key": {
    subject: { kind: "service", id: "svc-bi-exporter" },
    tenantId: TenantId.make("tenant-north"),
    role: "tenant_admin",
    isSuperAdmin: false,
    allowedProviders: [],
    limit: ["api:readonly"]
  },
  // Inbound CRM webhook credential for tenant-north: can only ingest "crm" webhooks for tenant-north
  "north-crm-webhook": {
    subject: { kind: "service", id: "svc-crm-webhook" },
    tenantId: TenantId.make("tenant-north"),
    role: "webhook_ingestor",
    isSuperAdmin: false,
    allowedProviders: ["crm"],
    limit: ["webhooks:sender"]
  },
  // Platform super-admin: defaults to tenant-north, can target any tenant via `x-tenant-id` header
  "platform-superadmin": {
    subject: { kind: "user", id: "user-platform-1" },
    tenantId: TenantId.make("tenant-north"),
    role: "tenant_admin",
    isSuperAdmin: true,
    allowedProviders: ["crm", "billing", "warehouse"]
  }
}

const resolvePrincipal = (request: HttpServerRequest.HttpServerRequest): Principal.Principal<Caller> => {
  const authHeader = request.headers["authorization"]
  if (authHeader === undefined || !Str.startsWith("Bearer ")(authHeader)) {
    return Principal.guest
  }
  const token = pipe(authHeader, Str.slice("Bearer ".length), Str.trim)
  const credential = DemoCredentials[token]
  if (credential === undefined) {
    return Principal.guest
  }

  // Super-admins can scope their view to a specific tenant via `x-tenant-id`
  const requestedTenant = request.headers["x-tenant-id"]
  const effectiveTenant = credential.isSuperAdmin && requestedTenant !== undefined && requestedTenant.length > 0
    ? TenantId.make(requestedTenant)
    : credential.tenantId

  const principal = Principal.make({
    subject: credential.subject,
    attributes: {
      tenantId: effectiveTenant,
      role: credential.role,
      isSuperAdmin: credential.isSuperAdmin,
      allowedProviders: credential.allowedProviders
    }
  })

  return credential.limit !== undefined
    ? Policy.limit(principal, credential.limit)
    : principal
}

export const SessionHttpMiddlewareLive: Layer.Layer<SessionHttpMiddleware> = Layer.succeed(
  SessionHttpMiddleware,
  (httpEffect) =>
    Effect.flatMap(
      HttpServerRequest.HttpServerRequest,
      (request) => Effect.provideService(httpEffect, CurrentPrincipal, resolvePrincipal(request))
    )
)
