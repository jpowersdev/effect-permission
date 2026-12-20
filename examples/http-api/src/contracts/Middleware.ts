import { PermissionMiddleware } from "@jpowersdev/effect-permission"
import { HttpApiMiddleware } from "effect/http-api"
import { type CurrentPrincipal, Policy } from "./Policy.ts"

/**
 * Resolves HTTP `Authorization` and optional `x-tenant-id` headers into a
 * `CurrentPrincipal` for downstream middleware and handlers.
 */
export class SessionHttpMiddleware extends HttpApiMiddleware.Service<
  SessionHttpMiddleware,
  { provides: CurrentPrincipal }
>()("http-api/SessionHttpMiddleware") {}

/**
 * Enforces the endpoint or group's `Policy.Required` annotation before
 * the handler executes and provides `Authorizer` to the handler.
 */
export class AuthorizeHttpMiddleware extends PermissionMiddleware.HttpApi<AuthorizeHttpMiddleware>()(
  "http-api/AuthorizeHttpMiddleware",
  Policy
) {}
