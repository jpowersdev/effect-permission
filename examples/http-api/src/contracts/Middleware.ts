import { type Authorizer, PermissionError } from "@jpowersdev/effect-permission"
import { HttpApiMiddleware } from "effect/http-api"
import type { CurrentPrincipal } from "./Permissions.ts"

/**
 * Resolves HTTP `Authorization` and optional `x-tenant-id` headers into a
 * `CurrentPrincipal` for downstream middleware and handlers.
 */
export class SessionHttpMiddleware extends HttpApiMiddleware.Service<
  SessionHttpMiddleware,
  { provides: CurrentPrincipal }
>()("http-api/SessionHttpMiddleware") {}

/**
 * Enforces the endpoint or group's `Permissions.Required` annotation before
 * the handler executes and provides `Authorizer` to the handler.
 *
 * Declares `error: PermissionError.errors` (the list, not the union) so each
 * error preserves its HTTP status (401, 403, 503).
 */
export class AuthorizeHttpMiddleware extends HttpApiMiddleware.Service<
  AuthorizeHttpMiddleware,
  {
    requires: CurrentPrincipal
    provides: Authorizer.Authorizer
  }
>()("http-api/AuthorizeHttpMiddleware", {
  error: PermissionError.errors
}) {}
