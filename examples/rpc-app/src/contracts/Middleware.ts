import { type Authorizer, PermissionError } from "@jpowersdev/effect-permission"
import { RpcMiddleware } from "effect/rpc"
import type { CurrentPrincipal } from "./Permissions.ts"

/**
 * Resolves the caller's session/token headers into a `CurrentPrincipal`
 * (authenticated user, impersonated session, scoped token, or guest).
 */
export class SessionRpcMiddleware extends RpcMiddleware.Service<
  SessionRpcMiddleware,
  { provides: CurrentPrincipal }
>()("rpc-app/SessionRpcMiddleware") {}

/**
 * Checks the RPC's `Permissions.Required` annotation before the handler runs
 * and provides `Authorizer` to the handler for record-level checks.
 */
export class AuthorizeRpcMiddleware extends RpcMiddleware.Service<
  AuthorizeRpcMiddleware,
  {
    requires: CurrentPrincipal
    provides: Authorizer.Authorizer
  }
>()("rpc-app/AuthorizeRpcMiddleware", {
  error: PermissionError.PermissionError
}) {}
