import { Authorizer, PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Layer } from "effect"
import { AuthorizeRpcMiddleware } from "./contracts/Middleware.ts"
import { Permissions } from "./contracts/Permissions.ts"
import { AppRpcs } from "./contracts/Rpcs.ts"
import { ProjectsHandlersLive } from "./handlers/ProjectsHandlers.ts"
import { ReleasesHandlersLive } from "./handlers/ReleasesHandlers.ts"
import { AuthenticatorLive, SessionRpcMiddlewareLive } from "./services/Authenticator.ts"
import { initialMemberships, WorkspaceStoreLive } from "./services/WorkspaceStore.ts"

const AuthorizationLive = PermissionMiddleware.layerRpc(AuthorizeRpcMiddleware, Permissions, {
  group: AppRpcs
}).pipe(
  Layer.provide(Permissions.layer),
  Layer.provide(Authorizer.layerRelationsMemory(initialMemberships))
)

const HandlersLive = Layer.mergeAll(ProjectsHandlersLive, ReleasesHandlersLive).pipe(
  Layer.provide(WorkspaceStoreLive)
)

const SessionLive = SessionRpcMiddlewareLive.pipe(Layer.provideMerge(AuthenticatorLive))

/**
 * Complete server layer for `AppRpcs`: validates at startup that every RPC in
 * `AppRpcs` is annotated and guarded by `AuthorizeRpcMiddleware`.
 */
export const AppLayer = Layer.mergeAll(HandlersLive, AuthorizationLive, SessionLive)
