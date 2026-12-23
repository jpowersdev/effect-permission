import { PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Layer } from "effect"
import { AuthorizeRpcMiddleware } from "./contracts/Middleware.ts"
import { Policy, WorkspaceMembership } from "./contracts/Policy.ts"
import { AppRpcs } from "./contracts/Rpcs.ts"
import { ProjectsHandlersLive } from "./handlers/ProjectsHandlers.ts"
import { ReleasesHandlersLive } from "./handlers/ReleasesHandlers.ts"
import { AuthenticatorLive, SessionRpcMiddlewareLive } from "./services/Authenticator.ts"
import { initialMemberships, WorkspaceStoreLive } from "./services/WorkspaceStore.ts"

const PolicyLive = Policy.layer.pipe(
  Layer.provide(WorkspaceMembership.layerMemory(initialMemberships))
)

const AuthorizationLive = PermissionMiddleware.layer(AuthorizeRpcMiddleware, AppRpcs)

const HandlersLive = Layer.mergeAll(ProjectsHandlersLive, ReleasesHandlersLive).pipe(
  Layer.provide(WorkspaceStoreLive)
)

const SessionLive = SessionRpcMiddlewareLive.pipe(Layer.provideMerge(AuthenticatorLive))

/**
 * Complete server layer for `AppRpcs`: validates at startup that every RPC in
 * `AppRpcs` is annotated and guarded by `AuthorizeRpcMiddleware`.
 */
export const AppLayer = Layer.mergeAll(HandlersLive, AuthorizationLive, SessionLive).pipe(
  Layer.provide(PolicyLive)
)
