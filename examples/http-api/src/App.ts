import { PermissionMiddleware } from "@jpowersdev/effect-permission"
import { FileSystem, Layer, Path } from "effect"
import { Etag, HttpPlatform, HttpRouter } from "effect/http"
import { HttpApiBuilder } from "effect/http-api"
import { IntegrationsApi } from "./contracts/Api.ts"
import { AuthorizeHttpMiddleware } from "./contracts/Middleware.ts"
import { Permissions } from "./contracts/Permissions.ts"
import { ConnectionsHandlersLive } from "./handlers/ConnectionsHandlers.ts"
import { HealthHandlersLive } from "./handlers/HealthHandlers.ts"
import { OpsHandlersLive } from "./handlers/OpsHandlers.ts"
import { SyncJobsHandlersLive } from "./handlers/SyncJobsHandlers.ts"
import { WebhooksHandlersLive } from "./handlers/WebhooksHandlers.ts"
import { SessionHttpMiddlewareLive } from "./services/Auth.ts"
import { IntegrationStoreLive } from "./services/IntegrationStore.ts"

const PlatformServices = Layer.mergeAll(Path.layer, Etag.layerWeak, HttpPlatform.layer).pipe(
  Layer.provideMerge(FileSystem.layerNoop({}))
)

const GroupHandlersLive = Layer.mergeAll(
  HealthHandlersLive,
  ConnectionsHandlersLive,
  SyncJobsHandlersLive,
  WebhooksHandlersLive,
  OpsHandlersLive
).pipe(Layer.provide(IntegrationStoreLive))

const AuthorizationLive = PermissionMiddleware.layerHttpApi(AuthorizeHttpMiddleware, Permissions, {
  api: IntegrationsApi
}).pipe(Layer.provide(Permissions.layer))

/**
 * Complete `HttpApiBuilder` layer for `IntegrationsApi`. Validates at startup
 * that every endpoint across all groups is annotated and guarded.
 */
export const ApiLayer = HttpApiBuilder.layer(IntegrationsApi).pipe(
  Layer.provide(GroupHandlersLive),
  Layer.provide(AuthorizationLive),
  Layer.provide(SessionHttpMiddlewareLive),
  Layer.provide(PlatformServices)
)

/**
 * Creates a standard Fetch-compatible web handler for testing or embedding.
 */
export const makeWebHandler = () => HttpRouter.toWebHandler(ApiLayer, { disableLogger: true })
