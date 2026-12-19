import { assert, describe, it } from "@effect/vitest"
import {
  Authorizer,
  Condition,
  Permission,
  PermissionError,
  PermissionMap,
  PermissionMiddleware,
  Principal
} from "@jpowersdev/effect-permission"
import { Effect, Exit, FileSystem, Layer, Path, Schema } from "effect"
import { Etag, HttpPlatform, HttpRouter } from "effect/http"
import {
  HttpApi,
  HttpApiBuilder,
  HttpApiEndpoint,
  HttpApiGroup,
  HttpApiMiddleware,
  HttpApiTest,
  OpenApi
} from "effect/http-api"
import { Rpc, RpcGroup, RpcMiddleware, RpcTest } from "effect/rpc"
import {
  CurrentPrincipal,
  manager,
  type Member,
  memberships,
  nurse,
  Permissions,
  swap,
  SwapRequest,
  Unit,
  units
} from "./utils.ts"

// -----------------------------------------------------------------------------
// HttpApi
// -----------------------------------------------------------------------------

class Authentication extends HttpApiMiddleware.Service<
  Authentication,
  { provides: CurrentPrincipal }
>()("test/permission/Authentication") {}

class Authorize extends HttpApiMiddleware.Service<
  Authorize,
  {
    requires: CurrentPrincipal
    provides: Authorizer.Authorizer
  }
>()("test/permission/Authorize", {
  error: PermissionError.errors
}) {}

const UnitsGroup = HttpApiGroup.make("units")
  .add(
    HttpApiEndpoint.get("list", "/units", { success: Schema.Array(Unit) })
      .annotate(Permissions.Required, "units:read"),
    HttpApiEndpoint.patch("rename", "/units/:id", {
      params: { id: Schema.String },
      payload: Schema.Struct({ name: Schema.String }),
      success: Unit
    }).annotate(Permissions.Required, "units:update"),
    HttpApiEndpoint.get("health", "/health", { success: Schema.String })
      .annotate(Permissions.Required, Permission.Public)
  )
  .middleware(Authorize)
  .middleware(Authentication)

const Api = HttpApi.make("api").add(UnitsGroup)

const UnitsLive = HttpApiBuilder.group(Api, "units", (handlers) =>
  handlers
    .handle("list", () => Permissions.filter("units:read", units).pipe(Effect.orDie))
    .handle("rename", ({ params, payload }) =>
      Effect.gen(function*() {
        const existing = units.find((unit) => unit.id === params.id)!
        yield* Permissions.require("units:update", existing)
        return Unit.make({ id: existing.id, hospitalId: existing.hospitalId, name: payload.name })
      }))
    .handle("health", () => Effect.succeed("ok")))

const TestServices = Layer.mergeAll(Path.layer, Etag.layerWeak, HttpPlatform.layer).pipe(
  Layer.provideMerge(FileSystem.layerNoop({}))
)

const HttpAuthLayer = PermissionMiddleware.layerHttpApi(Authorize, Permissions, { api: Api }).pipe(
  Layer.provide(Permissions.layer),
  Layer.provide(Authorizer.layerRelationsMemory(memberships))
)

const httpClient = (principal: Principal.Principal<Member>) =>
  HttpApiTest.groups(Api, ["units"]).pipe(
    Effect.provide([
      UnitsLive.pipe(Layer.provideMerge(HttpAuthLayer)),
      TestServices
    ]),
    Effect.provideService(
      Authentication,
      (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
    )
  )

// -----------------------------------------------------------------------------
// Rpc
// -----------------------------------------------------------------------------

class RpcAuthentication extends RpcMiddleware.Service<
  RpcAuthentication,
  { provides: CurrentPrincipal }
>()("test/permission/RpcAuthentication") {}

class RpcAuthorize extends RpcMiddleware.Service<
  RpcAuthorize,
  {
    requires: CurrentPrincipal
    provides: Authorizer.Authorizer
  }
>()("test/permission/RpcAuthorize", {
  error: PermissionError.PermissionError
}) {}

// On effect 4.1.2, RPC handlers can only fail with errors their RPC declares,
// so these RPCs repeat the permission errors
const AcceptSwap = Rpc.make("AcceptSwap", {
  payload: { id: Schema.String },
  success: SwapRequest,
  error: PermissionError.PermissionError
})
  .annotate(Permissions.Required, "swaps:accept")
const ApproveSwap = Rpc.make("ApproveSwap", {
  payload: { id: Schema.String },
  success: SwapRequest,
  error: PermissionError.PermissionError
})
  .annotate(Permissions.Required, "swaps:approve")

const SwapRpcs = RpcGroup.make(AcceptSwap, ApproveSwap).middleware(RpcAuthorize).middleware(RpcAuthentication)

const swaps = [swap({ id: "s-1" }), swap({ id: "s-2", status: "accepted" })]
const find = (id: string) => swaps.find((swap) => swap.id === id)!

const SwapsLive = SwapRpcs.toLayer({
  AcceptSwap: ({ id }) => Permissions.require("swaps:accept", find(id)),
  ApproveSwap: ({ id }) => Permissions.require("swaps:approve", find(id))
})

const RpcAuthLayer = PermissionMiddleware.layerRpc(RpcAuthorize, Permissions, { group: SwapRpcs }).pipe(
  Layer.provide(Permissions.layer),
  Layer.provide(Authorizer.layerRelationsMemory(memberships))
)

const rpcClient = (principal: Principal.Principal<Member>) =>
  RpcTest.makeClient(SwapRpcs).pipe(
    Effect.provide([
      SwapsLive,
      RpcAuthLayer
    ]),
    Effect.provideService(
      RpcAuthentication,
      (effect) => Effect.provideService(effect, CurrentPrincipal, principal)
    )
  )

describe("PermissionMiddleware", () => {
  describe("layerHttpApi", () => {
    it("names the permission errors plainly in OpenAPI documents", () => {
      const names = Object.keys(OpenApi.fromApi(Api).components.schemas)
      for (const name of ["UnauthenticatedEncoded", "PermissionDeniedEncoded", "PermissionUnavailableEncoded"]) {
        assert.include(names, name)
      }
    })

    it.effect("lets allowed requests through and filters in the handler", () =>
      Effect.gen(function*() {
        const api = yield* httpClient(nurse)
        const visible = yield* api.units.list()
        assert.deepStrictEqual(visible.map((unit) => unit.id), ["u-1", "u-2"])
      }))

    it.effect("rejects an action the principal could never perform before the handler runs", () =>
      Effect.gen(function*() {
        const api = yield* httpClient(nurse)
        const error = yield* Effect.flip(api.units.rename({ params: { id: "u-1" }, payload: { name: "x" } }))
        assert.instanceOf(error, PermissionError.PermissionDenied)
        assert.strictEqual(error.reason, "NoPermission")
      }))

    it.effect("checks the resource in the handler", () =>
      Effect.gen(function*() {
        const api = yield* httpClient(manager)
        const renamed = yield* api.units.rename({ params: { id: "u-1" }, payload: { name: "Intensive Care" } })
        assert.strictEqual(renamed.name, "Intensive Care")
        const error = yield* Effect.flip(api.units.rename({ params: { id: "u-3" }, payload: { name: "x" } }))
        assert.instanceOf(error, PermissionError.PermissionDenied)
      }))

    it.effect("lets guests through to public endpoints and answers 401 elsewhere", () =>
      Effect.gen(function*() {
        const api = yield* httpClient(Principal.guest)
        const health = yield* api.units.health()
        assert.strictEqual(health, "ok")
        const error = yield* Effect.flip(api.units.list())
        assert.instanceOf(error, PermissionError.Unauthenticated)
        assert.strictEqual(error.action, "units:read")
      }))

    it("responds with 401 for guests and 403 for callers who aren't allowed", async () => {
      const status = async (principal: Principal.Principal<Member>, path: string, init?: RequestInit) => {
        const { dispose, handler } = HttpRouter.toWebHandler(
          HttpApiBuilder.layer(Api).pipe(
            Layer.provide(UnitsLive),
            Layer.provide(PermissionMiddleware.layerHttpApi(Authorize, Permissions, { api: Api })),
            Layer.provide(
              Layer.succeed(
                Authentication,
                (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
              )
            ),
            Layer.provide(Permissions.layer.pipe(Layer.provide(Authorizer.layerRelationsMemory(memberships)))),
            Layer.provide(TestServices)
          ),
          { disableLogger: true }
        )
        try {
          return (await handler(new Request(`http://localhost${path}`, init))).status
        } finally {
          await dispose()
        }
      }
      assert.strictEqual(await status(Principal.guest, "/units"), 401)
      assert.strictEqual(
        await status(nurse, "/units/u-1", {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name: "x" })
        }),
        403
      )
      assert.strictEqual(await status(nurse, "/units"), 200)
    })

    it.effect("fails to start when an endpoint is not covered", () =>
      Effect.gen(function*() {
        const Unguarded = HttpApi.make("unguarded").add(
          HttpApiGroup.make("units").add(
            HttpApiEndpoint.get("list", "/units", { success: Schema.String }).annotate(
              Permissions.Required,
              "units:read"
            ),
            HttpApiEndpoint.get("other", "/other", { success: Schema.String })
          )
        )
        assert.deepStrictEqual(PermissionMiddleware.validateHttpApi(Authorize, Permissions, Unguarded), [
          "units.list requires \"units:read\" but is not guarded by test/permission/Authorize",
          "units.other has no required action; annotate it with an action or Permission.Public"
        ])
        const exit = yield* Effect.exit(
          PermissionMiddleware.layerHttpApi(Authorize, Permissions, { api: [Api, Unguarded] }).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(exit))
      }))

    it.effect("evaluates relations on resource-less actions at the middleware boundary", () =>
      Effect.gen(function*() {
        const OpsGrant = Condition.relation<string, string>("ops:grant")
        const OpsPerms = Permission.make(CurrentPrincipal, {
          rules: [
            Permission.actions(CurrentPrincipal, "ops", ({ principal }) => ({
              deploy: Condition.related(OpsGrant, principal.subject.id, "prod")
            }))
          ]
        })
        const OpsApi = HttpApi.make("ops").add(
          HttpApiGroup.make("ops")
            .add(HttpApiEndpoint.post("deploy", "/deploy", { success: Schema.String }))
            .annotate(OpsPerms.Required, "ops:deploy")
            .middleware(Authorize)
            .middleware(Authentication)
        )
        const OpsLive = HttpApiBuilder.group(
          OpsApi,
          "ops",
          (handlers) => handlers.handle("deploy", () => Effect.succeed("deployed"))
        )
        const OpsAuth = PermissionMiddleware.layerHttpApi(Authorize, OpsPerms, { api: OpsApi }).pipe(
          Layer.provide(OpsPerms.layer),
          Layer.provide(Authorizer.layerRelationsMemory([OpsGrant.of("p-manager", "prod")]))
        )
        const runFor = (principal: Principal.Principal<Member>) =>
          HttpApiTest.groups(OpsApi, ["ops"]).pipe(
            Effect.provide([OpsLive.pipe(Layer.provideMerge(OpsAuth)), TestServices]),
            Effect.provideService(
              Authentication,
              (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
            )
          )

        const asManager = yield* runFor(manager)
        const deployed = yield* asManager.ops.deploy()
        assert.strictEqual(deployed, "deployed")

        const asNurse = yield* runFor(nurse)
        const denied = yield* Effect.flip(asNurse.ops.deploy())
        assert.instanceOf(denied, PermissionError.PermissionDenied)
      }))
  })

  describe("layerRpc", () => {
    it.effect("allows and denies through the middleware and the handler", () =>
      Effect.gen(function*() {
        const asNurse = yield* rpcClient(nurse)
        assert.strictEqual((yield* asNurse.AcceptSwap({ id: "s-1" })).id, "s-1")
        const denied = yield* Effect.flip(asNurse.ApproveSwap({ id: "s-2" }))
        assert.strictEqual(denied._tag, "PermissionDenied")

        const asManager = yield* rpcClient(manager)
        assert.strictEqual((yield* asManager.ApproveSwap({ id: "s-2" })).id, "s-2")
        // The middleware lets a manager through, and the handler denies the
        // pending swap
        const pending = yield* Effect.flip(asManager.ApproveSwap({ id: "s-1" }))
        assert.instanceOf(pending, PermissionError.PermissionDenied)
      }))

    it.effect("applies limits at the middleware", () =>
      Effect.gen(function*() {
        const viaText = yield* rpcClient(Principal.withLimit(manager, ["swaps:respond"]))
        const denied = yield* Effect.flip(viaText.ApproveSwap({ id: "s-2" }))
        assert.strictEqual(denied._tag, "PermissionDenied")
        if (denied._tag === "PermissionDenied") assert.strictEqual(denied.reason, "Limit")
      }))

    it.effect("fails to start when an RPC is not covered", () =>
      Effect.gen(function*() {
        const Unannotated = RpcGroup.make(Rpc.make("Ping", { success: Schema.String })).middleware(RpcAuthorize)
        assert.deepStrictEqual(PermissionMiddleware.validateRpc(RpcAuthorize, Permissions, Unannotated), [
          "Ping has no required action; annotate it with an action or Permission.Public"
        ])
        const exit = yield* Effect.exit(
          PermissionMiddleware.layerRpc(RpcAuthorize, Permissions, { group: [SwapRpcs, Unannotated] }).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(exit))
      }))
  })

  describe("describeHttpApi and describeRpc", () => {
    it("describes HttpApi endpoints and formats them alongside actions and aliases", () => {
      const map = PermissionMiddleware.describeHttpApi(Permissions, Api, { middleware: Authorize })
      assert.deepStrictEqual(map.endpoints, [
        {
          api: "api",
          group: "units",
          endpoint: "list",
          method: "GET",
          path: "/units",
          required: "units:read",
          guarded: true
        },
        {
          api: "api",
          group: "units",
          endpoint: "rename",
          method: "PATCH",
          path: "/units/:id",
          required: "units:update",
          guarded: true
        },
        {
          api: "api",
          group: "units",
          endpoint: "health",
          method: "GET",
          path: "/health",
          required: "Public",
          guarded: true
        }
      ])

      const markdown = PermissionMap.format(map, { format: "markdown" })
      assert.include(markdown, "## Endpoints")
      assert.include(markdown, "| api | units | health | GET | `/health` | Public | yes |")
      assert.include(markdown, "| api | units | rename | PATCH | `/units/:id` | `units:update` | yes |")

      const text = PermissionMap.format(map)
      assert.include(text, "Endpoints\n")
      assert.include(text, "/health")
      assert.include(text, "-> Public")
      assert.include(text, "-> units:update")
    })

    it("describes RPC groups including missing annotations", () => {
      const Unannotated = RpcGroup.make(Rpc.make("Status", { success: Schema.String }))
      const map = PermissionMiddleware.describeRpc(Permissions, [SwapRpcs, Unannotated], { middleware: RpcAuthorize })
      assert.deepStrictEqual(map.rpcs, [
        { rpc: "AcceptSwap", required: "swaps:accept", guarded: true },
        { rpc: "ApproveSwap", required: "swaps:approve", guarded: true },
        { rpc: "Status", required: null, guarded: false }
      ])

      const text = PermissionMap.format(map)
      assert.include(text, "RPCs\n")
      assert.include(text, "Status       -> (missing) [unguarded]")

      const markdown = PermissionMap.format(map, { format: "markdown" })
      assert.include(markdown, "## RPCs")
      assert.include(markdown, "| `Status` | *(missing)* | no |")
    })
  })
})
