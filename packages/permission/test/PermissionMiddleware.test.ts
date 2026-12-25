import { assert, describe, it } from "@effect/vitest"
import {
  Authorizer,
  Condition,
  Permission,
  PermissionError,
  PermissionMap,
  PermissionMiddleware,
  Principal,
  Relation
} from "@jpowersdev/effect-permission"
import { Context, Effect, Exit, FileSystem, Layer, Path, Schema } from "effect"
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
  Policy,
  swap,
  SwapRequest,
  Unit,
  UnitMembership,
  units
} from "./utils.ts"

// -----------------------------------------------------------------------------
// HttpApi
// -----------------------------------------------------------------------------

class Authentication extends HttpApiMiddleware.Service<
  Authentication,
  { provides: CurrentPrincipal }
>()("test/permission/Authentication") {}

class Authorize extends PermissionMiddleware.HttpApi<Authorize>()("test/permission/Authorize", Policy) {}

const UnitsGroup = HttpApiGroup.make("units")
  .add(
    HttpApiEndpoint.get("list", "/units", { success: Schema.Array(Unit) })
      .annotate(Policy.Required, "units:read"),
    HttpApiEndpoint.patch("rename", "/units/:id", {
      params: { id: Schema.String },
      payload: Schema.Struct({ name: Schema.String }),
      success: Unit
    }).annotate(Policy.Required, "units:update"),
    HttpApiEndpoint.get("health", "/health", { success: Schema.String })
      .annotate(Policy.Required, Policy.Public)
  )
  .middleware(Authorize)
  .middleware(Authentication)

const Api = HttpApi.make("api").add(UnitsGroup)

const UnitsLive = HttpApiBuilder.group(Api, "units", (handlers) =>
  Effect.gen(function*() {
    const policy = yield* Policy
    return handlers
      .handle("list", () => policy.filter("units:read", units).pipe(Effect.orDie))
      .handle("rename", ({ params, payload }) =>
        Effect.gen(function*() {
          const existing = units.find((unit) => unit.id === params.id)!
          yield* policy.require("units:update", existing)
          return Unit.make({ id: existing.id, hospitalId: existing.hospitalId, name: payload.name })
        }))
      .handle("health", () => Effect.succeed("ok"))
  }))

const TestServices = Layer.mergeAll(Path.layer, Etag.layerWeak, HttpPlatform.layer).pipe(
  Layer.provideMerge(FileSystem.layerNoop({}))
)

const PolicyLayer = Policy.layer.pipe(
  Layer.provide(UnitMembership.layerMemory(memberships))
)

const HttpAuthLayer = PermissionMiddleware.layer(Authorize, Api)

const httpClient = (principal: Principal.Principal<Member>) =>
  HttpApiTest.groups(Api, ["units"]).pipe(
    Effect.provide([
      UnitsLive.pipe(Layer.provideMerge(HttpAuthLayer), Layer.provide(PolicyLayer)),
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

class RpcAuthorize extends PermissionMiddleware.Rpc<RpcAuthorize>()("test/permission/RpcAuthorize", Policy) {}

// On effect 4.1.2, RPC handlers can only fail with errors their RPC declares,
// so these RPCs repeat the permission errors
const AcceptSwap = Rpc.make("AcceptSwap", {
  payload: { id: Schema.String },
  success: SwapRequest,
  error: PermissionError.PermissionError
})
  .annotate(Policy.Required, "swaps:accept")
const ApproveSwap = Rpc.make("ApproveSwap", {
  payload: { id: Schema.String },
  success: SwapRequest,
  error: PermissionError.PermissionError
})
  .annotate(Policy.Required, "swaps:approve")

const SwapRpcs = RpcGroup.make(AcceptSwap, ApproveSwap).middleware(RpcAuthorize).middleware(RpcAuthentication)

const swaps = [swap({ id: "s-1" }), swap({ id: "s-2", status: "accepted" })]
const find = (id: string) => swaps.find((swap) => swap.id === id)!

const SwapsLive = SwapRpcs.toLayer(
  Effect.gen(function*() {
    const policy = yield* Policy
    return {
      AcceptSwap: ({ id }) => policy.require("swaps:accept", find(id)),
      ApproveSwap: ({ id }) => policy.require("swaps:approve", find(id))
    }
  })
)

const RpcAuthLayer = PermissionMiddleware.layer(RpcAuthorize, SwapRpcs)

const rpcClient = (principal: Principal.Principal<Member>) =>
  RpcTest.makeClient(SwapRpcs).pipe(
    Effect.provide(
      Layer.mergeAll(SwapsLive, RpcAuthLayer).pipe(Layer.provide(PolicyLayer))
    ),
    Effect.provideService(
      RpcAuthentication,
      (effect) => Effect.provideService(effect, CurrentPrincipal, principal)
    )
  )

describe("PermissionMiddleware", () => {
  describe("HttpApi", () => {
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
            Layer.provide(PermissionMiddleware.layer(Authorize, Api)),
            Layer.provide(
              Layer.succeed(
                Authentication,
                (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
              )
            ),
            Layer.provide(Policy.layer.pipe(Layer.provide(UnitMembership.layerMemory(memberships)))),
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
              Policy.Required,
              "units:read"
            ),
            HttpApiEndpoint.get("other", "/other", { success: Schema.String })
          )
        )
        assert.deepStrictEqual(PermissionMiddleware.validate(Authorize, Unguarded), [
          "units.list requires \"units:read\" but is not guarded by test/permission/Authorize",
          "units.other has no required action; annotate it with an action or Policy.Public"
        ])
        const exit = yield* Effect.exit(
          PermissionMiddleware.layer(Authorize, [Api, Unguarded]).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(exit))
      }))

    it.effect("evaluates relations on resource-less actions at the middleware boundary", () =>
      Effect.gen(function*() {
        class OpsGrant extends Relation.Service<OpsGrant, string, string>()("ops:grant") {}
        class OpsPerms extends Permission.Service<OpsPerms>()("test/permission/OpsPerms", {
          principal: CurrentPrincipal,
          rules: [
            Permission.capabilities(CurrentPrincipal, "ops", ({ principal }) => ({
              deploy: Condition.related(OpsGrant, principal.subject.id, "prod")
            }))
          ]
        }) {}
        class OpsAuthorize extends PermissionMiddleware.HttpApi<OpsAuthorize>()(
          "test/permission/OpsAuthorize",
          OpsPerms
        ) {}
        assert.notStrictEqual(OpsPerms.Required.key, Policy.Required.key)
        const OpsApi = HttpApi.make("ops").add(
          HttpApiGroup.make("ops")
            .add(HttpApiEndpoint.post("deploy", "/deploy", { success: Schema.String }))
            .annotate(OpsPerms.Required, "ops:deploy")
            .middleware(OpsAuthorize)
            .middleware(Authentication)
        )
        const OpsLive = HttpApiBuilder.group(
          OpsApi,
          "ops",
          (handlers) => handlers.handle("deploy", () => Effect.succeed("deployed"))
        )
        const OpsAuth = PermissionMiddleware.layer(OpsAuthorize, OpsApi).pipe(
          Layer.provide(OpsPerms.layer),
          Layer.provide(OpsGrant.layerMemory([["p-manager", "prod"]]))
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

  describe("Rpc", () => {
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
        const viaText = yield* rpcClient(Policy.limit(manager, ["swaps:respond"]))
        const denied = yield* Effect.flip(viaText.ApproveSwap({ id: "s-2" }))
        assert.strictEqual(denied._tag, "PermissionDenied")
        if (denied._tag === "PermissionDenied") assert.strictEqual(denied.reason, "Limit")
      }))

    it.effect("fails to start when an RPC is not covered", () =>
      Effect.gen(function*() {
        const Unannotated = RpcGroup.make(Rpc.make("Ping", { success: Schema.String })).middleware(RpcAuthorize)
        assert.deepStrictEqual(PermissionMiddleware.validate(RpcAuthorize, Unannotated), [
          "Ping has no required action; annotate it with an action or Policy.Public"
        ])
        const exit = yield* Effect.exit(
          PermissionMiddleware.layer(RpcAuthorize, [SwapRpcs, Unannotated]).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(exit))
      }))
  })

  describe("custom errors", () => {
    class SignInRequired extends Schema.TaggedError<SignInRequired, { readonly brand: unique symbol }>()(
      "SignInRequired",
      {},
      { httpApiStatus: 401 }
    ) {}
    class NotAllowed extends Schema.TaggedError<NotAllowed, { readonly brand: unique symbol }>()(
      "NotAllowed",
      { userId: Schema.String },
      { httpApiStatus: 403 }
    ) {}
    class Unavailable extends Schema.TaggedError<Unavailable, { readonly brand: unique symbol }>()(
      "Unavailable",
      {},
      { httpApiStatus: 503 }
    ) {}

    const mapError = (error: PermissionError.PermissionError, principal: Principal.Principal<Member>) => {
      switch (error._tag) {
        case "Unauthenticated":
          return SignInRequired.make({})
        case "PermissionDenied":
          return NotAllowed.make({ userId: Principal.isAuthenticated(principal) ? principal.subject.id : "" })
        case "PermissionUnavailable":
          return Unavailable.make({})
      }
    }

    class CustomAuthorize extends PermissionMiddleware.HttpApi<CustomAuthorize>()("test/CustomAuthorize", Policy, {
      error: [SignInRequired, NotAllowed, Unavailable]
    }) {}
    const CustomApi = HttpApi.make("custom").add(
      HttpApiGroup.make("units").add(
        HttpApiEndpoint.get("update", "/update", { success: Schema.String })
          .annotate(Policy.Required, "units:update"),
        HttpApiEndpoint.get("read", "/read", { success: Schema.String, error: PermissionError.PermissionDenied })
          .annotate(Policy.Required, "units:read")
      ).middleware(CustomAuthorize).middleware(Authentication)
    )
    const client = (principal: Principal.Principal<Member>, policy = PolicyLayer) =>
      HttpApiTest.groups(CustomApi, ["units"]).pipe(
        Effect.provide([
          HttpApiBuilder.group(CustomApi, "units", (handlers) =>
            handlers
              .handle("update", () => Effect.succeed("updated"))
              .handle(
                "read",
                () => Effect.fail(PermissionError.PermissionDenied.make({ action: "handler", reason: "Forbidden" }))
              )).pipe(
              Layer.provideMerge(PermissionMiddleware.layer(CustomAuthorize, CustomApi, { mapError })),
              Layer.provide(policy)
            ),
          TestServices
        ]),
        Effect.provideService(
          Authentication,
          (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
        )
      )

    it.effect("answers HttpApi denials with the app's own errors", () =>
      Effect.gen(function*() {
        const guest = yield* client(Principal.guest)
        assert.strictEqual((yield* Effect.flip(guest.units.update()))._tag, "SignInRequired")

        const denied = yield* client(nurse).pipe(Effect.flatMap((client) => Effect.flip(client.units.update())))
        assert.deepStrictEqual(denied, NotAllowed.make({ userId: nurse.subject.id }))
      }))

    it.effect("maps a check that couldn't be made", () =>
      Effect.gen(function*() {
        const broken = Layer.succeed(Authorizer.Authorizer, {
          check: () => Effect.fail(PermissionError.PermissionUnavailable.make({})),
          plan: () => Effect.fail(PermissionError.PermissionUnavailable.make({}))
        }).pipe(Policy.fromAuthorizer)
        const { units } = yield* client(manager, broken)
        assert.strictEqual((yield* Effect.flip(units.update()))._tag, "Unavailable")
      }))

    it.effect("leaves a handler's own permission error alone", () =>
      Effect.gen(function*() {
        const { units } = yield* client(manager)
        const error = yield* Effect.flip(units.read())
        assert.deepStrictEqual(error, PermissionError.PermissionDenied.make({ action: "handler", reason: "Forbidden" }))
      }))

    it.effect("answers RPC denials with the app's own errors", () =>
      Effect.gen(function*() {
        class CustomRpcAuthorize
          extends PermissionMiddleware.Rpc<CustomRpcAuthorize>()("test/CustomRpcAuthorize", Policy, {
            error: Schema.Union([SignInRequired, NotAllowed, Unavailable])
          })
        {}
        const Rpcs = RpcGroup.make(
          Rpc.make("UpdateUnit", { success: Schema.String }).annotate(Policy.Required, "units:update")
        ).middleware(CustomRpcAuthorize).middleware(RpcAuthentication)
        const error = yield* RpcTest.makeClient(Rpcs).pipe(
          Effect.flatMap((client) => Effect.flip(client.UpdateUnit())),
          Effect.provide([
            Rpcs.toLayer({ UpdateUnit: () => Effect.succeed("updated") }),
            PermissionMiddleware.layer(CustomRpcAuthorize, Rpcs, { mapError }).pipe(Layer.provide(PolicyLayer))
          ]),
          Effect.provideService(
            RpcAuthentication,
            (effect) => Effect.provideService(effect, CurrentPrincipal, nurse)
          )
        )
        assert.deepStrictEqual(error, NotAllowed.make({ userId: nurse.subject.id }))
      }))
  })

  describe("unannotated endpoints", () => {
    const PartlyMoved = HttpApi.make("partly").add(
      HttpApiGroup.make("units").add(
        HttpApiEndpoint.get("update", "/update", { success: Schema.String }).annotate(Policy.Required, "units:update"),
        HttpApiEndpoint.get("old", "/old", { success: Schema.String })
      ).middleware(Authorize).middleware(Authentication)
    )

    it.effect("lets a listed endpoint through and still checks the others", () =>
      Effect.gen(function*() {
        const { units } = yield* HttpApiTest.groups(PartlyMoved, ["units"]).pipe(
          Effect.provide([
            HttpApiBuilder.group(PartlyMoved, "units", (handlers) =>
              handlers
                .handle("update", () => Effect.succeed("updated"))
                .handle("old", () => Effect.succeed("old"))).pipe(
                Layer.provideMerge(PermissionMiddleware.layer(Authorize, PartlyMoved, { unannotated: ["units.old"] })),
                Layer.provide(PolicyLayer)
              ),
            TestServices
          ]),
          Effect.provideService(
            Authentication,
            (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, nurse)
          )
        )
        const old = yield* units.old()
        assert.strictEqual(old, "old")
        const error = yield* Effect.flip(units.update())
        assert.strictEqual(error._tag, "PermissionDenied")
      }))

    it("reports endpoints missing from the list and entries it no longer needs", () => {
      assert.deepStrictEqual(PermissionMiddleware.validate(Authorize, PartlyMoved, { unannotated: ["units.old"] }), [])
      assert.deepStrictEqual(PermissionMiddleware.validate(Authorize, PartlyMoved), [
        "units.old has no required action; annotate it with an action or Policy.Public"
      ])
      assert.deepStrictEqual(
        PermissionMiddleware.validate(Authorize, PartlyMoved, {
          unannotated: ["units.old", "units.update", "units.gone" as "units.old"]
        }),
        [
          "units.update is listed in `unannotated` but is annotated with \"units:update\"; remove it from the list",
          "units.gone is listed in `unannotated` but doesn't exist; remove it from the list"
        ]
      )
      assert.deepStrictEqual(PermissionMiddleware.validate(Authorize, Api, { unannotated: ["units.health"] }), [
        "units.health is listed in `unannotated` but is annotated with Policy.Public; remove it from the list"
      ])
    })

    it("rejects a name shared by endpoints of two APIs", () => {
      assert.deepStrictEqual(
        PermissionMiddleware.validate(Authorize, [PartlyMoved, PartlyMoved], { unannotated: ["units.old"] }),
        ["units.old is listed in `unannotated` but names 2 endpoints; annotate them instead"]
      )
    })

    it.effect("covers RPCs the same way", () =>
      Effect.gen(function*() {
        const Rpcs = RpcGroup.make(
          Rpc.make("UpdateUnit", { success: Schema.String }).annotate(Policy.Required, "units:update"),
          Rpc.make("Old", { success: Schema.String })
        ).middleware(RpcAuthorize).middleware(RpcAuthentication)
        assert.deepStrictEqual(
          PermissionMiddleware.validate(RpcAuthorize, Rpcs, { unannotated: ["Old", "UpdateUnit"] }),
          [
            "UpdateUnit is listed in `unannotated` but is annotated with \"units:update\"; remove it from the list"
          ]
        )
        const client = yield* RpcTest.makeClient(Rpcs).pipe(
          Effect.provide([
            Rpcs.toLayer({ UpdateUnit: () => Effect.succeed("updated"), Old: () => Effect.succeed("old") }),
            PermissionMiddleware.layer(RpcAuthorize, Rpcs, { unannotated: ["Old"] }).pipe(Layer.provide(PolicyLayer))
          ]),
          Effect.provideService(
            RpcAuthentication,
            (effect) => Effect.provideService(effect, CurrentPrincipal, nurse)
          )
        )
        const old = yield* client.Old()
        assert.strictEqual(old, "old")
        const error = yield* Effect.flip(client.UpdateUnit())
        assert.strictEqual(error._tag, "PermissionDenied")
      }))
  })

  describe("inspection", () => {
    it("describes HttpApi endpoints and formats them alongside actions and aliases", () => {
      const map = PermissionMiddleware.describe(Authorize, Api)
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
      const map = PermissionMiddleware.describe(RpcAuthorize, [SwapRpcs, Unannotated])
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

    it.effect("rejects unrecognized middleware classes, empty targets, and mismatched targets", () =>
      Effect.gen(function*() {
        assert.throws(
          () => PermissionMiddleware.validate(Authentication as any, Api),
          /PermissionMiddleware\.validate/
        )
        assert.throws(
          () => PermissionMiddleware.describe(Authentication as any, Api),
          /PermissionMiddleware\.describe/
        )
        assert.throws(
          () => (PermissionMiddleware.layer as (middleware: unknown, target: unknown) => unknown)(Authentication, Api),
          /PermissionMiddleware\.layer/
        )
        assert.throws(
          () => PermissionMiddleware.validate(Authorize, SwapRpcs as any),
          /PermissionMiddleware\.validate: expected an HttpApi/
        )
        assert.throws(
          () => PermissionMiddleware.describe(RpcAuthorize, Api as any),
          /PermissionMiddleware\.describe: expected an RpcGroup/
        )
        assert.throws(
          () => PermissionMiddleware.layer(Authorize, SwapRpcs as any),
          /PermissionMiddleware\.layer: expected an HttpApi/
        )
        assert.throws(
          () =>
            PermissionMiddleware.validate(RpcAuthorize, { requests: new Map(), annotations: Context.empty() } as any),
          /PermissionMiddleware\.validate: expected an RpcGroup/
        )

        assert.deepStrictEqual(PermissionMiddleware.validate(Authorize, []), [
          "expected at least one HttpApi to validate"
        ])
        assert.deepStrictEqual(PermissionMiddleware.validate(RpcAuthorize, []), [
          "expected at least one RpcGroup to validate"
        ])

        const emptyHttpExit = yield* Effect.exit(
          PermissionMiddleware.layer(Authorize, []).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(emptyHttpExit))

        const emptyRpcExit = yield* Effect.exit(
          PermissionMiddleware.layer(RpcAuthorize, []).pipe(
            Layer.build,
            Effect.provide(Authorizer.layerDenyAll.pipe(Policy.fromAuthorizer)),
            Effect.scoped
          )
        )
        assert.isTrue(Exit.hasDies(emptyRpcExit))
      }))

    it.effect("works when Policy is wrapped with object spread", () =>
      Effect.gen(function*() {
        const WrappedPolicyLayer = Layer.effect(
          Policy,
          Policy.pipe(Effect.map((policy) => ({ ...policy })))
        ).pipe(Layer.provide(PolicyLayer))

        const wrappedClient = (principal: Principal.Principal<Member>) =>
          HttpApiTest.groups(Api, ["units"]).pipe(
            Effect.provide([
              UnitsLive.pipe(Layer.provideMerge(HttpAuthLayer), Layer.provide(WrappedPolicyLayer)),
              TestServices
            ]),
            Effect.provideService(
              Authentication,
              (httpEffect) => Effect.provideService(httpEffect, CurrentPrincipal, principal)
            )
          )

        const guestError = yield* Effect.flip(
          wrappedClient(Principal.guest).pipe(Effect.flatMap((c) => c.units.list()))
        )
        assert.strictEqual(guestError._tag, "Unauthenticated")

        const nurseUnits = yield* wrappedClient(nurse).pipe(Effect.flatMap((c) => c.units.list()))
        assert.deepStrictEqual(nurseUnits.map((unit) => unit.id), ["u-1", "u-2"])
      }))

    it.effect("works when Policy is supplied as a structural stub", () =>
      Effect.gen(function*() {
        const stubPolicy: Policy["Service"] = {
          authenticated: Effect.fail(PermissionError.Unauthenticated.make({})),
          can: (() => Effect.succeed(false)) as any,
          decide: ((action: string) => Effect.succeed(Authorizer.deny(action, "NoPermission"))) as any,
          explain: ((action: string) =>
            Effect.succeed({
              decision: Authorizer.deny(action, "NoPermission"),
              source: "authorizer" as const
            })) as any,
          preflight: () => Effect.succeed(false),
          allowed: Effect.succeed([]),
          allowedOn: (() => Effect.succeed([])) as any,
          allowedOnEach: (() => Effect.succeed([])) as any,
          requirePreflight: (action) =>
            Effect.fail(PermissionError.PermissionDenied.make({ action, reason: "NoPermission" })),
          require:
            ((action: string) =>
              Effect.fail(PermissionError.PermissionDenied.make({ action, reason: "NoPermission" }))) as any,
          guard:
            ((action: string) => () =>
              Effect.fail(PermissionError.PermissionDenied.make({ action, reason: "NoPermission" }))) as any,
          filter: (() => Effect.succeed([])) as any,
          requireAll: (() => Effect.succeed([])) as any,
          watch: (() => Effect.succeed([])) as any,
          plan: () => Effect.succeed(Condition.never),
          planDecision: (action) => Effect.succeed(Authorizer.deny(action, "Limit"))
        }

        const StubRpcLayer = Layer.mergeAll(
          SwapsLive,
          PermissionMiddleware.layer(RpcAuthorize, SwapRpcs),
          Layer.succeed(RpcAuthentication, (effect) => Effect.provideService(effect, CurrentPrincipal, manager))
        ).pipe(Layer.provide(Layer.succeed(Policy, stubPolicy)))

        const stubError = yield* Effect.gen(function*() {
          const client = yield* RpcTest.makeClient(SwapRpcs)
          return yield* Effect.flip(client.ApproveSwap({ id: "s-2" }))
        }).pipe(Effect.provide(StubRpcLayer), Effect.scoped)

        assert.strictEqual(stubError._tag, "PermissionDenied")
        if (stubError._tag === "PermissionDenied") {
          assert.strictEqual(stubError.reason, "Limit")
        }
      }))
  })
})
