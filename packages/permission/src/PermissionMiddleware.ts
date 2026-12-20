/**
 * Enforces permission rules at HttpApi endpoints and at RPCs.
 *
 * Declare an ordinary `HttpApiMiddleware` or `RpcMiddleware` that requires the
 * application's principal, provides the `Authorizer` to handlers, and fails
 * with the permission errors: 401 for guests, 403 for callers who aren't
 * allowed, and 503 when a decision can't be made. Annotate each endpoint,
 * group, or RPC with the action it requires using `Policy.Required`, or
 * with `Permission.Public`. {@link layerHttpApi} and {@link layerRpc}
 * implement the middleware. Handlers may fail with the middleware's errors,
 * so `Policy.require` and `Policy.guard` work inside them.
 *
 * **Details**
 *
 * For resource-bound actions, the middleware runs before the handler has
 * loaded anything, so it asks whether the principal could perform the action
 * on any resource; checks on a specific resource belong in the handler. For
 * resource-less actions, the middleware evaluates the rule completely.
 *
 * **Gotchas**
 *
 * - HttpApi middleware must declare `error: PermissionError.errors`, the list,
 *   so each error keeps its status. RPC middleware takes one schema, so it
 *   declares `error: PermissionError.PermissionError`.
 * - RPC middleware only sees the RPC's own annotations. Push group-level
 *   annotations down with `RpcGroup.annotateRpcs`.
 *
 * **Example** (Declaring the authorization middleware)
 *
 * ```ts
 * import { HttpApiMiddleware } from "effect/http-api"
 * import { type Authorizer, PermissionError } from "@jpowersdev/effect-permission"
 * import { RpcMiddleware } from "effect/rpc"
 *
 * class Authorize extends HttpApiMiddleware.Service<
 *   Authorize,
 *   {
 *     requires: CurrentPrincipal
 *     provides: Authorizer.Authorizer
 *   }
 * >()("app/Authorize", {
 *   error: PermissionError.errors
 * }) {}
 *
 * class RpcAuthorize extends RpcMiddleware.Service<
 *   RpcAuthorize,
 *   {
 *     requires: CurrentPrincipal
 *     provides: Authorizer.Authorizer
 *   }
 * >()("app/RpcAuthorize", {
 *   error: PermissionError.PermissionError
 * }) {}
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as HttpApi from "effect/http-api/HttpApi"
import type * as HttpApiGroup from "effect/http-api/HttpApiGroup"
import type * as HttpApiMiddleware from "effect/http-api/HttpApiMiddleware"
import * as Layer from "effect/Layer"
import type * as Rpc from "effect/rpc/Rpc"
import type * as RpcGroup from "effect/rpc/RpcGroup"
import type * as RpcMiddleware from "effect/rpc/RpcMiddleware"
import * as Authorizer from "./Authorizer.ts"
import * as Permission from "./Permission.ts"
import * as PermissionError from "./PermissionError.ts"
import * as PermissionMap from "./PermissionMap.ts"

type Required = string | Permission.Public | undefined

// The problems with one endpoint or RPC, once its required action is known
const problemsOf = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  middleware: Context.Key<any, any>,
  label: string,
  required: Required,
  guarded: boolean
): ReadonlyArray<string> => {
  if (required === undefined) {
    return [`${label} has no required action; annotate it with an action or Permission.Public`]
  }
  if (required === Permission.Public) return []
  const problems: Array<string> = []
  if (!policy.actions.has(required)) problems.push(`${label} requires the unknown action "${required}"`)
  if (!guarded) problems.push(`${label} requires "${required}" but is not guarded by ${middleware.key}`)
  return problems
}

// Both middleware make the same decision; only where the annotation lives differs
const enforce = <I, A, Id extends string, U extends Permission.Any, Aliases extends string, X, E, R>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  authorizer: Authorizer.Authorizer["Service"],
  label: string,
  required: Required,
  effect: Effect.Effect<X, E, R>
): Effect.Effect<
  X,
  E | PermissionError.Unauthenticated | PermissionError.PermissionDenied | PermissionError.PermissionUnavailable,
  Exclude<R, Authorizer.Authorizer> | I
> =>
  Effect.gen(function*() {
    const handler = Effect.provideService(effect, Authorizer.Authorizer, authorizer)
    if (required === Permission.Public) return yield* handler
    if (required === undefined) {
      return yield* PermissionError.PermissionDenied.make({ action: label, reason: "NoPermission" })
    }
    const principal = yield* policy.principal
    const decision = yield* authorizer.plan({ principal, action: required })
    if (decision._tag === "Deny") {
      return yield* Authorizer.toError(decision)
    }
    if (decision.action !== required) {
      yield* Effect.logError("Authorizer allowed a different action than required by middleware", {
        expectedAction: required,
        actualAction: decision.action
      })
      return yield* PermissionError.PermissionUnavailable.make()
    }
    if (decision.view !== undefined) {
      yield* Effect.logError("Authorizer selected a view on a middleware plan decision", {
        action: required,
        view: decision.view
      })
      return yield* PermissionError.PermissionUnavailable.make()
    }
    return yield* handler
  })

const make = <Self>(
  name: string,
  middleware: Context.Key<Self, any>,
  validate: (() => ReadonlyArray<string>) | undefined,
  implement: (authorizer: Authorizer.Authorizer["Service"]) => unknown
): Layer.Layer<Self, never, Authorizer.Authorizer> =>
  Layer.effect(
    middleware,
    Effect.gen(function*() {
      const problems = validate?.() ?? []
      if (problems.length > 0) {
        return yield* Effect.die(new Error(`PermissionMiddleware.${name}:\n  ${Arr.join(problems, "\n  ")}`))
      }
      const authorizer = yield* Authorizer.Authorizer
      return implement(authorizer) as any
    })
  )

// -----------------------------------------------------------------------------
// HttpApi
// -----------------------------------------------------------------------------

const requiredFor = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  endpoint: Context.Context<never>,
  group: Context.Context<never>
): Required => Context.getOrUndefined(endpoint, policy.Required) ?? Context.getOrUndefined(group, policy.Required)

/**
 * Lists the configuration problems of one or more `HttpApi`s: endpoints with
 * no `Policy.Required` annotation, endpoints that require an action but
 * are not guarded by the middleware, and endpoints that require an unknown
 * action.
 *
 * **Gotchas**
 *
 * Annotations on the whole `HttpApi` never reach middleware, so they are
 * reported as missing.
 *
 * @stability experimental
 * @category validation
 * @since 0.1.0
 */
export const validateHttpApi = <
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  ApiId extends string,
  Groups extends HttpApiGroup.Constraint
>(
  middleware: Context.Key<any, any>,
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  api: HttpApi.HttpApi<ApiId, Groups> | ReadonlyArray<HttpApi.HttpApi<any, any>>
): ReadonlyArray<string> => {
  const apis = Arr.ensure(api)
  const problems: Array<string> = []
  for (const current of apis) {
    HttpApi.reflect(current, {
      onGroup() {},
      onEndpoint({ endpoint, group, mergedAnnotations, middleware: guards }) {
        const label = `${group.identifier}.${endpoint.identifier}`
        const required = requiredFor(policy, endpoint.annotations, group.annotations)
        if (required === undefined && Context.getOrUndefined(mergedAnnotations, policy.Required) !== undefined) {
          problems.push(
            `${label} is annotated on the HttpApi, which middleware never sees; annotate the group or endpoint`
          )
          return
        }
        problems.push(
          ...problemsOf(
            policy,
            middleware,
            label,
            required,
            guards.has(middleware as HttpApiMiddleware.AnyService)
          )
        )
      }
    })
  }
  return problems
}

const toRequiredValue = (required: Required): string | null =>
  required === undefined ? null : required === Permission.Public ? "Public" : required

/**
 * Builds a {@link PermissionMap.PermissionMap} for one or more `HttpApi`s,
 * combining every endpoint's method, path, and required action with the
 * application's declared actions and aliases.
 *
 * **When to use**
 *
 * Use to print or export an HTTP API's declared endpoints and rules, passing
 * the returned map to `PermissionMap.format(map, { format: "markdown" })` (or
 * `"text"` / `"json"`).
 *
 * @stability experimental
 * @category inspection
 * @since 0.1.0
 */
export const describeHttpApi = <
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  ApiId extends string,
  Groups extends HttpApiGroup.Constraint
>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  api: HttpApi.HttpApi<ApiId, Groups> | ReadonlyArray<HttpApi.HttpApi<any, any>>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
    readonly middleware?: Context.Key<any, any> | undefined
  }
): PermissionMap.PermissionMap => {
  const apis = Arr.ensure(api)
  const endpoints: Array<PermissionMap.EndpointDescription> = []
  for (const current of apis) {
    HttpApi.reflect(current, {
      onGroup() {},
      onEndpoint({ endpoint, group, middleware: guards }) {
        const required = requiredFor(policy, endpoint.annotations, group.annotations)
        endpoints.push({
          api: current.identifier,
          group: group.identifier,
          endpoint: endpoint.identifier,
          method: endpoint.method,
          path: endpoint.path,
          required: toRequiredValue(required),
          ...(options?.middleware === undefined
            ? {}
            : { guarded: guards.has(options.middleware as HttpApiMiddleware.AnyService) })
        })
      }
    })
  }
  return PermissionMap.describe(policy, {
    app: options?.app,
    description: options?.description,
    endpoints
  })
}

/**
 * Implements an authorization middleware for HttpApi endpoints.
 *
 * **Details**
 *
 * For each request the middleware reads the action the endpoint or its group
 * requires, lets `Permission.Public` endpoints through, and asks the
 * authorizer whether the principal may perform the action. An endpoint with no
 * annotation is denied. Allowed requests run with the `Authorizer` provided,
 * so declare `provides: Authorizer.Authorizer` on the middleware.
 *
 * With `api`, building the layer fails with a defect listing every
 * configuration problem found by {@link validateHttpApi} across one or more
 * `HttpApi` definitions.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerHttpApi = <
  Self,
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  ApiId extends string = string,
  Groups extends HttpApiGroup.Constraint = never
>(
  middleware: Context.Key<Self, any>,
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  options?: {
    readonly api?: HttpApi.HttpApi<ApiId, Groups> | ReadonlyArray<HttpApi.HttpApi<any, any>> | undefined
  }
): Layer.Layer<Self, never, Authorizer.Authorizer> => {
  const api = options?.api
  return make(
    "layerHttpApi",
    middleware,
    api === undefined ? undefined : () => validateHttpApi(middleware, policy, api),
    (authorizer): HttpApiMiddleware.HttpApiMiddleware<Authorizer.Authorizer, any, I> =>
    (httpEffect, { endpoint, group }) =>
      enforce(
        policy,
        authorizer,
        `${group.identifier}.${endpoint.identifier}`,
        requiredFor(policy, endpoint.annotations, group.annotations),
        httpEffect
      )
  )
}

// -----------------------------------------------------------------------------
// Rpc
// -----------------------------------------------------------------------------

/**
 * Lists the configuration problems of one or more RPC groups: RPCs with no
 * `Policy.Required` annotation, RPCs that require an action but are not
 * guarded by the middleware, and RPCs that require an unknown action.
 *
 * @stability experimental
 * @category validation
 * @since 0.1.0
 */
export const validateRpc = <
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  Rpcs extends Rpc.Any
>(
  middleware: Context.Key<any, any>,
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  group: RpcGroup.RpcGroup<Rpcs> | ReadonlyArray<RpcGroup.RpcGroup<any>>
): ReadonlyArray<string> => {
  const groups = Arr.ensure(group)
  return Arr.flatMap(
    groups,
    (current) =>
      Arr.flatMap(Array.from(current.requests.values() as Iterable<Rpc.AnyWithProps>), (rpc) =>
        problemsOf(
          policy,
          middleware,
          rpc._tag,
          Context.getOrUndefined(rpc.annotations, policy.Required),
          rpc.middlewares.has(middleware as RpcMiddleware.AnyServiceWithProps)
        ))
  )
}

/**
 * Builds a {@link PermissionMap.PermissionMap} for one or more `RpcGroup`s,
 * combining every RPC's required action with the application's declared
 * actions and aliases.
 *
 * **When to use**
 *
 * Use to print or export an RPC server's declared procedures and rules,
 * passing the returned map to `PermissionMap.format(map, { format: "markdown" })`
 * (or `"text"` / `"json"`).
 *
 * @stability experimental
 * @category inspection
 * @since 0.1.0
 */
export const describeRpc = <
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  Rpcs extends Rpc.Any
>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  group: RpcGroup.RpcGroup<Rpcs> | ReadonlyArray<RpcGroup.RpcGroup<any>>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
    readonly middleware?: Context.Key<any, any> | undefined
  }
): PermissionMap.PermissionMap => {
  const groups = Arr.ensure(group)
  const rpcs: Array<PermissionMap.RpcDescription> = Arr.flatMap(
    groups,
    (current) =>
      Arr.map(Array.from(current.requests.values() as Iterable<Rpc.AnyWithProps>), (rpc) => {
        const required = Context.getOrUndefined(rpc.annotations, policy.Required)
        return {
          rpc: rpc._tag,
          required: toRequiredValue(required),
          ...(options?.middleware === undefined
            ? {}
            : { guarded: rpc.middlewares.has(options.middleware as RpcMiddleware.AnyServiceWithProps) })
        }
      })
  )
  return PermissionMap.describe(policy, {
    app: options?.app,
    description: options?.description,
    rpcs
  })
}

/**
 * Implements an authorization middleware for RPCs.
 *
 * **Details**
 *
 * For each request the middleware reads the action the RPC requires, lets
 * `Permission.Public` RPCs through, and asks the authorizer whether the
 * principal may perform the action. An RPC with no annotation is denied.
 * Allowed requests run with the `Authorizer` provided, so declare
 * `provides: Authorizer.Authorizer` on the middleware.
 *
 * With `group`, building the layer fails with a defect listing every
 * configuration problem found by {@link validateRpc} across one or more RPC
 * groups.
 *
 * @stability experimental
 * @category layers
 * @since 0.1.0
 */
export const layerRpc = <
  Self,
  I,
  A,
  Id extends string,
  U extends Permission.Any,
  Aliases extends string,
  Rpcs extends Rpc.Any = never
>(
  middleware: Context.Key<Self, any>,
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  options?: {
    readonly group?: RpcGroup.RpcGroup<Rpcs> | ReadonlyArray<RpcGroup.RpcGroup<any>> | undefined
  }
): Layer.Layer<Self, never, Authorizer.Authorizer> => {
  const group = options?.group
  return make(
    "layerRpc",
    middleware,
    group === undefined ? undefined : () => validateRpc(middleware, policy, group),
    (authorizer): RpcMiddleware.RpcMiddleware<Authorizer.Authorizer, PermissionError.PermissionError, I> =>
    (effect, { rpc }) =>
      enforce(
        policy,
        authorizer,
        rpc._tag,
        Context.getOrUndefined(rpc.annotations, policy.Required),
        effect
      )
  )
}
