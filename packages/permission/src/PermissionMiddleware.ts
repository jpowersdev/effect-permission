/**
 * Enforces permission rules at HttpApi endpoints and at RPCs.
 *
 * Declare an authorization middleware class with {@link HttpApi} or {@link Rpc}
 * bound to your policy service: it automatically requires your principal
 * service and registers the permission errors with their HTTP statuses (401,
 * 403, 503) or RPC error schema. Annotate each endpoint, group, or RPC with
 * the action it requires using `Policy.Required`, or with `Policy.Public`.
 * Implement the middleware with {@link layer}, which requires your policy
 * service and validates coverage at startup.
 *
 * **Details**
 *
 * For resource-bound actions, the middleware runs before the handler has
 * loaded anything, so it asks whether the principal could perform the action
 * on any resource; checks on a specific resource belong in the handler or
 * domain service via `yield* Policy`. For capability actions, the middleware
 * evaluates the rule completely.
 *
 * **Gotchas**
 *
 * - Annotations on the whole `HttpApi` never reach middleware, so they are
 *   reported as missing by {@link validate} and {@link layer}. Annotate groups
 *   or endpoints instead.
 * - RPC middleware only sees the RPC's own annotations. Push group-level
 *   annotations down with `RpcGroup.annotateRpcs`.
 *
 * **Example** (Declaring and wiring authorization middleware)
 *
 * ```ts
 * import { Layer } from "effect"
 * import { PermissionMiddleware } from "@jpowersdev/effect-permission"
 *
 * class Authorize extends PermissionMiddleware.HttpApi<Authorize>()(
 *   "app/Authorize",
 *   Policy
 * ) {}
 *
 * class RpcAuthorize extends PermissionMiddleware.Rpc<RpcAuthorize>()(
 *   "app/RpcAuthorize",
 *   Policy
 * ) {}
 *
 * const AuthorizeLive = PermissionMiddleware.layer(Authorize, Api).pipe(
 *   Layer.provide(Policy.layer)
 * )
 *
 * const RpcAuthorizeLive = PermissionMiddleware.layer(RpcAuthorize, RpcEndpoints).pipe(
 *   Layer.provide(Policy.layer)
 * )
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as HttpApiMod from "effect/http-api/HttpApi"
import type * as HttpApiEndpoint from "effect/http-api/HttpApiEndpoint"
import type * as HttpApiGroup from "effect/http-api/HttpApiGroup"
import * as HttpApiMiddleware from "effect/http-api/HttpApiMiddleware"
import * as Layer from "effect/Layer"
import * as Predicate from "effect/Predicate"
import type * as RpcMod from "effect/rpc/Rpc"
import type * as RpcGroup from "effect/rpc/RpcGroup"
import * as RpcMiddleware from "effect/rpc/RpcMiddleware"
import type * as Schema from "effect/Schema"
import type { unhandled } from "effect/Types"
import * as Authorizer from "./Authorizer.ts"
import * as Permission from "./Permission.ts"
import * as PermissionError from "./PermissionError.ts"
import * as PermissionMap from "./PermissionMap.ts"

const HttpApiTypeId = "~@jpowersdev/effect-permission/PermissionMiddleware/HttpApi" as const
const RpcTypeId = "~@jpowersdev/effect-permission/PermissionMiddleware/Rpc" as const

const HttpApiErrors: readonly [
  typeof PermissionError.Unauthenticated,
  typeof PermissionError.PermissionDenied,
  typeof PermissionError.PermissionUnavailable
] = [
  PermissionError.Unauthenticated,
  PermissionError.PermissionDenied,
  PermissionError.PermissionUnavailable
]

type Required = string | Permission.Public | undefined

interface MiddlewarePolicy<P = any, I = any, Pr = any> extends Context.Key<P, Permission.Shape<I, any, any, any>> {
  readonly principal: Context.Key<I, Pr>
  readonly Required: Context.Reference<any>
  readonly Public: Permission.Public
  readonly actions: ReadonlyMap<string, Permission.Action>
  readonly aliases: ReadonlyMap<string, ReadonlyArray<string>>
}

/**
 * The service class shape produced by {@link HttpApi}.
 *
 * @stability experimental
 * @category models
 * @since 0.4.0
 */
export interface HttpApiService<Self, I = any, P = any, Pr = any> extends Context.Key<Self, any> {
  readonly [HttpApiTypeId]: typeof HttpApiTypeId
  readonly policy: MiddlewarePolicy<P, I, Pr>
}

/**
 * The service class shape produced by {@link Rpc}.
 *
 * @stability experimental
 * @category models
 * @since 0.4.0
 */
export interface RpcService<Self, I = any, P = any, Pr = any> extends Context.Key<Self, any> {
  readonly [RpcTypeId]: typeof RpcTypeId
  readonly policy: MiddlewarePolicy<P, I, Pr>
}

/**
 * The names of the endpoints of one or more `HttpApi`s, as
 * `"group.endpoint"`.
 *
 * @stability experimental
 * @category utility types
 * @since 0.16.0
 */
export type EndpointName<Api> = Api extends ReadonlyArray<infer Item> ? EndpointName<Item>
  : Api extends HttpApiMod.HttpApi<infer _Id, infer Groups>
    ? Groups extends HttpApiGroup.HttpApiGroup<infer Group, infer Endpoints, infer _TopLevel>
      ? `${Group}.${HttpApiEndpoint.Identifier<Endpoints>}`
    : never
  : never

/**
 * The names of the RPCs of one or more `RpcGroup`s.
 *
 * @stability experimental
 * @category utility types
 * @since 0.16.0
 */
export type RpcName<Group> = Group extends ReadonlyArray<infer Item> ? RpcName<Item>
  : Group extends RpcGroup.RpcGroup<infer Rpcs> ? RpcMod.Tag<Rpcs>
  : never

/**
 * The endpoints or RPCs that {@link layer} and {@link validate} accept without
 * a `Policy.Required` annotation.
 *
 * @stability experimental
 * @category models
 * @since 0.16.0
 */
export interface CoverageOptions<out Name extends string> {
  readonly unannotated?: ReadonlyArray<Name> | undefined
}

type MapError<Pr, E> = (error: PermissionError.PermissionError, principal: Pr) => E

/**
 * The options of {@link layer}. `mapError` is required when the middleware's
 * errors don't include every `PermissionError`.
 *
 * @stability experimental
 * @category models
 * @since 0.16.0
 */
export type LayerOptions<Pr, E, Name extends string> = [PermissionError.PermissionError] extends [E]
  ? readonly [options?: CoverageOptions<Name> & { readonly mapError?: MapError<Pr, E> | undefined }]
  : readonly [options: CoverageOptions<Name> & { readonly mapError: MapError<Pr, E> }]

interface AnyLayerOptions extends CoverageOptions<string> {
  readonly mapError?: MapError<any, unhandled> | undefined
}

const isHttpApiService = (u: unknown): u is HttpApiService<any> =>
  Predicate.hasProperty(u, HttpApiTypeId) && u[HttpApiTypeId] === HttpApiTypeId

const isRpcService = (u: unknown): u is RpcService<any> =>
  Predicate.hasProperty(u, RpcTypeId) && u[RpcTypeId] === RpcTypeId

const isRpcGroup = (u: unknown): u is RpcGroup.RpcGroup<any> =>
  typeof u === "function" &&
  !HttpApiMod.isHttpApi(u) &&
  Predicate.hasProperty(u, "requests") &&
  u.requests instanceof Map &&
  Predicate.hasProperty(u, "annotations") &&
  Context.isContext(u.annotations) &&
  Predicate.hasProperty(u, "annotateRpcs") &&
  typeof u.annotateRpcs === "function" &&
  Predicate.hasProperty(u, "toLayer") &&
  typeof u.toLayer === "function"

const ensureHttpApis = (
  fn: string,
  api: HttpApiMod.HttpApi<any, any> | ReadonlyArray<HttpApiMod.HttpApi<any, any>>
): ReadonlyArray<HttpApiMod.HttpApi<any, any>> => {
  const apis = Arr.ensure(api)
  for (const current of apis) {
    if (!HttpApiMod.isHttpApi(current)) {
      throw new Error(`PermissionMiddleware.${fn}: expected an HttpApi (or array of HttpApis)`)
    }
  }
  return apis
}

const ensureRpcGroups = (
  fn: string,
  group: RpcGroup.RpcGroup<any> | ReadonlyArray<RpcGroup.RpcGroup<any>>
): ReadonlyArray<RpcGroup.RpcGroup<any>> => {
  const groups = Arr.ensure(group)
  for (const current of groups) {
    if (!isRpcGroup(current)) {
      throw new Error(`PermissionMiddleware.${fn}: expected an RpcGroup (or array of RpcGroups)`)
    }
  }
  return groups
}

/**
 * Creates an `HttpApiMiddleware.Service` class bound to `policy`.
 *
 * **Details**
 *
 * The generated middleware requires `policy.principal` and declares the
 * permission error schemas with their HTTP status codes (`401`, `403`, `503`).
 * Pass the subclass to {@link layer}, {@link validate}, or {@link describe}.
 *
 * To respond with your own errors, declare their schemas with `error` and
 * convert to them with the `mapError` option of {@link layer}.
 *
 * @see {@link Rpc}
 * @see {@link layer}
 * @stability experimental
 * @category constructors
 * @since 0.4.0
 */
export const HttpApi =
  <Self>() =>
  <
    const Id extends string,
    P,
    I,
    A,
    PId extends string,
    U extends Permission.Any,
    Aliases extends string,
    const Error extends Schema.Top | Arr.NonEmptyReadonlyArray<Schema.Top> = typeof HttpApiErrors
  >(
    id: Id,
    policy: Context.Key<P, Permission.Shape<I, A, PId, U>> & Permission.Policy<I, A, PId, U, Aliases>,
    options?: { readonly error?: Error | undefined }
  ):
    & HttpApiMiddleware.ServiceClass<
      Self,
      Id,
      {
        requires: I
        provides: never
        error: Error
        clientError: never
        requiredForClient: false
        security: never
      }
    >
    & {
      readonly [HttpApiTypeId]: typeof HttpApiTypeId
      readonly policy: Context.Key<P, Permission.Shape<I, A, PId, U>> & Permission.Policy<I, A, PId, U, Aliases>
    } =>
  {
    const Base = HttpApiMiddleware.Service<
      Self,
      {
        requires: I
      }
    >()(id, { error: (options?.error ?? HttpApiErrors) as Error })
    return Object.assign(Base, {
      [HttpApiTypeId]: HttpApiTypeId,
      policy
    })
  }

/**
 * Creates an `RpcMiddleware.Service` class bound to `policy`.
 *
 * **Details**
 *
 * The generated middleware requires `policy.principal` and declares
 * `PermissionError.PermissionError` as its error schema. Pass the subclass to
 * {@link layer}, {@link validate}, or {@link describe}.
 *
 * To respond with your own errors, declare their schema with `error` and
 * convert to them with the `mapError` option of {@link layer}.
 *
 * @see {@link HttpApi}
 * @see {@link layer}
 * @stability experimental
 * @category constructors
 * @since 0.4.0
 */
export const Rpc =
  <Self>() =>
  <
    const Id extends string,
    P,
    I,
    A,
    PId extends string,
    U extends Permission.Any,
    Aliases extends string,
    Error extends Schema.Top = typeof PermissionError.PermissionError
  >(
    id: Id,
    policy: Context.Key<P, Permission.Shape<I, A, PId, U>> & Permission.Policy<I, A, PId, U, Aliases>,
    options?: { readonly error?: Error | undefined }
  ):
    & RpcMiddleware.ServiceClass<
      Self,
      Id,
      never,
      Error,
      never,
      I,
      false
    >
    & {
      readonly [RpcTypeId]: typeof RpcTypeId
      readonly policy: Context.Key<P, Permission.Shape<I, A, PId, U>> & Permission.Policy<I, A, PId, U, Aliases>
    } =>
  {
    const Base = RpcMiddleware.Service<
      Self,
      {
        requires: I
      }
    >()(id, {
      error: (options?.error ?? PermissionError.PermissionError) as Error
    })
    return Object.assign(Base, {
      [RpcTypeId]: RpcTypeId,
      policy
    })
  }

// The problems with one endpoint or RPC, once its required action is known
const problemsOf = <P, I>(
  policy: MiddlewarePolicy<P, I>,
  middleware: Context.Key<any, any>,
  label: string,
  required: Required,
  guarded: boolean,
  unannotated: ReadonlyArray<string>
): ReadonlyArray<string> => {
  if (required === undefined) {
    if (Arr.contains(unannotated, label)) return []
    return [`${label} has no required action; annotate it with an action or Policy.Public`]
  }
  if (required === policy.Public) return []
  const problems: Array<string> = []
  if (!policy.actions.has(required)) problems.push(`${label} requires the unknown action "${required}"`)
  if (!guarded) problems.push(`${label} requires "${required}" but is not guarded by ${middleware.key}`)
  return problems
}

// An entry must name exactly one endpoint or RPC that still has no annotation,
// so the list can't hide a new one or outlive the one it was written for
const unannotatedProblems = <P, I>(
  policy: MiddlewarePolicy<P, I>,
  boundaries: ReadonlyArray<readonly [label: string, required: Required]>,
  unannotated: ReadonlyArray<string>
): ReadonlyArray<string> =>
  Arr.flatMap(Arr.dedupe(unannotated), (name) => {
    const entry = `${name} is listed in \`unannotated\``
    const matches = Arr.filter(boundaries, ([label]) => label === name)
    if (matches.length === 0) return [`${entry} but doesn't exist; remove it from the list`]
    if (matches.length > 1) return [`${entry} but names ${matches.length} endpoints; annotate them instead`]
    const required = matches[0][1]
    if (required === undefined) return []
    const annotation = required === policy.Public ? "Policy.Public" : `"${required}"`
    return [`${entry} but is annotated with ${annotation}; remove it from the list`]
  })

// Both middleware make the same decision; only where the annotation lives differs
const enforce = <P, I, X, E, R>(
  policyDef: MiddlewarePolicy<P, I>,
  policy: Permission.Shape<I, any, any, any>,
  label: string,
  required: Required,
  options: AnyLayerOptions | undefined,
  effect: Effect.Effect<X, E, R>
): Effect.Effect<X, E | PermissionError.PermissionError | unhandled, R | I> => {
  if (required === policyDef.Public) return effect
  if (required === undefined && options?.unannotated?.includes(label) === true) return effect
  const check = Effect.gen(function*() {
    if (required === undefined) {
      return yield* PermissionError.PermissionDenied.make({ action: label, reason: "NoPermission" })
    }
    const decision = yield* policy.planDecision(required)
    if (decision._tag === "Deny") {
      return yield* Authorizer.toError(decision)
    }
  })
  const mapError = options?.mapError
  const fail = (
    error: PermissionError.PermissionError
  ): Effect.Effect<never, PermissionError.PermissionError | unhandled, I> =>
    mapError === undefined
      ? Effect.fail(error)
      : Effect.flatMap(policyDef.principal, (principal) => Effect.fail(mapError(error, principal)))
  // Only the check's own failures are mapped, never the handler's
  return check.pipe(Effect.catch(fail), Effect.andThen(effect))
}

const makeLayer = <Self, P, I>(
  middleware: Context.Key<Self, any>,
  policyKey: MiddlewarePolicy<P, I>,
  validateFn: () => ReadonlyArray<string>,
  implement: (policy: Permission.Shape<I, any, any, any>) => unknown
): Layer.Layer<Self, never, P> =>
  Layer.effect(
    middleware,
    Effect.gen(function*() {
      const problems = validateFn()
      if (problems.length > 0) {
        return yield* Effect.die(new Error(`PermissionMiddleware.layer:\n  ${Arr.join(problems, "\n  ")}`))
      }
      const policy = yield* policyKey
      return implement(policy) as any
    })
  )

const requiredForHttp = <P, I>(
  policy: MiddlewarePolicy<P, I>,
  endpoint: Context.Context<never>,
  group: Context.Context<never>
): Required => Context.getOrUndefined(endpoint, policy.Required) ?? Context.getOrUndefined(group, policy.Required)

const toRequiredValue = <P, I>(
  policy: MiddlewarePolicy<P, I>,
  required: Required
): string | null => (required === undefined ? null : required === policy.Public ? "Public" : required)

const validateHttpApiImpl = (
  middleware: HttpApiService<any>,
  apis: ReadonlyArray<HttpApiMod.HttpApi<any, any>>,
  unannotated: ReadonlyArray<string> = []
): ReadonlyArray<string> => {
  if (apis.length === 0) {
    return ["expected at least one HttpApi to validate"]
  }
  const policy = middleware.policy
  const problems: Array<string> = []
  const boundaries: Array<readonly [label: string, required: Required]> = []
  for (const current of apis) {
    HttpApiMod.reflect(current, {
      onGroup() {},
      onEndpoint({ endpoint, group, mergedAnnotations, middleware: guards }) {
        const label = `${group.identifier}.${endpoint.identifier}`
        const required = requiredForHttp(policy, endpoint.annotations, group.annotations)
        boundaries.push([label, required])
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
            guards.has(middleware as unknown as HttpApiMiddleware.AnyService),
            unannotated
          )
        )
      }
    })
  }
  return [...problems, ...unannotatedProblems(policy, boundaries, unannotated)]
}

const validateRpcImpl = (
  middleware: RpcService<any>,
  groups: ReadonlyArray<RpcGroup.RpcGroup<any>>,
  unannotated: ReadonlyArray<string> = []
): ReadonlyArray<string> => {
  if (groups.length === 0) {
    return ["expected at least one RpcGroup to validate"]
  }
  const policy = middleware.policy
  const problems: Array<string> = []
  const boundaries: Array<readonly [label: string, required: Required]> = []
  for (const current of groups) {
    for (const rpc of current.requests.values() as Iterable<RpcMod.AnyWithProps>) {
      const required = Context.getOrUndefined(rpc.annotations, policy.Required) as Required
      boundaries.push([rpc._tag, required])
      problems.push(
        ...problemsOf(
          policy,
          middleware,
          rpc._tag,
          required,
          rpc.middlewares.has(middleware as unknown as RpcMiddleware.AnyServiceWithProps),
          unannotated
        )
      )
    }
  }
  return [...problems, ...unannotatedProblems(policy, boundaries, unannotated)]
}

const describeHttpApiImpl = (
  middleware: HttpApiService<any>,
  apis: ReadonlyArray<HttpApiMod.HttpApi<any, any>>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
  }
): PermissionMap.PermissionMap => {
  const policy = middleware.policy
  const endpoints: Array<PermissionMap.EndpointDescription> = []
  for (const current of apis) {
    HttpApiMod.reflect(current, {
      onGroup() {},
      onEndpoint({ endpoint, group, middleware: guards }) {
        const required = requiredForHttp(policy, endpoint.annotations, group.annotations)
        endpoints.push({
          api: current.identifier,
          group: group.identifier,
          endpoint: endpoint.identifier,
          method: endpoint.method,
          path: endpoint.path,
          required: toRequiredValue(policy, required),
          guarded: guards.has(middleware as unknown as HttpApiMiddleware.AnyService)
        })
      }
    })
  }
  return PermissionMap.describe(policy as unknown as Permission.Policy<any, any, any, any, any>, {
    app: options?.app,
    description: options?.description,
    endpoints
  })
}

const describeRpcImpl = (
  middleware: RpcService<any>,
  groups: ReadonlyArray<RpcGroup.RpcGroup<any>>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
  }
): PermissionMap.PermissionMap => {
  const policy = middleware.policy
  const rpcs: Array<PermissionMap.RpcDescription> = Arr.flatMap(
    groups,
    (current) =>
      Arr.map(Array.from(current.requests.values() as Iterable<RpcMod.AnyWithProps>), (rpc) => {
        const required = Context.getOrUndefined(rpc.annotations, policy.Required) as Required
        return {
          rpc: rpc._tag,
          required: toRequiredValue(policy, required),
          guarded: rpc.middlewares.has(middleware as unknown as RpcMiddleware.AnyServiceWithProps)
        }
      })
  )
  return PermissionMap.describe(policy as unknown as Permission.Policy<any, any, any, any, any>, {
    app: options?.app,
    description: options?.description,
    rpcs
  })
}

/**
 * Lists the configuration problems of one or more `HttpApi`s or `RpcGroup`s:
 * endpoints or RPCs with no `Policy.Required` annotation, those that require an
 * action but are not guarded by `middleware`, and those that require an unknown
 * action.
 *
 * **Details**
 *
 * Endpoints listed in `unannotated` may have no annotation. An entry is itself
 * a problem once its endpoint is annotated or no longer exists.
 *
 * **Gotchas**
 *
 * Annotations on the whole `HttpApi` never reach middleware, so they are
 * reported as missing. Passing an empty list reports a validation problem.
 *
 * @see {@link layer}
 * @see {@link describe}
 * @stability experimental
 * @category validation
 * @since 0.4.0
 */
export const validate: {
  <
    Self,
    I,
    const Api extends HttpApiMod.Constraint | ReadonlyArray<HttpApiMod.Constraint>
  >(
    middleware: HttpApiService<Self, I>,
    api: Api,
    options?: CoverageOptions<NoInfer<EndpointName<Api>>>
  ): ReadonlyArray<string>
  <
    Self,
    I,
    const Group extends RpcGroup.RpcGroup<any> | ReadonlyArray<RpcGroup.RpcGroup<any>>
  >(
    middleware: RpcService<Self, I>,
    group: Group,
    options?: CoverageOptions<NoInfer<RpcName<Group>>>
  ): ReadonlyArray<string>
} = (middleware: unknown, target: any, options?: CoverageOptions<string>): ReadonlyArray<string> => {
  if (isHttpApiService(middleware)) {
    return validateHttpApiImpl(middleware, ensureHttpApis("validate", target), options?.unannotated)
  }
  if (isRpcService(middleware)) {
    return validateRpcImpl(middleware, ensureRpcGroups("validate", target), options?.unannotated)
  }
  throw new Error(
    "PermissionMiddleware.validate: expected a middleware class created by PermissionMiddleware.HttpApi or PermissionMiddleware.Rpc"
  )
}

/**
 * Builds a {@link PermissionMap.PermissionMap} for one or more `HttpApi`s or
 * `RpcGroup`s, combining every endpoint or RPC's required action and guard
 * status with the middleware policy's declared actions and aliases.
 *
 * **When to use**
 *
 * Use to print or export an HTTP API or RPC server's declared boundaries and
 * rules, passing the returned map to
 * `PermissionMap.format(map, { format: "markdown" })` (or `"text"` / `"json"`).
 *
 * @see {@link validate}
 * @see {@link layer}
 * @stability experimental
 * @category inspection
 * @since 0.4.0
 */
export const describe: {
  <
    Self,
    I,
    ApiId extends string,
    Groups extends HttpApiGroup.Constraint
  >(
    middleware: HttpApiService<Self, I>,
    api: HttpApiMod.HttpApi<ApiId, Groups> | ReadonlyArray<HttpApiMod.HttpApi<any, any>>,
    options?: {
      readonly app?: string | undefined
      readonly description?: string | undefined
    }
  ): PermissionMap.PermissionMap
  <
    Self,
    I,
    Rpcs extends RpcMod.Any
  >(
    middleware: RpcService<Self, I>,
    group: RpcGroup.RpcGroup<Rpcs> | ReadonlyArray<RpcGroup.RpcGroup<any>>,
    options?: {
      readonly app?: string | undefined
      readonly description?: string | undefined
    }
  ): PermissionMap.PermissionMap
} = (
  middleware: unknown,
  target: any,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
  }
): PermissionMap.PermissionMap => {
  if (isHttpApiService(middleware)) {
    return describeHttpApiImpl(middleware, ensureHttpApis("describe", target), options)
  }
  if (isRpcService(middleware)) {
    return describeRpcImpl(middleware, ensureRpcGroups("describe", target), options)
  }
  throw new Error(
    "PermissionMiddleware.describe: expected a middleware class created by PermissionMiddleware.HttpApi or PermissionMiddleware.Rpc"
  )
}

const layerHttpApiImpl = <Self, I, P>(
  middleware: HttpApiService<Self, I, P>,
  apis: ReadonlyArray<HttpApiMod.HttpApi<any, any>>,
  options: AnyLayerOptions | undefined
): Layer.Layer<Self, never, P> => {
  const policyDef = middleware.policy
  return makeLayer(
    middleware,
    policyDef,
    () => validateHttpApiImpl(middleware, apis, options?.unannotated),
    (policy): HttpApiMiddleware.HttpApiMiddleware<never, any, I> => (httpEffect, { endpoint, group }) =>
      enforce(
        policyDef,
        policy,
        `${group.identifier}.${endpoint.identifier}`,
        requiredForHttp(policyDef, endpoint.annotations, group.annotations),
        options,
        httpEffect
      )
  )
}

const layerRpcImpl = <Self, I, P>(
  middleware: RpcService<Self, I, P>,
  groups: ReadonlyArray<RpcGroup.RpcGroup<any>>,
  options: AnyLayerOptions | undefined
): Layer.Layer<Self, never, P> => {
  const policyDef = middleware.policy
  return makeLayer(
    middleware,
    policyDef,
    () => validateRpcImpl(middleware, groups, options?.unannotated),
    (policy): RpcMiddleware.RpcMiddleware<never, PermissionError.PermissionError, I> => (effect, { rpc }) =>
      enforce(
        policyDef,
        policy,
        rpc._tag,
        Context.getOrUndefined(rpc.annotations, policyDef.Required) as Required,
        options,
        effect
      )
  )
}

/**
 * Implements an authorization middleware layer for HttpApi endpoints or RPCs
 * and always validates coverage on startup.
 *
 * **Details**
 *
 * For each request the middleware reads the required action (`Policy.Required`),
 * lets `Policy.Public` boundaries through, and asks the bound policy service
 * whether the principal may perform the action. An unannotated boundary is
 * denied.
 *
 * Building the layer runs {@link validate} against `api` or `group` and dies
 * with a message listing every configuration problem found.
 *
 * - `unannotated` names the endpoints or RPCs that may have no annotation yet,
 *   for adding permissions to an existing app a few endpoints at a time.
 * - `mapError` converts a permission error to one of the errors the middleware
 *   declares.
 *
 * **Gotchas**
 *
 * - The middleware checks nothing on an endpoint listed in `unannotated`, so
 *   the app must already protect it some other way.
 * - `mapError` receives only the middleware's own errors. A handler that calls
 *   `policy.require` converts its errors itself.
 *
 * @see {@link HttpApi}
 * @see {@link Rpc}
 * @see {@link validate}
 * @stability experimental
 * @category layers
 * @since 0.4.0
 */
export const layer: {
  <
    Self,
    I,
    P,
    Pr,
    const Api extends HttpApiMod.Constraint | ReadonlyArray<HttpApiMod.Constraint>
  >(
    middleware: HttpApiService<Self, I, P, Pr>,
    api: Api,
    ...options: LayerOptions<Pr, HttpApiMiddleware.Error<Self>, NoInfer<EndpointName<Api>>>
  ): Layer.Layer<Self, never, P>
  <
    Self,
    I,
    P,
    Pr,
    const Group extends RpcGroup.RpcGroup<any> | ReadonlyArray<RpcGroup.RpcGroup<any>>
  >(
    middleware: RpcService<Self, I, P, Pr>,
    group: Group,
    ...options: LayerOptions<Pr, RpcMiddleware.Error<Self>, NoInfer<RpcName<Group>>>
  ): Layer.Layer<Self, never, P>
} = (middleware: unknown, target: any, options?: AnyLayerOptions): any => {
  if (isHttpApiService(middleware)) {
    return layerHttpApiImpl(middleware as HttpApiService<never, never, never>, ensureHttpApis("layer", target), options)
  }
  if (isRpcService(middleware)) {
    return layerRpcImpl(middleware as RpcService<never, never, never>, ensureRpcGroups("layer", target), options)
  }
  throw new Error(
    "PermissionMiddleware.layer: expected a middleware class created by PermissionMiddleware.HttpApi or PermissionMiddleware.Rpc"
  )
}
