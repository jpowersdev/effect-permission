---
"@jpowersdev/effect-permission": minor
---

Make `Policy` a first-class Effect `Context.Service` via `Permission.Service`, capturing the underlying `Authorizer` at layer construction so domain services and handlers never carry `Authorizer.Authorizer` in their runtime requirements (`R`).

### Breaking changes

- **Replace `Permission.policy` with `Permission.Service`**:
  Declare your application policy as a `Context.Service` class:

  ```ts
  export class Policy extends Permission.Service<Policy>()("app/Policy", {
    principal: CurrentPrincipal,
    rules: [DocumentRules, OpsRules],
    aliases: { "documents:readonly": ["documents:read"] }
  }) {}
  ```

- **Move request-time verbs onto the yielded policy instance (`Permission.Shape`)**:
  Yield `Policy` once inside service constructors or handler layers (`const policy = yield* Policy`), then call `policy.require`, `policy.guard`, `policy.filter`, `policy.can`, `policy.decide`, `policy.explain`, `policy.preflight`, `policy.plan`, `policy.planDecision`, and `policy.authenticated`. Every bound method requires only your `CurrentPrincipal` service in `R`. Static metadata and pure helpers (`principal`, `actions`, `aliases`, `Required`, `Public`, `limit`, `layer`, `fromAuthorizer`) remain on `Policy`.

- **Bind custom or decorated authorizers with `Policy.fromAuthorizer`**:
  `Policy.layer` builds `Policy` from the default in-process `Authorizer.layer(Policy)`. To attach `Authorizer.logDenials`, `Authorizer.tap`, test layers, or a custom engine, pipe through `Policy.fromAuthorizer`:

  ```ts
  const PolicyLive = Authorizer.layer(Policy).pipe(
    Authorizer.logDenials(),
    Policy.fromAuthorizer
  )
  ```

  Providing `Authorizer.Authorizer` around an individual check call no longer overrides a policy service's captured authorizer.

- **Update `PermissionMiddleware.HttpApi`, `PermissionMiddleware.Rpc`, and `PermissionMiddleware.layer`**:
  Both middleware constructors now omit `provides` (`provides: never`) instead of injecting `Authorizer.Authorizer` into handlers, and `PermissionMiddleware.layer(Authorize, Api)` now requires your `Policy` service (`Layer<Authorize, never, Policy>`). Provide `Policy.layer` (or your decorated policy layer) once across both the middleware and your handlers/services.

- **Namespace `Policy.Required` by policy ID**:
  `Policy.Required` is now keyed by `${id}/Required` instead of `${principal.key}/Required`, preventing collisions when multiple policies share a principal service.

### Fixes

- Fix stacking of `Authorizer.tap` and `Authorizer.logDenials` in either order so outer decorators no longer bypass inner check observers while still evaluating rules once.
