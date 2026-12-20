---
"@jpowersdev/effect-permission": minor
---

Improve policy and middleware ergonomics and consolidate duplicate exports:

- Add `Principal.refs(CurrentPrincipal)` so shared principal predicates can be defined once at module level instead of repeated inside every resource callback.
- Support data-last (pipeable) overloads on `Policy.filter` (with optional `{ concurrency }`), `Policy.can`, `Policy.decide`, and `Policy.explain` for resource actions, matching `Policy.require`.
- Add `PermissionMiddleware.HttpApi` and `PermissionMiddleware.Rpc` middleware class constructors bound to a policy, eliminating manual `requires`/`provides`/`error` wiring and the HTTP tuple vs RPC union error footgun. Hand-written `HttpApiMiddleware.Service` and `RpcMiddleware.Service` classes are no longer accepted by `layer`, `validate`, or `describe`, so migrate middleware definitions to `PermissionMiddleware.HttpApi` / `PermissionMiddleware.Rpc`.
- Replace `layerHttpApi`/`layerRpc`, `validateHttpApi`/`validateRpc`, and `describeHttpApi`/`describeRpc` with unified `PermissionMiddleware.layer`, `PermissionMiddleware.validate`, and `PermissionMiddleware.describe`. All three take `(middleware, apiOrGroup)`: `layer` always validates coverage on startup (with no opt-out and rejecting empty target arrays), and `describe` takes the middleware rather than `(policy, apiOrGroup, { middleware })` and always emits `guarded`. Remove `PermissionError.errors`.
- Make `PermissionError.Unauthenticated.action` optional so `Policy.authenticated()` omits `action` instead of fabricating `"authenticated"`. Note that this is a wire change: 0.3 clients expecting a required `action` field will fail to decode `Unauthenticated` emitted without `action`.
- Remove the untyped `limit` option from `Principal.make`; passing a legacy `limit` property now fails at compile time (`limit?: never`) and throws at runtime. Replace `Principal.make({ ..., limit })` with `Policy.limit(principal, [...])` (or `Principal.withLimit` for dynamic runtime scopes).
- Consolidate duplicate exports and collisions: rename `Authorizer.DenyReason` to `Authorizer.Reason`, keep `Authorizer.Relations` and `Authorizer.RelationStore` solely on `Authorizer` (removing the duplicate `Condition.Relations` and `Condition.RelationStore` exports and updating the `Relations` service key to `@jpowersdev/effect-permission/Authorizer/Relations`), and remove the duplicate `Permission.Public` value in favor of `Policy.Public`.
