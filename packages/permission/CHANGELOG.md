# @jpowersdev/effect-permission

## 0.16.0

### Minor Changes

- [#41](https://github.com/jpowersdev/effect-permission/pull/41) [`e859e20`](https://github.com/jpowersdev/effect-permission/commit/e859e20b1a36758ed7fffd730f9fe9417f5977b4) Thanks [@jpowersdev](https://github.com/jpowersdev)! - `PermissionMiddleware.layer` accepts `allowUnannotated`, which lets endpoints and RPCs without a `Policy.Required` annotation through instead of failing at startup, so an existing app can add permissions a few endpoints at a time.

## 0.15.0

### Minor Changes

- [#38](https://github.com/jpowersdev/effect-permission/pull/38) [`7f8246a`](https://github.com/jpowersdev/effect-permission/commit/7f8246a27ab460565717fceb24a07fa41b376026) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Compare `DateTime`, `Duration`, and `BigDecimal` values correctly in conditions
  
  Before, two `DateTime`s for the same instant were never equal, so `Condition.notEq` held for them, and a `Duration` of 90 seconds was greater than one of an hour. `eq`, `notEq`, `oneOf`, `contains`, and the ordering conditions now compare these types by value.
  
  Other objects, such as an `Option`, are equal when `Equal.equals` says so. Ordering them with `lt`, `lte`, `gt`, or `gte` is unknown, which denies.

## 0.14.0

### Minor Changes

- [#35](https://github.com/jpowersdev/effect-permission/pull/35) [`024f0aa`](https://github.com/jpowersdev/effect-permission/commit/024f0aa3e144ae6a2a316a24e851e7129dc8d566) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `policy.allowedOnEach`, which is `policy.allowedOn` for a list
  
  `policy.allowedOnEach("documents", docs)` returns one list of allowed actions per item, in the same order. Items that need the same relation answer share one lookup, unlike calling `allowedOn` in a loop.

## 0.13.0

### Minor Changes

- [#34](https://github.com/jpowersdev/effect-permission/pull/34) [`e64f8e0`](https://github.com/jpowersdev/effect-permission/commit/e64f8e0cd570a3a93b35f472fd59fa7fe16184cc) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Ask each relation once per policy call
  
  A policy call such as `policy.filter` or `policy.allowedOn` now looks up each subject and object at most once, even with `concurrency` above 1. Nothing is kept between calls, and a failed lookup isn't remembered.

- [#32](https://github.com/jpowersdev/effect-permission/pull/32) [`f44b863`](https://github.com/jpowersdev/effect-permission/commit/f44b863183545b58ea1fe402f1ab153398d0fcb5) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Reference fields that only some members of a union have, and add `Policy.LimitName`
  
  - Rules on a union resource can use the fields of every member: `Condition.and(Condition.eq(openShift._tag, "Requested"), Condition.eq(openShift.requestedBy.id, principal.subject.id))`. A field some members lack is typed as possibly missing.
  - `Policy.LimitName` is the schema for the names `Policy.limit` accepts, both actions and aliases, for decoding limits stored with an API key or token.

## 0.12.0

### Minor Changes

- [#30](https://github.com/jpowersdev/effect-permission/pull/30) [`413efb1`](https://github.com/jpowersdev/effect-permission/commit/413efb1513059f27ba294a58470dd84df102ba27) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Declare each relation as its own service with the new `Relation` module
  
  - `Relation.Service` replaces `Condition.relation`: `class UnitMembership extends Relation.Service<UnitMembership, StaffId, UnitId>()("unit:member") {}`. `Policy.layer` now requires each relation its rules use, so forgetting one is a compile-time error.
  - `UnitMembership.layer(lookup)` answers from your own services and `UnitMembership.layerMemory(pairs)` from a fixed list. They replace `Authorizer.Relations`, `Authorizer.RelationStore`, `Authorizer.layerRelationsMemory` and `Condition.RelationTuple`.
  - `Permission.Service` throws when its rules use two different relations with the same name.
  - `Condition.evaluate` and `Condition.explain` no longer take a `related` option. Provide the relation's layer instead.

## 0.11.0

### Minor Changes

- [#28](https://github.com/jpowersdev/effect-permission/pull/28) [`6f9215e`](https://github.com/jpowersdev/effect-permission/commit/6f9215eaa9f4f29ef6897174269f9aa2d02d23a7) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `policy.allowedOn`
  
  - `policy.allowedOn("documents", doc)` lists the actions the caller may perform on one resource, for telling a client which buttons to show.
  - `Permission.forbid` accepts `except` keys when the resource name contains a colon, such as `"org:documents"`.

## 0.10.0

### Minor Changes

- [#26](https://github.com/jpowersdev/effect-permission/pull/26) [`bc4f06a`](https://github.com/jpowersdev/effect-permission/commit/bc4f06a27c0f799fd2e892671e04cbd199d7252e) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `Permission.forbid`, reject optional flags in `forbid`, drop `Condition.Relations` and `Principal.withLimit`, and rename `Policy.Action` to `Policy.ActionName`
  
  - `forbid` no longer accepts an optional or nullable boolean reference directly. A missing flag counts as forbidden, so `forbid: principal.attributes.isReadOnly` denied everyone who didn't have the flag. Use `Condition.isTrue(flag)`. If a missing flag should forbid, use `Condition.notEq(flag, false)`.
  - `Condition.Relations` and `Condition.RelationStore` are removed. Use `Authorizer.Relations` and `Authorizer.RelationStore`, which are the same service and type.
  - `Principal.withLimit` is removed. Use `Policy.limit`, which checks action and alias names. Decode scopes from a token or database with `Schema.Array(Policy.ActionName)` first.
  - `Policy.Action` is renamed to `Policy.ActionName`. It is the schema for action names, not for the actions in `Policy.actions`.
  - `Permission.forbid(condition, { except: [...] })` adds a `forbid` to every action in a rule set apart from the listed ones: `Permission.resource(...).pipe(Permission.forbid(isImpersonating, { except: ["read"] }))`. Rule sets now have a `.pipe` method.

## 0.9.0

### Minor Changes

- [#24](https://github.com/jpowersdev/effect-permission/pull/24) [`c85807c`](https://github.com/jpowersdev/effect-permission/commit/c85807cfa64ce56b244eae15aee23de7af1ce922) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `Policy.Action` and `policy.allowed`
  
  - `Policy.Action` is a schema for the names of the actions a policy declares, so apps no longer list them by hand to send them over the wire.
  - `policy.allowed` lists every action the principal could perform, for telling a client what to show.
  - `Authorizer.tap` and `Authorizer.logDenials` no longer report `policy.can`, `filter`, `plan`, or `preflight`, and don't report `allowed`. These only answer a question. To record a refusal, use `require`, `requirePreflight`, `guard`, or the middleware.
  
  `Permission.Shape` has a new member, so hand-written implementations of it need it too.

## 0.8.0

### Minor Changes

- [#22](https://github.com/jpowersdev/effect-permission/pull/22) [`dcfa946`](https://github.com/jpowersdev/effect-permission/commit/dcfa9461af9a460f8bdea0ae63a8e59fa2dc78ba) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `policy.requirePreflight`
  
  `policy.requirePreflight(action)` fails with `Unauthenticated` or `PermissionDenied` when the principal could never perform the action, where `policy.preflight` returns `false`. Use it with `policy.watch` to end a stream that covers many resources.
  
  `Permission.Shape` has a new method, so hand-written implementations of it need it too.

## 0.7.0

### Minor Changes

- [#20](https://github.com/jpowersdev/effect-permission/pull/20) [`9a1e51c`](https://github.com/jpowersdev/effect-permission/commit/9a1e51c5b30a4e1731fd5ecf2705c65e6c584595) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add `Condition.isTrue`, `policy.requireAll`, and `policy.watch`
  
  - `Condition.isTrue(flag)` counts a missing flag as false, so `forbid` can use an optional flag without denying everyone who doesn't have it.
  - `policy.requireAll(action, items)` fails unless every item is allowed, and returns the authorized items.
  - `policy.watch(check, { principal, interval })` repeats a check with a fresh principal and fails once access is gone. Use it with `Stream.interruptWhen` to end long-lived streams.
  
  `Permission.Shape` has two new methods, so hand-written implementations of it need them too.

## 0.6.0

### Minor Changes

- [#18](https://github.com/jpowersdev/effect-permission/pull/18) [`6d2b650`](https://github.com/jpowersdev/effect-permission/commit/6d2b6509d723966ad24b4406f155c1598bc1fc38) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Make `policy.authenticated` an effect instead of a function, and remove its action argument.
  
  The argument only labelled the `Unauthenticated` error, but it read like a permission check. Replace
  `yield* policy.authenticated("documents:read")` with `yield* policy.authenticated`, and check permissions with
  `policy.require`. Its `Unauthenticated` error no longer carries an `action`.

- [#18](https://github.com/jpowersdev/effect-permission/pull/18) [`6d2b650`](https://github.com/jpowersdev/effect-permission/commit/6d2b6509d723966ad24b4406f155c1598bc1fc38) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Fix relation requirements becoming `any` across packages.
  
  Rules using `Condition.related` need the `Authorizer.Relations` service. When they were exported from one package, the
  emitted declarations named that service through an unexported internal path, so importing packages saw `any` and a
  missing relation store was not a compile error. The relation types and service are now declared in `Condition`
  (`Condition.Relations`, `Condition.RelationStore`), and `Authorizer.Relations` and `Authorizer.RelationStore` still work.
  
  Code that forgot to provide a relation store, and compiled only because of the `any`, now reports the missing
  requirement.

## 0.5.0

### Minor Changes

- [#16](https://github.com/jpowersdev/effect-permission/pull/16) [`2d6495b`](https://github.com/jpowersdev/effect-permission/commit/2d6495bee8f2153bbf17160fcd17e6b49ce63933) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Make `Policy` a first-class Effect `Context.Service` via `Permission.Service`, capturing the underlying `Authorizer` at layer construction so domain services and handlers never carry `Authorizer.Authorizer` in their runtime requirements (`R`).
  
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

## 0.4.0

### Minor Changes

- [#14](https://github.com/jpowersdev/effect-permission/pull/14) [`c68768b`](https://github.com/jpowersdev/effect-permission/commit/c68768b2fba67a982dad7385f74f967a0ba7fcf9) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Improve policy and middleware ergonomics and consolidate duplicate exports:
  
  - Add `Principal.refs(CurrentPrincipal)` so shared principal predicates can be defined once at module level instead of repeated inside every resource callback.
  - Support data-last (pipeable) overloads on `Policy.filter` (with optional `{ concurrency }`), `Policy.can`, `Policy.decide`, and `Policy.explain` for resource actions, matching `Policy.require`.
  - Add `PermissionMiddleware.HttpApi` and `PermissionMiddleware.Rpc` middleware class constructors bound to a policy, eliminating manual `requires`/`provides`/`error` wiring and the HTTP tuple vs RPC union error footgun. Hand-written `HttpApiMiddleware.Service` and `RpcMiddleware.Service` classes are no longer accepted by `layer`, `validate`, or `describe`, so migrate middleware definitions to `PermissionMiddleware.HttpApi` / `PermissionMiddleware.Rpc`.
  - Replace `layerHttpApi`/`layerRpc`, `validateHttpApi`/`validateRpc`, and `describeHttpApi`/`describeRpc` with unified `PermissionMiddleware.layer`, `PermissionMiddleware.validate`, and `PermissionMiddleware.describe`. All three take `(middleware, apiOrGroup)`: `layer` always validates coverage on startup (with no opt-out and rejecting empty target arrays), and `describe` takes the middleware rather than `(policy, apiOrGroup, { middleware })` and always emits `guarded`. Remove `PermissionError.errors`.
  - Make `PermissionError.Unauthenticated.action` optional so `Policy.authenticated()` omits `action` instead of fabricating `"authenticated"`. Note that this is a wire change: 0.3 clients expecting a required `action` field will fail to decode `Unauthenticated` emitted without `action`.
  - Remove the untyped `limit` option from `Principal.make`; passing a legacy `limit` property now fails at compile time (`limit?: never`) and throws at runtime. Replace `Principal.make({ ..., limit })` with `Policy.limit(principal, [...])` (or `Principal.withLimit` for dynamic runtime scopes).
  - Consolidate duplicate exports and collisions: rename `Authorizer.DenyReason` to `Authorizer.Reason`, keep `Authorizer.Relations` and `Authorizer.RelationStore` solely on `Authorizer` (removing the duplicate `Condition.Relations` and `Condition.RelationStore` exports and updating the `Relations` service key to `@jpowersdev/effect-permission/Authorizer/Relations`), and remove the duplicate `Permission.Public` value in favor of `Policy.Public`.

## 0.3.0

### Minor Changes

- [#12](https://github.com/jpowersdev/effect-permission/pull/12) [`1d4d686`](https://github.com/jpowersdev/effect-permission/commit/1d4d686e40f3887287e5338241f5855ab8d21946) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Add ordered tagged resource `views` to `Permission.resource` and `Permission.scoped` for fail-closed projected disclosures.
  
  - Resource actions can declare `{ check?, forbid?, views: [{ schema, when }, ...] }` (ordered most privileged to least privileged) where each view schema exposes `fields` and `make`, declares a required single-literal string `_tag` distinct from the resource's `_tag`, and picks a compatible subset of the resource's fields.
  - `Policy.require` and `Policy.filter` project allowed resources into the first matching view (validated through `viewSchema.make`, reading only own data properties and reconstructing nested structs including empty `Schema.Struct({})` and nested `Schema.Class` / `Schema.TaggedClass` fields so undeclared or subclass fields are stripped; opaque schemas such as `Schema.Unknown` pass through as declared). `Policy.guard` rejects view-bearing actions at compile time and runtime so handlers must consume the projected view.
  - `Authorizer.Allow` carries optional `view?: string | undefined`, `Authorizer.allowView` constructs view-selecting allows, `Authorizer.Explanation` records per-view outcomes (`ViewExplanation`), `Authorizer.make` records `permission.view` on spans, and `Principal.system` selects `views[0]` for `check` and `explain`.
  - `PermissionMap` describes and formats action views (keeping `version: "1"`).
  
  ### Breaking changes
  
  - `Permission.Action.views` is now a required property (`ReadonlyArray<ActionView> | undefined`).
  - `Authorizer.ExplanationSource` adds `"views"`, which may affect exhaustive switches.
  - `Policy.guard` no longer accepts view-bearing resource actions.
  - `Policy` and `PermissionMiddleware` now fail closed with `PermissionUnavailable` if an authorizer allows a different action than requested, omits/unknowns a view on a view-bearing check, or supplies an unexpected `view` on a plain action or plan.

- [#12](https://github.com/jpowersdev/effect-permission/pull/12) [`1d4d686`](https://github.com/jpowersdev/effect-permission/commit/1d4d686e40f3887287e5338241f5855ab8d21946) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Refine `Policy`, `Permission`, `Condition`, and `Authorizer` vocabulary for clarity and Effect alignment:
  
  - Rename `Policy.canAny` to `Policy.preflight` to accurately describe its `Authorizer.plan`-based preflight check.
  - Rename `Permission.actions` / `ActionRules` / `ActionsInput` / `GlobalActionsOf` to `Permission.capabilities` / `CapabilityRules` / `CapabilitiesInput` / `CapabilityActionsOf`, so `actions` unambiguously refers to all declared actions.
  - Expose `Policy.Public` on the policy object (aliasing `Permission.Public`) so route and RPC modules do not need a separate `Permission` import to mark public endpoints.
  - Add `Condition.contains(collection, value)` as the collection-first counterpart to `Condition.oneOf(value, collection)`, matching `effect/Array.contains`.
  - Add `Authorizer.isDeny` alongside `Authorizer.isAllow`.

## 0.2.0

### Minor Changes

- [#8](https://github.com/jpowersdev/effect-permission/pull/8) [`93a5faa`](https://github.com/jpowersdev/effect-permission/commit/93a5faa9250be46fcd53a629144755972d7c31b6) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Make `Condition.and` and `Condition.or` binary `dual` combinators that work with `.pipe(...)`, and add `Condition.all` and `Condition.any` for combining iterables of conditions.
  
  - **Migration:** replace 0-argument and 3+-argument calls (`Condition.and(a, b, c)` / `Condition.or(a, b, c)`) with `Condition.all([a, b, c])` / `Condition.any([a, b, c])` or chained `.pipe(Condition.and(...))` / `.pipe(Condition.or(...))`. Single-argument calls (`Condition.and(b)` / `Condition.or(b)`) now return a data-last function for `.pipe(...)`; migrate legacy 1-argument normalization calls to `Condition.all([a])` / `Condition.any([a])`.
  - **AST flattening:** direct same-tag children are flattened into a single `And`/`Or` node, empty iterables return `Condition.always`/`Condition.never`, and single-element iterables return the normalized condition.

- [#10](https://github.com/jpowersdev/effect-permission/pull/10) [`02a497b`](https://github.com/jpowersdev/effect-permission/commit/02a497bc7b6c7bb36abc75fecd7f975a474c3ca8) Thanks [@jpowersdev](https://github.com/jpowersdev)! - Streamline the core API, add scoped tenancy, permission maps, decision explanations, and denial logging:
  
  - **Policy API (`Permission.policy` / `Policy`):** rename `Permission.make` to `Permission.policy` and `Permissions` to `Policy`; add `Permission.scoped` for enforcing shared tenant/base checks across resource schemas; remove `Principal.withActor` / `actor` in favor of app-defined `Principal` attributes.
  - **Permission maps (`PermissionMap` & `Condition.format`):** add `PermissionMap.describe`, `PermissionMap.format` (text, Markdown, and `Schema`-validated `permissions.json`), and `PermissionMiddleware.describeHttpApi` / `describeRpc` for zero-drift snapshots in CI.
  - **Decision explanations & server-side logging:** add `Condition.explain`, `Condition.formatExplanation`, `Authorizer.explain`, `Authorizer.formatExplanation`, `Policy.explain`, plus opt-in `Authorizer.logDenials` and `Authorizer.tap` layer combinators.
  - **Core package scope:** split the SQL query compiler out of `@jpowersdev/effect-permission` so the published package has zero runtime dependencies beyond `effect`.
