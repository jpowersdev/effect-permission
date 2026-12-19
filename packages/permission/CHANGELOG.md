# @jpowersdev/effect-permission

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
