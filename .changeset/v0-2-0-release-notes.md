---
"@jpowersdev/effect-permission": minor
---

Streamline the core API, add scoped tenancy, permission maps, decision explanations, and denial logging:

- **Policy API (`Permission.policy` / `Policy`):** rename `Permission.make` to `Permission.policy` and `Permissions` to `Policy`; add `Permission.scoped` for enforcing shared tenant/base checks across resource schemas; remove `Principal.withActor` / `actor` in favor of app-defined `Principal` attributes.
- **Permission maps (`PermissionMap` & `Condition.format`):** add `PermissionMap.describe`, `PermissionMap.format` (text, Markdown, and `Schema`-validated `permissions.json`), and `PermissionMiddleware.describeHttpApi` / `describeRpc` for zero-drift snapshots in CI.
- **Decision explanations & server-side logging:** add `Condition.explain`, `Condition.formatExplanation`, `Authorizer.explain`, `Authorizer.formatExplanation`, `Policy.explain`, plus opt-in `Authorizer.logDenials` and `Authorizer.tap` layer combinators.
- **Core package scope:** split the SQL query compiler out of `@jpowersdev/effect-permission` so the published package has zero runtime dependencies beyond `effect`.
