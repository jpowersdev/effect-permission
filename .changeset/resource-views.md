---
"@jpowersdev/effect-permission": minor
---

Add ordered tagged resource `views` to `Permission.resource` and `Permission.scoped` for fail-closed projected disclosures.

- Resource actions can declare `{ check?, forbid?, views: [{ schema, when }, ...] }` (ordered most privileged to least privileged) where each view schema exposes `fields` and `make`, declares a required single-literal string `_tag` distinct from the resource's `_tag`, and picks a compatible subset of the resource's fields.
- `Policy.require` and `Policy.filter` project allowed resources into the first matching view (validated through `viewSchema.make`, reading only own data properties and reconstructing nested structs including empty `Schema.Struct({})` and nested `Schema.Class` / `Schema.TaggedClass` fields so undeclared or subclass fields are stripped; opaque schemas such as `Schema.Unknown` pass through as declared). `Policy.guard` rejects view-bearing actions at compile time and runtime so handlers must consume the projected view.
- `Authorizer.Allow` carries optional `view?: string | undefined`, `Authorizer.allowView` constructs view-selecting allows, `Authorizer.Explanation` records per-view outcomes (`ViewExplanation`), `Authorizer.make` records `permission.view` on spans, and `Principal.system` selects `views[0]` for `check` and `explain`.
- `PermissionMap` describes and formats action views (keeping `version: "1"`).

### Breaking changes

- `Permission.Action.views` is now a required property (`ReadonlyArray<ActionView> | undefined`).
- `Authorizer.ExplanationSource` adds `"views"`, which may affect exhaustive switches.
- `Policy.guard` no longer accepts view-bearing resource actions.
- `Policy` and `PermissionMiddleware` now fail closed with `PermissionUnavailable` if an authorizer allows a different action than requested, omits/unknowns a view on a view-bearing check, or supplies an unexpected `view` on a plain action or plan.
