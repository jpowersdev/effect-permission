---
"@jpowersdev/effect-permission": minor
---

Make `PermissionMiddleware` easier to add to an existing app.

- `PermissionMiddleware.HttpApi` and `PermissionMiddleware.Rpc` accept `error`, the schemas of your own errors, and `PermissionMiddleware.layer` accepts `mapError` to convert permission errors to them.
- `PermissionMiddleware.layer` and `PermissionMiddleware.validate` accept `unannotated`, the names of the endpoints or RPCs that may have no `Policy.Required` annotation yet. An entry is reported once its endpoint is annotated or no longer exists.
