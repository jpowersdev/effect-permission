---
"@jpowersdev/effect-permission": minor
---

`PermissionMiddleware.layer` and `PermissionMiddleware.validate` accept `unannotated`, the names of the endpoints or RPCs that may have no `Policy.Required` annotation yet, so an existing app can add permissions a few endpoints at a time. An entry is reported once its endpoint is annotated or no longer exists.
