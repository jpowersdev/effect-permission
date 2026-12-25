---
"@jpowersdev/effect-permission": minor
---

`PermissionMiddleware.layer` accepts `allowUnannotated`, which lets endpoints and RPCs without a `Policy.Required` annotation through instead of failing at startup, so an existing app can add permissions a few endpoints at a time.
