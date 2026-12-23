---
"@jpowersdev/effect-permission": minor
---

Add `policy.requirePreflight`

`policy.requirePreflight(action)` fails with `Unauthenticated` or `PermissionDenied` when the principal could never perform the action, where `policy.preflight` returns `false`. Use it with `policy.watch` to end a stream that covers many resources.

`Permission.Shape` has a new method, so hand-written implementations of it need it too.
