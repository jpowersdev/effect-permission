---
"@jpowersdev/effect-permission": minor
---

Make `policy.authenticated` an effect instead of a function, and remove its action argument.

The argument only labelled the `Unauthenticated` error, but it read like a permission check. Replace
`yield* policy.authenticated("documents:read")` with `yield* policy.authenticated`, and check permissions with
`policy.require`. Its `Unauthenticated` error no longer carries an `action`.
