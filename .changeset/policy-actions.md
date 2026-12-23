---
"@jpowersdev/effect-permission": minor
---

Add `Policy.Action` and `policy.allowed`

- `Policy.Action` is a schema for the names of the actions a policy declares, so apps no longer list them by hand to send them over the wire.
- `policy.allowed` lists every action the principal could perform, for telling a client what to show.
- `Authorizer.tap` and `Authorizer.logDenials` no longer report `policy.preflight`, and don't report `policy.allowed`. They only ask what is possible, often several times per request. `policy.requirePreflight` and the middleware still report.

`Permission.Shape` has a new member, so hand-written implementations of it need it too.
