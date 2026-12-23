---
"@jpowersdev/effect-permission": minor
---

Add `Permission.forbid`, reject optional flags in `forbid`, drop `Condition.Relations` and `Principal.withLimit`, and rename `Policy.Action` to `Policy.ActionName`

- `forbid` no longer accepts an optional or nullable boolean reference directly. A missing flag counts as forbidden, so `forbid: principal.attributes.isReadOnly` denied everyone who didn't have the flag. Use `Condition.isTrue(flag)`. If a missing flag should forbid, use `Condition.notEq(flag, false)`.
- `Condition.Relations` and `Condition.RelationStore` are removed. Use `Authorizer.Relations` and `Authorizer.RelationStore`, which are the same service and type.
- `Principal.withLimit` is removed. Use `Policy.limit`, which checks action and alias names. Decode scopes from a token or database with `Schema.Array(Policy.ActionName)` first.
- `Policy.Action` is renamed to `Policy.ActionName`. It is the schema for action names, not for the actions in `Policy.actions`.
- `Permission.forbid(condition, { except: [...] })` adds a `forbid` to every action in a rule set apart from the listed ones: `Permission.resource(...).pipe(Permission.forbid(isImpersonating, { except: ["read"] }))`. Rule sets now have a `.pipe` method.
