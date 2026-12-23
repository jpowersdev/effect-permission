---
"@jpowersdev/effect-permission": minor
---

Add `Condition.isTrue`, `policy.requireAll`, and `policy.watch`

- `Condition.isTrue(flag)` counts a missing flag as false, so `forbid` can use an optional flag without denying everyone who doesn't have it.
- `policy.requireAll(action, items)` fails unless every item is allowed, and returns the authorized items.
- `policy.watch(check, { principal, interval })` repeats a check with a fresh principal and fails once access is gone. Use it with `Stream.interruptWhen` to end long-lived streams.

`Permission.Shape` has two new methods, so hand-written implementations of it need them too.
