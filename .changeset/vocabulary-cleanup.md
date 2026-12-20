---
"@jpowersdev/effect-permission": minor
---

Refine `Policy`, `Permission`, `Condition`, and `Authorizer` vocabulary for clarity and Effect alignment:

- Rename `Policy.canAny` to `Policy.preflight` to accurately describe its `Authorizer.plan`-based preflight check.
- Rename `Permission.actions` / `ActionRules` / `ActionsInput` / `GlobalActionsOf` to `Permission.capabilities` / `CapabilityRules` / `CapabilitiesInput` / `CapabilityActionsOf`, so `actions` unambiguously refers to all declared actions.
- Expose `Policy.Public` on the policy object (aliasing `Permission.Public`) so route and RPC modules do not need a separate `Permission` import to mark public endpoints.
- Add `Condition.contains(collection, value)` as the collection-first counterpart to `Condition.oneOf(value, collection)`, matching `effect/Array.contains`.
- Add `Authorizer.isDeny` alongside `Authorizer.isAllow`.
