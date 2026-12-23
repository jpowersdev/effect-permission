---
"@jpowersdev/effect-permission": minor
---

Add `Authorizer.layerRelations` and `policy.allowedOn`

- `Authorizer.layerRelations([UnitMembership.resolve((staffId, unitId) => ...)])` answers each relation with its own lookup, typed by the relation. A failed lookup is logged and becomes `PermissionUnavailable`. Looking up a relation with no resolver is a defect.
- `policy.allowedOn("documents", doc)` lists the actions the caller may perform on one resource, for telling a client which buttons to show.
- `Permission.forbid` accepts `except` keys when the resource name contains a colon, such as `"org:documents"`.
