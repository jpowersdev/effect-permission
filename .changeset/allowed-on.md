---
"@jpowersdev/effect-permission": minor
---

Add `policy.allowedOn`

- `policy.allowedOn("documents", doc)` lists the actions the caller may perform on one resource, for telling a client which buttons to show.
- `Permission.forbid` accepts `except` keys when the resource name contains a colon, such as `"org:documents"`.
