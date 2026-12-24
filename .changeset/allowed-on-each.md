---
"@jpowersdev/effect-permission": minor
---

Add `policy.allowedOnEach`, which is `policy.allowedOn` for a list

`policy.allowedOnEach("documents", docs)` returns one list of allowed actions per item, in the same order. Items that need the same relation answer share one lookup, unlike calling `allowedOn` in a loop.
