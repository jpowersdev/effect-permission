---
"@jpowersdev/effect-permission": minor
---

Ask each relation once per policy call

A policy call such as `policy.filter` or `policy.allowedOn` now looks up each subject and object at most once, even with `concurrency` above 1. Nothing is kept between calls, and a failed lookup isn't remembered.
