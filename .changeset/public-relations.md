---
"@jpowersdev/effect-permission": minor
---

Fix relation requirements becoming `any` across packages.

Rules using `Condition.related` need the `Authorizer.Relations` service. When they were exported from one package, the
emitted declarations named that service through an unexported internal path, so importing packages saw `any` and a
missing relation store was not a compile error. The relation types and service are now declared in `Condition`
(`Condition.Relations`, `Condition.RelationStore`), and `Authorizer.Relations` and `Authorizer.RelationStore` still work.

Code that forgot to provide a relation store, and compiled only because of the `any`, now reports the missing
requirement.
