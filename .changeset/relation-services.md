---
"@jpowersdev/effect-permission": minor
---

Declare each relation as its own service with the new `Relation` module

- `Relation.Service` replaces `Condition.relation`: `class UnitMembership extends Relation.Service<UnitMembership, StaffId, UnitId>()("unit:member") {}`. `Policy.layer` now requires each relation its rules use, so forgetting one is a compile-time error.
- `UnitMembership.layer(lookup)` answers from your own services and `UnitMembership.layerMemory(pairs)` from a fixed list. They replace `Authorizer.Relations`, `Authorizer.RelationStore`, `Authorizer.layerRelationsMemory` and `Condition.RelationTuple`.
- `Permission.Service` throws when its rules use two different relations with the same name.
- `Condition.evaluate` and `Condition.explain` no longer take a `related` option. Provide the relation's layer instead.
