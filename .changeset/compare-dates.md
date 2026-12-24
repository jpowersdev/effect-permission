---
"@jpowersdev/effect-permission": minor
---

Compare `DateTime`, `Duration`, and `BigDecimal` values correctly in conditions

Before, two `DateTime`s for the same instant were never equal, so `Condition.notEq` held for them, and a `Duration` of 90 seconds was greater than one of an hour. `eq`, `notEq`, `oneOf`, `contains`, and the ordering conditions now compare these types by value.

Other objects, such as an `Option`, are equal when `Equal.equals` says so. Ordering them with `lt`, `lte`, `gt`, or `gte` is unknown, which denies.
