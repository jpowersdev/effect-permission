---
"@jpowersdev/effect-permission": minor
---

Make `Condition.and` and `Condition.or` binary `dual` combinators that work with `.pipe(...)`, and add `Condition.all` and `Condition.any` for combining iterables of conditions.

- **Migration:** replace 0-argument and 3+-argument calls (`Condition.and(a, b, c)` / `Condition.or(a, b, c)`) with `Condition.all([a, b, c])` / `Condition.any([a, b, c])` or chained `.pipe(Condition.and(...))` / `.pipe(Condition.or(...))`. Single-argument calls (`Condition.and(b)` / `Condition.or(b)`) now return a data-last function for `.pipe(...)`; migrate legacy 1-argument normalization calls to `Condition.all([a])` / `Condition.any([a])`.
- **AST flattening:** direct same-tag children are flattened into a single `And`/`Or` node, empty iterables return `Condition.always`/`Condition.never`, and single-element iterables return the normalized condition.
