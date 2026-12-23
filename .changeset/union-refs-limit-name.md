---
"@jpowersdev/effect-permission": minor
---

Reference fields that only some members of a union have, and add `Policy.LimitName`

- Rules on a union resource can use the fields of every member: `Condition.and(Condition.eq(openShift._tag, "Requested"), Condition.eq(openShift.requestedBy.id, principal.subject.id))`. A field some members lack is typed as possibly missing.
- `Policy.LimitName` is the schema for the names `Policy.limit` accepts, both actions and aliases, for decoding limits stored with an API key or token.
