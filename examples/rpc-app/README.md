# `@examples/rpc-app`

A realistic multi-group Effect RPC application using `@jpowersdev/effect-permission` (in-memory stores, zero SQL).

## Structure

- `src/contracts/` - domain schemas, `Policy` rules/relations/aliases, layered RPC middleware (`SessionRpcMiddleware` + `AuthorizeRpcMiddleware`), and domain `RpcGroup`s (`ProjectsRpcs`, `ReleasesRpcs`, merged into `AppRpcs`).
- `src/services/` - token authenticator (supporting regular users, org admins, lazy attributes, scoped `Policy.limit` tokens, and support impersonation attributes) and in-memory stores whose write methods require `Permission.Authorized<...>`.
- `src/handlers/` - `RpcGroup.toLayer` handlers yielding `Policy` and enforcing rules via `policy.filter` and `policy.require`.
- `src/App.ts` - composes handlers and `PermissionMiddleware.layer(AuthorizeRpcMiddleware, AppRpcs)` with startup coverage validation.

## Run

```sh
pnpm --filter @examples/rpc-app start
```
