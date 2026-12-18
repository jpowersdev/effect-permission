# `@examples/rpc-app`

A realistic multi-group Effect RPC application using `@jpowersdev/effect-permission` (in-memory stores, zero SQL).

## Structure

- `src/contracts/` — domain schemas, `Permissions` rules/relations/aliases, layered RPC middleware (`SessionRpcMiddleware` + `AuthorizeRpcMiddleware`), and domain `RpcGroup`s (`ProjectsRpcs`, `ReleasesRpcs`, merged into `AppRpcs`).
- `src/services/` — token authenticator (supporting regular users, org admins, lazy attributes, scoped `Principal.withLimit` tokens, and `Principal.withActor` impersonation) and in-memory stores whose write methods require `Permission.Authorized<...>`.
- `src/handlers/` — `RpcGroup.toLayer` handlers enforcing rules via `Permissions.filter` and `Permissions.require`.
- `src/App.ts` — composes handlers and `PermissionMiddleware.layerRpc(..., { group: AppRpcs })` with startup coverage validation.

## Run

```sh
pnpm --filter @examples/rpc-app start
```
