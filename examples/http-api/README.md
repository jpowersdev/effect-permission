# `@examples/http-api`

A realistic multi-group Effect `HttpApi` integrations service using `@jpowersdev/effect-permission` (in-memory store, zero SQL).

## Structure

- `src/contracts/` — branded domain schemas, multi-tenant `Permissions` rules/aliases (including resource-less `OpsRules` for group-level capabilities, human roles, super-admins, read-only API keys, and service webhook tokens), layered HTTP middleware (`SessionHttpMiddleware` + `AuthorizeHttpMiddleware`), and multi-group `IntegrationsApi` (`Health`, `Connections`, `SyncJobs`, `Webhooks`, `Ops`) with OpenAPI annotations.
- `src/services/` — HTTP bearer-token + `x-tenant-id` header authenticator and in-memory store whose write methods require `Permission.Authorized<...>`.
- `src/handlers/` — one `HttpApiBuilder.group` module per API group.
- `src/App.ts` — wires `HttpApiBuilder.layer(IntegrationsApi)` with `PermissionMiddleware.layerHttpApi(..., { api: IntegrationsApi })` startup validation.

## Run

```sh
pnpm --filter @examples/http-api start
```
