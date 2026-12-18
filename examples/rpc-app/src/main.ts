/**
 * Runnable RPC app demo exercising multi-group RPCs, session + authorization
 * middleware, relation lookups, lazy attributes, scoped tokens, and support
 * impersonation.
 *
 * Run with `pnpm --filter @examples/rpc-app start`.
 */
import * as NodeRuntime from "@effect/platform-node/NodeRuntime"
import { Array as Arr, Effect } from "effect"
import { RpcTest } from "effect/rpc"
import { AppLayer } from "./App.ts"
import { ProjectId, ReleaseId, WorkspaceId } from "./contracts/Domain.ts"
import { AppRpcs } from "./contracts/Rpcs.ts"

const auth = (token: string) => ({ headers: { authorization: `Bearer ${token}` } })

const program = Effect.scoped(
  Effect.gen(function*() {
    const client = yield* RpcTest.makeClient(AppRpcs)

    // 1. Public RPC works without credentials
    const ping = yield* client.Ping()
    yield* Effect.log(`guest Ping -> ${ping}`)

    // 2. Developer sees only projects in workspaces they belong to
    const devProjects = yield* client.ListProjects(undefined, auth("dev-token"))
    yield* Effect.log(`dev sees projects: ${Arr.join(Arr.map(devProjects, (p) => p.name), ", ")}`)

    // 3. Lead creates a project in ws-core and approves dev's pending release
    const created = yield* client.CreateProject(
      { workspaceId: WorkspaceId.make("ws-core"), name: "Metrics Worker" },
      auth("lead-token")
    )
    yield* Effect.log(`lead created project: ${created.name} (${created.id})`)

    const approved = yield* client.ApproveRelease(
      { releaseId: ReleaseId.make("rel-100") },
      auth("lead-token")
    )
    yield* Effect.log(`lead approved release ${approved.id} -> status=${approved.status}`)

    // 4. Support impersonating lead can read, but is forbidden from mutating
    const impersonatedRename = yield* Effect.flip(
      client.RenameProject(
        { projectId: ProjectId.make("proj-api"), name: "Hacked" },
        auth("support-impersonating-lead")
      )
    )
    yield* Effect.log(
      `impersonated rename blocked -> ${impersonatedRename._tag}` +
        (impersonatedRename._tag === "PermissionDenied" ? ` (${impersonatedRename.reason})` : "")
    )

    // 5. Scoped CI token can create a release, but cannot approve one
    const ciApprove = yield* Effect.flip(
      client.ApproveRelease(
        { releaseId: ReleaseId.make("rel-101") },
        auth("ci-scoped-token")
      )
    )
    yield* Effect.log(
      `scoped CI token approve blocked -> ${ciApprove._tag}` +
        (ciApprove._tag === "PermissionDenied" ? ` (${ciApprove.reason})` : "")
    )
  }).pipe(
    // oxlint-disable-next-line effecttsgo/strict-effect-provide -- application entry point
    Effect.provide(AppLayer)
  )
)

NodeRuntime.runMain(program)
