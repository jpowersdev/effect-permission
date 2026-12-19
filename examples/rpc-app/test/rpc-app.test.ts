import { assert, describe, expect, it } from "@effect/vitest"
import { PermissionMap, PermissionMiddleware } from "@jpowersdev/effect-permission"
import { Effect } from "effect"
import { RpcTest } from "effect/rpc"
import { AppLayer } from "../src/App.ts"
import { ProjectId, ReleaseId, WorkspaceId } from "../src/contracts/Domain.ts"
import { AuthorizeRpcMiddleware } from "../src/contracts/Middleware.ts"
import { Permissions } from "../src/contracts/Permissions.ts"
import { AppRpcs } from "../src/contracts/Rpcs.ts"
import { Authenticator } from "../src/services/Authenticator.ts"

const auth = (token: string) => ({ headers: { authorization: `Bearer ${token}` } })

describe("@examples/rpc-app", () => {
  it("validates that every RPC is annotated and guarded", () => {
    assert.deepStrictEqual(PermissionMiddleware.validateRpc(AuthorizeRpcMiddleware, Permissions, AppRpcs), [])
  })

  it.effect("allows public RPCs for guests and returns Unauthenticated for protected RPCs", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)
      const ping = yield* client.Ping()
      assert.strictEqual(ping, "pong")
      const error = yield* Effect.flip(client.ListProjects())
      assert.strictEqual(error._tag, "Unauthenticated")
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it.effect("enforces org isolation and workspace membership relations", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)
      // dev belongs only to ws-core in org-acme
      const devProjects = yield* client.ListProjects(undefined, auth("dev-token"))
      assert.deepStrictEqual(devProjects.map((p) => p.id), ["proj-api", "proj-legacy"])

      // dev cannot read ws-payments project or org-beta project
      const paymentsError = yield* Effect.flip(
        client.GetProject({ projectId: ProjectId.make("proj-billing") }, auth("dev-token"))
      )
      assert.strictEqual(paymentsError._tag, "PermissionDenied")

      // org-beta admin only sees org-beta projects
      const betaProjects = yield* client.ListProjects(undefined, auth("beta-admin-token"))
      assert.deepStrictEqual(betaProjects.map((p) => p.id), ["proj-beta"])
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it.effect("short-circuits lazy managedWorkspaceIds for org admins", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)
      const authenticator = yield* Authenticator

      yield* client.CreateProject(
        { workspaceId: WorkspaceId.make("ws-payments"), name: "Admin Project" },
        auth("admin-token")
      )
      const loadsAfterAdmin = yield* authenticator.managedWorkspaceLoads
      assert.strictEqual(loadsAfterAdmin, 0)

      // Lead must load managedWorkspaceIds once per request
      yield* client.CreateProject(
        { workspaceId: WorkspaceId.make("ws-core"), name: "Lead Project" },
        auth("lead-token")
      )
      const loadsAfterLead = yield* authenticator.managedWorkspaceLoads
      assert.strictEqual(loadsAfterLead, 1)
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it.effect("enforces four-eyes release approval and blocks self-approval or unmanaged workspaces", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)

      // Lead can approve dev's release in ws-core
      const approved = yield* client.ApproveRelease(
        { releaseId: ReleaseId.make("rel-100") },
        auth("lead-token")
      )
      assert.strictEqual(approved.status, "approved")

      // Lead cannot approve their own release (rel-101)
      const selfApprove = yield* Effect.flip(
        client.ApproveRelease({ releaseId: ReleaseId.make("rel-101") }, auth("lead-token"))
      )
      assert.strictEqual(selfApprove._tag, "PermissionDenied")

      // Lead is a member of ws-payments, not its manager, so cannot approve rel-200
      const unmanaged = yield* Effect.flip(
        client.ApproveRelease({ releaseId: ReleaseId.make("rel-200") }, auth("lead-token"))
      )
      assert.strictEqual(unmanaged._tag, "PermissionDenied")
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it.effect("blocks impersonating support actors with Forbidden while allowing read-only inspection", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)
      const visible = yield* client.ListProjects(undefined, auth("support-impersonating-lead"))
      assert.isAtLeast(visible.length, 2)

      const rename = yield* Effect.flip(
        client.RenameProject(
          { projectId: ProjectId.make("proj-api"), name: "Blocked" },
          auth("support-impersonating-lead")
        )
      )
      assert.strictEqual(rename._tag, "PermissionDenied")
      if (rename._tag === "PermissionDenied") {
        assert.strictEqual(rename.reason, "Forbidden")
      }

      const createProject = yield* Effect.flip(
        client.CreateProject(
          { workspaceId: WorkspaceId.make("ws-core"), name: "Blocked" },
          auth("support-impersonating-lead")
        )
      )
      assert.strictEqual(createProject._tag, "PermissionDenied")
      if (createProject._tag === "PermissionDenied") {
        assert.strictEqual(createProject.reason, "Forbidden")
      }

      const createRelease = yield* Effect.flip(
        client.CreateRelease(
          { projectId: ProjectId.make("proj-api"), version: "9.9.9" },
          auth("support-impersonating-lead")
        )
      )
      assert.strictEqual(createRelease._tag, "PermissionDenied")
      if (createRelease._tag === "PermissionDenied") {
        assert.strictEqual(createRelease.reason, "Forbidden")
      }
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it.effect("narrows scoped tokens using alias limits", () =>
    Effect.gen(function*() {
      const client = yield* RpcTest.makeClient(AppRpcs)

      // releases:ci allows creating a release (deriving workspace from the authorized project)
      const created = yield* client.CreateRelease(
        {
          projectId: ProjectId.make("proj-api"),
          version: "1.5.0"
        },
        auth("ci-scoped-token")
      )
      assert.strictEqual(created.status, "pending_review")
      assert.strictEqual(created.workspaceId, "ws-core")

      // releases:ci does NOT include releases:approve -> denied with Limit before handler runs
      const denied = yield* Effect.flip(
        client.ApproveRelease({ releaseId: ReleaseId.make("rel-100") }, auth("ci-scoped-token"))
      )
      assert.strictEqual(denied._tag, "PermissionDenied")
      if (denied._tag === "PermissionDenied") {
        assert.strictEqual(denied.reason, "Limit")
      }
    }).pipe(Effect.provide(AppLayer), Effect.scoped))

  it("matches the checked-in permissions.json snapshot", async () => {
    const map = PermissionMiddleware.describeRpc(Permissions, AppRpcs, {
      app: "@examples/rpc-app",
      description: "Project and release management RPC server.",
      middleware: AuthorizeRpcMiddleware
    })
    await expect(`${PermissionMap.format(map, { format: "json" })}\n`).toMatchFileSnapshot("../permissions.json")
  })
})
