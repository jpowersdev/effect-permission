import { PermissionError } from "@jpowersdev/effect-permission"
import { Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"
import { ProjectId, ProjectNotFound, ReleaseId, ReleaseNotFound, ReleaseRequest, WorkspaceId } from "./Domain.ts"
import { AuthorizeRpcMiddleware, SessionRpcMiddleware } from "./Middleware.ts"
import { Permissions } from "./Permissions.ts"

const ReleaseError = Schema.Union([ReleaseNotFound, ProjectNotFound, PermissionError.PermissionError])

export class ReleasesRpcs extends RpcGroup.make(
  Rpc.make("ListReleases", {
    success: Schema.Array(ReleaseRequest),
    error: PermissionError.PermissionError
  }).annotate(Permissions.Required, "releases:read"),
  Rpc.make("CreateRelease", {
    payload: {
      workspaceId: WorkspaceId,
      projectId: ProjectId,
      version: Schema.String
    },
    success: ReleaseRequest,
    error: ReleaseError
  }).annotate(Permissions.Required, "releases:create"),
  Rpc.make("ApproveRelease", {
    payload: {
      releaseId: ReleaseId
    },
    success: ReleaseRequest,
    error: ReleaseError
  }).annotate(Permissions.Required, "releases:approve")
)
  .middleware(AuthorizeRpcMiddleware)
  .middleware(SessionRpcMiddleware)
{}
