import { Permission, PermissionError } from "@jpowersdev/effect-permission"
import { Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"
import { Project, ProjectId, ProjectNotFound, WorkspaceId } from "./Domain.ts"
import { AuthorizeRpcMiddleware, SessionRpcMiddleware } from "./Middleware.ts"
import { Permissions } from "./Permissions.ts"

const ProjectError = Schema.Union([ProjectNotFound, PermissionError.PermissionError])

export class ProjectsRpcs extends RpcGroup.make(
  Rpc.make("Ping", {
    success: Schema.Literal("pong")
  }).annotate(Permissions.Required, Permission.Public),
  Rpc.make("ListProjects", {
    success: Schema.Array(Project),
    error: PermissionError.PermissionError
  }).annotate(Permissions.Required, "projects:read"),
  Rpc.make("GetProject", {
    payload: { projectId: ProjectId },
    success: Project,
    error: ProjectError
  }).annotate(Permissions.Required, "projects:read"),
  Rpc.make("CreateProject", {
    payload: {
      workspaceId: WorkspaceId,
      name: Schema.String
    },
    success: Project,
    error: PermissionError.PermissionError
  }).annotate(Permissions.Required, "projects:create"),
  Rpc.make("RenameProject", {
    payload: {
      projectId: ProjectId,
      name: Schema.String
    },
    success: Project,
    error: ProjectError
  }).annotate(Permissions.Required, "projects:update")
)
  .middleware(AuthorizeRpcMiddleware)
  .middleware(SessionRpcMiddleware)
{}
