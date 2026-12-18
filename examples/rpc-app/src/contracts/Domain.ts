import { Schema } from "effect"

export const UserId = Schema.String.pipe(Schema.brand("UserId"))
export type UserId = typeof UserId.Type

export const OrgId = Schema.String.pipe(Schema.brand("OrgId"))
export type OrgId = typeof OrgId.Type

export const WorkspaceId = Schema.String.pipe(Schema.brand("WorkspaceId"))
export type WorkspaceId = typeof WorkspaceId.Type

export const ProjectId = Schema.String.pipe(Schema.brand("ProjectId"))
export type ProjectId = typeof ProjectId.Type

export const ReleaseId = Schema.String.pipe(Schema.brand("ReleaseId"))
export type ReleaseId = typeof ReleaseId.Type

export const ReleaseStatus = Schema.Literals(["draft", "pending_review", "approved", "deployed"])
export type ReleaseStatus = typeof ReleaseStatus.Type

export class Project extends Schema.Class<Project, { readonly brand: unique symbol }>("Project")({
  id: ProjectId,
  orgId: OrgId,
  workspaceId: WorkspaceId,
  name: Schema.String,
  archived: Schema.Boolean
}) {}

export class ReleaseRequest extends Schema.Class<ReleaseRequest, { readonly brand: unique symbol }>("ReleaseRequest")({
  id: ReleaseId,
  orgId: OrgId,
  workspaceId: WorkspaceId,
  projectId: ProjectId,
  version: Schema.String,
  authorId: UserId,
  status: ReleaseStatus
}) {}

export class ProjectNotFound extends Schema.TaggedError<ProjectNotFound, { readonly brand: unique symbol }>(
  "rpc-app/ProjectNotFound"
)(
  "ProjectNotFound",
  { projectId: ProjectId }
) {}

export class ReleaseNotFound extends Schema.TaggedError<ReleaseNotFound, { readonly brand: unique symbol }>(
  "rpc-app/ReleaseNotFound"
)(
  "ReleaseNotFound",
  { releaseId: ReleaseId }
) {}
