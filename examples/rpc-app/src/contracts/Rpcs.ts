import { ProjectsRpcs } from "./ProjectsRpc.ts"
import { ReleasesRpcs } from "./ReleasesRpc.ts"

export const AppRpcs = ProjectsRpcs.merge(ReleasesRpcs)
