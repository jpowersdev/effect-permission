/**
 * Introspection and formatting for an application's declared permissions.
 *
 * {@link describe} produces a versioned, `Schema`-validated
 * {@link PermissionMap} describing declared actions, aliases, and optional
 * `HttpApi` endpoints or RPCs. {@link format} renders a `Permission.Policy`
 * object or {@link PermissionMap} as natural-language text, Markdown, or
 * pretty-printed JSON (suitable for checked-in `permissions.json` snapshots
 * and agent inspection).
 *
 * **Details**
 *
 * A permission map reflects the rules declared in `Permission.Service` and the
 * `Policy.Required` annotations inspected by `PermissionMiddleware`.
 * Additional checks performed inside handlers or custom condition bodies live
 * in application code.
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Arr from "effect/Array"
import { pipe } from "effect/Function"
import * as Record from "effect/Record"
import * as Schema from "effect/Schema"
import * as Str from "effect/String"
import * as Condition from "./Condition.ts"
import * as Permission from "./Permission.ts"

/**
 * Schema for one declared resource view in an {@link ActionDescription}.
 *
 * @stability experimental
 * @category schemas
 * @since 0.3.0
 */
export const ViewDescription = Schema.Struct({
  name: Schema.String,
  fields: Schema.Array(Schema.String),
  when: Schema.String
}).annotate({ identifier: "ViewDescription" })

/**
 * A JSON-serializable summary of one declared resource view in a
 * {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.3.0
 */
export type ViewDescription = typeof ViewDescription.Type

/**
 * Schema for one declared action in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const ActionDescription = Schema.Struct({
  name: Schema.String,
  resource: Schema.NullOr(Schema.String),
  allow: Schema.String,
  forbid: Schema.NullOr(Schema.String),
  views: ViewDescription.pipe(Schema.Array, Schema.optionalKey),
  relations: Schema.String.pipe(Schema.Array, Schema.optionalKey),
  customChecks: Schema.String.pipe(Schema.Array, Schema.optionalKey)
}).annotate({ identifier: "ActionDescription" })

/**
 * A JSON-serializable summary of one declared action in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ActionDescription = typeof ActionDescription.Type

/**
 * Schema for one `HttpApi` endpoint's permission requirement in a
 * {@link PermissionMap}. `required` is an action name, `"Public"`, or `null`
 * when unannotated.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const EndpointDescription = Schema.Struct({
  api: Schema.String,
  group: Schema.String,
  endpoint: Schema.String,
  method: Schema.String,
  path: Schema.String,
  required: Schema.NullOr(Schema.String),
  guarded: Schema.optionalKey(Schema.Boolean)
}).annotate({ identifier: "EndpointDescription" })

/**
 * A JSON-serializable summary of one `HttpApi` endpoint's permission
 * requirement in a {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type EndpointDescription = typeof EndpointDescription.Type

/**
 * Schema for one RPC's permission requirement in a {@link PermissionMap}.
 * `required` is an action name, `"Public"`, or `null` when unannotated.
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const RpcDescription = Schema.Struct({
  rpc: Schema.String,
  required: Schema.NullOr(Schema.String),
  guarded: Schema.optionalKey(Schema.Boolean)
}).annotate({ identifier: "RpcDescription" })

/**
 * A JSON-serializable summary of one RPC's permission requirement in a
 * {@link PermissionMap}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type RpcDescription = typeof RpcDescription.Type

/**
 * Schema for a versioned, JSON-serializable map of the actions, aliases, and
 * optional HTTP endpoints or RPCs declared by an application (for checked-in
 * `permissions.json` files, agent inspection, and JSON Schema generation via
 * `Schema.toJsonSchemaDocument`).
 *
 * @stability experimental
 * @category schemas
 * @since 0.1.0
 */
export const PermissionMap = Schema.Struct({
  version: Schema.Literal("1"),
  app: Schema.optionalKey(Schema.String),
  description: Schema.optionalKey(Schema.String),
  actions: Schema.Array(ActionDescription),
  aliases: Schema.Record(Schema.String, Schema.Array(Schema.String)),
  endpoints: EndpointDescription.pipe(Schema.Array, Schema.optionalKey),
  rpcs: RpcDescription.pipe(Schema.Array, Schema.optionalKey)
}).annotate({ identifier: "PermissionMap" })

/**
 * A versioned, JSON-serializable map of the actions, aliases, and optional
 * HTTP endpoints or RPCs declared by an application.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type PermissionMap = typeof PermissionMap.Type

const RawActionsSymbol = Symbol.for("@jpowersdev/effect-permission/PermissionMap/RawActions")

const schemaName = (schema: Schema.Top | undefined): string | null => {
  if (schema === undefined) return null
  const annotations = schema.ast.annotations
  if (typeof annotations?.identifier === "string") return annotations.identifier
  if (typeof annotations?.title === "string") return annotations.title
  return "Resource"
}

const schemaVarName = (name: string | null): string => {
  if (name === null) return "resource"
  const parts = Str.split("/")(name)
  const leaf = parts[parts.length - 1]
  if (leaf.length === 0) return "resource"
  return `${Str.toLowerCase(leaf[0])}${Str.slice(1)(leaf)}`
}

const collectRefs = (
  condition: Condition.Condition<any> | undefined,
  relations: Array<string>,
  customChecks: Array<string>
): void => {
  if (condition === undefined) return
  switch (condition._tag) {
    case "Related":
      relations.push(condition.relation.identifier)
      return
    case "Custom":
      customChecks.push(condition.name)
      return
    case "And":
    case "Or":
      for (const child of condition.conditions) collectRefs(child, relations, customChecks)
      return
    case "Not":
      collectRefs(condition.condition, relations, customChecks)
      return
    default:
      return
  }
}

/**
 * Builds a versioned, JSON-serializable {@link PermissionMap} describing every
 * action and alias in `policy`, optionally combined with app metadata and
 * endpoint or RPC descriptions.
 *
 * **When to use**
 *
 * Use to export an application's declared rules into a checked-in
 * `permissions.json` file, feed admin or audit tooling, or pass the result to
 * {@link format}.
 *
 * @stability experimental
 * @category inspection
 * @since 0.1.0
 */
export const describe = <I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policy: Permission.Policy<I, A, Id, U, Aliases>,
  options?: {
    readonly app?: string | undefined
    readonly description?: string | undefined
    readonly endpoints?: ReadonlyArray<EndpointDescription> | undefined
    readonly rpcs?: ReadonlyArray<RpcDescription> | undefined
  }
): PermissionMap => {
  const actionList: Array<ActionDescription> = []
  for (const action of policy.actions.values()) {
    const resourceLabel = schemaName(action.resource)
    const resourceVar = schemaVarName(resourceLabel)
    const rawRelations: Array<string> = []
    const rawCustomChecks: Array<string> = []
    collectRefs(action.check, rawRelations, rawCustomChecks)
    collectRefs(action.forbid, rawRelations, rawCustomChecks)
    let views: Array<ViewDescription> | undefined
    if (action.views !== undefined) {
      views = Arr.map(action.views, (view) => {
        collectRefs(view.when, rawRelations, rawCustomChecks)
        return {
          name: view.name,
          fields: view.fields,
          when: Condition.format(view.when, { resource: resourceVar })
        }
      })
    }
    const relations = Arr.dedupe(rawRelations)
    const customChecks = Arr.dedupe(rawCustomChecks)
    actionList.push({
      name: action.name,
      resource: resourceLabel,
      allow: Condition.format(action.check, { resource: resourceVar }),
      forbid: action.forbid === undefined ? null : Condition.format(action.forbid, { resource: resourceVar }),
      ...(views !== undefined ? { views } : {}),
      ...(relations.length > 0 ? { relations } : {}),
      ...(customChecks.length > 0 ? { customChecks } : {})
    })
  }
  const aliasRecord: Record<string, ReadonlyArray<string>> = {}
  for (const [alias, members] of policy.aliases) {
    aliasRecord[alias] = [...members]
  }
  const map: PermissionMap = {
    version: "1",
    ...(options?.app !== undefined ? { app: options.app } : {}),
    ...(options?.description !== undefined ? { description: options.description } : {}),
    actions: actionList,
    aliases: aliasRecord,
    ...(options?.endpoints !== undefined ? { endpoints: options.endpoints } : {}),
    ...(options?.rpcs !== undefined ? { rpcs: options.rpcs } : {})
  }
  Object.defineProperty(map, RawActionsSymbol, {
    value: policy.actions,
    enumerable: false
  })
  return map
}

const escapeMarkdownCell = (value: string): string => pipe(value, Str.replace(/\|/g, "\\|"), Str.replace(/\n/g, " "))

const markdownCode = (value: string): string => `\`${escapeMarkdownCell(value)}\``

const formatRequiredText = (required: string | null): string => required === null ? "(missing)" : required

const formatRequiredMarkdown = (required: string | null): string =>
  required === null ? "*(missing)*" : required === "Public" ? "Public" : markdownCode(required)

const maxLen = <A>(items: ReadonlyArray<A>, lengthOf: (item: A) => number): number =>
  Arr.reduce(items, 0, (max, item) => {
    const len = lengthOf(item)
    return len > max ? len : max
  })

const rawActionsOf = (map: PermissionMap): ReadonlyMap<string, Permission.Action> | undefined =>
  (map as { readonly [RawActionsSymbol]?: ReadonlyMap<string, Permission.Action> })[RawActionsSymbol]

const formatClause = (
  label: "allow" | "forbid",
  condition: Condition.Condition<any> | undefined,
  fallback: string,
  resourceVar: string,
  baseIndent: number
): string => {
  const pad = Str.repeat(baseIndent)("  ")
  if (condition === undefined) {
    return `${pad}${label} when ${fallback}`
  }
  const rendered = Condition.format(condition, { style: "tree", resource: resourceVar, indent: baseIndent })
  return `${pad}${label} when ${Str.trimStart(rendered)}`
}

const formatActionTree = (
  action: ActionDescription,
  raw: Permission.Action | undefined,
  baseIndent: number
): string => {
  const pad = Str.repeat(baseIndent)("  ")
  const resourceVar = schemaVarName(action.resource)
  const header = action.resource === null ? `${pad}${action.name}` : `${pad}${action.name} (${action.resource})`
  const parts: Array<string> = [
    header,
    formatClause("allow", raw?.check, action.allow, resourceVar, baseIndent + 1)
  ]
  if (action.forbid !== null) {
    parts.push(formatClause("forbid", raw?.forbid, action.forbid, resourceVar, baseIndent + 1))
  }
  if (action.views !== undefined && action.views.length > 0) {
    const viewPad = Str.repeat(baseIndent + 1)("  ")
    const entryPad = Str.repeat(baseIndent + 2)("  ")
    parts.push(`${viewPad}views (first match):`)
    for (let i = 0; i < action.views.length; i++) {
      const view = action.views[i]
      const rawView = raw?.views?.[i]
      const fieldList = view.fields.length === 0 ? "(none)" : Arr.join(view.fields, ", ")
      const renderedWhen = rawView !== undefined
        ? Str.trimStart(
          Condition.format(rawView.when, { style: "tree", resource: resourceVar, indent: baseIndent + 2 })
        )
        : view.when
      parts.push(`${entryPad}${view.name} (fields: ${fieldList}) when ${renderedWhen}`)
    }
  }
  return Arr.join(parts, "\n")
}

const formatText = (map: PermissionMap): string => {
  const sections: Array<string> = []
  const rawActions = rawActionsOf(map)

  if (map.app !== undefined) {
    sections.push(map.description === undefined ? map.app : `${map.app}\n${map.description}`)
  } else if (map.description !== undefined) {
    sections.push(map.description)
  }

  if (map.endpoints !== undefined && map.endpoints.length > 0) {
    const methodWidth = maxLen(map.endpoints, (e) => e.method.length)
    const pathWidth = maxLen(map.endpoints, (e) => e.path.length)
    const labelWidth = maxLen(map.endpoints, (e) => `${e.group}.${e.endpoint}`.length)
    const lines = Arr.map(map.endpoints, (e) => {
      const label = `${e.group}.${e.endpoint}`
      const guardSuffix = e.guarded === false ? " [unguarded]" : ""
      return `  ${Str.padEnd(methodWidth)(e.method)}  ${Str.padEnd(pathWidth)(e.path)}  ${
        Str.padEnd(labelWidth)(label)
      }  -> ${formatRequiredText(e.required)}${guardSuffix}`
    })
    sections.push(`Endpoints\n${Arr.join(lines, "\n")}`)
  }

  if (map.rpcs !== undefined && map.rpcs.length > 0) {
    const nameWidth = maxLen(map.rpcs, (r) => r.rpc.length)
    const lines = Arr.map(map.rpcs, (r) => {
      const guardSuffix = r.guarded === false ? " [unguarded]" : ""
      return `  ${Str.padEnd(nameWidth)(r.rpc)}  -> ${formatRequiredText(r.required)}${guardSuffix}`
    })
    sections.push(`RPCs\n${Arr.join(lines, "\n")}`)
  }

  const actionBlocks = map.actions.length === 0
    ? ["  (none)"]
    : Arr.map(map.actions, (action) => formatActionTree(action, rawActions?.get(action.name), 1))
  sections.push(`Actions\n${Arr.join(actionBlocks, "\n\n")}`)

  const aliasEntries = Record.toEntries(map.aliases)
  if (aliasEntries.length > 0) {
    const aliasWidth = maxLen(aliasEntries, ([alias]) => alias.length)
    const lines = Arr.map(
      aliasEntries,
      ([alias, members]) => `  ${Str.padEnd(aliasWidth)(alias)}  -> ${Arr.join(members, ", ")}`
    )
    sections.push(`Aliases\n${Arr.join(lines, "\n")}`)
  }

  return Arr.join(sections, "\n\n")
}

const formatMarkdown = (map: PermissionMap): string => {
  const sections: Array<string> = []
  const rawActions = rawActionsOf(map)

  if (map.app !== undefined) {
    sections.push(map.description === undefined ? `# ${map.app}` : `# ${map.app}\n\n${map.description}`)
  } else if (map.description !== undefined) {
    sections.push(map.description)
  }

  if (map.endpoints !== undefined && map.endpoints.length > 0) {
    const showGuarded = Arr.some(map.endpoints, (e) => e.guarded !== undefined)
    const header = showGuarded
      ? "| API | Group | Endpoint | Method | Path | Required | Guarded |\n| --- | --- | --- | --- | --- | --- | --- |"
      : "| API | Group | Endpoint | Method | Path | Required |\n| --- | --- | --- | --- | --- | --- |"
    const rows = Arr.map(map.endpoints, (e) => {
      const base = `| ${escapeMarkdownCell(e.api)} | ${escapeMarkdownCell(e.group)} | ${
        escapeMarkdownCell(e.endpoint)
      } | ${escapeMarkdownCell(e.method)} | ${markdownCode(e.path)} | ${formatRequiredMarkdown(e.required)} |`
      return showGuarded ? `${base} ${e.guarded === true ? "yes" : "no"} |` : base
    })
    sections.push(`## Endpoints\n\n${header}\n${Arr.join(rows, "\n")}`)
  }

  if (map.rpcs !== undefined && map.rpcs.length > 0) {
    const showGuarded = Arr.some(map.rpcs, (r) => r.guarded !== undefined)
    const header = showGuarded
      ? "| RPC | Required | Guarded |\n| --- | --- | --- |"
      : "| RPC | Required |\n| --- | --- |"
    const rows = Arr.map(map.rpcs, (r) => {
      const base = `| ${markdownCode(r.rpc)} | ${formatRequiredMarkdown(r.required)} |`
      return showGuarded ? `${base} ${r.guarded === true ? "yes" : "no"} |` : base
    })
    sections.push(`## RPCs\n\n${header}\n${Arr.join(rows, "\n")}`)
  }

  if (map.actions.length === 0) {
    sections.push("## Actions\n\n*(none)*")
  } else {
    const blocks = Arr.map(map.actions, (action) => formatActionTree(action, rawActions?.get(action.name), 0))
    sections.push(`## Actions\n\n\`\`\`\n${Arr.join(blocks, "\n\n")}\n\`\`\``)
  }

  const aliasEntries = Record.toEntries(map.aliases)
  if (aliasEntries.length > 0) {
    const aliasHeader = "| Alias | Actions |\n| --- | --- |"
    const aliasRows = Arr.map(
      aliasEntries,
      ([alias, members]) => `| ${markdownCode(alias)} | ${Arr.join(Arr.map(members, markdownCode), ", ")} |`
    )
    sections.push(`## Aliases\n\n${aliasHeader}\n${Arr.join(aliasRows, "\n")}`)
  }

  return Arr.join(sections, "\n\n")
}

const encodePrettyJson = (map: PermissionMap): string =>
  // oxlint-disable-next-line effecttsgo/global-json -- PermissionMap is a pure plain-JSON schema object with no cycles
  JSON.stringify(map, null, 2)

/**
 * Formats a `Permission.Policy` object or {@link PermissionMap} as readable
 * text, Markdown, or pretty-printed JSON.
 *
 * **When to use**
 *
 * Use to print an application's declared permissions in a CLI, generate
 * documentation, or snapshot-test `permissions.json` changes in pull requests.
 *
 * **Example** (Printing a permission map as Markdown)
 *
 * ```ts
 * import { Context, Schema } from "effect"
 * import { Condition, Permission, PermissionMap, type Principal } from "@jpowersdev/effect-permission"
 *
 * class Document extends Schema.Class<Document, { readonly brand: unique symbol }>("Document")({
 *   id: Schema.String,
 *   ownerId: Schema.String
 * }) {}
 *
 * class CurrentPrincipal extends Context.Service<
 *   CurrentPrincipal,
 *   Principal.Principal<{ readonly isAdmin: boolean }>
 * >()("app/CurrentPrincipal") {}
 *
 * const DocumentRules = Permission.resource(CurrentPrincipal, "documents", Document, ({ principal, resource }) => ({
 *   read: Condition.or(principal.attributes.isAdmin, Condition.eq(resource.ownerId, principal.subject.id))
 * }))
 *
 * class Policy extends Permission.Service<Policy>()("app/Policy", {
 *   principal: CurrentPrincipal,
 *   rules: [DocumentRules]
 * }) {}
 * const markdown = PermissionMap.format(Policy, { format: "markdown" })
 * ```
 *
 * @stability experimental
 * @category formatting
 * @since 0.1.0
 */
export const format = <
  I = any,
  A = any,
  Id extends string = any,
  U extends Permission.Any = any,
  Aliases extends string = any
>(
  target: Permission.Policy<I, A, Id, U, Aliases> | PermissionMap,
  options?: {
    readonly format?: "text" | "markdown" | "json" | undefined
  }
): string => {
  const map: PermissionMap = Permission.isPolicy(target) ? describe(target) : (target as PermissionMap)
  switch (options?.format ?? "text") {
    case "markdown":
      return formatMarkdown(map)
    case "json":
      return encodePrettyJson(map)
    case "text":
      return formatText(map)
  }
}
