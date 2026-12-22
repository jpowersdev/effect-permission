/**
 * Compiles permission conditions into SQL, and answers relation lookups from
 * SQL tables.
 *
 * {@link table} maps a resource schema to its table and columns, and
 * {@link relation} maps a `Condition.Relation` to the table that stores its
 * facts. {@link Service} declares the application's service with two layers:
 * `layerRelations` provides `Authorizer.Relations` from `SqlClient`, and
 * `layer` captures the bound `Policy` service so `filter` compiles an action's
 * plan into a `Statement.Fragment` requiring only the principal.
 *
 * **Details**
 *
 * Compiled fragments deny by default: a condition that can never hold is
 * `1=0`, and so is an empty `or`. Columns are qualified with the resource's
 * table name, and relation lookups become `EXISTS` subqueries.
 *
 * Relation lookups for single-record checks that run at the same time are
 * batched into one query per relation table, such as checks over a page of
 * records with `Effect.forEach(records, check, { concurrency: "unbounded" })`.
 *
 * **Gotchas**
 *
 * `Condition.custom` conditions cannot be compiled. Compiling one is a defect,
 * so keep custom conditions off actions used to filter lists.
 *
 * **Example** (Filtering a list query)
 *
 * ```ts
 * class PermissionsSql extends PermissionSql.Service<PermissionsSql>()("app/PermissionsSql", {
 *   policy: Policy,
 *   tables: [PermissionSql.table(Unit, "units")],
 *   relations: [PermissionSql.relation(UnitMembership, { table: "profile_units", subject: "profile_id", object: "unit_id" })]
 * }) {}
 *
 * const PolicyLive = Policy.layer.pipe(Layer.provide(PermissionsSql.layerRelations))
 * const PermissionsSqlLive = PermissionsSql.layer.pipe(Layer.provide(PolicyLive))
 *
 * // In a repository built with `PermissionsSqlLive` available
 * const permissionsSql = yield* PermissionsSql
 * const visible = yield* permissionsSql.filter("units:read")
 * const units = yield* sql`SELECT * FROM units WHERE ${visible} ORDER BY name`
 * ```
 *
 * @stability experimental
 * @since 0.1.0
 */
import * as Authorizer from "@jpowersdev/effect-permission/Authorizer"
import * as Condition from "@jpowersdev/effect-permission/Condition"
import type * as Permission from "@jpowersdev/effect-permission/Permission"
import * as PermissionError from "@jpowersdev/effect-permission/PermissionError"
import * as Arr from "effect/Array"
import * as Context from "effect/Context"
import * as Effect from "effect/Effect"
import * as Exit from "effect/Exit"
import { dual } from "effect/Function"
import * as Layer from "effect/Layer"
import * as Request from "effect/Request"
import * as RequestResolver from "effect/RequestResolver"
import * as Schema from "effect/Schema"
import * as SqlClient from "effect/sql/SqlClient"
import * as SqlSchema from "effect/sql/SqlSchema"
import * as Statement from "effect/sql/Statement"

/**
 * Where a resource type is stored: its table, and the column for each field
 * that differs from the field's name.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Table<S extends Schema.Top = Schema.Top> {
  readonly resource: S
  readonly name: string
  readonly columns: { readonly [K in keyof S["Type"]]?: string | undefined }
}

/**
 * Maps a resource schema to its table. Fields without a column mapping use
 * their own name, so the SQL client's name transform still applies.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const table = <S extends Schema.Top>(
  resource: S,
  name: string,
  columns: { readonly [K in keyof S["Type"]]?: string | undefined } = {}
): Table<S> => ({ resource, name, columns })

/**
 * Where a relation's facts are stored: a table with one column for the
 * subject and one for the object.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface RelationTable {
  readonly relation: Condition.Relation<any, any>
  readonly table: string
  readonly subject: string
  readonly object: string
}

/**
 * Maps a relation to the table that stores its facts.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const relation = (
  relation: Condition.Relation<any, any>,
  options: {
    readonly table: string
    readonly subject: string
    readonly object: string
  }
): RelationTable => ({ relation, ...options })

// -----------------------------------------------------------------------------
// Compilation
// -----------------------------------------------------------------------------

const operators: Record<Condition.Operator, string> = {
  eq: " = ",
  neq: " <> ",
  lt: " < ",
  lte: " <= ",
  gt: " > ",
  gte: " >= "
}

type Part = string | Statement.Fragment

const segmentsOf = (part: Part): ReadonlyArray<Statement.Segment> =>
  typeof part === "string" ? [Statement.literal(part)] : part.segments

const sequence = (...parts: ReadonlyArray<Part>): Statement.Fragment =>
  Statement.fragment(Arr.flatMap(parts, segmentsOf))

const anyOf = Statement.join(" OR ", true, "1=0")
const allOf = Statement.join(" AND ", true, "1=1")

const compile = (
  condition: Condition.Condition<any>,
  table: Table,
  relations: ReadonlyMap<Condition.Relation<any, any>, RelationTable>
): Statement.Fragment => {
  let aliases = 0

  const qualified = (tableName: string, column: string): Statement.Fragment =>
    Statement.fragment([Statement.identifier(tableName), Statement.literal("."), Statement.identifier(column)])

  const column = (ref: Condition.Ref<unknown>): Statement.Fragment => {
    const { path, source } = Condition.refPath(ref)
    if (source === "principal") {
      throw new Error(
        `PermissionSql.where: principal.${Arr.join(path, ".")} is not filled in; call Condition.simplify first`
      )
    }
    if (path.length !== 1) {
      throw new Error(`PermissionSql.where: nested field resource.${Arr.join(path, ".")} cannot be compiled`)
    }
    const field = path[0]
    return qualified(table.name, (table.columns as Record<string, string | undefined>)[field] ?? field)
  }

  const operand = (value: Condition.Operand<unknown>): Statement.Fragment =>
    Condition.isRef(value) ? column(value) : Statement.fragment([Statement.parameter(value)])

  const go = (node: Condition.Condition<any>): Statement.Fragment => {
    switch (node._tag) {
      case "Literal":
        return sequence(node.value === true ? "1=1" : node.value === false ? "1=0" : "NULL")
      case "Truthy":
        if (Condition.isRef(node.value)) return column(node.value)
        return sequence(node.value === true ? "1=1" : node.value === null || node.value === undefined ? "NULL" : "1=0")
      case "Compare":
        return sequence(operand(node.left), operators[node.operator], operand(node.right))
      case "OneOf": {
        if (Condition.isRef(node.list)) {
          throw new Error("PermissionSql.where: oneOf over a list field cannot be compiled")
        }
        const items = Arr.filter(node.list, (item) => Condition.isRef(item) || (item !== null && item !== undefined))
        if (items.length === 0) return sequence("1=0")
        return sequence(operand(node.value), " IN (", Statement.join(", ", false)(Arr.map(items, operand)), ")")
      }
      case "IsNull":
        return sequence(operand(node.value), " IS NULL")
      case "Not":
        return sequence("NOT (", go(node.condition), ")")
      case "And":
        return allOf(Arr.map(node.conditions, go))
      case "Or":
        return anyOf(Arr.map(node.conditions, go))
      case "Related": {
        const mapping = relations.get(node.relation)
        if (mapping === undefined) {
          throw new Error(`PermissionSql.where: no table for relation "${node.relation.name}"`)
        }
        const alias = `permission_relation_${aliases++}`
        return sequence(
          "EXISTS (SELECT 1 FROM ",
          Statement.fragment([Statement.identifier(mapping.table)]),
          " AS ",
          Statement.fragment([Statement.identifier(alias)]),
          " WHERE ",
          qualified(alias, mapping.subject),
          " = ",
          operand(node.subject),
          " AND ",
          qualified(alias, mapping.object),
          " = ",
          operand(node.object),
          ")"
        )
      }
      case "Custom":
        throw new Error(`PermissionSql.where: custom condition "${node.name}" cannot be compiled`)
    }
  }
  return go(condition)
}

/**
 * Compiles a condition over a resource's fields into a SQL fragment for its
 * table.
 *
 * **Gotchas**
 *
 * The condition must refer only to resource fields, as returned by
 * `Condition.simplify` or `policy.plan`. Principal references, custom
 * conditions, nested fields, `oneOf` over a list field, and relations without
 * a mapping are defects.
 *
 * @stability experimental
 * @category compilation
 * @since 0.1.0
 */
export const where: {
  (
    table: Table,
    options?: {
      readonly relations?: Iterable<RelationTable> | undefined
    }
  ): (condition: Condition.Condition<any>) => Effect.Effect<Statement.Fragment>
  (
    condition: Condition.Condition<any>,
    table: Table,
    options?: {
      readonly relations?: Iterable<RelationTable> | undefined
    }
  ): Effect.Effect<Statement.Fragment>
} = dual(
  (args) => Condition.isCondition(args[0]),
  (
    condition: Condition.Condition<any>,
    table: Table,
    options?: {
      readonly relations?: Iterable<RelationTable> | undefined
    }
  ): Effect.Effect<Statement.Fragment> =>
    Effect.sync(() =>
      compile(
        condition,
        table,
        new Map(Array.from(options?.relations ?? [], (mapping) => [mapping.relation, mapping] as const))
      )
    )
)

// -----------------------------------------------------------------------------
// Service
// -----------------------------------------------------------------------------

interface Related extends Request.Request<boolean, PermissionError.PermissionUnavailable> {
  readonly mapping: RelationTable
  readonly subject: unknown
  readonly object: unknown
}

const Related = Request.of<Related>()

/**
 * The operations of a {@link Service}.
 *
 * **Details**
 *
 * - `filter` compiles the plan for an action into a fragment for the action's
 *   resource table. The bound policy is captured during layer construction, so
 *   `filter` requires only the principal service `I`.
 * - `where` compiles any condition over a resource's fields.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export interface Shape<I, U extends Permission.Any> {
  readonly filter: <Ac extends Permission.ResourceActionsOf<U>>(
    action: Ac
  ) => Effect.Effect<Statement.Fragment, PermissionError.PermissionUnavailable, I>
  readonly where: (condition: Condition.Condition<any>, resource: Schema.Top) => Effect.Effect<Statement.Fragment>
}

const makeRelationStore = (
  relations: ReadonlyMap<Condition.Relation<any, any>, RelationTable>
): Effect.Effect<Authorizer.RelationStore, never, SqlClient.SqlClient> =>
  Effect.gen(function*() {
    const sql = yield* SqlClient.SqlClient

    // Lookups are batched by relation table and by transaction, so a lookup
    // inside a transaction still sees that transaction's writes
    const tableIds = new Map(Array.from(relations.values(), (mapping, index) => [mapping, index] as const))
    const connectionIds = new WeakMap<object, number>()
    let connections = 0
    const batchKey = (entry: Request.Entry<Related>): string => {
      const transaction = Context.getOrUndefined(entry.context as Context.Context<unknown>, sql.transactionService)
      if (transaction === undefined) return `${tableIds.get(entry.request.mapping)}`
      let connection = connectionIds.get(transaction[0])
      if (connection === undefined) {
        connection = connections++
        connectionIds.set(transaction[0], connection)
      }
      return `${tableIds.get(entry.request.mapping)}:${connection}`
    }

    // One query answers every lookup in the batch, each with the same
    // comparison a single lookup would use
    const resolver = RequestResolver.makeGrouped<Related, string>({
      key: batchKey,
      resolver: (entries) => {
        const { mapping } = entries[0].request
        const found = Arr.map(
          entries,
          ({ request }, index) =>
            sql`CASE WHEN EXISTS (SELECT 1 FROM ${sql(mapping.table)} WHERE ${
              sql(mapping.subject)
            } = ${request.subject} AND ${sql(mapping.object)} = ${request.object}) THEN 1 ELSE 0 END AS ${
              sql(`found${index}`)
            }`
        )
        const query = SqlSchema.findOne({
          Request: Schema.Void,
          Result: Schema.Record(Schema.String, Schema.Unknown),
          execute: () => sql`SELECT ${sql.csv(found)}`
        })
        return query(undefined).pipe(
          Effect.map((row) => {
            Arr.forEach(
              entries,
              (entry, index) => entry.completeUnsafe(Exit.succeed(Number(row[`found${index}`]) === 1))
            )
          }),
          Effect.catchTags({
            SqlError: (error) =>
              Effect.logWarning(`Looking up relation "${mapping.relation.name}" failed`, error).pipe(
                Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
              ),
            SchemaError: (error) =>
              Effect.logWarning(`Decoding relation "${mapping.relation.name}" failed`, error).pipe(
                Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
              ),
            NoSuchElementError: (error) =>
              Effect.logWarning(`Looking up relation "${mapping.relation.name}" returned no rows`, error).pipe(
                Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
              )
          })
        )
      }
    }).pipe(RequestResolver.batchN(100))

    const has: Authorizer.RelationStore["has"] = (relation, subject, object) => {
      const mapping = relations.get(relation)
      if (mapping === undefined) {
        return Effect.logWarning(`No table is mapped for relation "${relation.name}"`).pipe(
          Effect.andThen(Effect.fail(PermissionError.PermissionUnavailable.make({})))
        )
      }
      return Effect.request(Related({ mapping, subject, object }), resolver)
    }

    return { has }
  })

/**
 * Creates the operations of a {@link Service}, capturing the bound policy
 * service and table mappings.
 *
 * **When to use**
 *
 * Use to build a service of your own instead of declaring one with
 * {@link Service}.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const make = <P, I, A, Id extends string, U extends Permission.Any, Aliases extends string>(
  policyDef: Context.Key<P, Permission.Shape<I, A, Id, U>> & Permission.Policy<I, A, Id, U, Aliases>,
  options: {
    readonly tables: Iterable<Table<any>>
    readonly relations?: Iterable<RelationTable> | undefined
  }
): Effect.Effect<Shape<I, U>, never, P> => {
  const tables = new Map(Array.from(options.tables, (mapping) => [mapping.resource, mapping] as const))
  const relations = new Map(Array.from(options.relations ?? [], (mapping) => [mapping.relation, mapping] as const))

  return Effect.gen(function*() {
    const policy = yield* policyDef

    const tableFor = (resource: Schema.Top, label: string): Table => {
      const mapping = tables.get(resource)
      if (mapping === undefined) throw new Error(`PermissionSql: no table for the resource of ${label}`)
      return mapping
    }

    const where = (condition: Condition.Condition<any>, resource: Schema.Top) =>
      Effect.sync(() => compile(condition, tableFor(resource, "this condition"), relations))

    const filter = Effect.fnUntraced(function*(action: string) {
      const condition = yield* policy.plan(action as any)
      const resource = policyDef.actions.get(action)?.resource
      if (resource === undefined) {
        throw new Error(`PermissionSql: "${action}" has no resource table`)
      }
      return yield* Effect.sync(() => compile(condition, tableFor(resource, `"${action}"`), relations))
    })

    return { filter, where } as Shape<I, U>
  })
}

/**
 * A service class created by {@link Service}.
 *
 * @stability experimental
 * @category models
 * @since 0.1.0
 */
export type ServiceClass<Self, Id extends string, P, I, U extends Permission.Any> =
  & Context.ServiceClass<Self, Id, Shape<I, U>>
  & {
    /**
     * Provides the query compiler service, capturing the bound policy.
     */
    readonly layer: Layer.Layer<Self, never, P>
    /**
     * Provides the `Authorizer.Relations` store backed by the mapped SQL
     * relation tables. Requires a `SqlClient`.
     */
    readonly layerRelations: Layer.Layer<Authorizer.Relations, never, SqlClient.SqlClient>
  }

/**
 * Declares the application's SQL permission service for a `Permission.Service`
 * policy class and its table and relation mappings.
 *
 * **Details**
 *
 * Exposes two layers so the relation store and query compiler compose without
 * a cycle: provide `layerRelations` (which needs `SqlClient`) to `Policy.layer`,
 * and provide that `Policy` layer to `layer`.
 *
 * @stability experimental
 * @category constructors
 * @since 0.1.0
 */
export const Service =
  <Self>() =>
  <const Id extends string, P, I, A, PrincipalId extends string, U extends Permission.Any, Aliases extends string>(
    id: Id,
    options: {
      readonly policy:
        & Context.Key<P, Permission.Shape<I, A, PrincipalId, U>>
        & Permission.Policy<I, A, PrincipalId, U, Aliases>
      readonly tables: Iterable<Table<any>>
      readonly relations?: Iterable<RelationTable> | undefined
    }
  ): ServiceClass<Self, Id, P, I, U> => {
    const tableList = Array.from(options.tables)
    const relationList = Array.from(options.relations ?? [])
    const relationsMap = new Map(Arr.map(relationList, (mapping) => [mapping.relation, mapping] as const))

    /** @effect-diagnostics-next-line classSelfMismatch:off */
    class PermissionSqlService extends Context.Service<Self, Shape<I, U>>()(id) {}

    const layer = Layer.effect(
      PermissionSqlService,
      make(options.policy, { tables: tableList, relations: relationList })
    )
    const layerRelations = Layer.effect(Authorizer.Relations, makeRelationStore(relationsMap))

    return Object.assign(PermissionSqlService, {
      layer,
      layerRelations
    }) as any
  }
