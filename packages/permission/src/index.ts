/**
 * Permission rules, decisions, and enforcement for Effect applications.
 *
 * `Principal` is the caller a check is about. `Condition` is the inspectable
 * expression language rules are written in. `Permission` declares rules per
 * resource type and builds the application's typed `Policy` object.
 * `Authorizer` is the service that makes decisions, in process or through a
 * remote engine. `Relation` declares facts that live elsewhere, such as
 * memberships. `PermissionError` holds the errors checks fail with.
 * `PermissionMap` describes and formats declared rules for humans and tools.
 * `PermissionMiddleware` enforces rules at HttpApi endpoints and RPCs.
 *
 * @stability experimental
 * @since 0.1.0
 */

// @barrel

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as Authorizer from "./Authorizer.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as Condition from "./Condition.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as Permission from "./Permission.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as PermissionError from "./PermissionError.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as PermissionMap from "./PermissionMap.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as PermissionMiddleware from "./PermissionMiddleware.ts"

/**
 * @stability experimental
 * @since 0.1.0
 */
export * as Principal from "./Principal.ts"

/**
 * @stability experimental
 * @since 0.12.0
 */
export * as Relation from "./Relation.ts"
