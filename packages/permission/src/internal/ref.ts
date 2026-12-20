export const RefTypeId = "~@jpowersdev/effect-permission/Condition/Ref" as const

export type Source = "principal" | "resource"

/**
 * @internal
 */
export const makeRef = (source: Source, path: ReadonlyArray<string>): any => {
  const meta = { source, path }
  return new Proxy(
    { [RefTypeId]: meta },
    {
      get(_target, key) {
        if (key === RefTypeId) return meta
        if (typeof key === "symbol" || key === "then") return undefined
        if (key === "toJSON") return () => ({ _id: "Ref", source, path })
        return makeRef(source, [...path, key])
      }
    }
  )
}
