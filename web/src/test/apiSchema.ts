// Fixture schemas are written in source order; these reshape them the way
// GET /meta/schemas really sends them (internal/api/meta.go): every object's
// keys alphabetized (Go maps) plus a top-level `x-order` with the author's
// property order.
function sortKeys(x: unknown): unknown {
  if (Array.isArray(x)) return x.map(sortKeys);
  if (x === null || typeof x !== 'object') return x;
  const o = x as Record<string, unknown>;
  return Object.fromEntries(Object.keys(o).sort().map((k) => [k, sortKeys(o[k])]));
}

export function apiSchema<T>(schema: T): T {
  const order = Object.keys((schema as { properties?: object }).properties ?? {});
  return sortKeys(order.length > 0 ? { ...schema, 'x-order': order } : schema) as T;
}

export function apiEntry<T extends { schema: unknown; grantSchema?: unknown }>(entry: T): T {
  return { ...entry, schema: apiSchema(entry.schema), ...(entry.grantSchema ? { grantSchema: sortKeys(entry.grantSchema) } : {}) };
}
