/** Sort object keys recursively so the serialization is deterministic. */
function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeys);
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = sortKeys(record[key]);
    }
    return sorted;
  }
  return value;
}

/** Deterministic JSON serialization used as the canonical signing input. */
export function stableStringify(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}
