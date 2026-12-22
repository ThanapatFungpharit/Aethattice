// Small validating readers for JSON response bodies (no schema library; each decoder states its schema).
export type Json = Record<string, unknown>;

export function isRecord(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** `v` as an object, or a TypeError naming `what`. */
export function record(v: unknown, what: string): Json {
  if (!isRecord(v)) throw new TypeError(`${what}: not an object`);
  return v;
}

export function str(r: Json, k: string): string {
  const v = r[k];
  if (typeof v !== "string" || v.length === 0) throw new TypeError(`${k} missing`);
  return v;
}

export function strOrNull(r: Json, k: string): string | null {
  const v = r[k];
  if (v === null || v === undefined) return null;
  if (typeof v !== "string") throw new TypeError(`${k} must be a string or null`);
  return v;
}

export function int(r: Json, k: string): number {
  const v = r[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new TypeError(`${k} must be an integer`);
  return v;
}

export function bool(r: Json, k: string): boolean {
  const v = r[k];
  if (typeof v !== "boolean") throw new TypeError(`${k} must be a boolean`);
  return v;
}

/** One of a closed set of strings. */
export function oneOf<T extends string>(r: Json, k: string, values: readonly T[]): T {
  const v = r[k];
  const found = values.find((x) => x === v);
  if (found === undefined) throw new TypeError(`${k} has an unknown value`);
  return found;
}

/** An RFC 3339 timestamp, kept as the server's string. */
export function timestamp(r: Json, k: string): string {
  const v = str(r, k);
  if (Number.isNaN(Date.parse(v))) throw new TypeError(`${k} must be a timestamp`);
  return v;
}

export function timestampOrNull(r: Json, k: string): string | null {
  return r[k] === null || r[k] === undefined ? null : timestamp(r, k);
}

export function list<T>(r: Json, k: string, item: (v: unknown) => T): T[] {
  const v = r[k];
  if (!Array.isArray(v)) throw new TypeError(`${k} missing`);
  return v.map(item);
}

export function optToken(r: Json): { consistency_token?: string } {
  const v = r.consistency_token;
  if (v === undefined) return {};
  if (typeof v !== "string") throw new TypeError("consistency_token must be a string");
  return { consistency_token: v };
}
