// Small validating readers for JSON response bodies (no schema library; each decoder states its schema).
export type Json = Record<string, unknown>;

export function isRecord(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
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

export function optInt(r: Json, k: string): Partial<Record<string, number>> {
  const v = r[k];
  if (v === undefined || v === null) return {};
  return { [k]: int(r, k) };
}

export function optToken(r: Json): { consistency_token?: string } {
  const v = r.consistency_token;
  if (v === undefined) return {};
  if (typeof v !== "string") throw new TypeError("consistency_token must be a string");
  return { consistency_token: v };
}

