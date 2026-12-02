// Route-table driven requests with the consistency-token store (contract M2 §6.3, §14 [R11] [R19]). Every M2 client
// (resources, sharing, directory, admin) builds its requests from a frozen route table checked against
// docs/contracts/openapi/m2.yaml (resources.openapi.test.ts) and sends them through ConsistentCaller.
import type { ApiClient, HttpMethod } from "./client";
import { isWriteMethod } from "./client";
import { CONSISTENCY_HEADER, isConsistencyTokenInvalid, type ConsistencyStore, type ConsistencyTelemetry } from "./consistency";
import { idempotencyKey as defaultIdempotencyKey } from "./idempotency";
import { isApiError } from "./problem";

export interface ApiRoute {
  readonly method: HttpMethod;
  /** OpenAPI path template, e.g. `/api/v2/resources/{id}/shares/{share_id}:resend-invite`. */
  readonly path: string;
  /** Query parameters the client may send. */
  readonly query: readonly string[];
  /** Sends `If-Match` when the caller gives a version. */
  readonly ifMatch: boolean;
  /** Request body schema name in m2.yaml `components.schemas`, or null for no body. */
  readonly body: string | null;
  /** Success status. */
  readonly success: number;
  /** Success body schema name in m2.yaml `components.schemas`. */
  readonly response: string;
  /** False for a route without the `CS-Consistency` parameter (link resolve). Default: true. */
  readonly consistency?: boolean;
  /** False for a write without the `Idempotency-Key` parameter (link resolve). Default: true on writes. */
  readonly idempotent?: boolean;
}

/** Path parameter names of a template, in order (`{id}`, `{share_id}`, …). */
export function pathParams(path: string): string[] {
  return [...path.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "");
}

/** Fills every `{name}` of a route path. Values are percent-encoded; a `:verb` suffix stays literal. */
export function fillPath(path: string, params: Readonly<Record<string, string>> = {}): string {
  return path.replace(/\{(\w+)\}/g, (_, name: string) => {
    const v = params[name];
    if (v === undefined || v.length === 0) throw new TypeError(`route needs ${name}`);
    return encodeURIComponent(v);
  });
}

export function sendsConsistency(route: ApiRoute): boolean {
  return route.consistency !== false;
}

export function sendsIdempotencyKey(route: ApiRoute): boolean {
  return isWriteMethod(route.method) && route.idempotent !== false;
}

export interface ConsistentCallerOptions {
  /** An authenticated client (its auth hook is the M1 session, or a link token for link principals). */
  readonly client: ApiClient;
  readonly store: ConsistencyStore;
  /** The current tenant (the token's `tid`), or undefined when signed out. Keys the token store. */
  readonly tenant: () => string | undefined;
  /** Told when tokens are dropped after `consistency_token_invalid` ([R19]). */
  readonly telemetry?: ConsistencyTelemetry;
  readonly idempotencyKeyFactory?: () => string;
}

export interface Invocation<T> {
  readonly params?: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, string | number | undefined>>;
  readonly body?: unknown;
  readonly ifVersion?: number;
  readonly idempotencyKey?: string;
  readonly signal?: AbortSignal;
  readonly decode: (body: unknown) => T;
}

/** Options common to every call. */
export interface CallOptions {
  readonly signal?: AbortSignal;
}

/** Options of mutations. */
export interface WriteOptions extends CallOptions {
  /** Idempotency-Key; a fresh one per call by default, reused by the client's retries (App. C rule C4). */
  readonly idempotencyKey?: string;
}

/** Options of mutations that accept `If-Match`. */
export interface VersionedWriteOptions extends WriteOptions {
  /** The version the change is based on; sent as `If-Match: "<version>"`. */
  readonly ifVersion?: number;
}

export function sig(signal: AbortSignal | undefined): { signal?: AbortSignal } {
  return signal !== undefined ? { signal } : {};
}

export function writeOpts(opts: VersionedWriteOptions): { ifVersion?: number; idempotencyKey?: string; signal?: AbortSignal } {
  return {
    ...(opts.ifVersion !== undefined && { ifVersion: opts.ifVersion }),
    ...(opts.idempotencyKey !== undefined && { idempotencyKey: opts.idempotencyKey }),
    ...sig(opts.signal),
  };
}

/**
 * Sends route-table requests with the consistency-token store ([R11] [R19], §14):
 * - each request carries up to 4 held tokens of the current tenant in `CS-Consistency`;
 * - a mutation's response context (header, else body `consistency_token`) replaces every token the request sent;
 * - `consistency_token_invalid`: the tokens the request sent are dropped (the problem does not say which one was
 *   rejected) and reported to telemetry; a read is retried once with what remains; a write is never retried without
 *   its tokens — its error is surfaced;
 * - `unavailable` (including `projection_behind` with a `consistency_token` and `revocation_stale`) is retried by
 *   the ApiClient's D.3 policy with backoff, every attempt with the same tokens and Idempotency-Key.
 */
export class ConsistentCaller {
  private readonly client: ApiClient;
  private readonly store: ConsistencyStore;
  private readonly tenant: () => string | undefined;
  private readonly telemetry: ConsistencyTelemetry | undefined;
  private readonly newKey: () => string;

  constructor(opts: ConsistentCallerOptions) {
    this.client = opts.client;
    this.store = opts.store;
    this.tenant = opts.tenant;
    this.telemetry = opts.telemetry;
    this.newKey = opts.idempotencyKeyFactory ?? defaultIdempotencyKey;
  }

  async call<T>(route: ApiRoute, inv: Invocation<T>): Promise<T> {
    const path = fillPath(route.path, inv.params);
    const write = isWriteMethod(route.method);
    const key = sendsIdempotencyKey(route) ? (inv.idempotencyKey ?? this.newKey()) : undefined;
    const tenant = sendsConsistency(route) ? this.tenant() : undefined;
    const generation = this.store.generation;
    let sent = tenant !== undefined ? this.store.select(tenant) : [];
    let retried = false;
    for (;;) {
      const headers: Record<string, string> = {};
      if (sent.length > 0) headers[CONSISTENCY_HEADER] = sent.join(",");
      if (route.ifMatch && inv.ifVersion !== undefined) headers["If-Match"] = `"${inv.ifVersion}"`;
      const query = Object.fromEntries(Object.entries(inv.query ?? {}).filter(([k]) => route.query.includes(k)));
      try {
        const r = await this.client.request<T>(route.method, path, {
          headers,
          query,
          ...(inv.body !== undefined && { body: inv.body }),
          // A write without the Idempotency-Key parameter sends none (and is then never retried, D.3).
          ...(write && { idempotencyKey: key ?? null }),
          ...sig(inv.signal),
          decode: inv.decode,
        });
        if (write && tenant !== undefined && this.store.generation === generation) {
          const token = r.headers.get(CONSISTENCY_HEADER) ?? bodyToken(r.data);
          if (token !== undefined && token.length > 0) this.store.supersede(tenant, sent, token);
        }
        return r.data;
      } catch (e) {
        if (!isApiError(e) || !isConsistencyTokenInvalid(e.problem) || tenant === undefined || sent.length === 0) throw e;
        this.store.drop(tenant, sent);
        const retry = !write && !retried;
        this.telemetry?.({ kind: "consistency_tokens_dropped", count: sent.length, retried: retry });
        if (!retry) throw e;
        retried = true;
        sent = this.store.select(tenant);
      }
    }
  }
}

function bodyToken(data: unknown): string | undefined {
  if (typeof data !== "object" || data === null || Array.isArray(data)) return undefined;
  const t = (data as Record<string, unknown>).consistency_token;
  return typeof t === "string" ? t : undefined;
}
