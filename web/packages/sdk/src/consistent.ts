// Route-table driven requests with the consistency-context store (contract M2 §3, §8.1). Every M2 client builds its
// requests from a frozen route table, which m2-openapi.test.ts checks against docs/contracts/openapi/m2.yaml, and
// sends them through ConsistentCaller.
import type { ApiClient, HttpMethod } from "./client";
import { CONSISTENCY_HEADER, isContextRejected, type ConsistencyStore } from "./consistency";
import { idempotencyKey as defaultIdempotencyKey } from "./idempotency";
import { ApiError, isApiError, parseProblem, synthesizeProblem, type Problem } from "./problem";
import { systemClock, type Clock } from "./retry";
import { int, isRecord, oneOf, record, str } from "./wire";

export interface ApiRoute {
  readonly method: HttpMethod;
  /** Path template below `/api/v2`, as in m2.yaml, e.g. `/resources/{id}/shares/{share_id}`. */
  readonly path: string;
  /** Query parameters the client may send. */
  readonly query?: readonly string[];
  /** Request body fields; the ones that may be absent end with `?`. */
  readonly body?: readonly string[];
  /** Needs `If-Match` (a version). */
  readonly ifMatch?: true;
  /** Takes an `Idempotency-Key`. */
  readonly idempotent?: true;
  /** `x-cs-ctx`: a read decided at or after the context it carries. */
  readonly ctx?: true;
  /** `x-cs-ctx-out`: a write that returns a context. */
  readonly ctxOut?: true;
}

export const API_BASE = "/api/v2";

/** Path parameter names of a template, in order (`{id}`, `{share_id}`, …). */
export function pathParams(path: string): string[] {
  return [...path.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "");
}

/** Fills every `{name}` of a route path. Values are percent-encoded. */
export function fillPath(path: string, params: Readonly<Record<string, string>> = {}): string {
  return path.replace(/\{(\w+)\}/g, (_, name: string) => {
    const v = params[name];
    if (v === undefined || v.length === 0) throw new TypeError(`route needs ${name}`);
    return encodeURIComponent(v);
  });
}

export interface ConsistentCallerOptions {
  /** An authenticated client (its auth hook is the M1 session, or a link token for link principals). */
  readonly client: ApiClient;
  readonly store: ConsistencyStore;
  /** The current tenant (the token's `tid`), or undefined when signed out. Keys the context store. */
  readonly tenant: () => string | undefined;
  readonly idempotencyKeyFactory?: () => string;
  /** Used between two looks at a running operation. */
  readonly clock?: Clock;
}

export interface Invocation<T> {
  readonly params?: Readonly<Record<string, string>>;
  readonly query?: Readonly<Record<string, string | number | undefined>>;
  readonly body?: unknown;
  readonly version?: number;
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

/** Options of paged reads. */
export interface PageOptions extends CallOptions {
  /** 1–1000; the server's default is 100. */
  readonly pageSize?: number;
  readonly cursor?: string;
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly next_cursor: string | null;
}

/** §8.3: page size 1–1000. */
export const MAX_PAGE_SIZE = 1000;

export function pageQuery(opts: PageOptions): { cursor: string | undefined; page_size: number | undefined } {
  const n = opts.pageSize;
  if (n !== undefined && (!Number.isInteger(n) || n < 1 || n > MAX_PAGE_SIZE)) throw new RangeError("page size must be 1..1000");
  return { cursor: opts.cursor, page_size: n };
}

export function decodePage<T>(item: (v: unknown) => T): (body: unknown) => Page<T> {
  return (body) => {
    const r = record(body, "page");
    if (!Array.isArray(r.items)) throw new TypeError("items missing");
    const next = r.next_cursor;
    if (next !== null && (typeof next !== "string" || next.length === 0)) throw new TypeError("next_cursor");
    return { items: r.items.map(item), next_cursor: next };
  };
}

export function callOpts(opts: WriteOptions): { idempotencyKey?: string; signal?: AbortSignal } {
  return {
    ...(opts.idempotencyKey !== undefined && { idempotencyKey: opts.idempotencyKey }),
    ...(opts.signal !== undefined && { signal: opts.signal }),
  };
}

// ---- operations (sagas, §8.1) ----

export const OPERATION_STATES = ["accepted", "committed", "completed", "failed"] as const;
export type OperationState = (typeof OPERATION_STATES)[number];

export interface OperationProgress {
  readonly done: number;
  readonly total: number;
}

export interface Operation {
  readonly id: string;
  readonly type: string;
  readonly state: OperationState;
  /** The endpoint's success body, or a problem when the operation failed. */
  readonly result?: unknown;
  readonly progress?: OperationProgress;
}

export interface OperationAccepted {
  readonly operation_id: string;
  readonly state: "accepted" | "committed";
}

export function decodeOperationAccepted(v: unknown): OperationAccepted {
  const r = record(v, "operation");
  return { operation_id: str(r, "operation_id"), state: oneOf(r, "state", ["accepted", "committed"]) };
}

export function decodeOperation(v: unknown): Operation {
  const r = record(v, "operation");
  const p = r.progress;
  return {
    id: str(r, "id"),
    type: str(r, "type"),
    state: oneOf(r, "state", OPERATION_STATES),
    ...(r.result !== undefined && r.result !== null && { result: r.result }),
    ...(isRecord(p) && { progress: { done: int(p, "done"), total: int(p, "total") } }),
  };
}

/** A problem inside a success body (an operation's result, a bulk move's item). */
export function embeddedProblem(v: unknown): Problem {
  const parsed = parseProblem(v);
  return parsed.ok ? parsed.problem : synthesizeProblem("internal");
}

export interface FollowOptions extends CallOptions {
  readonly onProgress?: (p: OperationProgress) => void;
  /** Give up looking after this time; the operation itself goes on. */
  readonly timeoutMs?: number;
}

const GET_OPERATION: ApiRoute = { method: "GET", path: "/operations/{id}", ctx: true };
export const OPERATION_ROUTES = Object.freeze({ getOperation: GET_OPERATION });

const POLL_FIRST_MS = 250;
const POLL_MAX_MS = 5_000;
/** How long a creation is followed after `202` before it is reported as timed out. */
export const FOLLOW_TIMEOUT_MS = 120_000;

/**
 * Sends route-table requests with the consistency context (§3.4):
 * - a read marked ctx carries the newest context of the current tenant;
 * - a write that returns a context carries it too, because the returned one covers only what the request brought
 *   (§3.2), and such writes run one after the other;
 * - a rejected context (malformed, expired) is forgotten and the request sent once more without it, with the same
 *   Idempotency-Key: the server rejects a context before it does anything (§3.3);
 * - `unavailable` (`projection_behind`, `revocation_stale`) is retried by the ApiClient's D.3 policy, every attempt
 *   with the same context and Idempotency-Key.
 */
export class ConsistentCaller {
  private readonly opts: ConsistentCallerOptions;
  private readonly clock: Clock;

  constructor(opts: ConsistentCallerOptions) {
    this.opts = opts;
    this.clock = opts.clock ?? systemClock;
  }

  call<T>(route: ApiRoute, inv: Invocation<T>): Promise<T> {
    return route.ctxOut === true ? this.opts.store.inOrder(() => this.send(route, inv)) : this.send(route, inv);
  }

  /** `GET /operations/{id}`. */
  getOperation(id: string, opts: CallOptions = {}): Promise<Operation> {
    return this.call(GET_OPERATION, { params: { id }, decode: decodeOperation, ...callOpts(opts) });
  }

  /**
   * Looks at an operation until it is completed or failed. Resolves with the decoded success body, rejects with the
   * operation's own problem, or with `timeout` when `timeoutMs` passes first.
   */
  async follow<T>(id: string, decode: (result: unknown) => T, opts: FollowOptions = {}): Promise<T> {
    const tenant = this.opts.tenant();
    const generation = this.opts.store.generation;
    const start = this.clock.now();
    for (let delay = POLL_FIRST_MS; ; delay = Math.min(delay * 2, POLL_MAX_MS)) {
      const op = await this.getOperation(id, opts);
      if (op.progress) opts.onProgress?.(op.progress);
      if (op.state === "failed") throw new ApiError(embeddedProblem(op.result), { synthesized: false, attempts: 1 });
      if (op.state === "completed") {
        this.learn(tenant, generation, bodyToken(op.result));
        return decode(op.result);
      }
      if (opts.timeoutMs !== undefined && this.clock.now() - start >= opts.timeoutMs) {
        throw new ApiError(synthesizeProblem("timeout"), { synthesized: true, attempts: 1 });
      }
      await this.clock.sleep(delay, opts.signal);
    }
  }

  private async send<T>(route: ApiRoute, inv: Invocation<T>): Promise<T> {
    const { client, store } = this.opts;
    const path = API_BASE + fillPath(route.path, inv.params);
    const key = route.idempotent === true ? (inv.idempotencyKey ?? (this.opts.idempotencyKeyFactory ?? defaultIdempotencyKey)()) : null;
    if (route.ifMatch === true && inv.version === undefined) throw new TypeError(`${route.path} needs a version`);
    const tenant = route.ctx === true || route.ctxOut === true ? this.opts.tenant() : undefined;
    const generation = store.generation;
    let context = tenant !== undefined ? store.get(tenant) : undefined;
    for (;;) {
      try {
        const r = await client.request(route.method, path, {
          headers: {
            ...(context !== undefined && { [CONSISTENCY_HEADER]: context }),
            ...(route.ifMatch === true && { "If-Match": `"${inv.version ?? ""}"` }),
          },
          ...(inv.query !== undefined && { query: inv.query }),
          ...(inv.body !== undefined && { body: inv.body }),
          idempotencyKey: key,
          // A POST that only reads (`/authz/check`) may be repeated like a GET.
          ...(route.ctx === true && { readOnly: true }),
          ...(inv.signal !== undefined && { signal: inv.signal }),
          decode: inv.decode,
        });
        if (route.ctxOut === true) this.learn(tenant, generation, r.headers.get(CONSISTENCY_HEADER) ?? bodyToken(r.data));
        return r.data;
      } catch (e) {
        if (isApiError(e) && tenant !== undefined && context !== undefined && isContextRejected(e.problem)) {
          store.drop(tenant, context);
          context = undefined;
          continue;
        }
        // A failed write can still have happened (`outcome_unknown`); its problem then says what to read after (D.1).
        if (route.ctxOut === true && isApiError(e)) this.learn(tenant, generation, e.problem.consistency_token);
        throw e;
      }
    }
  }

  private learn(tenant: string | undefined, generation: number, token: string | undefined): void {
    if (tenant !== undefined && token !== undefined && this.opts.store.generation === generation) this.opts.store.record(tenant, token);
  }
}

function bodyToken(data: unknown): string | undefined {
  return isRecord(data) && typeof data.consistency_token === "string" ? data.consistency_token : undefined;
}
