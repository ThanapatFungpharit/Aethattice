// Typed clients for the M2 resource, space, listing, trash and operation routes (contract M2 §5, §7, §13;
// docs/contracts/openapi/m2.yaml, checked by resources.openapi.test.ts). Every request goes through the
// consistency-token store ([R11] [R19]).
import type { ApiClient, HttpMethod } from "./client";
import { isWriteMethod } from "./client";
import {
  CONSISTENCY_HEADER,
  isConsistencyTokenInvalid,
  type ConsistencyStore,
  type ConsistencyTelemetry,
} from "./consistency";
import { idempotencyKey as defaultIdempotencyKey } from "./idempotency";
import { isApiError } from "./problem";

// ---- route table (the single source the client builds requests from; checked against m2.yaml) ----

export type ResourceRouteId =
  | "createResource"
  | "batchMove"
  | "getResource"
  | "updateResource"
  | "moveResource"
  | "trashResource"
  | "restoreResource"
  | "purgeResource"
  | "listChildren"
  | "listSpaces"
  | "createSpace"
  | "listTrash"
  | "getOperation";

export interface ResourceRoute {
  readonly method: HttpMethod;
  /** OpenAPI path template, e.g. `/api/v2/resources/{id}:move`. */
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
}

export const RESOURCE_ROUTES: Readonly<Record<ResourceRouteId, ResourceRoute>> = Object.freeze({
  createResource: { method: "POST", path: "/api/v2/resources", query: [], ifMatch: false, body: "CreateResource", success: 201, response: "Resource" },
  batchMove: { method: "POST", path: "/api/v2/resources:batchMove", query: [], ifMatch: false, body: "BatchMove", success: 202, response: "OperationAccepted" },
  getResource: { method: "GET", path: "/api/v2/resources/{id}", query: [], ifMatch: false, body: null, success: 200, response: "Resource" },
  updateResource: { method: "PATCH", path: "/api/v2/resources/{id}", query: [], ifMatch: true, body: "UpdateResource", success: 200, response: "Resource" },
  moveResource: { method: "POST", path: "/api/v2/resources/{id}:move", query: [], ifMatch: true, body: "MoveResource", success: 200, response: "Resource" },
  trashResource: { method: "POST", path: "/api/v2/resources/{id}:trash", query: [], ifMatch: true, body: null, success: 200, response: "Resource" },
  restoreResource: { method: "POST", path: "/api/v2/resources/{id}:restore", query: [], ifMatch: true, body: "RestoreResource", success: 200, response: "Resource" },
  purgeResource: { method: "POST", path: "/api/v2/resources/{id}:purge", query: [], ifMatch: false, body: null, success: 200, response: "Purged" },
  listChildren: { method: "GET", path: "/api/v2/resources/{id}/children", query: ["order", "page_size", "cursor"], ifMatch: false, body: null, success: 200, response: "ChildrenPage" },
  listSpaces: { method: "GET", path: "/api/v2/spaces", query: ["page_size", "cursor"], ifMatch: false, body: null, success: 200, response: "SpacesPage" },
  createSpace: { method: "POST", path: "/api/v2/spaces", query: [], ifMatch: false, body: "CreateSpace", success: 201, response: "Resource" },
  listTrash: { method: "GET", path: "/api/v2/spaces/{id}/trash", query: ["page_size", "cursor"], ifMatch: false, body: null, success: 200, response: "TrashPage" },
  getOperation: { method: "GET", path: "/api/v2/operations/{id}", query: ["items_from", "limit"], ifMatch: false, body: null, success: 200, response: "Operation" },
});

/** Request body fields per schema (checked against m2.yaml `components.schemas`). */
export const REQUEST_BODY_FIELDS: Readonly<Record<string, { readonly fields: readonly string[]; readonly required: readonly string[] }>> = Object.freeze({
  CreateResource: { fields: ["type", "parent", "name", "metadata"], required: ["type", "parent", "name"] },
  UpdateResource: { fields: ["name", "metadata"], required: [] },
  MoveResource: { fields: ["parent"], required: ["parent"] },
  RestoreResource: { fields: ["parent", "name"], required: [] },
  CreateSpace: { fields: ["name"], required: ["name"] },
  BatchMove: { fields: ["items", "destination"], required: ["items", "destination"] },
});

/** Fills `{id}` in a route path. IDs and URNs are percent-encoded; the `:verb` suffix stays literal. */
export function routePath(route: ResourceRoute, id?: string): string {
  if (!route.path.includes("{id}")) return route.path;
  if (id === undefined || id.length === 0) throw new TypeError("route needs an id");
  return route.path.replace("{id}", encodeURIComponent(id));
}

// ---- URNs (spec §4.1: cs:{tenant}:{type}:{id}) ----

export interface Urn {
  readonly tenant: string;
  readonly type: string;
  readonly id: string;
}

const URN_RE = /^cs:([^:\s/]+):([a-z0-9][a-z0-9._-]*):([^:\s/]+)$/;

/** Parses `cs:{tenant}:{type}:{id}`; undefined when malformed. Purely syntactic: says nothing about access. */
export function parseUrn(urn: string): Urn | undefined {
  const m = URN_RE.exec(urn);
  if (!m) return undefined;
  const [, tenant, type, id] = m;
  if (tenant === undefined || type === undefined || id === undefined) return undefined;
  return { tenant, type, id };
}

export function formatUrn(u: Urn): string {
  return `cs:${u.tenant}:${u.type}:${u.id}`;
}

/** The URN of an entry of a listing, which carries only `id` and `type`, in the tenant of `parentUrn`. */
export function siblingUrn(parentUrn: string, type: string, id: string): string | undefined {
  const p = parseUrn(parentUrn);
  return p ? formatUrn({ tenant: p.tenant, type, id }) : undefined;
}

// ---- wire types and decoders ----

export type SpaceKind = "personal" | "shared" | "app_private";
export type ResourceState = "active" | "trashed";

export interface Resource {
  readonly id: string;
  readonly urn: string;
  readonly type: string;
  readonly name: string;
  readonly parent_id: string | null;
  readonly space_id: string;
  readonly space_kind: SpaceKind | null;
  readonly state: ResourceState;
  readonly owner_id: string | null;
  readonly inherit: boolean;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly created_at_us?: number;
  readonly modified_at_us?: number;
  readonly trashed_at_us: number | null;
  readonly version: number;
  /** Mutation responses only. */
  readonly consistency_token?: string;
}

export interface ChildEntry {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly modified_at_us?: number;
}

export interface TrashEntry {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly parent_id: string | null;
  readonly trashed_at_us?: number;
  readonly trashed_by: string | null;
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly next_cursor: string | null;
}

export interface Purged {
  readonly id: string;
  readonly state: "purged";
  readonly consistency_token?: string;
}

export interface OperationAccepted {
  readonly operation_id: string;
  readonly state: string;
}

export type OperationState = "preparing" | "accepted" | "running" | "completed" | "blocked_for_operator";

export interface OperationItem {
  readonly index: number;
  readonly resource_id: string;
  readonly code: string | null;
}

export interface Operation {
  readonly operation_id: string;
  readonly kind: string;
  readonly state: OperationState;
  readonly item_count: number;
  readonly progress: number;
  readonly items: readonly OperationItem[];
}

export type ListingOrder = "name" | "modified" | "type";
export const LISTING_ORDERS: readonly ListingOrder[] = ["name", "modified", "type"];
/** §7.3: page size ≤ 200. */
export const MAX_PAGE_SIZE = 200;

type Json = Record<string, unknown>;

function isRecord(v: unknown): v is Json {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(r: Json, k: string): string {
  const v = r[k];
  if (typeof v !== "string" || v.length === 0) throw new TypeError(`${k} missing`);
  return v;
}

function strOrNull(r: Json, k: string): string | null {
  const v = r[k];
  if (v === null || v === undefined) return null;
  if (typeof v !== "string") throw new TypeError(`${k} must be a string or null`);
  return v;
}

function int(r: Json, k: string): number {
  const v = r[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new TypeError(`${k} must be an integer`);
  return v;
}

function optInt(r: Json, k: string): Partial<Record<string, number>> {
  const v = r[k];
  if (v === undefined || v === null) return {};
  return { [k]: int(r, k) };
}

function optToken(r: Json): { consistency_token?: string } {
  const v = r.consistency_token;
  if (v === undefined) return {};
  if (typeof v !== "string") throw new TypeError("consistency_token must be a string");
  return { consistency_token: v };
}

const SPACE_KINDS: ReadonlySet<string> = new Set(["personal", "shared", "app_private"]);

export function decodeResource(v: unknown): Resource {
  if (!isRecord(v)) throw new TypeError("resource: not an object");
  const state = v.state;
  if (state !== "active" && state !== "trashed") throw new TypeError("state");
  if (typeof v.inherit !== "boolean") throw new TypeError("inherit");
  if (!isRecord(v.metadata)) throw new TypeError("metadata");
  const kind = v.space_kind;
  if (kind !== undefined && kind !== null && (typeof kind !== "string" || !SPACE_KINDS.has(kind))) throw new TypeError("space_kind");
  const trashed = v.trashed_at_us;
  return {
    id: str(v, "id"),
    urn: str(v, "urn"),
    type: str(v, "type"),
    name: str(v, "name"),
    parent_id: strOrNull(v, "parent_id"),
    space_id: str(v, "space_id"),
    space_kind: (kind ?? null) as SpaceKind | null,
    state,
    owner_id: strOrNull(v, "owner_id"),
    inherit: v.inherit,
    metadata: v.metadata,
    ...optInt(v, "created_at_us"),
    ...optInt(v, "modified_at_us"),
    trashed_at_us: trashed === undefined || trashed === null ? null : int(v, "trashed_at_us"),
    version: int(v, "version"),
    ...optToken(v),
  };
}

export function decodeChildEntry(v: unknown): ChildEntry {
  if (!isRecord(v)) throw new TypeError("entry: not an object");
  return { id: str(v, "id"), name: str(v, "name"), type: str(v, "type"), ...optInt(v, "modified_at_us") };
}

export function decodeTrashEntry(v: unknown): TrashEntry {
  if (!isRecord(v)) throw new TypeError("trash entry: not an object");
  return {
    id: str(v, "id"),
    name: str(v, "name"),
    type: str(v, "type"),
    parent_id: strOrNull(v, "parent_id"),
    ...optInt(v, "trashed_at_us"),
    trashed_by: strOrNull(v, "trashed_by"),
  };
}

export function decodePage<T>(item: (v: unknown) => T): (body: unknown) => Page<T> {
  return (body) => {
    if (!isRecord(body) || !Array.isArray(body.items)) throw new TypeError("items missing");
    const next = body.next_cursor;
    if (next !== undefined && next !== null && (typeof next !== "string" || next.length === 0)) throw new TypeError("next_cursor");
    return { items: body.items.map(item), next_cursor: next ?? null };
  };
}

export function decodePurged(v: unknown): Purged {
  if (!isRecord(v) || v.state !== "purged") throw new TypeError("purged");
  return { id: str(v, "id"), state: "purged", ...optToken(v) };
}

export function decodeOperationAccepted(v: unknown): OperationAccepted {
  if (!isRecord(v)) throw new TypeError("operation: not an object");
  return { operation_id: str(v, "operation_id"), state: str(v, "state") };
}

const OP_STATES: ReadonlySet<string> = new Set(["preparing", "accepted", "running", "completed", "blocked_for_operator"]);

export function decodeOperation(v: unknown): Operation {
  if (!isRecord(v)) throw new TypeError("operation: not an object");
  const state = str(v, "state");
  if (!OP_STATES.has(state)) throw new TypeError("operation state");
  const rawItems = v.items ?? [];
  if (!Array.isArray(rawItems)) throw new TypeError("items");
  const items = rawItems.map((i): OperationItem => {
    if (!isRecord(i)) throw new TypeError("item");
    return { index: int(i, "index"), resource_id: str(i, "resource_id"), code: strOrNull(i, "code") };
  });
  return {
    operation_id: str(v, "operation_id"),
    kind: str(v, "kind"),
    state: state as OperationState,
    item_count: int(v, "item_count"),
    progress: int(v, "progress"),
    items,
  };
}

// ---- client ----

export interface ResourcesClientOptions {
  /** An authenticated client (its auth hook is the M1 session). */
  readonly client: ApiClient;
  readonly store: ConsistencyStore;
  /** The current tenant (the access token's `tid`), or undefined when signed out. Keys the token store. */
  readonly tenant: () => string | undefined;
  /** Told when tokens are dropped after `consistency_token_invalid` ([R19]). */
  readonly telemetry?: ConsistencyTelemetry;
  readonly idempotencyKeyFactory?: () => string;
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
  /** The resource version the change is based on; sent as `If-Match: "<version>"` (§5.2). */
  readonly ifVersion?: number;
}

export interface PageOptions extends CallOptions {
  readonly pageSize?: number;
  readonly cursor?: string;
}

export interface ChildrenOptions extends PageOptions {
  readonly order?: ListingOrder;
}

export interface CreateResourceInput {
  readonly type: string;
  /** Parent resource ID or URN. */
  readonly parent: string;
  readonly name: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface RestoreInput {
  /** New parent (needs `create_child` there). */
  readonly parent?: string;
  /** New name, e.g. after `name_exists`. */
  readonly name?: string;
}

interface Invocation<T> {
  readonly id?: string;
  readonly query?: Readonly<Record<string, string | number | undefined>>;
  readonly body?: unknown;
  readonly ifVersion?: number;
  readonly idempotencyKey?: string;
  readonly signal?: AbortSignal;
  readonly decode: (body: unknown) => T;
}

function checkPageSize(n: number | undefined): void {
  if (n !== undefined && (!Number.isInteger(n) || n < 1 || n > MAX_PAGE_SIZE)) throw new RangeError("page size must be 1..200");
}

function sig(signal: AbortSignal | undefined): { signal?: AbortSignal } {
  return signal !== undefined ? { signal } : {};
}

/**
 * Resource, space, listing, trash and operation client (M2).
 *
 * Consistency ([R11] [R19], §14):
 * - each request carries up to 4 held tokens of the current tenant in `CS-Consistency`;
 * - a mutation's response context (header, else body `consistency_token`) replaces every token the request sent;
 * - `consistency_token_invalid`: the tokens the request sent are dropped (the problem does not say which one was
 *   rejected) and reported to telemetry; a read is retried once with what remains; a write is never retried without
 *   its tokens — its error is surfaced;
 * - `unavailable` (including `projection_behind` with a `consistency_token` and `revocation_stale`) is retried by
 *   the ApiClient's D.3 policy with backoff, every attempt with the same tokens and Idempotency-Key.
 */
export class ResourcesClient {
  private readonly client: ApiClient;
  private readonly store: ConsistencyStore;
  private readonly tenant: () => string | undefined;
  private readonly telemetry: ConsistencyTelemetry | undefined;
  private readonly newKey: () => string;

  constructor(opts: ResourcesClientOptions) {
    this.client = opts.client;
    this.store = opts.store;
    this.tenant = opts.tenant;
    this.telemetry = opts.telemetry;
    this.newKey = opts.idempotencyKeyFactory ?? defaultIdempotencyKey;
  }

  /** `POST /api/v2/resources` (§5.1): 201 after the creation pivot. */
  createResource(input: CreateResourceInput, opts: WriteOptions = {}): Promise<Resource> {
    return this.call("createResource", { body: input, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `POST /api/v2/resources:batchMove` (§5.6): 202 with the operation. */
  batchMove(items: readonly string[], destination: string, opts: WriteOptions = {}): Promise<OperationAccepted> {
    if (items.length < 1 || items.length > 10_000) throw new RangeError("batch move takes 1..10000 items");
    return this.call("batchMove", { body: { items, destination }, decode: decodeOperationAccepted, ...this.writeOpts(opts) });
  }

  /** `GET /api/v2/resources/{id}` (ID or URN). */
  getResource(id: string, opts: CallOptions = {}): Promise<Resource> {
    return this.call("getResource", { id, decode: decodeResource, ...sig(opts.signal) });
  }

  /** `PATCH /api/v2/resources/{id}` with a new name (§5.2). */
  rename(id: string, name: string, opts: VersionedWriteOptions = {}): Promise<Resource> {
    return this.call("updateResource", { id, body: { name }, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `PATCH /api/v2/resources/{id}` with new metadata (§5.2). */
  updateMetadata(id: string, metadata: Readonly<Record<string, unknown>>, opts: VersionedWriteOptions = {}): Promise<Resource> {
    return this.call("updateResource", { id, body: { metadata }, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `POST /api/v2/resources/{id}:move` (§5.3). */
  move(id: string, parent: string, opts: VersionedWriteOptions = {}): Promise<Resource> {
    return this.call("moveResource", { id, body: { parent }, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `POST /api/v2/resources/{id}:trash` (§5.4). */
  trash(id: string, opts: VersionedWriteOptions = {}): Promise<Resource> {
    return this.call("trashResource", { id, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `POST /api/v2/resources/{id}:restore` (§5.4). */
  restore(id: string, input: RestoreInput = {}, opts: VersionedWriteOptions = {}): Promise<Resource> {
    const body = { ...(input.parent !== undefined && { parent: input.parent }), ...(input.name !== undefined && { name: input.name }) };
    return this.call("restoreResource", { id, body, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `POST /api/v2/resources/{id}:purge` (§5.5). */
  purge(id: string, opts: WriteOptions = {}): Promise<Purged> {
    return this.call("purgeResource", { id, decode: decodePurged, ...this.writeOpts(opts) });
  }

  /** `GET /api/v2/resources/{id}/children` (§7). */
  listChildren(id: string, opts: ChildrenOptions = {}): Promise<Page<ChildEntry>> {
    checkPageSize(opts.pageSize);
    return this.call("listChildren", {
      id,
      query: { order: opts.order, page_size: opts.pageSize, cursor: opts.cursor },
      decode: decodePage(decodeChildEntry),
      ...sig(opts.signal),
    });
  }

  /** `GET /api/v2/spaces` (§7.4). */
  listSpaces(opts: PageOptions = {}): Promise<Page<Resource>> {
    checkPageSize(opts.pageSize);
    return this.call("listSpaces", { query: { page_size: opts.pageSize, cursor: opts.cursor }, decode: decodePage(decodeResource), ...sig(opts.signal) });
  }

  /** `POST /api/v2/spaces`: a shared space owned by the caller. */
  createSpace(name: string, opts: WriteOptions = {}): Promise<Resource> {
    return this.call("createSpace", { body: { name }, decode: decodeResource, ...this.writeOpts(opts) });
  }

  /** `GET /api/v2/spaces/{id}/trash` (§5.4). */
  listTrash(spaceId: string, opts: PageOptions = {}): Promise<Page<TrashEntry>> {
    checkPageSize(opts.pageSize);
    return this.call("listTrash", {
      id: spaceId,
      query: { page_size: opts.pageSize, cursor: opts.cursor },
      decode: decodePage(decodeTrashEntry),
      ...sig(opts.signal),
    });
  }

  /** `GET /api/v2/operations/{id}` (§5.6). */
  getOperation(id: string, opts: CallOptions & { readonly itemsFrom?: number; readonly limit?: number } = {}): Promise<Operation> {
    return this.call("getOperation", { id, query: { items_from: opts.itemsFrom, limit: opts.limit }, decode: decodeOperation, ...sig(opts.signal) });
  }

  private writeOpts(opts: VersionedWriteOptions): { ifVersion?: number; idempotencyKey?: string; signal?: AbortSignal } {
    return {
      ...(opts.ifVersion !== undefined && { ifVersion: opts.ifVersion }),
      ...(opts.idempotencyKey !== undefined && { idempotencyKey: opts.idempotencyKey }),
      ...sig(opts.signal),
    };
  }

  private async call<T>(routeId: ResourceRouteId, inv: Invocation<T>): Promise<T> {
    const route = RESOURCE_ROUTES[routeId];
    const path = routePath(route, inv.id);
    const write = isWriteMethod(route.method);
    const key = write ? (inv.idempotencyKey ?? this.newKey()) : undefined;
    const tenant = this.tenant();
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
          ...(key !== undefined && { idempotencyKey: key }),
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
  if (!isRecord(data)) return undefined;
  const t = data.consistency_token;
  return typeof t === "string" ? t : undefined;
}
