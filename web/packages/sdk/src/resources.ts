// Typed clients for spaces, resources, listings, trash and operations (contract M2 §8.3;
// docs/contracts/openapi/m2.yaml, checked by m2-openapi.test.ts).
import {
  ConsistentCaller,
  FOLLOW_TIMEOUT_MS,
  callOpts,
  decodeOperationAccepted,
  decodePage,
  embeddedProblem,
  pageQuery,
  type ApiRoute,
  type CallOptions,
  type ConsistentCallerOptions,
  type FollowOptions,
  type Operation,
  type OperationAccepted,
  type Page,
  type PageOptions,
  type WriteOptions,
} from "./consistent";
import type { Problem } from "./problem";
import { bool, int, isRecord, list, oneOf, optToken, record, str, strOrNull, timestamp, timestampOrNull } from "./wire";

export const RESOURCE_ROUTES = Object.freeze({
  listSpaces: { method: "GET", path: "/spaces", query: ["cursor", "page_size"], ctx: true },
  createSpace: { method: "POST", path: "/spaces", body: ["name"], idempotent: true, ctxOut: true },
  getSpacePolicy: { method: "GET", path: "/spaces/{id}/policy", ctx: true },
  updateSpacePolicy: { method: "PATCH", path: "/spaces/{id}/policy", body: ["moves_in?", "moves_out?"], ifMatch: true, idempotent: true },
  createResource: { method: "POST", path: "/resources", body: ["parent_id", "type", "name"], idempotent: true, ctxOut: true },
  getResource: { method: "GET", path: "/resources/{id}", ctx: true },
  renameResource: { method: "PATCH", path: "/resources/{id}", body: ["name"], ifMatch: true, idempotent: true },
  moveResource: { method: "POST", path: "/resources/{id}/move", body: ["parent_id"], ifMatch: true, idempotent: true, ctxOut: true },
  trashResource: { method: "POST", path: "/resources/{id}/trash", ifMatch: true, idempotent: true, ctxOut: true },
  restoreResource: { method: "POST", path: "/resources/{id}/restore", body: ["parent_id?"], ifMatch: true, idempotent: true, ctxOut: true },
  listChildren: { method: "GET", path: "/resources/{id}/children", query: ["order", "direction", "cursor", "page_size"], ctx: true },
  listTrash: { method: "GET", path: "/trash", query: ["cursor", "page_size"], ctx: true },
  bulkMove: { method: "POST", path: "/bulk/move", body: ["items", "parent_id"], idempotent: true },
  authzCheck: { method: "POST", path: "/authz/check", body: ["checks"], ctx: true },
} as const satisfies Readonly<Record<string, ApiRoute>>);

// ---- URNs (spec §4.1: cs:{tenant}:{type}:{id}) ----

export interface Urn {
  readonly tenant: string;
  readonly type: string;
  readonly id: string;
}

const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
const URN_RE = new RegExp(`^cs:(${UUID}):([a-z0-9][a-z0-9._-]*):(${UUID})$`);

/** Parses `cs:{tenant}:{type}:{id}`; undefined when malformed. Purely syntactic: says nothing about access. */
export function parseUrn(urn: string): Urn | undefined {
  const [, tenant, type, id] = URN_RE.exec(urn) ?? [];
  if (tenant === undefined || type === undefined || id === undefined) return undefined;
  return { tenant, type, id };
}

// ---- wire types and decoders ----

export type Permission =
  | "view"
  | "view_shares"
  | "comment"
  | "edit"
  | "create_child"
  | "move"
  | "trash"
  | "share"
  | "manage_inheritance"
  | "own"
  | "admin_read"
  | "admin_write"
  | "create_space";

export interface Resource {
  readonly id: string;
  readonly urn: string;
  readonly type: string;
  readonly name: string;
  /** Null for spaces. */
  readonly parent_id: string | null;
  readonly space_id: string;
  /** App. F.1 state. */
  readonly state: string;
  readonly owner_id: string;
  readonly created_at: string;
  readonly modified_at: string;
  readonly version: number;
  readonly inherit: boolean;
  readonly trashed_at: string | null;
  /** What the caller may do, for enabling actions. The server decides again on every request. */
  readonly capabilities: readonly string[];
  /** Answers to writes only. */
  readonly consistency_token?: string;
}

export type SpaceKind = "personal" | "shared";

export interface Space extends Resource {
  readonly kind: SpaceKind;
}

export type AllowDeny = "allow" | "deny";
export const ALLOW_DENY: readonly AllowDeny[] = ["allow", "deny"];

export interface SpacePolicy {
  readonly space_id: string;
  readonly moves_in: AllowDeny;
  readonly moves_out: AllowDeny;
  /** Of the policy, not of the space resource. */
  readonly version: number;
}

export interface CheckItem {
  readonly resource_id: string;
  readonly permission: Permission;
}

export interface CheckResult extends CheckItem {
  readonly allowed: boolean;
}

/** One moved, or not moved, item of a bulk move. */
export interface BulkMoveItem {
  readonly resource_id: string;
  /** Null when the item was moved. */
  readonly problem: Problem | null;
}

export function can(r: Pick<Resource, "capabilities">, permission: Permission): boolean {
  return r.capabilities.includes(permission);
}

export function decodeResource(v: unknown): Resource {
  const r = record(v, "resource");
  return {
    id: str(r, "id"),
    urn: str(r, "urn"),
    type: str(r, "type"),
    name: str(r, "name"),
    parent_id: strOrNull(r, "parent_id"),
    space_id: str(r, "space_id"),
    state: str(r, "state"),
    owner_id: str(r, "owner_id"),
    created_at: timestamp(r, "created_at"),
    modified_at: timestamp(r, "modified_at"),
    version: int(r, "version"),
    inherit: bool(r, "inherit"),
    trashed_at: timestampOrNull(r, "trashed_at"),
    capabilities: list(r, "capabilities", (c) => {
      if (typeof c !== "string") throw new TypeError("capabilities");
      return c;
    }),
    ...optToken(r),
  };
}

export function decodeSpace(v: unknown): Space {
  return { ...decodeResource(v), kind: oneOf(record(v, "space"), "kind", ["personal", "shared"]) };
}

export function decodeSpacePolicy(v: unknown): SpacePolicy {
  const r = record(v, "policy");
  return { space_id: str(r, "space_id"), moves_in: oneOf(r, "moves_in", ALLOW_DENY), moves_out: oneOf(r, "moves_out", ALLOW_DENY), version: int(r, "version") };
}

function decodeCheckResults(v: unknown): CheckResult[] {
  return list(record(v, "checks"), "results", (i) => {
    const r = record(i, "check");
    return { resource_id: str(r, "resource_id"), permission: str(r, "permission") as Permission, allowed: bool(r, "allowed") };
  });
}

export function decodeBulkMoveResult(v: unknown): BulkMoveItem[] {
  return list(record(v, "bulk move"), "items", (i) => {
    const r = record(i, "item");
    return { resource_id: str(r, "resource_id"), problem: r.problem === null || r.problem === undefined ? null : embeddedProblem(r.problem) };
  });
}

// ---- client ----

export type ListingOrder = "name" | "modified";
export type SortDirection = "asc" | "desc";
export const LISTING_ORDERS: readonly ListingOrder[] = ["name", "modified"];

export interface ChildrenOptions extends PageOptions {
  readonly order?: ListingOrder;
  readonly direction?: SortDirection;
}

export interface CreateResourceInput {
  readonly parent_id: string;
  readonly type: string;
  readonly name: string;
}

export const BULK_MOVE_MAX = 1000;
export const AUTHZ_CHECK_MAX = 50;

/**
 * Spaces, resources, listings, trash and operations (M2 §8.3). Changes to an existing resource need the version the
 * change is based on (`If-Match`); a stale one is `precondition_failed`.
 *
 * Creations are sagas: the server answers `201`, or `202` when it needs longer. The client then follows the operation,
 * so callers see one promise either way; `timeout` means that the outcome is still open and that the same
 * Idempotency-Key asks for it again.
 */
export class ResourcesClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  listSpaces(opts: PageOptions = {}): Promise<Page<Space>> {
    return this.caller.call(RESOURCE_ROUTES.listSpaces, { query: pageQuery(opts), decode: decodePage(decodeSpace), ...callOpts(opts) });
  }

  /** A shared space owned by the caller. */
  createSpace(name: string, opts: WriteOptions = {}): Promise<Space> {
    return this.create(RESOURCE_ROUTES.createSpace, { name }, decodeSpace, opts);
  }

  getSpacePolicy(id: string, opts: CallOptions = {}): Promise<SpacePolicy> {
    return this.caller.call(RESOURCE_ROUTES.getSpacePolicy, { params: { id }, decode: decodeSpacePolicy, ...callOpts(opts) });
  }

  /** `version` is the policy's, not the space's. */
  updateSpacePolicy(id: string, change: Partial<Pick<SpacePolicy, "moves_in" | "moves_out">>, version: number, opts: WriteOptions = {}): Promise<SpacePolicy> {
    return this.caller.call(RESOURCE_ROUTES.updateSpacePolicy, { params: { id }, body: change, version, decode: decodeSpacePolicy, ...callOpts(opts) });
  }

  createResource(input: CreateResourceInput, opts: WriteOptions = {}): Promise<Resource> {
    return this.create(RESOURCE_ROUTES.createResource, input, decodeResource, opts);
  }

  getResource(id: string, opts: CallOptions = {}): Promise<Resource> {
    return this.caller.call(RESOURCE_ROUTES.getResource, { params: { id }, decode: decodeResource, ...callOpts(opts) });
  }

  rename(id: string, name: string, version: number, opts: WriteOptions = {}): Promise<Resource> {
    return this.caller.call(RESOURCE_ROUTES.renameResource, { params: { id }, body: { name }, version, decode: decodeResource, ...callOpts(opts) });
  }

  move(id: string, parentId: string, version: number, opts: WriteOptions = {}): Promise<Resource> {
    return this.caller.call(RESOURCE_ROUTES.moveResource, { params: { id }, body: { parent_id: parentId }, version, decode: decodeResource, ...callOpts(opts) });
  }

  trash(id: string, version: number, opts: WriteOptions = {}): Promise<Resource> {
    return this.caller.call(RESOURCE_ROUTES.trashResource, { params: { id }, version, decode: decodeResource, ...callOpts(opts) });
  }

  /** Restores in place, or into `parentId`. */
  restore(id: string, parentId: string | undefined, version: number, opts: WriteOptions = {}): Promise<Resource> {
    return this.caller.call(RESOURCE_ROUTES.restoreResource, {
      params: { id },
      ...(parentId !== undefined && { body: { parent_id: parentId } }),
      version,
      decode: decodeResource,
      ...callOpts(opts),
    });
  }

  listChildren(id: string, opts: ChildrenOptions = {}): Promise<Page<Resource>> {
    const query = { order: opts.order, direction: opts.direction, ...pageQuery(opts) };
    return this.caller.call(RESOURCE_ROUTES.listChildren, { params: { id }, query, decode: decodePage(decodeResource), ...callOpts(opts) });
  }

  /** What the caller trashed and can still restore. */
  listTrash(opts: PageOptions = {}): Promise<Page<Resource>> {
    return this.caller.call(RESOURCE_ROUTES.listTrash, { query: pageQuery(opts), decode: decodePage(decodeResource), ...callOpts(opts) });
  }

  /** Starts a bulk move (always `202`); {@link followBulkMove} reports its progress and outcome. */
  bulkMove(items: readonly string[], parentId: string, opts: WriteOptions = {}): Promise<OperationAccepted> {
    if (items.length < 1 || items.length > BULK_MOVE_MAX) throw new RangeError("a bulk move takes 1..1000 items");
    return this.caller.call(RESOURCE_ROUTES.bulkMove, { body: { items, parent_id: parentId }, decode: decodeOperationAccepted, ...callOpts(opts) });
  }

  /** The outcome of every item, in the order of the request. Items move one by one: some may fail. */
  followBulkMove(operationId: string, opts: FollowOptions = {}): Promise<BulkMoveItem[]> {
    return this.caller.follow(operationId, decodeBulkMoveResult, opts);
  }

  getOperation(id: string, opts: CallOptions = {}): Promise<Operation> {
    return this.caller.getOperation(id, opts);
  }

  /** 1–50 permission checks, answered in order. A resource the caller cannot view is `allowed: false`. */
  check(checks: readonly CheckItem[], opts: CallOptions = {}): Promise<CheckResult[]> {
    if (checks.length < 1 || checks.length > AUTHZ_CHECK_MAX) throw new RangeError("a check takes 1..50 items");
    return this.caller.call(RESOURCE_ROUTES.authzCheck, { body: { checks }, decode: decodeCheckResults, ...callOpts(opts) });
  }

  private async create<T extends Resource>(route: ApiRoute, body: unknown, decode: (v: unknown) => T, opts: WriteOptions): Promise<T> {
    const answer = await this.caller.call(route, {
      body,
      decode: (v): T | OperationAccepted => (isRecord(v) && "operation_id" in v ? decodeOperationAccepted(v) : decode(v)),
      ...callOpts(opts),
    });
    if (!("operation_id" in answer)) return answer;
    return this.caller.follow(answer.operation_id, decode, { timeoutMs: FOLLOW_TIMEOUT_MS, ...(opts.signal !== undefined && { signal: opts.signal }) });
  }
}
