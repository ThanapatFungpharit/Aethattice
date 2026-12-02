// Directory client (contract M2 §10; docs/contracts/openapi/m2.yaml): users and groups for the people picker,
// prefix search on display name or login. Guests see a filtered directory; link principals none (§8.3 [R6]).
import { ConsistentCaller, sig, type ApiRoute, type CallOptions, type ConsistentCallerOptions, type Invocation } from "./consistent";
import type { Page } from "./resources";
import { isRecord, str, strOrNull } from "./wire";

export type DirectoryRouteId = "searchUsers" | "getUser" | "searchGroups";

/**
 * Contract §10: `?query=&cursor=`. m2.yaml declares `query` with `in: path` and omits `cursor`; the client follows the
 * contract (and the server, which reads both from the query string). Recorded in resources.openapi.test.ts as a known
 * m2.yaml deviation pending a TL fix.
 */
export const DIRECTORY_ROUTES: Readonly<Record<DirectoryRouteId, ApiRoute>> = Object.freeze({
  searchUsers: { method: "GET", path: "/api/v2/directory/users", query: ["query", "cursor"], ifMatch: false, body: null, success: 200, response: "DirectoryUsersPage" },
  getUser: { method: "GET", path: "/api/v2/directory/users/{id}", query: [], ifMatch: false, body: null, success: 200, response: "DirectoryUser" },
  searchGroups: { method: "GET", path: "/api/v2/directory/groups", query: ["query", "cursor"], ifMatch: false, body: null, success: 200, response: "DirectoryGroupsPage" },
});

/** The server refuses longer prefixes (`invalid_request`). */
export const DIRECTORY_QUERY_MAX = 200;

export interface DirectoryUser {
  readonly id: string;
  readonly display_name: string | null;
  /** Object reference from M3; always null in M2. */
  readonly photo: null;
  readonly title: string | null;
  readonly department: string | null;
  readonly manager_id: string | null;
}

export interface DirectoryGroup {
  readonly id: string;
  readonly name: string;
}

export function decodeDirectoryUser(v: unknown): DirectoryUser {
  if (!isRecord(v)) throw new TypeError("user: not an object");
  return {
    id: str(v, "id"),
    display_name: strOrNull(v, "display_name"),
    photo: null,
    title: strOrNull(v, "title"),
    department: strOrNull(v, "department"),
    manager_id: strOrNull(v, "manager_id"),
  };
}

export function decodeDirectoryGroup(v: unknown): DirectoryGroup {
  if (!isRecord(v)) throw new TypeError("group: not an object");
  return { id: str(v, "id"), name: str(v, "name") };
}

function pageOf<T>(item: (v: unknown) => T): (v: unknown) => Page<T> {
  return (v) => {
    if (!isRecord(v) || !Array.isArray(v.items)) throw new TypeError("items missing");
    const next = v.next_cursor;
    if (next !== undefined && next !== null && (typeof next !== "string" || next.length === 0)) throw new TypeError("next_cursor");
    return { items: v.items.map(item), next_cursor: next ?? null };
  };
}

export interface DirectorySearchOptions extends CallOptions {
  readonly cursor?: string;
}

function checkQuery(q: string): void {
  // The server counts Unicode scalar values (Rust chars), which is what Array.from(string) yields.
  if (Array.from(q).length > DIRECTORY_QUERY_MAX) throw new RangeError("directory query is at most 200 characters");
}

export class DirectoryClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  /** `GET /api/v2/directory/users?query=`: users whose display name or login starts with `query`. */
  searchUsers(query: string, opts: DirectorySearchOptions = {}): Promise<Page<DirectoryUser>> {
    checkQuery(query);
    return this.call("searchUsers", { query: { query, cursor: opts.cursor }, decode: pageOf(decodeDirectoryUser), ...sig(opts.signal) });
  }

  /** `GET /api/v2/directory/users/{id}`. */
  getUser(id: string, opts: CallOptions = {}): Promise<DirectoryUser> {
    return this.call("getUser", { params: { id }, decode: decodeDirectoryUser, ...sig(opts.signal) });
  }

  /** `GET /api/v2/directory/groups?query=`: groups whose name starts with `query`. */
  searchGroups(query: string, opts: DirectorySearchOptions = {}): Promise<Page<DirectoryGroup>> {
    checkQuery(query);
    return this.call("searchGroups", { query: { query, cursor: opts.cursor }, decode: pageOf(decodeDirectoryGroup), ...sig(opts.signal) });
  }

  private call<T>(routeId: DirectoryRouteId, inv: Invocation<T>): Promise<T> {
    return this.caller.call(DIRECTORY_ROUTES[routeId], inv);
  }
}
