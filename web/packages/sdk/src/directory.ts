// Directory client (contract M2 §8.5): users and groups for the people picker. Guests see only the people they
// share resources with, and no groups.
import { ConsistentCaller, MAX_PAGE_SIZE, callOpts, decodePage, pageQuery, type ApiRoute, type ConsistentCallerOptions, type Page, type PageOptions } from "./consistent";
import { oneOf, record, str, strOrNull } from "./wire";

export const DIRECTORY_ROUTES = Object.freeze({
  listDirectoryUsers: { method: "GET", path: "/directory/users", query: ["q", "cursor", "page_size"], ctx: true },
  listDirectoryGroups: { method: "GET", path: "/directory/groups", query: ["q", "cursor", "page_size"], ctx: true },
} as const satisfies Readonly<Record<string, ApiRoute>>);

/** §8.5: `q` has at most 254 bytes. */
export const QUERY_MAX_BYTES = 254;

export type UserKind = "member" | "guest";
export const USER_KINDS: readonly UserKind[] = ["member", "guest"];

/** Who a share, a membership or a role is for. A guest is a user. */
export interface Subject {
  readonly kind: "user" | "group";
  readonly id: string;
}

export interface DirectoryUser {
  readonly id: string;
  readonly login: string;
  readonly display_name: string | null;
  readonly kind: UserKind;
}

export interface DirectoryGroup {
  readonly id: string;
  readonly name: string;
}

export function decodeSubject(v: unknown): Subject {
  const r = record(v, "subject");
  return { kind: oneOf(r, "kind", ["user", "group"]), id: str(r, "id") };
}

export function decodeDirectoryUser(v: unknown): DirectoryUser {
  const r = record(v, "user");
  return { id: str(r, "id"), login: str(r, "login"), display_name: strOrNull(r, "display_name"), kind: oneOf(r, "kind", USER_KINDS) };
}

export function decodeDirectoryGroup(v: unknown): DirectoryGroup {
  const r = record(v, "group");
  return { id: str(r, "id"), name: str(r, "name") };
}

export interface SearchOptions extends PageOptions {
  /** Matches the beginning of the login or display name (of the name, for groups), without regard to case. */
  readonly q?: string;
}

/** The search text, cut to what the server accepts at a character boundary; undefined when empty. */
export function searchText(q: string | undefined): string | undefined {
  let text = (q ?? "").trim();
  while (new TextEncoder().encode(text).length > QUERY_MAX_BYTES) text = Array.from(text).slice(0, -1).join("");
  return text.length > 0 ? text : undefined;
}

export function searchQuery(opts: SearchOptions): { q: string | undefined; cursor: string | undefined; page_size: number | undefined } {
  return { q: searchText(opts.q), ...pageQuery(opts) };
}

/** Pages of 1,000 read when looking for names by ID. */
const NAME_PAGES = 5;

export class DirectoryClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  /** Users ordered by login; disabled users are left out. */
  listUsers(opts: SearchOptions = {}): Promise<Page<DirectoryUser>> {
    return this.caller.call(DIRECTORY_ROUTES.listDirectoryUsers, { query: searchQuery(opts), decode: decodePage(decodeDirectoryUser), ...callOpts(opts) });
  }

  /** Groups ordered by name. */
  listGroups(opts: SearchOptions = {}): Promise<Page<DirectoryGroup>> {
    return this.caller.call(DIRECTORY_ROUTES.listDirectoryGroups, { query: searchQuery(opts), decode: decodePage(decodeDirectoryGroup), ...callOpts(opts) });
  }

  /**
   * The directory entries of `subjects`, by ID. The API has no lookup by ID, so this reads the directory from the
   * start, at most 5,000 users and 5,000 groups; whoever is not among them (or is disabled) is missing from the result.
   */
  async describe(subjects: readonly Subject[], signal?: AbortSignal): Promise<Map<string, DirectoryUser | DirectoryGroup>> {
    const found = new Map<string, DirectoryUser | DirectoryGroup>();
    const look = async (kind: Subject["kind"], fetch: (o: PageOptions) => Promise<Page<DirectoryUser | DirectoryGroup>>): Promise<void> => {
      const missing = new Set(subjects.filter((s) => s.kind === kind).map((s) => s.id));
      let cursor: string | undefined;
      for (let n = 0; n < NAME_PAGES && missing.size > 0; n++) {
        const page = await fetch({ pageSize: MAX_PAGE_SIZE, ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) });
        for (const e of page.items) if (missing.delete(e.id)) found.set(e.id, e);
        if (page.next_cursor === null) return;
        cursor = page.next_cursor;
      }
    };
    await Promise.all([look("user", (o) => this.listUsers(o)), look("group", (o) => this.listGroups(o))]);
    return found;
  }
}
