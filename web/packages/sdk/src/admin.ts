// Tenant administration client (contract M2 §8.6). Reads need `admin_read` on the tenant (administrators and
// auditors); writes need `admin_write` (administrators) and a recent step-up: without one the call rejects with
// StepUpRequired. A member without the permission gets `permission_denied`, a guest `not_found`.
import {
  ConsistentCaller,
  MAX_PAGE_SIZE,
  callOpts,
  decodePage,
  pageQuery,
  type ApiRoute,
  type CallOptions,
  type ConsistentCallerOptions,
  type Page,
  type PageOptions,
  type WriteOptions,
} from "./consistent";
import {
  decodeDirectoryGroup,
  decodeDirectoryUser,
  decodeSubject,
  searchQuery,
  type DirectoryGroup,
  type DirectoryUser,
  type SearchOptions,
  type Subject,
  type UserKind,
} from "./directory";
import { isApiError } from "./problem";
import { ALLOW_DENY, type AllowDeny } from "./resources";
import { bool, int, list, oneOf, optToken, record, str, strOrNull, timestamp } from "./wire";

export const ADMIN_ROUTES = Object.freeze({
  adminListUsers: { method: "GET", path: "/admin/users", query: ["q", "kind", "cursor", "page_size"] },
  adminCreateUser: { method: "POST", path: "/admin/users", body: ["login", "display_name?", "kind"], idempotent: true },
  adminGetUser: { method: "GET", path: "/admin/users/{id}" },
  adminUpdateUser: { method: "PATCH", path: "/admin/users/{id}", body: ["display_name?", "state?", "email?", "email_verified?"], ifMatch: true, idempotent: true },
  adminCreateSetupLink: { method: "POST", path: "/admin/users/{id}/setup-link", idempotent: true },
  adminStartRecovery: { method: "POST", path: "/admin/users/{id}/recovery", idempotent: true },
  adminListGroups: { method: "GET", path: "/admin/groups", query: ["q", "cursor", "page_size"] },
  adminCreateGroup: { method: "POST", path: "/admin/groups", body: ["name"], idempotent: true },
  adminListGroupMembers: { method: "GET", path: "/admin/groups/{id}/members", query: ["cursor", "page_size"] },
  adminAddGroupMember: { method: "PUT", path: "/admin/groups/{id}/members/{member_id}", body: ["kind"], idempotent: true, ctxOut: true },
  adminRemoveGroupMember: { method: "DELETE", path: "/admin/groups/{id}/members/{member_id}", idempotent: true, ctxOut: true },
  adminListRoles: { method: "GET", path: "/admin/roles" },
  adminGrantRole: { method: "PUT", path: "/admin/roles/{role}/members/{subject_id}", body: ["kind"], idempotent: true, ctxOut: true },
  adminRevokeRole: { method: "DELETE", path: "/admin/roles/{role}/members/{subject_id}", idempotent: true, ctxOut: true },
  adminGetPolicy: { method: "GET", path: "/admin/policy" },
  adminUpdatePolicy: { method: "PATCH", path: "/admin/policy", body: ["external_sharing?", "link_sharing?"], ifMatch: true, idempotent: true },
} as const satisfies Readonly<Record<string, ApiRoute>>);

export type UserState = "invited" | "active" | "disabled";

export interface AdminUser extends DirectoryUser {
  readonly state: UserState;
  readonly email: string | null;
  readonly email_verified: boolean;
  readonly version: number;
}

export interface CreateUserInput {
  readonly login: string;
  readonly display_name?: string;
  readonly kind: UserKind;
}

export interface UserChange {
  readonly display_name?: string;
  readonly state?: "active" | "disabled";
  readonly email?: string;
  readonly email_verified?: boolean;
}

/** A setup link's token. The server shows it once: never store or log it. */
export interface SetupLink {
  readonly token: string;
  readonly expires_at: string;
}

/** An administrator-assisted recovery's token. The server shows it once: never store or log it. */
export interface RecoveryStart {
  readonly token: string;
  /** When the waiting period ends. */
  readonly available_at: string;
}

export type TenantRole = "admin" | "auditor";
export const TENANT_ROLES: readonly TenantRole[] = ["admin", "auditor"];

export interface RoleGrant {
  readonly role: TenantRole;
  readonly subject: Subject;
}

export interface TenantPolicy {
  readonly external_sharing: AllowDeny;
  readonly link_sharing: AllowDeny;
  readonly version: number;
}

export function decodeAdminUser(v: unknown): AdminUser {
  const r = record(v, "user");
  return {
    ...decodeDirectoryUser(v),
    state: oneOf(r, "state", ["invited", "active", "disabled"]),
    email: strOrNull(r, "email"),
    email_verified: bool(r, "email_verified"),
    version: int(r, "version"),
  };
}

export function decodeTenantPolicy(v: unknown): TenantPolicy {
  const r = record(v, "policy");
  return { external_sharing: oneOf(r, "external_sharing", ALLOW_DENY), link_sharing: oneOf(r, "link_sharing", ALLOW_DENY), version: int(r, "version") };
}

function decodeSetupLink(v: unknown): SetupLink {
  const r = record(v, "setup link");
  return { token: str(r, "token"), expires_at: timestamp(r, "expires_at") };
}

function decodeRecoveryStart(v: unknown): RecoveryStart {
  const r = record(v, "recovery");
  return { token: str(r, "token"), available_at: timestamp(r, "available_at") };
}

function decodeRoles(v: unknown): RoleGrant[] {
  return list(record(v, "roles"), "items", (i) => {
    const r = record(i, "role");
    return { role: oneOf(r, "role", TENANT_ROLES), subject: decodeSubject(r.subject) };
  });
}

/** Keeps the returned context for the caller, which reads it from the header or from here. */
function decodeContextOnly(v: unknown): { consistency_token?: string } {
  return v === undefined ? {} : optToken(record(v, "answer"));
}

/** Pages of 1,000 groups read when looking for names by ID. */
const GROUP_PAGES = 5;
/** Users read at the same time. */
const USER_READS = 4;

/** Requests spent on finding out through which groups the caller is an administrator. */
const ACCESS_REQUESTS = 50;

/** What the admin pages may offer the caller. */
export interface AdminAccess {
  readonly read: boolean;
  readonly write: boolean;
}

export class AdminClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  // -- users --

  listUsers(opts: SearchOptions & { readonly kind?: UserKind } = {}): Promise<Page<AdminUser>> {
    return this.caller.call(ADMIN_ROUTES.adminListUsers, { query: { ...searchQuery(opts), kind: opts.kind }, decode: decodePage(decodeAdminUser), ...callOpts(opts) });
  }

  /** The new user is `invited`; {@link createSetupLink} lets them set up their sign-in. */
  createUser(input: CreateUserInput, opts: WriteOptions = {}): Promise<AdminUser> {
    return this.caller.call(ADMIN_ROUTES.adminCreateUser, { body: input, decode: decodeAdminUser, ...callOpts(opts) });
  }

  getUser(id: string, opts: CallOptions = {}): Promise<AdminUser> {
    return this.caller.call(ADMIN_ROUTES.adminGetUser, { params: { id }, decode: decodeAdminUser, ...callOpts(opts) });
  }

  /** Disabling a user also ends every session of theirs. */
  updateUser(id: string, change: UserChange, version: number, opts: WriteOptions = {}): Promise<AdminUser> {
    return this.caller.call(ADMIN_ROUTES.adminUpdateUser, { params: { id }, body: change, version, decode: decodeAdminUser, ...callOpts(opts) });
  }

  createSetupLink(userId: string, opts: WriteOptions = {}): Promise<SetupLink> {
    return this.caller.call(ADMIN_ROUTES.adminCreateSetupLink, { params: { id: userId }, decode: decodeSetupLink, ...callOpts(opts) });
  }

  startRecovery(userId: string, opts: WriteOptions = {}): Promise<RecoveryStart> {
    return this.caller.call(ADMIN_ROUTES.adminStartRecovery, { params: { id: userId }, decode: decodeRecoveryStart, ...callOpts(opts) });
  }

  // -- groups --

  listGroups(opts: SearchOptions = {}): Promise<Page<DirectoryGroup>> {
    return this.caller.call(ADMIN_ROUTES.adminListGroups, { query: searchQuery(opts), decode: decodePage(decodeDirectoryGroup), ...callOpts(opts) });
  }

  createGroup(name: string, opts: WriteOptions = {}): Promise<DirectoryGroup> {
    return this.caller.call(ADMIN_ROUTES.adminCreateGroup, { body: { name }, decode: decodeDirectoryGroup, ...callOpts(opts) });
  }

  listGroupMembers(groupId: string, opts: PageOptions = {}): Promise<Page<Subject>> {
    return this.caller.call(ADMIN_ROUTES.adminListGroupMembers, { params: { id: groupId }, query: pageQuery(opts), decode: decodePage(decodeSubject), ...callOpts(opts) });
  }

  async addGroupMember(groupId: string, member: Subject, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(ADMIN_ROUTES.adminAddGroupMember, { params: { id: groupId, member_id: member.id }, body: { kind: member.kind }, decode: decodeContextOnly, ...callOpts(opts) });
  }

  async removeGroupMember(groupId: string, memberId: string, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(ADMIN_ROUTES.adminRemoveGroupMember, { params: { id: groupId, member_id: memberId }, decode: decodeContextOnly, ...callOpts(opts) });
  }

  // -- roles --

  listRoles(opts: CallOptions = {}): Promise<RoleGrant[]> {
    return this.caller.call(ADMIN_ROUTES.adminListRoles, { decode: decodeRoles, ...callOpts(opts) });
  }

  async grantRole(role: TenantRole, subject: Subject, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(ADMIN_ROUTES.adminGrantRole, { params: { role, subject_id: subject.id }, body: { kind: subject.kind }, decode: decodeContextOnly, ...callOpts(opts) });
  }

  /** `conflict` when this would remove the last direct administrator. */
  async revokeRole(role: TenantRole, subjectId: string, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(ADMIN_ROUTES.adminRevokeRole, { params: { role, subject_id: subjectId }, decode: decodeContextOnly, ...callOpts(opts) });
  }

  // -- policy --

  getPolicy(opts: CallOptions = {}): Promise<TenantPolicy> {
    return this.caller.call(ADMIN_ROUTES.adminGetPolicy, { decode: decodeTenantPolicy, ...callOpts(opts) });
  }

  updatePolicy(change: Partial<Omit<TenantPolicy, "version">>, version: number, opts: WriteOptions = {}): Promise<TenantPolicy> {
    return this.caller.call(ADMIN_ROUTES.adminUpdatePolicy, { body: change, version, decode: decodeTenantPolicy, ...callOpts(opts) });
  }

  // -- names --

  /**
   * The names of subjects, by ID, disabled users included. Users have a lookup by ID, groups have none, so groups are
   * read from the start, at most 5,000 of them; whoever is not found is missing from the result.
   */
  async describe(subjects: readonly Subject[], signal?: AbortSignal): Promise<Map<string, AdminUser | DirectoryGroup>> {
    const found = new Map<string, AdminUser | DirectoryGroup>();
    const opts = signal !== undefined ? { signal } : {};
    const users = [...new Set(subjects.filter((s) => s.kind === "user").map((s) => s.id))];
    const readUsers = async (): Promise<void> => {
      for (let id = users.pop(); id !== undefined; id = users.pop()) {
        try {
          found.set(id, await this.getUser(id, opts));
        } catch (e) {
          if (!isApiError(e) || e.problem.code !== "not_found") throw e;
        }
      }
    };
    const readGroups = async (): Promise<void> => {
      const missing = new Set(subjects.filter((s) => s.kind === "group").map((s) => s.id));
      let cursor: string | undefined;
      for (let n = 0; n < GROUP_PAGES && missing.size > 0; n++) {
        const page = await this.listGroups({ pageSize: MAX_PAGE_SIZE, ...(cursor !== undefined && { cursor }), ...opts });
        for (const g of page.items) if (missing.delete(g.id)) found.set(g.id, g);
        if (page.next_cursor === null) return;
        cursor = page.next_cursor;
      }
    };
    await Promise.all([readGroups(), ...Array.from({ length: USER_READS }, readUsers)]);
    return found;
  }

  // -- access --

  /**
   * What the caller may do here, for showing or hiding the admin pages; the server decides again on every request.
   * The API does not tell a caller their own tenant permissions, so this is derived: whoever may read the roles holds
   * `admin_read`, and `admin_write` belongs to the users and groups with the `admin` role, whose members are readable
   * as well. When the groups are too many to look through, writing is offered and the server's refusal decides.
   */
  async access(userId: string, opts: CallOptions = {}): Promise<AdminAccess> {
    let roles: RoleGrant[];
    try {
      roles = await this.listRoles(opts);
    } catch (e) {
      if (isApiError(e) && (e.problem.code === "permission_denied" || e.problem.code === "not_found")) return { read: false, write: false };
      throw e;
    }
    const admins = roles.filter((r) => r.role === "admin").map((r) => r.subject);
    const isMe = (s: Subject): boolean => s.kind === "user" && s.id === userId;
    if (admins.some(isMe)) return { read: true, write: true };
    const queue = admins.filter((s) => s.kind === "group").map((s) => s.id);
    const seen = new Set(queue);
    let requests = 0;
    for (let group = queue.shift(); group !== undefined; group = queue.shift()) {
      let cursor: string | undefined;
      do {
        if (++requests > ACCESS_REQUESTS) return { read: true, write: true };
        const page: Page<Subject> = await this.listGroupMembers(group, { pageSize: MAX_PAGE_SIZE, ...(cursor !== undefined && { cursor }), ...opts });
        if (page.items.some(isMe)) return { read: true, write: true };
        for (const s of page.items) {
          if (s.kind === "group" && !seen.has(s.id)) {
            seen.add(s.id);
            queue.push(s.id);
          }
        }
        cursor = page.next_cursor ?? undefined;
      } while (cursor !== undefined);
    }
    return { read: true, write: false };
  }
}
