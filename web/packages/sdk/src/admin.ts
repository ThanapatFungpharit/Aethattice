// Tenant administration client (contract M2 §12, §8.2 share approvals; docs/contracts/openapi/m2.yaml). Every call is
// checked on `core.tenant` (`administer`, or `audit` for reads); every write needs a recent step-up (the ApiClient
// rejects with StepUpRequired) and an Idempotency-Key.
import { ConsistentCaller, sig, writeOpts, type ApiRoute, type CallOptions, type ConsistentCallerOptions, type Invocation, type VersionedWriteOptions, type WriteOptions } from "./consistent";
import { decodeResource, type Page, type Resource } from "./resources";
import { decodeShare, type Share } from "./sharing";
import { int, isRecord, optToken, str, strOrNull, type Json } from "./wire";

export type AdminRouteId =
  | "listUsers"
  | "inviteUser"
  | "getUser"
  | "updateUser"
  | "disableUser"
  | "enableUser"
  | "listGroups"
  | "createGroup"
  | "renameGroup"
  | "deleteGroup"
  | "addGroupMember"
  | "removeGroupMember"
  | "listRoles"
  | "grantRole"
  | "revokeRole"
  | "listSpaces"
  | "transferOwnership"
  | "listShareApprovals"
  | "decideShareApproval"
  | "getPolicies"
  | "updatePolicies";

/**
 * `removeGroupMember` sends `?kind=user|group`, which m2.yaml names only in the route's summary (not as a parameter);
 * recorded as a known m2.yaml deviation in resources.openapi.test.ts.
 */
export const ADMIN_ROUTES: Readonly<Record<AdminRouteId, ApiRoute>> = Object.freeze({
  listUsers: { method: "GET", path: "/api/v2/admin/users", query: [], ifMatch: false, body: null, success: 200, response: "AdminUsersPage" },
  inviteUser: { method: "POST", path: "/api/v2/admin/users", query: [], ifMatch: false, body: "InviteUser", success: 201, response: "InviteSent" },
  getUser: { method: "GET", path: "/api/v2/admin/users/{id}", query: [], ifMatch: false, body: null, success: 200, response: "AdminUser" },
  updateUser: { method: "PATCH", path: "/api/v2/admin/users/{id}", query: [], ifMatch: true, body: "Profile", success: 200, response: "AdminUser" },
  disableUser: { method: "POST", path: "/api/v2/admin/users/{id}:disable", query: [], ifMatch: false, body: null, success: 200, response: "AdminUser" },
  enableUser: { method: "POST", path: "/api/v2/admin/users/{id}:enable", query: [], ifMatch: false, body: null, success: 200, response: "AdminUser" },
  listGroups: { method: "GET", path: "/api/v2/admin/groups", query: [], ifMatch: false, body: null, success: 200, response: "AdminGroupsPage" },
  createGroup: { method: "POST", path: "/api/v2/admin/groups", query: [], ifMatch: false, body: "GroupName", success: 201, response: "AdminGroup" },
  renameGroup: { method: "PATCH", path: "/api/v2/admin/groups/{id}", query: [], ifMatch: false, body: "GroupName", success: 200, response: "AdminGroup" },
  deleteGroup: { method: "DELETE", path: "/api/v2/admin/groups/{id}", query: [], ifMatch: false, body: null, success: 200, response: "Deleted" },
  addGroupMember: { method: "POST", path: "/api/v2/admin/groups/{id}/members", query: [], ifMatch: false, body: "GroupMember", success: 200, response: "Membership" },
  removeGroupMember: { method: "DELETE", path: "/api/v2/admin/groups/{id}/members/{member}", query: ["kind"], ifMatch: false, body: null, success: 200, response: "Membership" },
  listRoles: { method: "GET", path: "/api/v2/admin/roles", query: [], ifMatch: false, body: null, success: 200, response: "TenantRoles" },
  grantRole: { method: "POST", path: "/api/v2/admin/roles", query: [], ifMatch: false, body: "GrantRole", success: 200, response: "RoleChange" },
  revokeRole: { method: "DELETE", path: "/api/v2/admin/roles/{role}/{subject}", query: [], ifMatch: false, body: null, success: 200, response: "RoleChange" },
  listSpaces: { method: "GET", path: "/api/v2/admin/spaces", query: [], ifMatch: false, body: null, success: 200, response: "AdminSpacesPage" },
  transferOwnership: { method: "POST", path: "/api/v2/admin/spaces/{id}:transfer-ownership", query: [], ifMatch: false, body: "TransferOwnership", success: 200, response: "Resource" },
  listShareApprovals: { method: "GET", path: "/api/v2/admin/share-approvals", query: [], ifMatch: false, body: null, success: 200, response: "SharesPage" },
  decideShareApproval: { method: "POST", path: "/api/v2/admin/share-approvals", query: [], ifMatch: false, body: "ApprovalDecision", success: 200, response: "Share" },
  getPolicies: { method: "GET", path: "/api/v2/admin/policies", query: [], ifMatch: false, body: null, success: 200, response: "TenantPolicy" },
  updatePolicies: { method: "PATCH", path: "/api/v2/admin/policies", query: [], ifMatch: true, body: "PolicyPatch", success: 200, response: "TenantPolicy" },
});

/** Request body fields per schema (checked against m2.yaml; PolicyPatch against TenantPolicy without `version`). */
export const ADMIN_BODY_FIELDS: Readonly<Record<string, { readonly fields: readonly string[]; readonly required: readonly string[] }>> = Object.freeze({
  InviteUser: { fields: ["email", "display_name"], required: ["email"] },
  Profile: { fields: ["display_name", "title", "department", "manager_id"], required: [] },
  GroupName: { fields: ["name"], required: ["name"] },
  GroupMember: { fields: ["user", "group"], required: [] },
  GrantRole: { fields: ["role", "subject"], required: ["role", "subject"] },
  TransferOwnership: { fields: ["new_owner"], required: ["new_owner"] },
  ApprovalDecision: { fields: ["share_id", "decision"], required: ["share_id", "decision"] },
  PolicyPatch: {
    fields: ["link_sharing", "external_sharing", "members_create_shared_spaces", "guest_personal_space", "guest_domains_allowlist", "guest_invite_gc_days", "mfa_required"],
    required: [],
  },
});

// ---- wire types ----

export interface AdminUser {
  readonly id: string;
  readonly login: string;
  readonly status: "invited" | "active" | "disabled";
  readonly kind: "member" | "guest";
  readonly display_name: string | null;
  readonly title: string | null;
  readonly department: string | null;
  readonly manager_id: string | null;
  readonly version: number;
  readonly consistency_token?: string;
}

export interface AdminGroup {
  readonly id: string;
  readonly name: string;
  readonly membership_version: number;
}

export interface Membership {
  readonly group_id: string;
  readonly member_id: string;
  readonly member_kind: string;
  readonly membership_version: number;
}

export type TenantRole = "admin" | "auditor" | "support";

export interface TenantRoles {
  readonly admin: readonly string[];
  readonly auditor: readonly string[];
  readonly support: readonly string[];
}

export interface RoleChange {
  readonly tenant_resource_acl_version: number;
  readonly consistency_token?: string;
}

export interface AdminSpace {
  readonly id: string;
  readonly name: string;
  readonly space_kind: string | null;
  readonly owner_id: string | null;
  readonly state: string;
}

export type LinkSharingPolicy = "disabled" | "tenant" | "anyone";
export type ExternalSharingPolicy = "disabled" | "requires_approval" | "allowed";

export interface TenantPolicy {
  readonly version: number;
  readonly link_sharing: LinkSharingPolicy;
  readonly external_sharing: ExternalSharingPolicy;
  readonly members_create_shared_spaces: boolean;
  readonly guest_personal_space: boolean;
  readonly guest_domains_allowlist: readonly string[];
  readonly guest_invite_gc_days: number;
  readonly mfa_required: boolean | null;
  readonly consistency_token?: string;
}

export type PolicyPatch = Partial<Omit<TenantPolicy, "version" | "consistency_token">>;

function oneOf<T extends string>(r: Json, k: string, values: readonly T[]): T {
  const v = r[k];
  if (typeof v !== "string" || !(values as readonly string[]).includes(v)) throw new TypeError(k);
  return v as T;
}

function bool(r: Json, k: string): boolean {
  const v = r[k];
  if (typeof v !== "boolean") throw new TypeError(k);
  return v;
}

function strings(v: unknown, k: string): string[] {
  if (!Array.isArray(v) || !v.every((x): x is string => typeof x === "string")) throw new TypeError(k);
  return v;
}

export function decodeAdminUser(v: unknown): AdminUser {
  if (!isRecord(v)) throw new TypeError("user: not an object");
  return {
    id: str(v, "id"),
    login: str(v, "login"),
    status: oneOf(v, "status", ["invited", "active", "disabled"] as const),
    kind: oneOf(v, "kind", ["member", "guest"] as const),
    display_name: strOrNull(v, "display_name"),
    title: strOrNull(v, "title"),
    department: strOrNull(v, "department"),
    manager_id: strOrNull(v, "manager_id"),
    version: int(v, "version"),
    ...optToken(v),
  };
}

export function decodeAdminGroup(v: unknown): AdminGroup {
  if (!isRecord(v)) throw new TypeError("group: not an object");
  return { id: str(v, "id"), name: str(v, "name"), membership_version: int(v, "membership_version") };
}

export function decodeMembership(v: unknown): Membership {
  if (!isRecord(v)) throw new TypeError("membership: not an object");
  return { group_id: str(v, "group_id"), member_id: str(v, "member_id"), member_kind: str(v, "member_kind"), membership_version: int(v, "membership_version") };
}

export function decodeTenantRoles(v: unknown): TenantRoles {
  if (!isRecord(v)) throw new TypeError("roles: not an object");
  return { admin: strings(v.admin ?? [], "admin"), auditor: strings(v.auditor ?? [], "auditor"), support: strings(v.support ?? [], "support") };
}

export function decodeRoleChange(v: unknown): RoleChange {
  if (!isRecord(v)) throw new TypeError("role change: not an object");
  return { tenant_resource_acl_version: int(v, "tenant_resource_acl_version"), ...optToken(v) };
}

export function decodeAdminSpace(v: unknown): AdminSpace {
  if (!isRecord(v)) throw new TypeError("space: not an object");
  return { id: str(v, "id"), name: str(v, "name"), space_kind: strOrNull(v, "space_kind"), owner_id: strOrNull(v, "owner_id"), state: str(v, "state") };
}

export function decodeTenantPolicy(v: unknown): TenantPolicy {
  if (!isRecord(v)) throw new TypeError("policy: not an object");
  const mfa = v.mfa_required;
  if (mfa !== undefined && mfa !== null && typeof mfa !== "boolean") throw new TypeError("mfa_required");
  return {
    version: int(v, "version"),
    link_sharing: oneOf(v, "link_sharing", ["disabled", "tenant", "anyone"] as const),
    external_sharing: oneOf(v, "external_sharing", ["disabled", "requires_approval", "allowed"] as const),
    members_create_shared_spaces: bool(v, "members_create_shared_spaces"),
    guest_personal_space: bool(v, "guest_personal_space"),
    guest_domains_allowlist: strings(v.guest_domains_allowlist ?? [], "guest_domains_allowlist"),
    guest_invite_gc_days: int(v, "guest_invite_gc_days"),
    mfa_required: mfa ?? null,
    ...optToken(v),
  };
}

function decodeInvited(v: unknown): { readonly id: string; readonly invite: "sent" } {
  if (!isRecord(v) || v.invite !== "sent") throw new TypeError("invite");
  return { id: str(v, "id"), invite: "sent" };
}

function decodeDeleted(v: unknown): { readonly id: string; readonly state: "deleted" } {
  if (!isRecord(v) || v.state !== "deleted") throw new TypeError("deleted");
  return { id: str(v, "id"), state: "deleted" };
}

function pageOf<T>(item: (v: unknown) => T): (v: unknown) => Page<T> {
  return (v) => {
    if (!isRecord(v) || !Array.isArray(v.items)) throw new TypeError("items missing");
    const next = v.next_cursor;
    if (next !== undefined && next !== null && typeof next !== "string") throw new TypeError("next_cursor");
    return { items: v.items.map(item), next_cursor: next ?? null };
  };
}

export type GroupMemberRef = { readonly user: string } | { readonly group: string };

export class AdminClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  listUsers(opts: CallOptions = {}): Promise<Page<AdminUser>> {
    return this.call("listUsers", { decode: pageOf(decodeAdminUser), ...sig(opts.signal) });
  }

  /** Creates an invited member; the invitation goes through the notifier and is never returned [R1]. */
  inviteUser(email: string, displayName?: string, opts: WriteOptions = {}): Promise<{ readonly id: string; readonly invite: "sent" }> {
    return this.call("inviteUser", { body: { email, ...(displayName !== undefined && { display_name: displayName }) }, decode: decodeInvited, ...writeOpts(opts) });
  }

  getUser(id: string, opts: CallOptions = {}): Promise<AdminUser> {
    return this.call("getUser", { params: { id }, decode: decodeAdminUser, ...sig(opts.signal) });
  }

  updateUser(id: string, profile: Partial<Pick<AdminUser, "display_name" | "title" | "department" | "manager_id">>, opts: VersionedWriteOptions = {}): Promise<AdminUser> {
    return this.call("updateUser", { params: { id }, body: profile, decode: decodeAdminUser, ...writeOpts(opts) });
  }

  disableUser(id: string, opts: WriteOptions = {}): Promise<AdminUser> {
    return this.call("disableUser", { params: { id }, decode: decodeAdminUser, ...writeOpts(opts) });
  }

  enableUser(id: string, opts: WriteOptions = {}): Promise<AdminUser> {
    return this.call("enableUser", { params: { id }, decode: decodeAdminUser, ...writeOpts(opts) });
  }

  listGroups(opts: CallOptions = {}): Promise<Page<AdminGroup>> {
    return this.call("listGroups", { decode: pageOf(decodeAdminGroup), ...sig(opts.signal) });
  }

  createGroup(name: string, opts: WriteOptions = {}): Promise<AdminGroup> {
    return this.call("createGroup", { body: { name }, decode: decodeAdminGroup, ...writeOpts(opts) });
  }

  renameGroup(id: string, name: string, opts: WriteOptions = {}): Promise<AdminGroup> {
    return this.call("renameGroup", { params: { id }, body: { name }, decode: decodeAdminGroup, ...writeOpts(opts) });
  }

  deleteGroup(id: string, opts: WriteOptions = {}): Promise<{ readonly id: string; readonly state: "deleted" }> {
    return this.call("deleteGroup", { params: { id }, decode: decodeDeleted, ...writeOpts(opts) });
  }

  addGroupMember(id: string, member: GroupMemberRef, opts: WriteOptions = {}): Promise<Membership> {
    return this.call("addGroupMember", { params: { id }, body: member, decode: decodeMembership, ...writeOpts(opts) });
  }

  removeGroupMember(id: string, member: GroupMemberRef, opts: WriteOptions = {}): Promise<Membership> {
    const [kind, memberId] = "user" in member ? (["user", member.user] as const) : (["group", member.group] as const);
    return this.call("removeGroupMember", { params: { id, member: memberId }, query: { kind }, decode: decodeMembership, ...writeOpts(opts) });
  }

  listRoles(opts: CallOptions = {}): Promise<TenantRoles> {
    return this.call("listRoles", { decode: decodeTenantRoles, ...sig(opts.signal) });
  }

  /** `subject` is `user:<id>` or `group:<id>`. */
  grantRole(role: TenantRole, subject: string, opts: WriteOptions = {}): Promise<RoleChange> {
    return this.call("grantRole", { body: { role, subject }, decode: decodeRoleChange, ...writeOpts(opts) });
  }

  /** Revoking the last direct admin is `conflict` `last_admin` ([R21]). */
  revokeRole(role: TenantRole, subject: string, opts: WriteOptions = {}): Promise<RoleChange> {
    return this.call("revokeRole", { params: { role, subject }, decode: decodeRoleChange, ...writeOpts(opts) });
  }

  listSpaces(opts: CallOptions = {}): Promise<Page<AdminSpace>> {
    return this.call("listSpaces", { decode: pageOf(decodeAdminSpace), ...sig(opts.signal) });
  }

  /** Only when the current owner is disabled or removed ([OP-7]). */
  transferOwnership(spaceId: string, newOwner: string, opts: WriteOptions = {}): Promise<Resource> {
    return this.call("transferOwnership", { params: { id: spaceId }, body: { new_owner: newOwner }, decode: decodeResource, ...writeOpts(opts) });
  }

  /** Shares waiting for approval (external sharing `requires_approval`, §8.2). */
  listShareApprovals(opts: CallOptions = {}): Promise<Page<Share>> {
    return this.call("listShareApprovals", { decode: pageOf(decodeShare), ...sig(opts.signal) });
  }

  /** Approve (tuples, invitation sent) or reject a pending share. */
  decideShareApproval(shareId: string, decision: "approve" | "reject", opts: WriteOptions = {}): Promise<Share> {
    return this.call("decideShareApproval", { body: { share_id: shareId, decision }, decode: decodeShare, ...writeOpts(opts) });
  }

  getPolicies(opts: CallOptions = {}): Promise<TenantPolicy> {
    return this.call("getPolicies", { decode: decodeTenantPolicy, ...sig(opts.signal) });
  }

  updatePolicies(patch: PolicyPatch, opts: VersionedWriteOptions = {}): Promise<TenantPolicy> {
    return this.call("updatePolicies", { body: patch, decode: decodeTenantPolicy, ...writeOpts(opts) });
  }

  private call<T>(routeId: AdminRouteId, inv: Invocation<T>): Promise<T> {
    return this.caller.call(ADMIN_ROUTES[routeId], inv);
  }
}
