// Typed clients for sharing (contract M2 §8, §13, §14; docs/contracts/openapi/m2.yaml, checked by
// resources.openapi.test.ts): shares (users, groups, email addresses), resend-invite, inheritance, link shares, and
// the link session that resolves `/s/{token}` links into an in-memory link access token ([R6]).
import { ApiClient, type AuthHook } from "./client";
import { ConsistencyStore, type ConsistencyTelemetry, type SessionStateSource } from "./consistency";
import {
  ConsistentCaller,
  sig,
  writeOpts,
  type ApiRoute,
  type CallOptions,
  type ConsistentCallerOptions,
  type Invocation,
  type WriteOptions,
} from "./consistent";
import type { DpopProver } from "./dpop";
import { ResourcesClient, decodeResource, type Resource } from "./resources";
import { systemClock, type Clock, type RetryPolicy } from "./retry";
import { int, isRecord, optInt, optToken, str, strOrNull, type Json } from "./wire";

// ---- route table ----

export type SharingRouteId =
  | "listShares"
  | "createShare"
  | "updateShare"
  | "revokeShare"
  | "resendInvite"
  | "setInheritance"
  | "listLinks"
  | "createLink"
  | "updateLink"
  | "revokeLink"
  | "resolveLink";

export const SHARING_ROUTES: Readonly<Record<SharingRouteId, ApiRoute>> = Object.freeze({
  listShares: { method: "GET", path: "/api/v2/resources/{id}/shares", query: [], ifMatch: false, body: null, success: 200, response: "SharesPage" },
  createShare: { method: "POST", path: "/api/v2/resources/{id}/shares", query: [], ifMatch: false, body: "CreateShare", success: 201, response: "ShareOrEmailShare" },
  updateShare: { method: "PATCH", path: "/api/v2/resources/{id}/shares/{share_id}", query: [], ifMatch: false, body: "UpdateShare", success: 200, response: "Share" },
  revokeShare: { method: "DELETE", path: "/api/v2/resources/{id}/shares/{share_id}", query: [], ifMatch: false, body: null, success: 200, response: "Share" },
  resendInvite: { method: "POST", path: "/api/v2/resources/{id}/shares/{share_id}:resend-invite", query: [], ifMatch: false, body: null, success: 202, response: "InviteSent" },
  setInheritance: { method: "PUT", path: "/api/v2/resources/{id}/inheritance", query: [], ifMatch: false, body: "Inheritance", success: 200, response: "Resource" },
  listLinks: { method: "GET", path: "/api/v2/resources/{id}/links", query: [], ifMatch: false, body: null, success: 200, response: "LinksPage" },
  createLink: { method: "POST", path: "/api/v2/resources/{id}/links", query: [], ifMatch: false, body: "CreateLink", success: 201, response: "Link" },
  updateLink: { method: "PATCH", path: "/api/v2/resources/{id}/links/{link_id}", query: [], ifMatch: false, body: "UpdateLink", success: 200, response: "Link" },
  revokeLink: { method: "DELETE", path: "/api/v2/resources/{id}/links/{link_id}", query: [], ifMatch: false, body: null, success: 200, response: "Link" },
  // Public: no consistency contexts and no Idempotency-Key (so never retried as a write, D.3).
  resolveLink: { method: "POST", path: "/api/v2/links/resolve", query: [], ifMatch: false, body: "ResolveLink", success: 200, response: "LinkToken", consistency: false, idempotent: false },
});

/** Request body fields per schema (checked against m2.yaml `components.schemas`). */
export const SHARING_BODY_FIELDS: Readonly<Record<string, { readonly fields: readonly string[]; readonly required: readonly string[] }>> = Object.freeze({
  CreateShare: { fields: ["subject", "role", "message", "expires_at_us"], required: ["subject", "role"] },
  UpdateShare: { fields: ["role", "expires_at_us"], required: [] },
  Inheritance: { fields: ["inherit"], required: ["inherit"] },
  CreateLink: { fields: ["role", "audience", "password", "expires_at_us"], required: ["role"] },
  UpdateLink: { fields: ["role", "audience", "password", "expires_at_us"], required: [] },
  ResolveLink: { fields: ["token", "password"], required: ["token"] },
});

// ---- wire types ----

/** Standard roles (§6.5; core schemas §2.3), lowest first. Responses carry them in lower case. */
export const SHARE_ROLES = ["viewer", "commenter", "editor", "manager", "owner"] as const;
export type ShareRole = (typeof SHARE_ROLES)[number];
/** Link shares never grant Manager or Owner (§8.3). */
export const LINK_ROLES = ["viewer", "commenter", "editor"] as const;
export type LinkRole = (typeof LINK_ROLES)[number];
export type LinkAudience = "tenant" | "anyone";
export const LINK_AUDIENCES: readonly LinkAudience[] = ["tenant", "anyone"];
/** §8.3: link passwords are 8–256 characters. */
export const LINK_PASSWORD_MIN = 8;
export const LINK_PASSWORD_MAX = 256;
/** CreateShare.message maxLength. */
export const SHARE_MESSAGE_MAX = 1024;

/** The request enums spell roles with a capital (`Viewer`); responses use lower case. */
export function wireRole(role: ShareRole): string {
  return role.charAt(0).toUpperCase() + role.slice(1);
}

export function isShareRole(v: unknown): v is ShareRole {
  return typeof v === "string" && (SHARE_ROLES as readonly string[]).includes(v);
}

export function isLinkRole(v: unknown): v is LinkRole {
  return typeof v === "string" && (LINK_ROLES as readonly string[]).includes(v);
}

export type ShareState = "active" | "pending_approval" | "revoked" | "expired";

export interface ShareSubject {
  readonly kind: "user" | "group";
  readonly id: string;
}

export interface Share {
  readonly share_id: string;
  readonly resource_id: string;
  readonly role: ShareRole;
  readonly subject: ShareSubject;
  readonly state: ShareState;
  readonly sharer_id: string;
  readonly message: string | null;
  readonly expires_at_us: number | null;
  readonly created_at_us?: number;
  readonly consistency_token?: string;
}

/** The one shape of every share-to-email answer [R14]: never names a user, never carries an invitation [R1]. */
export interface EmailShare {
  readonly share_id: string;
  readonly subject: { readonly email: string };
  readonly role: string;
  readonly state: "active" | "pending_approval" | "rejected";
  readonly invite: "sent" | "pending_approval" | "none";
  readonly consistency_token?: string;
}

export type ShareResult = { readonly kind: "share"; readonly share: Share } | { readonly kind: "email"; readonly share: EmailShare };

/** The only invitation status a share-to-email shows (§14): `sent`, `pending_approval` or `rejected`. */
export type InviteStatus = "sent" | "pending_approval" | "rejected";

/**
 * Folds the uniform answer into the status the UI shows. `rejected` (external sharing disabled for a non-member)
 * always has `invite: "none"`; a pending share is waiting for an administrator; everything else was sent (members
 * also answer `sent`, contract rev 14 (5)).
 */
export function inviteStatus(e: EmailShare): InviteStatus {
  if (e.state === "rejected") return "rejected";
  if (e.state === "pending_approval" || e.invite === "pending_approval") return "pending_approval";
  return "sent";
}

export interface SharesPage {
  readonly items: readonly Share[];
  /** Whether the resource inherits its parent's access (§8.1, 6.5-5). */
  readonly inherit: boolean;
  readonly next_cursor: string | null;
}

export interface InviteSent {
  readonly share_id: string;
  readonly invite: "sent";
}

export type LinkState = "active" | "revoked" | "expired";

export interface Link {
  readonly link_share_id: string;
  readonly resource_id: string;
  readonly role: LinkRole;
  readonly audience: LinkAudience;
  readonly password_protected: boolean;
  readonly expires_at_us: number | null;
  readonly state: LinkState;
  readonly version: number;
  readonly created_at_us?: number;
  /**
   * The `ls1.` token: only in the response that created the link. A replayed create (same Idempotency-Key, e.g.
   * after a lost response) answers null; the link can then never be shown, so the user revokes it and creates a
   * new one (contract rev 14 (4)).
   */
  readonly token: string | null;
  readonly consistency_token?: string;
}

/** True when a create answered without the token (an idempotent replay): offer "create a new link". */
export function isLinkTokenWithheld(link: Link): boolean {
  return link.token === null;
}

const SHARE_STATES: ReadonlySet<string> = new Set(["active", "pending_approval", "revoked", "expired"]);
const LINK_STATES: ReadonlySet<string> = new Set(["active", "revoked", "expired"]);

function nullableInt(r: Json, k: string): number | null {
  const v = r[k];
  return v === undefined || v === null ? null : int(r, k);
}

export function decodeShare(v: unknown): Share {
  if (!isRecord(v)) throw new TypeError("share: not an object");
  const role = v.role;
  if (!isShareRole(role)) throw new TypeError("role");
  const state = v.state;
  if (typeof state !== "string" || !SHARE_STATES.has(state)) throw new TypeError("state");
  const subject = v.subject;
  if (!isRecord(subject) || (subject.kind !== "user" && subject.kind !== "group")) throw new TypeError("subject");
  return {
    share_id: str(v, "share_id"),
    resource_id: str(v, "resource_id"),
    role,
    subject: { kind: subject.kind, id: str(subject, "id") },
    state: state as ShareState,
    sharer_id: str(v, "sharer_id"),
    message: strOrNull(v, "message"),
    expires_at_us: nullableInt(v, "expires_at_us"),
    ...optInt(v, "created_at_us"),
    ...optToken(v),
  };
}

export function decodeEmailShare(v: unknown): EmailShare {
  if (!isRecord(v)) throw new TypeError("email share: not an object");
  const subject = v.subject;
  if (!isRecord(subject)) throw new TypeError("subject");
  const state = v.state;
  if (state !== "active" && state !== "pending_approval" && state !== "rejected") throw new TypeError("state");
  const invite = v.invite;
  if (invite !== "sent" && invite !== "pending_approval" && invite !== "none") throw new TypeError("invite");
  return { share_id: str(v, "share_id"), subject: { email: str(subject, "email") }, role: str(v, "role"), state, invite, ...optToken(v) };
}

/** ShareOrEmailShare: an email subject selects the uniform shape. */
export function decodeShareResult(v: unknown): ShareResult {
  if (isRecord(v) && isRecord(v.subject) && "email" in v.subject) return { kind: "email", share: decodeEmailShare(v) };
  return { kind: "share", share: decodeShare(v) };
}

export function decodeSharesPage(v: unknown): SharesPage {
  if (!isRecord(v) || !Array.isArray(v.items)) throw new TypeError("items missing");
  if (typeof v.inherit !== "boolean") throw new TypeError("inherit");
  const next = v.next_cursor;
  if (next !== undefined && next !== null && typeof next !== "string") throw new TypeError("next_cursor");
  return { items: v.items.map(decodeShare), inherit: v.inherit, next_cursor: next ?? null };
}

export function decodeInviteSent(v: unknown): InviteSent {
  if (!isRecord(v) || v.invite !== "sent") throw new TypeError("invite");
  return { share_id: str(v, "share_id"), invite: "sent" };
}

export function decodeLink(v: unknown): Link {
  if (!isRecord(v)) throw new TypeError("link: not an object");
  const role = v.role;
  if (!isLinkRole(role)) throw new TypeError("role");
  const audience = v.audience;
  if (audience !== "tenant" && audience !== "anyone") throw new TypeError("audience");
  const state = v.state;
  if (typeof state !== "string" || !LINK_STATES.has(state)) throw new TypeError("state");
  if (typeof v.password_protected !== "boolean") throw new TypeError("password_protected");
  const token = v.token;
  if (token !== undefined && token !== null && (typeof token !== "string" || token.length === 0)) throw new TypeError("token");
  return {
    link_share_id: str(v, "link_share_id"),
    resource_id: str(v, "resource_id"),
    role,
    audience,
    password_protected: v.password_protected,
    expires_at_us: nullableInt(v, "expires_at_us"),
    state: state as LinkState,
    version: int(v, "version"),
    ...optInt(v, "created_at_us"),
    token: token ?? null,
    ...optToken(v),
  };
}

export function decodeLinksPage(v: unknown): { readonly items: readonly Link[] } {
  if (!isRecord(v) || !Array.isArray(v.items)) throw new TypeError("items missing");
  return { items: v.items.map(decodeLink) };
}

export interface LinkTokenResponse {
  readonly link_token: string;
  readonly token_type: string;
  readonly expires_in: number;
  readonly resource_id: string;
  readonly role: string;
}

export function decodeLinkToken(v: unknown): LinkTokenResponse {
  if (!isRecord(v)) throw new TypeError("link token: not an object");
  const expires = int(v, "expires_in");
  if (expires <= 0) throw new TypeError("expires_in");
  return { link_token: str(v, "link_token"), token_type: str(v, "token_type"), expires_in: expires, resource_id: str(v, "resource_id"), role: str(v, "role") };
}

// ---- inputs ----

export type ShareTarget = { readonly user: string } | { readonly group: string } | { readonly email: string };

export interface CreateShareInput {
  readonly subject: ShareTarget;
  readonly role: ShareRole;
  /** ≤ 1024 characters. */
  readonly message?: string;
  readonly expiresAtUs?: number;
}

export interface UpdateShareInput {
  readonly role?: ShareRole;
  /** null removes the expiry. */
  readonly expiresAtUs?: number | null;
}

export interface CreateLinkInput {
  readonly role: LinkRole;
  /** Default `tenant` (server default). */
  readonly audience?: LinkAudience;
  /** 8–256 characters. */
  readonly password?: string;
  readonly expiresAtUs?: number;
}

export interface UpdateLinkInput {
  readonly role?: LinkRole;
  readonly audience?: LinkAudience;
  /** A new password, or null to remove it. */
  readonly password?: string | null;
  /** null removes the expiry. */
  readonly expiresAtUs?: number | null;
}

function checkPassword(p: string | null | undefined): void {
  if (typeof p === "string" && (p.length < LINK_PASSWORD_MIN || p.length > LINK_PASSWORD_MAX)) throw new RangeError("link password must be 8..256 characters");
}

// ---- client ----

/**
 * Shares, inheritance and link shares of a resource (§8). Needs `share` on the resource, except that a caller with
 * only `view` lists their own grant (§8.1). Every call goes through the consistency-token store ([R11]).
 */
export class SharingClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  /** `GET …/shares`: the shares and the resource's `inherit` flag. */
  listShares(id: string, opts: CallOptions = {}): Promise<SharesPage> {
    return this.call("listShares", { params: { id }, decode: decodeSharesPage, ...sig(opts.signal) });
  }

  /**
   * `POST …/shares`. A user or group answers a Share; an email address answers the uniform EmailShare [R14] (whose
   * status is {@link inviteStatus}); `role_above_own` and `external_sharing_disabled` are `permission_denied`.
   */
  createShare(id: string, input: CreateShareInput, opts: WriteOptions = {}): Promise<ShareResult> {
    if (input.message !== undefined && input.message.length > SHARE_MESSAGE_MAX) throw new RangeError("message is at most 1024 characters");
    const body = {
      subject: input.subject,
      role: wireRole(input.role),
      ...(input.message !== undefined && input.message.length > 0 && { message: input.message }),
      ...(input.expiresAtUs !== undefined && { expires_at_us: input.expiresAtUs }),
    };
    return this.call("createShare", { params: { id }, body, decode: decodeShareResult, ...writeOpts(opts) });
  }

  /** `PATCH …/shares/{share_id}`: role and/or expiry. */
  updateShare(id: string, shareId: string, input: UpdateShareInput, opts: WriteOptions = {}): Promise<Share> {
    const body = {
      ...(input.role !== undefined && { role: wireRole(input.role) }),
      ...(input.expiresAtUs !== undefined && { expires_at_us: input.expiresAtUs }),
    };
    return this.call("updateShare", { params: { id, share_id: shareId }, body, decode: decodeShare, ...writeOpts(opts) });
  }

  /** `DELETE …/shares/{share_id}`. */
  revokeShare(id: string, shareId: string, opts: WriteOptions = {}): Promise<Share> {
    return this.call("revokeShare", { params: { id, share_id: shareId }, decode: decodeShare, ...writeOpts(opts) });
  }

  /** `POST …/shares/{share_id}:resend-invite`: a new invitation goes out through the notifier; none is returned [R1]. */
  resendInvite(id: string, shareId: string, opts: WriteOptions = {}): Promise<InviteSent> {
    return this.call("resendInvite", { params: { id, share_id: shareId }, decode: decodeInviteSent, ...writeOpts(opts) });
  }

  /** `PUT …/inheritance`: `conflict` `would_lock_out` when the caller would lose `share`. */
  setInheritance(id: string, inherit: boolean, opts: WriteOptions = {}): Promise<Resource> {
    return this.call("setInheritance", { params: { id }, body: { inherit }, decode: decodeResource, ...writeOpts(opts) });
  }

  /** `GET …/links`: active links; tokens are never listed. */
  listLinks(id: string, opts: CallOptions = {}): Promise<readonly Link[]> {
    return this.call("listLinks", { params: { id }, decode: (b) => decodeLinksPage(b).items, ...sig(opts.signal) });
  }

  /** `POST …/links`. The token is in this response only; a replay answers `token: null` ({@link isLinkTokenWithheld}). */
  createLink(id: string, input: CreateLinkInput, opts: WriteOptions = {}): Promise<Link> {
    checkPassword(input.password);
    const body = {
      role: wireRole(input.role),
      ...(input.audience !== undefined && { audience: input.audience }),
      ...(input.password !== undefined && { password: input.password }),
      ...(input.expiresAtUs !== undefined && { expires_at_us: input.expiresAtUs }),
    };
    return this.call("createLink", { params: { id }, body, decode: decodeLink, ...writeOpts(opts) });
  }

  /** `PATCH …/links/{link_id}`: role, audience, password (null removes it) and/or expiry (null removes it). */
  updateLink(id: string, linkId: string, input: UpdateLinkInput, opts: WriteOptions = {}): Promise<Link> {
    checkPassword(input.password);
    const body = {
      ...(input.role !== undefined && { role: wireRole(input.role) }),
      ...(input.audience !== undefined && { audience: input.audience }),
      ...(input.password !== undefined && { password: input.password }),
      ...(input.expiresAtUs !== undefined && { expires_at_us: input.expiresAtUs }),
    };
    return this.call("updateLink", { params: { id, link_id: linkId }, body, decode: decodeLink, ...writeOpts(opts) });
  }

  /** `DELETE …/links/{link_id}`. */
  revokeLink(id: string, linkId: string, opts: WriteOptions = {}): Promise<Link> {
    return this.call("revokeLink", { params: { id, link_id: linkId }, decode: decodeLink, ...writeOpts(opts) });
  }

  private call<T>(routeId: SharingRouteId, inv: Invocation<T>): Promise<T> {
    return this.caller.call(SHARING_ROUTES[routeId], inv);
  }
}

// ---- link session (`/s/{token}`, §8.3 [R6]) ----

/** Reads the payload of a compact JWS WITHOUT verifying it (routing only: the server verifies every use). */
function unverifiedPayload(token: string): Json | undefined {
  const payload = token.split(".")[1];
  if (payload === undefined || payload.length === 0) return undefined;
  try {
    const b64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    const v: unknown = JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
    return isRecord(v) ? v : undefined;
  } catch {
    return undefined;
  }
}

/** What a resolved link grants. Never carries the link token itself. */
export interface LinkAccess {
  /** The shared resource (`scp = resource:<id>`). */
  readonly resourceId: string;
  readonly role: string;
  /** Resource client whose requests carry this link's token (and only this link's). */
  readonly resources: ResourcesClient;
  /** When the current link token expires (ms since the epoch); a password-less link is resolved again. */
  readonly expiresAtMs: number;
}

export interface LinkSessionOptions {
  readonly baseUrl: string;
  /**
   * The client that sends `POST /api/v2/links/resolve`: the signed-in user's client when there is one (a
   * tenant-audience link needs the user's access token, §8.3), else an anonymous one. Called per resolve, so a
   * sign-in between two resolves is honoured.
   */
  readonly resolver: () => ApiClient;
  /** DPoP prover of the session, used for link tokens bound to a key (`cnf.jkt`). */
  readonly dpop?: DpopProver;
  readonly fetch?: typeof fetch;
  readonly clock?: Clock;
  readonly retryPolicy?: RetryPolicy;
  readonly telemetry?: ConsistencyTelemetry;
  readonly idempotencyKeyFactory?: () => string;
}

interface Held {
  token: string;
  scheme: "Bearer" | "DPoP";
  expiresAtMs: number;
}

/**
 * Link access tokens (`typ: link+jwt`, ≤ 600 s, §8.3 [R6]) for `/s/{token}` pages.
 * - The link token lives only in this object's memory: never in localStorage, sessionStorage, IndexedDB, a URL or
 *   telemetry, and it is never exposed through the public API (only the returned client's auth hook reads it).
 * - It is attached only to requests made through the {@link LinkAccess.resources} client of that link, never to the
 *   user's own client, and its consistency tokens live in a store of their own (they name the link principal).
 * - A token bound to a DPoP key (`cnf.jkt`: the resolve carried a proof) is sent with the DPoP scheme, else Bearer.
 * - When it expires, a link without a password is resolved again transparently; a password link is not (the password
 *   is never kept), so the call fails `unauthenticated` and the page asks again.
 * - {@link clear} (sign-out, session change: {@link bindLinkSession}) forgets every token at once; a resolve that
 *   completes afterwards is discarded.
 */
export class LinkSession {
  private readonly opts: LinkSessionOptions;
  private readonly clock: Clock;
  private readonly held = new Set<Held>();
  private gen = 0;

  constructor(opts: LinkSessionOptions) {
    this.opts = opts;
    this.clock = opts.clock ?? systemClock;
  }

  /** Number of link tokens held (tests, diagnostics). */
  get size(): number {
    return this.held.size;
  }

  /**
   * `POST /api/v2/links/resolve`. Unknown, revoked, expired, suspended and wrong-password links all reject with
   * the same `not_found` (enumeration resistance), so the caller cannot tell them apart and must not try to.
   */
  async resolve(shareToken: string, password?: string, opts: CallOptions = {}): Promise<LinkAccess> {
    const gen = this.gen;
    const r = await this.fetchToken(shareToken, password, opts.signal);
    if (gen !== this.gen) throw new DOMException("link session cleared", "AbortError");
    const h: Held = { ...r, expiresAtMs: this.clock.now() + r.expiresIn * 1000 };
    this.held.add(h);
    const resolvedWithoutPassword = password === undefined || password.length === 0;
    const auth: AuthHook = {
      authorization: () => (this.held.has(h) && this.clock.now() < h.expiresAtMs ? `${h.scheme} ${h.token}` : undefined),
      refresh: async () => {
        if (!this.held.has(h) || !resolvedWithoutPassword) return false;
        const g = this.gen;
        try {
          const n = await this.fetchToken(shareToken, undefined, undefined);
          if (g !== this.gen || !this.held.has(h)) return false;
          h.token = n.token;
          h.scheme = n.scheme;
          h.expiresAtMs = this.clock.now() + n.expiresIn * 1000;
          return true;
        } catch {
          return false;
        }
      },
    };
    const o = this.opts;
    const client = new ApiClient({
      baseUrl: o.baseUrl,
      auth,
      ...(o.fetch !== undefined && { fetch: o.fetch }),
      ...(o.clock !== undefined && { clock: o.clock }),
      ...(o.retryPolicy !== undefined && { retryPolicy: o.retryPolicy }),
      ...(h.scheme === "DPoP" && o.dpop !== undefined && { dpop: o.dpop }),
    });
    const store = new ConsistencyStore();
    const linkTenant = r.tenant;
    const resources = new ResourcesClient({
      client,
      store,
      tenant: () => (this.held.has(h) ? linkTenant : undefined),
      ...(o.telemetry !== undefined && { telemetry: o.telemetry }),
      ...(o.idempotencyKeyFactory !== undefined && { idempotencyKeyFactory: o.idempotencyKeyFactory }),
    });
    return { resourceId: r.resourceId, role: r.role, resources, expiresAtMs: h.expiresAtMs };
  }

  /** Forgets every link token (sign-out, session change, leaving the link page). */
  clear(): void {
    this.held.clear();
    this.gen++;
  }

  private async fetchToken(
    shareToken: string,
    password: string | undefined,
    signal: AbortSignal | undefined,
  ): Promise<{ token: string; scheme: "Bearer" | "DPoP"; expiresIn: number; resourceId: string; role: string; tenant: string | undefined }> {
    const route = SHARING_ROUTES.resolveLink;
    const body = { token: shareToken, ...(password !== undefined && password.length > 0 && { password }) };
    const r = await this.opts.resolver().request(route.method, route.path, { body, idempotencyKey: null, decode: decodeLinkToken, ...sig(signal) });
    const t = r.data;
    const payload = unverifiedPayload(t.link_token);
    // A token with `cnf` is bound to the proof's key: Bearer is refused for it (M1 rev 8 rule, §8.3 `cnf.jkt`).
    const scheme = payload !== undefined && isRecord(payload.cnf) ? "DPoP" : "Bearer";
    const tid = payload?.tid;
    return { token: t.link_token, scheme, expiresIn: t.expires_in, resourceId: t.resource_id, role: t.role, tenant: typeof tid === "string" ? tid : undefined };
  }
}

/**
 * Clears `links` whenever a session ends or is replaced (sign-out here or in another tab, a different sign-in): a
 * tenant-audience link token is bound to the user's session ([R6]), and a link opened while signed in must not
 * outlive that session. Signing in from signed out keeps anonymous ("anyone") link tokens. Returns the unsubscribe.
 */
export function bindLinkSession(links: LinkSession, session: SessionStateSource): () => void {
  let sid = session.state.authenticated ? session.state.sessionId : undefined;
  return session.subscribe((s) => {
    const next = s.authenticated ? s.sessionId : undefined;
    if (sid !== undefined && next !== sid) links.clear();
    sid = next;
  });
}
