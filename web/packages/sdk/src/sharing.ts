// Typed clients for sharing (contract M2 §5, §8.4; docs/contracts/openapi/m2.yaml, checked by m2-openapi.test.ts):
// shares, inheritance, link shares, and the link session that opens `/s/{token}` links into an in-memory access token.
import { ApiClient, type AuthHook } from "./client";
import { ConsistencyStore, type SessionStateSource } from "./consistency";
import { API_BASE, ConsistentCaller, MAX_PAGE_SIZE, callOpts, decodePage, pageQuery, type ApiRoute, type CallOptions, type ConsistentCallerOptions, type Page, type PageOptions, type WriteOptions } from "./consistent";
import { decodeSubject, type Subject } from "./directory";
import type { DpopProver } from "./dpop";
import { collectPages } from "./listing";
import { ResourcesClient, decodeResource, type Resource } from "./resources";
import { RetryPolicy, systemClock, type Clock } from "./retry";
import { bool, isRecord, list, oneOf, optToken, record, str, strOrNull, timestamp, timestampOrNull, type Json } from "./wire";

export const SHARING_ROUTES = Object.freeze({
  listShares: { method: "GET", path: "/resources/{id}/shares", query: ["cursor", "page_size"], ctx: true },
  createShare: { method: "POST", path: "/resources/{id}/shares", body: ["subject", "role", "message?", "expires_at?"], idempotent: true, ctxOut: true },
  updateShare: { method: "PATCH", path: "/resources/{id}/shares/{share_id}", body: ["role"], idempotent: true, ctxOut: true },
  revokeShare: { method: "DELETE", path: "/resources/{id}/shares/{share_id}", idempotent: true, ctxOut: true },
  setInheritance: { method: "PUT", path: "/resources/{id}/inheritance", body: ["inherit"], ifMatch: true, idempotent: true, ctxOut: true },
  listLinkShares: { method: "GET", path: "/resources/{id}/link-shares", ctx: true },
  createLinkShare: { method: "POST", path: "/resources/{id}/link-shares", body: ["role", "audience", "password?", "expires_at?"], idempotent: true, ctxOut: true },
  revokeLinkShare: { method: "DELETE", path: "/resources/{id}/link-shares/{link_share_id}", idempotent: true, ctxOut: true },
  openLinkShare: { method: "POST", path: "/link-shares/open", body: ["token", "password?"], idempotent: true },
} as const satisfies Readonly<Record<string, ApiRoute>>);

// ---- wire types ----

/** Standard roles (§5.1), lowest first. */
export const SHARE_ROLES = ["viewer", "commenter", "editor", "manager", "owner"] as const;
export type ShareRole = (typeof SHARE_ROLES)[number];
/** Links never grant Manager or Owner (§5.2). */
export const LINK_ROLES = ["viewer", "commenter", "editor"] as const;
export type LinkRole = (typeof LINK_ROLES)[number];
export type LinkAudience = "tenant" | "anyone";
export const LINK_AUDIENCES: readonly LinkAudience[] = ["tenant", "anyone"];
/** §5.3: limits in UTF-8 bytes; a password is measured after NFC. */
export const LINK_PASSWORD_MAX_BYTES = 1024;
export const SHARE_MESSAGE_MAX_BYTES = 4096;

export type ShareState = "active" | "revoked" | "expired";
const SHARE_STATES: readonly ShareState[] = ["active", "revoked", "expired"];

export interface Share {
  readonly id: string;
  readonly resource_id: string;
  readonly subject: Subject;
  readonly role: ShareRole;
  readonly shared_by: string;
  readonly message: string | null;
  readonly expires_at: string | null;
  readonly created_at: string;
  readonly state: ShareState;
  readonly consistency_token?: string;
}

export interface LinkShare {
  readonly id: string;
  readonly resource_id: string;
  readonly role: LinkRole;
  readonly audience: LinkAudience;
  readonly has_password: boolean;
  readonly expires_at: string | null;
  readonly created_at: string;
  readonly state: ShareState;
}

/** The answer to creating a link: the only one that carries its token. */
export interface NewLinkShare {
  readonly link_share: LinkShare;
  readonly token: string;
  readonly url: string;
  readonly consistency_token?: string;
}

export interface OpenedLink {
  readonly resource: Resource;
  readonly access_token: string;
  readonly expires_at: string;
}

export function decodeShare(v: unknown): Share {
  const r = record(v, "share");
  return {
    id: str(r, "id"),
    resource_id: str(r, "resource_id"),
    subject: decodeSubject(r.subject),
    role: oneOf(r, "role", SHARE_ROLES),
    shared_by: str(r, "shared_by"),
    message: strOrNull(r, "message"),
    expires_at: timestampOrNull(r, "expires_at"),
    created_at: timestamp(r, "created_at"),
    state: oneOf(r, "state", SHARE_STATES),
    ...optToken(r),
  };
}

export function decodeLinkShare(v: unknown): LinkShare {
  const r = record(v, "link");
  return {
    id: str(r, "id"),
    resource_id: str(r, "resource_id"),
    role: oneOf(r, "role", LINK_ROLES),
    audience: oneOf(r, "audience", LINK_AUDIENCES),
    has_password: bool(r, "has_password"),
    expires_at: timestampOrNull(r, "expires_at"),
    created_at: timestamp(r, "created_at"),
    state: oneOf(r, "state", SHARE_STATES),
  };
}

function decodeNewLinkShare(v: unknown): NewLinkShare {
  const r = record(v, "new link");
  return { link_share: decodeLinkShare(r.link_share), token: str(r, "token"), url: str(r, "url"), ...optToken(r) };
}

function decodeOpenedLink(v: unknown): OpenedLink {
  const r = record(v, "opened link");
  return { resource: decodeResource(r.resource), access_token: str(r, "access_token"), expires_at: timestamp(r, "expires_at") };
}

const decodeDone = (v: unknown): { consistency_token?: string } => optToken(record(v, "answer"));

// ---- inputs ----

export interface CreateShareInput {
  readonly subject: Subject;
  readonly role: ShareRole;
  readonly message?: string;
  /** RFC 3339, in the future. */
  readonly expires_at?: string;
}

export interface CreateLinkShareInput {
  readonly role: LinkRole;
  readonly audience: LinkAudience;
  readonly password?: string;
  /** RFC 3339, in the future. */
  readonly expires_at?: string;
}

export function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/** Whether a link password has 1–1,024 bytes after NFC (§5.3). */
export function isLinkPasswordValid(password: string): boolean {
  const n = utf8Length(password.normalize("NFC"));
  return n >= 1 && n <= LINK_PASSWORD_MAX_BYTES;
}

// ---- client ----

/** §5.3 allows 1,000 active shares per resource; the answer may also hold ended ones. */
const SHARE_PAGES = 5;

/**
 * Shares, inheritance and link shares of a resource (§8.4). Sharing with a guest and creating an `anyone` link need a
 * recent step-up: without one the call rejects with StepUpRequired.
 */
export class SharingClient {
  private readonly caller: ConsistentCaller;

  constructor(opts: ConsistentCallerOptions) {
    this.caller = new ConsistentCaller(opts);
  }

  listShares(id: string, opts: PageOptions = {}): Promise<Page<Share>> {
    return this.caller.call(SHARING_ROUTES.listShares, { params: { id }, query: pageQuery(opts), decode: decodePage(decodeShare), ...callOpts(opts) });
  }

  /** The active shares of a resource, from every page. */
  async activeShares(id: string, signal?: AbortSignal): Promise<Share[]> {
    const fetch = (cursor: string | undefined, s?: AbortSignal): Promise<Page<Share>> =>
      this.listShares(id, { pageSize: MAX_PAGE_SIZE, ...(cursor !== undefined && { cursor }), ...(s !== undefined && { signal: s }) });
    return (await collectPages(fetch, SHARE_PAGES, signal)).items.filter((s) => s.state === "active");
  }

  createShare(id: string, input: CreateShareInput, opts: WriteOptions = {}): Promise<Share> {
    if (input.message !== undefined && utf8Length(input.message) > SHARE_MESSAGE_MAX_BYTES) throw new RangeError("a share message has at most 4096 bytes");
    return this.caller.call(SHARING_ROUTES.createShare, { params: { id }, body: input, decode: decodeShare, ...callOpts(opts) });
  }

  updateShare(id: string, shareId: string, role: ShareRole, opts: WriteOptions = {}): Promise<Share> {
    return this.caller.call(SHARING_ROUTES.updateShare, { params: { id, share_id: shareId }, body: { role }, decode: decodeShare, ...callOpts(opts) });
  }

  async revokeShare(id: string, shareId: string, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(SHARING_ROUTES.revokeShare, { params: { id, share_id: shareId }, decode: decodeDone, ...callOpts(opts) });
  }

  /** `version` is the resource's. */
  setInheritance(id: string, inherit: boolean, version: number, opts: WriteOptions = {}): Promise<Resource> {
    return this.caller.call(SHARING_ROUTES.setInheritance, { params: { id }, body: { inherit }, version, decode: decodeResource, ...callOpts(opts) });
  }

  /** The active links; their tokens are never listed. */
  async listLinkShares(id: string, opts: CallOptions = {}): Promise<LinkShare[]> {
    const items = await this.caller.call(SHARING_ROUTES.listLinkShares, { params: { id }, decode: (v) => list(record(v, "links"), "items", decodeLinkShare), ...callOpts(opts) });
    return items.filter((l) => l.state === "active");
  }

  /** The answer is the only one with the token. The same Idempotency-Key gives the same token again (§5.3). */
  createLinkShare(id: string, input: CreateLinkShareInput, opts: WriteOptions = {}): Promise<NewLinkShare> {
    if (input.password !== undefined && !isLinkPasswordValid(input.password)) throw new RangeError("a link password has 1..1024 bytes");
    return this.caller.call(SHARING_ROUTES.createLinkShare, { params: { id }, body: input, decode: decodeNewLinkShare, ...callOpts(opts) });
  }

  async revokeLinkShare(id: string, linkShareId: string, opts: WriteOptions = {}): Promise<void> {
    await this.caller.call(SHARING_ROUTES.revokeLinkShare, { params: { id, link_share_id: linkShareId }, decode: decodeDone, ...callOpts(opts) });
  }
}

// ---- link session (`/s/{token}`, §5.2) ----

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

/** What an opened link grants. Never carries the link's access token itself. */
export interface LinkAccess {
  /** The shared resource, as the link's principal sees it. */
  readonly resource: Resource;
  /** Resource client whose requests carry this link's access token (and only this link's). */
  readonly resources: ResourcesClient;
}

export interface LinkSessionOptions {
  readonly baseUrl: string;
  /**
   * The client that opens links: the signed-in user's client when there is one (a `tenant` link needs a member's
   * access token, §5.2), else an anonymous one. Called per opening, so a sign-in between two is honoured.
   */
  readonly opener: () => ApiClient;
  /** DPoP prover of the session, used for link tokens bound to its key (`cnf`). */
  readonly dpop?: DpopProver;
  readonly fetch?: typeof fetch;
  readonly clock?: Clock;
  readonly retryPolicy?: RetryPolicy;
}

interface Held {
  token: string;
  scheme: "Bearer" | "DPoP";
  expiresAtMs: number;
}

/**
 * Link access tokens (15 minutes, §5.3) for `/s/{token}` pages.
 * - They live only in this object's memory: never in localStorage, sessionStorage, IndexedDB, a URL or a log, and
 *   the public API never shows them (only the returned client's auth hook reads them).
 * - A token is attached only to requests of the {@link LinkAccess.resources} client of that link, never to the
 *   user's own client, and its consistency contexts live in a store of their own.
 * - A token bound to a DPoP key (`cnf`) is sent with the DPoP scheme, else as Bearer.
 * - When it expires, a link without a password is opened again; a password link is not (the password is never
 *   kept), so the call fails `unauthenticated` and the page asks again.
 * - {@link clear} (sign-out, session change: {@link bindLinkSession}) forgets every token at once; an opening that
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
   * `POST /link-shares/open`. An unknown, revoked, expired or altered token, and a `tenant` link opened by anyone but
   * a member, all reject with the same `not_found`. A missing or wrong password is `unauthenticated` with
   * `link_password_required` (isLinkPasswordRequired). Never retried by itself: openings are rate-limited.
   */
  async open(shareToken: string, password?: string, opts: CallOptions = {}): Promise<LinkAccess> {
    const gen = this.gen;
    const { resource, ...first } = await this.fetchToken(shareToken, password, opts.signal);
    if (gen !== this.gen) throw new DOMException("link session cleared", "AbortError");
    const h: Held = first;
    this.held.add(h);
    const auth: AuthHook = {
      authorization: () => (this.held.has(h) && this.clock.now() < h.expiresAtMs ? `${h.scheme} ${h.token}` : undefined),
      refresh: async () => {
        if (!this.held.has(h) || password !== undefined) return false;
        try {
          const n = await this.fetchToken(shareToken, undefined, undefined);
          if (!this.held.has(h)) return false;
          h.token = n.token;
          h.scheme = n.scheme;
          h.expiresAtMs = n.expiresAtMs;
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
    const resources = new ResourcesClient({ client, store: new ConsistencyStore(), tenant: () => (this.held.has(h) ? "link" : undefined) });
    return { resource, resources };
  }

  /** Forgets every link token (sign-out, session change, leaving the link page). */
  clear(): void {
    this.held.clear();
    this.gen++;
  }

  private async fetchToken(token: string, password: string | undefined, signal: AbortSignal | undefined): Promise<Held & { resource: Resource }> {
    const route = SHARING_ROUTES.openLinkShare;
    const r = await this.opts.opener().request(route.method, API_BASE + route.path, {
      body: { token, ...(password !== undefined && { password }) },
      retry: RetryPolicy.none(),
      ...(signal !== undefined && { signal }),
      decode: decodeOpenedLink,
    });
    const { access_token, expires_at, resource } = r.data;
    const bound = isRecord(unverifiedPayload(access_token)?.cnf);
    return { token: access_token, scheme: bound ? "DPoP" : "Bearer", expiresAtMs: Date.parse(expires_at), resource };
  }
}

/**
 * Clears `links` whenever a session ends or is replaced (sign-out here or in another tab, a different sign-in): a
 * tenant-audience link token is bound to the user's session (§5.2), and a link opened while signed in must not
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
