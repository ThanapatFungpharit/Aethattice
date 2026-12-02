import { afterEach, describe, expect, it } from "vitest";
import { AdminClient } from "./admin";
import { ApiClient } from "./client";
import { CONSISTENCY_HEADER, ConsistencyStore } from "./consistency";
import { DirectoryClient } from "./directory";
import { ApiError } from "./problem";
import { RetryPolicy, type Clock } from "./retry";
import {
  LinkSession,
  SharingClient,
  bindLinkSession,
  decodeShareResult,
  inviteStatus,
  isLinkTokenWithheld,
  wireRole,
  type EmailShare,
} from "./sharing";

interface Call {
  url: URL;
  method: string;
  headers: Headers;
  body: unknown;
}

type Responder = (call: Call) => Response;

function fakeFetch(...responders: Responder[]): { fetch: typeof fetch; calls: Call[] } {
  const calls: Call[] = [];
  const fn = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const raw = input instanceof URL ? input.href : typeof input === "string" ? input : input.url;
    const call: Call = {
      url: new URL(raw),
      method: init?.method ?? "GET",
      headers: new Headers(init?.headers),
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    const r = responders[Math.min(calls.length - 1, responders.length - 1)];
    if (!r) throw new Error("no responder");
    return Promise.resolve(r(call));
  };
  return { fetch: fn, calls };
}

function clockAt(start = 1_000_000): Clock & { t: number } {
  const c = {
    t: start,
    now: () => c.t,
    sleep: () => Promise.resolve(),
  };
  return c;
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function problem(code: string, status: number, errors?: { pointer: string; code: string; detail?: string }[]): Response {
  return new Response(JSON.stringify({ type: `https://errors.example.test/v1/${code}`, title: code, status, code, retryable: false, request_id: "rq", ...(errors && { errors }) }), {
    status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

const BASE = "https://cloud.example.test";
const RID = "0190c1d2-0000-7000-8000-000000000010";

const SHARE = {
  share_id: "0190c1d2-0000-7000-8000-0000000000a1",
  resource_id: RID,
  role: "editor",
  subject: { kind: "user", id: "0190c1d2-0000-7000-8000-0000000000b1" },
  state: "active",
  sharer_id: "0190c1d2-0000-7000-8000-0000000000b0",
  message: null,
  expires_at_us: null,
  created_at_us: 1,
};

const LINK = {
  link_share_id: "0190c1d2-0000-7000-8000-0000000000c1",
  resource_id: RID,
  role: "viewer",
  audience: "tenant",
  password_protected: false,
  expires_at_us: null,
  state: "active",
  version: 1,
  created_at_us: 1,
  token: "ls1.dGVuYW50.c2VjcmV0",
};

const RESOURCE = {
  id: RID,
  urn: `cs:t1:devfixture.folder:${RID}`,
  type: "devfixture.folder",
  name: "Reports",
  parent_id: null,
  space_id: RID,
  state: "active",
  inherit: false,
  metadata: {},
  trashed_at_us: null,
  version: 2,
};

function b64url(o: unknown): string {
  return btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function linkJwt(claims: Record<string, unknown>): string {
  return `${b64url({ alg: "EdDSA", typ: "link+jwt" })}.${b64url({ tid: "t1", sub: "link:l1", scp: `resource:${RID}`, ...claims })}.c2ln`;
}

function setup(responders: Responder[]) {
  const { fetch, calls } = fakeFetch(...responders);
  const api = new ApiClient({ baseUrl: BASE, fetch, clock: clockAt(), retryPolicy: RetryPolicy.none() });
  const store = new ConsistencyStore();
  let n = 0;
  const opts = { client: api, store, tenant: () => "t1", idempotencyKeyFactory: () => `key-${++n}` };
  return { sharing: new SharingClient(opts), directory: new DirectoryClient(opts), admin: new AdminClient(opts), calls, store };
}

async function rejection(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e;
    throw e;
  }
  throw new Error("expected rejection");
}

afterEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

describe("SharingClient", () => {
  it("creates a user share with the capitalized role, message, expiry, an Idempotency-Key, and keeps its context", async () => {
    const { sharing, calls, store } = setup([() => json({ ...SHARE, consistency_token: "ctx-1" }, 201, { [CONSISTENCY_HEADER]: "ctx-1" })]);
    const r = await sharing.createShare(RID, { subject: { user: SHARE.subject.id }, role: "editor", message: "Have a look", expiresAtUs: 5 });
    expect(r.kind).toBe("share");
    expect(calls[0]?.method).toBe("POST");
    expect(calls[0]?.url.pathname).toBe(`/api/v2/resources/${RID}/shares`);
    expect(calls[0]?.body).toEqual({ subject: { user: SHARE.subject.id }, role: "Editor", message: "Have a look", expires_at_us: 5 });
    expect(calls[0]?.headers.get("Idempotency-Key")).toBe("key-1");
    expect(store.held("t1")).toEqual(["ctx-1"]);
  });

  it("omits an empty message and refuses one over 1024 characters", async () => {
    const { sharing, calls } = setup([() => json(SHARE, 201)]);
    await sharing.createShare(RID, { subject: { group: "g1" }, role: "viewer", message: "" });
    expect(calls[0]?.body).toEqual({ subject: { group: "g1" }, role: "Viewer" });
    expect(() => sharing.createShare(RID, { subject: { group: "g1" }, role: "viewer", message: "x".repeat(1025) })).toThrow(RangeError);
  });

  it("decodes the uniform share-to-email answer and folds it into sent / pending_approval / rejected", async () => {
    const email = { share_id: "s2", subject: { email: "ann@example.org" }, role: "viewer", state: "active", invite: "sent" };
    const { sharing } = setup([() => json(email, 201)]);
    const r = await sharing.createShare(RID, { subject: { email: "ann@example.org" }, role: "viewer" });
    expect(r.kind).toBe("email");
    if (r.kind !== "email") return;
    expect(r.share.subject).toEqual({ email: "ann@example.org" });
    expect(inviteStatus(r.share)).toBe("sent");
    const pending: EmailShare = { ...r.share, state: "pending_approval", invite: "pending_approval" };
    expect(inviteStatus(pending)).toBe("pending_approval");
    expect(inviteStatus({ ...r.share, state: "rejected", invite: "none" })).toBe("rejected");
    // The uniform shape names no user: nothing else is decoded from it.
    expect(Object.keys(r.share).sort()).toEqual(["invite", "role", "share_id", "state", "subject"]);
  });

  it("refuses an email answer that is not the uniform shape", () => {
    expect(() => decodeShareResult({ share_id: "s", subject: { email: "a@b" }, role: "viewer", state: "active", invite: "link" })).toThrow(TypeError);
  });

  it("surfaces role_above_own as permission_denied with its detail code", async () => {
    const { sharing } = setup([() => problem("permission_denied", 403, [{ pointer: "/role", code: "role_above_own" }])]);
    const e = await rejection(sharing.createShare(RID, { subject: { user: "u" }, role: "owner" }));
    expect(e.problem.code).toBe("permission_denied");
    expect(e.problem.errors?.map((x) => x.code)).toEqual(["role_above_own"]);
  });

  it("lists shares with the inherit flag", async () => {
    const { sharing, calls } = setup([() => json({ items: [SHARE, { ...SHARE, share_id: "p", state: "pending_approval" }], inherit: false, next_cursor: null })]);
    const page = await sharing.listShares(RID);
    expect(calls[0]?.headers.get("Idempotency-Key")).toBeNull();
    expect(page.inherit).toBe(false);
    expect(page.items.map((s) => s.state)).toEqual(["active", "pending_approval"]);
  });

  it("changes a role, revokes, and resends an invitation on the share's own path", async () => {
    const { sharing, calls } = setup([() => json({ ...SHARE, role: "viewer" }), () => json({ ...SHARE, state: "revoked" }), () => json({ share_id: SHARE.share_id, invite: "sent" }, 202)]);
    expect((await sharing.updateShare(RID, SHARE.share_id, { role: "viewer", expiresAtUs: null })).role).toBe("viewer");
    expect(calls[0]?.method).toBe("PATCH");
    expect(calls[0]?.url.pathname).toBe(`/api/v2/resources/${RID}/shares/${SHARE.share_id}`);
    expect(calls[0]?.body).toEqual({ role: "Viewer", expires_at_us: null });
    expect((await sharing.revokeShare(RID, SHARE.share_id)).state).toBe("revoked");
    expect(calls[1]?.method).toBe("DELETE");
    const sent = await sharing.resendInvite(RID, SHARE.share_id);
    expect(sent).toEqual({ share_id: SHARE.share_id, invite: "sent" });
    expect(calls[2]?.url.pathname).toBe(`/api/v2/resources/${RID}/shares/${SHARE.share_id}:resend-invite`);
    // Never an invitation link in what the SDK returns [R1].
    expect(JSON.stringify(sent)).not.toMatch(/http|token|link/);
  });

  it("breaks inheritance and surfaces would_lock_out", async () => {
    const { sharing, calls } = setup([() => json(RESOURCE), () => problem("conflict", 409, [{ pointer: "", code: "would_lock_out" }])]);
    expect((await sharing.setInheritance(RID, false)).inherit).toBe(false);
    expect(calls[0]?.method).toBe("PUT");
    expect(calls[0]?.body).toEqual({ inherit: false });
    const e = await rejection(sharing.setInheritance(RID, false));
    expect(e.problem.errors?.[0]?.code).toBe("would_lock_out");
  });

  it("creates a link: the token is in the creating response; a replay answers token null", async () => {
    const { sharing, calls } = setup([() => json(LINK, 201), () => json({ ...LINK, token: null }, 201)]);
    const created = await sharing.createLink(RID, { role: "editor", audience: "anyone", password: "correct horse", expiresAtUs: 9 }, { idempotencyKey: "k" });
    expect(calls[0]?.body).toEqual({ role: "Editor", audience: "anyone", password: "correct horse", expires_at_us: 9 });
    expect(isLinkTokenWithheld(created)).toBe(false);
    const replay = await sharing.createLink(RID, { role: "editor", audience: "anyone", password: "correct horse", expiresAtUs: 9 }, { idempotencyKey: "k" });
    expect(calls[1]?.headers.get("Idempotency-Key")).toBe("k");
    expect(replay.token).toBeNull();
    expect(isLinkTokenWithheld(replay)).toBe(true);
  });

  it("refuses link passwords outside 8..256 characters before sending", () => {
    const { sharing, calls } = setup([() => json(LINK, 201)]);
    expect(() => sharing.createLink(RID, { role: "viewer", password: "short" })).toThrow(RangeError);
    expect(() => sharing.updateLink(RID, "l", { password: "x".repeat(257) })).toThrow(RangeError);
    expect(calls).toHaveLength(0);
  });

  it("lists, patches (password null removes it) and revokes links", async () => {
    const { sharing, calls } = setup([
      () => json({ items: [{ ...LINK, token: null }] }),
      () => json({ ...LINK, token: null, audience: "anyone" }),
      () => json({ ...LINK, token: null, state: "revoked" }),
    ]);
    const links = await sharing.listLinks(RID);
    expect(links.map((l) => l.token)).toEqual([null]);
    await sharing.updateLink(RID, LINK.link_share_id, { audience: "anyone", password: null, expiresAtUs: null, role: "commenter" });
    expect(calls[1]?.url.pathname).toBe(`/api/v2/resources/${RID}/links/${LINK.link_share_id}`);
    expect(calls[1]?.body).toEqual({ role: "Commenter", audience: "anyone", password: null, expires_at_us: null });
    expect((await sharing.revokeLink(RID, LINK.link_share_id)).state).toBe("revoked");
    expect(calls[2]?.method).toBe("DELETE");
  });

  it("spells request roles with a capital", () => {
    expect(wireRole("manager")).toBe("Manager");
  });
});

describe("DirectoryClient", () => {
  it("prefix-searches users and groups with query and cursor in the query string", async () => {
    const user = { id: "u1", display_name: "Ann Lee", photo: null, title: "Engineer", department: null, manager_id: null };
    const { directory, calls } = setup([() => json({ items: [user], next_cursor: "u1" }), () => json({ items: [{ id: "g1", name: "Analysts" }], next_cursor: null }), () => json(user)]);
    const users = await directory.searchUsers("an", { cursor: "u0" });
    expect(users.items[0]?.display_name).toBe("Ann Lee");
    expect(users.next_cursor).toBe("u1");
    expect(calls[0]?.url.pathname).toBe("/api/v2/directory/users");
    expect(calls[0]?.url.searchParams.get("query")).toBe("an");
    expect(calls[0]?.url.searchParams.get("cursor")).toBe("u0");
    const groups = await directory.searchGroups("an");
    expect(groups.items).toEqual([{ id: "g1", name: "Analysts" }]);
    expect(calls[1]?.url.searchParams.has("cursor")).toBe(false);
    expect((await directory.getUser("u1")).id).toBe("u1");
    expect(calls[2]?.url.pathname).toBe("/api/v2/directory/users/u1");
  });

  it("refuses a prefix over 200 characters", () => {
    const { directory } = setup([() => json({ items: [] })]);
    expect(() => directory.searchUsers("a".repeat(201))).toThrow(RangeError);
  });
});

describe("AdminClient", () => {
  it("lists and decides share approvals", async () => {
    const pending = { ...SHARE, state: "pending_approval" };
    const { admin, calls } = setup([() => json({ items: [pending], next_cursor: null }), () => json({ ...SHARE, state: "active" })]);
    expect((await admin.listShareApprovals()).items[0]?.state).toBe("pending_approval");
    expect(calls[0]?.url.pathname).toBe("/api/v2/admin/share-approvals");
    expect((await admin.decideShareApproval(SHARE.share_id, "approve")).state).toBe("active");
    expect(calls[1]?.body).toEqual({ share_id: SHARE.share_id, decision: "approve" });
    expect(calls[1]?.headers.get("Idempotency-Key")).not.toBeNull();
  });

  it("encodes path parameters and sends ?kind for group member removal and If-Match for policies", async () => {
    const policy = {
      version: 3,
      link_sharing: "tenant",
      external_sharing: "disabled",
      members_create_shared_spaces: true,
      guest_personal_space: false,
      guest_domains_allowlist: [],
      guest_invite_gc_days: 30,
      mfa_required: null,
    };
    const { admin, calls } = setup([
      () => json({ group_id: "g", member_id: "g2", member_kind: "group", membership_version: 2 }),
      () => json({ tenant_resource_acl_version: 7 }),
      () => json({ ...policy, version: 4, external_sharing: "allowed" }),
    ]);
    await admin.removeGroupMember("g", { group: "g2" });
    expect(calls[0]?.url.pathname).toBe("/api/v2/admin/groups/g/members/g2");
    expect(calls[0]?.url.searchParams.get("kind")).toBe("group");
    await admin.revokeRole("admin", "user:u1");
    expect(calls[1]?.url.pathname).toBe("/api/v2/admin/roles/admin/user%3Au1");
    const p = await admin.updatePolicies({ external_sharing: "allowed" }, { ifVersion: 3 });
    expect(p.external_sharing).toBe("allowed");
    expect(calls[2]?.headers.get("If-Match")).toBe('"3"');
  });
});

describe("LinkSession", () => {
  function linkSetup(responders: Responder[], opts: { signedIn?: boolean; dpop?: boolean } = {}) {
    const { fetch, calls } = fakeFetch(...responders);
    const clock = clockAt();
    const proofs: string[] = [];
    const dpop = { proof: () => Promise.resolve(`proof-${proofs.push("p")}`) };
    const user = new ApiClient({
      baseUrl: BASE,
      fetch,
      clock,
      retryPolicy: RetryPolicy.none(),
      ...(opts.signedIn === true && { auth: { authorization: () => "Bearer user-at", refresh: () => Promise.resolve(false) } }),
    });
    const links = new LinkSession({ baseUrl: BASE, fetch, clock, retryPolicy: RetryPolicy.none(), resolver: () => user, ...(opts.dpop === true && { dpop }) });
    return { links, calls, clock };
  }

  const resolved = (claims: Record<string, unknown> = {}, expiresIn = 600): Responder => () =>
    json({ link_token: linkJwt(claims), token_type: "Bearer", expires_in: expiresIn, resource_id: RID, role: "viewer" });

  it("resolves without Idempotency-Key or consistency contexts and attaches the link token only to the link's client", async () => {
    const { links, calls } = linkSetup([resolved(), () => json(RESOURCE)], { signedIn: true });
    const access = await links.resolve("ls1.dGVuYW50.c2VjcmV0");
    expect(calls[0]?.url.pathname).toBe("/api/v2/links/resolve");
    expect(calls[0]?.body).toEqual({ token: "ls1.dGVuYW50.c2VjcmV0" });
    expect(calls[0]?.headers.get("Idempotency-Key")).toBeNull();
    expect(calls[0]?.headers.get(CONSISTENCY_HEADER)).toBeNull();
    // A tenant-audience link needs the user's own access token on the resolve.
    expect(calls[0]?.headers.get("Authorization")).toBe("Bearer user-at");
    expect(access.resourceId).toBe(RID);
    expect(JSON.stringify(Object.keys(access))).not.toContain("token");
    await access.resources.getResource(access.resourceId);
    expect(calls[1]?.headers.get("Authorization")).toBe(`Bearer ${linkJwt({})}`);
    expect(links.size).toBe(1);
  });

  it("sends the password only when given, and never persists the link token", async () => {
    const { links, calls } = linkSetup([resolved()]);
    await links.resolve("ls1.a.b", "correct horse");
    expect(calls[0]?.body).toEqual({ token: "ls1.a.b", password: "correct horse" });
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it("uses the DPoP scheme for a token bound to a key (cnf)", async () => {
    const { links, calls } = linkSetup([resolved({ cnf: { jkt: "abc" } }), () => json(RESOURCE)], { dpop: true });
    const access = await links.resolve("ls1.a.b");
    await access.resources.getResource(RID);
    expect(calls[1]?.headers.get("Authorization")).toMatch(/^DPoP /);
    expect(calls[1]?.headers.get("DPoP")).toMatch(/^proof-/);
  });

  it("surfaces not_found unchanged for every unavailable link", async () => {
    const { links } = linkSetup([() => problem("not_found", 404)]);
    const e = await rejection(links.resolve("ls1.a.b", "wrong"));
    expect(e.problem.code).toBe("not_found");
    expect(links.size).toBe(0);
  });

  it("clear() drops the token: later requests carry no link credentials", async () => {
    const { links, calls } = linkSetup([resolved(), () => problem("unauthenticated", 401)]);
    const access = await links.resolve("ls1.a.b");
    links.clear();
    expect(links.size).toBe(0);
    await rejection(access.resources.getResource(RID));
    expect(calls[1]?.headers.get("Authorization")).toBeNull();
  });

  it("discards a resolve that completes after clear()", async () => {
    let release: (() => void) | undefined;
    const { fetch } = fakeFetch(resolved());
    const slow: typeof fetch = (i, init) =>
      new Promise((res) => {
        release = () => {
          res(fetch(i, init));
        };
      });
    const user = new ApiClient({ baseUrl: BASE, fetch: slow, retryPolicy: RetryPolicy.none() });
    const links = new LinkSession({ baseUrl: BASE, fetch: slow, resolver: () => user });
    const p = links.resolve("ls1.a.b");
    await Promise.resolve();
    links.clear();
    release?.();
    await expect(p).rejects.toThrow();
    expect(links.size).toBe(0);
  });

  it("re-resolves an expired token transparently for a link without a password, but not for a password link", async () => {
    const { links, calls, clock } = linkSetup([resolved({ jti: "1" }, 10), () => problem("unauthenticated", 401), resolved({ jti: "2" }, 10), () => json(RESOURCE)]);
    const access = await links.resolve("ls1.a.b");
    clock.t += 11_000;
    await access.resources.getResource(RID);
    expect(calls.map((c) => c.url.pathname)).toEqual(["/api/v2/links/resolve", `/api/v2/resources/${RID}`, "/api/v2/links/resolve", `/api/v2/resources/${RID}`]);
    expect(calls[1]?.headers.get("Authorization")).toBeNull();
    expect(calls[3]?.headers.get("Authorization")).toBe(`Bearer ${linkJwt({ jti: "2" })}`);

    const p = linkSetup([resolved({}, 10), () => problem("unauthenticated", 401)]);
    const pw = await p.links.resolve("ls1.a.b", "correct horse");
    p.clock.t += 11_000;
    const e = await rejection(pw.resources.getResource(RID));
    expect(e.problem.code).toBe("unauthenticated");
    expect(p.calls).toHaveLength(2);
  });

  it("bindLinkSession clears on sign-out and on a different session, not on a first sign-in", () => {
    const listeners: ((s: { authenticated: boolean; sessionId: string | undefined }) => void)[] = [];
    const session = {
      state: { authenticated: false, sessionId: undefined as string | undefined },
      subscribe(l: (s: { authenticated: boolean; sessionId: string | undefined }) => void) {
        listeners.push(l);
        return () => undefined;
      },
    };
    let cleared = 0;
    const links = {
      clear: () => {
        cleared++;
      },
    } as unknown as LinkSession;
    bindLinkSession(links, session);
    const emit = (authenticated: boolean, sessionId?: string): void => {
      for (const l of listeners) l({ authenticated, sessionId });
    };
    emit(true, "s1");
    expect(cleared).toBe(0);
    emit(true, "s1");
    expect(cleared).toBe(0);
    emit(true, "s2");
    expect(cleared).toBe(1);
    emit(false);
    expect(cleared).toBe(2);
  });
});
