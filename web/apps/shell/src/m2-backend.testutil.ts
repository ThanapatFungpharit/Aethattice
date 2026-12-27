// In-memory fake of the M2 API, shaped like docs/contracts/openapi/m2.yaml, for the shell's page tests. It checks
// `If-Match` and step-up like the server; it does not decide on permissions beyond what a test sets.
import {
  AdminClient,
  ApiClient,
  AuthSession,
  ConsistencyStore,
  DirectoryClient,
  LinkSession,
  ResourcesClient,
  RetryPolicy,
  SharingClient,
  noAuthChannel,
  noCrossTabLock,
  type Clock,
  type IdentityDeps,
} from "@cs/sdk";
import type { CsShellApp } from "./cs-shell-app";

export const TENANT = "0190c1d2-0000-7000-8000-0000000000aa";
export const id = (n: number): string => `0190c1d2-0000-7000-8000-${String(n).padStart(12, "0")}`;
export const ME = id(900);
const T = "2026-12-22T10:00:00Z";
const LATER = "2999-01-01T00:00:00Z";
export const LINK_PASSWORD = "correct horse";

export interface Res {
  id: string;
  type: string;
  name: string;
  parent_id: string | null;
  version: number;
  inherit: boolean;
  trashed: boolean;
  capabilities: string[];
  kind?: "personal" | "shared";
}

const ALL = ["view", "view_shares", "comment", "edit", "create_child", "move", "trash", "share", "manage_inheritance", "own"];

const res = (n: number, type: string, name: string, over: Partial<Res> = {}): Res => ({ id: id(n), type, name, parent_id: id(1), version: 1, inherit: true, trashed: false, capabilities: ALL, ...over });

export const urnOf = (r: { type: string; id: string }): string => `cs:${TENANT}:${r.type}:${r.id}`;

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function problemOf(code: string, status: number, sub?: string): Record<string, unknown> {
  return { type: `https://e.test/${code}`, title: code, status, code, retryable: false, request_id: "rq", ...(sub !== undefined && { errors: [{ pointer: "", code: sub }] }) };
}

export function problem(code: string, status: number, sub?: string): Response {
  return new Response(JSON.stringify(problemOf(code, status, sub)), { status, headers: { "Content-Type": "application/problem+json" } });
}

export interface Req {
  readonly call: string;
  readonly query: URLSearchParams;
  readonly context: string | null;
  readonly auth: string | null;
  readonly ifMatch: string | null;
  readonly body: Record<string, unknown> | undefined;
}

export interface FakeUser {
  id: string;
  login: string;
  display_name: string | null;
  kind: "member" | "guest";
  state: "invited" | "active" | "disabled";
  email: string | null;
  email_verified: boolean;
  version: number;
}

const user = (n: number, login: string, over: Partial<FakeUser> = {}): FakeUser => ({
  id: id(n),
  login,
  display_name: null,
  kind: "member",
  state: "active",
  email: null,
  email_verified: false,
  version: 1,
  ...over,
});

interface Subj {
  kind: string;
  id: string;
}

function jwt(claims: object): string {
  return `h.${btoa(JSON.stringify(claims)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_")}.s`;
}
export const LINK_JWT = jwt({ sub: "link:l1" });

/** What the fake server holds; tests change it freely. */
const initialState = () => ({
  resources: [
    res(1, "core.space", "Team", { parent_id: null, kind: "shared" }),
    res(2, "core.space", "Personal", { parent_id: null, kind: "personal" }),
    res(10, "drive.folder", "Reports"),
    res(11, "drive.folder", "Archive"),
    res(12, "drive.file", "Notes"),
    res(13, "com.example.doc", "Doc"),
  ],
  shares: [] as Record<string, unknown>[],
  links: [] as Record<string, unknown>[],
  policy: { moves_in: "allow", moves_out: "allow", version: 5 },
  users: [
    user(900, "alice", { display_name: "Alice" }),
    user(901, "bob", { display_name: "Bob", email: "bob@example.test", email_verified: true }),
    user(902, "gina@partner.test", { kind: "guest", state: "invited" }),
  ],
  groups: [{ id: id(800), name: "Staff" }],
  members: new Map<string, Subj[]>([[id(800), [{ kind: "user", id: id(901) }]]]),
  roles: [{ role: "admin", subject: { kind: "user", id: ME } }] as { role: string; subject: Subj }[],
  tenantPolicy: { external_sharing: "deny", link_sharing: "allow", version: 3 },
  /** The status the admin API answers this caller with; 200 lets them in. */
  adminStatus: 200,
  /** Whether the caller has confirmed that it is them recently. */
  fresh: true,
  /** Items a bulk move refuses, with the sub-code. */
  refuse: new Map<string, string>(),
});

export interface Backend {
  readonly fetch: typeof fetch;
  readonly reqs: Req[];
  /** Answers instead of the fake for a method and path. */
  readonly overrides: Map<string, () => Response>;
  readonly state: ReturnType<typeof initialState>;
  /** The resource with this name. */
  find(name: string): Res;
  /** The requests of one method and path. */
  calls(call: string): Req[];
}

export function backend(): Backend {
  const s = initialState();
  const reqs: Req[] = [];
  const overrides = new Map<string, () => Response>();
  let n = 500;
  let contexts = 0;

  const full = (r: Res): Record<string, unknown> => ({
    id: r.id,
    urn: urnOf(r),
    type: r.type,
    name: r.name,
    parent_id: r.parent_id,
    space_id: id(1),
    state: r.trashed ? "trashed" : "active",
    owner_id: ME,
    created_at: T,
    modified_at: T,
    version: r.version,
    inherit: r.inherit,
    trashed_at: r.trashed ? T : null,
    capabilities: r.capabilities,
    ...(r.kind && { kind: r.kind }),
  });
  const page = (items: unknown[]): Response => json({ items, next_cursor: null });
  const written = (body: unknown, status = 200): Response => {
    const token = `ctx-${++contexts}`;
    if (status === 204) return new Response(null, { status, headers: { "Cs-Consistency-Token": token } });
    return json({ ...(body as object), consistency_token: token }, status, { "Cs-Consistency-Token": token });
  };
  const add = (type: string, name: string, over: Partial<Res>): Response => {
    const r = res(++n, type, name, over);
    s.resources.push(r);
    return written(full(r), 201);
  };
  const notFound = (): Response => problem("not_found", 404);
  const stepUp = (): Response => problem("unauthenticated", 401, "step_up_required");

  function resource(method: string, r: Res, verb: string, sub: string | undefined, body: Record<string, unknown>, fresh: boolean): Response {
    const change = (f: () => void): Response => {
      if (!fresh) return problem("precondition_failed", 412);
      f();
      r.version++;
      return written(full(r));
    };
    if (r.trashed && verb !== "restore") return problem("resource_trashed", 409);
    switch (`${method} ${verb}`) {
      case "GET ":
        return json(full(r));
      case "PATCH ":
        return change(() => (r.name = body.name as string));
      case "GET children":
        return page(s.resources.filter((c) => c.parent_id === r.id && !c.trashed).map(full));
      case "POST move":
        return change(() => (r.parent_id = body.parent_id as string));
      case "POST trash":
        return change(() => (r.trashed = true));
      case "POST restore":
        return change(() => {
          r.trashed = false;
          if (body.parent_id !== undefined) r.parent_id = body.parent_id as string;
        });
      case "PUT inheritance":
        return change(() => (r.inherit = body.inherit as boolean));
      case "GET shares":
        return page(s.shares);
      case "POST shares": {
        const subject = body.subject as Subj;
        if (!s.fresh && s.users.some((u) => u.id === subject.id && u.kind === "guest")) return stepUp();
        const share = { id: id(++n), resource_id: r.id, subject, role: body.role, shared_by: ME, message: null, expires_at: null, created_at: T, state: "active" };
        s.shares.push(share);
        r.version++;
        return written(share, 201);
      }
      case "GET link-shares":
        return json({ items: s.links });
      case "POST link-shares": {
        const link = { id: id(++n), resource_id: r.id, role: body.role, audience: body.audience, has_password: body.password !== undefined, expires_at: null, created_at: T, state: "active" };
        s.links.push(link);
        return written({ link_share: link, token: "ls1.new", url: "https://shell.test/s/ls1.new" }, 201);
      }
      default:
        return sub === undefined ? notFound() : written({});
    }
  }

  function admin(method: string, parts: string[], query: URLSearchParams, body: Record<string, unknown>, ifMatch: string | null): Response {
    if (s.adminStatus !== 200) return problem(s.adminStatus === 403 ? "permission_denied" : "not_found", s.adminStatus);
    if (method !== "GET" && !s.fresh) return stepUp();
    const [area, key = "", verb = "", sub = ""] = parts;
    const q = (query.get("q") ?? "").toLowerCase();
    if (area === "users") {
      if (method === "GET" && key === "") return page(s.users.filter((u) => (u.login.startsWith(q) || (u.display_name ?? "").toLowerCase().startsWith(q)) && (query.get("kind") ?? u.kind) === u.kind));
      if (key === "") {
        if (s.users.some((u) => u.login === body.login)) return problem("conflict", 409);
        const u = user(++n, body.login as string, { kind: body.kind as "member", display_name: (body.display_name as string | undefined) ?? null, state: "invited" });
        s.users.push(u);
        return json(u, 201);
      }
      const u = s.users.find((x) => x.id === key);
      if (!u) return notFound();
      if (verb === "setup-link") return json({ token: "rt1.setup", expires_at: LATER }, 201);
      if (verb === "recovery") return json({ token: "rt1.recovery", available_at: LATER }, 201);
      if (method === "PATCH") {
        if (ifMatch !== `"${u.version}"`) return problem("precondition_failed", 412);
        Object.assign(u, body, { version: u.version + 1 });
      }
      return json(u);
    }
    if (area === "groups") {
      if (key === "") {
        if (method === "GET") return page(s.groups.filter((g) => g.name.toLowerCase().startsWith(q)));
        if (s.groups.some((g) => g.name === body.name)) return problem("conflict", 409);
        const g = { id: id(++n), name: body.name as string };
        s.groups.push(g);
        s.members.set(g.id, []);
        return json(g, 201);
      }
      const members = s.members.get(key);
      if (!members) return notFound();
      if (method === "GET") return page(members);
      if (method === "PUT") {
        if (sub === key) return problem("invalid_request", 400, "group_cycle");
        members.push({ kind: body.kind as string, id: sub });
        return written({}, 204);
      }
      s.members.set(key, members.filter((m) => m.id !== sub));
      return written({});
    }
    if (area === "roles") {
      if (method === "GET") return json({ items: s.roles });
      if (method === "PUT") {
        s.roles.push({ role: key, subject: { kind: body.kind as string, id: sub } });
        return written({}, 204);
      }
      if (key === "admin" && s.roles.filter((r) => r.role === "admin").length === 1) return problem("conflict", 409);
      s.roles = s.roles.filter((r) => !(r.role === key && r.subject.id === sub));
      return written({});
    }
    if (method === "PATCH") {
      if (ifMatch !== `"${s.tenantPolicy.version}"`) return problem("precondition_failed", 412);
      Object.assign(s.tenantPolicy, body, { version: s.tenantPolicy.version + 1 });
    }
    const mine = s.roles.filter((r) => r.subject.id === ME).map((r) => r.role);
    const capabilities = mine.includes("admin") ? ["admin_read", "admin_write"] : mine.length > 0 ? ["admin_read"] : [];
    return json({ ...s.tenantPolicy, capabilities });
  }

  function answer(req: Req): Response {
    const [method = "", path = ""] = req.call.split(" ");
    const body = req.body ?? {};
    const parts = path.replace("/api/v2/", "").split("/");
    const [area, key = "", verb = "", sub] = parts;
    switch (area) {
      case "spaces":
        if (verb === "policy") {
          if (method === "PATCH") {
            if (req.ifMatch !== `"${s.policy.version}"`) return problem("precondition_failed", 412);
            Object.assign(s.policy, body, { version: s.policy.version + 1 });
          }
          return json({ space_id: key, ...s.policy });
        }
        if (method === "GET") return page(s.resources.filter((r) => r.kind && !r.trashed).map(full));
        return add("core.space", body.name as string, { parent_id: null, kind: "shared" });
      case "resources": {
        if (key === "") return add(body.type as string, body.name as string, { parent_id: body.parent_id as string });
        const r = s.resources.find((x) => x.id === key);
        return r ? resource(method, r, verb, sub, body, req.ifMatch === `"${r.version}"`) : notFound();
      }
      case "trash":
        return page(s.resources.filter((r) => r.trashed).map(full));
      case "bulk": {
        const items = (body.items as string[]).map((item) => {
          const sub = s.refuse.get(item);
          if (sub !== undefined) return { resource_id: item, problem: problemOf("permission_denied", 403, sub) };
          const r = s.resources.find((x) => x.id === item);
          if (r) r.parent_id = body.parent_id as string;
          return { resource_id: item, problem: null };
        });
        overrides.set(`GET /api/v2/operations/${id(700)}`, () =>
          json({ id: id(700), type: "resources.bulk_move", state: "completed", progress: { done: items.length, total: items.length }, result: { items } }),
        );
        return json({ operation_id: id(700), state: "accepted" }, 202);
      }
      case "link-shares": {
        if (body.token === "ls1.locked" && body.password !== LINK_PASSWORD) return problem("unauthenticated", 401, "link_password_required");
        if (body.token !== "ls1.open" && body.token !== "ls1.locked") return notFound();
        const folder = s.resources.find((r) => r.id === id(10));
        return folder ? json({ resource: { ...full(folder), capabilities: ["view"] }, access_token: LINK_JWT, expires_at: LATER }) : notFound();
      }
      case "directory": {
        const q = (req.query.get("q") ?? "").toLowerCase();
        if (key === "groups") return page(s.groups.filter((g) => g.name.toLowerCase().startsWith(q)));
        return page(s.users.filter((u) => u.login.startsWith(q)).map((u) => ({ id: u.id, login: u.login, display_name: u.display_name, kind: u.kind })));
      }
      case "admin":
        return admin(method, parts.slice(1), req.query, body, req.ifMatch);
      default:
        return path === "/readyz" ? json({}) : notFound();
    }
  }

  const fetchFn = (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const headers = new Headers(init?.headers);
    const req: Req = {
      call: `${init?.method ?? "GET"} ${url.pathname}`,
      query: url.searchParams,
      context: headers.get("Cs-Consistency-Token"),
      auth: headers.get("Authorization"),
      ifMatch: headers.get("If-Match"),
      body: typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined,
    };
    reqs.push(req);
    return Promise.resolve((overrides.get(req.call) ?? (() => answer(req)))());
  };
  const find = (name: string): Res => {
    const r = s.resources.find((x) => x.name === name);
    if (!r) throw new Error(`no ${name}`);
    return r;
  };
  const calls = (call: string): Req[] => reqs.filter((r) => r.call === call);
  return { fetch: fetchFn, reqs, overrides, state: s, find, calls };
}

// ---- mounting and driving the shell ----

const clock: Clock = { now: () => Date.now(), sleep: () => Promise.resolve() };

export async function settle(el?: Element | null, rounds = 12): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await (el as { updateComplete?: Promise<unknown> } | null | undefined)?.updateComplete;
  }
}

export async function mountShell(path: string, opts: { signedIn?: boolean; setup?: (be: Backend) => void } = {}): Promise<{ el: CsShellApp; be: Backend; links: LinkSession }> {
  history.replaceState(null, "", path);
  const be = backend();
  opts.setup?.(be);
  const net = { baseUrl: "https://shell.test", fetch: be.fetch, clock, retryPolicy: RetryPolicy.none() };
  const client = new ApiClient(net);
  const session = new AuthSession({ transport: { refresh: () => Promise.reject(new Error("none")) }, lock: noCrossTabLock, channel: noAuthChannel, clock });
  if (opts.signedIn !== false) session.signedIn({ state: "authenticated", access_token: jwt({ tid: TENANT, sub: ME }), expires_in: 600, session_id: "s1" });
  const authedClient = new ApiClient({ ...net, auth: session });
  const api = { client: authedClient, store: new ConsistencyStore(), tenant: () => session.tenantId, clock };
  const links = new LinkSession({ ...net, opener: () => (session.state.authenticated ? authedClient : client) });
  const el: CsShellApp = document.createElement("cs-shell-app");
  el.client = client;
  el.identity = { client, engine: {} as IdentityDeps["engine"], session };
  el.authedClient = authedClient;
  el.resources = new ResourcesClient(api);
  el.sharing = new SharingClient(api);
  el.directory = new DirectoryClient(api);
  el.admin = new AdminClient(api);
  el.links = links;
  if (opts.signedIn !== false) el.user = { tenant: TENANT, login: "alice" };
  document.body.appendChild(el);
  await settle(el);
  return { el, be, links };
}

export function sr(el: Element | null | undefined): ShadowRoot {
  if (!el?.shadowRoot) throw new Error("no shadow root");
  return el.shadowRoot;
}

/** The element at a path of selectors, one per shadow root. `T` is the caller's word for what the last one matches. */
// eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters
export function deep<T extends Element = HTMLElement>(from: Element, ...path: string[]): T {
  let el = from;
  for (const p of path) {
    const next = sr(el).querySelector(p);
    if (!next) throw new Error(`no ${p}`);
    el = next;
  }
  return el as unknown as T;
}

export async function press(el: Element): Promise<void> {
  const target = el.tagName === "CS-BUTTON" ? sr(el).querySelector("button") : el;
  if (!(target instanceof HTMLElement)) throw new Error("nothing to press");
  target.click();
  await settle(el);
}

export async function type(field: Element, value: string): Promise<void> {
  const input = field.shadowRoot?.querySelector("input") ?? (field as HTMLInputElement);
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  await settle(field, 3);
}

export async function choose(select: HTMLSelectElement, value: string): Promise<void> {
  select.value = value;
  select.dispatchEvent(new Event("change", { bubbles: true }));
  await settle(select);
}

export const words = (el: Element | null): string => (el?.textContent ?? "").replace(/\s+/g, " ").trim();
