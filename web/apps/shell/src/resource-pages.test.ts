import { ApiClient, AuthSession, ConsistencyStore, ResourcesClient, RetryPolicy, noAuthChannel, noCrossTabLock, type Clock, type IdentityDeps } from "@cs/sdk";
import type { CsTextField } from "@cs/components";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import "./cs-shell-app";
import { routeFromPath, type CsShellApp } from "./cs-shell-app";
import { registerShellMessages } from "./messages";

const clock: Clock = { now: () => Date.now(), sleep: () => Promise.resolve() };
const T = "0190c1d2-0000-7000-8000-0000000000aa";
const SPACE = { id: "0190c1d2-0000-7000-8000-000000000001", type: "core.space", name: "Team", parent_id: null };
const FOLDER = { id: "0190c1d2-0000-7000-8000-000000000002", type: "devfixture.folder", name: "Reports", parent_id: SPACE.id };
const ARCHIVE = { id: "0190c1d2-0000-7000-8000-000000000003", type: "devfixture.folder", name: "Archive", parent_id: SPACE.id };
const ITEM = { id: "0190c1d2-0000-7000-8000-000000000004", type: "devfixture.item", name: "Notes", parent_id: SPACE.id };
const OTHER = { id: "0190c1d2-0000-7000-8000-000000000005", type: "com.example.doc", name: "Doc", parent_id: SPACE.id };
const urn = (r: { type: string; id: string }): string => `cs:${T}:${r.type}:${r.id}`;

function full(r: { id: string; type: string; name: string; parent_id: string | null }) {
  return { ...r, urn: urn(r), space_id: SPACE.id, space_kind: r.type === "core.space" ? "shared" : null, state: "active", owner_id: null, inherit: true, metadata: {}, modified_at_us: 1_700_000_000_000_000, trashed_at_us: null, version: 1 };
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

function problem(code: string, status: number, errors?: { pointer: string; code: string }[]): Response {
  return new Response(JSON.stringify({ type: `https://e.test/${code}`, title: code, status, code, retryable: false, request_id: "rq", ...(errors && { errors }) }), {
    status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

interface Req {
  method: string;
  path: string;
  search: string;
  consistency: string | null;
  body: unknown;
}

/** In-memory fake of the M2 resource API (only what the pages use). */
function backend() {
  const resources = new Map([SPACE, FOLDER, ARCHIVE, ITEM, OTHER].map((r) => [r.id, { ...r }]));
  const trashed = new Map<string, { id: string; type: string; name: string; parent_id: string | null }>();
  const reqs: Req[] = [];
  const overrides = new Map<string, () => Response>();
  let tok = 0;
  const written = (body: unknown, status = 200): Response => {
    const token = `ctx-${++tok}`;
    return json({ ...(body as object), consistency_token: token }, status, { "CS-Consistency": token });
  };
  const fetchFn = vi.fn((input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const method = init?.method ?? "GET";
    const path = decodeURIComponent(url.pathname);
    const body = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, string>) : undefined;
    reqs.push({ method, path, search: url.search, consistency: new Headers(init?.headers).get("CS-Consistency"), body });
    const o = overrides.get(`${method} ${path}`);
    if (o) return Promise.resolve(o());
    const find = (ref: string) => [...resources.values()].find((r) => r.id === ref || urn(r) === ref);
    if (path === "/readyz") return Promise.resolve(json({}));
    if (method === "GET" && path === "/api/v2/spaces") return Promise.resolve(json({ items: [full(SPACE)], next_cursor: null }));
    let m: RegExpExecArray | null;
    if (method === "GET" && /^\/api\/v2\/spaces\/([^/]+)\/trash$/.test(path)) {
      return Promise.resolve(json({ items: [...trashed.values()].map((r) => ({ id: r.id, name: r.name, type: r.type, parent_id: r.parent_id, trashed_at_us: 1, trashed_by: null })), next_cursor: null }));
    }
    if (method === "GET" && (m = /^\/api\/v2\/resources\/(.+)\/children$/.exec(path))) {
      const parent = find(m[1]!);
      if (!parent) return Promise.resolve(problem("not_found", 404));
      const items = [...resources.values()].filter((r) => r.parent_id === parent.id).map((r) => ({ id: r.id, name: r.name, type: r.type, modified_at_us: 1 }));
      return Promise.resolve(json({ items, next_cursor: null }));
    }
    if (method === "POST" && path === "/api/v2/resources") {
      const r = { id: `0190c1d2-0000-7000-8000-0000000001${String(resources.size).padStart(2, "0")}`, type: body?.type ?? "", name: body?.name ?? "", parent_id: body?.parent ?? null };
      resources.set(r.id, r);
      return Promise.resolve(written(full(r), 201));
    }
    if ((m = /^\/api\/v2\/resources\/([^/:]+(?::[^/:]+:[^/:]+:[^/:]+)?)(?::(move|trash|restore|purge))?$/.exec(path))) {
      const r = find(m[1]!);
      const verb = m[2];
      if (method === "GET") {
        if (trashed.has(m[1]!)) return Promise.resolve(problem("resource_trashed", 409));
        return Promise.resolve(r ? json(full(r)) : problem("not_found", 404));
      }
      if (verb === "restore" || verb === "purge") {
        const tr = trashed.get(m[1]!);
        if (!tr) return Promise.resolve(problem("not_found", 404));
        trashed.delete(tr.id);
        if (verb === "restore") resources.set(tr.id, { ...tr, ...(body?.parent && { parent_id: body.parent }) });
        return Promise.resolve(verb === "purge" ? written({ id: tr.id, state: "purged" }) : written(full(tr)));
      }
      if (!r) return Promise.resolve(problem("not_found", 404));
      if (method === "PATCH") {
        if (body?.name && [...resources.values()].some((x) => x.parent_id === r.parent_id && x.name === body.name)) {
          return Promise.resolve(problem("conflict", 409, [{ pointer: "/name", code: "name_exists" }]));
        }
        r.name = body?.name ?? r.name;
        return Promise.resolve(written(full(r)));
      }
      if (verb === "move") {
        r.parent_id = body?.parent ?? r.parent_id;
        return Promise.resolve(written(full(r)));
      }
      if (verb === "trash") {
        resources.delete(r.id);
        trashed.set(r.id, r);
        return Promise.resolve(written({ ...full(r), state: "trashed" }));
      }
    }
    return Promise.resolve(problem("not_found", 404));
  });
  return { fetchFn, reqs, overrides, trashed };
}

function jwt(claims: Record<string, string>): string {
  const b64 = btoa(JSON.stringify(claims)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `h.${b64}.s`;
}

async function settle(el: Element | null | undefined, rounds = 8): Promise<void> {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await (el as { updateComplete?: Promise<unknown> } | null | undefined)?.updateComplete;
  }
}

function sr(el: Element | null | undefined): ShadowRoot {
  if (!el?.shadowRoot) throw new Error("no shadow root");
  return el.shadowRoot;
}

function press(el: Element | null | undefined): void {
  const b = el?.shadowRoot?.querySelector("button");
  if (!b) throw new Error("no button");
  b.click();
}

function key(target: Element | null | undefined, k: string): void {
  if (!target) throw new Error("no target");
  target.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, composed: true, cancelable: true }));
}

async function mountShell(path: string, opts: { signedIn?: boolean } = {}) {
  history.replaceState(null, "", path);
  const be = backend();
  const client = new ApiClient({ baseUrl: "https://shell.test", fetch: be.fetchFn, clock, retryPolicy: new RetryPolicy() });
  const session = new AuthSession({ transport: { refresh: () => Promise.reject(new Error("none")) }, lock: noCrossTabLock, channel: noAuthChannel, clock });
  if (opts.signedIn !== false) session.signedIn({ state: "authenticated", access_token: jwt({ tid: T, sub: "u1" }), expires_in: 600, session_id: "s1" });
  const authedClient = new ApiClient({ baseUrl: "https://shell.test", fetch: be.fetchFn, clock, auth: session, retryPolicy: new RetryPolicy() });
  const store = new ConsistencyStore();
  const resources = new ResourcesClient({ client: authedClient, store, tenant: () => session.tenantId });
  const el = document.createElement("cs-shell-app");
  el.client = client;
  el.identity = { client, engine: {} as IdentityDeps["engine"], session };
  el.authedClient = authedClient;
  el.resources = resources;
  if (opts.signedIn !== false) el.user = { tenant: T, login: "alice" };
  document.body.appendChild(el);
  await settle(el);
  return { el, be, store };
}

function browser(el: CsShellApp) {
  const b = sr(el).querySelector("cs-resource-browser");
  if (!b) throw new Error("no browser");
  return b;
}

beforeAll(() => {
  registerShellMessages();
});

afterEach(() => {
  document.body.innerHTML = "";
  history.replaceState(null, "", "/");
});

describe("routeFromPath (spec §14.1 URL space)", () => {
  it("maps /r/{urn}, /s/{token}, /{app-id}/… and leaves the root to the hash", () => {
    expect(routeFromPath("/")).toBeUndefined();
    expect(routeFromPath("/index.html")).toBeUndefined();
    expect(routeFromPath(`/r/${urn(FOLDER)}`)).toEqual({ route: "resource", urn: urn(FOLDER) });
    expect(routeFromPath(`/r/${encodeURIComponent(urn(FOLDER))}`)).toEqual({ route: "resource", urn: urn(FOLDER) });
    expect(routeFromPath("/s/abc.def")).toEqual({ route: "link" });
    expect(routeFromPath("/com.example.drive/files/1")).toEqual({ route: "app", appId: "com.example.drive" });
    expect(routeFromPath("/r/")).toEqual({ route: "app", appId: "r" });
  });
});

describe("navigation rail", () => {
  it("lists the caller's spaces, Shared with me and Trash, marking the current page", async () => {
    const { el } = await mountShell(`/r/${urn(SPACE)}`);
    const rail = sr(el).querySelector("cs-nav-rail");
    await settle(rail);
    const nav = sr(rail).querySelector("nav");
    expect(nav?.getAttribute("aria-label")).toBe("Workspace");
    const links = [...sr(rail).querySelectorAll("a")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("aria-current")]);
    expect(links).toEqual([
      ["Team", `/r/${urn(SPACE)}`, "page"],
      ["Shared with me", "/#/shared", null],
      ["Trash", "/#/trash", null],
    ]);
  });

  it("is not shown when signed out, and workspace routes ask to sign in", async () => {
    const { el } = await mountShell(`/r/${urn(SPACE)}`, { signedIn: false });
    expect(sr(el).querySelector("cs-nav-rail")).toBeNull();
    expect(sr(el).querySelector("cs-sign-in-page")).not.toBeNull();
  });

  it("navigates in-page with the History API", async () => {
    const { el } = await mountShell("/#/trash");
    const rail = sr(el).querySelector("cs-nav-rail");
    await settle(rail);
    const space = sr(rail).querySelector<HTMLAnchorElement>(`a[href="/r/${urn(SPACE)}"]`);
    space?.click();
    await settle(el);
    expect(location.pathname).toBe(`/r/${urn(SPACE)}`);
    expect(sr(el).querySelector("cs-resource-browser")).not.toBeNull();
    // Header links go back to the root's hash pages.
    sr(el).querySelector<HTMLAnchorElement>('a[href="/#/account"]')?.click();
    await settle(el);
    expect(location.pathname).toBe("/");
    expect(location.hash).toBe("#/account");
  });
});

describe("resource browser (/r/{urn})", () => {
  it("shows a space's children and opens a folder with Enter", async () => {
    const { el, be } = await mountShell(`/r/${urn(SPACE)}`);
    const b = browser(el);
    await settle(b);
    expect(sr(b).querySelector("h1")?.textContent).toBe("Team");
    const listing = sr(b).querySelector("cs-listing");
    await settle(listing);
    expect(sr(listing).querySelector('[role="grid"]')?.getAttribute("aria-label")).toBe("Contents of Team");
    const names = [...sr(listing).querySelectorAll('.body [role="row"] [role="gridcell"]:first-child')].map((c) => c.textContent);
    expect(names).toEqual(["Reports", "Archive", "Notes", "Doc"]);
    expect(be.reqs.some((r) => r.path === `/api/v2/resources/${SPACE.id}/children`)).toBe(true);
    key(sr(listing).querySelector("#row-0"), "Enter");
    await settle(el);
    expect(location.pathname).toBe(`/r/${urn(FOLDER)}`);
    const b2 = browser(el);
    await settle(b2);
    expect(sr(b2).querySelector("h1")?.textContent).toBe("Reports");
  });

  it("creates a folder and the next listing carries the write's consistency token", async () => {
    const { el, be, store } = await mountShell(`/r/${urn(SPACE)}`);
    const b = browser(el);
    await settle(b);
    press(sr(b).querySelector("cs-button.new-folder"));
    await settle(b);
    const field = sr(b).querySelector<CsTextField>("cs-text-field.name-field");
    const input = field?.shadowRoot?.querySelector("input");
    if (!input) throw new Error("no input");
    input.value = "Budget";
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    press(sr(b).querySelector("cs-button.submit"));
    await settle(b);
    const post = be.reqs.find((r) => r.method === "POST" && r.path === "/api/v2/resources");
    expect(post?.body).toEqual({ type: "devfixture.folder", parent: SPACE.id, name: "Budget" });
    const lists = be.reqs.filter((r) => r.path.endsWith("/children"));
    expect(lists.at(-1)?.consistency).toBe("ctx-1");
    expect(store.held(T)).toEqual(["ctx-1"]);
    expect(sr(b).querySelector('[role="status"]')?.textContent).toBe("Created “Budget”.");
  });

  it("shows name_exists next to the name field on rename", async () => {
    const { el } = await mountShell(`/r/${urn(SPACE)}`);
    const b = browser(el);
    await settle(b);
    const listing = sr(b).querySelector("cs-listing");
    await settle(listing);
    key(sr(listing).querySelector("#row-0"), "F2");
    await settle(b);
    const field = sr(b).querySelector<CsTextField>("cs-text-field.name-field");
    expect(field?.value).toBe("Reports");
    const input = field?.shadowRoot?.querySelector("input");
    if (!input) throw new Error("no input");
    input.value = "Archive";
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    press(sr(b).querySelector("cs-button.submit"));
    await settle(b);
    expect(field?.error).toBe("An item with this name already exists here.");
  });

  it("moves the selected entry with the resource picker", async () => {
    const { el, be } = await mountShell(`/r/${urn(SPACE)}`);
    const b = browser(el);
    await settle(b);
    const listing = sr(b).querySelector("cs-listing");
    await settle(listing);
    sr(listing).querySelector<HTMLElement>("#row-0")?.click();
    await settle(b);
    press(sr(b).querySelector("cs-button.move"));
    await settle(b);
    const picker = sr(b).querySelector("cs-resource-picker");
    expect(picker?.open).toBe(true);
    await settle(picker);
    // Root: spaces. Open "Team", then "Archive"; the moved folder itself is not offered.
    const list = (): Element | null => sr(picker).querySelector('[role="listbox"]');
    key(list(), "ArrowDown");
    key(list(), "Enter");
    await settle(picker);
    const options = [...sr(picker).querySelectorAll('[role="option"] span:first-child')].map((o) => o.textContent);
    expect(options).toEqual(["Archive"]);
    key(list(), "ArrowDown");
    key(list(), "Enter");
    await settle(picker);
    press(sr(picker).querySelector("cs-button.choose"));
    await settle(b);
    const move = be.reqs.find((r) => r.path === `/api/v2/resources/${FOLDER.id}:move`);
    expect(move?.body).toEqual({ parent: ARCHIVE.id });
    expect(sr(b).querySelector('[role="status"]')?.textContent).toBe("Moved “Reports” to “Archive”.");
  });

  it("moves the selected entry to the trash", async () => {
    const { el, be } = await mountShell(`/r/${urn(SPACE)}`);
    const b = browser(el);
    await settle(b);
    const listing = sr(b).querySelector("cs-listing");
    await settle(listing);
    sr(listing).querySelector<HTMLElement>("#row-2")?.click();
    await settle(b);
    press(sr(b).querySelector("cs-button.trash"));
    await settle(b);
    expect(be.reqs.some((r) => r.method === "POST" && r.path === `/api/v2/resources/${ITEM.id}:trash`)).toBe(true);
    expect(be.trashed.has(ITEM.id)).toBe(true);
    await settle(listing);
    expect([...sr(listing).querySelectorAll('.body [role="row"]')]).toHaveLength(3);
  });

  it("shows item details, unknown types, not found, malformed URNs and trashed resources", async () => {
    const item = await mountShell(`/r/${urn(ITEM)}`);
    const bi = browser(item.el);
    await settle(bi);
    expect([...sr(bi).querySelectorAll("dd")].map((d) => d.textContent)).toContain("Item");
    document.body.innerHTML = "";

    const other = await mountShell(`/r/${urn(OTHER)}`);
    const bo = browser(other.el);
    await settle(bo);
    expect(sr(bo).querySelector(".message p")?.textContent).toBe("No application can open this type (com.example.doc) yet.");
    document.body.innerHTML = "";

    const missing = await mountShell(`/r/cs:${T}:devfixture.folder:0190c1d2-0000-7000-8000-0000000009ff`);
    const bm = browser(missing.el);
    await settle(bm);
    expect(sr(bm).querySelector('[data-state="not-found"] h1')?.textContent).toBe("Not found");
    document.body.innerHTML = "";

    const bad = await mountShell("/r/not-a-urn");
    const bb = browser(bad.el);
    await settle(bb);
    expect(sr(bb).querySelector('[data-state="not-found"]')).not.toBeNull();
    expect(bad.be.reqs.some((r) => r.path.startsWith("/api/v2/resources"))).toBe(false);
    document.body.innerHTML = "";

    const tr = await mountShell(`/r/${urn(FOLDER)}`);
    tr.be.overrides.set(`GET /api/v2/resources/${urn(FOLDER)}`, () => problem("resource_trashed", 409));
    const bt = browser(tr.el);
    await bt.reload();
    await settle(bt);
    expect(sr(bt).querySelector('[data-state="trashed"] a')?.getAttribute("href")).toBe("/#/trash");
  });
});

describe("trash page, placeholders and app routes", () => {
  it("lists a space's trash and restores an item", async () => {
    const { el, be } = await mountShell(`/r/${urn(SPACE)}`);
    be.trashed.set(ITEM.id, { ...ITEM });
    (el as unknown as { go(h: string): void }).go("/#/trash");
    await settle(el);
    const page = sr(el).querySelector("cs-trash-page");
    await settle(page);
    expect(sr(page).querySelector('label[for="space"]')?.textContent).toBe("Space");
    const view = sr(page).querySelector("cs-trash-view");
    await settle(view);
    expect(sr(view).querySelector("caption")?.textContent).toBe("Trash of Team");
    press(sr(view).querySelector(`tr[data-id="${ITEM.id}"] cs-button.restore`));
    await settle(view);
    expect(be.reqs.some((r) => r.method === "POST" && r.path === `/api/v2/resources/${ITEM.id}:restore`)).toBe(true);
  });

  it("shows the Shared with me placeholder", async () => {
    const { el } = await mountShell("/#/shared");
    expect(sr(sr(el).querySelector("cs-shared-page")).querySelector("p")?.textContent).toBe("Items that others share with you will appear here.");
  });

  it("shows the link placeholder for /s/{token} without reading the token", async () => {
    const { el, be } = await mountShell("/s/secret-link-token");
    expect(sr(sr(el).querySelector("cs-link-page")).querySelector("p")?.textContent).toBe("Opening shared links is not available yet.");
    expect(be.reqs.some((r) => r.path.includes("secret-link-token") || r.search.includes("secret-link-token"))).toBe(false);
  });

  it("answers application routes with a 404 page until M5", async () => {
    const { el } = await mountShell("/com.example.drive/files");
    const page = sr(el).querySelector("cs-app-not-found");
    expect(page?.getAttribute("app-id")).toBe("com.example.drive");
    expect(sr(page).querySelector("h1")?.textContent).toBe("Application not found");
  });
});
