import { describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";
import {
  CONSISTENCY_HEADER,
  ConsistencyStore,
  MAX_CONSISTENCY_TOKENS,
  bindConsistencyStore,
  isConsistencyTokenInvalid,
  type ConsistencyTelemetryEvent,
} from "./consistency";
import { ApiError } from "./problem";
import {
  ResourcesClient,
  decodeChildEntry,
  decodeOperation,
  decodePage,
  decodeResource,
  decodeTrashEntry,
  formatUrn,
  parseUrn,
  siblingUrn,
} from "./resources";
import { RetryPolicy, type Clock } from "./retry";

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

function fakeClock(): Clock & { sleeps: number[] } {
  const sleeps: number[] = [];
  return {
    sleeps,
    now: () => 0,
    sleep: (ms) => {
      sleeps.push(ms);
      return Promise.resolve();
    },
  };
}

function problem(code: string, status: number, retryable: boolean, extra: Record<string, unknown> = {}): Response {
  return new Response(JSON.stringify({ type: `https://errors.example.test/v1/${code}`, title: code, status, code, retryable, request_id: "rq", ...extra }), {
    status,
    headers: { "Content-Type": "application/problem+json" },
  });
}

const tokenInvalid = (): Response =>
  problem("invalid_request", 400, false, { errors: [{ pointer: "", code: "consistency_token_invalid", detail: "The consistency token was rejected." }] });

const RES = {
  id: "0190c1d2-0000-7000-8000-000000000010",
  urn: "cs:t1:devfixture.folder:0190c1d2-0000-7000-8000-000000000010",
  type: "devfixture.folder",
  name: "Reports",
  parent_id: "0190c1d2-0000-7000-8000-000000000001",
  space_id: "0190c1d2-0000-7000-8000-000000000001",
  state: "active",
  inherit: true,
  metadata: {},
  modified_at_us: 1_700_000_000_000_000,
  trashed_at_us: null,
  version: 4,
};

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });
}

const written = (token: string, status = 200): Response => json({ ...RES, consistency_token: token }, status, { [CONSISTENCY_HEADER]: token });

function setup(responders: Responder[], opts: { tenant?: string | undefined; store?: ConsistencyStore } = {}) {
  const { fetch, calls } = fakeFetch(...responders);
  const clock = fakeClock();
  const api = new ApiClient({ baseUrl: "https://cloud.example.test", fetch, clock, retryPolicy: new RetryPolicy({ random: () => 0.5 }), idempotencyKeyFactory: () => "unused" });
  const store = opts.store ?? new ConsistencyStore();
  const events: ConsistencyTelemetryEvent[] = [];
  let n = 0;
  const tenant = "tenant" in opts ? opts.tenant : "t1";
  const rc = new ResourcesClient({
    client: api,
    store,
    tenant: () => tenant,
    telemetry: (e) => events.push(e),
    idempotencyKeyFactory: () => `key-${++n}`,
  });
  return { rc, calls, store, events, clock };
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

describe("ConsistencyStore", () => {
  it("is per tenant and selects at most 4 tokens, newest arrival first", () => {
    const s = new ConsistencyStore();
    for (const t of ["a", "b", "c", "d", "e"]) s.supersede("t1", [], t);
    s.supersede("t2", [], "x");
    expect(s.select("t1")).toEqual(["e", "d", "c", "b"]);
    expect(s.select("t1")).toHaveLength(MAX_CONSISTENCY_TOKENS);
    expect(s.select("t2")).toEqual(["x"]);
    expect(s.select("t3")).toEqual([]);
  });

  it("replaces every token a request sent with the merged one", () => {
    const s = new ConsistencyStore();
    for (const t of ["a", "b", "c"]) s.supersede("t1", [], t);
    s.supersede("t1", ["a", "c"], "m");
    expect(s.held("t1")).toEqual(["b", "m"]);
    // Concurrent writes that sent the same token each add their own context.
    s.supersede("t1", ["b"], "w1");
    s.supersede("t1", ["b"], "w2");
    expect(s.held("t1")).toEqual(["m", "w1", "w2"]);
  });

  it("never orders by iat: arrival order only, even when a later-arriving token is older", () => {
    const s = new ConsistencyStore();
    // Tokens are opaque; whatever their iat, the store keeps arrival order and never drops one for being "older".
    s.supersede("t1", [], "issued-later");
    s.supersede("t1", [], "issued-earlier");
    expect(s.held("t1")).toEqual(["issued-later", "issued-earlier"]);
  });

  it("drops tokens and clears everything", () => {
    const s = new ConsistencyStore();
    s.supersede("t1", [], "a");
    s.supersede("t1", [], "b");
    expect(s.drop("t1", ["a", "zz"])).toBe(1);
    expect(s.held("t1")).toEqual(["b"]);
    const g = s.generation;
    s.clear();
    expect(s.tenantCount).toBe(0);
    expect(s.generation).toBe(g + 1);
  });

  it("is cleared on sign-out and when another session signs in, not on a token refresh", () => {
    const s = new ConsistencyStore();
    let listener: ((st: { authenticated: boolean; sessionId: string | undefined }) => void) | undefined;
    const session = {
      state: { authenticated: true, sessionId: "s1" as string | undefined },
      subscribe: (l: typeof listener) => {
        listener = l;
        return () => undefined;
      },
    };
    bindConsistencyStore(s, session);
    s.supersede("t1", [], "a");
    listener?.({ authenticated: true, sessionId: "s1" });
    expect(s.held("t1")).toEqual(["a"]);
    listener?.({ authenticated: false, sessionId: undefined });
    expect(s.held("t1")).toEqual([]);
    s.supersede("t1", [], "b");
    listener?.({ authenticated: true, sessionId: "s2" });
    expect(s.held("t1")).toEqual([]);
  });

  it("recognizes consistency_token_invalid", () => {
    const p = { type: "x", title: "x", status: 400, code: "invalid_request" as const, retryable: false, errors: [{ pointer: "", code: "consistency_token_invalid" }] };
    expect(isConsistencyTokenInvalid(p)).toBe(true);
    expect(isConsistencyTokenInvalid({ ...p, errors: [] })).toBe(false);
  });
});

describe("ResourcesClient consistency", () => {
  it("stores the context a write returns and sends it with the next read", async () => {
    const { rc, calls, store } = setup([() => written("T1", 201), () => json(RES)]);
    await rc.createResource({ type: "devfixture.folder", parent: RES.space_id, name: "Reports" });
    expect(calls[0]?.headers.has(CONSISTENCY_HEADER)).toBe(false);
    expect(store.held("t1")).toEqual(["T1"]);
    await rc.getResource(RES.id);
    expect(calls[1]?.headers.get(CONSISTENCY_HEADER)).toBe("T1");
    // Reads return no context and leave the store unchanged.
    expect(store.held("t1")).toEqual(["T1"]);
  });

  it("replaces every token a write sent with the merged context", async () => {
    const store = new ConsistencyStore();
    for (const t of ["A", "B", "C", "D", "E"]) store.supersede("t1", [], t);
    const { rc, calls } = setup([() => written("M")], { store });
    await rc.rename(RES.id, "New");
    expect(calls[0]?.headers.get(CONSISTENCY_HEADER)).toBe("E,D,C,B");
    expect(store.held("t1")).toEqual(["A", "M"]);
  });

  it("falls back to the body consistency_token when the header is absent", async () => {
    const { rc, store } = setup([() => json({ id: RES.id, state: "purged", consistency_token: "P" })]);
    await rc.purge(RES.id);
    expect(store.held("t1")).toEqual(["P"]);
  });

  it("keeps tokens per tenant and sends nothing when signed out", async () => {
    const store = new ConsistencyStore();
    store.supersede("t2", [], "other-tenant");
    const a = setup([() => json(RES)], { store });
    await a.rc.getResource(RES.id);
    expect(a.calls[0]?.headers.has(CONSISTENCY_HEADER)).toBe(false);
    const b = setup([() => written("W")], { store, tenant: undefined });
    await b.rc.trash(RES.id);
    expect(b.calls[0]?.headers.has(CONSISTENCY_HEADER)).toBe(false);
    expect(store.held("t2")).toEqual(["other-tenant"]);
  });

  it("does not bring a token back when the store was cleared while the write was in flight", async () => {
    const store = new ConsistencyStore();
    const { rc } = setup(
      [
        () => {
          store.clear();
          return written("LATE");
        },
      ],
      { store },
    );
    await rc.trash(RES.id);
    expect(store.held("t1")).toEqual([]);
  });

  it("drops rejected tokens and retries a read once without them, reporting the drop", async () => {
    const store = new ConsistencyStore();
    store.supersede("t1", [], "OLD");
    const { rc, calls, events } = setup([tokenInvalid, () => json(RES)], { store });
    const r = await rc.getResource(RES.id);
    expect(r.id).toBe(RES.id);
    expect(calls).toHaveLength(2);
    expect(calls[0]?.headers.get(CONSISTENCY_HEADER)).toBe("OLD");
    expect(calls[1]?.headers.has(CONSISTENCY_HEADER)).toBe(false);
    expect(store.held("t1")).toEqual([]);
    expect(events).toEqual([{ kind: "consistency_tokens_dropped", count: 1, retried: true }]);
    expect(JSON.stringify(events)).not.toContain("OLD");
  });

  it("retries a read only once", async () => {
    const store = new ConsistencyStore();
    store.supersede("t1", [], "OLD");
    const { rc, calls } = setup(
      [
        tokenInvalid,
        () => {
          store.supersede("t1", [], "ALSO-BAD");
          return tokenInvalid();
        },
        () => json(RES),
      ],
      { store },
    );
    // The retry sends what remains (nothing), and the second rejection is surfaced.
    const e = await rejection(rc.getResource(RES.id));
    expect(isConsistencyTokenInvalid(e.problem)).toBe(true);
    expect(calls).toHaveLength(2);
  });

  it("never retries a write without its tokens", async () => {
    const store = new ConsistencyStore();
    store.supersede("t1", [], "OLD");
    const { rc, calls, events } = setup([tokenInvalid, () => written("NEW")], { store });
    const e = await rejection(rc.move(RES.id, RES.space_id));
    expect(isConsistencyTokenInvalid(e.problem)).toBe(true);
    expect(calls).toHaveLength(1);
    expect(store.held("t1")).toEqual([]);
    expect(events).toEqual([{ kind: "consistency_tokens_dropped", count: 1, retried: false }]);
  });

  it("surfaces consistency_token_invalid unchanged when no token was sent", async () => {
    const { rc, calls, events } = setup([tokenInvalid]);
    await rejection(rc.getResource(RES.id));
    expect(calls).toHaveLength(1);
    expect(events).toEqual([]);
  });

  it("retries unavailable with a consistency_token (projection_behind) with backoff and the same tokens", async () => {
    const store = new ConsistencyStore();
    store.supersede("t1", [], "T");
    const behind = (): Response =>
      problem("unavailable", 503, true, { consistency_token: "REQ", errors: [{ pointer: "", code: "projection_behind" }] });
    const { rc, calls, clock } = setup([behind, behind, () => json(RES)], { store });
    await rc.getResource(RES.id);
    expect(calls).toHaveLength(3);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual(["T", "T", "T"]);
    // D.3 full jitter with random() = 0.5: 100 ms, 200 ms.
    expect(clock.sleeps).toEqual([100, 200]);
    expect(store.held("t1")).toEqual(["T"]);
  });

  it("retries revocation_stale on a write with the same Idempotency-Key and tokens, honouring retry_after_ms", async () => {
    const store = new ConsistencyStore();
    store.supersede("t1", [], "T");
    const stale = (): Response => problem("unavailable", 503, true, { retry_after_ms: 500, errors: [{ pointer: "", code: "revocation_stale" }] });
    const { rc, calls, clock } = setup([stale, () => written("W")], { store });
    await rc.trash(RES.id, { ifVersion: 4 });
    expect(calls).toHaveLength(2);
    expect(calls.map((c) => c.headers.get("Idempotency-Key"))).toEqual(["key-1", "key-1"]);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual(["T", "T"]);
    expect(calls[0]?.headers.get("If-Match")).toBe('"4"');
    expect(clock.sleeps).toEqual([500]);
    expect(store.held("t1")).toEqual(["W"]);
  });
});

describe("ResourcesClient requests", () => {
  it("builds each route", async () => {
    const page = { items: [], next_cursor: null };
    const op = { operation_id: "op1", kind: "batch_move", state: "running", item_count: 2, progress: 1, items: [{ index: 0, resource_id: RES.id, code: null }] };
    const { rc, calls } = setup([
      () => written("a", 201),
      () => json({ operation_id: "op1", state: "accepted" }, 202),
      () => json(RES),
      () => written("b"),
      () => written("c"),
      () => written("d"),
      () => written("e"),
      () => written("f"),
      () => json({ id: RES.id, state: "purged", consistency_token: "g" }),
      () => json(page),
      () => json({ items: [RES], next_cursor: "lc1.x.y" }),
      () => written("h", 201),
      () => json(page),
      () => json(op),
    ]);
    const urn = RES.urn;
    await rc.createResource({ type: "devfixture.item", parent: urn, name: "A" });
    await rc.batchMove([RES.id], RES.space_id);
    await rc.getResource(urn);
    await rc.rename(RES.id, "B", { ifVersion: 4 });
    await rc.updateMetadata(RES.id, { k: 1 });
    await rc.move(RES.id, RES.space_id);
    await rc.trash(RES.id);
    await rc.restore(RES.id, { name: "C" });
    await rc.purge(RES.id);
    await rc.listChildren(RES.id, { order: "modified", pageSize: 50, cursor: "lc1.a.b" });
    const spaces = await rc.listSpaces({ pageSize: 10 });
    await rc.createSpace("Team");
    await rc.listTrash(RES.space_id, { cursor: "lc1.c.d" });
    const o = await rc.getOperation("op1", { itemsFrom: 0, limit: 10 });
    const sent = calls.map((c) => `${c.method} ${c.url.pathname}${c.url.search}`);
    const id = RES.id;
    expect(sent).toEqual([
      "POST /api/v2/resources",
      "POST /api/v2/resources:batchMove",
      `GET /api/v2/resources/${encodeURIComponent(urn)}`,
      `PATCH /api/v2/resources/${id}`,
      `PATCH /api/v2/resources/${id}`,
      `POST /api/v2/resources/${id}:move`,
      `POST /api/v2/resources/${id}:trash`,
      `POST /api/v2/resources/${id}:restore`,
      `POST /api/v2/resources/${id}:purge`,
      `GET /api/v2/resources/${id}/children?order=modified&page_size=50&cursor=lc1.a.b`,
      "GET /api/v2/spaces?page_size=10",
      "POST /api/v2/spaces",
      `GET /api/v2/spaces/${RES.space_id}/trash?cursor=lc1.c.d`,
      "GET /api/v2/operations/op1?items_from=0&limit=10",
    ]);
    expect(calls.map((c) => c.body)).toEqual([
      { type: "devfixture.item", parent: urn, name: "A" },
      { items: [id], destination: RES.space_id },
      undefined,
      { name: "B" },
      { metadata: { k: 1 } },
      { parent: RES.space_id },
      undefined,
      { name: "C" },
      undefined,
      undefined,
      undefined,
      { name: "Team" },
      undefined,
      undefined,
    ]);
    // Every write has its own Idempotency-Key; reads have none.
    expect(calls.map((c) => c.headers.get("Idempotency-Key"))).toEqual([
      "key-1", "key-2", null, "key-3", "key-4", "key-5", "key-6", "key-7", "key-8", null, null, "key-9", null, null,
    ]);
    expect(calls[3]?.headers.get("If-Match")).toBe('"4"');
    expect(calls[4]?.headers.has("If-Match")).toBe(false);
    expect(spaces.next_cursor).toBe("lc1.x.y");
    expect(o.items[0]?.code).toBeNull();
  });

  it("uses a caller-supplied Idempotency-Key", async () => {
    const { rc, calls } = setup([() => written("a", 201)]);
    await rc.createSpace("X", { idempotencyKey: "mine" });
    expect(calls[0]?.headers.get("Idempotency-Key")).toBe("mine");
  });

  it("validates page sizes and batch sizes before sending", () => {
    const { rc } = setup([() => json({})]);
    expect(() => rc.listChildren(RES.id, { pageSize: 201 })).toThrow(RangeError);
    expect(() => rc.listSpaces({ pageSize: 0 })).toThrow(RangeError);
    expect(() => rc.batchMove([], RES.id)).toThrow(RangeError);
  });

  it("maps a malformed success body to internal without retrying", async () => {
    const { rc, calls } = setup([() => json({ id: RES.id })]);
    const e = await rejection(rc.getResource(RES.id));
    expect(e.problem.code).toBe("internal");
    expect(calls).toHaveLength(1);
  });

  it("surfaces existence hiding codes unchanged", async () => {
    for (const [code, status] of [["not_found", 404], ["resource_trashed", 409], ["permission_denied", 403]] as const) {
      const { rc } = setup([() => problem(code, status, false)]);
      const e = await rejection(rc.listChildren(RES.id));
      expect(e.problem.code).toBe(code);
    }
  });
});

describe("decoders and URNs", () => {
  it("decode the wire shapes", () => {
    expect(decodeResource(RES).parent_id).toBe(RES.parent_id);
    expect(decodeResource({ ...RES, space_kind: "personal", parent_id: null }).space_kind).toBe("personal");
    expect(() => decodeResource({ ...RES, space_kind: "other" })).toThrow(TypeError);
    expect(() => decodeResource({ ...RES, state: "purged" })).toThrow(TypeError);
    expect(decodeChildEntry({ id: "1", name: "n", type: "t" })).toEqual({ id: "1", name: "n", type: "t" });
    expect(decodeTrashEntry({ id: "1", name: "n", type: "t", parent_id: null, trashed_at_us: 5, trashed_by: null }).trashed_at_us).toBe(5);
    expect(decodePage(decodeChildEntry)({ items: [] })).toEqual({ items: [], next_cursor: null });
    expect(() => decodePage(decodeChildEntry)({ items: [], next_cursor: "" })).toThrow(TypeError);
    expect(() => decodeOperation({ operation_id: "o", kind: "k", state: "weird", item_count: 0, progress: 0 })).toThrow(TypeError);
  });

  it("parse and format URNs", () => {
    const u = parseUrn("cs:0190c1d2-0000-7000-8000-000000000001:devfixture.folder:0190c1d2-0000-7000-8000-000000000010");
    expect(u?.type).toBe("devfixture.folder");
    expect(u && formatUrn(u)).toBe("cs:0190c1d2-0000-7000-8000-000000000001:devfixture.folder:0190c1d2-0000-7000-8000-000000000010");
    expect(parseUrn("cs:a:b")).toBeUndefined();
    expect(parseUrn("http://x")).toBeUndefined();
    expect(parseUrn("cs:a:B:c")).toBeUndefined();
    expect(siblingUrn("cs:t1:core.space:s1", "devfixture.item", "i1")).toBe("cs:t1:devfixture.item:i1");
    expect(siblingUrn("nope", "x", "y")).toBeUndefined();
  });
});

describe("AuthSession.tenantId", () => {
  it("is read from the tid claim", async () => {
    const { AuthSession } = await import("./auth");
    const payload = btoa(JSON.stringify({ tid: "t-9", sub: "u" })).replace(/=+$/, "");
    const session = new AuthSession({
      transport: { refresh: vi.fn() },
      lock: { mode: "none", run: (fn) => fn() },
      channel: { post: () => undefined, subscribe: () => () => undefined },
    });
    expect(session.tenantId).toBeUndefined();
    session.signedIn({ state: "authenticated", access_token: `h.${payload}.s`, expires_in: 600, session_id: "s1" });
    expect(session.tenantId).toBe("t-9");
  });
});
