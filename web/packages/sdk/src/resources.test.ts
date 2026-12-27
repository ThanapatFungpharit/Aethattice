import { describe, expect, it, vi } from "vitest";
import { ApiClient } from "./client";
import { CONSISTENCY_HEADER, ConsistencyStore, bindConsistencyStore } from "./consistency";
import { RetryKey } from "./idempotency";
import { BASE, FOLDER, FOLDER_ID, SPACE_ID, TENANT_ID, fakeClock, fakeFetch, json, problem, problemBody, rejection, setup } from "./m2-fakes.testutil";
import { ApiError, synthesizeProblem } from "./problem";
import { ResourcesClient, can, parseUrn } from "./resources";
import { RetryPolicy } from "./retry";

const written = (token: string, status = 200) => () => json({ ...FOLDER, consistency_token: token }, status, { [CONSISTENCY_HEADER]: token });
const NEW = { parent_id: SPACE_ID, type: "drive.folder", name: "Reports" };

describe("consistency contexts (contract M2 §3)", () => {
  it("a read carries the context of the write before it; reads bring none back", async () => {
    const { opts, calls, store } = setup(written("c1", 201), () => json(FOLDER));
    const rc = new ResourcesClient(opts);
    await rc.createResource(NEW);
    await rc.getResource(FOLDER_ID);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual([null, "c1"]);
    expect(store.get("t1")).toBe("c1");
  });

  it("a write carries the context too, so the returned one covers the whole chain (§3.2)", async () => {
    const { opts, calls, store } = setup(written("c1"), written("c2"));
    const rc = new ResourcesClient(opts);
    await rc.trash(FOLDER_ID, 4);
    await rc.restore(FOLDER_ID, undefined, 5);
    expect(calls[1]?.headers.get(CONSISTENCY_HEADER)).toBe("c1");
    expect(store.get("t1")).toBe("c2");
  });

  it("writes started together run one after the other, also after a failure", async () => {
    const { opts, calls } = setup(written("c1"), () => problem("locked", 423), written("c3"));
    const rc = new ResourcesClient(opts);
    const all = [rc.trash("a", 1), rc.trash("b", 1), rc.trash("c", 1)];
    const results = await Promise.allSettled(all);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected", "fulfilled"]);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual([null, "c1", "c1"]);
  });

  it("forgets an expired context and sends the request once more, a write with the same key", async () => {
    const { opts, calls, store } = setup(() => problem("invalid_request", 400, "consistency_context_expired"), written("c2"));
    store.record("t1", "old");
    await new ResourcesClient(opts).trash(FOLDER_ID, 4);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual(["old", null]);
    expect(calls.map((c) => c.headers.get("Idempotency-Key"))).toEqual(["key-1", "key-1"]);
    expect(store.get("t1")).toBe("c2");
  });

  it("does not repeat other invalid requests", async () => {
    const { opts, calls, store } = setup(() => problem("invalid_request", 400, "move_cycle"));
    store.record("t1", "c");
    const e = await rejection(new ResourcesClient(opts).move("a", "b", 1));
    expect(e.problem.errors?.[0]?.code).toBe("move_cycle");
    expect(calls).toHaveLength(1);
    expect(store.get("t1")).toBe("c");
  });

  it("retries projection_behind with the same context", async () => {
    const { opts, calls, store, clock } = setup(() => problem("unavailable", 503, "projection_behind"), () => json(FOLDER));
    store.record("t1", "c");
    await new ResourcesClient(opts).getResource(FOLDER_ID);
    expect(calls.map((c) => c.headers.get(CONSISTENCY_HEADER))).toEqual(["c", "c"]);
    expect(clock.sleeps).toHaveLength(1);
  });

  it("keeps the context a failed write reports (its outcome may be unknown)", async () => {
    const { opts, store } = setup(() => problem("conflict", 409, "invalid_transition", { consistency_token: "c9" }));
    await rejection(new ResourcesClient(opts).trash(FOLDER_ID, 4));
    expect(store.get("t1")).toBe("c9");
  });

  it("a write that returns after sign-out does not bring its context back", async () => {
    const store = new ConsistencyStore();
    const { opts } = setup(() => {
      store.clear();
      return written("late")();
    });
    await new ResourcesClient({ ...opts, store }).trash(FOLDER_ID, 4);
    expect(store.get("t1")).toBeUndefined();
  });

  it("is cleared on sign-out and by another session, not by a token refresh", () => {
    const store = new ConsistencyStore();
    let emit: (s: { authenticated: boolean; sessionId: string | undefined }) => void = () => undefined;
    bindConsistencyStore(store, {
      state: { authenticated: true, sessionId: "s1" },
      subscribe: (l) => {
        emit = l;
        return () => undefined;
      },
    });
    store.record("t1", "a");
    emit({ authenticated: true, sessionId: "s1" });
    expect(store.get("t1")).toBe("a");
    emit({ authenticated: true, sessionId: "s2" });
    expect(store.get("t1")).toBeUndefined();
    store.record("t1", "b");
    emit({ authenticated: false, sessionId: undefined });
    expect(store.get("t1")).toBeUndefined();
  });
});

describe("ResourcesClient", () => {
  it("sends If-Match with the version, and the body the contract names", async () => {
    const { opts, calls } = setup(() => json(FOLDER));
    const rc = new ResourcesClient(opts);
    await rc.rename(FOLDER_ID, "New", 4);
    await rc.move(FOLDER_ID, SPACE_ID, 5);
    await rc.restore(FOLDER_ID, SPACE_ID, 6);
    await rc.restore(FOLDER_ID, undefined, 7);
    expect(calls.map((c) => [c.method, c.path, c.headers.get("If-Match"), c.body])).toEqual([
      ["PATCH", `/api/v2/resources/${FOLDER_ID}`, '"4"', { name: "New" }],
      ["POST", `/api/v2/resources/${FOLDER_ID}/move`, '"5"', { parent_id: SPACE_ID }],
      ["POST", `/api/v2/resources/${FOLDER_ID}/restore`, '"6"', { parent_id: SPACE_ID }],
      ["POST", `/api/v2/resources/${FOLDER_ID}/restore`, '"7"', undefined],
    ]);
    expect(new Set(calls.map((c) => c.headers.get("Idempotency-Key"))).size).toBe(4);
  });

  it("lists children by order, direction and cursor, and refuses page sizes outside 1..1000", async () => {
    const { opts, calls } = setup(() => json({ items: [FOLDER], next_cursor: "n" }));
    const rc = new ResourcesClient(opts);
    const page = await rc.listChildren(SPACE_ID, { order: "modified", direction: "desc", cursor: "c", pageSize: 50 });
    expect(page.next_cursor).toBe("n");
    expect(Object.fromEntries(calls[0]?.query ?? [])).toEqual({ order: "modified", direction: "desc", cursor: "c", page_size: "50" });
    expect(() => rc.listChildren(SPACE_ID, { pageSize: 1001 })).toThrow(RangeError);
  });

  it("reads and changes a space's move policy by the policy's version", async () => {
    const policy = { space_id: SPACE_ID, moves_in: "allow", moves_out: "deny", version: 2 };
    const { opts, calls } = setup(() => json(policy));
    const rc = new ResourcesClient(opts);
    expect(await rc.getSpacePolicy(SPACE_ID)).toEqual(policy);
    await rc.updateSpacePolicy(SPACE_ID, { moves_out: "allow" }, 2);
    expect(calls[1]?.headers.get("If-Match")).toBe('"2"');
    expect(calls[1]?.body).toEqual({ moves_out: "allow" });
  });

  it("checks permissions with a POST that is repeated like a read", async () => {
    const { opts, calls } = setup(
      () => problem("unavailable", 503, "projection_behind"),
      () => json({ results: [{ resource_id: FOLDER_ID, permission: "edit", allowed: false }] }),
    );
    const rc = new ResourcesClient(opts);
    expect(await rc.check([{ resource_id: FOLDER_ID, permission: "edit" }])).toEqual([{ resource_id: FOLDER_ID, permission: "edit", allowed: false }]);
    expect(calls).toHaveLength(2);
    expect(calls[0]?.headers.has("Idempotency-Key")).toBe(false);
    expect(() => rc.check([])).toThrow(RangeError);
  });

  it("parses URNs strictly and reads capabilities", () => {
    expect(parseUrn(FOLDER.urn)).toEqual({ tenant: TENANT_ID, type: "drive.folder", id: FOLDER_ID });
    for (const bad of ["", "cs:t:drive.folder:x", `${FOLDER.urn}:x`, FOLDER.urn.toUpperCase()]) expect(parseUrn(bad), bad).toBeUndefined();
    expect(can({ capabilities: ["edit"] }, "edit")).toBe(true);
    expect(can({ capabilities: ["edit"] }, "share")).toBe(false);
  });
});

describe("sagas (§8.1, §7.6)", () => {
  const OP = "0190c1d2-0000-7000-8000-0000000000c1";
  const op = (state: string, extra: object = {}) => () => json({ id: OP, type: "resources.create", state, ...extra });
  const accepted = () => json({ operation_id: OP, state: "accepted" }, 202);

  it("follows a creation answered 202 until it is completed", async () => {
    const { opts, calls, store, clock } = setup(accepted, op("accepted"), op("committed"), op("completed", { result: { ...FOLDER, consistency_token: "c1" } }));
    const r = await new ResourcesClient(opts).createResource(NEW);
    expect(r.id).toBe(FOLDER_ID);
    expect(calls.slice(1).map((c) => c.path)).toEqual(Array(3).fill(`/api/v2/operations/${OP}`));
    expect(clock.sleeps).toEqual([250, 500]);
    expect(store.get("t1")).toBe("c1");
  });

  it("rejects with the problem of a failed operation", async () => {
    const { opts } = setup(accepted, op("failed", { result: problemBody("invalid_request", 400, "depth_limit") }));
    const e = await rejection(new ResourcesClient(opts).createResource(NEW));
    expect(e.problem.code).toBe("invalid_request");
    expect(e.problem.errors?.[0]?.code).toBe("depth_limit");
  });

  it("reports a creation that stays open as timeout", async () => {
    const { opts } = setup(accepted, op("accepted"));
    expect((await rejection(new ResourcesClient(opts).createSpace("Team"))).problem.code).toBe("timeout");
  });

  it("reports a bulk move's progress and every item's outcome", async () => {
    const { opts, calls } = setup(
      accepted,
      op("committed", { progress: { done: 1, total: 2 } }),
      op("completed", { progress: { done: 2, total: 2 }, result: { items: [{ resource_id: "a", problem: null }, { resource_id: "b", problem: problemBody("permission_denied", 403, "cross_space_move_denied") }] } }),
    );
    const rc = new ResourcesClient(opts);
    const progress: number[] = [];
    const { operation_id } = await rc.bulkMove(["a", "b"], SPACE_ID);
    const items = await rc.followBulkMove(operation_id, { onProgress: (p) => progress.push(p.done) });
    expect(calls[0]?.body).toEqual({ items: ["a", "b"], parent_id: SPACE_ID });
    expect(progress).toEqual([1, 2]);
    expect(items.map((i) => i.problem?.errors?.[0]?.code ?? null)).toEqual([null, "cross_space_move_denied"]);
    expect(() => rc.bulkMove([], SPACE_ID)).toThrow(RangeError);
  });
});

describe("RetryKey", () => {
  const failed = (code: "timeout" | "internal"): ApiError => new ApiError(synthesizeProblem(code), { synthesized: true, attempts: 1 });
  it("keeps the key while the outcome is open and the input the same", () => {
    const k = new RetryKey();
    const first = k.for({ name: "a" });
    k.settle(failed("timeout"));
    expect(k.for({ name: "a" })).toBe(first);
    expect(k.for({ name: "b" })).not.toBe(first);
    const again = k.for({ name: "b" });
    k.settle(new ApiError({ ...synthesizeProblem("internal"), code: "conflict", status: 409, retryable: false }, { synthesized: false, attempts: 1 }));
    expect(k.for({ name: "b" })).not.toBe(again);
  });
});

describe("ApiClient and link passwords", () => {
  it("does not refresh the session or ask again for link_password_required", async () => {
    const { fetch, calls } = fakeFetch(() => problem("unauthenticated", 401, "link_password_required"));
    const refresh = vi.fn(() => Promise.resolve(true));
    const client = new ApiClient({ baseUrl: BASE, fetch, clock: fakeClock(), retryPolicy: new RetryPolicy(), auth: { refresh } });
    await rejection(client.post("/api/v2/link-shares/open", { body: { token: "x" } }));
    expect(refresh).not.toHaveBeenCalled();
    expect(calls).toHaveLength(1);
  });
});
