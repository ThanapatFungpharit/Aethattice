import { describe, expect, it, vi } from "vitest";
import { AdminClient } from "./admin";
import { ApiClient } from "./client";
import { CONSISTENCY_HEADER } from "./consistency";
import { DirectoryClient, searchText } from "./directory";
import { BASE, FOLDER, FOLDER_ID, T, fakeClock, fakeFetch, json, problem, rejection, setup, type Responder } from "./m2-fakes.testutil";
import { isLinkPasswordRequired, isStepUpRequired } from "./problem";
import { RetryPolicy } from "./retry";
import { LinkSession, SharingClient, bindLinkSession, isLinkPasswordValid } from "./sharing";

const SHARE = { id: "s1", resource_id: FOLDER_ID, subject: { kind: "user", id: "u1" }, role: "viewer", shared_by: "u0", message: null, expires_at: null, created_at: T, state: "active" };
const LINK = { id: "l1", resource_id: FOLDER_ID, role: "viewer", audience: "anyone", has_password: true, expires_at: null, created_at: T, state: "active" };
const base = `/api/v2/resources/${FOLDER_ID}`;
const stepUp = () => problem("unauthenticated", 401, "step_up_required");

describe("SharingClient (contract M2 §8.4)", () => {
  it("reads the active shares from every page", async () => {
    const { opts, calls } = setup(
      () => json({ items: [SHARE, { ...SHARE, id: "s2", state: "revoked" }], next_cursor: "n" }),
      () => json({ items: [{ ...SHARE, id: "s3" }], next_cursor: null }),
    );
    expect((await new SharingClient(opts).activeShares(FOLDER_ID)).map((s) => s.id)).toEqual(["s1", "s3"]);
    expect(calls.map((c) => c.query.get("cursor"))).toEqual([null, "n"]);
  });

  it("creates, changes and revokes a share, keeping each returned context", async () => {
    const { opts, calls, store } = setup(
      () => json({ ...SHARE, consistency_token: "c1" }, 201, { [CONSISTENCY_HEADER]: "c1" }),
      () => json({ ...SHARE, role: "editor", consistency_token: "c2" }, 200, { [CONSISTENCY_HEADER]: "c2" }),
      () => json({ consistency_token: "c3" }),
    );
    const sharing = new SharingClient(opts);
    await sharing.createShare(FOLDER_ID, { subject: { kind: "user", id: "u1" }, role: "viewer", message: "Hi", expires_at: T });
    await sharing.updateShare(FOLDER_ID, "s1", "editor");
    await sharing.revokeShare(FOLDER_ID, "s1");
    expect(calls.map((c) => [c.method, c.path, c.body])).toEqual([
      ["POST", `${base}/shares`, { subject: { kind: "user", id: "u1" }, role: "viewer", message: "Hi", expires_at: T }],
      ["PATCH", `${base}/shares/s1`, { role: "editor" }],
      ["DELETE", `${base}/shares/s1`, undefined],
    ]);
    // The last answer carries its context in the body only.
    expect(store.get("t1")).toBe("c3");
  });

  it("changes inheritance by the resource's version", async () => {
    const { opts, calls } = setup(() => json({ ...FOLDER, inherit: false }));
    expect((await new SharingClient(opts).setInheritance(FOLDER_ID, false, 4)).inherit).toBe(false);
    expect([calls[0]?.method, calls[0]?.path, calls[0]?.headers.get("If-Match")]).toEqual(["PUT", `${base}/inheritance`, '"4"']);
  });

  it("creates a link whose token is only in that answer, lists the active ones and revokes one", async () => {
    const { opts, calls } = setup(
      () => json({ link_share: LINK, token: "ls1.a.b", url: "https://cloud.example.test/s/ls1.a.b" }, 201),
      () => json({ items: [LINK, { ...LINK, id: "l2", state: "expired" }] }),
      () => json({ consistency_token: "c" }),
    );
    const sharing = new SharingClient(opts);
    const made = await sharing.createLinkShare(FOLDER_ID, { role: "viewer", audience: "anyone", password: "pw" });
    expect(made.url).toBe("https://cloud.example.test/s/ls1.a.b");
    const listed = await sharing.listLinkShares(FOLDER_ID);
    expect(listed.map((l) => l.id)).toEqual(["l1"]);
    expect(JSON.stringify(listed)).not.toContain("ls1.");
    await sharing.revokeLinkShare(FOLDER_ID, "l1");
    expect(calls[2]?.path).toBe(`${base}/link-shares/l1`);
  });

  it("surfaces step-up for guests and anyone-links as StepUpRequired", async () => {
    const { opts } = setup(stepUp);
    const e = await rejection(new SharingClient(opts).createLinkShare(FOLDER_ID, { role: "viewer", audience: "anyone" }));
    expect(isStepUpRequired(e)).toBe(true);
  });

  it("measures link passwords in bytes after NFC", () => {
    expect(isLinkPasswordValid("")).toBe(false);
    expect(isLinkPasswordValid("x")).toBe(true);
    expect(isLinkPasswordValid("é".repeat(512))).toBe(true);
    expect(isLinkPasswordValid("e\u0301".repeat(512))).toBe(true);
    expect(isLinkPasswordValid("é".repeat(513))).toBe(false);
  });
});

describe("DirectoryClient (§8.5)", () => {
  const ann = { id: "u1", login: "ann", display_name: "Ann Lee", kind: "guest" };

  it("searches with q and a cursor, and cuts q to 254 bytes", async () => {
    const { opts, calls } = setup(() => json({ items: [ann], next_cursor: null }));
    const page = await new DirectoryClient(opts).listUsers({ q: " an ", cursor: "c" });
    expect(page.items).toEqual([ann]);
    expect([calls[0]?.path, calls[0]?.query.get("q"), calls[0]?.query.get("cursor")]).toEqual(["/api/v2/directory/users", "an", "c"]);
    expect(searchText("é".repeat(200))).toBe("é".repeat(127));
    expect(searchText("  ")).toBeUndefined();
  });

  it("names subjects by reading the directory until all are found", async () => {
    const { opts, calls } = setup((c) =>
      c.path.endsWith("/groups") ? json({ items: [{ id: "g1", name: "Staff" }], next_cursor: "more" }) : c.query.has("cursor") ? json({ items: [ann], next_cursor: "more" }) : json({ items: [], next_cursor: "p2" }),
    );
    const names = await new DirectoryClient(opts).describe([{ kind: "user", id: "u1" }, { kind: "group", id: "g1" }]);
    expect([...names.keys()].sort()).toEqual(["g1", "u1"]);
    expect(calls).toHaveLength(3);
  });
});

describe("AdminClient (§8.6)", () => {
  const USER = { id: "u1", login: "ann", display_name: null, kind: "member", state: "invited", email: null, email_verified: false, version: 3 };

  it("lists, creates and changes users by version", async () => {
    const { opts, calls } = setup(() => json({ items: [USER], next_cursor: null }), () => json(USER, 201), () => json({ ...USER, state: "disabled", version: 4 }));
    const admin = new AdminClient(opts);
    expect((await admin.listUsers({ q: "an", kind: "guest" })).items[0]?.version).toBe(3);
    await admin.createUser({ login: "ann", kind: "member" });
    expect((await admin.updateUser("u1", { state: "disabled" }, 3)).version).toBe(4);
    expect(calls[0]?.query.get("kind")).toBe("guest");
    expect(calls[1]?.body).toEqual({ login: "ann", kind: "member" });
    expect([calls[2]?.method, calls[2]?.headers.get("If-Match"), calls[2]?.body]).toEqual(["PATCH", '"3"', { state: "disabled" }]);
    expect(calls.map((c) => c.headers.has("Idempotency-Key"))).toEqual([false, true, true]);
  });

  it("returns setup and recovery tokens once, and needs step-up", async () => {
    const { opts } = setup(() => json({ token: "rt1.a.b", expires_at: T }, 201), () => json({ token: "rt1.c.d", available_at: T }, 201), stepUp);
    const admin = new AdminClient(opts);
    expect((await admin.createSetupLink("u1")).token).toBe("rt1.a.b");
    expect((await admin.startRecovery("u1")).available_at).toBe(T);
    expect(isStepUpRequired(await rejection(admin.createSetupLink("u1")))).toBe(true);
  });

  it("changes members and roles with the kind in the body and keeps the context of a 204", async () => {
    const { opts, calls, store } = setup(() => new Response(null, { status: 204, headers: { [CONSISTENCY_HEADER]: "c1" } }), () => json({ consistency_token: "c2" }));
    const admin = new AdminClient(opts);
    await admin.addGroupMember("g1", { kind: "group", id: "g2" });
    expect(store.get("t1")).toBe("c1");
    await admin.revokeRole("auditor", "u1");
    expect(calls.map((c) => [c.method, c.path, c.body])).toEqual([
      ["PUT", "/api/v2/admin/groups/g1/members/g2", { kind: "group" }],
      ["DELETE", "/api/v2/admin/roles/auditor/members/u1", undefined],
    ]);
    expect(store.get("t1")).toBe("c2");
  });

  it("sends only the changed policy fields, by version", async () => {
    const { opts, calls } = setup(() => json({ external_sharing: "deny", link_sharing: "allow", version: 8 }));
    await new AdminClient(opts).updatePolicy({ external_sharing: "deny" }, 7);
    expect(calls[0]?.body).toEqual({ external_sharing: "deny" });
    expect(calls[0]?.headers.get("If-Match")).toBe('"7"');
  });

  it("names users by ID, also disabled ones, and groups from the list; whoever is gone is left out", async () => {
    const { opts } = setup((c) =>
      c.path === "/api/v2/admin/groups"
        ? json({ items: [{ id: "g1", name: "Staff" }], next_cursor: null })
        : c.path.endsWith("/gone")
          ? problem("not_found", 404)
          : json({ ...USER, id: c.path.split("/").pop(), state: "disabled" }),
    );
    const subjects = [...["u1", "u2", "gone"].map((id) => ({ kind: "user" as const, id })), { kind: "group" as const, id: "g1" }];
    expect([...(await new AdminClient(opts).describe(subjects)).keys()].sort()).toEqual(["g1", "u1", "u2"]);
  });

  describe("access", () => {
    const role = (r: string, kind: string, id: string): object => ({ role: r, subject: { kind, id } });
    const access = (roles: object[], members: Record<string, object[]> = {}) => {
      const { opts } = setup((c) => (c.path === "/api/v2/admin/roles" ? json({ items: roles }) : json({ items: members[c.path.split("/")[5] ?? ""] ?? [], next_cursor: null })));
      return new AdminClient(opts).access("me");
    };

    it("is none for members and guests", async () => {
      for (const [code, status] of [["permission_denied", 403], ["not_found", 404]] as const) {
        const { opts } = setup(() => problem(code, status));
        expect(await new AdminClient(opts).access("me")).toEqual({ read: false, write: false });
      }
    });

    it("is read-only for an auditor, and writing for an administrator, also through nested groups", async () => {
      expect(await access([role("auditor", "user", "me"), role("admin", "user", "other")])).toEqual({ read: true, write: false });
      expect(await access([role("admin", "user", "me")])).toEqual({ read: true, write: true });
      const nested = { g1: [{ kind: "group", id: "g2" }, { kind: "group", id: "g1" }], g2: [{ kind: "user", id: "me" }] };
      expect(await access([role("admin", "group", "g1")], nested)).toEqual({ read: true, write: true });
      expect(await access([role("admin", "group", "g1")], { g1: [{ kind: "group", id: "g1" }] })).toEqual({ read: true, write: false });
    });
  });
});

describe("LinkSession (§5.2, §5.3)", () => {
  const jwt = (claims: object): string => `h.${btoa(JSON.stringify(claims)).replace(/=+$/, "")}.s`;
  const opened =
    (claims: object = {}, expires = "1970-01-01T00:15:00Z"): Responder =>
    () =>
      json({ resource: FOLDER, access_token: jwt(claims), expires_at: expires });

  function linkSetup(responders: Responder[], signedIn = false) {
    const { fetch, calls } = fakeFetch(...responders);
    const clock = fakeClock();
    const client = new ApiClient({ baseUrl: BASE, fetch, clock, ...(signedIn && { auth: { authorization: () => "Bearer user", refresh: () => Promise.resolve(false) } }) });
    const dpop = { proof: () => Promise.resolve("proof") };
    return { links: new LinkSession({ baseUrl: BASE, fetch, clock, retryPolicy: RetryPolicy.none(), opener: () => client, dpop }), calls, clock };
  }

  it("opens a link and uses its token only for the link's own client", async () => {
    const { links, calls } = linkSetup([opened(), () => json(FOLDER)], true);
    const access = await links.open("ls1.a.b");
    expect(access.resource.id).toBe(FOLDER_ID);
    expect(calls[0]?.body).toEqual({ token: "ls1.a.b" });
    // A `tenant` link needs the member's own token.
    expect(calls[0]?.headers.get("Authorization")).toBe("Bearer user");
    await access.resources.getResource(FOLDER_ID);
    expect(calls[1]?.headers.get("Authorization")).toBe(`Bearer ${jwt({})}`);
    expect(Object.keys(access).sort()).toEqual(["resource", "resources"]);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it("uses the DPoP scheme for a token bound to a key", async () => {
    const { links, calls } = linkSetup([opened({ cnf: { jkt: "k" } }), () => json(FOLDER)]);
    await (await links.open("ls1.a.b")).resources.getResource(FOLDER_ID);
    expect(calls[1]?.headers.get("Authorization")).toMatch(/^DPoP /);
    expect(calls[1]?.headers.get("DPoP")).toBe("proof");
  });

  it("tells a missing password from an unknown link, and never retries by itself", async () => {
    const locked = linkSetup([() => problem("unauthenticated", 401, "link_password_required")]);
    expect(isLinkPasswordRequired((await rejection(locked.links.open("t"))).problem)).toBe(true);
    const unknown = linkSetup([() => problem("not_found", 404)]);
    expect((await rejection(unknown.links.open("t", "pw"))).problem.code).toBe("not_found");
    const limited = linkSetup([() => problem("rate_limited", 429)]);
    expect((await rejection(limited.links.open("t"))).problem.code).toBe("rate_limited");
    expect([locked, unknown, limited].map((s) => s.calls.length)).toEqual([1, 1, 1]);
    expect(unknown.links.size).toBe(0);
  });

  it("opens an expired link again, but not one with a password", async () => {
    const a = linkSetup([opened({ jti: 1 }), () => problem("unauthenticated", 401), opened({ jti: 2 }, "1970-01-01T01:00:00Z"), () => json(FOLDER)]);
    const access = await a.links.open("t");
    a.clock.t = 16 * 60_000;
    await access.resources.getResource(FOLDER_ID);
    expect(a.calls[1]?.headers.has("Authorization")).toBe(false);
    expect(a.calls[3]?.headers.get("Authorization")).toBe(`Bearer ${jwt({ jti: 2 })}`);

    const b = linkSetup([opened(), () => problem("unauthenticated", 401)]);
    const locked = await b.links.open("t", "pw");
    b.clock.t = 16 * 60_000;
    await rejection(locked.resources.getResource(FOLDER_ID));
    expect(b.calls).toHaveLength(2);
  });

  it("clear() forgets the tokens and discards an opening still in flight", async () => {
    const { links, calls } = linkSetup([opened(), () => problem("unauthenticated", 401)]);
    const access = await links.open("t");
    links.clear();
    await rejection(access.resources.getResource(FOLDER_ID));
    expect(calls[1]?.headers.has("Authorization")).toBe(false);
    const late = links.open("t");
    links.clear();
    await expect(late).rejects.toThrow();
    expect(links.size).toBe(0);
  });

  it("bindLinkSession clears on sign-out and on another session, not on a first sign-in", () => {
    let emit: (s: { authenticated: boolean; sessionId: string | undefined }) => void = () => undefined;
    const clear = vi.fn();
    bindLinkSession({ clear } as unknown as LinkSession, {
      state: { authenticated: false, sessionId: undefined },
      subscribe: (l) => {
        emit = l;
        return () => undefined;
      },
    });
    emit({ authenticated: true, sessionId: "s1" });
    expect(clear).not.toHaveBeenCalled();
    emit({ authenticated: true, sessionId: "s2" });
    emit({ authenticated: false, sessionId: undefined });
    expect(clear).toHaveBeenCalledTimes(2);
  });
});
