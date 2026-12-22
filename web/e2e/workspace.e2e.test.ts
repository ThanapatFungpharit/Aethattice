// M2 workspace end to end: the resource, sharing, directory and admin clients of @cs/sdk, wired as the shell wires
// them, against `cs serve --dev` (scripts/e2e.sh). The tests run in order in one tenant created for this run.
import {
  AdminClient,
  ApiError,
  bindConsistencyStore,
  bindLinkSession,
  can,
  collectPages,
  ConsistencyStore,
  DirectoryClient,
  isLinkPasswordRequired,
  LinkSession,
  reauthenticate,
  register,
  ResourcesClient,
  SharingClient,
  signOut,
  type AdminUser,
  type Resource,
  type Space,
} from "@cs/sdk";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BrowserLike, E2E, type Tab } from "./harness";

const PASSWORD = "correct horse battery staple 7";
/** S: a revoked right is refused everywhere within this time (M2 §13). */
const REVOCATION_BOUND_MS = 2_000;

/** One signed-in person: what apps/shell/src/index.ts sets up for a page. */
class Person {
  readonly tab: Tab = new BrowserLike().tab();
  readonly resources: ResourcesClient;
  readonly sharing: SharingClient;
  readonly directory: DirectoryClient;
  readonly admin: AdminClient;
  readonly links: LinkSession;
  readonly login: string;

  constructor(login: string) {
    this.login = login;
    const store = new ConsistencyStore();
    const { session, authed, client, keys, browser } = this.tab;
    bindConsistencyStore(store, session);
    const api = { client: authed, store, tenant: () => session.tenantId };
    this.resources = new ResourcesClient(api);
    this.sharing = new SharingClient(api);
    this.directory = new DirectoryClient(api);
    this.admin = new AdminClient(api);
    this.links = new LinkSession({ baseUrl: browser.origin, fetch: browser.fetch, dpop: keys, opener: () => (session.state.authenticated ? authed : client) });
    bindLinkSession(this.links, session);
    people.push(this);
  }

  async join(setupLink: string): Promise<this> {
    await register(this.tab.deps, setupLink, this.login, PASSWORD);
    return this;
  }

  stepUp(): Promise<void> {
    return reauthenticate(this.tab.deps, this.tab.authed, E2E.workspace.tenant, this.login, PASSWORD);
  }

  async names(folder: string): Promise<string[]> {
    const page = await collectPages((cursor) => this.resources.listChildren(folder, { pageSize: 2, ...(cursor !== undefined && { cursor }) }), 20);
    expect(page.complete).toBe(true);
    return page.items.map((r) => r.name);
  }
}

const people: Person[] = [];
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e.problem.code;
    throw e;
  }
  return "ok";
}

/** Asks again until `probe` gives `wanted`; returns the milliseconds it took. */
async function until<T>(wanted: T, bound: number, probe: () => Promise<T>): Promise<number> {
  const start = performance.now();
  for (;;) {
    const asked = performance.now();
    const got = await probe();
    if (got === wanted) return asked - start;
    if (performance.now() - start > bound) throw new Error(`still ${String(got)} after ${bound} ms`);
    await sleep(25);
  }
}

let admin: Person;
let member: Person;
let memberUser: AdminUser;
let guest: Person;
let space: Space;
let docs: Resource;

const folder = (name: string, parent: Resource): Promise<Resource> => admin.resources.createResource({ parent_id: parent.id, type: "drive.folder", name });
const read = (who: Person, r: Resource) => (): Promise<string> => code(who.resources.getResource(r.id));

beforeAll(async () => {
  admin = await new Person(E2E.workspace.login).join(E2E.workspace.setupLink);
  // The saga that makes the first administrator starts when the setup link is used.
  await until(true, 30_000, async () => (await admin.admin.access()).write);
});

afterAll(() => {
  for (const p of people) p.tab.dispose();
});

describe("administration (M2 §8.6)", () => {
  it("invites a member and a guest, who register with their links", async () => {
    await admin.stepUp();
    const invite = async (login: string, kind: "member" | "guest"): Promise<[AdminUser, Person]> => {
      const user = await admin.admin.createUser({ login, kind, display_name: `The ${kind}` });
      const link = await admin.admin.createSetupLink(user.id);
      return [user, await new Person(login).join(link.token)];
    };
    [memberUser, member] = await invite("member@example.test", "member");
    let user: AdminUser;
    [user, guest] = await invite("guest@example.test", "guest");
    expect(user.kind).toBe("guest");
    expect((await admin.admin.getUser(memberUser.id)).state).toBe("active");
    expect(await member.admin.access()).toEqual({ read: false, write: false });
    expect(await guest.admin.access()).toEqual({ read: false, write: false });
  });

  it("finds people in the directory", async () => {
    const found = await admin.directory.listUsers({ q: "the mem" });
    expect(found.items.map((u) => u.id)).toEqual([memberUser.id]);
  });
});

describe("spaces and folders (M2 §8.3)", () => {
  it("gives members a personal space of their own", async () => {
    await until(1, 30_000, async () => (await member.resources.listSpaces()).items.filter((s) => s.kind === "personal").length);
  });

  it("creates, lists in order page by page, renames, moves, trashes and restores", async () => {
    space = await admin.resources.createSpace("Team");
    docs = await folder("Docs", space);
    for (const name of ["b", "a", "d", "c", "e"]) await folder(name, docs);
    expect(await admin.names(docs.id)).toEqual(["a", "b", "c", "d", "e"]);
    const [first] = (await admin.resources.listChildren(docs.id)).items;
    if (first === undefined) throw new Error("no children");
    const renamed = await admin.resources.rename(first.id, "z", first.version);
    expect(await admin.names(docs.id)).toEqual(["b", "c", "d", "e", "z"]);
    // The version the page still holds is stale.
    expect(await code(admin.resources.rename(first.id, "y", first.version))).toBe("precondition_failed");
    const moved = await admin.resources.move(first.id, space.id, renamed.version);
    expect(await admin.names(docs.id)).toEqual(["b", "c", "d", "e"]);
    const trashed = await admin.resources.trash(first.id, moved.version);
    expect((await admin.resources.listTrash()).items.map((r) => r.id)).toEqual([first.id]);
    const restored = await admin.resources.restore(first.id, docs.id, trashed.version);
    expect(restored.parent_id).toBe(docs.id);
    expect(await admin.names(docs.id)).toEqual(["b", "c", "d", "e", "z"]);
  });

  it("moves many at once and reports every item", async () => {
    const target = await folder("Archive", space);
    const items = (await admin.resources.listChildren(docs.id)).items.map((r) => r.id);
    // An ID in the format of the platform (UUIDv7) that names nothing.
    const missing = target.id.slice(0, -12) + globalThis.crypto.randomUUID().slice(-12);
    const started = await admin.resources.bulkMove([...items, missing], target.id);
    const outcome = await admin.resources.followBulkMove(started.operation_id, { timeoutMs: 40_000 });
    expect(outcome.map((o) => [o.resource_id, o.problem?.code])).toEqual([...items.map((id) => [id, undefined]), [missing, "not_found"]]);
    expect(await admin.names(docs.id)).toEqual([]);
    expect(await admin.names(target.id)).toHaveLength(items.length);
  });
});

describe("sharing (M2 §8.4, §13)", () => {
  it("shows a folder while it is shared, and hides it again within S", async () => {
    expect(await read(member, docs)()).toBe("not_found");
    const share = await admin.sharing.createShare(docs.id, { subject: { kind: "user", id: memberUser.id }, role: "editor", message: "for you" });
    await until("ok", 10_000, read(member, docs));
    const seen = await member.resources.getResource(docs.id);
    expect([can(seen, "edit"), can(seen, "share")]).toEqual([true, false]);
    // Shared folders do not show what lies above them.
    expect(await read(member, space)()).toBe("not_found");
    const own = await member.resources.createResource({ parent_id: docs.id, type: "drive.folder", name: "from the member" });
    expect((await admin.sharing.activeShares(docs.id)).map((s) => s.id)).toEqual([share.id]);

    await admin.sharing.updateShare(docs.id, share.id, "viewer");
    await until(false, REVOCATION_BOUND_MS, async () => can(await member.resources.getResource(docs.id), "edit"));
    expect(await code(member.resources.rename(own.id, "again", own.version))).toBe("ok");

    await admin.sharing.revokeShare(docs.id, share.id);
    await until("not_found", REVOCATION_BOUND_MS, read(member, docs));
  });

  it("follows group membership", async () => {
    const group = await admin.admin.createGroup("Staff");
    await admin.admin.addGroupMember(group.id, { kind: "user", id: memberUser.id });
    await admin.sharing.createShare(docs.id, { subject: { kind: "group", id: group.id }, role: "viewer" });
    await until("ok", 10_000, read(member, docs));
    await admin.admin.removeGroupMember(group.id, memberUser.id);
    await until("not_found", REVOCATION_BOUND_MS, read(member, docs));
  });

  it("opens links for whom they were made, until they are revoked", async () => {
    const link = await admin.sharing.createLinkShare(docs.id, { role: "viewer", audience: "tenant" });
    expect(new URL(link.url).pathname).toBe(`/s/${link.token}`);
    const opened = await member.links.open(link.token);
    expect(opened.resource.id).toBe(docs.id);
    expect((await opened.resources.listChildren(docs.id)).items).toHaveLength(1);
    // The link's rights stay with the link.
    expect(await read(member, docs)()).toBe("not_found");
    const nobody = new Person("nobody");
    expect(await code(nobody.links.open(link.token))).toBe("not_found");
    expect(await code(guest.links.open(link.token))).toBe("not_found");
    await admin.sharing.revokeLinkShare(docs.id, link.link_share.id);
    await until(false, REVOCATION_BOUND_MS, async () => (await code(opened.resources.getResource(docs.id))) === "ok");
    expect(await code(member.links.open(link.token))).toBe("not_found");
  });

  it("asks for the password of a link", async () => {
    const link = await admin.sharing.createLinkShare(docs.id, { role: "viewer", audience: "tenant", password: "open sesame" });
    const refused = await member.links.open(link.token).catch((e: unknown) => e);
    expect(refused instanceof ApiError && isLinkPasswordRequired(refused.problem)).toBe(true);
    expect((await member.links.open(link.token, "open sesame")).resource.id).toBe(docs.id);
  });
});

describe("sessions (M2 §6.6)", () => {
  it("ends a disabled member's access within S", async () => {
    const me = async (): Promise<string> => code(member.resources.listSpaces());
    expect(await me()).toBe("ok");
    await admin.stepUp();
    const user = await admin.admin.getUser(memberUser.id);
    await admin.admin.updateUser(user.id, { state: "disabled" }, user.version);
    await until(false, REVOCATION_BOUND_MS, async () => (await me()) === "ok");
  });

  it("drops contexts and link tokens at sign-out", async () => {
    await signOut(admin.tab.authed, admin.tab.session);
    expect(admin.links.size).toBe(0);
    expect(await code(admin.resources.listSpaces())).toBe("unauthenticated");
  });
});
