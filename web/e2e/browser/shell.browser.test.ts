// The web shell in a real Firefox against the real `cs serve --dev` (scripts/e2e.sh --browser), walked through as people
// use it: mouse and keyboard only, elements found by role and name. Real here and nowhere else in the test suites: the
// browser's cookie jar, IndexedDB, Web Locks, BroadcastChannel, the OPAQUE worker, layout, focus and hit testing.
//
// The tests tell one story in order. What the pages may log or be refused is listed at the end (EXPECTED).
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { ConsistencyStore, REFRESH_PATH, ResourcesClient, parseUrn, signIn } from "@cs/sdk";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { BrowserLike, E2E } from "../harness";
import type { Target } from "./dom";
import { Firefox, sleep, type Page, type PageProblem, type Person } from "./firefox";
import { Origin } from "./origin";

function env(name: string): string {
  const v = process.env[name];
  if (v === undefined || v.length === 0) throw new Error(`${name} is not set; run the suite through scripts/e2e.sh --browser`);
  return v;
}

const PASSWORD = "correct horse battery staple 7";
const MEMBER = "member@example.test";
const GUEST = "guest@example.test";
/** S: a revoked right is refused everywhere within this time (M2 §13). */
const REVOCATION_BOUND_MS = 2_000;
/** More than one page of a listing (100). */
const MANY = 130;

let origin: Origin;
let firefox: Firefox;
let admin: Person;
let page: Page;
let member: Page;
let visitor: Page;
/** Paths of pages the story comes back to. */
let team = "";
let docs = "";

const url = (path: string): string => `https://${E2E.domain}${path}`;

// ---- parts of the page ----

const button = (name: string, within?: Target): Target => ({ role: "button", name, exact: true, ...(within && { within }) });
const link = (name: string): Target => ({ role: "link", name, exact: true });
const heading = (name: string): Target => ({ role: "heading", name, exact: true });
const dialog = (name: string): Target => ({ role: "dialog", name });
const field = (name: string, within?: Target): Target => ({ role: "textbox", name, ...(within && { within }) });
const cell = (name: string): Target => ({ role: "gridcell", name, exact: true });
const GRID: Target = { role: "grid" };
/** Actions for the open folder, and for what is selected in it. */
const FOLDER_ACTIONS: Target = { role: "group", name: "Actions for " };
const CONTENTS: Target = { role: "group", name: "Actions for the contents", exact: true };
const SHARE = dialog("Share “");
const PEOPLE: Target = { role: "combobox", name: "Add people or groups" };

// ---- what people do again and again ----

async function setUp(p: Page, setupLink: string, login: string): Promise<void> {
  await p.goto(setupLink);
  await p.find(heading("Set up your account"));
  // The link is a secret: it is gone from the address bar and the history entry.
  expect(await p.path()).toBe("/#/register");
  await p.fill(field("Login"), login);
  await p.fill(field("New password"), PASSWORD);
  await p.fill(field("Confirm the new password"), PASSWORD);
  await p.click(button("Create account"));
  await p.find(heading("Account"), 60_000);
  await p.sees(login);
}

async function nameDialog(p: Page, title: string, name: string, submit: string): Promise<void> {
  const d = dialog(title);
  await p.fill(field("Name", d), name);
  await p.click(button(submit, d));
  await p.gone(d);
}

async function newFolder(p: Page, name: string): Promise<void> {
  await p.click(button("New folder", CONTENTS));
  await nameDialog(p, "New folder", name, "Create");
  await p.find(cell(name));
}

async function open(p: Page, folder: string): Promise<string> {
  await p.doubleClick(cell(folder));
  await p.find(heading(folder));
  await settled(p);
  return p.path();
}

/** The listing of the open folder has been loaded. */
async function settled(p: Page): Promise<void> {
  await p.until("the contents", async () => ((await p.count(GRID)) > 0 || (await p.text()).includes("This folder is empty.") ? true : undefined));
}

/** Opens the share dialog of the open folder. */
async function share(p: Page): Promise<void> {
  await p.click(button("Share", FOLDER_ACTIONS));
  await p.find({ role: "heading", name: "People with access", within: SHARE });
}

async function shareWith(p: Page, search: string, name: string, role: string): Promise<void> {
  await p.fill({ ...PEOPLE, within: SHARE }, search);
  await p.click({ role: "option", name });
  await p.choose({ role: "combobox", name: "Role", exact: true, within: SHARE }, role);
  await p.click(button("Share", SHARE));
  await p.find({ role: "combobox", name: `Role for ${name}`, within: SHARE });
}

async function closeShare(p: Page): Promise<void> {
  await p.click(button("Done", SHARE));
  await p.gone(SHARE);
  await settled(p);
}

/** Creates a link in the open share dialog and returns its address. */
async function newLink(p: Page, audience: string, password?: string): Promise<string> {
  const before = await p.count({ role: "button", name: "Delete link", within: SHARE });
  await p.click({ role: "radio", name: audience, within: SHARE });
  if (password !== undefined) await p.fill(field("Password (optional)", SHARE), password);
  await p.click(button("Create link", SHARE));
  await p.until("the new link", async () => ((await p.count({ role: "button", name: "Delete link", within: SHARE })) > before ? true : undefined));
  return (await p.find(field("Link address", SHARE))).value;
}

/** Makes the last strong authentication of everyone in this tenant old, as if the step-up window had passed. */
function ageSignIns(): void {
  if (!/^[0-9a-f-]{36}$/.test(E2E.tenant)) throw new Error("not a tenant ID");
  const sql = `UPDATE sessions SET last_strong_auth_at = now() - interval '1 day' WHERE tenant_id = '${E2E.tenant}'`;
  execFileSync("docker", ["exec", env("CS_E2E_YB_CONTAINER"), "bash", "-c", `bin/ysqlsh -h $(hostname) -U yugabyte -d ${env("CS_E2E_IDENTITY_DB")} -v ON_ERROR_STOP=1 -qtAc "${sql}"`], { stdio: ["ignore", "ignore", "pipe"] });
}

/** Creates a user on the administration page and returns their setup link. */
async function invite(login: string, name: string, kind: string): Promise<string> {
  const d = dialog("New user");
  await page.click(button("New user"));
  await page.fill(field("Login", d), login);
  await page.fill(field("Display name", d), name);
  await page.choose({ role: "combobox", name: "Kind", within: d }, kind);
  await page.click(button("Create", d));
  const u = dialog(name);
  await page.click(button("Create setup link", u));
  const address = (await page.find(field("Link address", u))).value;
  await page.click(button("Done", u));
  await page.gone(field("Link address"));
  await page.press("Escape");
  await page.gone(u);
  await page.find({ role: "rowheader", name, exact: true });
  return address;
}

beforeAll(async () => {
  const tmp = env("CS_E2E_TMP");
  mkdirSync(tmp, { recursive: true, mode: 0o700 });
  origin = await Origin.start({ domain: E2E.domain, upstream: E2E.upstream, dist: env("CS_E2E_DIST"), tmp });
  firefox = await Firefox.start({ proxyPort: origin.proxyPort, tmp, screenshots: env("CS_E2E_SCREENSHOTS") });
});

afterEach(async (ctx) => {
  if (ctx.task.result?.state !== "fail") return;
  for (const [i, p] of firefox.pages.entries()) await firefox.write(p, `failure-${i + 1}`).catch(() => undefined);
  process.stderr.write(`Problems so far:\n${firefox.problems.map((p) => `  ${show(p)}\n`).join("")}`);
});

afterAll(async () => {
  // Either may be missing when beforeAll failed.
  await (firefox as Firefox | undefined)?.stop();
  await (origin as Origin | undefined)?.stop();
});

describe("the first administrator", () => {
  it("sets a password with the setup link and is signed in", async () => {
    admin = await firefox.person("admin");
    page = await admin.tab();
    await page.goto(url("/"));
    await page.sees("The service is ready.");
    // Nobody is signed in, and a visitor's page does not ask for a session either.
    expect(origin.count(REFRESH_PATH)).toBe(0);
    await page.goto(url("/#/register"));
    await page.find(heading("Set up your account"));
    await page.shoot("01-register");
    await setUp(page, url(`/#/register/${encodeURIComponent(E2E.setupLink)}`), E2E.login);
    expect(await page.path()).toBe("/#/account");
    // The saga that makes the first user an administrator starts with the setup link.
    await page.find(link("Users and guests"), 30_000);
    await page.shoot("02-account");
  });

  it("stays signed in after a reload", async () => {
    const from = origin.requests.length;
    await page.reload();
    await page.find(heading("Account"));
    await page.sees(E2E.login);
    await page.find(link("Users and guests"));
    expect(origin.count(REFRESH_PATH, from)).toBe(1);
  });

  it("stays signed in when the page is reloaded before the refresh has been answered", async () => {
    const from = origin.requests.length;
    const held = origin.holdNext(REFRESH_PATH);
    await page.reload("none");
    // The server has rotated the cookie; this browser never hears of it.
    await held.answered;
    await page.reload("none");
    await page.until("the second refresh", () => Promise.resolve(origin.count(REFRESH_PATH, from) >= 2 ? true : undefined));
    held.release();
    await page.find(heading("Account"));
    await page.sees(E2E.login);
    // The page that goes away may still have tried again itself. Whoever tries, it is the same refresh.
    const refreshes = origin.requests.slice(from).filter((r) => r.path === REFRESH_PATH);
    expect(refreshes.map((r) => r.status)).toEqual(refreshes.map(() => 200));
    expect(new Set(refreshes.map((r) => r.key)).size).toBe(1);
  });

  it("is signed in in a second tab too, also after a token refresh in either", async () => {
    const second = await admin.tab(url("/#/security"));
    await second.find(heading("Where you're signed in"));
    // The second tab refreshed when it was loaded: the first goes on with the token it was given.
    let from = origin.requests.length;
    await page.click(link("Security"));
    await page.find(heading("Where you're signed in"));
    await page.sees("this session");
    expect(origin.count(REFRESH_PATH, from)).toBe(0);

    // Both at once: Web Locks put the refreshes in a row, so the rotated cookie is never presented twice.
    from = origin.requests.length;
    await Promise.all([page.reload(), second.reload()]);
    for (const p of [page, second]) {
      await p.find(heading("Where you're signed in"));
      await p.sees("this session");
    }
    const refreshes = origin.requests.slice(from).filter((r) => r.path === REFRESH_PATH);
    expect(refreshes.length).toBeGreaterThanOrEqual(1);
    expect(refreshes.length).toBeLessThanOrEqual(2);
    expect(refreshes.every((r) => r.status === 200)).toBe(true);
    expect(await page.evaluate("navigator.locks !== undefined && isSecureContext")).toBe(true);
    await second.close();
  });
});

describe("spaces and folders", () => {
  it("creates a space and folders, opens, renames, and goes up", async () => {
    await page.click(button("New space"));
    await nameDialog(page, "New space", "Team", "Create");
    await page.find(heading("Team"));
    team = await page.path();
    expect(parseUrn(team.slice("/r/".length))?.type).toBe("core.space");
    await page.find(link("Team"));
    for (const name of ["Docs", "Archive", "Draft"]) await newFolder(page, name);
    expect(await page.names({ role: "rowgroup" })).toHaveLength(2);

    docs = await open(page, "Docs");
    await page.sees("This folder is empty.");
    await newFolder(page, "Plans");
    await page.back();
    await page.find(heading("Team"));
    await open(page, "Docs");
    await page.click(button("Up one level"));
    await page.find(heading("Team"));

    await page.click(cell("Draft"));
    await page.click(button("Rename", CONTENTS));
    await nameDialog(page, "Rename", "Final", "Save");
    await page.find(cell("Final"));
    await page.gone(cell("Draft"));
    await page.shoot("03-space");
  });

  it("moves a folder with the picker", async () => {
    await page.click(cell("Final"));
    await page.click(button("Move", CONTENTS));
    const d = dialog("Move “Final” to…");
    await page.doubleClick({ role: "option", name: "Team", within: d });
    await page.click({ role: "option", name: "Archive", within: d });
    // The folder being moved is not offered as its own destination.
    expect((await page.names({ role: "option", within: d })).some((n) => n.startsWith("Final"))).toBe(false);
    await page.shoot("04-picker");
    await page.click(button("Choose", d));
    await page.gone(d);
    await page.gone(cell("Final"));
    await page.sees("Moved “Final” to “Archive”.");
    await open(page, "Archive");
    await page.find(cell("Final"));
  });

  it("moves to the trash and restores", async () => {
    const path = await open(page, "Final");
    await page.click(button("Up one level"));
    await page.find(heading("Archive"));
    await page.click(cell("Final"));
    await page.click(button("Move to trash", CONTENTS));
    await page.gone(cell("Final"));

    await page.goto(url(path));
    await page.find(heading("This item is in the trash"));
    await page.shoot("05-trashed");
    await page.click(link("Open the trash"));
    await page.find({ role: "rowheader", name: "Final", exact: true });
    await page.shoot("06-trash");
    await page.click(button("Restore: Final"));
    await page.gone({ role: "rowheader", name: "Final", exact: true });
    await page.sees("“Final” was restored.");
    await page.goto(url(path));
    await page.find(heading("Final"));
  });

  it("shows a listing of more than one page to its end, with few rows in the page", async () => {
    await page.click(link("Team"));
    await page.find(heading("Team"));
    await newFolder(page, "Many");
    const many = await open(page, "Many");
    const id = parseUrn(many.slice("/r/".length))?.id ?? "";
    // Clicking this often proves nothing more. The administrator's own second session does it.
    const tab = new BrowserLike().tab();
    try {
      await signIn(tab.deps, E2E.tenant, E2E.login, PASSWORD);
      const rc = new ResourcesClient({ client: tab.authed, store: new ConsistencyStore(), tenant: () => tab.session.tenantId });
      for (let i = 0; i < MANY; i++) await rc.createResource({ parent_id: id, type: "drive.folder", name: `item ${String(i).padStart(3, "0")}` });
    } finally {
      tab.dispose();
    }
    await page.reload();
    await page.find(cell("item 000"));
    expect((await page.find(GRID)).aria.rowcount).toBe("-1");
    await page.until("the last row", async () => {
      await page.wheel(GRID, 1_500);
      return page.peek(cell(`item ${MANY - 1}`));
    });
    expect((await page.find(GRID)).aria.rowcount).toBe(String(MANY + 1));
    expect(await page.count({ role: "row", within: GRID })).toBeLessThan(60);
    await page.gone(button("Load more"));
    await page.shoot("07-listing-end");
  });
});

describe("administration", () => {
  it("asks for the password again when the sign-in is too old for a change", async () => {
    await page.click(link("Users and guests"));
    await page.find(heading("Users and guests"));
    ageSignIns();
    const d = dialog("New user");
    await page.click(button("New user"));
    await page.fill(field("Login", d), "step-up@example.test");
    await page.click(button("Create", d));
    const s = dialog("Confirm it's you");
    await page.find(s);
    await page.shoot("08-step-up");
    await page.fill(field("Password", s), "not the password");
    await page.click(button("Continue", s));
    await page.find({ role: "alert", within: s }, 60_000);
    expect((await page.find(field("Password", s))).value).toBe("");
    await page.fill(field("Password", s), PASSWORD);
    await page.click(button("Continue", s));
    await page.gone(s, 60_000);
    // The change goes on by itself.
    await page.find(dialog("step-up@example.test"));
    await page.press("Escape");
    await page.gone({ role: "dialog" });
  });

  it("invites a member and a guest, who set up their accounts", async () => {
    const memberLink = await invite(MEMBER, "The member", "member");
    const guestLink = await invite(GUEST, "The guest", "guest");
    await page.shoot("09-users");
    member = await (await firefox.person("member")).tab();
    await setUp(member, memberLink, MEMBER);
    const guest = await (await firefox.person("guest")).tab();
    await setUp(guest, guestLink, GUEST);
    for (const p of [member, guest]) {
      await p.find(link("Trash"));
      expect(await p.peek(link("Users and guests"))).toBeUndefined();
    }
    // The administration is not there for others, however they get to it.
    await member.goto(url("/#/admin/users"));
    await member.find(heading("Not found"));
    await guest.close();
  });

  it("creates a group and adds the member", async () => {
    await page.click(link("Groups"));
    await page.click(button("New group"));
    await nameDialog(page, "New group", "Staff", "Create");
    await page.sees("This group has no members.");
    await page.fill(PEOPLE, "the mem");
    await page.find({ role: "option", name: "The member" });
    // The keyboard this time.
    await page.press("Enter");
    await page.click(button("Add"));
    await page.find(button("Remove The member"));
    await page.shoot("10-groups");
    await page.click(link("Administrators"));
    await page.find(heading("Auditors"));
    await page.shoot("11-roles");
    await page.click(link("Sharing policy"));
    await page.find({ role: "combobox", name: "Links" });
    await page.shoot("12-policy");
  });
});

describe("sharing", () => {
  it("shows a folder to the member while it is shared", async () => {
    await member.goto(url(docs));
    await member.find(heading("Not found"));
    await member.shoot("13-not-found");

    await page.goto(url(docs));
    await share(page);
    await shareWith(page, "the mem", "The member", "editor");
    await page.shoot("14-share-dialog");
    await closeShare(page);

    await member.reload();
    await member.find(heading("Docs"));
    await member.find(cell("Plans"));
    await newFolder(member, "From the member");
    // An editor sees who has access (`view_shares`), and changes nothing about it.
    await share(member);
    await member.sees("The member");
    expect(await member.peek(PEOPLE)).toBeUndefined();
    expect(await member.peek({ role: "combobox", within: SHARE })).toBeUndefined();
    expect(await member.peek({ role: "checkbox", within: SHARE })).toBeUndefined();
    await member.shoot("14b-share-dialog-read-only");
    await closeShare(member);
  });

  it("refuses what the member may no longer do, on the page they have open", async () => {
    await share(page);
    await page.choose({ role: "combobox", name: "Role for The member", within: SHARE }, "viewer");
    await page.sees("The member is now Viewer.");
    await closeShare(page);
    await sleep(REVOCATION_BOUND_MS);
    await member.click(button("New folder", CONTENTS));
    const d = dialog("New folder");
    await member.fill(field("Name", d), "Too late");
    await member.click(button("Create", d));
    await member.sees("You do not have permission");
    await member.shoot("15-permission-denied");
    await member.press("Escape");
    await member.gone(d);
    await member.reload();
    await member.find(cell("Plans"));
    expect(await member.peek(button("New folder", CONTENTS))).toBeUndefined();
  });

  it("shows where inheritance is broken, and it is (6.5-5)", async () => {
    await page.reload();
    const plans = await open(page, "Plans");
    await member.goto(url(plans));
    await member.find(heading("Plans"));

    await share(page);
    await page.sees("People with access to the folder that contains this item also have access to it.");
    const toggle: Target = { role: "checkbox", name: "Inherit access from the containing folder", within: SHARE };
    expect((await page.find(toggle)).checked).toBe(true);
    await page.click(toggle);
    await page.sees("Access is not inherited from the containing folder.");
    await page.sees("Access is no longer inherited.");
    expect((await page.find(toggle)).checked).toBe(false);
    await page.shoot("16-inheritance-dialog");
    await closeShare(page);
    // Not only in the dialog: the folder itself says so, also when it is opened again.
    await page.sees("Inheritance off");
    await page.reload();
    await page.sees("Access to this item is not inherited from its folder.");
    await page.shoot("17-inheritance-off");

    await member.until("the folder to be closed to the member", async () => {
      await member.reload();
      await settledOrGone(member);
      return member.peek(heading("Not found"));
    });
    await member.goto(url(docs));
    await member.find(cell("From the member"));
    expect(await member.peek(cell("Plans"))).toBeUndefined();

    // And back again.
    await share(page);
    await page.click(toggle);
    await page.sees("Access is inherited again.");
    await closeShare(page);
    await page.find(heading("Plans"));
    // The page behind the dialog follows by itself.
    await page.until("the notice to go away", async () => ((await page.text()).includes("Inheritance off") ? undefined : true));
    await member.goto(url(plans));
    await member.until("the folder to be open again", async () => {
      if ((await member.peek(heading("Plans"))) !== undefined) return true;
      await member.reload();
      await settledOrGone(member);
      return undefined;
    });
  });

  it("takes the folder away from the member when the share is removed", async () => {
    await member.goto(url(docs));
    await member.find(cell("From the member"));
    await page.goto(url(docs));
    await share(page);
    await page.click(button("Remove access for The member", SHARE));
    await page.sees("Nobody has been given access directly.");
    await sleep(REVOCATION_BOUND_MS);
    // The page the member still has open finds out with its next request.
    await member.choose({ role: "combobox", name: "Sort by" }, "modified");
    await member.sees("Folder not found");
    await member.reload();
    await member.find(heading("Not found"));
    await closeShare(page);
  });
});

/** A resource page has an answer, whichever. */
async function settledOrGone(p: Page): Promise<void> {
  await p.until("an answer", () => p.peek({ role: "heading", within: { role: "main" } }).then((h) => (h ? true : undefined)));
}

describe("links", () => {
  let open1 = "";
  let open2 = "";

  it("opens for a visitor who is not signed in", async () => {
    await share(page);
    open1 = await newLink(page, "Anyone with the link");
    expect(open1.startsWith(url("/s/"))).toBe(true);
    visitor = await (await firefox.person("visitor")).tab(open1);
    await visitor.find(heading("Docs"));
    await visitor.sees("Shared with you through a link. You can view it.");
    await visitor.find(link("Sign in"));
    await visitor.shoot("18-link");
    await open(visitor, "Plans");
    await visitor.click(button("Up one level"));
    await visitor.find(cell("Plans"));
  });

  it("asks a visitor for the password of a link, and says when it is wrong", async () => {
    open2 = await newLink(page, "Anyone with the link", "open sesame");
    await visitor.goto(open2);
    await visitor.find(heading("This link needs a password"));
    await visitor.fill(field("Link password"), "open barley");
    await visitor.click(button("Open"));
    await visitor.sees("This password is not correct.");
    await visitor.shoot("19-link-password");
    await visitor.fill(field("Link password"), "open sesame");
    await visitor.press("Enter");
    await visitor.find(heading("Docs"));
    await visitor.find(cell("Plans"));
  });

  it("opens a link for the organization in a new tab of a member, and not for a visitor", async () => {
    const inside = await newLink(page, "People in your organization");
    // A new tab, as from a message: it has to find out first that the member is signed in.
    await member.goto(inside);
    await member.find(heading("Docs"));
    await member.find(cell("Plans"));
    const stranger = await (await firefox.person("stranger")).tab(inside);
    await stranger.find(heading("This link is not available"));
    await stranger.sees("If the link was shared with people in your organization, sign in and open the link again.");
    await stranger.shoot("20-link-unavailable");
    await stranger.close();
  });

  it("opens nothing after the link was deleted", async () => {
    const remove: Target = { role: "button", name: "Delete link", within: SHARE };
    for (let left = await page.count(remove); left > 0; left--) {
      await page.click(remove);
      await page.until("the link to go", async () => ((await page.count(remove)) < left ? true : undefined));
    }
    await page.sees("No links.");
    await sleep(REVOCATION_BOUND_MS);
    // What the visitor has open ends as well.
    await visitor.doubleClick(cell("Plans"));
    await visitor.find(heading("This link is not available"));
    for (const address of [open1, open2]) {
      await visitor.goto(address);
      await visitor.find(heading("This link is not available"));
    }
    await closeShare(page);
  });
});

describe("states of a page", () => {
  it("tells something that does not exist", async () => {
    const id = parseUrn(docs.slice("/r/".length));
    const nothing = `/r/cs:${E2E.tenant}:drive.folder:${id?.id.slice(0, -12) ?? ""}0123456789ab`;
    await page.goto(url(nothing));
    await page.find(heading("Not found"));
    await page.goto(url("/some-app/page"));
    await page.find(heading("Application not found"));
  });
});

describe("keyboard", () => {
  it("opens the share dialog, keeps the focus in it, closes it with Escape and gives the focus back", async () => {
    await page.goto(url(docs));
    await settled(page);
    const opener = button("Share", FOLDER_ACTIONS);
    await page.focus(opener);
    await page.press("Enter");
    await page.find({ role: "heading", name: "People with access", within: SHARE });
    for (const key of ["Tab", "Shift+Tab"]) {
      const seen: string[] = [];
      for (let i = 0; i < 30; i++) {
        await page.press(key);
        const a = await page.active(SHARE);
        expect(a.inside, `${key} ${i + 1} led to ${a.role} “${a.name}”`).toBe(true);
        seen.push(`${a.role} ${a.name}`);
      }
      // All the way round: every control comes up again.
      expect(seen).toContain("button Done");
      expect(seen.filter((s) => s === "button Close").length).toBeGreaterThanOrEqual(2);
    }
    // Escape closes the suggestions first, then the dialog.
    await page.fill({ ...PEOPLE, within: SHARE }, "the mem");
    await page.find({ role: "option", name: "The member" });
    await page.press("Escape");
    await page.gone({ role: "option", name: "The member" });
    expect(await page.peek(SHARE)).toBeDefined();
    await page.press("Escape");
    await page.gone(SHARE);
    await settled(page);
    expect(await page.active(FOLDER_ACTIONS)).toEqual({ role: "button", name: "Share", inside: true });
  });

  it("gives the focus back to the listing's action too", async () => {
    await page.click(cell("Plans"));
    await page.focus(button("Share", CONTENTS));
    await page.press("Enter");
    await page.find({ role: "heading", name: "People with access", within: SHARE });
    await page.press("Escape");
    await page.gone(SHARE);
    await settled(page);
    // The selection may be gone, but the user must not be thrown back to the top of the page.
    await sleep(500);
    expect((await page.active()).role).not.toBe("");
  });

  it("walks the listing and opens a folder", async () => {
    await page.focus({ role: "row", name: "From the member" });
    await page.press("ArrowDown");
    await page.press("ArrowDown");
    expect((await page.active(GRID)).name).toContain("Plans");
    await page.press("Enter");
    await page.find(heading("Plans"));
  });
});

describe("narrow windows", () => {
  it("needs no sideways scrolling at 400 pixels", async () => {
    await page.resize(400, 800);
    const wide: string[] = [];
    for (const [name, path, there] of [
      ["space", team, heading("Team")],
      ["account", "/#/account", heading("Account")],
      ["users", "/#/admin/users", { role: "rowheader", name: "The member" }],
      ["trash", "/#/trash", heading("Trash")],
    ] as const) {
      await page.goto(url(path));
      await page.find(there);
      await page.shoot(`21-narrow-${name}`);
      const by = await page.overflow();
      if (by > 0) wide.push(`${name}: ${by} px`);
    }
    await page.resize(1280, 860);
    expect(wide).toEqual([]);
  });
});

describe("signing out", () => {
  it("signs out in every tab, and in again with the password", async () => {
    await page.goto(url("/#/account"));
    const second = await admin.tab(url("/#/account"));
    await second.find(button("Sign out"));
    await page.click(button("Sign out"));
    for (const p of [page, second]) await p.find(heading("Sign in"));
    await page.shoot("22-sign-in");
    await page.reload();
    await page.fill(field("Organization ID"), E2E.tenant);
    await page.fill(field("Login"), E2E.login);
    await page.fill(field("Password"), PASSWORD);
    await page.press("Enter");
    await page.find(heading("Account"), 60_000);
    // The other tab is signed in as well, without a reload.
    await second.find(link("Account"));
    await second.click(link("Team"));
    await second.find(heading("Team"));
    await second.close();
  });
});

// ---- what may go wrong ----

interface Expected {
  readonly kind: PageProblem["kind"];
  readonly page: RegExp;
  readonly text: RegExp;
  readonly why: string;
  /** It depends on timing, so a run without it is fine too. */
  readonly sometimes?: true;
}

const RESOURCE = String.raw`/api/v2/resources/[0-9a-f-]{36}`;
const status = (page: RegExp, method: string, path: string, code: number, why: string): Expected => ({
  kind: "http-status",
  page,
  text: new RegExp(`^${method} ${path}: ${code}$`),
  why,
});

const EXPECTED: readonly Expected[] = [
  { kind: "failed-request", page: /./, text: /: NS_BINDING_ABORTED$/, why: "a page that was left or reloaded before the answer", sometimes: true },
  { ...status(/^admin/, "GET", "/api/v2/admin/policy", 403, "the first user, before the server has made them an administrator"), sometimes: true },
  status(/^member/, "GET", "/api/v2/admin/policy", 403, "the shell asks whether to offer the administration pages"),
  // Not when the guest's page is closed before the answer.
  { ...status(/^guest/, "GET", "/api/v2/admin/policy", 404, "the same question of a guest, who does not learn that the tenant's resource exists"), sometimes: true },
  status(/^visitor/, "GET", RESOURCE, 404, "a folder opened through a link that was deleted meanwhile"),
  status(/^admin/, "GET", RESOURCE, 409, "opening a folder that is in the trash"),
  status(/^admin/, "GET", RESOURCE, 404, "opening a folder that does not exist"),
  status(/^admin/, "POST", "/api/v2/admin/users", 401, "an administrative change after the step-up window"),
  status(/^member/, "GET", RESOURCE, 404, "a folder that is not shared with the member, or no longer"),
  status(/^member/, "GET", `${RESOURCE}/children`, 404, "sorting a folder after the share was removed"),
  status(/^member/, "POST", "/api/v2/resources", 403, "creating a folder after the role was lowered"),
  status(/^visitor/, "POST", "/api/v2/link-shares/open", 401, "a link that needs a password, without it and with a wrong one"),
  status(/^(visitor|stranger)/, "POST", "/api/v2/link-shares/open", 404, "a deleted link, and a member's link without being signed in"),
];

const show = (p: PageProblem): string => `${p.page}: ${p.kind}: ${p.text}`;
const covers = (e: Expected, p: PageProblem): boolean => e.kind === p.kind && e.page.test(p.page) && e.text.test(p.text);

describe("the whole run", () => {
  it("had no page error, console error or refused request that is not explained above", () => {
    expect(firefox.problems.filter((p) => !EXPECTED.some((e) => covers(e, p))).map(show)).toEqual([]);
    // Every explanation is still needed.
    expect(EXPECTED.filter((e) => e.sometimes !== true && !firefox.problems.some((p) => covers(e, p))).map((e) => e.why)).toEqual([]);
    expect(origin.requests.filter((r) => r.status >= 500)).toEqual([]);
  });
});
