import { ApiError, setLocale, type DirectoryGroup, type DirectoryUser, type Link, type Page, type Problem, type Share, type ShareResult } from "@cs/sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import "./index";
import type { PeopleChangeDetail, PeopleSource } from "./cs-people-picker";
import type { ShareDialogSource } from "./cs-share-dialog";
import { endOfDayMicros, microsToDate } from "./cs-share-dialog";

async function settle(el: HTMLElement & { updateComplete: Promise<unknown> }): Promise<void> {
  for (let i = 0; i < 8; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await el.updateComplete;
  }
}

function sr(el: Element): ShadowRoot {
  if (!el.shadowRoot) throw new Error("no shadow root");
  return el.shadowRoot;
}

function click(el: Element | null | undefined): void {
  if (!el) throw new Error("nothing to click");
  const inner = el.shadowRoot?.querySelector("button") ?? el;
  (inner as HTMLElement).click();
}

function key(target: EventTarget, k: string): KeyboardEvent {
  const e = new KeyboardEvent("keydown", { key: k, bubbles: true, composed: true, cancelable: true });
  target.dispatchEvent(e);
  return e;
}

function type(input: HTMLInputElement, value: string): void {
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
}

function apiError(code: Problem["code"], status: number, errors?: { pointer: string; code: string }[]): ApiError {
  return new ApiError({ type: "x", title: code, status, code, retryable: false, request_id: "rq", ...(errors && { errors }) }, { httpStatus: status, synthesized: false, attempts: 1 });
}

const ANN: DirectoryUser = { id: "u-ann", display_name: "Ann Lee", photo: null, title: "Engineer", department: "R&D", manager_id: null };
const BOB: DirectoryUser = { id: "u-bob", display_name: null, photo: null, title: null, department: null, manager_id: null };
const ANALYSTS: DirectoryGroup = { id: "g-an", name: "Analysts" };

function people(users: DirectoryUser[] = [ANN, BOB], groups: DirectoryGroup[] = [ANALYSTS]): PeopleSource & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    searchUsers: (q) => {
      calls.push(`u:${q}`);
      return Promise.resolve({ items: users, next_cursor: null } as Page<DirectoryUser>);
    },
    searchGroups: (q) => {
      calls.push(`g:${q}`);
      return Promise.resolve({ items: groups, next_cursor: null } as Page<DirectoryGroup>);
    },
  };
}

afterEach(() => {
  document.body.innerHTML = "";
  setLocale("en");
});

async function mountPicker(setup: (el: HTMLElementTagNameMap["cs-people-picker"]) => void) {
  const el = document.createElement("cs-people-picker");
  el.debounceMs = 0;
  setup(el);
  document.body.appendChild(el);
  await settle(el);
  return el;
}

const input = (el: Element): HTMLInputElement => {
  const i = sr(el).querySelector<HTMLInputElement>("input");
  if (!i) throw new Error("no input");
  return i;
};

describe("cs-people-picker", () => {
  it("is an ARIA combobox whose listbox shows users and groups from the directory", async () => {
    const src = people();
    const el = await mountPicker((p) => {
      p.source = src;
    });
    const i = input(el);
    expect(i.getAttribute("role")).toBe("combobox");
    expect(i.getAttribute("aria-autocomplete")).toBe("list");
    expect(i.getAttribute("aria-controls")).toBe("listbox");
    expect(i.getAttribute("aria-expanded")).toBe("false");
    expect(sr(el).querySelector(`#${i.getAttribute("aria-labelledby") ?? ""}`)?.textContent).toBe("Add people, groups or email addresses");
    type(i, "an");
    await settle(el);
    expect(src.calls).toEqual(["u:an", "g:an"]);
    expect(i.getAttribute("aria-expanded")).toBe("true");
    const opts = [...sr(el).querySelectorAll('[role="option"]')].map((o) => o.textContent.replace(/\s+/g, " ").trim());
    expect(opts).toEqual(["Ann Lee Engineer, R&D Person", "Unnamed person Person", "Analysts Group"]);
    expect(i.getAttribute("aria-activedescendant")).toBe("person-0");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Suggestions: 3");
  });

  it("chooses with the arrow keys and Enter, shows a named remove button, and Backspace removes the last chip", async () => {
    const changes: PeopleChangeDetail[] = [];
    const el = await mountPicker((p) => {
      p.source = people();
      p.addEventListener("cs-people-change", (e) => changes.push((e as CustomEvent<PeopleChangeDetail>).detail));
    });
    const i = input(el);
    type(i, "an");
    await settle(el);
    key(i, "ArrowDown");
    key(i, "ArrowDown");
    await settle(el);
    expect(i.getAttribute("aria-activedescendant")).toBe("person-2");
    expect(sr(el).querySelector("#person-2")?.getAttribute("aria-selected")).toBe("true");
    key(i, "Enter");
    await settle(el);
    expect(el.selected).toEqual([{ kind: "group", id: "g-an", label: "Analysts" }]);
    expect(changes).toHaveLength(1);
    expect(i.value).toBe("");
    expect(i.getAttribute("aria-expanded")).toBe("false");
    expect(sr(el).querySelector(".chip button")?.getAttribute("aria-label")).toBe("Remove Analysts");
    // The chosen group is no longer suggested.
    type(i, "an");
    await settle(el);
    expect([...sr(el).querySelectorAll('[role="option"]')].some((o) => o.textContent.includes("Analysts"))).toBe(false);
    type(i, "");
    key(i, "Backspace");
    await settle(el);
    expect(el.selected).toEqual([]);
  });

  it("offers an email address only when email sharing is allowed", async () => {
    const off = await mountPicker((p) => {
      p.source = people([], []);
    });
    type(input(off), "ann@example.org");
    await settle(off);
    expect(sr(off).querySelectorAll('[role="option"]')).toHaveLength(0);
    expect(sr(off).querySelector('[role="status"]')?.textContent).toBe("No matches");
    key(input(off), "Enter");
    await settle(off);
    expect(off.selected).toEqual([]);

    const on = await mountPicker((p) => {
      p.source = people([], []);
      p.allowEmail = true;
    });
    type(input(on), "ann@example.org");
    await settle(on);
    expect(sr(on).querySelector('[role="option"]')?.textContent).toContain("Email address");
    key(input(on), "Enter");
    await settle(on);
    expect(on.selected).toEqual([{ kind: "email", email: "ann@example.org", label: "ann@example.org" }]);
  });

  it("says the directory is unavailable on permission_denied and still accepts an address", async () => {
    const el = await mountPicker((p) => {
      p.allowEmail = true;
      p.source = { searchUsers: () => Promise.reject(apiError("permission_denied", 403)), searchGroups: () => Promise.reject(apiError("permission_denied", 403)) };
    });
    type(input(el), "x@example.org");
    await settle(el);
    expect(sr(el).querySelector(".search-error")?.textContent).toBe("You cannot search the directory.");
    expect(sr(el).querySelectorAll('[role="option"]')).toHaveLength(1);
  });

  it("Escape closes the suggestions without closing a surrounding dialog", async () => {
    const el = await mountPicker((p) => {
      p.source = people();
    });
    const outer = vi.fn();
    document.body.addEventListener("keydown", outer);
    type(input(el), "an");
    await settle(el);
    const e = key(input(el), "Escape");
    await settle(el);
    expect(input(el).getAttribute("aria-expanded")).toBe("false");
    expect(e.defaultPrevented).toBe(true);
    expect(outer).not.toHaveBeenCalled();
    // A second Escape (list closed) is left to the dialog.
    key(input(el), "Escape");
    expect(outer).toHaveBeenCalledTimes(1);
    document.body.removeEventListener("keydown", outer);
  });
});

// ---- share dialog ----

const RID = "r1";

function share(over: Partial<Share> & { share_id: string }): Share {
  return { resource_id: RID, role: "viewer", subject: { kind: "user", id: "u-ann" }, state: "active", sharer_id: "me", message: null, expires_at_us: null, ...over };
}

function link(over: Partial<Link> & { link_share_id: string }): Link {
  return { resource_id: RID, role: "viewer", audience: "tenant", password_protected: false, expires_at_us: null, state: "active", version: 1, token: null, ...over };
}

type FakeSource = ShareDialogSource & Record<Exclude<keyof ShareDialogSource, "people">, ReturnType<typeof vi.fn>>;

function fakeSource(opts: { shares?: Share[]; inherit?: boolean; links?: Link[] } = {}): FakeSource {
  let shares = opts.shares ?? [share({ share_id: "s1" }), share({ share_id: "s2", subject: { kind: "group", id: "g-an" }, role: "editor" }), share({ share_id: "s3", subject: { kind: "user", id: "u-bob" }, state: "pending_approval" })];
  const links = opts.links ?? [];
  return {
    people: people(),
    listShares: vi.fn(() => Promise.resolve({ items: shares, inherit: opts.inherit ?? true, next_cursor: null })),
    createShare: vi.fn((input: { subject: { user?: string; group?: string; email?: string } }): Promise<ShareResult> => {
      if (input.subject.email !== undefined) {
        return Promise.resolve({ kind: "email", share: { share_id: `e-${input.subject.email}`, subject: { email: input.subject.email }, role: "viewer", state: "active", invite: "sent" } });
      }
      const s = share({ share_id: `n-${input.subject.user ?? input.subject.group ?? ""}`, subject: { kind: input.subject.user !== undefined ? "user" : "group", id: input.subject.user ?? input.subject.group ?? "" } });
      shares = [...shares, s];
      return Promise.resolve({ kind: "share", share: s });
    }),
    updateShare: vi.fn((id: string, input: { role?: Share["role"] }) => Promise.resolve(share({ share_id: id, role: input.role ?? "viewer" }))),
    revokeShare: vi.fn((id: string) => Promise.resolve(share({ share_id: id, state: "revoked" }))),
    resendInvite: vi.fn((id: string) => Promise.resolve({ share_id: id, invite: "sent" as const })),
    setInheritance: vi.fn((inherit: boolean) => Promise.resolve({ inherit })),
    listLinks: vi.fn(() => Promise.resolve(links)),
    createLink: vi.fn(() => Promise.resolve(link({ link_share_id: "l-new", token: "ls1.dGVuYW50.c2VjcmV0" }))),
    updateLink: vi.fn((id: string) => Promise.resolve(link({ link_share_id: id }))),
    revokeLink: vi.fn((id: string) => Promise.resolve(link({ link_share_id: id, state: "revoked" }))),
    describeUser: vi.fn((id: string) => (id === "u-ann" ? Promise.resolve(ANN) : Promise.reject(apiError("not_found", 404)))),
  };
}

async function mountDialog(source: ShareDialogSource, setup?: (el: HTMLElementTagNameMap["cs-share-dialog"]) => void) {
  const el = document.createElement("cs-share-dialog");
  el.resourceName = "Reports";
  el.source = source;
  el.canInherit = true;
  el.linkHref = (token) => `https://cloud.example.test/s/${token}`;
  setup?.(el);
  document.body.appendChild(el);
  el.open = true;
  await settle(el);
  return el;
}

function picker(el: Element): HTMLElementTagNameMap["cs-people-picker"] {
  const p = sr(el).querySelector("cs-people-picker");
  if (!p) throw new Error("no picker");
  return p;
}

function choose(el: Element, ...picks: HTMLElementTagNameMap["cs-people-picker"]["selected"]): void {
  picker(el).dispatchEvent(new CustomEvent<PeopleChangeDetail>("cs-people-change", { detail: { selected: picks }, bubbles: true, composed: true }));
}

const rowText = (el: Element, sel: string): string[] => [...sr(el).querySelectorAll(sel)].map((r) => r.textContent.replace(/\s+/g, " ").trim());

describe("cs-share-dialog", () => {
  it("lists the people with access by name, marks pending approvals, and shows inheritance on", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    expect(sr(el).querySelector("cs-dialog")?.getAttribute("heading")).toBe("Share “Reports”");
    const rows = [...sr(el).querySelectorAll("li.share")];
    expect(rows.map((r) => r.querySelector(".who span")?.textContent.replace(/\s+/g, " ").trim())).toEqual(["Ann Lee", "Group Group", "Person"]);
    expect(rows[2]?.getAttribute("data-state")).toBe("pending_approval");
    expect(rows[2]?.querySelector(".pending")?.textContent).toBe("Waiting for approval");
    expect(sr(el).querySelector(".pending-summary")?.textContent).toBe("Waiting for administrator approval: 1");
    expect(rows[0]?.querySelector("select")?.getAttribute("aria-label")).toBe("Role for Ann Lee");
    expect(rows[0]?.querySelector("cs-button.remove")?.getAttribute("label")).toBe("Remove access for Ann Lee");
    expect(sr(el).querySelector(".inherit-state")?.getAttribute("data-inherit")).toBe("on");
    expect(sr(el).querySelector<HTMLInputElement>(".inherit-toggle")?.checked).toBe(true);
  });

  it("shows the inheritance-break indicator even for a resource without a parent toggle", async () => {
    const el = await mountDialog(fakeSource({ inherit: false }), (d) => {
      d.canInherit = false;
    });
    expect(sr(el).querySelector(".inherit-off .badge")?.textContent).toBe("Inheritance off");
    expect(sr(el).querySelector(".inherit-toggle")).toBeNull();
  });

  it("shares with the chosen people with a role, message and expiry, then reloads the list", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    choose(el, { kind: "user", id: "u-cy", label: "Cy" });
    await settle(el);
    const role = sr(el).querySelector<HTMLSelectElement>(".add-role");
    if (!role) throw new Error("no role");
    role.value = "editor";
    role.dispatchEvent(new Event("change"));
    const msg = sr(el).querySelector<HTMLTextAreaElement>(".add-message");
    if (!msg) throw new Error("no message");
    msg.value = "  For review ";
    msg.dispatchEvent(new Event("input"));
    const expiry = sr(el).querySelector<HTMLInputElement>(".add-expiry");
    if (!expiry) throw new Error("no expiry");
    expiry.value = "2999-01-31";
    expiry.dispatchEvent(new Event("change"));
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(src.createShare).toHaveBeenCalledWith({ subject: { user: "u-cy" }, role: "editor", message: "For review", expiresAtUs: endOfDayMicros("2999-01-31") });
    expect(src.listShares).toHaveBeenCalledTimes(2);
    expect(rowText(el, "li.share")).toContain("Cy ViewerCommenterEditorManagerOwner Remove");
    expect(el.picks).toEqual([]);
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Sharing updated. Added: 1.");
  });

  it("explains role_above_own and keeps the person chosen", async () => {
    const src = fakeSource();
    src.createShare.mockRejectedValueOnce(apiError("permission_denied", 403, [{ pointer: "/role", code: "role_above_own" }]));
    const el = await mountDialog(src);
    choose(el, { kind: "user", id: "u-cy", label: "Cy" });
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(sr(el).querySelector(".add-error")?.textContent).toBe("You cannot give a role higher than your own.");
    expect(sr(el).querySelector(".add-role")?.getAttribute("aria-describedby")).toBe("add-error");
    expect(el.picks.map((p) => p.label)).toEqual(["Cy"]);
    expect(sr(el).querySelector("cs-error-banner")).toBeNull();
  });

  it("refuses an expiry in the past without sending", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    choose(el, { kind: "user", id: "u-cy", label: "Cy" });
    el.expiry = "2000-01-01";
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(sr(el).querySelector(".add-error")?.textContent).toBe("Choose a date in the future.");
    expect(src.createShare).not.toHaveBeenCalled();
  });

  it("shows only the uniform invitation status for email recipients, with Resend invitation, never a link", async () => {
    const src = fakeSource();
    src.createShare
      .mockResolvedValueOnce({ kind: "email", share: { share_id: "e1", subject: { email: "ann@example.org" }, role: "viewer", state: "active", invite: "sent" } })
      .mockResolvedValueOnce({ kind: "email", share: { share_id: "e2", subject: { email: "bo@example.org" }, role: "viewer", state: "pending_approval", invite: "pending_approval" } })
      .mockResolvedValueOnce({ kind: "email", share: { share_id: "e3", subject: { email: "cy@example.org" }, role: "viewer", state: "rejected", invite: "none" } });
    const el = await mountDialog(src, (d) => {
      d.allowEmail = true;
    });
    expect(picker(el).allowEmail).toBe(true);
    choose(
      el,
      { kind: "email", email: "ann@example.org", label: "ann@example.org" },
      { kind: "email", email: "bo@example.org", label: "bo@example.org" },
      { kind: "email", email: "cy@example.org", label: "cy@example.org" },
    );
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(rowText(el, "li.invitation")).toEqual([
      "ann@example.orgInvitation sent Resend invitation",
      "bo@example.orgWaiting for administrator approval",
      "cy@example.orgNot shared: sharing outside the organization is turned off",
    ]);
    const resend = sr(el).querySelector("li.invitation cs-button.resend");
    expect(resend?.getAttribute("label")).toBe("Resend invitation to ann@example.org");
    click(resend);
    await settle(el);
    expect(src.resendInvite).toHaveBeenCalledWith("e1");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("A new invitation was sent to ann@example.org.");
    expect(sr(el).textContent).not.toMatch(/https?:|\/s\/|ls1\./);
  });

  it("changes a role and restores the select when the server refuses", async () => {
    const src = fakeSource();
    src.updateShare.mockRejectedValueOnce(apiError("permission_denied", 403, [{ pointer: "/role", code: "role_above_own" }]));
    const el = await mountDialog(src);
    const sel = sr(el).querySelector<HTMLSelectElement>('li[data-share="s1"] select');
    if (!sel) throw new Error("no select");
    sel.value = "owner";
    sel.dispatchEvent(new Event("change"));
    await settle(el);
    expect(src.updateShare).toHaveBeenCalledWith("s1", { role: "owner" });
    expect(sr(el).querySelector(".row-error")?.textContent).toBe("You cannot give a role higher than your own.");
    expect(sr(el).querySelector<HTMLSelectElement>('li[data-share="s1"] select')?.value).toBe("viewer");
    const sel2 = sr(el).querySelector<HTMLSelectElement>('li[data-share="s1"] select');
    if (!sel2) throw new Error("no select");
    sel2.value = "commenter";
    sel2.dispatchEvent(new Event("change"));
    await settle(el);
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Ann Lee is now Commenter.");
  });

  it("removes access", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    click(sr(el).querySelector('li[data-share="s1"] cs-button.remove'));
    await settle(el);
    expect(src.revokeShare).toHaveBeenCalledWith("s1");
    expect(sr(el).querySelector('li[data-share="s1"]')).toBeNull();
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Access removed for Ann Lee.");
  });

  it("breaks inheritance and explains would_lock_out", async () => {
    const src = fakeSource();
    src.setInheritance.mockRejectedValueOnce(apiError("conflict", 409, [{ pointer: "", code: "would_lock_out" }]));
    const el = await mountDialog(src);
    const toggle = (): HTMLInputElement => {
      const tg = sr(el).querySelector<HTMLInputElement>(".inherit-toggle");
      if (!tg) throw new Error("no toggle");
      return tg;
    };
    toggle().checked = false;
    toggle().dispatchEvent(new Event("change"));
    await settle(el);
    expect(src.setInheritance).toHaveBeenCalledWith(false);
    expect(sr(el).querySelector(".inherit-error")?.textContent).toBe("You would lose your own permission to share this item. Give yourself access directly first.");
    expect(toggle().checked).toBe(true);
    toggle().checked = false;
    toggle().dispatchEvent(new Event("change"));
    await settle(el);
    expect(sr(el).querySelector(".inherit-state")?.getAttribute("data-inherit")).toBe("off");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Access is no longer inherited.");
  });

  it("creates a link and shows its address once, with Copy; reopening never shows it again", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const src = fakeSource();
    const el = await mountDialog(src);
    sr(el).querySelector<HTMLInputElement>(".audience-anyone")?.click();
    const pw = sr(el).querySelector<HTMLInputElement>(".link-password");
    if (!pw) throw new Error("no password");
    pw.value = "correct horse";
    pw.dispatchEvent(new Event("input"));
    await settle(el);
    click(sr(el).querySelector("cs-button.create-link"));
    await settle(el);
    expect(src.createLink).toHaveBeenCalledWith({ role: "viewer", audience: "anyone", password: "correct horse" });
    expect(sr(el).querySelector<HTMLInputElement>(".created-url")?.value).toBe("https://cloud.example.test/s/ls1.dGVuYW50.c2VjcmV0");
    expect(sr(el).querySelector(".created")?.textContent).toContain("shown only once");
    click(sr(el).querySelector("cs-button.copy-link"));
    await settle(el);
    expect(writeText).toHaveBeenCalledWith("https://cloud.example.test/s/ls1.dGVuYW50.c2VjcmV0");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("Link copied.");
    // The links list never carries the token.
    expect(rowText(el, "li.link").join(" ")).not.toContain("ls1.");
    el.open = false;
    await settle(el);
    el.open = true;
    await settle(el);
    expect(sr(el).querySelector(".created-url")).toBeNull();
  });

  it("refuses a short link password and explains link_sharing_disabled", async () => {
    const src = fakeSource();
    src.createLink.mockRejectedValueOnce(apiError("permission_denied", 403, [{ pointer: "", code: "link_sharing_disabled" }]));
    const el = await mountDialog(src);
    el.linkPassword = "short";
    await settle(el);
    click(sr(el).querySelector("cs-button.create-link"));
    await settle(el);
    expect(sr(el).querySelector(".link-error")?.textContent).toBe("The password must have 8 to 256 characters.");
    expect(src.createLink).not.toHaveBeenCalled();
    el.linkPassword = "";
    await settle(el);
    click(sr(el).querySelector("cs-button.create-link"));
    await settle(el);
    expect(sr(el).querySelector(".link-error")?.textContent).toBe("Your organization does not allow links with this audience.");
  });

  it("offers Create a new link after a replayed create answered without the token", async () => {
    const src = fakeSource();
    src.createLink.mockResolvedValueOnce(link({ link_share_id: "l-lost", token: null }));
    const el = await mountDialog(src);
    click(sr(el).querySelector("cs-button.create-link"));
    await settle(el);
    expect(sr(el).querySelector(".created-url")).toBeNull();
    expect(sr(el).querySelector(".withheld")?.textContent).toContain("The link address cannot be shown");
    click(sr(el).querySelector("cs-button.recreate-link"));
    await settle(el);
    expect(src.revokeLink).toHaveBeenCalledWith("l-lost");
    expect(src.createLink).toHaveBeenCalledTimes(2);
    expect(src.createLink.mock.calls[1]).toEqual(src.createLink.mock.calls[0]);
    expect(sr(el).querySelector<HTMLInputElement>(".created-url")?.value).toContain("/s/ls1.");
    expect(sr(el).querySelector('li.link[data-link="l-lost"]')).toBeNull();
  });

  it("edits a link (only changed fields; removing the password sends null) and revokes it", async () => {
    const src = fakeSource({ links: [link({ link_share_id: "l1", password_protected: true, audience: "anyone" })] });
    const el = await mountDialog(src);
    expect(rowText(el, "li.link")[0]).toContain("Viewer · Anyone with the link · Password protected");
    click(sr(el).querySelector("li.link cs-button.edit-link"));
    await settle(el);
    const action = sr(el).querySelector<HTMLSelectElement>(".edit-password-action");
    if (!action) throw new Error("no password action");
    action.value = "remove";
    action.dispatchEvent(new Event("change"));
    const role = sr(el).querySelector<HTMLSelectElement>(".edit-role");
    if (!role) throw new Error("no role");
    role.value = "editor";
    role.dispatchEvent(new Event("change"));
    await settle(el);
    click(sr(el).querySelector("cs-button.save-link"));
    await settle(el);
    expect(src.updateLink).toHaveBeenCalledWith("l1", { role: "editor", password: null });
    expect(sr(el).querySelector(".link-edit")).toBeNull();
    click(sr(el).querySelector("li.link cs-button.revoke-link"));
    await settle(el);
    expect(src.revokeLink).toHaveBeenCalledWith("l1");
    expect(sr(el).querySelector("li.link")).toBeNull();
  });

  it("shows list failures in the banner", async () => {
    const src = fakeSource();
    src.listShares.mockRejectedValueOnce(apiError("permission_denied", 403));
    const el = await mountDialog(src);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("permission_denied");
  });
});

describe("date helpers", () => {
  it("round-trips a date input value through end-of-day microseconds", () => {
    const us = endOfDayMicros("2030-05-17");
    expect(us).toBeDefined();
    expect(microsToDate(us ?? null)).toBe("2030-05-17");
    expect(endOfDayMicros("")).toBeUndefined();
    expect(microsToDate(null)).toBe("");
  });
});
