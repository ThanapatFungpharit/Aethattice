import { ApiError, setLocale, type DirectoryGroup, type DirectoryUser, type LinkShare, type Page, type Problem, type Resource, type Share } from "@cs/sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import "./index";
import type { PeopleChangeDetail, PeopleSource } from "./cs-people-picker";
import type { ShareDialogSource } from "./cs-share-dialog";
import { endOfDay } from "./cs-share-dialog";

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

const ANN: DirectoryUser = { id: "u-ann", login: "ann", display_name: "Ann Lee", kind: "member" };
const BOB: DirectoryUser = { id: "u-bob", login: "bob@partner.test", display_name: null, kind: "guest" };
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
    expect(sr(el).querySelector(`#${i.getAttribute("aria-labelledby") ?? ""}`)?.textContent).toBe("Add people or groups");
    type(i, "an");
    await settle(el);
    expect(src.calls).toEqual(["u:an", "g:an"]);
    expect(i.getAttribute("aria-expanded")).toBe("true");
    const opts = [...sr(el).querySelectorAll('[role="option"]')].map((o) => o.textContent.replace(/\s+/g, " ").trim());
    expect(opts).toEqual(["Ann Lee ann Person", "bob@partner.test Guest", "Analysts Group"]);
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

  it("marks a guest among the chosen and ignores Enter without a suggestion", async () => {
    const el = await mountPicker((p) => {
      p.source = people([BOB], []);
    });
    type(input(el), "bob");
    await settle(el);
    key(input(el), "Enter");
    await settle(el);
    expect(el.selected).toEqual([{ kind: "user", id: "u-bob", label: "bob@partner.test", guest: true }]);
    key(input(el), "Enter");
    expect(el.selected).toHaveLength(1);
  });

  it("shows the users when the groups cannot be searched", async () => {
    const el = await mountPicker((p) => {
      p.source = { ...people([ANN], []), searchGroups: () => Promise.reject(apiError("permission_denied", 403)) };
    });
    type(input(el), "a");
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

const ALL = ["view", "view_shares", "share", "manage_inheritance", "own"];
const T = "2026-12-01T10:00:00Z";
const URL_ONCE = "https://cloud.example.test/s/ls1.dGVuYW50.c2VjcmV0";

const RES: Resource = {
  id: "r1",
  urn: "cs:t:drive.folder:r1",
  type: "drive.folder",
  name: "Reports",
  parent_id: "p",
  space_id: "s",
  state: "active",
  owner_id: "me",
  created_at: T,
  modified_at: T,
  version: 7,
  inherit: true,
  trashed_at: null,
  capabilities: ALL,
};

function share(over: Partial<Share> & { id: string }): Share {
  return { resource_id: "r1", role: "viewer", subject: { kind: "user", id: "u-ann" }, state: "active", shared_by: "me", message: null, expires_at: null, created_at: T, ...over };
}

function link(over: Partial<LinkShare> & { id: string }): LinkShare {
  return { resource_id: "r1", role: "viewer", audience: "tenant", has_password: false, expires_at: null, created_at: T, state: "active", ...over };
}

/** Holds the state the server would: every write raises the version of the resource. */
function fakeSource(opts: { capabilities?: string[]; resource?: Partial<Resource>; shares?: Share[]; links?: LinkShare[] } = {}) {
  let resource: Resource = { ...RES, capabilities: opts.capabilities ?? ALL, ...opts.resource };
  let shares = opts.shares ?? [
    share({ id: "s1" }),
    share({ id: "s2", subject: { kind: "group", id: "g-an" }, role: "editor" }),
    share({ id: "s3", subject: { kind: "user", id: "0190c1d2-0000-7000-8000-00001234abcd" } }),
    share({ id: "s4", subject: { kind: "user", id: "me" }, role: "owner" }),
  ];
  let links = opts.links ?? [];
  const bump = (): void => {
    resource = { ...resource, version: resource.version + 1 };
  };
  return {
    people: people(),
    getResource: vi.fn(() => Promise.resolve(resource)),
    listShares: vi.fn(() => Promise.resolve(shares)),
    createShare: vi.fn<ShareDialogSource["createShare"]>((input) => {
      shares = [...shares, share({ id: `n-${input.subject.id}`, subject: input.subject, role: input.role })];
      bump();
      return Promise.resolve();
    }),
    updateShare: vi.fn<ShareDialogSource["updateShare"]>((id, role) => {
      shares = shares.map((s) => (s.id === id ? { ...s, role } : s));
      bump();
      return Promise.resolve();
    }),
    revokeShare: vi.fn<ShareDialogSource["revokeShare"]>((id) => {
      shares = shares.filter((s) => s.id !== id);
      bump();
      return Promise.resolve();
    }),
    setInheritance: vi.fn<ShareDialogSource["setInheritance"]>((inherit) => {
      resource = { ...resource, inherit };
      bump();
      return Promise.resolve(resource);
    }),
    listLinks: vi.fn(() => Promise.resolve(links)),
    createLink: vi.fn<ShareDialogSource["createLink"]>((input) => {
      const made = link({ id: "l-new", role: input.role, audience: input.audience, has_password: input.password !== undefined });
      links = [...links, made];
      return Promise.resolve({ link_share: made, token: "ls1.dGVuYW50.c2VjcmV0", url: URL_ONCE });
    }),
    revokeLink: vi.fn<ShareDialogSource["revokeLink"]>((id) => {
      links = links.filter((l) => l.id !== id);
      return Promise.resolve();
    }),
    describe: vi.fn<ShareDialogSource["describe"]>(() =>
      Promise.resolve(new Map<string, DirectoryUser | DirectoryGroup>([["u-ann", ANN], ["u-bob", BOB], ["g-an", ANALYSTS], ["me", { id: "me", login: "me", display_name: "Kim", kind: "member" }]])),
    ),
  } satisfies ShareDialogSource;
}

async function mountDialog(source: ShareDialogSource) {
  const el = document.createElement("cs-share-dialog");
  el.resourceName = "Reports";
  el.source = source;
  document.body.appendChild(el);
  el.open = true;
  await settle(el);
  return el;
}

function choose(el: Element, ...picks: HTMLElementTagNameMap["cs-people-picker"]["selected"]): void {
  sr(el).querySelector("cs-people-picker")?.dispatchEvent(new CustomEvent<PeopleChangeDetail>("cs-people-change", { detail: { selected: picks }, bubbles: true, composed: true }));
}

function set(el: Element, selector: string, value: string, event: "input" | "change" = "change"): void {
  const field = sr(el).querySelector<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>(selector);
  if (!field) throw new Error(`no ${selector}`);
  field.value = value;
  field.dispatchEvent(new Event(event, { bubbles: true }));
}

const status = (el: Element): string | undefined => sr(el).querySelector('[role="status"]')?.textContent;
const alerts = (el: Element): string[] => [...sr(el).querySelectorAll("p.error")].map((p) => p.textContent);
const names = (el: Element): (string | undefined)[] => [...sr(el).querySelectorAll("li.share")].map((r) => r.querySelector(".who span")?.textContent.replace(/\s+/g, " ").trim());

describe("cs-share-dialog", () => {
  it("names the people with access, and whoever the directory does not list by kind and ID", async () => {
    const el = await mountDialog(fakeSource());
    expect(sr(el).querySelector("cs-dialog")?.getAttribute("heading")).toBe("Share “Reports”");
    expect(names(el)).toEqual(["Ann Lee", "Analysts Group", "Person …1234abcd", "Kim"]);
    const row = sr(el).querySelector('li[data-share="s1"]');
    expect(row?.querySelector("select")?.getAttribute("aria-label")).toBe("Role for Ann Lee");
    expect(row?.querySelector("cs-button.remove")?.getAttribute("label")).toBe("Remove access for Ann Lee");
  });

  it("is read-only without `share`, and does not ask for the links", async () => {
    const src = fakeSource({ capabilities: ["view", "view_shares"], links: [link({ id: "l1" })] });
    src.listLinks.mockRejectedValue(apiError("permission_denied", 403));
    const el = await mountDialog(src);
    expect(sr(el).querySelectorAll("li.share")).toHaveLength(4);
    expect(sr(el).querySelectorAll("select, input, textarea, cs-people-picker, .remove, .revoke-link, .create-link")).toHaveLength(0);
    // Listing links needs `share` (§8.4).
    expect(src.listLinks).not.toHaveBeenCalled();
    expect(sr(el).querySelector("#links-h")).toBeNull();
    expect(sr(el).querySelector(".inherit-state")?.getAttribute("data-inherit")).toBe("on");
  });

  it("keeps the Owner role for owners", async () => {
    const roles = (el: Element, sel: string): string[] => [...(sr(el).querySelector<HTMLSelectElement>(sel)?.options ?? [])].map((o) => o.value);
    const manager = await mountDialog(fakeSource({ capabilities: ["view", "view_shares", "share"] }));
    expect(roles(manager, ".add-role")).toEqual(["viewer", "commenter", "editor", "manager"]);
    expect(sr(manager).querySelector('li[data-share="s4"] select')).toBeNull();
    expect(sr(manager).querySelector('li[data-share="s4"] .share-role-text')?.textContent).toBe("Owner");
    const owner = await mountDialog(fakeSource());
    expect(roles(owner, ".add-role")).toContain("owner");
    expect(roles(owner, 'li[data-share="s4"] select')).toContain("owner");
  });

  it("shares with a role, a message and an end date, then reads everything again", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    choose(el, { kind: "user", id: "u-bob", label: "bob@partner.test", guest: true });
    set(el, ".add-role", "editor");
    set(el, ".add-message", "  For review ", "input");
    set(el, ".add-expiry", "2999-01-31");
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(src.createShare.mock.calls[0]?.[0]).toEqual({ subject: { kind: "user", id: "u-bob" }, role: "editor", message: "For review", expires_at: endOfDay("2999-01-31") });
    expect([src.getResource, src.listShares, src.listLinks].map((f) => f.mock.calls.length)).toEqual([2, 2, 2]);
    expect(names(el)).toContain("bob@partner.test Guest");
    expect(status(el)).toBe("Sharing updated. Added: 1.");
    expect(el.picks).toEqual([]);
  });

  it("keeps whoever could not be added, explains why, and tries again with the same key only while the outcome is open", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    const ann = { kind: "user", id: "u-ann", label: "Ann" } as const;
    const bob = { kind: "user", id: "u-bob", label: "Bob" } as const;
    src.createShare.mockResolvedValueOnce(undefined).mockRejectedValueOnce(apiError("permission_denied", 403, [{ pointer: "", code: "external_sharing_disabled" }]));
    choose(el, ann, bob);
    await settle(el);
    click(sr(el).querySelector("cs-button.add"));
    await settle(el);
    expect(el.picks).toEqual([bob]);
    expect(alerts(el)).toEqual(["Your organization does not allow sharing with guests."]);
    const timeout = apiError("timeout", 504);
    src.createShare.mockRejectedValueOnce(new ApiError({ ...timeout.problem, retryable: true }, { synthesized: true, attempts: 1 }));
    await el.add();
    await settle(el);
    await el.add();
    await settle(el);
    const keys = src.createShare.mock.calls.slice(1).map((c) => c[1]);
    expect(keys[0]).not.toBe(keys[1]);
    expect(keys[1]).toBe(keys[2]);
    expect(el.picks).toEqual([]);
  });

  it("changes a role and removes access; a refused change shows the server's role again", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    set(el, 'li[data-share="s1"] select', "editor");
    await settle(el);
    expect(src.updateShare).toHaveBeenCalledWith("s1", "editor");
    expect(status(el)).toBe("Ann Lee is now Editor.");
    src.updateShare.mockRejectedValueOnce(apiError("permission_denied", 403));
    set(el, 'li[data-share="s1"] select', "viewer");
    await settle(el);
    expect(sr(el).querySelector<HTMLSelectElement>('li[data-share="s1"] select')?.value).toBe("editor");
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("permission_denied");
    click(sr(el).querySelector('li[data-share="s1"] cs-button.remove'));
    await settle(el);
    expect(names(el)).not.toContain("Ann Lee");
    expect(status(el)).toBe("Access removed for Ann Lee.");
  });

  it("sends inheritance with the newest version, also after its own share changes", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    click(sr(el).querySelector('li[data-share="s1"] cs-button.remove'));
    await settle(el);
    sr(el).querySelector<HTMLInputElement>(".inherit-toggle")?.click();
    await settle(el);
    expect(src.setInheritance).toHaveBeenCalledWith(false, 8);
    expect(sr(el).querySelector(".inherit-off .badge")?.textContent).toBe("Inheritance off");
    expect(status(el)).toBe("Access is no longer inherited.");
  });

  it("offers a reload when the resource changed meanwhile, and keeps the box as the server has it", async () => {
    const src = fakeSource();
    src.setInheritance.mockRejectedValueOnce(apiError("precondition_failed", 412));
    const el = await mountDialog(src);
    sr(el).querySelector<HTMLInputElement>(".inherit-toggle")?.click();
    await settle(el);
    expect(sr(el).querySelector<HTMLInputElement>(".inherit-toggle")?.checked).toBe(true);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("precondition_failed");
    click(sr(el).querySelector("cs-button.reload"));
    await settle(el);
    expect(src.getResource).toHaveBeenCalledTimes(2);
    expect(sr(el).querySelector("cs-error-banner")).toBeNull();
  });

  it("has no inheritance section for a space", async () => {
    const el = await mountDialog(fakeSource({ resource: { parent_id: null, type: "core.space" } }));
    expect(sr(el).querySelector("#inherit-h")).toBeNull();
  });

  it("creates a link, shows its address once with Copy, and forgets it with the dialog", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    sr(el).querySelector<HTMLInputElement>(".audience-anyone")?.dispatchEvent(new Event("change"));
    set(el, ".link-password", "pw", "input");
    await settle(el);
    click(sr(el).querySelector("cs-button.create-link"));
    await settle(el);
    expect(src.createLink.mock.calls[0]?.[0]).toEqual({ role: "viewer", audience: "anyone", password: "pw" });
    expect(sr(el).querySelector<HTMLInputElement>(".created-url")?.value).toBe(URL_ONCE);
    expect(sr(el).querySelector<HTMLInputElement>(".link-password")?.value).toBe("");
    expect(sr(el).querySelector("li.link .meta")?.textContent).toBe("Viewer · Anyone with the link · Password protected");
    click(sr(el).querySelector("cs-button.copy-link"));
    await settle(el);
    expect(writeText).toHaveBeenCalledWith(URL_ONCE);
    expect(status(el)).toBe("Link copied.");
    el.open = false;
    await settle(el);
    el.open = true;
    await settle(el);
    expect(sr(el).querySelector(".created-url")).toBeNull();
    expect(sr(el).querySelectorAll("li.link")).toHaveLength(1);
    click(sr(el).querySelector("cs-button.revoke-link"));
    await settle(el);
    expect(sr(el).querySelectorAll("li.link")).toHaveLength(0);
    writeText.mockRestore();
  });

  it("checks the password's length and the end date before sending, and explains a link policy", async () => {
    const src = fakeSource();
    const el = await mountDialog(src);
    set(el, ".link-password", "é".repeat(513), "input");
    await el.createLink();
    await settle(el);
    expect(alerts(el)).toEqual(["The password is too long: it can have at most 1024 bytes."]);
    set(el, ".link-password", "", "input");
    set(el, ".link-expiry", "2001-01-01");
    await el.createLink();
    await settle(el);
    expect(alerts(el)).toEqual(["Choose a date in the future."]);
    expect(src.createLink).not.toHaveBeenCalled();
    set(el, ".link-expiry", "");
    src.createLink.mockRejectedValueOnce(apiError("permission_denied", 403, [{ pointer: "", code: "link_sharing_disabled" }]));
    await el.createLink();
    await settle(el);
    expect(alerts(el)[0]).toContain("does not allow links");
  });

  it("shows why it could not load, with a reload", async () => {
    const src = fakeSource();
    src.listShares.mockRejectedValueOnce(apiError("not_found", 404));
    const el = await mountDialog(src);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("not_found");
    click(sr(el).querySelector("cs-button.reload"));
    await settle(el);
    expect(sr(el).querySelectorAll("li.share")).toHaveLength(4);
  });
});
