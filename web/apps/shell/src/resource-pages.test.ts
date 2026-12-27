import type { CsListing, CsResourcePicker } from "@cs/components";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import "./cs-shell-app";
import { routeFromHash, routeFromPath, type CsShellApp } from "./cs-shell-app";
import { LINK_JWT, LINK_PASSWORD, choose, deep, id, json, mountShell, press, problem, settle, sr, type, urnOf, words, type Res } from "./m2-backend.testutil";
import { registerShellMessages } from "./messages";

beforeAll(() => {
  registerShellMessages();
});

afterEach(() => {
  document.body.innerHTML = "";
  history.replaceState(null, "", "/");
});

const TEAM = { type: "core.space", id: id(1) };
const REPORTS = { type: "drive.folder", id: id(10) };
const NOTES = { type: "drive.file", id: id(12) };
const at = (r: { type: string; id: string }): string => `/r/${urnOf(r)}`;

const browser = (el: CsShellApp): HTMLElementTagNameMap["cs-resource-browser"] => deep(el, "cs-resource-browser");
const listing = (el: CsShellApp): CsListing => deep(el, "cs-resource-browser", "cs-listing");
const rows = (el: CsShellApp): string[] => [...sr(listing(el)).querySelectorAll('.body [role="row"]')].map((r) => (r.querySelector('[role="gridcell"]')?.lastChild?.textContent ?? "").trim());
const notice = (el: CsShellApp): string => words(sr(browser(el)).querySelector(".notice"));

async function select(el: CsShellApp, ...names: string[]): Promise<void> {
  for (const [i, name] of names.entries()) {
    const n = listing(el).items.findIndex((r) => r.name === name);
    sr(listing(el)).querySelector(`#row-${n}`)?.dispatchEvent(new MouseEvent("click", { bubbles: true, composed: true, ctrlKey: i > 0 }));
    await settle(el, 3);
  }
}

/** Chooses `path` (names from the spaces down) in the open picker. */
async function pick(picker: CsResourcePicker, ...path: { id: string; name: string; type: string }[]): Promise<void> {
  await picker.navigate(path);
  await press(deep(picker, "cs-button.choose"));
  await settle(picker);
}

describe("routes (spec §14.1 URL space)", () => {
  it("maps /r/{urn}, /s/{token}, /{app-id}/… and leaves the root to the hash", () => {
    const urn = urnOf(REPORTS);
    expect(routeFromPath("/")).toBeUndefined();
    expect(routeFromPath("/index.html")).toBeUndefined();
    expect(routeFromPath(`/r/${urn}`)).toEqual({ route: "resource", urn });
    expect(routeFromPath(`/r/${encodeURIComponent(urn)}`)).toEqual({ route: "resource", urn });
    expect(routeFromPath("/s/ls1.a.b")).toEqual({ route: "link", token: "ls1.a.b" });
    expect(routeFromPath("/com.example.notes/files/1")).toEqual({ route: "app", appId: "com.example.notes" });
    expect(routeFromHash("#/admin/groups")).toBe("admin");
    expect(routeFromHash("#/admin/other")).toBe("home");
  });

  it("answers application routes with a 404 page until M5", async () => {
    const { el } = await mountShell("/com.example.notes/x");
    expect(words(sr(deep(el, "cs-app-not-found")).querySelector("p"))).toContain("com.example.notes");
  });
});

describe("navigation rail", () => {
  it("lists the spaces with the personal one translated, and the trash; no administration without admin_read", async () => {
    const { el } = await mountShell(at(TEAM), {
      setup: (be) => {
        be.state.adminStatus = 403;
      },
    });
    const links = [...sr(deep(el, "cs-nav-rail")).querySelectorAll("a")].map((a) => [a.textContent, a.getAttribute("href"), a.getAttribute("aria-current")]);
    expect(links).toEqual([
      ["Team", at(TEAM), "page"],
      ["My space", at({ type: "core.space", id: id(2) }), null],
      ["Trash", "/#/trash", null],
    ]);
  });

  it("creates a space and opens it", async () => {
    const { el, be } = await mountShell("/");
    const rail = deep(el, "cs-nav-rail");
    await press(deep(rail, "cs-button.new-space"));
    await type(deep(rail, "cs-name-dialog", "cs-text-field"), " Projects ");
    await press(deep(rail, "cs-name-dialog", "cs-button.submit"));
    await settle(el);
    expect(be.calls("POST /api/v2/spaces")[0]?.body).toEqual({ name: "Projects" });
    expect(words(deep(el, "cs-resource-browser", "h1"))).toBe("Projects");
    expect([...sr(rail).querySelectorAll("ul.spaces a")].map((a) => a.textContent)).toContain("Projects");
  });

  it("is not shown when signed out, and workspace routes ask to sign in", async () => {
    const { el } = await mountShell(at(TEAM), { signedIn: false });
    expect(sr(el).querySelector("cs-nav-rail")).toBeNull();
    expect(sr(el).querySelector("cs-sign-in-page")).not.toBeNull();
  });

  it("navigates in the page with the History API", async () => {
    const { el } = await mountShell("/#/trash");
    await press(deep(el, "cs-nav-rail", `a[href="${at(TEAM)}"]`));
    expect(location.pathname).toBe(at(TEAM));
    expect(rows(el)).toContain("Reports");
    await press(deep(el, 'a[href="/#/account"]'));
    expect([location.pathname, location.hash]).toEqual(["/", "#/account"]);
  });
});

describe("resource browser (/r/{urn})", () => {
  it("shows a space's contents, opens a folder and goes back up", async () => {
    const { el, be } = await mountShell(at(TEAM));
    expect(rows(el)).toEqual(["Reports", "Archive", "Notes", "Doc"]);
    // Resources are named to the API by ID only.
    expect(be.calls(`GET /api/v2/resources/${TEAM.id}`).length).toBeGreaterThan(0);
    sr(listing(el)).querySelector("#row-0")?.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, composed: true }));
    await settle(el);
    expect(location.pathname).toBe(at(REPORTS));
    expect(words(deep(browser(el), "h1"))).toBe("Reports");
    await press(deep(browser(el), "cs-button.up"));
    await settle(el);
    expect(location.pathname).toBe(at(TEAM));
  });

  it("creates a folder; the next listing carries the context of that write", async () => {
    const { el, be } = await mountShell(at(TEAM));
    await press(deep(browser(el), "cs-button.new-folder"));
    const dialog = deep(browser(el), "cs-name-dialog.create-dialog");
    await press(deep(dialog, "cs-button.submit"));
    expect(words(sr(deep(dialog, "cs-text-field")).querySelector('[role="alert"], .error'))).toContain("Enter a name.");
    await type(deep(dialog, "cs-text-field"), "Plans");
    await press(deep(dialog, "cs-button.submit"));
    await settle(el);
    expect(be.calls("POST /api/v2/resources")[0]?.body).toEqual({ parent_id: TEAM.id, type: "drive.folder", name: "Plans" });
    expect(be.calls(`GET /api/v2/resources/${TEAM.id}/children`).at(-1)?.context).toBe("ctx-1");
    expect(rows(el)).toContain("Plans");
    expect(notice(el)).toBe("Created “Plans”.");
  });

  it("renames by the version the user saw and offers a reload when it is stale", async () => {
    const { el, be } = await mountShell(at(TEAM));
    await select(el, "Reports");
    await press(deep(browser(el), ".contents cs-button.rename"));
    const dialog = deep(browser(el), "cs-name-dialog.rename-dialog");
    await type(deep(dialog, "cs-text-field"), "Reports 2026");
    await press(deep(dialog, "cs-button.submit"));
    await settle(el);
    expect(be.calls(`PATCH /api/v2/resources/${REPORTS.id}`)[0]).toMatchObject({ ifMatch: '"1"', body: { name: "Reports 2026" } });
    expect(rows(el)).toContain("Reports 2026");

    be.find("Archive").version = 9;
    await select(el, "Archive");
    await press(deep(browser(el), ".contents cs-button.trash"));
    await settle(el);
    expect(deep<HTMLElementTagNameMap["cs-error-banner"]>(browser(el), "cs-error-banner").problem?.code).toBe("precondition_failed");
    await press(deep(browser(el), "cs-button.reload"));
    await settle(el);
    expect(sr(browser(el)).querySelector("cs-error-banner")).toBeNull();
    await select(el, "Archive");
    await press(deep(browser(el), ".contents cs-button.trash"));
    await settle(el);
    expect(rows(el)).not.toContain("Archive");
  });

  it("moves one item with the picker, without offering the item itself", async () => {
    const { el, be } = await mountShell(at(TEAM));
    await select(el, "Notes");
    await press(deep(browser(el), ".contents cs-button.move"));
    const picker = deep<CsResourcePicker>(browser(el), "cs-resource-picker");
    expect(picker.excludeIds).toEqual([NOTES.id]);
    await pick(picker, be.find("Team"), be.find("Reports"));
    await settle(el);
    expect(be.calls(`POST /api/v2/resources/${NOTES.id}/move`)[0]).toMatchObject({ ifMatch: '"1"', body: { parent_id: REPORTS.id } });
    expect(rows(el)).not.toContain("Notes");
    expect(notice(el)).toBe("Moved “Notes” to “Reports”.");
  });

  it("moves several items at once and explains every one that stayed", async () => {
    const { el, be } = await mountShell(at(TEAM), {
      setup: (b) => {
        b.state.refuse.set(id(11), "cross_space_move_denied");
      },
    });
    await select(el, "Archive", "Notes");
    expect(words(deep(browser(el), ".selection"))).toBe("Selected: 2");
    expect(sr(browser(el)).querySelector(".contents cs-button.rename")).toBeNull();
    await press(deep(browser(el), ".contents cs-button.move"));
    await pick(deep(browser(el), "cs-resource-picker"), be.find("Team"), be.find("Reports"));
    await settle(el);
    expect(be.calls("POST /api/v2/bulk/move")[0]?.body).toEqual({ items: [id(11), id(12)], parent_id: REPORTS.id });
    expect(words(deep(browser(el), ".bulk-summary"))).toBe("Moved 1 items to “Reports”.");
    expect([...sr(browser(el)).querySelectorAll(".failed-items li")].map(words)).toEqual(["Archive: One of the two spaces does not allow items to be moved out of it or into it."]);
    expect(rows(el)).toEqual(["Reports", "Archive", "Doc"]);
  });

  it("offers only what the capabilities allow", async () => {
    const view = (r: Res): void => {
      r.capabilities = ["view"];
    };
    const { el } = await mountShell(at(TEAM), {
      setup: (be) => {
        be.state.resources.forEach(view);
        be.find("Notes").capabilities = ["view", "edit"];
      },
    });
    const buttons = (scope: string): (string | undefined)[] => [...sr(browser(el)).querySelectorAll(`${scope} cs-button`)].map((b) => b.classList[0]);
    expect(buttons(".toolbar")).toEqual([]);
    await select(el, "Notes");
    expect(buttons(".contents")).toEqual(["rename"]);
    await select(el, "Reports");
    expect(buttons(".contents")).toEqual([]);
    expect(sr(deep(el, "cs-nav-rail")).querySelector(".admin")).not.toBeNull();
  });

  it("changes a space's move rules by the policy's version", async () => {
    const { el, be } = await mountShell(at(TEAM));
    await press(deep(browser(el), "cs-button.policy"));
    await settle(el);
    const dialog = deep(browser(el), "cs-space-policy-dialog");
    await press(deep(dialog, "input.moves-out"));
    await press(deep(dialog, "cs-button.save"));
    expect(be.calls(`PATCH /api/v2/spaces/${TEAM.id}/policy`)[0]).toMatchObject({ ifMatch: '"5"', body: { moves_in: "allow", moves_out: "deny" } });
    expect(deep<HTMLElementTagNameMap["cs-space-policy-dialog"]>(browser(el), "cs-space-policy-dialog").open).toBe(false);
  });

  it("shows a file's details, and leaves the page after moving the open item to the trash", async () => {
    const { el } = await mountShell(at(NOTES));
    expect([...sr(browser(el)).querySelectorAll("dd")].map(words)[0]).toBe("File");
    await press(deep(browser(el), "cs-button.trash"));
    await settle(el);
    expect(location.pathname).toBe(at(TEAM));
    expect(rows(el)).not.toContain("Notes");
  });

  it("tells unknown types, not found, trashed and failing resources apart", async () => {
    const { el, be } = await mountShell(at({ type: "com.example.doc", id: id(13) }));
    expect(words(deep(browser(el), "p:not(.notice)"))).toContain("No application can open this type");
    const state = async (href: string): Promise<string | null | undefined> => {
      el.go(href);
      await settle(el);
      return sr(browser(el)).querySelector("[data-state]")?.getAttribute("data-state");
    };
    expect(await state(at({ type: "drive.folder", id: id(99) }))).toBe("not-found");
    const before = be.reqs.length;
    expect(await state("/r/nonsense")).toBe("not-found");
    expect(be.reqs.slice(before).some((r) => r.call.includes("/resources/"))).toBe(false);
    // The right ID under another tenant or type names nothing.
    expect(await state(at(REPORTS).replace("aa:", "ab:"))).toBe("not-found");
    expect(await state(at({ type: "drive.file", id: REPORTS.id }))).toBe("not-found");
    be.find("Archive").trashed = true;
    expect(await state(at({ type: "drive.folder", id: id(11) }))).toBe("trashed");
    be.overrides.set(`GET /api/v2/resources/${REPORTS.id}`, () => problem("unavailable", 503));
    await state(at(REPORTS));
    be.overrides.clear();
    await press(deep(browser(el), "cs-button.retry"));
    await settle(el);
    expect(words(deep(browser(el), "h1"))).toBe("Reports");
  });

  it("keeps the keyboard in the listing when the button that was used is gone", async () => {
    const { el } = await mountShell(at(TEAM));
    await select(el, "Archive");
    const button = deep(browser(el), ".contents cs-button.trash");
    button.focus();
    await press(button);
    await settle(el);
    expect(rows(el)).toEqual(["Reports", "Notes", "Doc"]);
    expect(sr(listing(el)).activeElement?.id).toBe("row-0");
  });
});

describe("sharing in the resource browser", () => {
  it("shares the open folder with a guest after a step-up over the share dialog, then reads its new version", async () => {
    const { el, be } = await mountShell(at(REPORTS), {
      setup: (b) => {
        b.state.fresh = false;
      },
    });
    await press(deep(browser(el), "cs-button.share"));
    const dialog = deep<HTMLElementTagNameMap["cs-share-dialog"]>(browser(el), "cs-share-dialog");
    await settle(dialog);
    dialog.picks = [{ kind: "user", id: id(902), label: "Gina", guest: true }];
    const adding = dialog.add();
    await settle(el);
    const stepUp = deep<HTMLElementTagNameMap["cs-step-up-dialog"]>(el, "cs-step-up-dialog");
    expect(stepUp.open).toBe(true);
    expect(be.state.shares).toHaveLength(0);
    be.state.fresh = true;
    stepUp.dispatchEvent(new CustomEvent("cs-step-up-done"));
    await adding;
    await settle(el);
    expect(be.state.shares).toHaveLength(1);
    expect(dialog.resource?.version).toBe(2);
    dialog.open = false;
    deep(dialog, "cs-dialog").dispatchEvent(new CustomEvent("cs-close", { bubbles: true, composed: true }));
    await settle(el);
    await press(deep(browser(el), "cs-button.rename"));
    await type(deep(browser(el), "cs-name-dialog.rename-dialog", "cs-text-field"), "R");
    await press(deep(browser(el), "cs-name-dialog.rename-dialog", "cs-button.submit"));
    expect(be.calls(`PATCH /api/v2/resources/${REPORTS.id}`)[0]?.ifMatch).toBe('"2"');
  });

  it("says so when the step-up was cancelled", async () => {
    const { el } = await mountShell(at(REPORTS), {
      setup: (b) => {
        b.state.fresh = false;
      },
    });
    await press(deep(browser(el), "cs-button.share"));
    const dialog = deep<HTMLElementTagNameMap["cs-share-dialog"]>(browser(el), "cs-share-dialog");
    await settle(dialog);
    dialog.picks = [{ kind: "user", id: id(902), label: "Gina", guest: true }];
    const adding = dialog.add();
    await settle(el);
    deep(el, "cs-step-up-dialog").dispatchEvent(new CustomEvent("cs-step-up-cancel"));
    await adding;
    await settle(el);
    expect(words(deep(dialog, "p.error"))).toContain("fresh confirmation");
  });

  it("marks a folder that does not inherit", async () => {
    const { el } = await mountShell(at(REPORTS), {
      setup: (be) => {
        be.find("Reports").inherit = false;
      },
    });
    expect(words(deep(browser(el), ".inherit-off .badge"))).toBe("Inheritance off");
  });
});

describe("trash page", () => {
  it("lists what the caller trashed and restores it, in place or elsewhere", async () => {
    const { el, be } = await mountShell("/#/trash", {
      setup: (b) => {
        b.find("Notes").trashed = true;
        b.find("Archive").trashed = true;
        b.find("Archive").version = 4;
      },
    });
    const view = deep(el, "cs-trash-page", "cs-trash-view");
    expect([...sr(view).querySelectorAll("tbody th")].map(words)).toEqual(["Archive", "Notes"]);
    await press(deep(view, `tr[data-id="${id(11)}"] cs-button.restore`));
    expect(be.calls(`POST /api/v2/resources/${id(11)}/restore`)[0]).toMatchObject({ ifMatch: '"4"', body: undefined });
    await press(deep(view, "cs-button.restore-to"));
    await pick(deep(el, "cs-trash-page", "cs-resource-picker"), be.find("Team"), be.find("Reports"));
    await settle(el);
    expect(be.find("Notes")).toMatchObject({ trashed: false, parent_id: REPORTS.id });
    expect(words(deep(view, ".empty"))).toBe("The trash is empty.");
  });
});

describe("link page (/s/{token})", () => {
  const page = (el: CsShellApp): HTMLElementTagNameMap["cs-link-page"] => deep(el, "cs-link-page");
  const state = (el: CsShellApp): string | null | undefined => sr(page(el)).querySelector("[data-state]")?.getAttribute("data-state");

  it("shows the shared folder with the link's token, never the user's, and forgets it when left", async () => {
    const { el, be, links } = await mountShell("/s/ls1.open");
    expect(words(deep(page(el), "h1"))).toBe("Reports");
    expect(words(deep(page(el), ".link-scope"))).toContain("You can view it.");
    // A link for members needs the member's own token to open it.
    expect(be.calls("POST /api/v2/link-shares/open")[0]?.auth).toMatch(/^Bearer h\./);
    expect(be.calls(`GET /api/v2/resources/${REPORTS.id}/children`)[0]?.auth).toBe(`Bearer ${LINK_JWT}`);
    expect(links.size).toBe(1);
    el.go("/#/trash");
    await settle(el);
    expect(links.size).toBe(0);
  });

  it("asks for a password, says when it was wrong, and does not keep it", async () => {
    const { el, be } = await mountShell("/s/ls1.locked", { signedIn: false });
    expect(state(el)).toBe("link-password");
    const enter = async (pw: string): Promise<void> => {
      await type(deep(page(el), "cs-text-field"), pw);
      await press(deep(page(el), "cs-button.open-link"));
      await settle(el);
    };
    await enter("nope");
    expect(state(el)).toBe("link-password");
    expect(words(sr(deep(page(el), "cs-text-field")).querySelector('[role="alert"], .error'))).toContain("This password is not correct.");
    expect(page(el).password).toBe("");
    await enter(LINK_PASSWORD);
    expect(words(deep(page(el), "h1"))).toBe("Reports");
    expect(page(el).password).toBe("");
    expect(be.calls("POST /api/v2/link-shares/open").map((r) => r.auth)).toEqual([null, null, null]);
  });

  it("shows one page for every link that does not open, with a sign-in hint for visitors", async () => {
    const out = await mountShell("/s/ls1.gone", { signedIn: false });
    expect(state(out.el)).toBe("link-unavailable");
    expect(sr(page(out.el)).querySelector(".sign-in-hint")).not.toBeNull();
    document.body.innerHTML = "";
    const inside = await mountShell("/s/ls1.gone");
    expect(state(inside.el)).toBe("link-unavailable");
    expect(sr(page(inside.el)).querySelector(".sign-in-hint")).toBeNull();
  });

  it("shows rate limiting as such, with a retry", async () => {
    const { el, be } = await mountShell("/");
    be.overrides.set("POST /api/v2/link-shares/open", () => problem("rate_limited", 429));
    el.go("/s/ls1.open");
    await settle(el);
    expect(state(el)).toBe("link-error");
    be.overrides.clear();
    await press(deep(page(el), "cs-button.retry"));
    await settle(el);
    expect(words(deep(page(el), "h1"))).toBe("Reports");
  });

  it("opens the link again when its access has ended", async () => {
    const { el, be } = await mountShell("/s/ls1.locked", { signedIn: false });
    await type(deep(page(el), "cs-text-field"), LINK_PASSWORD);
    let ended = false;
    be.overrides.set(`GET /api/v2/resources/${REPORTS.id}/children`, () => (ended ? problem("unauthenticated", 401) : json({ items: [], next_cursor: null })));
    await press(deep(page(el), "cs-button.open-link"));
    await settle(el);
    ended = true;
    await choose(deep(page(el), "cs-listing", "#direction"), "desc");
    await settle(el);
    expect(state(el)).toBe("link-password");
  });
});
