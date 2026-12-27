import { ApiError, registerMessages, setLocale, type Page, type Problem, type Resource } from "@cs/sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import "./index";
import type { ListingActionDetail, ListingEntryDetail, ListingSelectDetail, ListingSource } from "./cs-listing";
import type { PickDetail, PickerEntry, PickerSource } from "./cs-resource-picker";
import type { TrashEntryDetail, TrashSource } from "./cs-trash-view";

async function settle(el: HTMLElement & { updateComplete: Promise<unknown> }): Promise<void> {
  for (let i = 0; i < 5; i++) {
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

function key(target: EventTarget, k: string): void {
  target.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, composed: true, cancelable: true }));
}

function apiError(code: Problem["code"], status: number, errors?: { pointer: string; code: string }[]): ApiError {
  return new ApiError({ type: "x", title: code, status, code, retryable: false, request_id: "rq", ...(errors && { errors }) }, { httpStatus: status, synthesized: false, attempts: 1 });
}

const resource = (id: string, over: Partial<Resource> = {}): Resource => ({
  id,
  urn: `cs:t:drive.folder:${id}`,
  type: "drive.folder",
  name: id,
  parent_id: "p",
  space_id: "s",
  state: "active",
  owner_id: "o",
  created_at: "2026-12-01T10:00:00Z",
  modified_at: "2026-12-02T10:00:00Z",
  version: 3,
  inherit: true,
  trashed_at: null,
  capabilities: ["view"],
  ...over,
});

const entries = (n: number, prefix = "e"): Resource[] =>
  Array.from({ length: n }, (_, i) => resource(`${prefix}${i}`, { name: `${prefix} ${i}`, type: i % 2 ? "drive.file" : "drive.folder" }));

afterEach(() => {
  document.body.innerHTML = "";
  setLocale("en");
});

async function mountListing(fetchPage: ListingSource["fetchPage"], setup?: (el: HTMLElementTagNameMap["cs-listing"]) => void) {
  const el = document.createElement("cs-listing");
  el.source = { fetchPage };
  setup?.(el);
  document.body.appendChild(el);
  await settle(el);
  return el;
}

describe("cs-listing", () => {
  it("renders an ARIA grid with headers, row indices and an unknown row count while more pages exist", async () => {
    const fetch = vi.fn((_o: string, _d: string, cursor: string | undefined): Promise<Page<Resource>> => Promise.resolve(cursor ? { items: entries(2, "b"), next_cursor: null } : { items: entries(3), next_cursor: "lc1.a.b" }));
    const el = await mountListing(fetch, (l) => {
      l.label = "Reports";
    });
    const grid = sr(el).querySelector('[role="grid"]');
    expect(grid?.getAttribute("aria-label")).toBe("Reports");
    expect(grid?.getAttribute("aria-rowcount")).toBe("-1");
    expect([...sr(el).querySelectorAll('[role="columnheader"]')].map((h) => h.textContent.trim())).toEqual(["Name", "Type", "Modified"]);
    const rows = sr(el).querySelectorAll('.body [role="row"]');
    expect(rows).toHaveLength(3);
    expect(rows[0]?.getAttribute("aria-rowindex")).toBe("2");
    expect(rows[0]?.getAttribute("tabindex")).toBe("0");
    expect(rows[1]?.getAttribute("tabindex")).toBe("-1");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("3 items loaded, more available");

    click(sr(el).querySelector("cs-button.load-more"));
    await settle(el);
    expect(fetch.mock.calls.map((c) => c.slice(0, 3))).toEqual([["name", "asc", undefined], ["name", "asc", "lc1.a.b"]]);
    expect(sr(el).querySelectorAll('.body [role="row"]')).toHaveLength(5);
    expect(sr(el).querySelector('[role="grid"]')?.getAttribute("aria-rowcount")).toBe("6");
    expect(sr(el).querySelector("cs-button.load-more")).toBeNull();
  });

  it("is virtualized: a large page renders only the rows near the viewport", async () => {
    const el = await mountListing(() => Promise.resolve({ items: entries(1000), next_cursor: null }));
    const rows = sr(el).querySelectorAll('.body [role="row"]');
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.length).toBeLessThan(40);
    expect(sr(el).querySelector<HTMLElement>(".body")?.style.height).toBe(`${1000 * 44}px`);
    // Keyboard End scrolls the last row into the window and focuses it.
    key(rows[0]!, "End");
    await settle(el);
    const last = sr(el).querySelector("#row-999");
    expect(last?.getAttribute("aria-selected")).toBe("true");
    expect(last?.getAttribute("aria-rowindex")).toBe("1001");
    expect(sr(el).querySelectorAll('.body [role="row"]').length).toBeLessThan(40);
  });

  it("sorts by name or modified in both directions through the server's order", async () => {
    const fetch = vi.fn((_o: string, _d: string) => Promise.resolve({ items: entries(2), next_cursor: null }));
    const el = await mountListing(fetch);
    const [order, direction] = sr(el).querySelectorAll("select");
    expect([...(order?.options ?? [])].map((o) => o.value)).toEqual(["name", "modified"]);
    expect([...sr(el).querySelectorAll(".toolbar label")].map((l) => l.textContent)).toEqual(["Sort by", "Direction"]);
    if (!order || !direction) throw new Error("no select");
    order.value = "modified";
    order.dispatchEvent(new Event("change"));
    await settle(el);
    direction.value = "desc";
    direction.dispatchEvent(new Event("change"));
    await settle(el);
    expect(fetch.mock.calls.map((c) => [c[0], c[1]])).toEqual([["name", "asc"], ["modified", "asc"], ["modified", "desc"]]);
  });

  it("restarts when the cursor is no longer valid and announces it", async () => {
    let n = 0;
    const el = await mountListing((_o, _d, cursor) => {
      n++;
      if (cursor) return Promise.reject(apiError("invalid_request", 400, [{ pointer: "/cursor", code: "cursor_invalid" }]));
      return Promise.resolve({ items: entries(n === 1 ? 2 : 3), next_cursor: "lc1.x.y" });
    });
    click(sr(el).querySelector("cs-button.load-more"));
    await settle(el);
    expect(sr(el).querySelectorAll('.body [role="row"]')).toHaveLength(3);
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("The list was out of date and has been reloaded.");
  });

  it("shows the empty state", async () => {
    const el = await mountListing(() => Promise.resolve({ items: [], next_cursor: null }));
    expect(sr(el).querySelector(".empty")?.textContent).toBe("This folder is empty.");
    expect(el.state).toBe("ready");
  });

  it("shows the error state with a retry", async () => {
    const fetch = vi.fn<ListingSource["fetchPage"]>().mockRejectedValueOnce(apiError("internal", 500)).mockResolvedValue({ items: entries(1), next_cursor: null });
    const el = await mountListing(fetch);
    expect(el.state).toBe("error");
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("internal");
    click(sr(el).querySelector("cs-button.retry"));
    await settle(el);
    expect(el.state).toBe("ready");
    expect(sr(el).querySelectorAll('.body [role="row"]')).toHaveLength(1);
  });

  for (const [code, status, state, title] of [
    ["permission_denied", 403, "forbidden", "You no longer have access"],
    ["resource_trashed", 409, "trashed", "This folder is in the trash"],
    ["not_found", 404, "not-found", "Folder not found"],
  ] as const) {
    it(`shows the ${state} state for ${code}`, async () => {
      const el = await mountListing(() => Promise.reject(apiError(code, status)));
      expect(el.state).toBe(state);
      const box = sr(el).querySelector(`[data-state="${state}"]`);
      expect(box?.getAttribute("role")).toBe("status");
      expect(box?.querySelector(".state-title")?.textContent).toBe(title);
    });
  }

  it("replaces the rows when a later page reports lost access (§6)", async () => {
    const el = await mountListing((_o, _d, cursor) => (cursor ? Promise.reject(apiError("permission_denied", 403)) : Promise.resolve({ items: entries(2), next_cursor: "lc1.c.d" })));
    click(sr(el).querySelector("cs-button.load-more"));
    await settle(el);
    expect(el.state).toBe("forbidden");
    expect(sr(el).querySelectorAll('[role="row"]')).toHaveLength(0);
  });

  it("supports keyboard navigation, opening and actions", async () => {
    const el = await mountListing(() => Promise.resolve({ items: entries(5), next_cursor: null }));
    const opened: Resource[] = [];
    const actions: ListingActionDetail[] = [];
    const selected: string[] = [];
    el.addEventListener("cs-open", (e) => opened.push((e as CustomEvent<ListingEntryDetail>).detail.entry));
    el.addEventListener("cs-entry-action", (e) => actions.push((e as CustomEvent<ListingActionDetail>).detail));
    el.addEventListener("cs-select", (e) => selected.push((e as CustomEvent<ListingSelectDetail>).detail.entries.map((x) => x.id).join()));
    const first = sr(el).querySelector("#row-0");
    if (!first) throw new Error("no row");
    key(first, "ArrowDown");
    await settle(el);
    key(first, "ArrowDown");
    await settle(el);
    expect(el.selected.map((e) => e.id)).toEqual(["e1"]);
    expect(sr(el).querySelector("#row-1")?.getAttribute("tabindex")).toBe("0");
    key(first, "Home");
    await settle(el);
    expect(el.selected.map((e) => e.id)).toEqual(["e0"]);
    key(first, "Enter");
    key(first, "F2");
    key(first, "Delete");
    expect(opened.map((e) => e.id)).toEqual(["e0"]);
    expect(actions.map((a) => [a.action, a.entry.id])).toEqual([["rename", "e0"], ["trash", "e0"]]);
    expect(selected).toEqual(["e0", "e1", "e0"]);
  });

  it("selects several rows with the keyboard and the pointer when `multiple`", async () => {
    const el = await mountListing(
      () => Promise.resolve({ items: entries(5), next_cursor: null }),
      (l) => {
        l.multiple = true;
      },
    );
    const ids = (): string[] => el.selected.map((e) => e.id);
    const press = async (k: string, mods: KeyboardEventInit = {}): Promise<void> => {
      sr(el).querySelector(".scroller")?.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true, cancelable: true, ...mods }));
      await settle(el);
    };
    expect(sr(el).querySelector('[role="grid"]')?.getAttribute("aria-multiselectable")).toBe("true");
    await press("Home");
    await press("ArrowDown", { shiftKey: true });
    expect(ids()).toEqual(["e0", "e1"]);
    await press("ArrowDown", { ctrlKey: true });
    await press("ArrowDown", { ctrlKey: true });
    expect(ids()).toEqual(["e0", "e1"]);
    expect(sr(el).querySelector("#row-3")?.getAttribute("tabindex")).toBe("0");
    await press(" ");
    expect(ids()).toEqual(["e0", "e1", "e3"]);
    expect([...sr(el).querySelectorAll('.body [aria-selected="true"]')]).toHaveLength(3);
    await press("a", { ctrlKey: true });
    expect(ids()).toHaveLength(5);
    sr(el).querySelector<HTMLElement>("#row-2")?.click();
    expect(ids()).toEqual(["e2"]);
    sr(el).querySelector<HTMLElement>("#row-4 .check")?.click();
    expect(ids()).toEqual(["e2", "e4"]);
    sr(el).querySelector("#row-3")?.dispatchEvent(new MouseEvent("click", { bubbles: true, shiftKey: true }));
    expect(ids()).toEqual(["e3", "e4"]);
  });

  it("re-localizes when the locale changes", async () => {
    registerMessages("th", { "listing.col_name": "ชื่อ" });
    const el = await mountListing(() => Promise.resolve({ items: entries(1), next_cursor: null }));
    setLocale("th");
    await el.updateComplete;
    expect(sr(el).querySelector('[role="columnheader"]')?.textContent.trim()).toBe("ชื่อ");
  });
});

const trashItems = (n: number): Resource[] => Array.from({ length: n }, (_, i) => resource(`t${i}`, { name: `Old ${i}`, state: "trashed", trashed_at: "2026-12-03T10:00:00Z" }));

async function mountTrash(source: Partial<TrashSource>) {
  const el = document.createElement("cs-trash-view");
  el.source = {
    fetchPage: source.fetchPage ?? (() => Promise.resolve({ items: trashItems(2), next_cursor: null })),
    restore: source.restore ?? (() => Promise.resolve({})),
  };
  document.body.appendChild(el);
  await settle(el);
  return el;
}

describe("cs-trash-view", () => {
  it("lists trashed items in a table with labelled per-row actions", async () => {
    const el = await mountTrash({});
    expect(sr(el).querySelector("caption")?.textContent).toBe("Trash");
    const rows = sr(el).querySelectorAll("tbody tr");
    expect(rows).toHaveLength(2);
    expect(rows[0]?.querySelector('th[scope="row"]')?.textContent).toBe("Old 0");
    expect([...(rows[0]?.querySelectorAll("cs-button") ?? [])].map((b) => b.getAttribute("label"))).toEqual(["Restore: Old 0", "Restore to…: Old 0"]);
  });

  it("restores an item as it was listed and announces it", async () => {
    const restore = vi.fn<TrashSource["restore"]>(() => Promise.resolve({}));
    const el = await mountTrash({ restore });
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.restore'));
    await settle(el);
    expect(restore.mock.calls[0]?.[0]).toMatchObject({ id: "t0", version: 3 });
    expect(restore.mock.calls[0]?.[1]).toBeUndefined();
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(1);
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("“Old 0” was restored.");
  });

  it("offers another folder when the original one is in the trash", async () => {
    const restore = vi.fn<TrashSource["restore"]>().mockRejectedValueOnce(apiError("resource_trashed", 409)).mockResolvedValue({});
    const el = await mountTrash({ restore });
    const seen: Resource[] = [];
    el.addEventListener("cs-restore-to", (e) => seen.push((e as CustomEvent<TrashEntryDetail>).detail.entry));
    click(sr(el).querySelector('tr[data-id="t1"] cs-button.restore'));
    await settle(el);
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(2);
    click(sr(el).querySelector("cs-button.failed-restore-to"));
    expect(seen.map((s) => s.id)).toEqual(["t1"]);
    await el.restoreTo(seen[0]!, "folder-2");
    await settle(el);
    expect(restore.mock.calls[1]?.[1]).toBe("folder-2");
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(1);
    expect(sr(el).querySelector("cs-error-banner")).toBeNull();
  });

  it("shows a stale entry as an error with a reload", async () => {
    const fetchPage = vi.fn(() => Promise.resolve({ items: trashItems(1), next_cursor: null }));
    const el = await mountTrash({ fetchPage, restore: () => Promise.reject(apiError("precondition_failed", 412)) });
    click(sr(el).querySelector("cs-button.restore"));
    await settle(el);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("precondition_failed");
    expect(sr(el).querySelector("cs-button.failed-restore-to")).toBeNull();
    click(sr(el).querySelector("cs-button.reload"));
    await settle(el);
    expect(fetchPage).toHaveBeenCalledTimes(2);
    expect(sr(el).querySelector("cs-error-banner")).toBeNull();
  });

  it("pages with load more and shows the empty state", async () => {
    const fetchPage = vi.fn((cursor: string | undefined) => Promise.resolve(cursor ? { items: [], next_cursor: null } : { items: trashItems(1), next_cursor: "lc1.t.t" }));
    const el = await mountTrash({ fetchPage });
    click(sr(el).querySelector("cs-button.load-more"));
    await settle(el);
    expect(fetchPage.mock.calls.map((c) => c[0])).toEqual([undefined, "lc1.t.t"]);
    const empty = await mountTrash({ fetchPage: () => Promise.resolve({ items: [], next_cursor: null }) });
    expect(sr(empty).querySelector(".empty")?.textContent).toBe("The trash is empty.");
  });
});

describe("cs-error-banner sub-codes", () => {
  it("explains a typed sub-code and ignores an unknown one", async () => {
    const el = document.createElement("cs-error-banner");
    el.problem = apiError("permission_denied", 403, [{ pointer: "", code: "cross_space_move_denied" }]).problem;
    document.body.appendChild(el);
    await settle(el);
    expect(sr(el).querySelector(".reason")?.textContent).toContain("does not allow items to be moved");
    el.problem = apiError("permission_denied", 403, [{ pointer: "", code: "something_new" }]).problem;
    await settle(el);
    expect(sr(el).querySelector(".reason")).toBeNull();
  });
});

const SPACES: PickerEntry[] = [
  { id: "s1", name: "Team", type: "core.space" },
  { id: "s2", name: "Mine", type: "core.space" },
];

async function mountPicker(source: Partial<PickerSource>, setup?: (el: HTMLElementTagNameMap["cs-resource-picker"]) => void) {
  const el = document.createElement("cs-resource-picker");
  el.source = {
    listSpaces: source.listSpaces ?? (() => Promise.resolve({ items: SPACES, next_cursor: null })),
    listChildren:
      source.listChildren ??
      (() =>
        Promise.resolve({
          items: [
            { id: "f1", name: "Reports", type: "drive.folder" },
            { id: "i1", name: "Notes", type: "drive.file" },
            { id: "moving", name: "Moving", type: "drive.folder" },
          ],
          next_cursor: null,
        })),
  };
  el.containerTypes = ["core.space", "drive.folder"];
  setup?.(el);
  document.body.appendChild(el);
  el.open = true;
  await settle(el);
  return el;
}

describe("cs-resource-picker", () => {
  it("starts at the spaces and opens a container with Enter", async () => {
    const listChildren = vi.fn<PickerSource["listChildren"]>(() => Promise.resolve({ items: [{ id: "f1", name: "Reports", type: "drive.folder" }], next_cursor: null }));
    const el = await mountPicker({ listChildren });
    const list = sr(el).querySelector('[role="listbox"]');
    expect(list?.getAttribute("aria-label")).toBe("Your spaces");
    expect([...sr(el).querySelectorAll('[role="option"]')].map((o) => o.querySelector("span")?.textContent)).toEqual(["Team", "Mine"]);
    if (!list) throw new Error("no list");
    key(list, "ArrowDown");
    await settle(el);
    expect(list.getAttribute("aria-activedescendant")).toBe("opt-0");
    key(list, "Enter");
    await settle(el);
    expect(listChildren.mock.calls[0]?.[0]).toBe("s1");
    expect(sr(el).querySelector('[aria-current="location"]')?.textContent).toBe("Team");
    expect(sr(el).querySelector('[role="listbox"]')?.getAttribute("aria-label")).toBe("Items in Team");
  });

  it("in container mode hides leaves and excluded entries, and chooses the current folder", async () => {
    const el = await mountPicker({}, (p) => {
      p.excludeIds = ["moving"];
    });
    const picks: PickerEntry[] = [];
    el.addEventListener("cs-pick", (e) => picks.push((e as CustomEvent<PickDetail>).detail.entry));
    // At the root, "Choose this folder" is disabled.
    expect(sr(el).querySelector("cs-button.choose")?.hasAttribute("disabled")).toBe(true);
    await el.navigate([SPACES[0]!]);
    await settle(el);
    expect([...sr(el).querySelectorAll('[role="option"]')].map((o) => o.querySelector("span")?.textContent)).toEqual(["Reports"]);
    expect(sr(el).querySelector("cs-button.choose")?.textContent).toBe("Choose this folder");
    click(sr(el).querySelector("cs-button.choose"));
    await settle(el);
    expect(picks).toEqual([SPACES[0]]);
    expect(el.open).toBe(false);
  });

  it("goes back up with the breadcrumb and Backspace", async () => {
    const el = await mountPicker({});
    await el.navigate([SPACES[0]!, { id: "f1", name: "Reports", type: "drive.folder" }]);
    await settle(el);
    const crumbs = [...sr(el).querySelectorAll("nav li")].map((li) => li.textContent.trim());
    expect(crumbs).toEqual(["Spaces", "Team", "Reports"]);
    const list = sr(el).querySelector('[role="listbox"]');
    if (!list) throw new Error("no list");
    key(list, "Backspace");
    await settle(el);
    expect(el.path.map((p) => p.id)).toEqual(["s1"]);
    click(sr(el).querySelector("button.crumb"));
    await settle(el);
    expect(el.path).toEqual([]);
  });

  it("filters by type in item mode", async () => {
    const el = await mountPicker({}, (p) => {
      p.mode = "item";
      p.types = ["drive.file"];
    });
    const picks: PickerEntry[] = [];
    el.addEventListener("cs-pick", (e) => picks.push((e as CustomEvent<PickDetail>).detail.entry));
    await el.navigate([SPACES[0]!]);
    await settle(el);
    const names = [...sr(el).querySelectorAll('[role="option"]')].map((o) => o.querySelector("span")?.textContent);
    expect(names).toEqual(["Reports", "Notes", "Moving"]);
    const list = sr(el).querySelector('[role="listbox"]');
    if (!list) throw new Error("no list");
    key(list, "ArrowDown");
    await settle(el);
    // A folder cannot be chosen in item mode.
    expect(sr(el).querySelector("cs-button.choose")?.hasAttribute("disabled")).toBe(true);
    key(list, "ArrowDown");
    await settle(el);
    key(list, "Enter");
    await settle(el);
    expect(picks.map((p) => p.id)).toEqual(["i1"]);
  });

  it("shows the API's error when a folder cannot be listed", async () => {
    const el = await mountPicker({ listChildren: () => Promise.reject(apiError("permission_denied", 403)) });
    await el.navigate([SPACES[0]!]);
    await settle(el);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("permission_denied");
  });

  it("closes on cancel without picking", async () => {
    const el = await mountPicker({});
    const picks = vi.fn();
    el.addEventListener("cs-pick", picks);
    click(sr(el).querySelector("cs-button.cancel"));
    await settle(el);
    expect(el.open).toBe(false);
    expect(picks).not.toHaveBeenCalled();
  });
});
