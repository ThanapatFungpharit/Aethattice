import { ApiError, registerMessages, setLocale, type ChildEntry, type ListingOrder, type Page, type Problem, type TrashEntry } from "@cs/sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import "./index";
import type { ListingActionDetail, ListingEntryDetail, ListingSource } from "./cs-listing";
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

const entries = (n: number, prefix = "e"): ChildEntry[] =>
  Array.from({ length: n }, (_, i) => ({ id: `${prefix}${i}`, name: `${prefix} ${i}`, type: i % 2 ? "devfixture.item" : "devfixture.folder", modified_at_us: 1_700_000_000_000_000 }));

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
    const fetch = vi.fn((_o: ListingOrder, cursor: string | undefined): Promise<Page<ChildEntry>> => Promise.resolve(cursor ? { items: entries(2, "b"), next_cursor: null } : { items: entries(3), next_cursor: "lc1.a.b" }));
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
    expect(fetch.mock.calls.map((c) => [c[0], c[1]])).toEqual([["name", undefined], ["name", "lc1.a.b"]]);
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

  it("sorts by name, modified and type through the server order", async () => {
    const fetch = vi.fn((_o: ListingOrder) => Promise.resolve({ items: entries(2), next_cursor: null }));
    const el = await mountListing(fetch);
    const select = sr(el).querySelector("select");
    expect([...(select?.options ?? [])].map((o) => o.value)).toEqual(["name", "modified", "type"]);
    expect(sr(el).querySelector('label[for="sort"]')?.textContent).toBe("Sort by");
    if (!select) throw new Error("no select");
    select.value = "modified";
    select.dispatchEvent(new Event("change"));
    await settle(el);
    expect(el.order).toBe("modified");
    expect(fetch.mock.calls.map((c) => c[0])).toEqual(["name", "modified"]);
  });

  it("restarts on cursor_expired and announces it", async () => {
    let n = 0;
    const el = await mountListing((_o, cursor) => {
      n++;
      if (cursor) return Promise.reject(apiError("cursor_expired", 410));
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

  it("replaces the rows when a later page reports lost access (§7.3 folder re-check)", async () => {
    const el = await mountListing((_o, cursor) => (cursor ? Promise.reject(apiError("permission_denied", 403)) : Promise.resolve({ items: entries(2), next_cursor: "lc1.c.d" })));
    click(sr(el).querySelector("cs-button.load-more"));
    await settle(el);
    expect(el.state).toBe("forbidden");
    expect(sr(el).querySelectorAll('[role="row"]')).toHaveLength(0);
  });

  it("supports keyboard navigation, opening and actions", async () => {
    const el = await mountListing(() => Promise.resolve({ items: entries(5), next_cursor: null }));
    const opened: ChildEntry[] = [];
    const actions: ListingActionDetail[] = [];
    const selected: string[] = [];
    el.addEventListener("cs-open", (e) => opened.push((e as CustomEvent<ListingEntryDetail>).detail.entry));
    el.addEventListener("cs-entry-action", (e) => actions.push((e as CustomEvent<ListingActionDetail>).detail));
    el.addEventListener("cs-select", (e) => selected.push((e as CustomEvent<ListingEntryDetail>).detail.entry.id));
    const first = sr(el).querySelector("#row-0");
    if (!first) throw new Error("no row");
    key(first, "ArrowDown");
    await settle(el);
    key(first, "ArrowDown");
    await settle(el);
    expect(el.selected?.id).toBe("e1");
    expect(sr(el).querySelector("#row-1")?.getAttribute("tabindex")).toBe("0");
    key(first, "Home");
    await settle(el);
    expect(el.selected?.id).toBe("e0");
    key(first, "Enter");
    key(first, "F2");
    key(first, "Delete");
    expect(opened.map((e) => e.id)).toEqual(["e0"]);
    expect(actions.map((a) => [a.action, a.entry.id])).toEqual([["rename", "e0"], ["trash", "e0"]]);
    expect(selected).toEqual(["e0", "e1", "e0"]);
  });

  it("re-localizes when the locale changes", async () => {
    registerMessages("th", { "listing.col_name": "ชื่อ" });
    const el = await mountListing(() => Promise.resolve({ items: entries(1), next_cursor: null }));
    setLocale("th");
    await el.updateComplete;
    expect(sr(el).querySelector('[role="columnheader"]')?.textContent.trim()).toBe("ชื่อ");
  });
});

const trashItems = (n: number): TrashEntry[] =>
  Array.from({ length: n }, (_, i) => ({ id: `t${i}`, name: `Old ${i}`, type: "devfixture.folder", parent_id: "p", trashed_at_us: 1_700_000_000_000_000, trashed_by: null }));

async function mountTrash(source: Partial<TrashSource>) {
  const el = document.createElement("cs-trash-view");
  el.source = {
    fetchPage: source.fetchPage ?? (() => Promise.resolve({ items: trashItems(2), next_cursor: null })),
    restore: source.restore ?? (() => Promise.resolve({})),
    purge: source.purge ?? (() => Promise.resolve({})),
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
    expect(rows[0]?.querySelector("cs-button.restore")?.getAttribute("label")).toBe("Restore: Old 0");
    expect(rows[0]?.querySelector("cs-button.purge")?.getAttribute("label")).toBe("Delete forever: Old 0");
  });

  it("restores an item and announces it", async () => {
    const restore = vi.fn(() => Promise.resolve({}));
    const el = await mountTrash({ restore });
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.restore'));
    await settle(el);
    expect(restore).toHaveBeenCalledWith("t0", {});
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(1);
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("“Old 0” was restored.");
  });

  it("asks for a new name on name_exists and restores under it", async () => {
    const restore = vi.fn<TrashSource["restore"]>().mockRejectedValueOnce(apiError("conflict", 409, [{ pointer: "/name", code: "name_exists" }])).mockResolvedValue({});
    const el = await mountTrash({ restore });
    click(sr(el).querySelector('tr[data-id="t1"] cs-button.restore'));
    await settle(el);
    const dialogs = sr(el).querySelectorAll("cs-dialog");
    expect(dialogs[1]?.open).toBe(true);
    const field = sr(el).querySelector("cs-text-field.rename-field");
    if (!field) throw new Error("no field");
    const input = field.shadowRoot?.querySelector("input");
    if (!input) throw new Error("no input");
    input.value = "Old 1 (restored)";
    input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    click(sr(el).querySelector("cs-button.rename-confirm"));
    await settle(el);
    expect(restore.mock.calls).toEqual([["t1", {}], ["t1", { name: "Old 1 (restored)" }]]);
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(1);
  });

  it("refuses an empty new name", async () => {
    const restore = vi.fn<TrashSource["restore"]>().mockRejectedValueOnce(apiError("conflict", 409, [{ pointer: "/name", code: "name_exists" }]));
    const el = await mountTrash({ restore });
    click(sr(el).querySelector('tr[data-id="t1"] cs-button.restore'));
    await settle(el);
    el.newName = "  ";
    click(sr(el).querySelector("cs-button.rename-confirm"));
    await settle(el);
    expect(el.nameError).toBe("Enter a name.");
    expect(restore).toHaveBeenCalledTimes(1);
  });

  it("purges only after confirmation", async () => {
    const purge = vi.fn(() => Promise.resolve({}));
    const el = await mountTrash({ purge });
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.purge'));
    await settle(el);
    expect(purge).not.toHaveBeenCalled();
    expect(sr(el).querySelector("cs-dialog")?.open).toBe(true);
    click(sr(el).querySelector("cs-button.purge-cancel"));
    await settle(el);
    expect(purge).not.toHaveBeenCalled();
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.purge'));
    await settle(el);
    click(sr(el).querySelector("cs-button.purge-confirm"));
    await settle(el);
    expect(purge).toHaveBeenCalledWith("t0");
    expect(sr(el).querySelector('[role="status"]')?.textContent).toBe("“Old 0” was deleted forever.");
  });

  it("shows failures in the error banner and keeps the row", async () => {
    const el = await mountTrash({ purge: () => Promise.reject(apiError("locked", 423)) });
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.purge'));
    await settle(el);
    click(sr(el).querySelector("cs-button.purge-confirm"));
    await settle(el);
    expect(sr(el).querySelector("cs-error-banner")?.problem?.code).toBe("locked");
    expect(sr(el).querySelectorAll("tbody tr")).toHaveLength(2);
  });

  it("fires cs-restore-to and restores into the chosen parent", async () => {
    const restore = vi.fn(() => Promise.resolve({}));
    const el = await mountTrash({ restore });
    const seen: TrashEntry[] = [];
    el.addEventListener("cs-restore-to", (e) => seen.push((e as CustomEvent<TrashEntryDetail>).detail.entry));
    click(sr(el).querySelector('tr[data-id="t0"] cs-button.restore-to'));
    expect(seen.map((s) => s.id)).toEqual(["t0"]);
    await el.restoreTo(seen[0]!, "folder-2");
    expect(restore).toHaveBeenCalledWith("t0", { parent: "folder-2" });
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
            { id: "f1", name: "Reports", type: "devfixture.folder" },
            { id: "i1", name: "Notes", type: "devfixture.item" },
            { id: "moving", name: "Moving", type: "devfixture.folder" },
          ],
          next_cursor: null,
        })),
  };
  el.containerTypes = ["core.space", "devfixture.folder"];
  setup?.(el);
  document.body.appendChild(el);
  el.open = true;
  await settle(el);
  return el;
}

describe("cs-resource-picker", () => {
  it("starts at the spaces and opens a container with Enter", async () => {
    const listChildren = vi.fn<PickerSource["listChildren"]>(() => Promise.resolve({ items: [{ id: "f1", name: "Reports", type: "devfixture.folder" }], next_cursor: null }));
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
    await el.navigate([SPACES[0]!, { id: "f1", name: "Reports", type: "devfixture.folder" }]);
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
      p.types = ["devfixture.item"];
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
