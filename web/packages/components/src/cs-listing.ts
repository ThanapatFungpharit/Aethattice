import { CursorPager, LISTING_ORDERS, t, type ListingOrder, type Page, type Problem, type Resource, type SortDirection } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { LocaleController, baseStyles, formatTime, isAbort, problemOf, typeLabel } from "./shared";
import "./cs-button";
import "./cs-error-banner";
import "./cs-spinner";

/** Where a listing's pages come from. The component knows nothing else about the backend. */
export interface ListingSource {
  fetchPage(order: ListingOrder, direction: SortDirection, cursor: string | undefined, signal?: AbortSignal): Promise<Page<Resource>>;
}

export type ListingState = "idle" | "loading" | "ready" | "error" | "forbidden" | "trashed" | "not-found";

export interface ListingEntryDetail {
  readonly entry: Resource;
}

/** `cs-select`: every selected entry, in list order. */
export interface ListingSelectDetail {
  readonly entries: readonly Resource[];
}

export type ListingAction = "rename" | "trash";

export interface ListingActionDetail extends ListingEntryDetail {
  readonly action: ListingAction;
}

const OVERSCAN = 8;
const FALLBACK_VIEWPORT_PX = 600;
const LOAD_AHEAD_ROWS = 5;

/**
 * Live listing of a folder's children (contract M2 §6).
 * - Virtualized: only the rows in (and near) the viewport are in the DOM; `aria-rowcount` / `aria-rowindex` give
 *   assistive technology the full extent (`-1` while more pages exist).
 * - Cursor paging through {@link CursorPager}: more pages load when scrolling near the end, with the arrow keys past
 *   the last row, or with the "Load more" button. A cursor that is no longer valid restarts the listing and announces it.
 * - Sort by name or modified, ascending or descending (server order; `order` and `direction` or the toolbar).
 * - States: loading, empty, error (banner and retry), forbidden (`permission_denied`), trashed
 *   (`resource_trashed`), not found (`not_found`). A later page that fails with one of the last three replaces the
 *   list, because the folder is re-checked on every page (§6).
 * - Keyboard (ARIA grid, roving tabindex on rows): ↑/↓, Home/End, PageUp/PageDown move; Enter opens (`cs-open`);
 *   F2 asks to rename and Delete asks to trash (`cs-entry-action`).
 * - `multiple`: several rows can be selected. Shift with a movement key or a click extends the selection, Ctrl (⌘)
 *   with a movement key moves without selecting, Space or Ctrl (⌘) with a click adds or removes a row, Ctrl (⌘)+A
 *   selects every loaded row, and a check mark per row does the same for a pointer. Selection fires `cs-select`.
 */
export class CsListing extends LitElement {
  static override properties = {
    source: { attribute: false },
    order: { type: String, reflect: true },
    direction: { type: String, reflect: true },
    multiple: { type: Boolean },
    label: { type: String },
    pageSize: { type: Number, attribute: "page-size" },
    rowHeight: { type: Number, attribute: "row-height" },
    state: { state: true },
    items: { state: true },
    problem: { state: true },
    done: { state: true },
    active: { state: true },
    chosen: { state: true },
    announcement: { state: true },
    scrollTop: { state: true },
    loadingMore: { state: true },
  };

  static override styles = [
    baseStyles,
    css`
      :host {
        display: block;
      }
      .toolbar {
        display: flex;
        align-items: center;
        gap: var(--cs-space-2);
        margin-bottom: var(--cs-space-2);
      }
      select {
        min-height: var(--cs-target-min);
        padding: 0 var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-sm);
        background: var(--cs-color-bg);
        color: var(--cs-color-text);
        font: inherit;
      }
      .grid {
        border: 1px solid var(--cs-color-border);
        border-radius: var(--cs-radius-md);
        background: var(--cs-color-surface);
      }
      .row {
        display: grid;
        grid-template-columns: minmax(0, 3fr) minmax(0, 1.5fr) minmax(0, 2fr);
        align-items: center;
        gap: var(--cs-space-3);
        box-sizing: border-box;
        padding: 0 var(--cs-space-3);
      }
      .head {
        min-height: var(--cs-target-min);
        border-bottom: 1px solid var(--cs-color-border);
        font-weight: var(--cs-font-weight-medium);
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
      }
      .scroller {
        position: relative;
        overflow-y: auto;
        max-height: var(--cs-listing-max-height, 28rem);
      }
      .body {
        position: relative;
      }
      .body .row {
        position: absolute;
        left: 0;
        right: 0;
        cursor: default;
        border-bottom: 1px solid var(--cs-color-border);
      }
      .body .row[aria-selected="true"] {
        background: var(--cs-color-surface-raised);
        box-shadow: inset 3px 0 0 var(--cs-color-primary);
      }
      .body .row:focus-visible {
        outline-offset: calc(-1 * var(--cs-focus-ring-width));
      }
      .cell {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .check {
        display: inline-block;
        min-width: 24px;
        cursor: pointer;
      }
      .muted {
        color: var(--cs-color-text-muted);
      }
      .state,
      .empty {
        padding: var(--cs-space-4);
        margin: 0;
      }
      .state-title {
        margin: 0 0 var(--cs-space-1);
        font-weight: var(--cs-font-weight-bold);
      }
      .state p {
        margin: 0;
      }
      .footer {
        display: flex;
        gap: var(--cs-space-2);
        align-items: center;
        margin-top: var(--cs-space-2);
      }
    `,
  ];

  declare source: ListingSource | undefined;
  declare order: ListingOrder;
  declare direction: SortDirection;
  declare multiple: boolean;
  declare label: string | undefined;
  declare pageSize: number | undefined;
  declare rowHeight: number;
  declare state: ListingState;
  declare items: readonly Resource[];
  declare problem: Problem | undefined;
  declare done: boolean;
  declare active: number;
  declare chosen: ReadonlySet<string>;
  declare announcement: string;
  declare scrollTop: number;
  declare loadingMore: boolean;

  private pager: CursorPager<Resource> | undefined;
  private abort: AbortController | undefined;
  private focusActive = false;
  /** Where a Shift selection starts. */
  private anchor = 0;

  constructor() {
    super();
    this.source = undefined;
    this.order = "name";
    this.direction = "asc";
    this.multiple = false;
    this.label = undefined;
    this.pageSize = undefined;
    this.rowHeight = 44;
    this.state = "idle";
    this.items = [];
    this.problem = undefined;
    this.done = false;
    this.active = -1;
    this.chosen = new Set();
    this.announcement = "";
    this.scrollTop = 0;
    this.loadingMore = false;
    new LocaleController(this);
  }

  /** The selected entries, in list order. */
  get selected(): readonly Resource[] {
    return this.items.filter((e) => this.chosen.has(e.id));
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if ((changed.has("source") || changed.has("order") || changed.has("direction")) && this.isConnected) void this.reload();
  }

  protected override updated(): void {
    if (this.focusActive) {
      this.focusActive = false;
      this.renderRoot.querySelector<HTMLElement>(`#row-${this.active}`)?.focus();
    }
  }

  /** Reloads from the first page. Resolves when the first page has been rendered (or failed). */
  async reload(): Promise<void> {
    this.abort?.abort();
    const source = this.source;
    if (!source) {
      this.pager = undefined;
      this.state = "idle";
      this.items = [];
      return;
    }
    const ctl = new AbortController();
    this.abort = ctl;
    const { order, direction } = this;
    this.pager = new CursorPager((cursor, signal) => source.fetchPage(order, direction, cursor, signal));
    this.state = "loading";
    this.items = [];
    this.active = -1;
    this.anchor = 0;
    this.setChosen([]);
    this.problem = undefined;
    this.done = false;
    this.announcement = "";
    this.scrollTop = 0;
    const scroller = this.renderRoot.querySelector(".scroller");
    if (scroller) scroller.scrollTop = 0;
    await this.fetchMore(ctl);
  }

  /** Loads the next page. */
  async loadMore(): Promise<void> {
    if (!this.pager || this.done || this.loadingMore || this.state === "loading") return;
    const ctl = this.abort ?? new AbortController();
    this.loadingMore = true;
    this.problem = undefined;
    try {
      await this.fetchMore(ctl);
    } finally {
      this.loadingMore = false;
    }
  }

  /** Moves focus to the selected row (or the first). */
  focusList(): void {
    if (this.items.length === 0) return;
    if (this.active < 0) this.active = 0;
    this.focusActive = true;
    this.requestUpdate();
  }

  private async fetchMore(ctl: AbortController): Promise<void> {
    const pager = this.pager;
    if (!pager) return;
    try {
      const r = await pager.loadMore(ctl.signal);
      if (ctl.signal.aborted || pager !== this.pager) return;
      if (r.restarted) {
        this.active = -1;
        this.anchor = 0;
        this.setChosen([]);
        this.announcement = t("listing.restarted");
      } else {
        this.announcement = t(r.done ? "listing.count" : "listing.count_more", { count: r.items.length });
      }
      this.items = r.items;
      this.done = r.done;
      this.state = "ready";
    } catch (e) {
      if (isAbort(e, ctl.signal) || pager !== this.pager) return;
      const problem = problemOf(e);
      const terminal = { permission_denied: "forbidden", resource_trashed: "trashed", not_found: "not-found" } as const;
      const code = problem.code as string;
      if (code in terminal) {
        this.state = terminal[code as keyof typeof terminal];
        this.items = [];
        this.active = -1;
        this.setChosen([]);
        this.problem = undefined;
      } else {
        this.problem = problem;
        if (this.state === "loading") this.state = "error";
      }
    }
    await this.updateComplete;
  }

  override render(): TemplateResult {
    return html`<div class="toolbar">
        <label for="sort">${t("listing.sort_label")}</label>
        <select id="sort" .value=${this.order} @change=${this.onSort}>
          ${LISTING_ORDERS.map((o) => html`<option value=${o} ?selected=${o === this.order}>${t(`listing.sort_${o}`)}</option>`)}
        </select>
        <label for="direction">${t("listing.direction_label")}</label>
        <select id="direction" .value=${this.direction} @change=${this.onDirection}>
          ${(["asc", "desc"] as const).map((d) => html`<option value=${d} ?selected=${d === this.direction}>${t(`listing.direction_${d}`)}</option>`)}
        </select>
        <span class="visually-hidden" role="status" aria-live="polite">${this.announcement}</span>
      </div>
      ${this.renderBody()}`;
  }

  private renderBody(): TemplateResult | typeof nothing {
    switch (this.state) {
      case "idle":
        return nothing;
      case "loading":
        return html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`;
      case "error":
        return html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
          <div class="footer"><cs-button class="retry" @click=${() => void this.reload()}>${t("listing.retry")}</cs-button></div>`;
      case "forbidden":
        return this.renderState("forbidden", "listing.state_forbidden_title", "listing.state_forbidden_body");
      case "trashed":
        return this.renderState("trashed", "listing.state_trashed_title", "listing.state_trashed_body");
      case "not-found":
        return this.renderState("not-found", "listing.state_not_found_title", "listing.state_not_found_body");
      case "ready":
        return this.renderGrid();
    }
  }

  private renderState(kind: string, title: string, body: string): TemplateResult {
    return html`<div class="state grid" data-state=${kind} role="status">
      <p class="state-title">${t(title)}</p>
      <p>${t(body)}</p>
    </div>`;
  }

  private renderGrid(): TemplateResult {
    const n = this.items.length;
    if (n === 0 && this.done) return html`<p class="empty grid" role="status">${t("listing.empty")}</p>`;
    const h = this.rowHeight;
    const scroller = this.renderRoot.querySelector<HTMLElement>(".scroller");
    const viewport = scroller !== null && scroller.clientHeight > 0 ? scroller.clientHeight : FALLBACK_VIEWPORT_PX;
    const start = Math.max(0, Math.floor(this.scrollTop / h) - OVERSCAN);
    const end = Math.min(n, Math.ceil((this.scrollTop + viewport) / h) + OVERSCAN);
    const rows: TemplateResult[] = [];
    // The tabbable row is always in the DOM, even when scrolled out of the window, so Tab can always reach the grid.
    const tabbable = this.active >= 0 ? this.active : 0;
    const tabbableEntry = this.items[tabbable];
    if (tabbableEntry && tabbable < start) rows.push(this.renderRow(tabbableEntry, tabbable));
    for (let i = start; i < end; i++) {
      const e = this.items[i];
      if (e) rows.push(this.renderRow(e, i));
    }
    if (tabbableEntry && tabbable >= end) rows.push(this.renderRow(tabbableEntry, tabbable));
    return html`<div class="grid" role="grid" aria-label=${this.label ?? t("listing.label")} aria-rowcount=${this.done ? n + 1 : -1}
        aria-multiselectable=${this.multiple ? "true" : nothing} aria-busy=${this.loadingMore ? "true" : "false"}>
        <div role="rowgroup">
          <div class="row head" role="row" aria-rowindex="1">
            <span class="cell" role="columnheader">${t("listing.col_name")}</span>
            <span class="cell" role="columnheader">${t("listing.col_type")}</span>
            <span class="cell" role="columnheader">${t("listing.col_modified")}</span>
          </div>
        </div>
        <div class="scroller" @scroll=${this.onScroll} @keydown=${this.onKeydown}>
          <div class="body" role="rowgroup" style="height: ${n * h}px">
            ${rows}
          </div>
        </div>
      </div>
      ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing}
      ${this.done
        ? nothing
        : html`<div class="footer">
            <cs-button class="load-more" ?busy=${this.loadingMore} @click=${() => void this.loadMore()}>${t("listing.load_more")}</cs-button>
          </div>`}`;
  }

  private renderRow(e: Resource, i: number): TemplateResult {
    const selected = this.chosen.has(e.id);
    const tabbable = i === (this.active >= 0 ? this.active : 0);
    const modified = formatTime(e.modified_at);
    // Row activation by pointer; the keyboard equivalents are handled on the scroller (Enter, arrows).
    // eslint-disable-next-line lit-a11y/click-events-have-key-events
    return html`<div class="row" role="row" id=${`row-${i}`} aria-rowindex=${i + 2} aria-selected=${selected ? "true" : "false"}
      tabindex=${tabbable ? 0 : -1} style="top: ${i * this.rowHeight}px; height: ${this.rowHeight}px"
      @click=${(ev: MouseEvent) => {
        if (this.multiple && ev.shiftKey) this.extendTo(i);
        else if (this.multiple && (ev.ctrlKey || ev.metaKey)) this.toggle(i);
        else this.selectOnly(i);
      }} @dblclick=${() => {
        this.emitOpen(e);
      }}>
      <span class="cell" role="gridcell">${this.multiple ? this.renderCheck(i, selected) : nothing}${e.name}</span>
      <span class="cell muted" role="gridcell">${typeLabel(e.type)}</span>
      <span class="cell muted" role="gridcell">${modified ?? t("listing.unknown_date")}</span>
    </div>`;
  }

  /** A pointer aid only: assistive technology and the keyboard have the row's own selection. */
  private renderCheck(i: number, selected: boolean): TemplateResult {
     
    return html`<span class="check" aria-hidden="true" @click=${(ev: Event) => {
      ev.stopPropagation();
      this.toggle(i);
    }}>${selected ? "☑" : "☐"}</span>`;
  }

  private onDirection(e: Event): void {
    this.direction = (e.target as HTMLSelectElement).value === "desc" ? "desc" : "asc";
  }

  private onSort(e: Event): void {
    const v = (e.target as HTMLSelectElement).value as ListingOrder;
    if (LISTING_ORDERS.includes(v) && v !== this.order) this.order = v;
  }

  private onScroll(e: Event): void {
    const el = e.currentTarget as HTMLElement;
    this.scrollTop = el.scrollTop;
    const h = this.rowHeight;
    const viewport = el.clientHeight > 0 ? el.clientHeight : FALLBACK_VIEWPORT_PX;
    if (!this.done && el.scrollTop + viewport >= (this.items.length - LOAD_AHEAD_ROWS) * h) void this.loadMore();
  }

  private onKeydown(e: KeyboardEvent): void {
    const n = this.items.length;
    if (n === 0) return;
    const cur = this.active >= 0 ? this.active : 0;
    const scroller = this.renderRoot.querySelector<HTMLElement>(".scroller");
    const pageRows = Math.max(1, Math.floor((scroller && scroller.clientHeight > 0 ? scroller.clientHeight : FALLBACK_VIEWPORT_PX) / this.rowHeight) - 1);
    let next: number | undefined;
    switch (e.key) {
      case "ArrowDown":
        if (cur === n - 1 && !this.done) void this.loadMore();
        next = Math.min(n - 1, this.active < 0 ? 0 : cur + 1);
        break;
      case "ArrowUp":
        next = Math.max(0, cur - 1);
        break;
      case "Home":
        next = 0;
        break;
      case "End":
        next = n - 1;
        break;
      case "PageDown":
        next = Math.min(n - 1, cur + pageRows);
        break;
      case "PageUp":
        next = Math.max(0, cur - pageRows);
        break;
      case "Enter": {
        const entry = this.items[cur];
        if (entry) this.emitOpen(entry);
        e.preventDefault();
        return;
      }
      case "F2":
      case "Delete": {
        const entry = this.items[cur];
        if (entry) {
          this.dispatchEvent(
            new CustomEvent<ListingActionDetail>("cs-entry-action", {
              detail: { entry, action: e.key === "F2" ? "rename" : "trash" },
              bubbles: true,
              composed: true,
            }),
          );
        }
        e.preventDefault();
        return;
      }
      case " ":
        if (this.multiple) this.toggle(cur);
        else this.selectOnly(cur);
        e.preventDefault();
        return;
      case "a":
        if (!this.multiple || !(e.ctrlKey || e.metaKey)) return;
        this.setChosen(this.items.map((i) => i.id));
        e.preventDefault();
        return;
      default:
        return;
    }
    e.preventDefault();
    this.reveal(next);
    if (this.multiple && e.shiftKey) this.extendTo(next);
    else if (this.multiple && (e.ctrlKey || e.metaKey)) this.focusRow(next);
    else this.selectOnly(next);
  }

  private reveal(i: number): void {
    const scroller = this.renderRoot.querySelector<HTMLElement>(".scroller");
    if (!scroller) return;
    const h = this.rowHeight;
    const viewport = scroller.clientHeight > 0 ? scroller.clientHeight : FALLBACK_VIEWPORT_PX;
    if (i * h < scroller.scrollTop) scroller.scrollTop = i * h;
    else if ((i + 1) * h > scroller.scrollTop + viewport) scroller.scrollTop = (i + 1) * h - viewport;
    this.scrollTop = scroller.scrollTop;
  }

  private focusRow(i: number): void {
    this.active = i;
    this.focusActive = true;
    this.requestUpdate();
  }

  private selectOnly(i: number): void {
    this.focusRow(i);
    this.anchor = i;
    const entry = this.items[i];
    this.setChosen(entry ? [entry.id] : []);
  }

  private toggle(i: number): void {
    this.focusRow(i);
    this.anchor = i;
    const id = this.items[i]?.id;
    if (id === undefined) return;
    this.setChosen(this.chosen.has(id) ? [...this.chosen].filter((c) => c !== id) : [...this.chosen, id]);
  }

  private extendTo(i: number): void {
    this.focusRow(i);
    this.setChosen(this.items.slice(Math.min(this.anchor, i), Math.max(this.anchor, i) + 1).map((e) => e.id));
  }

  private setChosen(ids: readonly string[]): void {
    if (ids.length === this.chosen.size && ids.every((id) => this.chosen.has(id))) return;
    this.chosen = new Set(ids);
    this.dispatchEvent(new CustomEvent<ListingSelectDetail>("cs-select", { detail: { entries: this.selected }, bubbles: true, composed: true }));
  }

  private emitOpen(entry: Resource): void {
    this.dispatchEvent(new CustomEvent<ListingEntryDetail>("cs-open", { detail: { entry }, bubbles: true, composed: true }));
  }
}

if (!customElements.get("cs-listing")) customElements.define("cs-listing", CsListing);

declare global {
  interface HTMLElementTagNameMap {
    "cs-listing": CsListing;
  }
}
