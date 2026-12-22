import { CursorPager, t, type Page, type Problem } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { LocaleController, baseStyles, isAbort, problemOf, typeLabel } from "./shared";
import "./cs-button";
import "./cs-dialog";
import "./cs-error-banner";
import "./cs-spinner";

/** An entry the picker shows: a space, a folder or an item. */
export interface PickerEntry {
  readonly id: string;
  readonly name: string;
  readonly type: string;
}

/**
 * Where the picker's entries come from. Both lists are filtered by the server to what the caller can view, so the
 * picker never shows anything the caller may not see; whether the final action is allowed is decided by the API
 * when the host performs it.
 */
export interface PickerSource {
  listSpaces(cursor: string | undefined, signal?: AbortSignal): Promise<Page<PickerEntry>>;
  listChildren(containerId: string, cursor: string | undefined, signal?: AbortSignal): Promise<Page<PickerEntry>>;
}

export interface PickDetail {
  readonly entry: PickerEntry;
}

/** "container": choose a space or folder (e.g. a move destination). "item": choose an entry of one of `types`. */
export type PickerMode = "container" | "item";

/**
 * Resource picker dialog (contract M2 §14): browse spaces and folders, filter by type, permission-aware through the
 * API (lists come from view-filtered endpoints; a lost view or a vanished folder shows the API's error).
 * - `containerTypes`: types that can be opened (spaces, folders).
 * - `types`: in "item" mode, the types that can be chosen (others are hidden unless they are containers); in
 *   "container" mode, optionally restricts which containers can be chosen.
 * - `excludeIds`: entries that are neither shown nor chosen (e.g. the resource being moved).
 * - Keyboard: the list is an ARIA listbox (↑/↓, Home/End, Enter opens a container or chooses an entry,
 *   Backspace goes up); the location is a breadcrumb of buttons.
 * - Fires `cs-pick` with the chosen entry, then closes; `cs-close` when dismissed.
 */
export class CsResourcePicker extends LitElement {
  static override properties = {
    open: { type: Boolean, reflect: true },
    heading: { type: String },
    source: { attribute: false },
    mode: { type: String },
    containerTypes: { attribute: false },
    types: { attribute: false },
    excludeIds: { attribute: false },
    path: { state: true },
    items: { state: true },
    done: { state: true },
    loading: { state: true },
    problem: { state: true },
    active: { state: true },
  };

  static override styles = [
    baseStyles,
    css`
      nav ol {
        display: flex;
        flex-wrap: wrap;
        gap: var(--cs-space-1);
        list-style: none;
        margin: 0 0 var(--cs-space-2);
        padding: 0;
      }
      nav li:not(:last-child)::after {
        content: "/";
        margin-inline-start: var(--cs-space-1);
        color: var(--cs-color-text-muted);
      }
      .crumb {
        min-height: 24px;
        padding: 0 var(--cs-space-1);
        border: none;
        background: none;
        color: var(--cs-color-primary);
        text-decoration: underline;
        font: inherit;
        cursor: pointer;
      }
      [aria-current="location"] {
        font-weight: var(--cs-font-weight-medium);
      }
      .list {
        max-height: 18rem;
        overflow-y: auto;
        border: 1px solid var(--cs-color-border);
        border-radius: var(--cs-radius-md);
        margin: var(--cs-space-2) 0;
        padding: var(--cs-space-1) 0;
      }
      .option {
        display: flex;
        justify-content: space-between;
        gap: var(--cs-space-3);
        min-height: var(--cs-target-min);
        align-items: center;
        padding: 0 var(--cs-space-3);
        cursor: default;
      }
      .option[aria-selected="true"] {
        background: var(--cs-color-surface-raised);
        box-shadow: inset 3px 0 0 var(--cs-color-primary);
      }
      .option.active {
        outline: var(--cs-focus-ring-width) solid var(--cs-color-focus-ring);
        outline-offset: calc(-1 * var(--cs-focus-ring-width));
      }
      .type {
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
      }
      .empty {
        margin: var(--cs-space-2) 0;
        color: var(--cs-color-text-muted);
      }
      .row {
        display: flex;
        gap: var(--cs-space-2);
        align-items: center;
      }
      .actions {
        display: flex;
        justify-content: flex-end;
        gap: var(--cs-space-2);
      }
    `,
  ];

  declare open: boolean;
  declare heading: string | undefined;
  declare source: PickerSource | undefined;
  declare mode: PickerMode;
  declare containerTypes: readonly string[];
  declare types: readonly string[] | undefined;
  declare excludeIds: readonly string[];
  declare path: readonly PickerEntry[];
  declare items: readonly PickerEntry[];
  declare done: boolean;
  declare loading: boolean;
  declare problem: Problem | undefined;
  declare active: number;

  private pager: CursorPager<PickerEntry> | undefined;
  private abort: AbortController | undefined;

  constructor() {
    super();
    this.open = false;
    this.heading = undefined;
    this.source = undefined;
    this.mode = "container";
    this.containerTypes = [];
    this.types = undefined;
    this.excludeIds = [];
    this.path = [];
    this.items = [];
    this.done = false;
    this.loading = false;
    this.problem = undefined;
    this.active = -1;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("open") && this.open) void this.navigate([]);
    if (changed.has("open") && !this.open) this.abort?.abort();
  }

  /** The visible entries: containers, plus (item mode) entries whose type passes the filter; never excluded ones. */
  get visibleItems(): readonly PickerEntry[] {
    return this.items.filter((e) => !this.excludeIds.includes(e.id) && (this.isContainer(e) || (this.mode === "item" && this.typeAllowed(e))));
  }

  /** Opens `path` (empty = the list of spaces). Resolves when the first page has been rendered. */
  async navigate(path: readonly PickerEntry[]): Promise<void> {
    this.abort?.abort();
    const source = this.source;
    this.path = path;
    this.items = [];
    this.active = -1;
    this.done = false;
    this.problem = undefined;
    if (!source) return;
    const ctl = new AbortController();
    this.abort = ctl;
    const here = path[path.length - 1];
    this.pager = new CursorPager((cursor, signal) => (here ? source.listChildren(here.id, cursor, signal) : source.listSpaces(cursor, signal)));
    await this.fetchMore(ctl);
  }

  private async fetchMore(ctl: AbortController): Promise<void> {
    const pager = this.pager;
    if (!pager) return;
    this.loading = true;
    try {
      const r = await pager.loadMore(ctl.signal);
      if (ctl.signal.aborted || pager !== this.pager) return;
      this.items = r.items;
      this.done = r.done;
    } catch (e) {
      if (isAbort(e, ctl.signal) || pager !== this.pager) return;
      this.problem = problemOf(e);
    } finally {
      if (pager === this.pager) this.loading = false;
    }
    await this.updateComplete;
  }

  private isContainer(e: PickerEntry): boolean {
    return this.containerTypes.includes(e.type);
  }

  private typeAllowed(e: PickerEntry): boolean {
    return this.types === undefined || this.types.includes(e.type);
  }

  private choosable(e: PickerEntry): boolean {
    if (this.excludeIds.includes(e.id)) return false;
    return this.mode === "container" ? this.isContainer(e) && this.typeAllowed(e) : this.typeAllowed(e) && (this.types !== undefined || !this.isContainer(e));
  }

  override render(): TemplateResult {
    const here = this.path[this.path.length - 1];
    const items = this.visibleItems;
    const selected = items[this.active];
    const chooseHere = this.mode === "container" && here !== undefined && this.typeAllowed(here) && !this.excludeIds.includes(here.id);
    return html`<cs-dialog heading=${this.heading ?? t("picker.heading")} ?open=${this.open} @cs-close=${this.onDialogClose}>
      <nav aria-label=${t("picker.breadcrumb")}>
        <ol>
          <li>
            ${here
              ? html`<button type="button" class="crumb" @click=${() => void this.navigate([])}>${t("picker.spaces")}</button>`
              : html`<span aria-current="location">${t("picker.spaces")}</span>`}
          </li>
          ${this.path.map((p, i) =>
            i === this.path.length - 1
              ? html`<li><span aria-current="location">${p.name}</span></li>`
              : html`<li><button type="button" class="crumb" @click=${() => void this.navigate(this.path.slice(0, i + 1))}>${p.name}</button></li>`,
          )}
        </ol>
      </nav>
      <div class="row">
        <cs-button variant="ghost" class="up" ?disabled=${!here} @click=${this.goUp}>${t("picker.up")}</cs-button>
        <span class="visually-hidden" role="status" aria-live="polite">${selected ? t("picker.selected", { name: selected.name }) : ""}</span>
      </div>
      ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing}
      ${this.loading && items.length === 0
        ? html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`
        : items.length === 0 && this.problem === undefined
          ? html`<p class="empty" role="status">${t("picker.empty")}</p>`
          : this.renderList(items, here)}
      ${this.done || this.problem
        ? nothing
        : html`<cs-button variant="ghost" class="load-more" ?busy=${this.loading} @click=${() => void this.fetchMore(this.abort ?? new AbortController())}
            >${t("listing.load_more")}</cs-button>`}
      <div class="actions" slot="footer">
        <cs-button variant="secondary" class="cancel" @click=${this.cancel}>${t("picker.cancel")}</cs-button>
        ${this.mode === "container" && (!selected || !this.choosable(selected))
          ? html`<cs-button variant="primary" class="choose" ?disabled=${!chooseHere} @click=${() => {
              if (here) this.pick(here);
            }}>${t("picker.choose_here")}</cs-button>`
          : html`<cs-button variant="primary" class="choose" ?disabled=${!selected || !this.choosable(selected)} @click=${() => {
              if (selected) this.pick(selected);
            }}>${t("picker.choose")}</cs-button>`}
      </div>
    </cs-dialog>`;
  }

  private renderList(items: readonly PickerEntry[], here: PickerEntry | undefined): TemplateResult {
    const label = here ? t("picker.list_label", { name: here.name }) : t("picker.spaces_list_label");
    return html`<div class="list" role="listbox" tabindex="0" aria-label=${label} aria-describedby="hint"
        aria-activedescendant=${this.active >= 0 ? `opt-${this.active}` : nothing} @keydown=${this.onKeydown}>
        ${items.map((e, i) => {
          // Pointer selection; the keyboard equivalents are on the listbox (arrows, Enter).
          // eslint-disable-next-line lit-a11y/click-events-have-key-events
          return html`<div class="option ${i === this.active ? "active" : ""}" role="option" id=${`opt-${i}`} aria-selected=${i === this.active ? "true" : "false"}
            @click=${() => {
              this.active = i;
            }} @dblclick=${() => {
              this.activate(e);
            }}>
            <span>${e.name}</span><span class="type">${typeLabel(e.type)}</span>
          </div>`;
        })}
      </div>
      <p id="hint" class="visually-hidden">${t("picker.open_hint")}</p>`;
  }

  private onKeydown(e: KeyboardEvent): void {
    const n = this.visibleItems.length;
    switch (e.key) {
      case "ArrowDown":
        if (n > 0) this.active = Math.min(n - 1, this.active + 1);
        break;
      case "ArrowUp":
        if (n > 0) this.active = Math.max(0, this.active - 1);
        break;
      case "Home":
        if (n > 0) this.active = 0;
        break;
      case "End":
        if (n > 0) this.active = n - 1;
        break;
      case "Enter": {
        const entry = this.visibleItems[this.active];
        if (entry) this.activate(entry);
        break;
      }
      case "Backspace":
        this.goUp();
        break;
      default:
        return;
    }
    e.preventDefault();
    this.renderRoot.querySelector(`#opt-${this.active}`)?.scrollIntoView({ block: "nearest" });
  }

  /** Enter / double click: open a container, or choose an entry. */
  private activate(e: PickerEntry): void {
    if (this.isContainer(e)) {
      void this.navigate([...this.path, e]).then(() => {
        this.renderRoot.querySelector<HTMLElement>('[role="listbox"]')?.focus();
      });
    } else if (this.choosable(e)) {
      this.pick(e);
    }
  }

  private readonly goUp = (): void => {
    if (this.path.length > 0) void this.navigate(this.path.slice(0, -1));
  };

  private readonly cancel = (): void => {
    this.renderRoot.querySelector("cs-dialog")?.close();
  };

  private pick(entry: PickerEntry): void {
    this.dispatchEvent(new CustomEvent<PickDetail>("cs-pick", { detail: { entry }, bubbles: true, composed: true }));
    this.renderRoot.querySelector("cs-dialog")?.close();
  }

  private readonly onDialogClose = (): void => {
    this.open = false;
    this.abort?.abort();
  };
}

if (!customElements.get("cs-resource-picker")) customElements.define("cs-resource-picker", CsResourcePicker);

declare global {
  interface HTMLElementTagNameMap {
    "cs-resource-picker": CsResourcePicker;
  }
}
