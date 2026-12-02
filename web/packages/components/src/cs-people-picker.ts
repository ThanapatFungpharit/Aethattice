import { problemMessageKeys, t, type DirectoryGroup, type DirectoryUser, type Page, type Problem } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { live } from "lit/directives/live.js";
import { LocaleController, baseStyles, isAbort, problemOf } from "./shared";

/**
 * Where the picker searches. Both lists come from the directory (contract M2 §10), which the server filters to what
 * the caller may see (guests: a filtered directory; no `read_directory`: `permission_denied`).
 */
export interface PeopleSource {
  searchUsers(prefix: string, signal?: AbortSignal): Promise<Page<DirectoryUser>>;
  searchGroups(prefix: string, signal?: AbortSignal): Promise<Page<DirectoryGroup>>;
}

/** A chosen recipient. */
export type PersonPick =
  | { readonly kind: "user"; readonly id: string; readonly label: string; readonly detail?: string }
  | { readonly kind: "group"; readonly id: string; readonly label: string }
  | { readonly kind: "email"; readonly email: string; readonly label: string };

export interface PeopleChangeDetail {
  readonly selected: readonly PersonPick[];
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** True for something that looks like an email address (the server normalizes and decides, §8.2). */
export function looksLikeEmail(s: string): boolean {
  return EMAIL_RE.test(s.trim());
}

function pickKey(p: PersonPick): string {
  return p.kind === "email" ? `email:${p.email.toLowerCase()}` : `${p.kind}:${p.id}`;
}

/** Display name of a directory user, or a localized placeholder when the directory has none. */
export function userLabel(u: DirectoryUser): string {
  return u.display_name !== null && u.display_name.trim().length > 0 ? u.display_name : t("people.unnamed_user");
}

/**
 * People picker (contract M2 §14): directory search for users and groups, and email addresses for external sharing
 * when `allowEmail` is set (the host decides from the tenant policy it can see; the server is authoritative and
 * answers a uniform result either way, §8.2 [R14]).
 * - WAI-ARIA combobox (editable, list autocomplete): the input has role="combobox", aria-expanded, aria-controls and
 *   aria-activedescendant; suggestions are a listbox. ↓/↑ move through the suggestions (↓ opens them), Enter picks
 *   the active one (or the typed address), Escape closes the list, Backspace in an empty field removes the last
 *   chosen person. The number of suggestions is announced in a live region.
 * - Chosen people are a list of chips, each with a remove button that names the person (SC 2.5.3).
 * - Fires `cs-people-change` with every change of the selection.
 */
export class CsPeoplePicker extends LitElement {
  static override properties = {
    source: { attribute: false },
    label: { type: String },
    allowEmail: { type: Boolean, attribute: "allow-email" },
    disabled: { type: Boolean, reflect: true },
    debounceMs: { type: Number, attribute: "debounce-ms" },
    selected: { attribute: false },
    query: { state: true },
    users: { state: true },
    groups: { state: true },
    expanded: { state: true },
    active: { state: true },
    searching: { state: true },
    problem: { state: true },
  };

  static override styles = [
    baseStyles,
    css`
      :host {
        display: block;
      }
      label {
        display: block;
        font-weight: var(--cs-font-weight-medium);
        margin-bottom: var(--cs-space-1);
      }
      .chips {
        display: flex;
        flex-wrap: wrap;
        gap: var(--cs-space-1);
        list-style: none;
        margin: 0 0 var(--cs-space-1);
        padding: 0;
      }
      .chip {
        display: inline-flex;
        align-items: center;
        gap: var(--cs-space-1);
        padding: 0 0 0 var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-md);
        background: var(--cs-color-surface);
      }
      .chip button {
        min-width: 24px;
        min-height: 24px;
        border: none;
        background: transparent;
        color: var(--cs-color-text);
        font: inherit;
        cursor: pointer;
        border-radius: var(--cs-radius-sm);
      }
      .combo {
        position: relative;
      }
      input {
        box-sizing: border-box;
        width: 100%;
        min-height: var(--cs-target-min);
        padding: 0 var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-sm);
        background: var(--cs-color-bg);
        color: var(--cs-color-text);
        font: inherit;
      }
      [role="listbox"] {
        list-style: none;
        margin: var(--cs-space-1) 0 0;
        padding: var(--cs-space-1) 0;
        max-height: 14rem;
        overflow-y: auto;
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-md);
        background: var(--cs-color-surface-raised);
      }
      [role="option"] {
        display: flex;
        justify-content: space-between;
        gap: var(--cs-space-3);
        min-height: var(--cs-target-min);
        align-items: center;
        padding: 0 var(--cs-space-3);
        cursor: default;
      }
      [role="option"][aria-selected="true"] {
        background: var(--cs-color-surface);
        outline: var(--cs-focus-ring-width) solid var(--cs-color-focus-ring);
        outline-offset: calc(-1 * var(--cs-focus-ring-width));
      }
      .kind {
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
      }
      .hint,
      .message {
        margin: var(--cs-space-1) 0 0;
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
      }
    `,
  ];

  declare source: PeopleSource | undefined;
  declare label: string;
  declare allowEmail: boolean;
  declare disabled: boolean;
  declare debounceMs: number;
  declare selected: readonly PersonPick[];
  declare query: string;
  declare users: readonly DirectoryUser[];
  declare groups: readonly DirectoryGroup[];
  declare expanded: boolean;
  declare active: number;
  declare searching: boolean;
  declare problem: Problem | undefined;

  private timer: ReturnType<typeof setTimeout> | undefined;
  private abort: AbortController | undefined;
  private searched = "";

  constructor() {
    super();
    this.source = undefined;
    this.label = "";
    this.allowEmail = false;
    this.disabled = false;
    this.debounceMs = 250;
    this.selected = [];
    this.query = "";
    this.users = [];
    this.groups = [];
    this.expanded = false;
    this.active = -1;
    this.searching = false;
    this.problem = undefined;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.cancelSearch();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("selected") || changed.has("allowEmail")) this.active = Math.min(this.active, this.options.length - 1);
  }

  /** The suggestions: matching users and groups not chosen yet, then the typed address when email is allowed. */
  get options(): readonly PersonPick[] {
    const chosen = new Set(this.selected.map(pickKey));
    const out: PersonPick[] = [];
    for (const u of this.users) {
      const detail = [u.title, u.department].filter((x): x is string => x !== null && x.length > 0).join(", ");
      out.push({ kind: "user", id: u.id, label: userLabel(u), ...(detail.length > 0 && { detail }) });
    }
    for (const g of this.groups) out.push({ kind: "group", id: g.id, label: g.name });
    const q = this.query.trim();
    if (this.allowEmail && looksLikeEmail(q)) out.push({ kind: "email", email: q, label: q });
    return out.filter((p) => !chosen.has(pickKey(p)));
  }

  /** Clears the selection and the field (after the host has shared with the chosen people). */
  clear(): void {
    this.setSelected([]);
    this.query = "";
    this.users = [];
    this.groups = [];
    this.expanded = false;
  }

  /** Searches now for the current text (tests and hosts that do not want the debounce). Resolves when rendered. */
  async search(): Promise<void> {
    this.cancelSearch();
    const source = this.source;
    const q = this.query.trim();
    this.searched = q;
    this.problem = undefined;
    if (!source || q.length === 0) {
      this.users = [];
      this.groups = [];
      this.searching = false;
      await this.updateComplete;
      return;
    }
    const ctl = new AbortController();
    this.abort = ctl;
    this.searching = true;
    // Users and groups independently: a failure of one still shows the other.
    const [users, groups] = await Promise.allSettled([source.searchUsers(q, ctl.signal), source.searchGroups(q, ctl.signal)]);
    if (ctl.signal.aborted || this.searched !== q) return;
    this.users = users.status === "fulfilled" ? users.value.items : [];
    this.groups = groups.status === "fulfilled" ? groups.value.items : [];
    const failed = [users, groups].find((r): r is PromiseRejectedResult => r.status === "rejected" && !isAbort(r.reason, ctl.signal));
    this.problem = failed ? problemOf(failed.reason) : undefined;
    this.searching = false;
    this.expanded = true;
    this.active = this.options.length > 0 ? 0 : -1;
    await this.updateComplete;
  }

  override render(): TemplateResult {
    const options = this.options;
    const open = this.expanded && this.query.trim().length > 0;
    const activeId = open && this.active >= 0 && this.active < options.length ? `person-${this.active}` : undefined;
    return html`<label id="label" for="input">${this.label || t("people.label")}</label>
      ${this.selected.length > 0
        ? html`<ul class="chips" aria-label=${t("people.selected")}>
            ${this.selected.map(
              (p) => html`<li class="chip">
                <span>${p.label}</span
                ><button type="button" class="remove" aria-label=${t("people.remove", { name: p.label })} ?disabled=${this.disabled} @click=${() => {
                  this.unpick(p);
                }}>✕</button>
              </li>`,
            )}
          </ul>`
        : nothing}
      <div class="combo">
        <input
          id="input"
          type="text"
          role="combobox"
          aria-labelledby="label"
          autocomplete="off"
          spellcheck="false"
          aria-autocomplete="list"
          aria-expanded=${open ? "true" : "false"}
          aria-controls="listbox"
          aria-describedby="hint"
          aria-activedescendant=${activeId ?? nothing}
          .value=${live(this.query)}
          ?disabled=${this.disabled}
          @input=${this.onInput}
          @keydown=${this.onKeydown}
          @blur=${() => {
            this.expanded = false;
          }}
        />
        <ul id="listbox" role="listbox" aria-label=${t("people.suggestions")} ?hidden=${!open || options.length === 0}>
          ${options.map(
            (p, i) =>
              // Pointer selection; the keyboard path is on the combobox. mousedown keeps focus in the field.
              // eslint-disable-next-line lit-a11y/click-events-have-key-events
              html`<li role="option" id=${`person-${i}`} aria-selected=${i === this.active ? "true" : "false"}
                @mousedown=${(e: Event) => {
                  e.preventDefault();
                }}
                @click=${() => {
                  this.pick(p);
                }}>
                <span>${p.label}${p.kind === "user" && p.detail !== undefined ? html` <span class="kind">${p.detail}</span>` : nothing}</span>
                <span class="kind">${t(`people.kind_${p.kind}`)}</span>
              </li>`,
          )}
        </ul>
      </div>
      <p id="hint" class="hint">${this.allowEmail ? t("people.hint_email") : t("people.hint")}</p>
      ${this.problem
        ? html`<p class="message search-error">${this.problem.code === "permission_denied" ? t("people.directory_unavailable") : t(problemMessageKeys(this.problem.code).title)}</p>`
        : nothing}
      <p class="visually-hidden" role="status" aria-live="polite">${this.statusText(open, options.length)}</p>`;
  }

  private statusText(open: boolean, n: number): string {
    if (this.searching) return t("people.searching");
    if (!open) return "";
    return n === 0 ? t("people.no_results") : t("people.results", { count: n });
  }

  private readonly onInput = (e: Event): void => {
    this.query = (e.target as HTMLInputElement).value;
    this.expanded = true;
    this.scheduleSearch();
  };

  private scheduleSearch(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.search();
    }, this.debounceMs);
  }

  private cancelSearch(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.abort?.abort();
  }

  private readonly onKeydown = (e: KeyboardEvent): void => {
    const options = this.options;
    const n = options.length;
    switch (e.key) {
      case "ArrowDown":
        this.expanded = true;
        if (n > 0) this.active = this.active < 0 ? 0 : Math.min(n - 1, this.active + 1);
        break;
      case "ArrowUp":
        if (n > 0) this.active = Math.max(0, this.active - 1);
        break;
      case "Enter": {
        const p = options[this.active];
        if (this.expanded && p) this.pick(p);
        else {
          const q = this.query.trim();
          if (this.allowEmail && looksLikeEmail(q)) this.pick({ kind: "email", email: q, label: q });
          else return;
        }
        break;
      }
      case "Escape":
        if (!this.expanded) return;
        this.expanded = false;
        // Closing the list must not also close a surrounding dialog.
        e.stopPropagation();
        break;
      case "Backspace": {
        if (this.query.length > 0) return;
        const last = this.selected[this.selected.length - 1];
        if (!last) return;
        this.unpick(last);
        break;
      }
      default:
        return;
    }
    e.preventDefault();
    if (this.active >= 0) this.renderRoot.querySelector(`#person-${this.active}`)?.scrollIntoView({ block: "nearest" });
  };

  private pick(p: PersonPick): void {
    if (this.selected.some((s) => pickKey(s) === pickKey(p))) return;
    this.setSelected([...this.selected, p]);
    this.query = "";
    this.users = [];
    this.groups = [];
    this.expanded = false;
    this.active = -1;
    this.cancelSearch();
    this.renderRoot.querySelector<HTMLInputElement>("#input")?.focus();
  }

  private unpick(p: PersonPick): void {
    this.setSelected(this.selected.filter((s) => pickKey(s) !== pickKey(p)));
    this.renderRoot.querySelector<HTMLInputElement>("#input")?.focus();
  }

  private setSelected(next: readonly PersonPick[]): void {
    this.selected = next;
    this.dispatchEvent(new CustomEvent<PeopleChangeDetail>("cs-people-change", { detail: { selected: next }, bubbles: true, composed: true }));
  }
}

if (!customElements.get("cs-people-picker")) customElements.define("cs-people-picker", CsPeoplePicker);

declare global {
  interface HTMLElementTagNameMap {
    "cs-people-picker": CsPeoplePicker;
  }
}
