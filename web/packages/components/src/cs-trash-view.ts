import { CursorPager, t, type Page, type Problem, type TrashEntry } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { LocaleController, baseStyles, formatMicros, isAbort, problemOf, typeLabel } from "./shared";
import "./cs-button";
import "./cs-dialog";
import "./cs-error-banner";
import "./cs-spinner";
import "./cs-text-field";

/** Trash operations of one space. The component knows nothing else about the backend. */
export interface TrashSource {
  fetchPage(cursor: string | undefined, signal?: AbortSignal): Promise<Page<TrashEntry>>;
  /** Restores `id`, optionally under a new name or into another parent. */
  restore(id: string, input: { readonly name?: string; readonly parent?: string }): Promise<unknown>;
  /** Deletes `id` (and its subtree) permanently. */
  purge(id: string): Promise<unknown>;
}

export interface TrashEntryDetail {
  readonly entry: TrashEntry;
}

/**
 * Trash of a space (contract M2 §5.4, §5.5, §14): trashed resources the caller can view, paged with opaque cursors
 * (`cursor_expired` restarts the list), with per-row "Restore", "Restore to…" and "Delete forever".
 * - Restore with `name_exists` asks for a new name and restores under it.
 * - "Restore to…" fires `cs-restore-to` (the host picks a folder, e.g. with cs-resource-picker, then calls
 *   {@link restoreTo}).
 * - "Delete forever" asks for confirmation first; it cannot be undone.
 * - Results are announced in a polite live region; failures show the error banner.
 */
export class CsTrashView extends LitElement {
  static override properties = {
    source: { attribute: false },
    label: { type: String },
    state: { state: true },
    items: { state: true },
    done: { state: true },
    problem: { state: true },
    busyId: { state: true },
    announcement: { state: true },
    purgeTarget: { state: true },
    renameTarget: { state: true },
    newName: { state: true },
    nameError: { state: true },
  };

  static override styles = [
    baseStyles,
    css`
      :host {
        display: block;
      }
      table {
        width: 100%;
        border-collapse: collapse;
        border: 1px solid var(--cs-color-border);
        background: var(--cs-color-surface);
      }
      caption {
        text-align: start;
        font-weight: var(--cs-font-weight-bold);
        padding-bottom: var(--cs-space-2);
      }
      th,
      td {
        text-align: start;
        padding: var(--cs-space-2) var(--cs-space-3);
        border-bottom: 1px solid var(--cs-color-border);
        vertical-align: middle;
      }
      th {
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
        font-weight: var(--cs-font-weight-medium);
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: var(--cs-space-2);
      }
      .muted {
        color: var(--cs-color-text-muted);
      }
      .empty {
        padding: var(--cs-space-4);
        margin: 0;
        border: 1px solid var(--cs-color-border);
        background: var(--cs-color-surface);
      }
      .footer {
        margin-top: var(--cs-space-2);
      }
      .dialog-actions {
        display: flex;
        justify-content: flex-end;
        gap: var(--cs-space-2);
      }
      cs-error-banner {
        margin-bottom: var(--cs-space-2);
      }
    `,
  ];

  declare source: TrashSource | undefined;
  declare label: string | undefined;
  declare state: "idle" | "loading" | "ready" | "error";
  declare items: readonly TrashEntry[];
  declare done: boolean;
  declare problem: Problem | undefined;
  declare busyId: string | undefined;
  declare announcement: string;
  declare purgeTarget: TrashEntry | undefined;
  declare renameTarget: TrashEntry | undefined;
  declare newName: string;
  declare nameError: string | undefined;

  private pager: CursorPager<TrashEntry> | undefined;
  private abort: AbortController | undefined;

  constructor() {
    super();
    this.source = undefined;
    this.label = undefined;
    this.state = "idle";
    this.items = [];
    this.done = false;
    this.problem = undefined;
    this.busyId = undefined;
    this.announcement = "";
    this.purgeTarget = undefined;
    this.renameTarget = undefined;
    this.newName = "";
    this.nameError = undefined;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("source") && this.isConnected) void this.reload();
  }

  /** Reloads from the first page. */
  async reload(): Promise<void> {
    this.abort?.abort();
    const source = this.source;
    this.items = [];
    this.done = false;
    this.problem = undefined;
    if (!source) {
      this.pager = undefined;
      this.state = "idle";
      return;
    }
    const ctl = new AbortController();
    this.abort = ctl;
    this.pager = new CursorPager((cursor, signal) => source.fetchPage(cursor, signal));
    this.state = "loading";
    await this.fetchMore(ctl);
  }

  async loadMore(): Promise<void> {
    if (!this.pager || this.done) return;
    await this.fetchMore(this.abort ?? new AbortController());
  }

  /** Restores `entry` into `parent` (after the host handled `cs-restore-to`). */
  async restoreTo(entry: TrashEntry, parent: string): Promise<void> {
    await this.runRestore(entry, { parent });
  }

  private async fetchMore(ctl: AbortController): Promise<void> {
    const pager = this.pager;
    if (!pager) return;
    try {
      const r = await pager.loadMore(ctl.signal);
      if (ctl.signal.aborted || pager !== this.pager) return;
      this.items = r.items;
      this.done = r.done;
      this.state = "ready";
      this.problem = undefined;
      if (r.restarted) this.announcement = t("listing.restarted");
    } catch (e) {
      if (isAbort(e, ctl.signal) || pager !== this.pager) return;
      this.problem = problemOf(e);
      if (this.state === "loading") this.state = "error";
    }
    await this.updateComplete;
  }

  private async runRestore(entry: TrashEntry, input: { name?: string; parent?: string }): Promise<boolean> {
    const source = this.source;
    if (!source) return false;
    this.busyId = entry.id;
    this.problem = undefined;
    try {
      await source.restore(entry.id, input);
      this.announcement = t("trash.restored", { name: input.name ?? entry.name });
      this.items = this.items.filter((i) => i.id !== entry.id);
      return true;
    } catch (e) {
      const p = problemOf(e);
      if (p.code === "conflict" && (p.errors ?? []).some((f) => f.code === "name_exists")) {
        this.renameTarget = entry;
        this.newName = input.name ?? entry.name;
        this.nameError = undefined;
      } else {
        this.problem = p;
      }
      return false;
    } finally {
      this.busyId = undefined;
    }
  }

  private async runPurge(entry: TrashEntry): Promise<void> {
    const source = this.source;
    if (!source) return;
    this.purgeTarget = undefined;
    this.busyId = entry.id;
    this.problem = undefined;
    try {
      await source.purge(entry.id);
      this.announcement = t("trash.purged", { name: entry.name });
      this.items = this.items.filter((i) => i.id !== entry.id);
    } catch (e) {
      this.problem = problemOf(e);
    } finally {
      this.busyId = undefined;
    }
  }

  override render(): TemplateResult {
    return html`<span class="visually-hidden" role="status" aria-live="polite">${this.announcement}</span>
      ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing} ${this.renderBody()}
      <cs-dialog heading=${t("trash.purge_heading")} ?open=${this.purgeTarget !== undefined} @cs-close=${() => {
        this.purgeTarget = undefined;
      }}>
        <p>${t("trash.purge_body", { name: this.purgeTarget?.name ?? "" })}</p>
        <div class="dialog-actions" slot="footer">
          <cs-button variant="secondary" class="purge-cancel" @click=${() => {
            this.purgeTarget = undefined;
          }}>${t("trash.cancel")}</cs-button>
          <cs-button variant="danger" class="purge-confirm" @click=${() => {
            if (this.purgeTarget) void this.runPurge(this.purgeTarget);
          }}>${t("trash.purge_confirm")}</cs-button>
        </div>
      </cs-dialog>
      <cs-dialog heading=${t("trash.rename_heading")} ?open=${this.renameTarget !== undefined} @cs-close=${() => {
        this.renameTarget = undefined;
      }}>
        <form id="rename-form" @submit=${this.onRenameSubmit}>
          <p>${t("trash.rename_body", { name: this.renameTarget?.name ?? "" })}</p>
          <cs-text-field class="rename-field" label=${t("trash.rename_label")} required .value=${this.newName} .error=${this.nameError}
            @keydown=${(e: KeyboardEvent) => {
              if (e.key === "Enter") void this.onRenameSubmit(e);
            }}
            @input=${(e: Event) => {
              this.newName = (e.target as HTMLInputElement).value;
            }}></cs-text-field>
        </form>
        <div class="dialog-actions" slot="footer">
          <cs-button variant="secondary" @click=${() => {
            this.renameTarget = undefined;
          }}>${t("trash.cancel")}</cs-button>
          <cs-button class="rename-confirm" ?busy=${this.busyId !== undefined} @click=${this.onRenameSubmit}>${t("trash.rename_confirm")}</cs-button>
        </div>
      </cs-dialog>`;
  }

  private renderBody(): TemplateResult | typeof nothing {
    if (this.state === "idle" || this.state === "error") return nothing;
    if (this.state === "loading") return html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`;
    if (this.items.length === 0 && this.done) return html`<p class="empty" role="status">${t("trash.empty")}</p>`;
    return html`<table>
        <caption>${this.label ?? t("trash.label")}</caption>
        <thead>
          <tr>
            <th scope="col">${t("trash.col_name")}</th>
            <th scope="col">${t("trash.col_type")}</th>
            <th scope="col">${t("trash.col_trashed")}</th>
            <th scope="col">${t("trash.col_actions")}</th>
          </tr>
        </thead>
        <tbody>
          ${this.items.map((e) => this.renderRow(e))}
        </tbody>
      </table>
      ${this.done
        ? nothing
        : html`<div class="footer"><cs-button class="load-more" @click=${() => void this.loadMore()}>${t("listing.load_more")}</cs-button></div>`}`;
  }

  private renderRow(e: TrashEntry): TemplateResult {
    const busy = this.busyId === e.id;
    const disabled = this.busyId !== undefined;
    return html`<tr data-id=${e.id}>
      <th scope="row">${e.name}</th>
      <td class="muted">${typeLabel(e.type)}</td>
      <td class="muted">${formatMicros(e.trashed_at_us) ?? t("listing.unknown_date")}</td>
      <td>
        <div class="actions">
          <cs-button variant="secondary" class="restore" label=${t("trash.restore_named", { name: e.name })} ?busy=${busy} ?disabled=${disabled}
            @click=${() => void this.runRestore(e, {})}>${t("trash.restore")}</cs-button>
          <cs-button variant="ghost" class="restore-to" label=${t("trash.restore_to_named", { name: e.name })} ?disabled=${disabled}
            @click=${() => {
              this.dispatchEvent(new CustomEvent<TrashEntryDetail>("cs-restore-to", { detail: { entry: e }, bubbles: true, composed: true }));
            }}>${t("trash.restore_to")}</cs-button>
          <cs-button variant="danger" class="purge" label=${t("trash.purge_named", { name: e.name })} ?disabled=${disabled}
            @click=${() => {
              this.purgeTarget = e;
            }}>${t("trash.purge")}</cs-button>
        </div>
      </td>
    </tr>`;
  }

  private async onRenameSubmit(ev: Event): Promise<void> {
    ev.preventDefault();
    const target = this.renameTarget;
    if (!target) return;
    const name = this.newName.trim();
    if (name.length === 0) {
      this.nameError = t("trash.name_required");
      return;
    }
    this.renameTarget = undefined;
    await this.runRestore(target, { name });
  }
}

if (!customElements.get("cs-trash-view")) customElements.define("cs-trash-view", CsTrashView);

declare global {
  interface HTMLElementTagNameMap {
    "cs-trash-view": CsTrashView;
  }
}
