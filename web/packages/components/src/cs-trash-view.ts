import { CursorPager, t, type Page, type Problem, type Resource } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { LocaleController, baseStyles, formatTime, isAbort, problemOf, typeLabel } from "./shared";
import "./cs-button";
import "./cs-error-banner";
import "./cs-spinner";

/** What the caller trashed. The component knows nothing else about the backend. */
export interface TrashSource {
  fetchPage(cursor: string | undefined, signal?: AbortSignal): Promise<Page<Resource>>;
  /** Restores the entry as it was listed, in place or into `parentId`. */
  restore(entry: Resource, parentId?: string): Promise<unknown>;
}

export interface TrashEntryDetail {
  readonly entry: Resource;
}

/**
 * The caller's trash (contract M2 §7.3, §8.3): what they trashed and can still restore, paged with opaque cursors,
 * with "Restore" and "Restore to…" per row.
 * - "Restore to…" (not for a space, which has no folder) fires `cs-restore-to` (the host picks a folder, e.g. with cs-resource-picker, then calls
 *   {@link restoreTo}). It is offered again when the original folder is in the trash as well.
 * - Results are announced in a polite live region; failures show the error banner with a reload, because an entry
 *   may have changed since it was listed (`precondition_failed`).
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
    failed: { state: true },
    announcement: { state: true },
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
      .after-problem {
        align-items: center;
        margin-bottom: var(--cs-space-2);
      }
      .after-problem p {
        margin: 0;
      }
      cs-error-banner {
        margin-bottom: var(--cs-space-2);
      }
    `,
  ];

  declare source: TrashSource | undefined;
  declare label: string | undefined;
  declare state: "idle" | "loading" | "ready" | "error";
  declare items: readonly Resource[];
  declare done: boolean;
  declare problem: Problem | undefined;
  declare busyId: string | undefined;
  declare failed: Resource | undefined;
  declare announcement: string;

  private pager: CursorPager<Resource> | undefined;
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
    this.failed = undefined;
    this.announcement = "";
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

  /** Restores `entry` into `parentId` (after the host handled `cs-restore-to`). */
  async restoreTo(entry: Resource, parentId: string): Promise<void> {
    await this.runRestore(entry, parentId);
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

  private async runRestore(entry: Resource, parentId: string | undefined): Promise<void> {
    const source = this.source;
    if (!source) return;
    this.busyId = entry.id;
    this.problem = undefined;
    this.failed = undefined;
    try {
      await source.restore(entry, parentId);
      this.announcement = t("trash.restored", { name: entry.name });
      this.items = this.items.filter((i) => i.id !== entry.id);
    } catch (e) {
      this.problem = problemOf(e);
      this.failed = entry;
    } finally {
      this.busyId = undefined;
    }
  }

  private emitRestoreTo(entry: Resource): void {
    this.dispatchEvent(new CustomEvent<TrashEntryDetail>("cs-restore-to", { detail: { entry }, bubbles: true, composed: true }));
  }

  override render(): TemplateResult {
    return html`<span class="visually-hidden" role="status" aria-live="polite">${this.announcement}</span>
      ${this.problem ? this.renderProblem(this.problem) : nothing} ${this.renderBody()}`;
  }

  private renderProblem(problem: Problem): TemplateResult {
    const { failed } = this;
    // The folder it came from is in the trash as well (or gone): another place is the way out.
    const elsewhere = failed !== undefined && failed.parent_id !== null && (problem.code === "resource_trashed" || problem.code === "conflict");
    return html`<cs-error-banner .problem=${problem}></cs-error-banner>
      <div class="actions after-problem">
        ${elsewhere
          ? html`<p>${t("trash.parent_trashed", { name: failed.name })}</p>
              <cs-button variant="secondary" class="failed-restore-to" @click=${() => {
                this.emitRestoreTo(failed);
              }}>${t("trash.restore_to")}</cs-button>`
          : nothing}
        <cs-button variant="secondary" class="reload" @click=${() => void this.reload()}>${t("listing.reload")}</cs-button>
      </div>`;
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

  private renderRow(e: Resource): TemplateResult {
    const busy = this.busyId === e.id;
    const disabled = this.busyId !== undefined;
    return html`<tr data-id=${e.id}>
      <th scope="row">${e.name}</th>
      <td class="muted">${typeLabel(e.type)}</td>
      <td class="muted">${formatTime(e.trashed_at) ?? t("listing.unknown_date")}</td>
      <td>
        <div class="actions">
          <cs-button variant="secondary" class="restore" label=${t("trash.restore_named", { name: e.name })} ?busy=${busy} ?disabled=${disabled}
            @click=${() => void this.runRestore(e, undefined)}>${t("trash.restore")}</cs-button>
          ${e.parent_id === null
            ? nothing
            : html`<cs-button variant="ghost" class="restore-to" label=${t("trash.restore_to_named", { name: e.name })} ?disabled=${disabled}
            @click=${() => {
              this.emitRestoreTo(e);
            }}>${t("trash.restore_to")}</cs-button>`}
        </div>
      </td>
    </tr>`;
  }
}

if (!customElements.get("cs-trash-view")) customElements.define("cs-trash-view", CsTrashView);

declare global {
  interface HTMLElementTagNameMap {
    "cs-trash-view": CsTrashView;
  }
}
