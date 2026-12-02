// M2 shell pages (contract M2 §14, spec §14.1): navigation rail, built-in resource browser for spaces and the M2
// fixture types (`/r/{urn}`) with the share dialog, trash, link resolve (`/s/{token}`), a placeholder for "Shared
// with me" (no API route in m2.yaml yet) and application routes (`/{app-id}/…`, 404 until M5).
import "@cs/components";
import {
  LocaleController,
  formatMicros,
  problemOf,
  typeLabel,
  type CsListing,
  type CsTrashView,
  type ListingActionDetail,
  type ListingEntryDetail,
  type ListingSource,
  type PickDetail,
  type PickerSource,
  type ShareDialogSource,
  type TrashEntryDetail,
  type TrashSource,
} from "@cs/components";
import {
  isApiError,
  parseUrn,
  siblingUrn,
  t,
  type ChildEntry,
  type DirectoryClient,
  type LinkAccess,
  type LinkSession,
  type Problem,
  type Resource,
  type ResourcesClient,
  type SharingClient,
  type TrashEntry,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

/**
 * Types the built-in browser opens in M2. Contract M2 [OP-1]: the only production types are `core.*`; the fixture
 * types exist under `--dev` only (no type registry is exposed by the M2 API, so this list is configuration).
 */
export const SPACE_TYPE = "core.space";
export const FOLDER_TYPE = "devfixture.folder";
export const ITEM_TYPE = "devfixture.item";
export const CONTAINER_TYPES: readonly string[] = [SPACE_TYPE, FOLDER_TYPE];
export const BROWSABLE_TYPES: readonly string[] = [SPACE_TYPE, FOLDER_TYPE, ITEM_TYPE];

/** Shell-relative URL of a resource page. */
export function resourceHref(urn: string): string {
  return `/r/${urn}`;
}

/** Asks the shell to navigate (it owns the history). */
export interface NavigateDetail {
  readonly href: string;
}

function navigate(from: HTMLElement, href: string): void {
  from.dispatchEvent(new CustomEvent<NavigateDetail>("cs-navigate", { detail: { href }, bubbles: true, composed: true }));
}

const pageStyles = css`
  :host {
    display: block;
  }
  :focus-visible {
    outline: var(--cs-focus-ring-width) solid var(--cs-color-focus-ring);
    outline-offset: var(--cs-focus-ring-offset);
  }
  h1 {
    font-size: var(--cs-font-size-xl);
    margin: 0 0 var(--cs-space-3);
    overflow-wrap: anywhere;
  }
  a {
    color: var(--cs-color-primary);
  }
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: var(--cs-space-2);
    margin-bottom: var(--cs-space-3);
  }
  .notice {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .message {
    padding: var(--cs-space-4);
    border: 1px solid var(--cs-color-border);
    border-radius: var(--cs-radius-lg);
    background: var(--cs-color-surface);
  }
  .message h1 {
    font-size: var(--cs-font-size-lg);
  }
  dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--cs-space-1) var(--cs-space-4);
  }
  dt {
    color: var(--cs-color-text-muted);
  }
  dd {
    margin: 0;
  }
  .badge {
    display: inline-block;
    padding: 0 var(--cs-space-1);
    border: 1px solid var(--cs-color-border-strong);
    border-radius: var(--cs-radius-sm);
    font-size: var(--cs-font-size-sm);
  }
  .inherit-off {
    margin: 0 0 var(--cs-space-3);
    color: var(--cs-color-text-muted);
  }
  .dialog-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--cs-space-2);
  }
  cs-error-banner {
    margin-bottom: var(--cs-space-3);
  }
`;

// ---- navigation rail ----

/**
 * Navigation rail: the caller's spaces (`GET /api/v2/spaces`, view-filtered), "Shared with me" (placeholder until
 * the sharing API exists) and Trash. The current location is marked with aria-current="page".
 */
export class CsNavRail extends LitElement {
  static override properties = {
    resources: { attribute: false },
    current: { type: String },
    spaces: { state: true },
    nextCursor: { state: true },
    problem: { state: true },
    loading: { state: true },
  };

  static override styles = [
    pageStyles,
    css`
      nav {
        display: grid;
        gap: var(--cs-space-3);
        padding: var(--cs-space-4) var(--cs-space-3);
      }
      h2 {
        font-size: var(--cs-font-size-sm);
        color: var(--cs-color-text-muted);
        margin: 0 0 var(--cs-space-1);
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }
      ul {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        gap: 2px;
      }
      a {
        display: block;
        min-height: 24px;
        padding: var(--cs-space-1) var(--cs-space-2);
        border-radius: var(--cs-radius-sm);
        text-decoration: none;
        overflow-wrap: anywhere;
      }
      a:hover {
        text-decoration: underline;
      }
      a[aria-current="page"] {
        background: var(--cs-color-surface-raised);
        font-weight: var(--cs-font-weight-medium);
        color: var(--cs-color-text);
      }
      .muted {
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
        padding: 0 var(--cs-space-2);
        margin: 0;
      }
    `,
  ];

  declare resources: ResourcesClient | undefined;
  /** The current shell location (path + hash), to mark the current link. */
  declare current: string;
  declare spaces: readonly Resource[];
  declare nextCursor: string | null;
  declare problem: Problem | undefined;
  declare loading: boolean;

  private abort: AbortController | undefined;

  constructor() {
    super();
    this.resources = undefined;
    this.current = "";
    this.spaces = [];
    this.nextCursor = null;
    this.problem = undefined;
    this.loading = false;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("resources") && this.isConnected) void this.reload();
  }

  /** Reloads the list of spaces. */
  async reload(): Promise<void> {
    this.abort?.abort();
    this.spaces = [];
    this.nextCursor = null;
    this.problem = undefined;
    await this.loadPage(undefined);
  }

  private async loadPage(cursor: string | undefined): Promise<void> {
    const rc = this.resources;
    if (!rc) return;
    const ctl = new AbortController();
    this.abort = ctl;
    this.loading = true;
    try {
      const page = await rc.listSpaces({ ...(cursor !== undefined && { cursor }), signal: ctl.signal });
      if (ctl.signal.aborted) return;
      this.spaces = cursor === undefined ? page.items : [...this.spaces, ...page.items];
      this.nextCursor = page.next_cursor;
    } catch (e) {
      if (ctl.signal.aborted) return;
      this.problem = problemOf(e);
    } finally {
      if (this.abort === ctl) this.loading = false;
    }
  }

  override render(): TemplateResult {
    const link = (href: string, label: string): TemplateResult =>
      html`<a href=${href} aria-current=${this.isCurrent(href) ? "page" : nothing}>${label}</a>`;
    return html`<nav aria-label=${t("nav.label")}>
      <section aria-labelledby="spaces-heading">
        <h2 id="spaces-heading">${t("nav.spaces")}</h2>
        ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing}
        ${this.loading && this.spaces.length === 0 ? html`<cs-spinner label=${t("nav.spaces_loading")}></cs-spinner>` : nothing}
        ${!this.loading && !this.problem && this.spaces.length === 0 ? html`<p class="muted">${t("nav.no_spaces")}</p>` : nothing}
        <ul>
          ${this.spaces.map((s) => html`<li>${link(resourceHref(s.urn), s.name)}</li>`)}
        </ul>
        ${this.nextCursor !== null
          ? html`<cs-button variant="ghost" class="more-spaces" ?busy=${this.loading} @click=${() => void this.loadPage(this.nextCursor ?? undefined)}
              >${t("nav.more_spaces")}</cs-button
            >`
          : nothing}
      </section>
      <ul>
        <li>${link("/#/shared", t("nav.shared"))}</li>
        <li>${link("/#/trash", t("nav.trash"))}</li>
      </ul>
    </nav>`;
  }

  private isCurrent(href: string): boolean {
    const cur = this.current;
    return cur === href || cur.startsWith(`${href}/`);
  }
}

// ---- name dialog (create folder, rename) ----

/** Field-level codes shown next to the name field rather than in the banner. */
function nameFieldError(p: Problem): string | undefined {
  const codes = (p.errors ?? []).map((e) => e.code);
  if (codes.includes("name_exists")) return t("browser.name_exists");
  if (codes.includes("invalid_name")) return t("browser.invalid_name");
  return undefined;
}

// ---- resource browser ----

type LoadState = { kind: "loading" } | { kind: "ready"; resource: Resource } | { kind: "error"; problem: Problem };
type Dialog = { kind: "create" } | { kind: "rename"; target: { id: string; name: string; version?: number } } | undefined;

/**
 * Built-in browser for `/r/{urn}` (contract M2 §14): spaces and fixture folders show their children in cs-listing
 * with New folder, Rename, Move (via cs-resource-picker) and Move to trash; fixture items show their details with
 * the same actions. Other types have no application until M5. Errors follow App. D (not found, trashed, banner).
 */
export class CsResourceBrowser extends LitElement {
  static override properties = {
    resources: { attribute: false },
    sharing: { attribute: false },
    directory: { attribute: false },
    allowEmail: { type: Boolean, attribute: "allow-email" },
    shareOpen: { state: true },
    urn: { type: String },
    load: { state: true },
    selected: { state: true },
    dialog: { state: true },
    dialogName: { state: true },
    dialogError: { state: true },
    dialogProblem: { state: true },
    busy: { state: true },
    pickerOpen: { state: true },
    moving: { state: true },
    actionProblem: { state: true },
    notice: { state: true },
  };

  static override styles = [pageStyles];

  declare resources: ResourcesClient | undefined;
  /** Sharing API (contract M2 §8); without it the Share action is not offered. */
  declare sharing: SharingClient | undefined;
  /** Directory API for the people picker (§10). */
  declare directory: DirectoryClient | undefined;
  /**
   * Offer email addresses in the people picker. The M2 API exposes the tenant's `external_sharing` policy only to
   * administrators, so the shell offers them and the server answers the uniform result (§8.2 [R14]).
   */
  declare allowEmail: boolean;
  declare shareOpen: boolean;
  declare urn: string;
  declare load: LoadState;
  declare selected: ChildEntry | undefined;
  declare dialog: Dialog;
  declare dialogName: string;
  declare dialogError: string | undefined;
  declare dialogProblem: Problem | undefined;
  declare busy: boolean;
  declare pickerOpen: boolean;
  declare moving: { id: string; name: string; version?: number } | undefined;
  declare actionProblem: Problem | undefined;
  declare notice: string;

  private abort: AbortController | undefined;
  private listingSource: ListingSource | undefined;
  private pickerSource: PickerSource | undefined;

  constructor() {
    super();
    this.resources = undefined;
    this.sharing = undefined;
    this.directory = undefined;
    this.allowEmail = true;
    this.shareOpen = false;
    this.urn = "";
    this.load = { kind: "loading" };
    this.selected = undefined;
    this.dialog = undefined;
    this.dialogName = "";
    this.dialogError = undefined;
    this.dialogProblem = undefined;
    this.busy = false;
    this.pickerOpen = false;
    this.moving = undefined;
    this.actionProblem = undefined;
    this.notice = "";
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("resources")) this.pickerSource = this.resources ? pickerSourceFor(this.resources) : undefined;
    if ((changed.has("urn") || changed.has("resources")) && this.isConnected) void this.reload();
  }

  /** Loads the resource named by `urn`. Resolves when rendered. */
  async reload(): Promise<void> {
    this.abort?.abort();
    const rc = this.resources;
    this.selected = undefined;
    this.actionProblem = undefined;
    if (!rc) return;
    if (!parseUrn(this.urn)) {
      // A malformed URN cannot name anything: the same "not found" as the API (D.3), without a request.
      this.load = { kind: "error", problem: { type: "about:blank", title: "not_found", status: 404, code: "not_found", retryable: false } };
      return;
    }
    const ctl = new AbortController();
    this.abort = ctl;
    this.load = { kind: "loading" };
    try {
      const resource = await rc.getResource(this.urn, { signal: ctl.signal });
      if (ctl.signal.aborted) return;
      this.listingSource = { fetchPage: (order, cursor, signal) => rc.listChildren(resource.id, { order, ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }) };
      this.load = { kind: "ready", resource };
    } catch (e) {
      if (ctl.signal.aborted) return;
      this.load = { kind: "error", problem: problemOf(e) };
    }
    await this.updateComplete;
  }

  override render(): TemplateResult {
    const r = this.load.kind === "ready" ? this.load.resource : undefined;
    return html`<p class="notice" role="status" aria-live="polite">${this.notice}</p>
      ${this.renderBody()} ${this.renderDialog()}
      ${r && this.sharing
        ? html`<cs-share-dialog
            resource-name=${r.name}
            ?open=${this.shareOpen}
            ?allow-email=${this.allowEmail}
            ?can-inherit=${r.parent_id !== null}
            .source=${this.shareSource(r)}
            .linkHref=${linkHref}
            @cs-close=${this.onShareClose}
          ></cs-share-dialog>`
        : nothing}
      <cs-resource-picker
        heading=${t("browser.move_heading", { name: this.moving?.name ?? "" })}
        ?open=${this.pickerOpen}
        .source=${this.pickerSource}
        .containerTypes=${CONTAINER_TYPES}
        .excludeIds=${this.moving ? [this.moving.id] : []}
        @cs-pick=${this.onPick}
        @cs-close=${() => {
          this.pickerOpen = false;
        }}
      ></cs-resource-picker>`;
  }

  private renderBody(): TemplateResult {
    const load = this.load;
    if (load.kind === "loading") return html`<cs-spinner label=${t("browser.loading")}></cs-spinner>`;
    if (load.kind === "error") return this.renderError(load.problem);
    const r = load.resource;
    if (!BROWSABLE_TYPES.includes(r.type)) {
      return html`<section class="message"><h1>${r.name}</h1><p>${t("browser.no_app", { type: typeLabel(r.type) })}</p></section>`;
    }
    const container = CONTAINER_TYPES.includes(r.type);
    return html`<h1>${r.name}</h1>
      ${r.inherit ? nothing : html`<p class="inherit-off" data-inherit="off"><span class="badge">${t("browser.inherit_off")}</span> ${t("browser.inherit_off_body")}</p>`}
      ${r.parent_id !== null
        ? html`<p><cs-button variant="ghost" class="up" @click=${() => void this.goUp(r)}>${t("browser.up")}</cs-button></p>`
        : nothing}
      ${this.actionProblem ? html`<cs-error-banner dismissible .problem=${this.actionProblem}></cs-error-banner>` : nothing}
      ${container ? this.renderContainer(r) : this.renderItem(r)}`;
  }

  private renderError(problem: Problem): TemplateResult {
    if (problem.code === "not_found") {
      return html`<section class="message" data-state="not-found"><h1>${t("browser.not_found_title")}</h1><p>${t("browser.not_found_body")}</p></section>`;
    }
    if (problem.code === "resource_trashed") {
      return html`<section class="message" data-state="trashed">
        <h1>${t("browser.trashed_title")}</h1>
        <p>${t("browser.trashed_body")}</p>
        <p><a href="/#/trash">${t("browser.open_trash")}</a></p>
      </section>`;
    }
    return html`<cs-error-banner .problem=${problem}></cs-error-banner>
      <cs-button class="retry" @click=${() => void this.reload()}>${t("browser.retry")}</cs-button>`;
  }

  private renderContainer(r: Resource): TemplateResult {
    const sel = this.selected;
    return html`<div class="toolbar" role="toolbar" aria-label=${t("browser.actions")}>
        <cs-button variant="primary" class="new-folder" @click=${this.openCreate}>${t("browser.new_folder")}</cs-button>
        <cs-button class="rename" ?disabled=${!sel} @click=${() => {
          if (sel) this.openRename(sel);
        }}>${t("browser.rename")}</cs-button>
        <cs-button class="move" ?disabled=${!sel} @click=${() => {
          if (sel) this.openMove(sel);
        }}>${t("browser.move")}</cs-button>
        <cs-button variant="danger" class="trash" ?disabled=${!sel} @click=${() => {
          if (sel) void this.trash(sel);
        }}>${t("browser.trash")}</cs-button>
        ${this.renderShareButton()}
      </div>
      <cs-listing
        label=${t("browser.contents", { name: r.name })}
        .source=${this.listingSource}
        @cs-select=${(e: CustomEvent<ListingEntryDetail>) => {
          this.selected = e.detail.entry;
        }}
        @cs-open=${(e: CustomEvent<ListingEntryDetail>) => {
          this.open(r, e.detail.entry);
        }}
        @cs-entry-action=${(e: CustomEvent<ListingActionDetail>) => {
          if (e.detail.action === "rename") this.openRename(e.detail.entry);
          else void this.trash(e.detail.entry);
        }}
      ></cs-listing>`;
  }

  private renderItem(r: Resource): TemplateResult {
    const self = { id: r.id, name: r.name, version: r.version };
    return html`<div class="toolbar" role="toolbar" aria-label=${t("browser.actions")}>
        <cs-button class="rename" @click=${() => {
          this.openRename(self);
        }}>${t("browser.rename")}</cs-button>
        <cs-button class="move" @click=${() => {
          this.openMove(self);
        }}>${t("browser.move")}</cs-button>
        <cs-button variant="danger" class="trash" @click=${() => void this.trash(self)}>${t("browser.trash")}</cs-button>
        ${this.renderShareButton()}
      </div>
      <dl>
        <dt>${t("browser.type")}</dt>
        <dd>${typeLabel(r.type)}</dd>
        <dt>${t("browser.modified")}</dt>
        <dd>${formatMicros(r.modified_at_us) ?? t("listing.unknown_date")}</dd>
        <dt>${t("browser.version")}</dt>
        <dd>${r.version}</dd>
      </dl>`;
  }

  private renderShareButton(): TemplateResult | typeof nothing {
    if (!this.sharing) return nothing;
    return html`<cs-button class="share" aria-haspopup="dialog" @click=${() => {
      this.shareOpen = true;
    }}>${t("browser.share")}</cs-button>`;
  }

  private shareSourceCache: { id: string; source: ShareDialogSource } | undefined;

  /** The share dialog's operations, bound to the open resource (one object per resource, so the dialog keeps it). */
  private shareSource(r: Resource): ShareDialogSource | undefined {
    const sharing = this.sharing;
    if (!sharing) return undefined;
    if (this.shareSourceCache?.id !== r.id) this.shareSourceCache = { id: r.id, source: shareSourceFor(sharing, this.directory, r.id) };
    return this.shareSourceCache.source;
  }

  private readonly onShareClose = (): void => {
    this.shareOpen = false;
    // Inheritance may have changed (6.5-5: the indicator shows the server's state).
    void this.refreshCurrent();
  };

  private openId(): string | undefined {
    return this.load.kind === "ready" ? this.load.resource.id : undefined;
  }

  private async refreshCurrent(): Promise<void> {
    const rc = this.resources;
    if (!rc || this.load.kind !== "ready") return;
    try {
      const resource = await rc.getResource(this.load.resource.id);
      // The page may have moved on while the request was in flight.
      if (this.openId() === resource.id) this.load = { kind: "ready", resource };
    } catch {
      // The next navigation shows any error; the page keeps what it has.
    }
  }

  private renderDialog(): TemplateResult {
    const d = this.dialog;
    const heading = d?.kind === "create" ? t("browser.new_folder_heading") : t("browser.rename_heading");
    return html`<cs-dialog heading=${heading} ?open=${d !== undefined} @cs-close=${() => {
      this.dialog = undefined;
    }}>
      ${this.dialogProblem ? html`<cs-error-banner .problem=${this.dialogProblem}></cs-error-banner>` : nothing}
      <cs-text-field class="name-field" label=${t("browser.name")} required .value=${this.dialogName} .error=${this.dialogError}
        @input=${(e: Event) => {
          this.dialogName = (e.target as HTMLInputElement).value;
        }}
        @keydown=${(e: KeyboardEvent) => {
          if (e.key === "Enter") void this.submitDialog();
        }}></cs-text-field>
      <div class="dialog-actions" slot="footer">
        <cs-button @click=${() => {
          this.dialog = undefined;
        }}>${t("browser.cancel")}</cs-button>
        <cs-button variant="primary" class="submit" ?busy=${this.busy} @click=${() => void this.submitDialog()}
          >${d?.kind === "create" ? t("browser.create") : t("browser.save")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  private readonly openCreate = (): void => {
    this.dialog = { kind: "create" };
    this.dialogName = "";
    this.dialogError = undefined;
    this.dialogProblem = undefined;
  };

  private openRename(target: { id: string; name: string; version?: number }): void {
    this.dialog = { kind: "rename", target };
    this.dialogName = target.name;
    this.dialogError = undefined;
    this.dialogProblem = undefined;
  }

  private openMove(target: { id: string; name: string; version?: number }): void {
    this.moving = target;
    this.actionProblem = undefined;
    this.pickerOpen = true;
  }

  /** Submits the create-folder or rename dialog. */
  async submitDialog(): Promise<void> {
    const d = this.dialog;
    const rc = this.resources;
    if (!d || !rc || this.load.kind !== "ready" || this.busy) return;
    const name = this.dialogName.trim();
    if (name.length === 0) {
      this.dialogError = t("browser.name_required");
      return;
    }
    const parent = this.load.resource;
    this.busy = true;
    this.dialogError = undefined;
    this.dialogProblem = undefined;
    try {
      if (d.kind === "create") {
        await rc.createResource({ type: FOLDER_TYPE, parent: parent.id, name });
        this.notice = t("browser.created", { name });
      } else {
        const updated = await rc.rename(d.target.id, name, d.target.version !== undefined ? { ifVersion: d.target.version } : {});
        this.notice = t("browser.renamed", { name });
        if (updated.id === parent.id) this.load = { kind: "ready", resource: updated };
      }
      this.dialog = undefined;
      await this.refreshListing();
    } catch (e) {
      const p = problemOf(e);
      const field = nameFieldError(p);
      if (field !== undefined) this.dialogError = field;
      else this.dialogProblem = p;
    } finally {
      this.busy = false;
    }
  }

  private readonly onPick = async (e: CustomEvent<PickDetail>): Promise<void> => {
    const target = this.moving;
    const rc = this.resources;
    this.pickerOpen = false;
    if (!target || !rc) return;
    const dest = e.detail.entry;
    try {
      await rc.move(target.id, dest.id, target.version !== undefined ? { ifVersion: target.version } : {});
      this.notice = t("browser.moved", { name: target.name, dest: dest.name });
      this.moving = undefined;
      if (this.load.kind === "ready" && this.load.resource.id === target.id) await this.reload();
      else await this.refreshListing();
    } catch (err) {
      this.actionProblem = problemOf(err);
    }
  };

  private async trash(target: { id: string; name: string; version?: number }): Promise<void> {
    const rc = this.resources;
    if (!rc || this.load.kind !== "ready") return;
    this.actionProblem = undefined;
    const current = this.load.resource;
    try {
      await rc.trash(target.id, target.version !== undefined ? { ifVersion: target.version } : {});
      this.notice = t("browser.trashed", { name: target.name });
      if (target.id === current.id) await this.goUp(current);
      else await this.refreshListing();
    } catch (e) {
      this.actionProblem = problemOf(e);
    }
  }

  private async refreshListing(): Promise<void> {
    this.selected = undefined;
    await this.updateComplete;
    await this.renderRoot.querySelector<CsListing>("cs-listing")?.reload();
  }

  private open(parent: Resource, entry: ChildEntry): void {
    const urn = siblingUrn(parent.urn, entry.type, entry.id);
    if (urn !== undefined) navigate(this, resourceHref(urn));
  }

  /** Opens the parent: the listing gives only IDs, so its URN is read from the API. */
  private async goUp(r: Resource): Promise<void> {
    const rc = this.resources;
    if (!rc || r.parent_id === null) return;
    try {
      const parent = await rc.getResource(r.parent_id);
      navigate(this, resourceHref(parent.urn));
    } catch (e) {
      this.actionProblem = problemOf(e);
    }
  }
}

/** The shareable address of a link token: the shell's `/s/{token}` route (§14.1). */
export function linkHref(token: string): string {
  return `${location.origin}/s/${encodeURIComponent(token)}`;
}

/** Share dialog operations for one resource, from the sharing and directory APIs. */
export function shareSourceFor(sharing: SharingClient, directory: DirectoryClient | undefined, id: string): ShareDialogSource {
  const sig = (signal: AbortSignal | undefined): { signal?: AbortSignal } => (signal !== undefined ? { signal } : {});
  return {
    listShares: (signal) => sharing.listShares(id, sig(signal)),
    createShare: (input) => sharing.createShare(id, input),
    updateShare: (shareId, input) => sharing.updateShare(id, shareId, input),
    revokeShare: (shareId) => sharing.revokeShare(id, shareId),
    resendInvite: (shareId) => sharing.resendInvite(id, shareId),
    setInheritance: (inherit) => sharing.setInheritance(id, inherit),
    listLinks: (signal) => sharing.listLinks(id, sig(signal)),
    createLink: (input) => sharing.createLink(id, input),
    updateLink: (linkId, input) => sharing.updateLink(id, linkId, input),
    revokeLink: (linkId) => sharing.revokeLink(id, linkId),
    people: {
      searchUsers: (q, signal) => (directory ? directory.searchUsers(q, sig(signal)) : Promise.resolve({ items: [], next_cursor: null })),
      searchGroups: (q, signal) => (directory ? directory.searchGroups(q, sig(signal)) : Promise.resolve({ items: [], next_cursor: null })),
    },
    ...(directory !== undefined && { describeUser: (userId: string, signal?: AbortSignal) => directory.getUser(userId, sig(signal)) }),
  };
}

/** Picker entries from the resource API: spaces, then children (both view-filtered by the server). */
export function pickerSourceFor(rc: ResourcesClient): PickerSource {
  return {
    listSpaces: (cursor, signal) => rc.listSpaces({ ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }),
    listChildren: (id, cursor, signal) => rc.listChildren(id, { ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }),
  };
}

/** Trash operations of one space, from the resource API. */
export function trashSourceFor(rc: ResourcesClient, spaceId: string): TrashSource {
  return {
    fetchPage: (cursor, signal) => rc.listTrash(spaceId, { ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }),
    restore: (id, input) => rc.restore(id, input),
    purge: (id) => rc.purge(id),
  };
}

// ---- trash page ----

/** Trash (`#/trash`): choose a space, then its cs-trash-view. "Restore to…" opens the resource picker. */
export class CsTrashPage extends LitElement {
  static override properties = {
    resources: { attribute: false },
    spaces: { state: true },
    spaceId: { state: true },
    problem: { state: true },
    restoring: { state: true },
  };

  static override styles = [
    pageStyles,
    css`
      .space {
        display: flex;
        align-items: center;
        gap: var(--cs-space-2);
        margin-bottom: var(--cs-space-3);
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
    `,
  ];

  declare resources: ResourcesClient | undefined;
  declare spaces: readonly Resource[] | undefined;
  declare spaceId: string | undefined;
  declare problem: Problem | undefined;
  declare restoring: TrashEntry | undefined;

  private source: TrashSource | undefined;
  private pickerSource: PickerSource | undefined;

  constructor() {
    super();
    this.resources = undefined;
    this.spaces = undefined;
    this.spaceId = undefined;
    this.problem = undefined;
    this.restoring = undefined;
    new LocaleController(this);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("resources")) {
      this.pickerSource = this.resources ? pickerSourceFor(this.resources) : undefined;
      if (this.isConnected) void this.loadSpaces();
    }
    if (changed.has("spaceId") || changed.has("resources")) {
      this.source = this.resources && this.spaceId !== undefined ? trashSourceFor(this.resources, this.spaceId) : undefined;
    }
  }

  /** Loads the spaces (first page; the trash is per space). */
  async loadSpaces(): Promise<void> {
    const rc = this.resources;
    if (!rc) return;
    this.problem = undefined;
    try {
      const page = await rc.listSpaces({ pageSize: 200 });
      this.spaces = page.items;
      this.spaceId ??= page.items[0]?.id;
    } catch (e) {
      this.problem = problemOf(e);
      this.spaces = [];
    }
    await this.updateComplete;
  }

  override render(): TemplateResult {
    const spaces = this.spaces;
    const current = spaces?.find((s) => s.id === this.spaceId);
    return html`<h1>${t("nav.trash")}</h1>
      ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing}
      ${spaces === undefined
        ? html`<cs-spinner label=${t("nav.spaces_loading")}></cs-spinner>`
        : spaces.length === 0
          ? html`<p>${t("nav.no_spaces")}</p>`
          : html`<div class="space">
                <label for="space">${t("trash_page.space")}</label>
                <select id="space" @change=${(e: Event) => {
                  this.spaceId = (e.target as HTMLSelectElement).value;
                }}>
                  ${spaces.map((s) => html`<option value=${s.id} ?selected=${s.id === this.spaceId}>${s.name}</option>`)}
                </select>
              </div>
              <cs-trash-view label=${t("trash_page.caption", { name: current?.name ?? "" })} .source=${this.source}
                @cs-restore-to=${(e: CustomEvent<TrashEntryDetail>) => {
                  this.restoring = e.detail.entry;
                }}></cs-trash-view>`}
      <cs-resource-picker heading=${t("trash_page.restore_heading", { name: this.restoring?.name ?? "" })} ?open=${this.restoring !== undefined}
        .source=${this.pickerSource} .containerTypes=${CONTAINER_TYPES} .excludeIds=${this.restoring ? [this.restoring.id] : []}
        @cs-pick=${(e: CustomEvent<PickDetail>) => {
          const entry = this.restoring;
          this.restoring = undefined;
          if (entry) void this.renderRoot.querySelector<CsTrashView>("cs-trash-view")?.restoreTo(entry, e.detail.entry.id);
        }}
        @cs-close=${() => {
          this.restoring = undefined;
        }}></cs-resource-picker>`;
  }
}

// ---- placeholders ----

/** "Shared with me" until the sharing API (contract M2 §7.4 `GET /api/v2/shared-with-me`, §8) is available. */
export class CsSharedPage extends LitElement {
  static override styles = [pageStyles];
  constructor() {
    super();
    new LocaleController(this);
  }
  override render(): TemplateResult {
    return html`<section class="message"><h1>${t("nav.shared")}</h1><p>${t("shared.placeholder")}</p></section>`;
  }
}

type LinkState =
  | { kind: "resolving" }
  | { kind: "unavailable" }
  | { kind: "error"; problem: Problem }
  | { kind: "ready"; access: LinkAccess; resource: Resource; path: readonly Resource[] };

/**
 * `/s/{token}` (contract M2 §8.3, §14.1): resolves the link client-side and opens the shared resource with the link
 * token, never with the user's own credentials.
 * - Unknown, revoked, expired, suspended and wrong-password links answer the same `not_found`, so they all show ONE
 *   generic "link not available" page. That page also offers the password field: the API never says that a link has
 *   a password (enumeration resistance), so asking only after a refusal is the only honest prompt.
 * - Other failures (`rate_limited`, `unavailable`) show the error banner with a retry.
 * - The link token lives only in the LinkSession's memory; leaving the page forgets it, as does signing out.
 * - The shared resource is shown read-only: details, and for containers the children (opened in place, within the
 *   link's scope).
 */
export class CsLinkPage extends LitElement {
  static override properties = {
    links: { attribute: false },
    token: { type: String },
    signedIn: { type: Boolean, attribute: "signed-in" },
    state: { state: true },
    password: { state: true },
    busy: { state: true },
  };

  static override styles = [
    pageStyles,
    css`
      form {
        display: grid;
        gap: var(--cs-space-2);
        max-width: 24rem;
      }
    `,
  ];

  declare links: LinkSession | undefined;
  declare token: string;
  declare signedIn: boolean;
  declare state: LinkState;
  declare password: string;
  declare busy: boolean;

  private listingSource: ListingSource | undefined;
  private attempt = 0;

  constructor() {
    super();
    this.links = undefined;
    this.token = "";
    this.signedIn = false;
    this.state = { kind: "resolving" };
    this.password = "";
    this.busy = false;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    // Leaving the link page drops its token (it is never needed elsewhere).
    this.attempt++;
    this.links?.clear();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if ((changed.has("token") || changed.has("links")) && this.isConnected) void this.resolve(undefined);
  }

  /** Resolves the link (with a password when given) and opens its resource. Resolves when rendered. */
  async resolve(password: string | undefined): Promise<void> {
    const links = this.links;
    const token = this.token;
    if (!links || token.length === 0) {
      this.state = { kind: "unavailable" };
      return;
    }
    const attempt = ++this.attempt;
    this.busy = true;
    if (password === undefined) this.state = { kind: "resolving" };
    try {
      const access = await links.resolve(token, password);
      const resource = await access.resources.getResource(access.resourceId);
      if (attempt !== this.attempt) return;
      this.password = "";
      this.open(access, resource, []);
    } catch (e) {
      if (attempt !== this.attempt) return;
      const p = problemOf(e);
      // not_found (and an expired link token on its first use) all read as "not available": one page for every case.
      this.state = !isApiError(e) || p.code === "not_found" || p.code === "unauthenticated" ? { kind: "unavailable" } : { kind: "error", problem: p };
    } finally {
      if (attempt === this.attempt) this.busy = false;
    }
    await this.updateComplete;
  }

  private open(access: LinkAccess, resource: Resource, path: readonly Resource[]): void {
    const rc = access.resources;
    this.listingSource = CONTAINER_TYPES.includes(resource.type)
      ? { fetchPage: (order, cursor, signal) => rc.listChildren(resource.id, { order, ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }) }
      : undefined;
    this.state = { kind: "ready", access, resource, path };
  }

  private async openChild(entry: ChildEntry): Promise<void> {
    const st = this.state;
    if (st.kind !== "ready") return;
    try {
      const child = await st.access.resources.getResource(entry.id);
      this.open(st.access, child, [...st.path, st.resource]);
    } catch (e) {
      const p = problemOf(e);
      this.state = p.code === "not_found" || p.code === "unauthenticated" ? { kind: "unavailable" } : { kind: "error", problem: p };
    }
  }

  override render(): TemplateResult {
    const st = this.state;
    switch (st.kind) {
      case "resolving":
        return html`<cs-spinner label=${t("link.opening")}></cs-spinner>`;
      case "unavailable":
        return this.renderUnavailable();
      case "error":
        return html`<section class="message" data-state="link-error">
          <h1>${t("link.heading")}</h1>
          <cs-error-banner .problem=${st.problem}></cs-error-banner>
          <cs-button class="retry" @click=${() => void this.resolve(undefined)}>${t("browser.retry")}</cs-button>
        </section>`;
      case "ready":
        return this.renderReady(st.access, st.resource, st.path);
    }
  }

  private renderUnavailable(): TemplateResult {
    return html`<section class="message" data-state="link-unavailable">
      <h1>${t("link.unavailable_title")}</h1>
      <p>${t("link.unavailable_body")}</p>
      <form @submit=${(e: Event) => {
        e.preventDefault();
        void this.submitPassword();
      }}>
        <cs-text-field class="link-password" type="password" autocomplete="current-password" label=${t("link.password")} description=${t("link.password_hint")}
          .value=${this.password} @input=${(e: Event) => {
            this.password = (e.target as HTMLInputElement).value;
          }} @keydown=${(e: KeyboardEvent) => {
            if (e.key === "Enter") void this.submitPassword();
          }}></cs-text-field>
        <cs-button variant="primary" class="open-link" ?busy=${this.busy} @click=${() => void this.submitPassword()}>${t("link.open")}</cs-button>
      </form>
      ${this.signedIn ? nothing : html`<p class="sign-in-hint">${t("link.sign_in_hint")} <a href="/#/sign-in">${t("auth.signin_link")}</a></p>`}
    </section>`;
  }

  private async submitPassword(): Promise<void> {
    if (this.busy || this.password.length === 0) return;
    await this.resolve(this.password);
  }

  private renderReady(access: LinkAccess, r: Resource, path: readonly Resource[]): TemplateResult {
    const container = CONTAINER_TYPES.includes(r.type);
    const parent = path[path.length - 1];
    return html`<p class="link-scope">${t("link.shared_with_you", { role: t(`share.role_${access.role}`) })}</p>
      <h1>${r.name}</h1>
      ${parent
        ? html`<p><cs-button variant="ghost" class="up" @click=${() => {
            this.open(access, parent, path.slice(0, -1));
          }}>${t("browser.up")}</cs-button></p>`
        : nothing}
      ${container
        ? html`<cs-listing label=${t("browser.contents", { name: r.name })} .source=${this.listingSource}
            @cs-open=${(e: CustomEvent<ListingEntryDetail>) => void this.openChild(e.detail.entry)}></cs-listing>`
        : html`<dl>
            <dt>${t("browser.type")}</dt>
            <dd>${typeLabel(r.type)}</dd>
            <dt>${t("browser.modified")}</dt>
            <dd>${formatMicros(r.modified_at_us) ?? t("listing.unknown_date")}</dd>
          </dl>`}`;
  }
}

/** `/{app-id}/…`: reserved for applications; 404 until M5. */
export class CsAppNotFound extends LitElement {
  static override properties = { appId: { type: String, attribute: "app-id" } };
  static override styles = [pageStyles];
  declare appId: string;
  constructor() {
    super();
    this.appId = "";
    new LocaleController(this);
  }
  override render(): TemplateResult {
    return html`<section class="message" data-state="app-not-found">
      <h1>${t("app404.heading")}</h1>
      <p>${t("app404.body", { app: this.appId })}</p>
      <p><a href="/">${t("app404.home")}</a></p>
    </section>`;
  }
}

for (const [tag, ctor] of [
  ["cs-nav-rail", CsNavRail],
  ["cs-resource-browser", CsResourceBrowser],
  ["cs-trash-page", CsTrashPage],
  ["cs-shared-page", CsSharedPage],
  ["cs-link-page", CsLinkPage],
  ["cs-app-not-found", CsAppNotFound],
] as const) {
  if (!customElements.get(tag)) customElements.define(tag, ctor);
}

declare global {
  interface HTMLElementTagNameMap {
    "cs-nav-rail": CsNavRail;
    "cs-resource-browser": CsResourceBrowser;
    "cs-trash-page": CsTrashPage;
    "cs-shared-page": CsSharedPage;
    "cs-link-page": CsLinkPage;
    "cs-app-not-found": CsAppNotFound;
  }
}
