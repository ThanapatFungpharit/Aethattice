// M2 shell pages (contract M2 §10, spec §14.1): navigation rail, the built-in browser for spaces, folders and files
// (`/r/{urn}`) with sharing, moving and space rules, the trash, and application routes (`/{app-id}/…`, 404 until M5).
import "@cs/components";
import {
  LocaleController,
  formatTime,
  isAbort,
  problemOf,
  reasonOf,
  typeLabel,
  type CsListing,
  type CsTrashView,
  type ListingActionDetail,
  type ListingEntryDetail,
  type ListingSelectDetail,
  type ListingSource,
  type PickDetail,
  type PickerSource,
  type ShareDialogSource,
  type TrashEntryDetail,
  type TrashSource,
} from "@cs/components";
import {
  BULK_MOVE_MAX,
  RetryKey,
  can,
  parseUrn,
  problemMessageKeys,
  synthesizeProblem,
  t,
  type DirectoryClient,
  type OperationProgress,
  type Permission,
  type Problem,
  type Resource,
  type ResourcesClient,
  type SharingClient,
  type Space,
  type SpacePolicy,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import {
  BROWSABLE_TYPES,
  CONTAINER_TYPES,
  FOLDER_TYPE,
  SPACE_TYPE,
  displayName,
  navigate,
  pickerSourceFor,
  resourceHref,
  resourcePageStyles,
  spaceName,
} from "./resource-common";
import type { StepUpRunner } from "./security-pages";

/** Told to the shell when the list of spaces may have changed. */
function spacesChanged(from: HTMLElement): void {
  from.dispatchEvent(new CustomEvent("cs-spaces-changed", { bubbles: true, composed: true }));
}

/** Runs a creation with one Idempotency-Key for as long as its outcome is open. */
async function withKey<T>(key: RetryKey, input: unknown, run: (idempotencyKey: string) => Promise<T>): Promise<T> {
  try {
    const r = await run(key.for(input));
    key.settle();
    return r;
  } catch (e) {
    key.settle(e);
    throw e;
  }
}

// ---- navigation rail ----

/** Navigation rail: the caller's spaces, the trash and, for administrators, the administration pages. */
export class CsNavRail extends LitElement {
  static override properties = {
    resources: { attribute: false },
    current: { type: String },
    admin: { type: Boolean },
    spaces: { state: true },
    nextCursor: { state: true },
    problem: { state: true },
    loading: { state: true },
    creating: { state: true },
  };

  static override styles = [
    resourcePageStyles,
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
  /** Offers the administration pages (the caller holds `admin_read`). */
  declare admin: boolean;
  declare spaces: readonly Space[];
  declare nextCursor: string | null;
  declare problem: Problem | undefined;
  declare loading: boolean;
  declare creating: boolean;

  private abort: AbortController | undefined;
  private readonly key = new RetryKey();

  constructor() {
    super();
    this.resources = undefined;
    this.current = "";
    this.admin = false;
    this.spaces = [];
    this.nextCursor = null;
    this.problem = undefined;
    this.loading = false;
    this.creating = false;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("resources") && this.isConnected) void this.reload();
  }

  /** Reads the list of spaces again. The old one stays until the new one is there. */
  async reload(): Promise<void> {
    this.problem = undefined;
    await this.loadPage(undefined);
  }

  private async loadPage(cursor: string | undefined): Promise<void> {
    const rc = this.resources;
    if (!rc) return;
    this.abort?.abort();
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

  private readonly createSpace = async (name: string): Promise<void> => {
    const rc = this.resources;
    if (!rc) return;
    const space = await withKey(this.key, name, (idempotencyKey) => rc.createSpace(name, { idempotencyKey }));
    void this.reload();
    navigate(this, resourceHref(space.urn));
  };

  override render(): TemplateResult {
    const link = (href: string, label: string): TemplateResult => html`<a href=${href} aria-current=${this.isCurrent(href) ? "page" : nothing}>${label}</a>`;
    return html`<nav aria-label=${t("nav.label")}>
        <section aria-labelledby="spaces-heading">
          <h2 id="spaces-heading">${t("nav.spaces")}</h2>
          ${this.problem
            ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
                <cs-button class="retry" @click=${() => void this.reload()}>${t("listing.retry")}</cs-button>`
            : nothing}
          ${this.loading && this.spaces.length === 0 ? html`<cs-spinner label=${t("nav.spaces_loading")}></cs-spinner>` : nothing}
          ${!this.loading && !this.problem && this.spaces.length === 0 ? html`<p class="muted">${t("nav.no_spaces")}</p>` : nothing}
          <ul class="spaces">
            ${this.spaces.map((s) => html`<li>${link(resourceHref(s.urn), spaceName(s))}</li>`)}
          </ul>
          ${this.nextCursor !== null
            ? html`<cs-button variant="ghost" class="more-spaces" ?busy=${this.loading} @click=${() => void this.loadPage(this.nextCursor ?? undefined)}
                >${t("nav.more_spaces")}</cs-button
              >`
            : nothing}
          <cs-button variant="ghost" class="new-space" aria-haspopup="dialog" @click=${() => {
            this.creating = true;
          }}>${t("nav.new_space")}</cs-button>
        </section>
        <ul>
          <li>${link("/#/trash", t("nav.trash"))}</li>
        </ul>
        ${this.admin
          ? html`<section aria-labelledby="admin-heading">
              <h2 id="admin-heading">${t("nav.admin")}</h2>
              <ul class="admin">
                ${(["users", "groups", "roles", "policy"] as const).map((p) => html`<li>${link(`/#/admin/${p}`, t(`nav.admin_${p}`))}</li>`)}
              </ul>
            </section>`
          : nothing}
      </nav>
      <cs-name-dialog heading=${t("nav.new_space")} submit-label=${t("browser.create")} ?open=${this.creating} .run=${this.createSpace}
        @cs-close=${() => {
          this.creating = false;
        }}></cs-name-dialog>`;
  }

  private isCurrent(href: string): boolean {
    return this.current === href || this.current.startsWith(`${href}/`);
  }
}

// ---- sharing ----

/** The share dialog's operations for one resource. Changes run through the shell's step-up. */
export function shareSourceFor(resources: ResourcesClient, sharing: SharingClient, directory: DirectoryClient, id: string, run: StepUpRunner): ShareDialogSource {
  const opts = (signal: AbortSignal | undefined): { signal?: AbortSignal } => (signal !== undefined ? { signal } : {});
  return {
    getResource: (signal) => resources.getResource(id, opts(signal)),
    listShares: (signal) => sharing.activeShares(id, signal),
    createShare: (input, idempotencyKey) => run(() => sharing.createShare(id, input, { idempotencyKey })),
    updateShare: (shareId, role) => run(() => sharing.updateShare(id, shareId, role)),
    revokeShare: (shareId) => run(() => sharing.revokeShare(id, shareId)),
    setInheritance: (inherit, version) => run(() => sharing.setInheritance(id, inherit, version)),
    listLinks: (signal) => sharing.listLinkShares(id, opts(signal)),
    createLink: (input, idempotencyKey) => run(() => sharing.createLinkShare(id, input, { idempotencyKey })),
    revokeLink: (linkShareId) => run(() => sharing.revokeLinkShare(id, linkShareId)),
    people: {
      searchUsers: (q, signal) => directory.listUsers({ q, pageSize: 10, ...opts(signal) }),
      searchGroups: (q, signal) => directory.listGroups({ q, pageSize: 10, ...opts(signal) }),
    },
    describe: (subjects, signal) => directory.describe(subjects, signal),
  };
}

// ---- space rules ----

/** Whether items may be moved into and out of a space (contract M2 §7.4), for its owners. */
export class CsSpacePolicyDialog extends LitElement {
  static override properties = {
    open: { type: Boolean, reflect: true },
    resources: { attribute: false },
    spaceId: { type: String, attribute: "space-id" },
    policy: { state: true },
    movesIn: { state: true },
    movesOut: { state: true },
    problem: { state: true },
    busy: { state: true },
  };

  static override styles = [resourcePageStyles];

  declare open: boolean;
  declare resources: ResourcesClient | undefined;
  declare spaceId: string;
  declare policy: SpacePolicy | undefined;
  declare movesIn: boolean;
  declare movesOut: boolean;
  declare problem: Problem | undefined;
  declare busy: boolean;

  constructor() {
    super();
    this.open = false;
    this.resources = undefined;
    this.spaceId = "";
    this.policy = undefined;
    this.movesIn = true;
    this.movesOut = true;
    this.problem = undefined;
    this.busy = false;
    new LocaleController(this);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("open") && this.open) void this.load();
  }

  async load(): Promise<void> {
    this.policy = undefined;
    this.problem = undefined;
    try {
      const policy = await this.resources?.getSpacePolicy(this.spaceId);
      this.policy = policy;
      this.movesIn = policy?.moves_in === "allow";
      this.movesOut = policy?.moves_out === "allow";
    } catch (e) {
      this.problem = problemOf(e);
    }
    await this.updateComplete;
  }

  async save(): Promise<void> {
    const { policy, resources } = this;
    if (!policy || !resources || this.busy) return;
    this.busy = true;
    this.problem = undefined;
    try {
      await resources.updateSpacePolicy(policy.space_id, { moves_in: this.movesIn ? "allow" : "deny", moves_out: this.movesOut ? "allow" : "deny" }, policy.version);
      this.renderRoot.querySelector("cs-dialog")?.close();
    } catch (e) {
      this.problem = problemOf(e);
    } finally {
      this.busy = false;
    }
  }

  override render(): TemplateResult {
    const box = (cls: string, label: string, checked: boolean, set: (v: boolean) => void): TemplateResult =>
      html`<label class="choice"
        ><input type="checkbox" class=${cls} .checked=${checked} @change=${(e: Event) => {
          set((e.target as HTMLInputElement).checked);
        }} />${label}</label
      >`;
    return html`<cs-dialog heading=${t("policy.heading")} ?open=${this.open} @cs-close=${() => {
      this.open = false;
    }}>
      ${this.problem
        ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
            <div class="reload-row"><cs-button class="reload" @click=${() => void this.load()}>${t("listing.reload")}</cs-button></div>`
        : nothing}
      ${this.policy
        ? html`${box("moves-in", t("policy.moves_in"), this.movesIn, (v) => {
            this.movesIn = v;
          })}
          ${box("moves-out", t("policy.moves_out"), this.movesOut, (v) => {
            this.movesOut = v;
          })}`
        : this.problem
          ? nothing
          : html`<cs-spinner label=${t("browser.loading")}></cs-spinner>`}
      <div class="dialog-actions" slot="footer">
        <cs-button @click=${() => this.renderRoot.querySelector("cs-dialog")?.close()}>${t("browser.cancel")}</cs-button>
        <cs-button variant="primary" class="save" ?busy=${this.busy} ?disabled=${!this.policy} @click=${() => void this.save()}>${t("browser.save")}</cs-button>
      </div>
    </cs-dialog>`;
  }
}

// ---- resource browser ----

type LoadState =
  | { readonly kind: "loading" }
  | { readonly kind: "ready"; readonly resource: Resource; readonly name: string }
  | { readonly kind: "error"; readonly problem: Problem };

interface FailedItem {
  readonly name: string;
  readonly problem: Problem;
}

/** Several items being moved, or done with. */
interface BulkState {
  readonly dest: string;
  readonly progress: OperationProgress;
  readonly failed?: readonly FailedItem[];
  readonly problem?: Problem;
}

/** Why one item failed, in one line. */
function reason(p: Problem): string {
  return reasonOf(p) ?? t(problemMessageKeys(p.code).title);
}

/**
 * Built-in browser for `/r/{urn}` (contract M2 §10): spaces and folders show their children, files their details.
 * - What is offered follows the capabilities of the open resource and of the selection; the server decides again.
 * - One item is moved at once; several are moved by a bulk move with progress and the outcome of every item.
 * - Changes send the version the user saw; `precondition_failed` offers to load the present state.
 * - Not found, trashed, unavailable (with retry) and other problems are distinct states.
 */
export class CsResourceBrowser extends LitElement {
  static override properties = {
    resources: { attribute: false },
    sharing: { attribute: false },
    directory: { attribute: false },
    runWithStepUp: { attribute: false },
    urn: { type: String },
    load: { state: true },
    selected: { state: true },
    creating: { state: true },
    renaming: { state: true },
    moving: { state: true },
    sharingOf: { state: true },
    policyOpen: { state: true },
    bulk: { state: true },
    busy: { state: true },
    problem: { state: true },
    failed: { state: true },
    notice: { state: true },
  };

  static override styles = [resourcePageStyles];

  declare resources: ResourcesClient | undefined;
  /** Sharing and directory; without them Share is not offered. */
  declare sharing: SharingClient | undefined;
  declare directory: DirectoryClient | undefined;
  declare runWithStepUp: StepUpRunner;
  declare urn: string;
  declare load: LoadState;
  declare selected: readonly Resource[];
  declare creating: boolean;
  declare renaming: Resource | undefined;
  declare moving: readonly Resource[];
  declare sharingOf: Resource | undefined;
  declare policyOpen: boolean;
  declare bulk: BulkState | undefined;
  declare busy: boolean;
  declare problem: Problem | undefined;
  /** Items that could not be moved to the trash. */
  declare failed: readonly FailedItem[];
  declare notice: string;

  private abort: AbortController | undefined;
  private listingSource: ListingSource | undefined;
  private pickerSource: PickerSource | undefined;
  private shareSource: ShareDialogSource | undefined;
  private readonly createKey = new RetryKey();

  constructor() {
    super();
    this.resources = undefined;
    this.sharing = undefined;
    this.directory = undefined;
    this.runWithStepUp = (op) => op();
    this.urn = "";
    this.load = { kind: "loading" };
    this.selected = [];
    this.creating = false;
    this.renaming = undefined;
    this.moving = [];
    this.sharingOf = undefined;
    this.policyOpen = false;
    this.bulk = undefined;
    this.busy = false;
    this.problem = undefined;
    this.failed = [];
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
    const ctl = new AbortController();
    const stale = (): boolean => ctl.signal.aborted;
    this.abort = ctl;
    this.selected = [];
    this.sharingOf = undefined;
    this.renaming = undefined;
    this.moving = [];
    this.bulk = undefined;
    this.clearProblem();
    this.load = { kind: "loading" };
    const rc = this.resources;
    if (!rc) return;
    try {
      const urn = parseUrn(this.urn);
      const resource = urn && (await rc.getResource(urn.id, { signal: ctl.signal }));
      if (stale()) return;
      // The API names resources by ID only: a URN of another tenant or type names nothing here.
      if (resource?.urn !== this.urn) {
        this.load = { kind: "error", problem: { ...synthesizeProblem("internal"), code: "not_found", status: 404, retryable: false } };
        return;
      }
      const name = await displayName(rc, resource, ctl.signal).catch(() => resource.name);
      if (stale()) return;
      this.listingSource = {
        fetchPage: (order, direction, cursor, signal) =>
          rc.listChildren(resource.id, { order, direction, ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }),
      };
      this.load = { kind: "ready", resource, name };
    } catch (e) {
      if (stale()) return;
      this.load = { kind: "error", problem: problemOf(e) };
    }
    await this.updateComplete;
  }

  private clearProblem(): void {
    this.problem = undefined;
    this.failed = [];
  }

  /** Reads the open resource and its listing again after a change. */
  private async refresh(): Promise<void> {
    const { resources: rc, load } = this;
    if (!rc || load.kind !== "ready") return;
    const signal = this.abort?.signal;
    const hadFocus = this.shadowRoot?.activeElement != null;
    this.selected = [];
    try {
      const resource = await rc.getResource(load.resource.id, { ...(signal !== undefined && { signal }) });
      const name = await displayName(rc, resource, signal).catch(() => resource.name);
      if (signal?.aborted === true) return;
      this.load = { kind: "ready", resource, name };
      await this.updateComplete;
      await this.renderRoot.querySelector<CsListing>("cs-listing")?.reload();
    } catch (e) {
      if (signal?.aborted !== true) this.load = { kind: "error", problem: problemOf(e) };
    }
    if (hadFocus && signal?.aborted !== true) await this.keepFocus();
  }

  /** The button or row that was used may be gone after a refresh. The keyboard goes on in the listing, else at the heading. */
  private async keepFocus(): Promise<void> {
    await this.updateComplete;
    const lost = (): boolean => document.activeElement === null || document.activeElement === document.body;
    if (!lost()) return;
    const listing = this.renderRoot.querySelector<CsListing>("cs-listing");
    listing?.focusList();
    await listing?.updateComplete;
    if (!lost()) return;
    const heading = this.renderRoot.querySelector("h1");
    if (!heading) return;
    heading.tabIndex = -1;
    heading.focus();
  }

  // ---- actions ----

  private readonly createFolder = async (name: string): Promise<void> => {
    const { resources: rc, load } = this;
    if (!rc || load.kind !== "ready") return;
    const input = { parent_id: load.resource.id, type: FOLDER_TYPE, name };
    await withKey(this.createKey, input, (idempotencyKey) => rc.createResource(input, { idempotencyKey }));
    this.notice = t("browser.created", { name });
    void this.refresh();
  };

  private readonly rename = async (name: string): Promise<void> => {
    const { resources: rc, renaming } = this;
    if (!rc || !renaming) return;
    await rc.rename(renaming.id, name, renaming.version);
    this.notice = t("browser.renamed", { name });
    if (renaming.type === SPACE_TYPE) spacesChanged(this);
    void this.refresh();
  };

  private isOpen(r: Resource): boolean {
    return this.load.kind === "ready" && this.load.resource.id === r.id;
  }

  /** Moves to the trash one by one; what fails is listed with its reason. */
  private async trash(targets: readonly Resource[]): Promise<void> {
    const rc = this.resources;
    if (!rc || this.busy || targets.length === 0) return;
    this.busy = true;
    this.clearProblem();
    const failed: FailedItem[] = [];
    for (const r of targets) {
      try {
        await rc.trash(r.id, r.version);
      } catch (e) {
        failed.push({ name: r.name, problem: problemOf(e) });
      }
    }
    this.busy = false;
    const [only] = targets;
    const done = targets.length - failed.length;
    if (done > 0) this.notice = done === 1 && only && targets.length === 1 ? t("browser.trashed", { name: only.name }) : t("browser.trashed_count", { count: done });
    if (targets.length === 1) this.problem = failed[0]?.problem;
    else this.failed = failed;
    if (only && this.isOpen(only)) {
      if (failed.length > 0) return;
      if (only.type === SPACE_TYPE) spacesChanged(this);
      if (!(await this.goUp(only))) navigate(this, "/#/trash");
      return;
    }
    if (done > 0) await this.refresh();
  }

  private async moveTo(targets: readonly Resource[], dest: { readonly id: string; readonly name: string }): Promise<void> {
    const rc = this.resources;
    const [only] = targets;
    if (!rc || !only || this.busy) return;
    this.clearProblem();
    if (targets.length > 1) {
      await this.bulkMove(rc, targets, dest);
      return;
    }
    this.busy = true;
    try {
      await rc.move(only.id, dest.id, only.version);
      this.notice = t("browser.moved", { name: only.name, dest: dest.name });
      await this.refresh();
    } catch (e) {
      this.problem = problemOf(e);
    } finally {
      this.busy = false;
    }
  }

  private async bulkMove(rc: ResourcesClient, targets: readonly Resource[], dest: { readonly id: string; readonly name: string }): Promise<void> {
    const signal = this.abort?.signal;
    const names = new Map(targets.map((r) => [r.id, r.name]));
    const start: BulkState = { dest: dest.name, progress: { done: 0, total: targets.length } };
    // The user may close the dialog: the move goes on, and its outcome is announced. False when it is closed.
    const show = (b: BulkState): boolean => {
      if (this.bulk === undefined) return false;
      this.bulk = b;
      return true;
    };
    this.busy = true;
    this.bulk = start;
    try {
      const op = await rc.bulkMove([...names.keys()], dest.id, { ...(signal !== undefined && { signal }) });
      const items = await rc.followBulkMove(op.operation_id, {
        ...(signal !== undefined && { signal }),
        onProgress: (progress) => {
          show({ ...start, progress });
        },
      });
      const failed = items.flatMap((i) => (i.problem ? [{ name: names.get(i.resource_id) ?? i.resource_id, problem: i.problem }] : []));
      this.notice = t("browser.bulk_done", { count: items.length - failed.length, dest: dest.name });
      if (!show({ ...start, progress: { done: items.length, total: items.length }, failed })) this.failed = failed;
      await this.refresh();
    } catch (e) {
      if (isAbort(e, signal)) return;
      const problem = problemOf(e);
      if (!show({ ...start, problem })) this.problem = problem;
    } finally {
      this.busy = false;
    }
  }

  /** Opens the folder above. False when the caller cannot see one. */
  private async goUp(r: Resource): Promise<boolean> {
    const rc = this.resources;
    if (!rc || r.parent_id === null) return false;
    try {
      const parent = await rc.getResource(r.parent_id);
      navigate(this, resourceHref(parent.urn));
      return true;
    } catch (e) {
      this.problem = problemOf(e);
      return false;
    }
  }

  private openShare(r: Resource): void {
    if (!this.resources || !this.sharing || !this.directory) return;
    this.shareSource = shareSourceFor(this.resources, this.sharing, this.directory, r.id, this.runWithStepUp);
    this.sharingOf = r;
  }

  // ---- rendering ----

  override render(): TemplateResult {
    const { moving, renaming, load } = this;
    const [first] = moving;
    return html`<p class="notice" role="status" aria-live="polite">${this.notice}</p>
      ${this.renderBody()}
      <cs-name-dialog class="create-dialog" heading=${t("browser.new_folder")} submit-label=${t("browser.create")} ?open=${this.creating} .run=${this.createFolder}
        @cs-close=${() => {
          this.creating = false;
        }}></cs-name-dialog>
      <cs-name-dialog class="rename-dialog" heading=${t("browser.rename")} submit-label=${t("browser.save")} initial=${renaming?.name ?? ""}
        ?open=${renaming !== undefined} .run=${this.rename} @cs-close=${() => {
          this.renaming = undefined;
        }}></cs-name-dialog>
      <cs-share-dialog resource-name=${this.sharingOf?.name ?? ""} ?open=${this.sharingOf !== undefined} .source=${this.shareSource} @cs-close=${() => {
        if (this.sharingOf === undefined) return;
        this.sharingOf = undefined;
        // Sharing raises the version of the resource, and inheritance or the caller's own access may have changed.
        void this.refresh();
      }}></cs-share-dialog>
      ${load.kind === "ready" && load.resource.type === SPACE_TYPE
        ? html`<cs-space-policy-dialog space-id=${load.resource.id} .resources=${this.resources} ?open=${this.policyOpen} @cs-close=${() => {
            this.policyOpen = false;
          }}></cs-space-policy-dialog>`
        : nothing}
      <cs-resource-picker
        heading=${first && moving.length === 1 ? t("browser.move_heading", { name: first.name }) : t("browser.move_heading_count", { count: moving.length })}
        ?open=${moving.length > 0}
        .source=${this.pickerSource}
        .containerTypes=${CONTAINER_TYPES}
        .excludeIds=${moving.map((r) => r.id)}
        @cs-pick=${(e: CustomEvent<PickDetail>) => void this.moveTo(moving, e.detail.entry)}
        @cs-close=${() => {
          this.moving = [];
        }}
      ></cs-resource-picker>
      ${this.renderBulk()}`;
  }

  private renderBulk(): TemplateResult {
    const b = this.bulk;
    return html`<cs-dialog class="bulk" heading=${t("browser.bulk_heading", { dest: b?.dest ?? "" })} ?open=${b !== undefined} @cs-close=${() => {
      this.bulk = undefined;
    }}>
      ${b?.problem
        ? html`<cs-error-banner .problem=${b.problem}></cs-error-banner>
            <p>${t("browser.bulk_unknown")}</p>`
        : nothing}
      ${b && !b.problem && !b.failed
        ? html`<p id="bulk-label">${t("browser.bulk_progress", { done: b.progress.done, total: b.progress.total })}</p>
            <progress aria-labelledby="bulk-label" max=${b.progress.total} .value=${b.progress.done}></progress>
            <p>${t("browser.bulk_background")}</p>`
        : nothing}
      ${b?.failed
        ? html`<p class="bulk-summary">${t("browser.bulk_done", { count: b.progress.total - b.failed.length, dest: b.dest })}</p>
            ${this.renderFailed(b.failed, t("browser.bulk_failed", { count: b.failed.length }))}`
        : nothing}
      <div class="dialog-actions" slot="footer">
        <cs-button class="bulk-close" @click=${() => this.renderRoot.querySelector<HTMLElementTagNameMap["cs-dialog"]>("cs-dialog.bulk")?.close()}
          >${t("dialog.close")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  private renderFailed(failed: readonly FailedItem[], title: string): TemplateResult | typeof nothing {
    if (failed.length === 0) return nothing;
    return html`<div class="failed-items" role="alert">
      <p>${title}</p>
      <ul>
        ${failed.map((f) => html`<li>${f.name}: ${reason(f.problem)}</li>`)}
      </ul>
    </div>`;
  }

  private renderBody(): TemplateResult {
    const load = this.load;
    if (load.kind === "loading") return html`<cs-spinner label=${t("browser.loading")}></cs-spinner>`;
    if (load.kind === "error") return this.renderError(load.problem);
    const r = load.resource;
    if (!BROWSABLE_TYPES.includes(r.type)) {
      return html`<section class="message"><h1>${load.name}</h1><p>${t("browser.no_app", { type: typeLabel(r.type) })}</p></section>`;
    }
    return html`<h1>${load.name}</h1>
      ${r.inherit || r.parent_id === null
        ? nothing
        : html`<p class="inherit-off" data-inherit="off"><span class="badge">${t("browser.inherit_off")}</span> ${t("browser.inherit_off_body")}</p>`}
      ${this.problem
        ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
            <div class="reload-row"><cs-button class="reload" @click=${() => {
              this.clearProblem();
              void this.refresh();
            }}>${t("listing.reload")}</cs-button></div>`
        : nothing}
      ${this.renderFailed(this.failed, t("browser.some_failed"))}
      <div class="toolbar open-actions" role="group" aria-label=${t("browser.actions_for", { name: load.name })}>
        ${r.parent_id !== null ? html`<cs-button variant="ghost" class="up" @click=${() => void this.goUp(r)}>${t("browser.up")}</cs-button>` : nothing}
        ${this.renderActions([r])}
        ${r.type === SPACE_TYPE && can(r, "own")
          ? html`<cs-button class="policy" aria-haspopup="dialog" @click=${() => {
              this.policyOpen = true;
            }}>${t("policy.open")}</cs-button>`
          : nothing}
      </div>
      ${CONTAINER_TYPES.includes(r.type) ? this.renderContents(r, load.name) : this.renderDetails(r)}`;
  }

  /** Buttons for what the caller may do with all of `targets`. */
  private renderActions(targets: readonly Resource[]): TemplateResult {
    const [one] = targets;
    const all = (p: Permission): boolean => targets.length > 0 && targets.every((r) => can(r, p));
    const single = targets.length === 1;
    return html`${single && one && this.sharing && this.directory && (can(one, "share") || can(one, "view_shares"))
        ? html`<cs-button class="share" aria-haspopup="dialog" @click=${() => {
            this.openShare(one);
          }}>${t("browser.share")}</cs-button>`
        : nothing}
      ${single && one && can(one, "edit")
        ? html`<cs-button class="rename" aria-haspopup="dialog" @click=${() => {
            this.renaming = one;
          }}>${t("browser.rename")}</cs-button>`
        : nothing}
      ${all("move") && targets.every((r) => r.parent_id !== null)
        ? html`<cs-button class="move" aria-haspopup="dialog" ?disabled=${this.busy || targets.length > BULK_MOVE_MAX} @click=${() => {
            this.moving = targets;
          }}>${t("browser.move")}</cs-button>`
        : nothing}
      ${all("trash") ? html`<cs-button variant="danger" class="trash" ?disabled=${this.busy} @click=${() => void this.trash(targets)}>${t("browser.trash")}</cs-button>` : nothing}`;
  }

  private renderContents(r: Resource, name: string): TemplateResult {
    const selected = this.selected;
    return html`<div class="toolbar contents" role="group" aria-label=${t("browser.actions")}>
        ${can(r, "create_child")
          ? html`<cs-button variant="primary" class="new-folder" aria-haspopup="dialog" @click=${() => {
              this.creating = true;
            }}>${t("browser.new_folder")}</cs-button>`
          : nothing}
        ${selected.length > 0 ? html`<span class="selection">${t("browser.selected", { count: selected.length })}</span>${this.renderActions(selected)}` : nothing}
      </div>
      <cs-listing
        multiple
        label=${t("browser.contents", { name })}
        .source=${this.listingSource}
        @cs-select=${(e: CustomEvent<ListingSelectDetail>) => {
          this.selected = e.detail.entries;
        }}
        @cs-open=${(e: CustomEvent<ListingEntryDetail>) => {
          navigate(this, resourceHref(e.detail.entry.urn));
        }}
        @cs-entry-action=${(e: CustomEvent<ListingActionDetail>) => {
          const { action, entry } = e.detail;
          if (action === "rename") {
            if (can(entry, "edit")) this.renaming = entry;
          } else {
            const targets = selected.some((s) => s.id === entry.id) ? selected : [entry];
            if (targets.every((s) => can(s, "trash"))) void this.trash(targets);
          }
        }}
      ></cs-listing>`;
  }

  private renderDetails(r: Resource): TemplateResult {
    return html`<dl>
      <dt>${t("browser.type")}</dt>
      <dd>${typeLabel(r.type)}</dd>
      <dt>${t("browser.modified")}</dt>
      <dd>${formatTime(r.modified_at) ?? t("listing.unknown_date")}</dd>
      <dt>${t("browser.version")}</dt>
      <dd>${r.version}</dd>
    </dl>`;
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
      <cs-button class="retry" @click=${() => void this.reload()}>${t("listing.retry")}</cs-button>`;
  }
}

// ---- trash ----

/** What the caller moved to the trash, from every space (contract M2 §7.3, §8.3). */
export class CsTrashPage extends LitElement {
  static override properties = {
    resources: { attribute: false },
    restoring: { state: true },
  };

  static override styles = [resourcePageStyles];

  declare resources: ResourcesClient | undefined;
  declare restoring: Resource | undefined;

  private source: TrashSource | undefined;
  private pickerSource: PickerSource | undefined;

  constructor() {
    super();
    this.resources = undefined;
    this.restoring = undefined;
    new LocaleController(this);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (!changed.has("resources")) return;
    const rc = this.resources;
    this.pickerSource = rc && pickerSourceFor(rc);
    this.source = rc && {
      fetchPage: (cursor, signal) => rc.listTrash({ ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) }),
      restore: async (entry, parentId) => {
        await rc.restore(entry.id, parentId, entry.version);
        if (entry.type === SPACE_TYPE) spacesChanged(this);
      },
    };
  }

  override render(): TemplateResult {
    const { restoring } = this;
    return html`<h1>${t("nav.trash")}</h1>
      <cs-trash-view label=${t("trash_page.caption")} .source=${this.source} @cs-restore-to=${(e: CustomEvent<TrashEntryDetail>) => {
        this.restoring = e.detail.entry;
      }}></cs-trash-view>
      <cs-resource-picker heading=${t("trash_page.restore_heading", { name: restoring?.name ?? "" })} ?open=${restoring !== undefined}
        .source=${this.pickerSource} .containerTypes=${CONTAINER_TYPES} .excludeIds=${restoring ? [restoring.id] : []}
        @cs-pick=${(e: CustomEvent<PickDetail>) => {
          if (restoring) void this.renderRoot.querySelector<CsTrashView>("cs-trash-view")?.restoreTo(restoring, e.detail.entry.id);
        }}
        @cs-close=${() => {
          this.restoring = undefined;
        }}></cs-resource-picker>`;
  }
}

/** `/{app-id}/…`: reserved for applications; 404 until M5. */
export class CsAppNotFound extends LitElement {
  static override properties = { appId: { type: String, attribute: "app-id" } };
  static override styles = [resourcePageStyles];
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
  ["cs-space-policy-dialog", CsSpacePolicyDialog],
  ["cs-resource-browser", CsResourceBrowser],
  ["cs-trash-page", CsTrashPage],
  ["cs-app-not-found", CsAppNotFound],
] as const) {
  if (!customElements.get(tag)) customElements.define(tag, ctor);
}

declare global {
  interface HTMLElementTagNameMap {
    "cs-nav-rail": CsNavRail;
    "cs-space-policy-dialog": CsSpacePolicyDialog;
    "cs-resource-browser": CsResourceBrowser;
    "cs-trash-page": CsTrashPage;
    "cs-app-not-found": CsAppNotFound;
  }
}
