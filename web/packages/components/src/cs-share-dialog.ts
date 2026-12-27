import {
  LINK_AUDIENCES,
  LINK_PASSWORD_MAX_BYTES,
  LINK_ROLES,
  RetryKey,
  SHARE_MESSAGE_MAX_BYTES,
  SHARE_ROLES,
  can,
  isLinkPasswordValid,
  t,
  utf8Length,
  type CreateLinkShareInput,
  type CreateShareInput,
  type DirectoryGroup,
  type DirectoryUser,
  type LinkAudience,
  type LinkRole,
  type LinkShare,
  type NewLinkShare,
  type Problem,
  type Resource,
  type Share,
  type ShareRole,
  type Subject,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { live } from "lit/directives/live.js";
import { LocaleController, baseStyles, formatTime, problemOf, reasonOf } from "./shared";
import "./cs-button";
import "./cs-dialog";
import "./cs-error-banner";
import "./cs-people-picker";
import "./cs-spinner";
import { kindLabel, userLabel, type PeopleChangeDetail, type PeopleSource, type PersonPick } from "./cs-people-picker";

/**
 * The sharing operations of ONE resource, bound by the host (contract M2 §5, §8.4). The dialog never sees routes or
 * tokens, nor how a step-up is asked for. Creations take the Idempotency-Key of the attempt.
 */
export interface ShareDialogSource {
  getResource(signal?: AbortSignal): Promise<Resource>;
  listShares(signal?: AbortSignal): Promise<readonly Share[]>;
  createShare(input: CreateShareInput, idempotencyKey: string): Promise<unknown>;
  updateShare(shareId: string, role: ShareRole): Promise<unknown>;
  revokeShare(shareId: string): Promise<unknown>;
  /** `version` is the resource's. */
  setInheritance(inherit: boolean, version: number): Promise<Resource>;
  listLinks(signal?: AbortSignal): Promise<readonly LinkShare[]>;
  createLink(input: CreateLinkShareInput, idempotencyKey: string): Promise<NewLinkShare>;
  revokeLink(linkShareId: string): Promise<unknown>;
  /** Directory search for the people picker. */
  readonly people: PeopleSource;
  /** The directory entries of subjects, by ID; whoever is unknown is missing. */
  describe(subjects: readonly Subject[], signal?: AbortSignal): Promise<ReadonlyMap<string, DirectoryUser | DirectoryGroup>>;
}

/** `YYYY-MM-DD` (a date input's value) → the end of that local day as RFC 3339; undefined when empty or invalid. */
export function endOfDay(date: string): string | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) return undefined;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

function todayDate(): string {
  const d = new Date();
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Names someone the directory does not list (disabled, or beyond what was read): the kind and the ID's last digits. */
export function unknownSubject(s: Subject): string {
  return t(`people.unknown_${s.kind}`, { id: s.id.slice(-8) });
}

/** What went wrong, and in which section or row. */
type Failure = { readonly where: string; readonly problem: Problem } | { readonly where: string; readonly text: string };

const isPast = (at: string): boolean => Date.parse(at) <= Date.now();

/**
 * Share dialog (contract M2 §5, §8.4, §10; 6.5-1, 6.5-5): one dialog for every resource type.
 * - What the caller may do comes from the resource's capabilities: without `share` the list of people is read-only and links are not shown, only an
 *   owner may give, change or remove the Owner role, and inheritance needs `manage_inheritance`.
 * - People with access: each share with its role (change in place) and Remove.
 * - Add people (cs-people-picker) with a role, an optional message and an optional end date.
 * - Links: role, audience, password and end date. The address is shown once, right after creation, with Copy; it
 *   cannot be shown again and is forgotten with the dialog. Links are not edited, only deleted.
 * - Inheritance: an indicator and a toggle, sent with the version of the resource; `precondition_failed` offers to
 *   load the present state.
 * - After every change the resource and both lists are read again.
 * - Results are announced in a polite live region; refusals are explained where they happened.
 */
export class CsShareDialog extends LitElement {
  static override properties = {
    open: { type: Boolean, reflect: true },
    resourceName: { type: String, attribute: "resource-name" },
    source: { attribute: false },
    resource: { state: true },
    shares: { state: true },
    links: { state: true },
    loadProblem: { state: true },
    people: { state: true },
    picks: { state: true },
    role: { state: true },
    message: { state: true },
    expiry: { state: true },
    linkRole: { state: true },
    linkAudience: { state: true },
    linkPassword: { state: true },
    linkExpiry: { state: true },
    createdUrl: { state: true },
    busy: { state: true },
    failure: { state: true },
    notice: { state: true },
  };

  static override styles = [
    baseStyles,
    css`
      section {
        margin-bottom: var(--cs-space-4);
      }
      h3 {
        font-size: var(--cs-font-size-md);
        margin: 0 0 var(--cs-space-2);
      }
      ul.rows {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        gap: var(--cs-space-2);
      }
      .row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: var(--cs-space-2);
        padding: var(--cs-space-2);
        border: 1px solid var(--cs-color-border);
        border-radius: var(--cs-radius-md);
      }
      .who {
        display: grid;
        min-width: 0;
        overflow-wrap: anywhere;
      }
      .meta {
        color: var(--cs-color-text-muted);
        font-size: var(--cs-font-size-sm);
      }
      .badge {
        display: inline-block;
        padding: 0 var(--cs-space-1);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-sm);
        font-size: var(--cs-font-size-sm);
      }
      .controls {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: var(--cs-space-2);
      }
      .field {
        display: grid;
        gap: var(--cs-space-1);
        margin-bottom: var(--cs-space-2);
      }
      .field label,
      fieldset legend {
        font-weight: var(--cs-font-weight-medium);
      }
      fieldset {
        border: none;
        margin: 0 0 var(--cs-space-2);
        padding: 0;
      }
      fieldset label {
        display: inline-flex;
        align-items: center;
        gap: var(--cs-space-1);
        margin-inline-end: var(--cs-space-3);
        min-height: 24px;
      }
      select,
      input[type="date"],
      input[type="password"],
      input[type="text"],
      textarea {
        box-sizing: border-box;
        min-height: var(--cs-target-min);
        padding: 0 var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-sm);
        background: var(--cs-color-bg);
        color: var(--cs-color-text);
        font: inherit;
      }
      textarea {
        padding: var(--cs-space-1) var(--cs-space-2);
        min-height: 4rem;
        resize: vertical;
      }
      .error {
        margin: 0 0 var(--cs-space-2);
        padding: var(--cs-space-2);
        border-radius: var(--cs-radius-sm);
        background: var(--cs-color-danger-surface);
        color: var(--cs-color-danger-text);
      }
      .error::before {
        content: "⚠ ";
      }
      .inherit-off {
        padding: var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-md);
        background: var(--cs-color-surface);
      }
      .created {
        display: grid;
        gap: var(--cs-space-2);
        padding: var(--cs-space-2);
        border: 1px solid var(--cs-color-border-strong);
        border-radius: var(--cs-radius-md);
      }
      .created input {
        width: 100%;
      }
      .muted {
        color: var(--cs-color-text-muted);
      }
      .footer {
        display: flex;
        justify-content: flex-end;
      }
    `,
  ];

  declare open: boolean;
  declare resourceName: string;
  declare source: ShareDialogSource | undefined;
  declare resource: Resource | undefined;
  declare shares: readonly Share[] | undefined;
  declare links: readonly LinkShare[] | undefined;
  declare loadProblem: Problem | undefined;
  declare people: ReadonlyMap<string, DirectoryUser | DirectoryGroup>;
  declare picks: readonly PersonPick[];
  declare role: ShareRole;
  declare message: string;
  declare expiry: string;
  declare linkRole: LinkRole;
  declare linkAudience: LinkAudience;
  declare linkPassword: string;
  declare linkExpiry: string;
  declare createdUrl: string | undefined;
  /** What is running: a section, or the ID of a share or link. One change at a time. */
  declare busy: string | undefined;
  declare failure: Failure | undefined;
  declare notice: string;

  private abort: AbortController | undefined;
  private shareKeys = new Map<string, RetryKey>();
  private linkKey = new RetryKey();

  constructor() {
    super();
    this.open = false;
    this.resourceName = "";
    this.source = undefined;
    this.resetState();
    new LocaleController(this);
  }

  private resetState(): void {
    this.resource = undefined;
    this.shares = undefined;
    this.links = undefined;
    this.loadProblem = undefined;
    this.people = new Map();
    this.picks = [];
    this.role = "viewer";
    this.message = "";
    this.expiry = "";
    this.linkRole = "viewer";
    this.linkAudience = "tenant";
    this.linkPassword = "";
    this.linkExpiry = "";
    this.createdUrl = undefined;
    this.busy = undefined;
    this.failure = undefined;
    this.notice = "";
    this.shareKeys = new Map();
    this.linkKey = new RetryKey();
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (!changed.has("open")) return;
    if (this.open) void this.reload();
    else {
      // The one-time link address and a typed password go with the dialog.
      this.abort?.abort();
      this.resetState();
    }
  }

  /** Reads the resource, its shares and its links. Resolves when rendered. */
  async reload(): Promise<void> {
    this.abort?.abort();
    const source = this.source;
    if (!source) return;
    const ctl = new AbortController();
    this.abort = ctl;
    this.loadProblem = undefined;
    try {
      const resource = await source.getResource(ctl.signal);
      // The links of a resource are listed only for those who may share it (§8.4).
      const [shares, links] = await Promise.all([source.listShares(ctl.signal), can(resource, "share") ? source.listLinks(ctl.signal) : []]);
      if (ctl.signal.aborted) return;
      this.resource = resource;
      this.shares = shares;
      this.links = links;
      void this.nameSubjects(shares, ctl.signal);
    } catch (e) {
      if (ctl.signal.aborted) return;
      this.loadProblem = problemOf(e);
    }
    await this.updateComplete;
  }

  private async nameSubjects(shares: readonly Share[], signal: AbortSignal): Promise<void> {
    const missing = shares.map((s) => s.subject).filter((s) => !this.people.has(s.id));
    if (!this.source || missing.length === 0) return;
    try {
      const found = await this.source.describe(missing, signal);
      if (!signal.aborted) this.people = new Map([...this.people, ...found]);
    } catch {
      // Without the directory the shares keep their placeholder names; they can still be changed.
    }
  }

  /** Runs one change; the lists are read again after it, also after a failure whose outcome may be unknown. */
  private async change(what: string, run: (source: ShareDialogSource) => Promise<string>): Promise<boolean> {
    const source = this.source;
    if (!source || this.busy !== undefined) return false;
    this.busy = what;
    this.failure = undefined;
    this.notice = "";
    try {
      const notice = await run(source);
      // The host may have closed the dialog meanwhile.
      if (!this.open) return false;
      this.notice = notice;
      await this.reload();
      return true;
    } catch (e) {
      const problem = problemOf(e);
      if (!this.open) return false;
      this.failure = { where: what, problem };
      if (problem.retryable) await this.reload();
      return false;
    } finally {
      this.busy = undefined;
    }
  }

  private nameOf(s: Subject): string {
    const known = this.people.get(s.id);
    if (known === undefined) return unknownSubject(s);
    return "login" in known ? userLabel(known) : known.name;
  }

  override render(): TemplateResult {
    const { resource, shares, links } = this;
    return html`<cs-dialog heading=${t("share.heading", { name: this.resourceName })} ?open=${this.open} @cs-close=${this.onClose}>
      <p class="visually-hidden" role="status" aria-live="polite">${this.notice}</p>
      ${this.loadProblem
        ? html`<cs-error-banner .problem=${this.loadProblem}></cs-error-banner>
            <cs-button variant="secondary" class="reload" @click=${() => void this.reload()}>${t("listing.reload")}</cs-button>`
        : nothing}
      ${resource && shares && links
        ? html`${this.renderInheritance(resource)} ${can(resource, "share") ? this.renderAdd(resource) : nothing} ${this.renderShares(resource, shares)}
          ${can(resource, "share") ? this.renderLinks(links) : nothing}`
        : this.loadProblem
          ? nothing
          : html`<cs-spinner label=${t("share.loading")}></cs-spinner>`}
      <div class="footer" slot="footer">
        <cs-button variant="primary" class="done" @click=${() => this.renderRoot.querySelector("cs-dialog")?.close()}>${t("share.done")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  /** The failure of `where`, explained when its sub-code says more than the problem itself. */
  private renderFailure(...where: readonly string[]): TemplateResult | typeof nothing {
    const f = this.failure;
    if (f === undefined || !where.includes(f.where)) return nothing;
    const text = "text" in f ? f.text : reasonOf(f.problem);
    if (text !== undefined) return html`<p class="error" role="alert">${text}</p>`;
    if (!("problem" in f)) return nothing;
    return html`<cs-error-banner .problem=${f.problem}></cs-error-banner>
      ${f.problem.code === "precondition_failed" || f.problem.code === "not_found"
        ? html`<cs-button variant="secondary" class="reload" @click=${() => {
            this.failure = undefined;
            void this.reload();
          }}>${t("listing.reload")}</cs-button>`
        : nothing}`;
  }

  // ---- inheritance (6.5-5) ----

  private renderInheritance(resource: Resource): TemplateResult | typeof nothing {
    if (resource.parent_id === null) return nothing;
    return html`<section aria-labelledby="inherit-h">
      <h3 id="inherit-h">${t("share.inherit_heading")}</h3>
      ${resource.inherit
        ? html`<p class="inherit-state" data-inherit="on">${t("share.inherit_on")}</p>`
        : html`<p class="inherit-state inherit-off" data-inherit="off"><span class="badge">${t("share.inherit_off_badge")}</span> ${t("share.inherit_off")}</p>`}
      ${this.renderFailure("inherit")}
      ${can(resource, "manage_inheritance")
        ? html`<label class="toggle"
            ><input type="checkbox" class="inherit-toggle" .checked=${live(resource.inherit)} ?disabled=${this.busy !== undefined}
              @change=${(e: Event) => void this.setInherit((e.target as HTMLInputElement).checked, resource.version)} />
            ${t("share.inherit_toggle")}</label
          >`
        : nothing}
    </section>`;
  }

  private async setInherit(inherit: boolean, version: number): Promise<void> {
    await this.change("inherit", async (source) => {
      this.resource = await source.setInheritance(inherit, version);
      return t(this.resource.inherit ? "share.inherit_restored" : "share.inherit_broken");
    });
    // The box shows the state the server holds, also after a refusal.
    this.requestUpdate();
  }

  // ---- add people ----

  private roles(resource: Resource): readonly ShareRole[] {
    return SHARE_ROLES.filter((r) => r !== "owner" || can(resource, "own"));
  }

  private renderAdd(resource: Resource): TemplateResult {
    return html`<section aria-labelledby="add-h">
      <h3 id="add-h">${t("share.add_heading")}</h3>
      <cs-people-picker .source=${this.source?.people} .selected=${this.picks} ?disabled=${this.busy !== undefined}
        @cs-people-change=${(e: CustomEvent<PeopleChangeDetail>) => {
          this.picks = e.detail.selected;
        }}></cs-people-picker>
      <div class="field">
        <label for="add-role">${t("share.role")}</label>
        <select id="add-role" class="add-role"
          @change=${(e: Event) => {
            this.role = (e.target as HTMLSelectElement).value as ShareRole;
          }}>
          ${this.roles(resource).map((r) => html`<option value=${r} ?selected=${r === this.role}>${t(`share.role_${r}`)}</option>`)}
        </select>
      </div>
      <div class="field">
        <label for="add-message">${t("share.message")}</label>
        <textarea id="add-message" class="add-message" .value=${live(this.message)}
          @input=${(e: Event) => {
            this.message = (e.target as HTMLTextAreaElement).value;
          }}></textarea>
      </div>
      <div class="field">
        <label for="add-expiry">${t("share.expiry")}</label>
        <input id="add-expiry" class="add-expiry" type="date" min=${todayDate()} .value=${live(this.expiry)} aria-describedby="add-expiry-hint"
          @change=${(e: Event) => {
            this.expiry = (e.target as HTMLInputElement).value;
          }} />
        <span id="add-expiry-hint" class="meta">${t("share.expiry_hint")}</span>
      </div>
      ${this.renderFailure("add")}
      <cs-button variant="primary" class="add" ?busy=${this.busy === "add"} ?disabled=${this.picks.length === 0 || (this.busy !== undefined && this.busy !== "add")}
        @click=${() => void this.add()}>${t("share.add")}</cs-button>
    </section>`;
  }

  /** Shares with every chosen person, one request each; whoever could not be added stays chosen. */
  async add(): Promise<void> {
    if (this.picks.length === 0) return;
    const expires = endOfDay(this.expiry);
    const message = this.message.trim();
    if (expires !== undefined && isPast(expires)) {
      this.failure = { where: "add", text: t("share.err_expiry_past") };
      return;
    }
    if (utf8Length(message) > SHARE_MESSAGE_MAX_BYTES) {
      this.failure = { where: "add", text: t("share.err_message_length") };
      return;
    }
    const terms = { role: this.role, ...(message.length > 0 && { message }), ...(expires !== undefined && { expires_at: expires }) };
    const failed: PersonPick[] = [];
    let problem: unknown;
    let added = 0;
    await this.change("add", async (source) => {
      for (const p of this.picks) {
        const input: CreateShareInput = { subject: { kind: p.kind, id: p.id }, ...terms };
        const key = this.shareKeys.get(p.id) ?? new RetryKey();
        this.shareKeys.set(p.id, key);
        try {
          await source.createShare(input, key.for(input));
          key.settle();
          added++;
        } catch (e) {
          key.settle(e);
          problem ??= e;
          failed.push(p);
        }
      }
      this.picks = failed;
      if (failed.length === 0) {
        this.message = "";
        this.expiry = "";
      }
      // Nothing was added: an ordinary failure.
      if (added === 0) throw problem;
      return t("share.added", { count: added });
    });
    if (added > 0 && failed.length > 0 && this.open) this.failure = { where: "add", problem: problemOf(problem) };
  }

  // ---- people with access ----

  private renderShares(resource: Resource, shares: readonly Share[]): TemplateResult {
    return html`<section aria-labelledby="shares-h">
      <h3 id="shares-h">${t("share.people_heading")}</h3>
      ${this.renderFailure(...shares.map((s) => s.id))}
      ${shares.length === 0
        ? html`<p class="muted no-shares">${t("share.no_shares")}</p>`
        : html`<ul class="rows">
            ${shares.map((s) => this.renderShare(resource, s))}
          </ul>`}
    </section>`;
  }

  private renderShare(resource: Resource, s: Share): TemplateResult {
    const name = this.nameOf(s.subject);
    const known = this.people.get(s.subject.id);
    const guest = known !== undefined && "kind" in known && known.kind === "guest";
    const expires = formatTime(s.expires_at);
    const editable = can(resource, "share") && (s.role !== "owner" || can(resource, "own"));
    return html`<li class="row share" data-share=${s.id}>
      <span class="who">
        <span>${name}${s.subject.kind === "group" || guest ? html` <span class="badge">${kindLabel({ kind: s.subject.kind, guest })}</span>` : nothing}</span>
        ${expires !== undefined ? html`<span class="meta">${t("share.expires", { date: expires })}</span>` : nothing}
        ${s.message !== null && s.message.length > 0 ? html`<span class="meta">${s.message}</span>` : nothing}
      </span>
      ${editable
        ? html`<span class="controls">
            <select class="share-role" aria-label=${t("share.role_for", { name })} ?disabled=${this.busy !== undefined}
              @change=${(e: Event) => void this.changeRole(s, e.target as HTMLSelectElement)}>
              ${this.roles(resource).map((r) => html`<option value=${r} ?selected=${r === s.role}>${t(`share.role_${r}`)}</option>`)}
            </select>
            <cs-button variant="ghost" class="remove" ?busy=${this.busy === s.id} label=${t("share.remove_named", { name })}
              @click=${() => void this.change(s.id, async (source) => {
                await source.revokeShare(s.id);
                return t("share.removed", { name });
              })}>${t("share.remove")}</cs-button>
          </span>`
        : html`<span class="share-role-text">${t(`share.role_${s.role}`)}</span>`}
    </li>`;
  }

  private async changeRole(s: Share, select: HTMLSelectElement): Promise<void> {
    const role = select.value as ShareRole;
    if (role === s.role) return;
    const done = await this.change(s.id, async (source) => {
      await source.updateShare(s.id, role);
      return t("share.role_changed", { name: this.nameOf(s.subject), role: t(`share.role_${role}`) });
    });
    // Show the role the server still holds.
    if (!done) select.value = s.role;
  }

  // ---- links (6.5-3) ----

  private renderLinks(links: readonly LinkShare[]): TemplateResult {
    return html`<section aria-labelledby="links-h">
      <h3 id="links-h">${t("share.links_heading")}</h3>
      ${this.renderCreated()} ${this.renderFailure(...links.map((l) => l.id))}
      ${links.length === 0
        ? html`<p class="muted no-links">${t("share.no_links")}</p>`
        : html`<ul class="rows">
            ${links.map((l) => this.renderLink(l))}
          </ul>`}
      ${this.renderLinkForm()}
    </section>`;
  }

  private linkSummary(l: LinkShare): string {
    const expires = formatTime(l.expires_at);
    return [
      t(`share.role_${l.role}`),
      t(`share.audience_${l.audience}`),
      ...(l.has_password ? [t("share.link_password_protected")] : []),
      ...(expires !== undefined ? [t("share.expires", { date: expires })] : []),
    ].join(" · ");
  }

  private renderLink(l: LinkShare): TemplateResult {
    const summary = this.linkSummary(l);
    return html`<li class="row link" data-link=${l.id}>
      <span class="who"><span>${t("share.link_label")}</span><span class="meta">${summary}</span></span>
      <cs-button variant="ghost" class="revoke-link" ?busy=${this.busy === l.id} label=${t("share.revoke_link_named", { summary })}
        @click=${() => void this.change(l.id, async (source) => {
          await source.revokeLink(l.id);
          return t("share.link_revoked");
        })}>${t("share.revoke_link")}</cs-button>
    </li>`;
  }

  private renderLinkForm(): TemplateResult {
    return html`<form class="link-form" aria-labelledby="new-link-h" @submit=${(e: Event) => {
      e.preventDefault();
      void this.createLink();
    }}>
      <h3 id="new-link-h">${t("share.new_link_heading")}</h3>
      <div class="field">
        <label for="link-role">${t("share.role")}</label>
        <select id="link-role" class="link-role" @change=${(e: Event) => {
          this.linkRole = (e.target as HTMLSelectElement).value as LinkRole;
        }}>
          ${LINK_ROLES.map((r) => html`<option value=${r} ?selected=${r === this.linkRole}>${t(`share.role_${r}`)}</option>`)}
        </select>
      </div>
      <fieldset>
        <legend>${t("share.audience")}</legend>
        ${LINK_AUDIENCES.map(
          (a) => html`<label><input type="radio" name="audience" class=${`audience-${a}`} value=${a} .checked=${live(this.linkAudience === a)}
              @change=${() => {
                this.linkAudience = a;
              }} />${t(`share.audience_${a}`)}</label>`,
        )}
      </fieldset>
      <div class="field">
        <label for="link-password">${t("share.link_password_optional")}</label>
        <input id="link-password" class="link-password" type="password" autocomplete="new-password" aria-describedby="pw-hint"
          .value=${live(this.linkPassword)} @input=${(e: Event) => {
            this.linkPassword = (e.target as HTMLInputElement).value;
          }} />
        <span id="pw-hint" class="meta">${t("share.password_hint")}</span>
      </div>
      <div class="field">
        <label for="link-expiry">${t("share.expiry")}</label>
        <input id="link-expiry" class="link-expiry" type="date" min=${todayDate()} .value=${live(this.linkExpiry)} @change=${(e: Event) => {
          this.linkExpiry = (e.target as HTMLInputElement).value;
        }} />
      </div>
      ${this.renderFailure("link")}
      <cs-button class="create-link" ?busy=${this.busy === "link"} ?disabled=${this.busy !== undefined && this.busy !== "link"}
        @click=${() => void this.createLink()}>${t("share.create_link")}</cs-button>
    </form>`;
  }

  /** Creates a link from the form. */
  async createLink(): Promise<void> {
    const password = this.linkPassword;
    if (password.length > 0 && !isLinkPasswordValid(password)) {
      this.failure = { where: "link", text: t("share.err_password_length", { max: LINK_PASSWORD_MAX_BYTES }) };
      return;
    }
    const expires = endOfDay(this.linkExpiry);
    if (expires !== undefined && isPast(expires)) {
      this.failure = { where: "link", text: t("share.err_expiry_past") };
      return;
    }
    const input: CreateLinkShareInput = {
      role: this.linkRole,
      audience: this.linkAudience,
      ...(password.length > 0 && { password }),
      ...(expires !== undefined && { expires_at: expires }),
    };
    await this.change("link", async (source) => {
      this.createdUrl = undefined;
      try {
        const made = await source.createLink(input, this.linkKey.for(input));
        this.linkKey.settle();
        if (this.open) this.createdUrl = made.url;
      } catch (e) {
        this.linkKey.settle(e);
        throw e;
      }
      this.linkPassword = "";
      this.linkExpiry = "";
      return t("share.link_created");
    });
  }

  private renderCreated(): TemplateResult | typeof nothing {
    if (this.createdUrl === undefined) return nothing;
    return html`<div class="created" role="group" aria-labelledby="created-h">
      <strong id="created-h">${t("share.link_created")}</strong>
      <label for="created-url">${t("share.link_address")}</label>
      <input id="created-url" class="created-url" type="text" readonly .value=${this.createdUrl} @focus=${(e: Event) => {
        (e.target as HTMLInputElement).select();
      }} />
      <p class="meta">${t("share.link_once")}</p>
      <cs-button variant="primary" class="copy-link" @click=${() => void this.copyLink()}>${t("share.copy_link")}</cs-button>
    </div>`;
  }

  private async copyLink(): Promise<void> {
    if (this.createdUrl === undefined) return;
    try {
      await navigator.clipboard.writeText(this.createdUrl);
      this.notice = t("share.link_copied");
    } catch {
      this.renderRoot.querySelector<HTMLInputElement>("#created-url")?.select();
      this.notice = t("share.link_copy_failed");
    }
  }

  /** cs-dialog's own `cs-close` (composed) also reaches the host's listeners. */
  private readonly onClose = (): void => {
    this.open = false;
  };
}

if (!customElements.get("cs-share-dialog")) customElements.define("cs-share-dialog", CsShareDialog);

declare global {
  interface HTMLElementTagNameMap {
    "cs-share-dialog": CsShareDialog;
  }
}
