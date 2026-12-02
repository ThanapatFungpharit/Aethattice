import {
  LINK_PASSWORD_MAX,
  LINK_PASSWORD_MIN,
  LINK_ROLES,
  SHARE_MESSAGE_MAX,
  SHARE_ROLES,
  inviteStatus,
  t,
  type CreateLinkInput,
  type CreateShareInput,
  type DirectoryUser,
  type InviteSent,
  type InviteStatus,
  type Link,
  type LinkAudience,
  type LinkRole,
  type Problem,
  type Share,
  type ShareResult,
  type ShareRole,
  type SharesPage,
  type UpdateLinkInput,
  type UpdateShareInput,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { live } from "lit/directives/live.js";
import { LocaleController, baseStyles, formatMicros, isAbort, problemOf } from "./shared";
import "./cs-button";
import "./cs-dialog";
import "./cs-error-banner";
import "./cs-people-picker";
import "./cs-spinner";
import { userLabel, type PeopleChangeDetail, type PeopleSource, type PersonPick } from "./cs-people-picker";

/**
 * The sharing operations of ONE resource, bound by the host (contract M2 §8). The dialog never sees routes, tokens or
 * how authorization works; every answer comes from the API (`share` on the resource, §13).
 */
export interface ShareDialogSource {
  listShares(signal?: AbortSignal): Promise<SharesPage>;
  createShare(input: CreateShareInput): Promise<ShareResult>;
  updateShare(shareId: string, input: UpdateShareInput): Promise<Share>;
  revokeShare(shareId: string): Promise<Share>;
  resendInvite(shareId: string): Promise<InviteSent>;
  setInheritance(inherit: boolean): Promise<{ readonly inherit: boolean }>;
  listLinks(signal?: AbortSignal): Promise<readonly Link[]>;
  createLink(input: CreateLinkInput): Promise<Link>;
  updateLink(linkId: string, input: UpdateLinkInput): Promise<Link>;
  revokeLink(linkId: string): Promise<Link>;
  /** Directory search for the people picker. */
  readonly people: PeopleSource;
  /** One directory user, to name the people in the share list (optional: without it they show as "Person"). */
  describeUser?(id: string, signal?: AbortSignal): Promise<DirectoryUser>;
}

/** An email share made while the dialog is open: only its uniform invitation status is shown, never a link [R1]. */
interface Invitation {
  readonly shareId: string;
  readonly email: string;
  readonly status: InviteStatus;
  readonly resent: boolean;
}

type LinkPasswordAction = "keep" | "set" | "remove";

interface LinkEdit {
  readonly linkId: string;
  role: LinkRole;
  audience: LinkAudience;
  passwordAction: LinkPasswordAction;
  password: string;
  expiry: string;
}

/** `errors[].code` values the dialog explains in place, with their message keys. */
const DETAIL_MESSAGES: Readonly<Record<string, string>> = {
  role_above_own: "share.err_role_above_own",
  external_sharing_disabled: "share.err_external_disabled",
  link_sharing_disabled: "share.err_link_disabled",
  would_lock_out: "share.err_would_lock_out",
};

/** A localized explanation for a known detail code of `p`, or undefined (then the banner shows the problem). */
export function sharingDetailMessage(p: Problem): string | undefined {
  for (const e of p.errors ?? []) {
    const key = DETAIL_MESSAGES[e.code];
    if (key !== undefined) return t(key);
  }
  return undefined;
}

/** `YYYY-MM-DD` (a date input's value) → microseconds at the end of that local day; undefined when empty/invalid. */
export function endOfDayMicros(date: string): number | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) return undefined;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return Number.isNaN(d.getTime()) ? undefined : d.getTime() * 1000;
}

/** Microseconds → the local `YYYY-MM-DD` a date input shows. */
export function microsToDate(us: number | null): string {
  if (us === null) return "";
  const d = new Date(Math.floor(us / 1000));
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function todayDate(): string {
  return microsToDate(Date.now() * 1000);
}

/**
 * Share dialog (contract M2 §8, §14; 6.5-1, 6.5-5): one dialog for every resource type.
 * - People with access: each share with its role (change in place) and Remove; pending shares (external sharing
 *   that needs an administrator's approval) are marked.
 * - Add people (cs-people-picker) with a role, an optional message and an optional expiry. `role_above_own` and
 *   `external_sharing_disabled` are explained next to the form.
 * - Email recipients show only the uniform invitation status — sent, waiting for approval, or not shared — with
 *   "Resend invitation"; the invitation itself is never shown or returned [R1] [R14].
 * - Links: create with role, audience, password and expiry. The link address is shown once, right after creation,
 *   with Copy; it cannot be shown again. A create that answers without the address (a replay) offers
 *   "Create a new link". Existing links can be edited and revoked.
 * - Inheritance: an indicator, always visible when inheritance is off, and a toggle; `would_lock_out` is explained.
 * - Results are announced in a polite live region; failures appear in cs-error-banner.
 */
export class CsShareDialog extends LitElement {
  static override properties = {
    open: { type: Boolean, reflect: true },
    resourceName: { type: String, attribute: "resource-name" },
    source: { attribute: false },
    allowEmail: { type: Boolean, attribute: "allow-email" },
    canInherit: { type: Boolean, attribute: "can-inherit" },
    linkHref: { attribute: false },
    shares: { state: true },
    inherit: { state: true },
    listProblem: { state: true },
    names: { state: true },
    picks: { state: true },
    role: { state: true },
    message: { state: true },
    expiry: { state: true },
    adding: { state: true },
    addError: { state: true },
    addProblem: { state: true },
    invitations: { state: true },
    rowBusy: { state: true },
    rowProblem: { state: true },
    links: { state: true },
    linksProblem: { state: true },
    linkRole: { state: true },
    linkAudience: { state: true },
    linkPassword: { state: true },
    linkExpiry: { state: true },
    linkBusy: { state: true },
    linkError: { state: true },
    linkProblem: { state: true },
    createdHref: { state: true },
    withheld: { state: true },
    editing: { state: true },
    inheritBusy: { state: true },
    inheritError: { state: true },
    inheritProblem: { state: true },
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
      .link-edit {
        flex-basis: 100%;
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
  declare allowEmail: boolean;
  /** The resource has a parent to inherit from (spaces have none). */
  declare canInherit: boolean;
  /** Builds the shareable address from a link token (the host owns its URL space, e.g. `/s/{token}`). */
  declare linkHref: ((token: string) => string) | undefined;
  declare shares: readonly Share[] | undefined;
  declare inherit: boolean;
  declare listProblem: Problem | undefined;
  declare names: ReadonlyMap<string, string>;
  declare picks: readonly PersonPick[];
  declare role: ShareRole;
  declare message: string;
  declare expiry: string;
  declare adding: boolean;
  declare addError: string | undefined;
  declare addProblem: Problem | undefined;
  declare invitations: readonly Invitation[];
  declare rowBusy: string | undefined;
  declare rowProblem: { readonly text: string | undefined; readonly problem: Problem } | undefined;
  declare links: readonly Link[] | undefined;
  declare linksProblem: Problem | undefined;
  declare linkRole: LinkRole;
  declare linkAudience: LinkAudience;
  declare linkPassword: string;
  declare linkExpiry: string;
  declare linkBusy: boolean;
  declare linkError: string | undefined;
  declare linkProblem: Problem | undefined;
  declare createdHref: string | undefined;
  declare withheld: Link | undefined;
  declare editing: LinkEdit | undefined;
  declare inheritBusy: boolean;
  declare inheritError: string | undefined;
  declare inheritProblem: Problem | undefined;
  declare notice: string;

  private abort: AbortController | undefined;
  /** The parameters of the last link creation, reused by "Create a new link" after a withheld token. */
  private lastLinkInput: CreateLinkInput | undefined;

  constructor() {
    super();
    this.open = false;
    this.resourceName = "";
    this.source = undefined;
    this.allowEmail = false;
    this.canInherit = false;
    this.linkHref = undefined;
    this.names = new Map();
    this.inherit = true;
    this.resetState();
    new LocaleController(this);
  }

  private resetState(): void {
    this.shares = undefined;
    this.listProblem = undefined;
    this.picks = [];
    this.role = "viewer";
    this.message = "";
    this.expiry = "";
    this.adding = false;
    this.addError = undefined;
    this.addProblem = undefined;
    this.invitations = [];
    this.rowBusy = undefined;
    this.rowProblem = undefined;
    this.links = undefined;
    this.linksProblem = undefined;
    this.linkRole = "viewer";
    this.linkAudience = "tenant";
    this.linkPassword = "";
    this.linkExpiry = "";
    this.linkBusy = false;
    this.linkError = undefined;
    this.linkProblem = undefined;
    this.createdHref = undefined;
    this.withheld = undefined;
    this.editing = undefined;
    this.inheritBusy = false;
    this.inheritError = undefined;
    this.inheritProblem = undefined;
    this.notice = "";
    this.lastLinkInput = undefined;
  }

  override disconnectedCallback(): void {
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("open")) {
      if (this.open) void this.reload();
      else {
        // The one-time link address and the session's invitations go with the dialog.
        this.abort?.abort();
        this.resetState();
      }
    }
  }

  /** Loads the shares and the links. Resolves when rendered. */
  async reload(): Promise<void> {
    this.abort?.abort();
    const source = this.source;
    if (!source) return;
    const ctl = new AbortController();
    this.abort = ctl;
    this.listProblem = undefined;
    this.linksProblem = undefined;
    const [shares, links] = await Promise.allSettled([source.listShares(ctl.signal), source.listLinks(ctl.signal)]);
    if (ctl.signal.aborted) return;
    if (shares.status === "fulfilled") {
      this.shares = shares.value.items.filter((s) => s.state === "active" || s.state === "pending_approval");
      this.inherit = shares.value.inherit;
      void this.nameUsers(this.shares, ctl.signal);
    } else if (!isAbort(shares.reason, ctl.signal)) {
      this.shares = [];
      this.listProblem = problemOf(shares.reason);
    }
    if (links.status === "fulfilled") this.links = links.value.filter((l) => l.state === "active");
    else if (!isAbort(links.reason, ctl.signal)) {
      this.links = [];
      this.linksProblem = problemOf(links.reason);
    }
    await this.updateComplete;
  }

  private async nameUsers(shares: readonly Share[], signal: AbortSignal): Promise<void> {
    const describe = this.source?.describeUser?.bind(this.source);
    if (!describe) return;
    const missing = [...new Set(shares.filter((s) => s.subject.kind === "user" && !this.names.has(s.subject.id)).map((s) => s.subject.id))];
    const found = await Promise.allSettled(missing.map(async (id) => [id, userLabel(await describe(id, signal))] as const));
    if (signal.aborted) return;
    const next = new Map(this.names);
    for (const r of found) if (r.status === "fulfilled") next.set(r.value[0], r.value[1]);
    this.names = next;
  }

  private nameOf(s: Share): string {
    const known = this.names.get(s.subject.id);
    if (known !== undefined) return known;
    return s.subject.kind === "group" ? t("share.unknown_group") : t("share.unknown_user");
  }

  override render(): TemplateResult {
    return html`<cs-dialog heading=${t("share.heading", { name: this.resourceName })} ?open=${this.open} @cs-close=${this.onClose}>
      <p class="visually-hidden" role="status" aria-live="polite">${this.notice}</p>
      ${this.renderInheritance()} ${this.renderAdd()} ${this.renderInvitations()} ${this.renderShares()} ${this.renderLinks()}
      <div class="footer" slot="footer">
        <cs-button variant="primary" class="done" @click=${() => this.renderRoot.querySelector("cs-dialog")?.close()}>${t("share.done")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  // ---- inheritance (6.5-5) ----

  private renderInheritance(): TemplateResult | typeof nothing {
    if (!this.canInherit && this.inherit) return nothing;
    return html`<section aria-labelledby="inherit-h">
      <h3 id="inherit-h">${t("share.inherit_heading")}</h3>
      ${this.inherit
        ? html`<p class="inherit-state" data-inherit="on">${t("share.inherit_on")}</p>`
        : html`<p class="inherit-state inherit-off" data-inherit="off"><span class="badge">${t("share.inherit_off_badge")}</span> ${t("share.inherit_off")}</p>`}
      ${this.inheritError !== undefined ? html`<p class="error inherit-error" role="alert">${this.inheritError}</p>` : nothing}
      ${this.inheritProblem ? html`<cs-error-banner dismissible .problem=${this.inheritProblem}></cs-error-banner>` : nothing}
      ${this.canInherit
        ? html`<label class="toggle"
            ><input type="checkbox" class="inherit-toggle" .checked=${live(this.inherit)} ?disabled=${this.inheritBusy || this.shares === undefined}
              @change=${(e: Event) => void this.setInherit((e.target as HTMLInputElement).checked)} />
            ${t("share.inherit_toggle")}</label
          >`
        : nothing}
    </section>`;
  }

  private async setInherit(inherit: boolean): Promise<void> {
    const source = this.source;
    if (!source || this.inheritBusy) return;
    this.inheritBusy = true;
    this.inheritError = undefined;
    this.inheritProblem = undefined;
    try {
      const r = await source.setInheritance(inherit);
      this.inherit = r.inherit;
      this.notice = r.inherit ? t("share.inherit_restored") : t("share.inherit_broken");
    } catch (e) {
      const p = problemOf(e);
      const text = sharingDetailMessage(p);
      if (text !== undefined) this.inheritError = text;
      else this.inheritProblem = p;
      // The toggle shows the state the server holds.
      this.requestUpdate();
    } finally {
      this.inheritBusy = false;
    }
  }

  // ---- add people ----

  private renderAdd(): TemplateResult {
    const source = this.source;
    return html`<section aria-labelledby="add-h">
      <h3 id="add-h">${t("share.add_heading")}</h3>
      <cs-people-picker .source=${source?.people} ?allow-email=${this.allowEmail} .selected=${this.picks} ?disabled=${this.adding}
        @cs-people-change=${(e: CustomEvent<PeopleChangeDetail>) => {
          this.picks = e.detail.selected;
          this.addError = undefined;
        }}></cs-people-picker>
      <div class="field">
        <label for="add-role">${t("share.role")}</label>
        <select id="add-role" class="add-role" aria-describedby=${this.addError !== undefined ? "add-error" : nothing}
          @change=${(e: Event) => {
            this.role = (e.target as HTMLSelectElement).value as ShareRole;
          }}>
          ${SHARE_ROLES.map((r) => html`<option value=${r} ?selected=${r === this.role}>${t(`share.role_${r}`)}</option>`)}
        </select>
      </div>
      <div class="field">
        <label for="add-message">${t("share.message")}</label>
        <textarea id="add-message" class="add-message" maxlength=${SHARE_MESSAGE_MAX} .value=${live(this.message)}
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
      ${this.addError !== undefined ? html`<p id="add-error" class="error add-error" role="alert">${this.addError}</p>` : nothing}
      ${this.addProblem ? html`<cs-error-banner dismissible .problem=${this.addProblem}></cs-error-banner>` : nothing}
      <cs-button variant="primary" class="add" ?busy=${this.adding} ?disabled=${this.picks.length === 0} @click=${() => void this.add()}>${t("share.add")}</cs-button>
    </section>`;
  }

  /** Shares with every chosen person (one request each; failures keep their person in the picker). */
  async add(): Promise<void> {
    const source = this.source;
    if (!source || this.adding || this.picks.length === 0) return;
    const expiresAtUs = this.expiry.length > 0 ? endOfDayMicros(this.expiry) : undefined;
    if (expiresAtUs !== undefined && expiresAtUs <= Date.now() * 1000) {
      this.addError = t("share.err_expiry_past");
      return;
    }
    this.adding = true;
    this.addError = undefined;
    this.addProblem = undefined;
    const failed: PersonPick[] = [];
    let shared = 0;
    const names = new Map(this.names);
    const invitations = [...this.invitations];
    try {
      for (const p of this.picks) {
        const subject = p.kind === "user" ? { user: p.id } : p.kind === "group" ? { group: p.id } : { email: p.email };
        try {
          const r = await source.createShare({
            subject,
            role: this.role,
            ...(this.message.trim().length > 0 && { message: this.message.trim() }),
            ...(expiresAtUs !== undefined && { expiresAtUs }),
          });
          shared++;
          if (r.kind === "email") {
            invitations.push({ shareId: r.share.share_id, email: r.share.subject.email, status: inviteStatus(r.share), resent: false });
          } else if (p.kind !== "email") {
            names.set(p.id, p.label);
          }
        } catch (e) {
          failed.push(p);
          const pr = problemOf(e);
          const text = sharingDetailMessage(pr);
          if (text !== undefined) this.addError = text;
          else this.addProblem = pr;
        }
      }
    } finally {
      this.adding = false;
    }
    this.names = names;
    this.invitations = invitations;
    this.picks = failed;
    if (failed.length === 0) {
      this.message = "";
      this.expiry = "";
    }
    if (shared > 0) {
      this.notice = t("share.added", { count: shared });
      await this.reloadShares();
    }
  }

  private async reloadShares(): Promise<void> {
    const source = this.source;
    if (!source) return;
    try {
      const page = await source.listShares();
      this.shares = page.items.filter((s) => s.state === "active" || s.state === "pending_approval");
      this.inherit = page.inherit;
      this.listProblem = undefined;
      await this.nameUsers(this.shares, new AbortController().signal);
    } catch (e) {
      this.listProblem = problemOf(e);
    }
  }

  // ---- invitations (share to email) ----

  private renderInvitations(): TemplateResult | typeof nothing {
    if (this.invitations.length === 0) return nothing;
    return html`<section aria-labelledby="inv-h">
      <h3 id="inv-h">${t("share.invitations_heading")}</h3>
      <ul class="rows">
        ${this.invitations.map(
          (inv) => html`<li class="row invitation" data-status=${inv.status}>
            <span class="who"><span>${inv.email}</span><span class="meta">${t(`share.invite_${inv.status}`)}</span></span>
            ${inv.status === "sent"
              ? html`<cs-button class="resend" ?busy=${this.rowBusy === inv.shareId} label=${t("share.resend_named", { email: inv.email })}
                  @click=${() => void this.resend(inv)}>${t("share.resend")}</cs-button>`
              : nothing}
          </li>`,
        )}
      </ul>
    </section>`;
  }

  private async resend(inv: Invitation): Promise<void> {
    const source = this.source;
    if (!source || this.rowBusy !== undefined) return;
    this.rowBusy = inv.shareId;
    this.rowProblem = undefined;
    try {
      await source.resendInvite(inv.shareId);
      this.invitations = this.invitations.map((i) => (i.shareId === inv.shareId ? { ...i, resent: true } : i));
      this.notice = t("share.resent", { email: inv.email });
    } catch (e) {
      this.rowProblem = { text: undefined, problem: problemOf(e) };
    } finally {
      this.rowBusy = undefined;
    }
  }

  // ---- people with access ----

  private renderShares(): TemplateResult {
    const shares = this.shares;
    const pending = shares?.filter((s) => s.state === "pending_approval").length ?? 0;
    return html`<section aria-labelledby="shares-h">
      <h3 id="shares-h">${t("share.people_heading")}</h3>
      ${this.listProblem ? html`<cs-error-banner .problem=${this.listProblem}></cs-error-banner>` : nothing}
      ${this.rowProblem?.text !== undefined ? html`<p class="error row-error" role="alert">${this.rowProblem.text}</p>` : nothing}
      ${this.rowProblem && this.rowProblem.text === undefined ? html`<cs-error-banner dismissible .problem=${this.rowProblem.problem}></cs-error-banner>` : nothing}
      ${pending > 0 ? html`<p class="pending-summary">${t("share.pending_summary", { count: pending })}</p>` : nothing}
      ${shares === undefined
        ? html`<cs-spinner label=${t("share.loading")}></cs-spinner>`
        : shares.length === 0
          ? html`<p class="muted no-shares">${t("share.no_shares")}</p>`
          : html`<ul class="rows">
              ${shares.map((s) => this.renderShare(s))}
            </ul>`}
    </section>`;
  }

  private renderShare(s: Share): TemplateResult {
    const name = this.nameOf(s);
    const busy = this.rowBusy === s.share_id;
    const expires = formatMicros(s.expires_at_us);
    return html`<li class="row share" data-share=${s.share_id} data-state=${s.state}>
      <span class="who">
        <span>${name}${s.subject.kind === "group" ? html` <span class="meta">${t("people.kind_group")}</span>` : nothing}</span>
        ${s.state === "pending_approval" ? html`<span class="badge pending">${t("share.pending_badge")}</span>` : nothing}
        ${expires !== undefined ? html`<span class="meta">${t("share.expires", { date: expires })}</span>` : nothing}
      </span>
      <span class="controls">
        <select class="share-role" aria-label=${t("share.role_for", { name })} ?disabled=${busy}
          @change=${(e: Event) => void this.changeRole(s, (e.target as HTMLSelectElement).value as ShareRole)}>
          ${SHARE_ROLES.map((r) => html`<option value=${r} ?selected=${r === s.role}>${t(`share.role_${r}`)}</option>`)}
        </select>
        <cs-button variant="ghost" class="remove" ?busy=${busy} label=${t("share.remove_named", { name })} @click=${() => void this.revoke(s, name)}
          >${t("share.remove")}</cs-button
        >
      </span>
    </li>`;
  }

  private async changeRole(s: Share, role: ShareRole): Promise<void> {
    const source = this.source;
    if (!source || role === s.role) return;
    this.rowBusy = s.share_id;
    this.rowProblem = undefined;
    try {
      const updated = await source.updateShare(s.share_id, { role });
      this.shares = this.shares?.map((x) => (x.share_id === s.share_id ? updated : x));
      this.notice = t("share.role_changed", { name: this.nameOf(s), role: t(`share.role_${updated.role}`) });
    } catch (e) {
      const p = problemOf(e);
      this.rowProblem = { text: sharingDetailMessage(p), problem: p };
      // Show the role the server still holds.
      this.shares = this.shares ? [...this.shares] : undefined;
      await this.updateComplete;
      const sel = this.renderRoot.querySelector<HTMLSelectElement>(`li[data-share="${s.share_id}"] select.share-role`);
      if (sel) sel.value = s.role;
    } finally {
      this.rowBusy = undefined;
    }
  }

  private async revoke(s: Share, name: string): Promise<void> {
    const source = this.source;
    if (!source || this.rowBusy !== undefined) return;
    this.rowBusy = s.share_id;
    this.rowProblem = undefined;
    try {
      await source.revokeShare(s.share_id);
      this.shares = this.shares?.filter((x) => x.share_id !== s.share_id);
      this.notice = t("share.removed", { name });
    } catch (e) {
      const p = problemOf(e);
      this.rowProblem = { text: sharingDetailMessage(p), problem: p };
    } finally {
      this.rowBusy = undefined;
    }
  }

  // ---- links (6.5-3) ----

  private renderLinks(): TemplateResult {
    const links = this.links;
    return html`<section aria-labelledby="links-h">
      <h3 id="links-h">${t("share.links_heading")}</h3>
      ${this.linksProblem ? html`<cs-error-banner .problem=${this.linksProblem}></cs-error-banner>` : nothing}
      ${this.renderCreated()}
      ${links === undefined
        ? html`<cs-spinner label=${t("share.loading")}></cs-spinner>`
        : links.length === 0
          ? html`<p class="muted no-links">${t("share.no_links")}</p>`
          : html`<ul class="rows">
              ${links.map((l) => this.renderLink(l))}
            </ul>`}
      ${this.renderLinkForm()}
    </section>`;
  }

  private linkSummary(l: Link): string {
    const parts = [t(`share.role_${l.role}`), t(`share.audience_${l.audience}`)];
    if (l.password_protected) parts.push(t("share.link_password_protected"));
    const expires = formatMicros(l.expires_at_us);
    if (expires !== undefined) parts.push(t("share.expires", { date: expires }));
    return parts.join(" · ");
  }

  private renderLink(l: Link): TemplateResult {
    const busy = this.rowBusy === l.link_share_id;
    const summary = this.linkSummary(l);
    const edit = this.editing?.linkId === l.link_share_id ? this.editing : undefined;
    return html`<li class="row link" data-link=${l.link_share_id}>
      <span class="who"><span>${t("share.link_label")}</span><span class="meta">${summary}</span></span>
      <span class="controls">
        <cs-button variant="ghost" class="edit-link" label=${t("share.edit_link_named", { summary })}
          @click=${() => {
            this.editing = edit ? undefined : { linkId: l.link_share_id, role: l.role, audience: l.audience, passwordAction: "keep", password: "", expiry: microsToDate(l.expires_at_us) };
            this.linkError = undefined;
          }}>${t("share.edit_link")}</cs-button>
        <cs-button variant="ghost" class="revoke-link" ?busy=${busy} label=${t("share.revoke_link_named", { summary })} @click=${() => void this.revokeLink(l)}
          >${t("share.revoke_link")}</cs-button
        >
      </span>
      ${edit ? this.renderLinkEdit(l, edit) : nothing}
    </li>`;
  }

  private renderLinkEdit(l: Link, edit: LinkEdit): TemplateResult {
    const id = l.link_share_id;
    return html`<form class="link-edit" aria-label=${t("share.edit_link")} @submit=${(e: Event) => {
      e.preventDefault();
      void this.saveLink(l, edit);
    }}>
      <div class="field">
        <label for=${`er-${id}`}>${t("share.role")}</label>
        <select id=${`er-${id}`} class="edit-role" @change=${(e: Event) => {
          edit.role = (e.target as HTMLSelectElement).value as LinkRole;
        }}>
          ${LINK_ROLES.map((r) => html`<option value=${r} ?selected=${r === edit.role}>${t(`share.role_${r}`)}</option>`)}
        </select>
      </div>
      <div class="field">
        <label for=${`ea-${id}`}>${t("share.audience")}</label>
        <select id=${`ea-${id}`} class="edit-audience" @change=${(e: Event) => {
          edit.audience = (e.target as HTMLSelectElement).value as LinkAudience;
        }}>
          ${(["tenant", "anyone"] as const).map((a) => html`<option value=${a} ?selected=${a === edit.audience}>${t(`share.audience_${a}`)}</option>`)}
        </select>
      </div>
      <div class="field">
        <label for=${`ep-${id}`}>${t("share.link_password")}</label>
        <select id=${`ep-${id}`} class="edit-password-action" @change=${(e: Event) => {
          edit.passwordAction = (e.target as HTMLSelectElement).value as LinkPasswordAction;
          this.requestUpdate();
        }}>
          <option value="keep" ?selected=${edit.passwordAction === "keep"}>${l.password_protected ? t("share.password_keep") : t("share.password_none")}</option>
          <option value="set" ?selected=${edit.passwordAction === "set"}>${t("share.password_set")}</option>
          ${l.password_protected ? html`<option value="remove" ?selected=${edit.passwordAction === "remove"}>${t("share.password_remove")}</option>` : nothing}
        </select>
        ${edit.passwordAction === "set"
          ? html`<label for=${`epw-${id}`}>${t("share.new_password")}</label>
              <input id=${`epw-${id}`} class="edit-password" type="password" autocomplete="new-password" minlength=${LINK_PASSWORD_MIN} maxlength=${LINK_PASSWORD_MAX}
                aria-describedby="pw-hint" @input=${(e: Event) => {
                  edit.password = (e.target as HTMLInputElement).value;
                }} />`
          : nothing}
      </div>
      <div class="field">
        <label for=${`ee-${id}`}>${t("share.expiry")}</label>
        <input id=${`ee-${id}`} class="edit-expiry" type="date" min=${todayDate()} .value=${edit.expiry} @change=${(e: Event) => {
          edit.expiry = (e.target as HTMLInputElement).value;
        }} />
      </div>
      <cs-button variant="primary" class="save-link" ?busy=${this.rowBusy === id} @click=${() => void this.saveLink(l, edit)}>${t("share.save_link")}</cs-button>
    </form>`;
  }

  private async saveLink(l: Link, edit: LinkEdit): Promise<void> {
    const source = this.source;
    if (!source || this.rowBusy !== undefined) return;
    const input: { -readonly [K in keyof UpdateLinkInput]: UpdateLinkInput[K] } = {};
    if (edit.role !== l.role) input.role = edit.role;
    if (edit.audience !== l.audience) input.audience = edit.audience;
    if (edit.passwordAction === "remove") input.password = null;
    if (edit.passwordAction === "set") {
      if (edit.password.length < LINK_PASSWORD_MIN || edit.password.length > LINK_PASSWORD_MAX) {
        this.linkError = t("share.err_password_length", { min: LINK_PASSWORD_MIN, max: LINK_PASSWORD_MAX });
        return;
      }
      input.password = edit.password;
    }
    const expires = edit.expiry.length > 0 ? endOfDayMicros(edit.expiry) : null;
    if (expires !== undefined && expires !== l.expires_at_us && microsToDate(expires) !== microsToDate(l.expires_at_us)) input.expiresAtUs = expires;
    if (Object.keys(input).length === 0) {
      this.editing = undefined;
      return;
    }
    this.rowBusy = l.link_share_id;
    this.linkError = undefined;
    this.linkProblem = undefined;
    try {
      const updated = await source.updateLink(l.link_share_id, input);
      this.links = this.links?.map((x) => (x.link_share_id === l.link_share_id ? updated : x));
      this.editing = undefined;
      this.notice = t("share.link_updated");
    } catch (e) {
      const p = problemOf(e);
      const text = sharingDetailMessage(p);
      if (text !== undefined) this.linkError = text;
      else this.linkProblem = p;
    } finally {
      this.rowBusy = undefined;
    }
  }

  private async revokeLink(l: Link): Promise<void> {
    const source = this.source;
    if (!source || this.rowBusy !== undefined) return;
    this.rowBusy = l.link_share_id;
    this.linkProblem = undefined;
    try {
      await source.revokeLink(l.link_share_id);
      this.links = this.links?.filter((x) => x.link_share_id !== l.link_share_id);
      if (this.editing?.linkId === l.link_share_id) this.editing = undefined;
      this.notice = t("share.link_revoked");
    } catch (e) {
      this.linkProblem = problemOf(e);
    } finally {
      this.rowBusy = undefined;
    }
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
        ${(["tenant", "anyone"] as const).map(
          (a) => html`<label><input type="radio" name="audience" class=${`audience-${a}`} value=${a} .checked=${live(this.linkAudience === a)}
              @change=${() => {
                this.linkAudience = a;
              }} />${t(`share.audience_${a}`)}</label>`,
        )}
      </fieldset>
      <div class="field">
        <label for="link-password">${t("share.link_password_optional")}</label>
        <input id="link-password" class="link-password" type="password" autocomplete="new-password" maxlength=${LINK_PASSWORD_MAX} aria-describedby="pw-hint"
          .value=${live(this.linkPassword)} @input=${(e: Event) => {
            this.linkPassword = (e.target as HTMLInputElement).value;
          }} />
        <span id="pw-hint" class="meta">${t("share.password_hint", { min: LINK_PASSWORD_MIN, max: LINK_PASSWORD_MAX })}</span>
      </div>
      <div class="field">
        <label for="link-expiry">${t("share.expiry")}</label>
        <input id="link-expiry" class="link-expiry" type="date" min=${todayDate()} .value=${live(this.linkExpiry)} @change=${(e: Event) => {
          this.linkExpiry = (e.target as HTMLInputElement).value;
        }} />
      </div>
      ${this.linkError !== undefined ? html`<p class="error link-error" role="alert">${this.linkError}</p>` : nothing}
      ${this.linkProblem ? html`<cs-error-banner dismissible .problem=${this.linkProblem}></cs-error-banner>` : nothing}
      <cs-button class="create-link" ?busy=${this.linkBusy} @click=${() => void this.createLink()}>${t("share.create_link")}</cs-button>
    </form>`;
  }

  /** Creates a link from the form. */
  async createLink(): Promise<void> {
    if (this.linkPassword.length > 0 && (this.linkPassword.length < LINK_PASSWORD_MIN || this.linkPassword.length > LINK_PASSWORD_MAX)) {
      this.linkError = t("share.err_password_length", { min: LINK_PASSWORD_MIN, max: LINK_PASSWORD_MAX });
      return;
    }
    const expiresAtUs = this.linkExpiry.length > 0 ? endOfDayMicros(this.linkExpiry) : undefined;
    if (expiresAtUs !== undefined && expiresAtUs <= Date.now() * 1000) {
      this.linkError = t("share.err_expiry_past");
      return;
    }
    const input: CreateLinkInput = {
      role: this.linkRole,
      audience: this.linkAudience,
      ...(this.linkPassword.length > 0 && { password: this.linkPassword }),
      ...(expiresAtUs !== undefined && { expiresAtUs }),
    };
    if (await this.doCreateLink(input)) {
      this.linkPassword = "";
      this.linkExpiry = "";
    }
  }

  private async doCreateLink(input: CreateLinkInput): Promise<boolean> {
    const source = this.source;
    if (!source || this.linkBusy) return false;
    this.linkBusy = true;
    this.linkError = undefined;
    this.linkProblem = undefined;
    this.createdHref = undefined;
    this.withheld = undefined;
    try {
      const link = await source.createLink(input);
      this.lastLinkInput = input;
      this.links = [...(this.links ?? []).filter((l) => l.link_share_id !== link.link_share_id), link];
      // A replayed create answers without the token (rev 14 (4)): it can never be shown again.
      if (link.token === null) {
        this.withheld = link;
        this.notice = t("share.link_withheld");
      } else {
        this.createdHref = this.linkHref ? this.linkHref(link.token) : link.token;
        this.notice = t("share.link_created");
      }
      return true;
    } catch (e) {
      const p = problemOf(e);
      const text = sharingDetailMessage(p);
      if (text !== undefined) this.linkError = text;
      else this.linkProblem = p;
      return false;
    } finally {
      this.linkBusy = false;
    }
  }

  private renderCreated(): TemplateResult | typeof nothing {
    if (this.createdHref !== undefined) {
      return html`<div class="created" role="group" aria-labelledby="created-h">
        <strong id="created-h">${t("share.link_created")}</strong>
        <label for="created-url">${t("share.link_address")}</label>
        <input id="created-url" class="created-url" type="text" readonly .value=${this.createdHref} @focus=${(e: Event) => {
          (e.target as HTMLInputElement).select();
        }} />
        <p class="meta">${t("share.link_once")}</p>
        <cs-button variant="primary" class="copy-link" @click=${() => void this.copyLink()}>${t("share.copy_link")}</cs-button>
      </div>`;
    }
    if (this.withheld !== undefined) {
      return html`<div class="created withheld" role="group" aria-labelledby="withheld-h">
        <strong id="withheld-h">${t("share.link_withheld_heading")}</strong>
        <p>${t("share.link_withheld")}</p>
        <cs-button variant="primary" class="recreate-link" ?busy=${this.linkBusy} @click=${() => void this.recreateLink()}>${t("share.recreate_link")}</cs-button>
      </div>`;
    }
    return nothing;
  }

  private async copyLink(): Promise<void> {
    const href = this.createdHref;
    if (href === undefined) return;
    try {
      await navigator.clipboard.writeText(href);
      this.notice = t("share.link_copied");
    } catch {
      this.renderRoot.querySelector<HTMLInputElement>("#created-url")?.select();
      this.notice = t("share.link_copy_failed");
    }
  }

  /** After a replayed create (no token): revoke the link that cannot be shown and create a new one. */
  private async recreateLink(): Promise<void> {
    const source = this.source;
    const old = this.withheld;
    const input = this.lastLinkInput;
    if (!source || !old || !input) return;
    try {
      await source.revokeLink(old.link_share_id);
      this.links = this.links?.filter((l) => l.link_share_id !== old.link_share_id);
    } catch (e) {
      this.linkProblem = problemOf(e);
      return;
    }
    await this.doCreateLink(input);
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
