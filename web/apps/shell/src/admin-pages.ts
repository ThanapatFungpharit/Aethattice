// Administration pages (contract M2 §8.6, §10): users and guests, groups and their members, tenant roles and the
// tenant policy. The shell offers them to callers who hold `admin_read`; without `admin_write` they are read-only.
// Every change runs through the shell's step-up.
import "@cs/components";
import {
  LocaleController,
  formatTime,
  kindLabel,
  problemOf,
  reasonOf,
  unknownSubject,
  userLabel,
  type PeopleChangeDetail,
  type PeopleSource,
  type PersonPick,
} from "@cs/components";
import {
  ALLOW_DENY,
  CursorPager,
  RetryKey,
  TENANT_ROLES,
  USER_KINDS,
  isStepUpRequired,
  t,
  type AdminClient,
  type AdminUser,
  type AllowDeny,
  type DirectoryGroup,
  type Page,
  type Problem,
  type RoleGrant,
  type Subject,
  type TenantPolicy,
  type TenantRole,
  type UserKind,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyDeclarations, type PropertyValues, type TemplateResult } from "lit";
import { live } from "lit/directives/live.js";
import { resourcePageStyles } from "./resource-common";
import type { StepUpRunner } from "./security-pages";

export const ADMIN_SECTIONS = ["users", "groups", "roles", "policy"] as const;
export type AdminSection = (typeof ADMIN_SECTIONS)[number];

const adminStyles = [
  resourcePageStyles,
  css`
    table {
      width: 100%;
      border-collapse: collapse;
      margin-block: var(--cs-space-3);
    }
    th,
    td {
      padding: var(--cs-space-2) var(--cs-space-3);
      border-bottom: 1px solid var(--cs-color-border);
      text-align: start;
      overflow-wrap: anywhere;
    }
    thead th,
    .meta {
      color: var(--cs-color-text-muted);
      font-size: var(--cs-font-size-sm);
    }
    tbody th {
      font-weight: var(--cs-font-weight-medium);
    }
    .filters,
    .actions {
      display: flex;
      flex-wrap: wrap;
      align-items: end;
      gap: var(--cs-space-2);
    }
    .field {
      display: grid;
      gap: var(--cs-space-1);
    }
    .form {
      display: grid;
      gap: var(--cs-space-3);
      max-width: 32rem;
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
    section {
      margin-block-end: var(--cs-space-5);
    }
    h2 {
      font-size: var(--cs-font-size-lg);
      margin: 0 0 var(--cs-space-2);
    }
    ul.people {
      list-style: none;
      margin: 0 0 var(--cs-space-3);
      padding: 0;
    }
    ul.people > li {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--cs-space-2);
      min-height: var(--cs-target-min);
      border-bottom: 1px solid var(--cs-color-border);
    }
    .failure {
      margin: 0 0 var(--cs-space-2);
      color: var(--cs-color-danger-text);
    }
    .secret {
      display: grid;
      gap: var(--cs-space-2);
      padding: var(--cs-space-3);
      border: 1px solid var(--cs-color-border-strong);
      border-radius: var(--cs-radius-md);
    }
  `,
];

const text = (e: Event): string => (e.target as HTMLInputElement | HTMLSelectElement).value;
const checked = (e: Event): boolean => (e.target as HTMLInputElement).checked;

/** What the pages have in common: who may change something, one change at a time, and how a failure is shown. */
abstract class AdminPage extends LitElement {
  static override properties: PropertyDeclarations = {
    admin: { attribute: false },
    writable: { type: Boolean },
    runWithStepUp: { attribute: false },
    refused: { state: true },
    busy: { state: true },
    problem: { state: true },
    failure: { state: true },
    notice: { state: true },
  };

  static override styles = adminStyles;

  declare admin: AdminClient | undefined;
  /** The caller holds `admin_write`, as far as the shell can tell; the server decides. */
  declare writable: boolean;
  declare runWithStepUp: StepUpRunner;
  /** The server refused a change: the page is read-only from then on. */
  declare refused: boolean;
  /** Which change is running. */
  declare busy: string | undefined;
  declare problem: Problem | undefined;
  /** A failure this page can explain better than the problem does. */
  declare failure: string | undefined;
  declare notice: string;

  constructor() {
    super();
    this.admin = undefined;
    this.writable = false;
    this.runWithStepUp = (op) => op();
    this.refused = false;
    this.busy = undefined;
    this.problem = undefined;
    this.failure = undefined;
    this.notice = "";
    new LocaleController(this);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (changed.has("admin") && this.isConnected) void this.reload();
  }

  /** Reads the page's data from the start. */
  abstract reload(): Promise<void>;

  protected get canWrite(): boolean {
    return this.writable && !this.refused;
  }

  protected clear(): void {
    this.problem = undefined;
    this.failure = undefined;
    this.notice = "";
  }

  /** Runs a read; its failure is shown with a reload. */
  protected async read(run: (admin: AdminClient) => Promise<void>): Promise<void> {
    if (!this.admin) return;
    try {
      await run(this.admin);
    } catch (e) {
      this.problem = problemOf(e);
    }
    await this.updateComplete;
  }

  /**
   * Runs one change. `explain` may word a failure for its place on the page. True when it was done.
   */
  protected async change(what: string, run: (admin: AdminClient) => Promise<void>, explain?: (p: Problem) => string | undefined): Promise<boolean> {
    const admin = this.admin;
    if (!admin || this.busy !== undefined) return false;
    this.busy = what;
    this.clear();
    try {
      await this.runWithStepUp(() => run(admin));
      return true;
    } catch (e) {
      const p = problemOf(e);
      const said = isStepUpRequired(e) ? t("security.step_up_cancelled") : (explain?.(p) ?? reasonOf(p));
      if (said !== undefined) this.failure = said;
      else this.problem = p;
      if (p.code === "permission_denied") this.refused = true;
      return false;
    } finally {
      this.busy = undefined;
    }
  }

  protected renderStatus(): TemplateResult {
    return html`<p class="notice" role="status" aria-live="polite">${this.notice}</p>
      ${this.canWrite ? nothing : html`<p class="read-only">${t("admin.read_only")}</p>`} ${this.renderFailure()}`;
  }

  protected renderFailure(): TemplateResult {
    return html`${this.failure !== undefined ? html`<p class="failure" role="alert">${this.failure}</p>` : nothing}
    ${this.problem
      ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
          <div class="reload-row"><cs-button class="reload" @click=${() => {
            this.clear();
            void this.reload();
          }}>${t("listing.reload")}</cs-button></div>`
      : nothing}`;
  }

  protected renderMore(done: boolean, more: () => Promise<void>): TemplateResult | typeof nothing {
    return done ? nothing : html`<cs-button class="load-more" @click=${() => void more()}>${t("listing.load_more")}</cs-button>`;
  }
}

/** Finds people and groups for memberships and roles. */
function peopleSource(admin: AdminClient, accept: (u: AdminUser) => boolean): PeopleSource {
  const page = { pageSize: 10 };
  return {
    searchUsers: async (q, signal) => {
      const r = await admin.listUsers({ q, ...page, ...(signal !== undefined && { signal }) });
      return { ...r, items: r.items.filter(accept) };
    },
    searchGroups: (q, signal) => admin.listGroups({ q, ...page, ...(signal !== undefined && { signal }) }),
  };
}

type Names = ReadonlyMap<string, AdminUser | DirectoryGroup>;

/** A list of subjects with their names and, for writers, a button to remove each. */
function renderSubjects(subjects: readonly Subject[], names: Names, busy: string | undefined, remove: ((s: Subject, name: string) => void) | undefined): TemplateResult {
  return html`<ul class="people">
    ${subjects.map((s) => {
      const known = names.get(s.id);
      const user = known !== undefined && "login" in known ? known : undefined;
      const name = subjectName(s, names);
      const meta = [
        ...(user !== undefined && user.login !== name ? [user.login] : []),
        ...(s.kind === "group" || user?.kind === "guest" ? [kindLabel({ kind: s.kind, guest: user?.kind === "guest" })] : []),
        ...(user?.state === "disabled" ? [t("admin.state_disabled")] : []),
      ];
      return html`<li data-subject=${s.id}>
        <span>${name}${meta.length > 0 ? html` <span class="meta">${meta.join(" · ")}</span>` : nothing}</span>
        ${remove
          ? html`<cs-button variant="ghost" class="remove" label=${t("admin.remove_named", { name })} ?busy=${busy === s.id} ?disabled=${busy !== undefined}
              @click=${() => {
                remove(s, name);
              }}>${t("admin.remove")}</cs-button>`
          : nothing}
      </li>`;
    })}
  </ul>`;
}

function subjectName(s: Subject, names: Names): string {
  const known = names.get(s.id);
  if (known === undefined) return unknownSubject(s);
  return "login" in known ? userLabel(known) : known.name;
}

// ---- users ----

/** A token shown once: a setup link or an administrator-assisted recovery. */
interface Secret {
  readonly kind: "setup" | "recovery";
  readonly url: string;
  readonly at: string;
}

interface UserForm {
  display_name: string;
  email: string;
  email_verified: boolean;
}

const formOf = (u: AdminUser): UserForm => ({ display_name: u.display_name ?? "", email: u.email ?? "", email_verified: u.email_verified });

/** Where the shell takes a setup or recovery token (it removes it from the address bar at once). */
export function tokenUrl(kind: Secret["kind"], token: string): string {
  return `${location.origin}/#/${kind === "setup" ? "register" : "recover"}/${encodeURIComponent(token)}`;
}

/**
 * Users and guests: search, create, change, disable and enable, setup links and assisted recovery. A setup or
 * recovery link is shown once and forgotten when the dialog closes; it is never stored or logged.
 */
export class CsAdminUsersPage extends AdminPage {
  static override properties = {
    query: { state: true },
    kind: { state: true },
    users: { state: true },
    done: { state: true },
    creating: { state: true },
    login: { state: true },
    newName: { state: true },
    newKind: { state: true },
    loginError: { state: true },
    user: { state: true },
    form: { state: true },
    confirming: { state: true },
    secret: { state: true },
  };

  declare query: string;
  declare kind: UserKind | "";
  declare users: readonly AdminUser[] | undefined;
  declare done: boolean;
  declare creating: boolean;
  declare login: string;
  declare newName: string;
  declare newKind: UserKind;
  declare loginError: string | undefined;
  /** The user whose dialog is open. */
  declare user: AdminUser | undefined;
  declare form: UserForm;
  /** Disabling ends every session of the user, so it is confirmed. */
  declare confirming: boolean;
  declare secret: Secret | undefined;

  private pager: CursorPager<AdminUser> | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly key = new RetryKey();

  constructor() {
    super();
    this.query = "";
    this.kind = "";
    this.users = undefined;
    this.done = false;
    this.creating = false;
    this.login = "";
    this.newName = "";
    this.newKind = "member";
    this.loginError = undefined;
    this.user = undefined;
    this.form = { display_name: "", email: "", email_verified: false };
    this.confirming = false;
    this.secret = undefined;
  }

  override disconnectedCallback(): void {
    clearTimeout(this.timer);
    this.secret = undefined;
    super.disconnectedCallback();
  }

  async reload(): Promise<void> {
    const { admin, query, kind } = this;
    if (!admin) return;
    this.pager = new CursorPager<AdminUser>((cursor) => admin.listUsers({ q: query, ...(kind !== "" && { kind }), ...(cursor !== undefined && { cursor }) }));
    await this.more();
  }

  private async more(): Promise<void> {
    const pager = this.pager;
    await this.read(async () => {
      const r = await pager?.loadMore();
      // A newer search has taken over.
      if (!r || pager !== this.pager) return;
      this.users = r.items;
      this.done = r.done;
    });
  }

  private search(query: string): void {
    this.query = query;
    clearTimeout(this.timer);
    this.timer = setTimeout(() => void this.reload(), 250);
  }

  private open(user: AdminUser): void {
    this.clear();
    this.user = user;
    this.form = formOf(user);
    this.confirming = false;
    this.secret = undefined;
  }

  private replace(user: AdminUser): void {
    this.user = user;
    this.form = formOf(user);
    this.users = this.users?.map((u) => (u.id === user.id ? user : u));
  }

  async create(): Promise<void> {
    const login = this.login.trim();
    const name = this.newName.trim();
    this.loginError = login.length === 0 ? t("admin.login_required") : undefined;
    if (this.loginError !== undefined) return;
    const input = { login, kind: this.newKind, ...(name.length > 0 && { display_name: name }) };
    let made: AdminUser | undefined;
    await this.change(
      "create",
      async (admin) => {
        try {
          made = await admin.createUser(input, { idempotencyKey: this.key.for(input) });
          this.key.settle();
        } catch (e) {
          this.key.settle(e);
          throw e;
        }
      },
      (p) => (p.code === "conflict" ? t("admin.login_taken") : undefined),
    );
    if (!made) return;
    this.creating = false;
    this.login = "";
    this.newName = "";
    this.newKind = "member";
    await this.reload();
    // The new user cannot sign in before they have a setup link.
    this.open(made);
    this.notice = t("admin.user_created", { login: made.login });
  }

  private async save(change: Parameters<AdminClient["updateUser"]>[1], notice: string): Promise<void> {
    const user = this.user;
    if (!user) return;
    const ok = await this.change("save", async (admin) => {
      this.replace(await admin.updateUser(user.id, change, user.version));
    });
    this.confirming = false;
    if (ok) this.notice = notice;
  }

  private saveForm(): void {
    const user = this.user;
    if (!user) return;
    const old = formOf(user);
    const form = { ...this.form, display_name: this.form.display_name.trim(), email: this.form.email.trim() };
    const change = {
      ...(form.display_name !== old.display_name && { display_name: form.display_name }),
      ...(form.email !== old.email && { email: form.email }),
      ...((form.email_verified !== old.email_verified || form.email !== old.email) && { email_verified: form.email_verified }),
    };
    if (Object.keys(change).length > 0) void this.save(change, t("admin.saved"));
  }

  /** After a stale version: the present state of the user, for another try. */
  private async reloadUser(): Promise<void> {
    const id = this.user?.id;
    if (id === undefined) return;
    this.clear();
    await this.read(async (admin) => {
      this.replace(await admin.getUser(id));
    });
  }

  private async issue(kind: Secret["kind"]): Promise<void> {
    const user = this.user;
    if (!user) return;
    this.secret = undefined;
    let secret: Secret | undefined;
    await this.change(kind, async (admin) => {
      if (kind === "setup") {
        const r = await admin.createSetupLink(user.id);
        secret = { kind, url: tokenUrl(kind, r.token), at: r.expires_at };
      } else {
        const r = await admin.startRecovery(user.id);
        secret = { kind, url: tokenUrl(kind, r.token), at: r.available_at };
      }
    });
    // The dialog may have been closed or moved on meanwhile; then nobody would see the link.
    if (this.user?.id === user.id) this.secret = secret;
  }

  private async copySecret(): Promise<void> {
    if (!this.secret) return;
    try {
      await navigator.clipboard.writeText(this.secret.url);
      this.notice = t("share.link_copied");
    } catch {
      this.renderRoot.querySelector<HTMLInputElement>(".secret-url")?.select();
      this.notice = t("share.link_copy_failed");
    }
  }

  override render(): TemplateResult {
    const dialog = this.creating || this.user !== undefined;
    return html`<h1>${t("nav.admin_users")}</h1>
      ${dialog ? nothing : this.renderStatus()}
      <div class="filters">
        <cs-text-field class="search" type="text" label=${t("admin.search_users")} .value=${this.query} @input=${(e: Event) => {
          this.search(text(e));
        }}></cs-text-field>
        <span class="field">
          <label for="kind">${t("admin.kind")}</label>
          <select id="kind" @change=${(e: Event) => {
            this.kind = text(e) as UserKind | "";
            void this.reload();
          }}>
            <option value="">${t("admin.kind_all")}</option>
            ${USER_KINDS.map((k) => html`<option value=${k}>${t(`admin.kind_${k}`)}</option>`)}
          </select>
        </span>
        ${this.canWrite
          ? html`<cs-button variant="primary" class="new-user" aria-haspopup="dialog" @click=${() => {
              this.clear();
              this.loginError = undefined;
              this.creating = true;
            }}>${t("admin.new_user")}</cs-button>`
          : nothing}
      </div>
      ${this.renderTable()} ${this.renderCreate()} ${this.renderUser()}`;
  }

  private renderTable(): TemplateResult | typeof nothing {
    const users = this.users;
    if (!users) return this.problem ? nothing : html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`;
    if (users.length === 0 && this.done) return html`<p class="none" role="status">${t("admin.no_users")}</p>`;
    return html`<table>
        <thead>
          <tr>
            ${["name", "login", "kind", "state", "email", "actions"].map((c) => html`<th scope="col">${t(`admin.${c}`)}</th>`)}
          </tr>
        </thead>
        <tbody>
          ${users.map(
            (u) => html`<tr data-user=${u.id}>
              <th scope="row">${userLabel(u)}</th>
              <td>${u.login}</td>
              <td>${t(`admin.kind_${u.kind}`)}</td>
              <td>${t(`admin.state_${u.state}`)}</td>
              <td>${u.email ?? "—"}${u.email !== null ? html` <span class="meta">${t(u.email_verified ? "admin.verified" : "admin.unverified")}</span>` : nothing}</td>
              <td>
                <cs-button class="open-user" aria-haspopup="dialog" label=${t("admin.details_named", { name: userLabel(u) })} @click=${() => {
                  this.open(u);
                }}>${t("admin.details")}</cs-button>
              </td>
            </tr>`,
          )}
        </tbody>
      </table>
      ${this.renderMore(this.done, () => this.more())}`;
  }

  private renderCreate(): TemplateResult {
    return html`<cs-dialog class="create" heading=${t("admin.new_user")} ?open=${this.creating} @cs-close=${() => {
      this.creating = false;
      this.clear();
    }}>
      <form class="form" @submit=${(e: Event) => {
        e.preventDefault();
        void this.create();
      }}>
        ${this.creating ? this.renderFailure() : nothing}
        <cs-text-field class="login" label=${t("admin.login")} required autocomplete="off" .value=${this.login} .error=${this.loginError} @input=${(e: Event) => {
          this.login = text(e);
        }}></cs-text-field>
        <cs-text-field class="new-name" label=${t("admin.display_name")} autocomplete="off" .value=${this.newName} @input=${(e: Event) => {
          this.newName = text(e);
        }}></cs-text-field>
        <span class="field">
          <label for="new-kind">${t("admin.kind")}</label>
          <select id="new-kind" .value=${live(this.newKind)} @change=${(e: Event) => {
            this.newKind = text(e) as UserKind;
          }}>
            ${USER_KINDS.map((k) => html`<option value=${k} ?selected=${k === this.newKind}>${t(`admin.kind_${k}`)}</option>`)}
          </select>
        </span>
      </form>
      <div class="dialog-actions" slot="footer">
        <cs-button @click=${() => this.renderRoot.querySelector<HTMLElementTagNameMap["cs-dialog"]>("cs-dialog.create")?.close()}>${t("browser.cancel")}</cs-button>
        <cs-button variant="primary" class="submit-user" ?busy=${this.busy === "create"} @click=${() => void this.create()}>${t("browser.create")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  private renderUser(): TemplateResult {
    const u = this.user;
    return html`<cs-dialog class="user" heading=${u ? userLabel(u) : ""} ?open=${u !== undefined} @cs-close=${() => {
      // The one-time link goes with the dialog.
      this.user = undefined;
      this.secret = undefined;
      this.clear();
    }}>
      ${u ? this.renderUserBody(u) : nothing}
      <div class="dialog-actions" slot="footer">
        <cs-button class="close-user" @click=${() => this.renderRoot.querySelector<HTMLElementTagNameMap["cs-dialog"]>("cs-dialog.user")?.close()}
          >${t("dialog.close")}</cs-button>
      </div>
    </cs-dialog>`;
  }

  private renderUserBody(u: AdminUser): TemplateResult {
    const stale = this.problem?.code === "precondition_failed";
    return html`<p class="notice" role="status" aria-live="polite">${this.notice}</p>
      ${stale
        ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>
            <div class="reload-row"><cs-button class="reload-user" @click=${() => void this.reloadUser()}>${t("listing.reload")}</cs-button></div>`
        : this.renderFailure()}
      <p class="summary">${u.login} · ${t(`admin.kind_${u.kind}`)} · ${t(`admin.state_${u.state}`)}</p>
      ${this.canWrite
        ? html`${this.secret ? this.renderSecret(this.secret) : nothing}
            <form class="form" @submit=${(e: Event) => {
              e.preventDefault();
              this.saveForm();
            }}>
              <cs-text-field class="display-name" label=${t("admin.display_name")} .value=${this.form.display_name} @input=${(e: Event) => {
                this.form = { ...this.form, display_name: text(e) };
              }}></cs-text-field>
              <cs-text-field class="email" type="email" label=${t("admin.email")} .value=${this.form.email} @input=${(e: Event) => {
                // A new address has not been verified yet.
                this.form = { ...this.form, email: text(e), email_verified: false };
              }}></cs-text-field>
              <label class="choice"
                ><input type="checkbox" class="email-verified" .checked=${live(this.form.email_verified)} @change=${(e: Event) => {
                  this.form = { ...this.form, email_verified: checked(e) };
                }} />${t("admin.email_verified")}</label
              >
              <div class="actions"><cs-button variant="primary" class="save-user" ?busy=${this.busy === "save"} @click=${() => {
                this.saveForm();
              }}>${t("browser.save")}</cs-button></div>
            </form>
            ${this.renderAccount(u)}`
        : html`<p>${u.email ?? "—"}${u.email !== null ? html` <span class="meta">${t(u.email_verified ? "admin.verified" : "admin.unverified")}</span>` : nothing}</p>`}`;
  }

  private renderAccount(u: AdminUser): TemplateResult {
    const disabled = this.busy !== undefined;
    return html`<section aria-labelledby="account-heading">
      <h2 id="account-heading">${t("admin.account")}</h2>
      ${this.confirming
        ? html`<p role="alert">${t("admin.disable_confirm", { name: userLabel(u) })}</p>
            <div class="actions">
              <cs-button @click=${() => {
                this.confirming = false;
              }}>${t("browser.cancel")}</cs-button>
              <cs-button variant="danger" class="confirm-disable" ?busy=${this.busy === "save"} @click=${() => void this.save({ state: "disabled" }, t("admin.disabled"))}
                >${t("admin.disable")}</cs-button>
            </div>`
        : html`<div class="actions">
            ${u.state === "disabled"
              ? html`<cs-button class="enable" ?disabled=${disabled} @click=${() => void this.save({ state: "active" }, t("admin.enabled"))}>${t("admin.enable")}</cs-button>`
              : html`<cs-button class="setup-link" ?disabled=${disabled} @click=${() => void this.issue("setup")}>${t("admin.setup_link")}</cs-button>
                  ${u.state === "active"
                    ? html`<cs-button class="recovery" ?disabled=${disabled} @click=${() => void this.issue("recovery")}>${t("admin.recovery")}</cs-button>`
                    : nothing}
                  <cs-button variant="danger" class="disable" ?disabled=${disabled} @click=${() => {
                    this.confirming = true;
                  }}>${t("admin.disable")}</cs-button>`}
          </div>`}
    </section>`;
  }

  private renderSecret(s: Secret): TemplateResult {
    return html`<div class="secret" role="group" aria-labelledby="secret-heading">
      <strong id="secret-heading">${t(`admin.${s.kind}_heading`)}</strong>
      <p>${t(`admin.${s.kind}_once`, { date: formatTime(s.at) ?? "" })}</p>
      <label for="secret-url">${t("share.link_address")}</label>
      <input id="secret-url" class="secret-url" type="text" readonly autocomplete="off" .value=${s.url} />
      <div class="actions">
        <cs-button variant="primary" class="copy-secret" @click=${() => void this.copySecret()}>${t("share.copy_link")}</cs-button>
        <cs-button class="forget-secret" @click=${() => {
          this.secret = undefined;
        }}>${t("share.done")}</cs-button>
      </div>
    </div>`;
  }
}

// ---- groups ----

/** Groups: search and create, and the members of the chosen group. */
export class CsAdminGroupsPage extends AdminPage {
  static override properties = {
    query: { state: true },
    groups: { state: true },
    done: { state: true },
    creating: { state: true },
    group: { state: true },
    members: { state: true },
    membersDone: { state: true },
    names: { state: true },
    picks: { state: true },
  };

  declare query: string;
  declare groups: readonly DirectoryGroup[] | undefined;
  declare done: boolean;
  declare creating: boolean;
  declare group: DirectoryGroup | undefined;
  declare members: readonly Subject[] | undefined;
  declare membersDone: boolean;
  declare names: Names;
  declare picks: readonly PersonPick[];

  private pager: CursorPager<DirectoryGroup> | undefined;
  private memberPager: CursorPager<Subject> | undefined;
  private people: PeopleSource | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly key = new RetryKey();

  constructor() {
    super();
    this.query = "";
    this.groups = undefined;
    this.done = false;
    this.creating = false;
    this.group = undefined;
    this.members = undefined;
    this.membersDone = false;
    this.names = new Map();
    this.picks = [];
  }

  override disconnectedCallback(): void {
    clearTimeout(this.timer);
    super.disconnectedCallback();
  }

  async reload(): Promise<void> {
    const { admin, query } = this;
    if (!admin) return;
    this.people = peopleSource(admin, () => true);
    this.pager = new CursorPager<DirectoryGroup>((cursor) => admin.listGroups({ q: query, ...(cursor !== undefined && { cursor }) }));
    await Promise.all([this.more(), this.group ? this.openGroup(this.group) : undefined]);
  }

  private async more(): Promise<void> {
    const pager = this.pager;
    await this.read(async () => {
      const r = await pager?.loadMore();
      if (!r || pager !== this.pager) return;
      this.groups = r.items;
      this.done = r.done;
    });
  }

  private async openGroup(group: DirectoryGroup): Promise<void> {
    const admin = this.admin;
    if (!admin) return;
    if (this.group?.id !== group.id) this.picks = [];
    this.group = group;
    this.members = undefined;
    this.memberPager = new CursorPager<Subject>((cursor): Promise<Page<Subject>> => admin.listGroupMembers(group.id, { pageSize: 50, ...(cursor !== undefined && { cursor }) }));
    await this.moreMembers();
  }

  private async moreMembers(): Promise<void> {
    const pager = this.memberPager;
    await this.read(async (admin) => {
      const r = await pager?.loadMore();
      if (!r || pager !== this.memberPager) return;
      this.members = r.items;
      this.membersDone = r.done;
      const names = await admin.describe(r.items.filter((s) => !this.names.has(s.id)));
      this.names = new Map([...this.names, ...names]);
    });
  }

  private readonly createGroup = async (name: string): Promise<void> => {
    const admin = this.admin;
    if (!admin) return;
    let made: DirectoryGroup;
    try {
      made = await this.runWithStepUp(() => admin.createGroup(name, { idempotencyKey: this.key.for(name) }));
      this.key.settle();
    } catch (e) {
      this.key.settle(e);
      throw e;
    }
    this.notice = t("admin.group_created", { name });
    this.group = made;
    void this.reload();
  };

  private async addMembers(): Promise<void> {
    const { group, picks } = this;
    if (!group || picks.length === 0) return;
    const left = [...picks];
    await this.change("add", async (admin) => {
      // A retry after the step-up goes on with whoever is left.
      for (let p = left[0]; p; p = left[0]) {
        await admin.addGroupMember(group.id, { kind: p.kind, id: p.id });
        left.shift();
      }
    });
    const added = picks.length - left.length;
    this.picks = left;
    if (added === 0) return;
    this.notice = t("admin.members_added", { count: added });
    await this.openGroup(group);
  }

  private async removeMember(s: Subject, name: string): Promise<void> {
    const group = this.group;
    if (!group) return;
    const ok = await this.change(s.id, (admin) => admin.removeGroupMember(group.id, s.id));
    if (!ok) return;
    this.notice = t("admin.member_removed", { name, group: group.name });
    await this.openGroup(group);
  }

  override render(): TemplateResult {
    const { groups, group } = this;
    return html`<h1>${t("nav.admin_groups")}</h1>
      ${this.renderStatus()}
      <div class="filters">
        <cs-text-field class="search" type="text" label=${t("admin.search_groups")} .value=${this.query} @input=${(e: Event) => {
          this.query = text(e);
          clearTimeout(this.timer);
          this.timer = setTimeout(() => void this.reload(), 250);
        }}></cs-text-field>
        ${this.canWrite
          ? html`<cs-button variant="primary" class="new-group" aria-haspopup="dialog" @click=${() => {
              this.clear();
              this.creating = true;
            }}>${t("admin.new_group")}</cs-button>`
          : nothing}
      </div>
      ${groups === undefined
        ? this.problem
          ? nothing
          : html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`
        : groups.length === 0 && this.done
          ? html`<p class="none" role="status">${t("admin.no_groups")}</p>`
          : html`<ul class="people groups">
                ${groups.map(
                  (g) => html`<li data-group=${g.id}>
                    <span>${g.name}</span>
                    <cs-button class="open-group" label=${t("admin.members_named", { name: g.name })} @click=${() => {
                      this.clear();
                      void this.openGroup(g);
                    }}>${t("admin.members")}</cs-button>
                  </li>`,
                )}
              </ul>
              ${this.renderMore(this.done, () => this.more())}`}
      ${group ? this.renderMembers(group) : nothing}
      <cs-name-dialog heading=${t("admin.new_group")} submit-label=${t("browser.create")} ?open=${this.creating} .run=${this.createGroup} @cs-close=${() => {
        this.creating = false;
      }}></cs-name-dialog>`;
  }

  private renderMembers(group: DirectoryGroup): TemplateResult {
    const members = this.members;
    return html`<section class="members" aria-labelledby="members-heading">
      <h2 id="members-heading">${t("admin.members_named", { name: group.name })}</h2>
      ${members === undefined
        ? html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`
        : members.length === 0 && this.membersDone
          ? html`<p class="no-members">${t("admin.no_members")}</p>`
          : html`${renderSubjects(members, this.names, this.busy, this.canWrite ? (s, name) => void this.removeMember(s, name) : undefined)}
            ${this.renderMore(this.membersDone, () => this.moreMembers())}`}
      ${this.canWrite
        ? html`<cs-people-picker .source=${this.people} .selected=${this.picks} ?disabled=${this.busy !== undefined} @cs-people-change=${(e: CustomEvent<PeopleChangeDetail>) => {
              this.picks = e.detail.selected;
            }}></cs-people-picker>
            <cs-button class="add-members" ?busy=${this.busy === "add"} ?disabled=${this.picks.length === 0} @click=${() => void this.addMembers()}>${t("admin.add")}</cs-button>`
        : nothing}
    </section>`;
  }
}

// ---- roles ----

/** Who administers the tenant and who may read the administration (auditors). Guests cannot hold a role. */
export class CsAdminRolesPage extends AdminPage {
  static override properties = {
    grants: { state: true },
    names: { state: true },
    picks: { state: true },
  };

  declare grants: readonly RoleGrant[] | undefined;
  declare names: Names;
  declare picks: Readonly<Record<TenantRole, readonly PersonPick[]>>;

  private people: PeopleSource | undefined;

  constructor() {
    super();
    this.grants = undefined;
    this.names = new Map();
    this.picks = { admin: [], auditor: [] };
  }

  async reload(): Promise<void> {
    if (this.admin) this.people = peopleSource(this.admin, (u) => u.kind === "member");
    await this.read(async (admin) => {
      const grants = await admin.listRoles();
      this.grants = grants;
      const names = await admin.describe(grants.map((g) => g.subject).filter((s) => !this.names.has(s.id)));
      this.names = new Map([...this.names, ...names]);
    });
  }

  /** The caller's own role may be the one that changed: the shell finds out again what they may do. */
  private changed(): void {
    this.dispatchEvent(new CustomEvent("cs-admin-access-changed", { bubbles: true, composed: true }));
  }

  private async grant(role: TenantRole): Promise<void> {
    const picks = this.picks[role];
    const left = [...picks];
    await this.change(`grant-${role}`, async (admin) => {
      for (let p = left[0]; p; p = left[0]) {
        await admin.grantRole(role, { kind: p.kind, id: p.id });
        left.shift();
      }
    });
    this.picks = { ...this.picks, [role]: left };
    if (left.length === picks.length) return;
    this.notice = t("admin.role_granted", { count: picks.length - left.length });
    await this.reload();
    this.changed();
  }

  private async revoke(role: TenantRole, s: Subject, name: string): Promise<void> {
    const ok = await this.change(
      s.id,
      (admin) => admin.revokeRole(role, s.id),
      (p) => (p.code === "conflict" ? t("admin.last_admin") : undefined),
    );
    if (!ok) return;
    this.notice = t("admin.role_revoked", { name });
    await this.reload();
    this.changed();
  }

  override render(): TemplateResult {
    const grants = this.grants;
    return html`<h1>${t("nav.admin_roles")}</h1>
      ${this.renderStatus()}
      ${grants === undefined ? (this.problem ? nothing : html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`) : TENANT_ROLES.map((r) => this.renderRole(r, grants))}`;
  }

  private renderRole(role: TenantRole, grants: readonly RoleGrant[]): TemplateResult {
    const subjects = grants.filter((g) => g.role === role).map((g) => g.subject);
    const picks = this.picks[role];
    return html`<section data-role=${role} aria-labelledby=${`role-${role}`}>
      <h2 id=${`role-${role}`}>${t(`admin.role_${role}`)}</h2>
      <p>${t(`admin.role_${role}_body`)}</p>
      ${subjects.length === 0
        ? html`<p class="no-holders">${t("admin.no_holders")}</p>`
        : renderSubjects(subjects, this.names, this.busy, this.canWrite ? (s, name) => void this.revoke(role, s, name) : undefined)}
      ${this.canWrite
        ? html`<cs-people-picker label=${t(`admin.role_${role}_add`)} .source=${this.people} .selected=${picks} ?disabled=${this.busy !== undefined}
              @cs-people-change=${(e: CustomEvent<PeopleChangeDetail>) => {
                this.picks = { ...this.picks, [role]: e.detail.selected };
              }}></cs-people-picker>
            <cs-button class="grant" label=${t(`admin.role_${role}_add`)} ?busy=${this.busy === `grant-${role}`} ?disabled=${picks.length === 0} @click=${() => void this.grant(role)}
              >${t("admin.add")}</cs-button>`
        : nothing}
    </section>`;
  }
}

// ---- policy ----

const POLICIES = ["external_sharing", "link_sharing"] as const;

/** The tenant's sharing policy: sharing with guests, and links. */
export class CsAdminPolicyPage extends AdminPage {
  static override properties = {
    policy: { state: true },
    edited: { state: true },
  };

  declare policy: TenantPolicy | undefined;
  declare edited: Partial<Record<(typeof POLICIES)[number], AllowDeny>>;

  constructor() {
    super();
    this.policy = undefined;
    this.edited = {};
  }

  async reload(): Promise<void> {
    await this.read(async (admin) => {
      this.policy = await admin.getPolicy();
      this.edited = {};
    });
  }

  async save(): Promise<void> {
    const { policy, edited } = this;
    if (!policy) return;
    const ok = await this.change("save", async (admin) => {
      this.policy = await admin.updatePolicy(edited, policy.version);
      this.edited = {};
    });
    if (ok) this.notice = t("admin.saved");
  }

  override render(): TemplateResult {
    const { policy, edited } = this;
    const dirty = policy !== undefined && POLICIES.some((p) => edited[p] !== undefined && edited[p] !== policy[p]);
    return html`<h1>${t("nav.admin_policy")}</h1>
      ${this.renderStatus()}
      ${policy === undefined
        ? this.problem
          ? nothing
          : html`<cs-spinner label=${t("listing.loading")}></cs-spinner>`
        : html`<div class="form">
            ${POLICIES.map(
              (p) => html`<div class="field">
                <label for=${p}>${t(`admin.policy_${p}`)}</label>
                <select id=${p} aria-describedby=${`${p}-hint`} ?disabled=${!this.canWrite || this.busy !== undefined} .value=${live(edited[p] ?? policy[p])}
                  @change=${(e: Event) => {
                    this.edited = { ...this.edited, [p]: text(e) as AllowDeny };
                  }}>
                  ${ALLOW_DENY.map((v) => html`<option value=${v} ?selected=${v === (edited[p] ?? policy[p])}>${t(`admin.policy_${v}`)}</option>`)}
                </select>
                <span id=${`${p}-hint`} class="meta">${t(`admin.policy_${p}_hint`)}</span>
              </div>`,
            )}
            ${this.canWrite
              ? html`<div class="actions"><cs-button variant="primary" class="save-policy" ?busy=${this.busy === "save"} ?disabled=${!dirty} @click=${() => void this.save()}
                  >${t("browser.save")}</cs-button></div>`
              : nothing}
          </div>`}`;
  }
}

for (const [tag, ctor] of [
  ["cs-admin-users-page", CsAdminUsersPage],
  ["cs-admin-groups-page", CsAdminGroupsPage],
  ["cs-admin-roles-page", CsAdminRolesPage],
  ["cs-admin-policy-page", CsAdminPolicyPage],
] as const) {
  if (!customElements.get(tag)) customElements.define(tag, ctor);
}

declare global {
  interface HTMLElementTagNameMap {
    "cs-admin-users-page": CsAdminUsersPage;
    "cs-admin-groups-page": CsAdminGroupsPage;
    "cs-admin-roles-page": CsAdminRolesPage;
    "cs-admin-policy-page": CsAdminPolicyPage;
  }
}
