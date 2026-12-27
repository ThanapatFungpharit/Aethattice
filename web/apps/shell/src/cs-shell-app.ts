// Web shell skeleton (spec §14.1): header with global navigation and launcher placeholder, notification
// region and main region. M0 renders service readiness from GET /readyz through the error model.
import "@cs/components";
import { LocaleController } from "@cs/components";
import {
  MFA_ENROLMENT_SCOPE,
  getMe,
  isStepUpRequired,
  t,
  type AdminAccess,
  type AdminClient,
  type ApiClient,
  type CredentialsLike,
  type DirectoryClient,
  type IdentityDeps,
  type LinkSession,
  type ReregisterOutcome,
  type ResourcesClient,
  type SharingClient,
} from "@cs/sdk";
import { LitElement, css, html, nothing, type TemplateResult } from "lit";
import "./admin-pages";
import { ADMIN_SECTIONS, type AdminSection } from "./admin-pages";
import "./auth-pages";
import type { SignedInUser } from "./auth-pages";
import "./dev-errors";
import "./link-page";
import type { NavigateDetail } from "./resource-common";
import "./resource-pages";
import type { CsNavRail } from "./resource-pages";
import "./security-pages";
import { checkReadiness, type Readiness } from "./readiness";

type Route =
  | "home"
  | "dev-errors"
  | "sign-in"
  | "register"
  | "account"
  | "security"
  | "recover"
  | "enrol"
  | "admin"
  | "trash"
  | "resource"
  | "link"
  | "app";

/** Routes that need a signed-in user with the resource API. */
const WORKSPACE_ROUTES: ReadonlySet<Route> = new Set(["admin", "trash", "resource"]);
/** Routes that look different to someone who is signed in, so they wait until that is known. */
const SESSION_ROUTES: ReadonlySet<Route> = new Set([...WORKSPACE_ROUTES, "sign-in", "account", "security", "enrol", "link"]);
/** Pages that sign someone in. They announce it themselves (`cs-signed-in`) when they are done. */
const SIGN_IN_PAGES = "cs-sign-in-page, cs-register-page, cs-recovery-page";

/**
 * When to ask again for administration access after an account was set up: the server makes the first user of an
 * organization its administrator in the background, a moment after the setup (contract M2 §7.6.3a).
 */
const ACCESS_AFTER_SETUP_MS: readonly number[] = [1_000, 2_000, 4_000, 8_000, 15_000];

const REGISTER_PREFIX = "#/register/";
const RECOVER_PREFIX = "#/recover/";

const ADMIN_PREFIX = "#/admin/";
const NO_ACCESS: AdminAccess = { read: false, write: false };

function adminSection(hash: string): AdminSection | undefined {
  return ADMIN_SECTIONS.find((s) => hash === ADMIN_PREFIX + s);
}

export function routeFromHash(hash: string): Route {
  if (hash === "#/dev/errors") return "dev-errors";
  if (hash === "#/sign-in") return "sign-in";
  if (hash === "#/register" || hash.startsWith(REGISTER_PREFIX)) return "register";
  if (hash === "#/account") return "account";
  if (hash === "#/security") return "security";
  if (hash === "#/recover" || hash.startsWith(RECOVER_PREFIX)) return "recover";
  if (hash === "#/enrol") return "enrol";
  if (adminSection(hash) !== undefined) return "admin";
  if (hash === "#/trash") return "trash";
  return "home";
}

/** A route owned by the shell's top-level URL space (spec §14.1, contract M2 §10). */
export type PathRoute = { route: "resource"; urn: string } | { route: "link"; token: string } | { route: "app"; appId: string };

function decodeSegment(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * Spec §14.1: the shell owns the top-level URL space. `/r/{urn}` opens a resource, `/s/{token}` opens a link
 * share, any other `/{app-id}/…` belongs to an application. The root (`/`, `/index.html`) carries the shell's own
 * pages in the hash (`#/account`, `#/trash`, …), so they never collide with an application ID.
 * Returns undefined for the root.
 */
export function routeFromPath(pathname: string): PathRoute | undefined {
  if (!pathname.startsWith("/") || pathname === "/" || pathname === "/index.html") return undefined;
  const [, first = "", ...rest] = pathname.split("/");
  const tail = rest.join("/");
  if (first === "r" && tail.length > 0) return { route: "resource", urn: decodeSegment(tail) };
  if (first === "s" && tail.length > 0) return { route: "link", token: decodeSegment(tail) };
  return { route: "app", appId: decodeSegment(first) };
}

export class CsShellApp extends LitElement {
  static override properties = {
    client: { attribute: false },
    showDevLink: { type: Boolean, attribute: "show-dev-link" },
    readiness: { state: true },
    route: { state: true },
    launcherOpen: { state: true },
    identity: { attribute: false },
    authedClient: { attribute: false },
    user: { state: true },
    stepUpOpen: { state: true },
    setupToken: { state: true },
    recoveryToken: { state: true },
    credentials: { attribute: false },
    notice: { state: true },
    resources: { attribute: false },
    sharing: { attribute: false },
    directory: { attribute: false },
    links: { attribute: false },
    admin: { attribute: false },
    adminAccess: { state: true },
    section: { state: true },
    linkToken: { state: true },
    resourceUrn: { state: true },
    appId: { state: true },
    here: { state: true },
    resuming: { state: true },
  };

  static override styles = css`
    :host {
      display: flex;
      flex-direction: column;
      min-height: 100vh;
      background: var(--cs-color-bg);
      color: var(--cs-color-text);
      font-family: var(--cs-font-family);
      line-height: var(--cs-line-height-normal);
    }
    .skip-link {
      position: absolute;
      left: var(--cs-space-2);
      top: -10rem;
      padding: var(--cs-space-2) var(--cs-space-3);
      background: var(--cs-color-bg);
      color: var(--cs-color-primary);
      border-radius: var(--cs-radius-sm);
      z-index: 10;
    }
    .skip-link:focus {
      top: var(--cs-space-2);
    }
    :focus-visible {
      outline: var(--cs-focus-ring-width) solid var(--cs-color-focus-ring);
      outline-offset: var(--cs-focus-ring-offset);
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--cs-space-4);
      padding: var(--cs-space-2) var(--cs-space-4);
      background: var(--cs-color-surface);
      border-bottom: 1px solid var(--cs-color-border);
    }
    .brand {
      font-weight: var(--cs-font-weight-bold);
      font-size: var(--cs-font-size-lg);
    }
    nav ul {
      display: flex;
      align-items: center;
      gap: var(--cs-space-2);
      list-style: none;
      margin: 0;
      padding: 0;
    }
    nav a {
      color: var(--cs-color-primary);
    }
    .notifications {
      padding: var(--cs-space-2) var(--cs-space-4);
      border-bottom: 1px solid var(--cs-color-border);
      color: var(--cs-color-text-muted);
      font-size: var(--cs-font-size-sm);
    }
    .notifications h2 {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
    main {
      flex: 1;
      box-sizing: border-box;
      width: 100%;
      max-width: var(--cs-content-max-width);
      margin: 0 auto;
      padding: var(--cs-space-5) var(--cs-space-4);
    }
    main:focus {
      outline: none;
    }
    h1 {
      font-size: var(--cs-font-size-xl);
      margin: 0 0 var(--cs-space-4);
    }
    .card {
      display: grid;
      gap: var(--cs-space-3);
      padding: var(--cs-space-4);
      border: 1px solid var(--cs-color-border);
      border-radius: var(--cs-radius-lg);
      background: var(--cs-color-surface);
    }
    .card h2 {
      font-size: var(--cs-font-size-lg);
      margin: 0;
    }
    .ready {
      color: var(--cs-color-success-text);
      background: var(--cs-color-success-surface);
      padding: var(--cs-space-2) var(--cs-space-3);
      border-radius: var(--cs-radius-md);
      margin: 0;
    }
    .actions {
      display: flex;
      gap: var(--cs-space-2);
    }
    .workspace {
      flex: 1;
      display: flex;
      min-height: 0;
    }
    .workspace > cs-nav-rail {
      flex: none;
      width: 15rem;
      border-right: 1px solid var(--cs-color-border);
      background: var(--cs-color-surface);
    }
    .workspace > main {
      max-width: none;
      margin: 0;
    }
    @media (max-width: 40rem) {
      .workspace {
        flex-direction: column;
      }
      .workspace > cs-nav-rail {
        width: auto;
        border-right: none;
        border-bottom: 1px solid var(--cs-color-border);
      }
    }
    .tab-notice {
      margin: 0;
      padding: var(--cs-space-2) var(--cs-space-4);
      background: var(--cs-color-surface-raised);
      border-bottom: 1px solid var(--cs-color-border-strong);
    }
  `;

  declare client: ApiClient | undefined;
  declare showDevLink: boolean;
  declare readiness: Readiness | "checking";
  declare route: Route;
  declare launcherOpen: boolean;
  /** OPAQUE engine, auth client and session (contract M1 §7). Without it the identity pages are not offered. */
  declare identity: IdentityDeps | undefined;
  /** Client whose auth hook is `identity.session`, for authenticated calls such as logout. */
  declare authedClient: ApiClient | undefined;
  declare user: SignedInUser | undefined;
  declare stepUpOpen: boolean;
  declare setupToken: string;
  /** Token of an emailed recovery link (rev 10), taken from `#/recover/<token>` and removed from the address bar. */
  declare recoveryToken: string;
  /** `navigator.credentials` when WebAuthn is available; passkey options are hidden without it. */
  declare credentials: CredentialsLike | undefined;
  /** Non-blocking notice in the notifications region (e.g. a failed transparent re-registration, rev 9). */
  declare notice: string | undefined;
  /** M2 resource API client (with the consistency-context store). Without it the workspace pages are not offered. */
  declare resources: ResourcesClient | undefined;
  /** M2 sharing API (contract §8.4); without it the share dialog is not offered. */
  declare sharing: SharingClient | undefined;
  /** M2 directory API (contract §8.5), for the people picker. */
  declare directory: DirectoryClient | undefined;
  /** In-memory link tokens for `/s/{token}` (contract §5.3); without it links cannot be opened. */
  declare links: LinkSession | undefined;
  /** M2 administration API (contract §8.6); its pages are offered to callers who hold `admin_read`. */
  declare admin: AdminClient | undefined;
  /** What the caller may do there; undefined until it is known. */
  declare adminAccess: AdminAccess | undefined;
  declare section: AdminSection;
  /** Token of `/s/{token}` (the share itself; never sent anywhere but to open the link). */
  declare linkToken: string;
  /** URN of `/r/{urn}`. */
  declare resourceUrn: string;
  /** App ID of `/{app-id}/…`. */
  declare appId: string;
  /** Current location (path + hash), for aria-current in the rail. */
  declare here: string;
  /** The page has just been loaded and finds out whether this browser has a session. */
  declare resuming: boolean;

  /** The session `user` belongs to. */
  private userSession: string | undefined;
  private identifying: { readonly sid: string; readonly done: Promise<void> } | undefined;
  private abort: AbortController | undefined;
  private unsubscribeSession: (() => void) | undefined;
  /** The session whose administration access is known or being found out. */
  private accessOf: string | undefined;
  private stepUpWaiters: { resolve: (ok: boolean) => void }[] = [];
  private readonly onHashChange = (): void => {
    this.applyHash();
  };
  /**
   * Same-origin links to shell routes (`/r/…`, `/#/…`) navigate within the page (History API), so the in-memory
   * access token and consistency tokens survive. Modified clicks and other targets keep the browser default.
   */
  private readonly onLinkClick = (e: MouseEvent): void => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.composedPath().find((n): n is HTMLAnchorElement => n instanceof HTMLAnchorElement);
    if (!a || (a.target !== "" && a.target !== "_self") || a.hasAttribute("download")) return;
    const href = a.getAttribute("href") ?? "";
    if (!href.startsWith("/") || href.startsWith("//")) return;
    e.preventDefault();
    this.go(href);
  };
  private readonly onNavigate = (e: Event): void => {
    this.go((e as CustomEvent<NavigateDetail>).detail.href);
  };

  private readonly onSpacesChanged = (): void => {
    void this.renderRoot.querySelector<CsNavRail>("cs-nav-rail")?.reload();
  };
  private readonly onAccessChanged = (): void => {
    void this.findAccess();
  };

  constructor() {
    super();
    this.client = undefined;
    this.showDevLink = false;
    this.readiness = "checking";
    this.route = "home";
    this.launcherOpen = false;
    this.identity = undefined;
    this.authedClient = undefined;
    this.user = undefined;
    this.stepUpOpen = false;
    this.setupToken = "";
    this.recoveryToken = "";
    this.credentials = undefined;
    this.notice = undefined;
    this.resources = undefined;
    this.sharing = undefined;
    this.directory = undefined;
    this.links = undefined;
    this.admin = undefined;
    this.adminAccess = undefined;
    this.section = "users";
    this.linkToken = "";
    this.resourceUrn = "";
    this.appId = "";
    this.here = "";
    this.resuming = false;
    new LocaleController(this);
  }

  override connectedCallback(): void {
    super.connectedCallback();
    window.addEventListener("hashchange", this.onHashChange);
    window.addEventListener("popstate", this.onHashChange);
    this.addEventListener("click", this.onLinkClick);
    this.addEventListener("cs-navigate", this.onNavigate);
    this.addEventListener("cs-spaces-changed", this.onSpacesChanged);
    this.addEventListener("cs-admin-access-changed", this.onAccessChanged);
    this.applyHash();
    this.unsubscribeSession = this.identity?.session.subscribe((s) => {
      // Signed out here or in another tab (or the refresh cookie was rejected).
      // Rev 8: a session that ended (revoked, reuse, refresh refused) goes back to sign-in.
      if (!s.authenticated && this.user !== undefined) {
        this.user = undefined;
        this.userSession = undefined;
        if (this.route === "account" || this.route === "security" || this.route === "enrol") this.navigate("#/sign-in");
      }
      // Signed in from another tab: a sign-in on this page is still busy when the session starts.
      if (s.authenticated && this.renderRoot.querySelector<HTMLElement & { busy: boolean }>(SIGN_IN_PAGES)?.busy !== true) void this.identify();
      this.requestUpdate();
    });
    void this.refreshReadiness();
  }

  override disconnectedCallback(): void {
    window.removeEventListener("hashchange", this.onHashChange);
    window.removeEventListener("popstate", this.onHashChange);
    this.removeEventListener("click", this.onLinkClick);
    this.removeEventListener("cs-navigate", this.onNavigate);
    this.removeEventListener("cs-spaces-changed", this.onSpacesChanged);
    this.removeEventListener("cs-admin-access-changed", this.onAccessChanged);
    this.unsubscribeSession?.();
    this.abort?.abort();
    super.disconnectedCallback();
  }

  protected override willUpdate(): void {
    const session = this.identity?.session;
    const sid = this.workspaceAvailable && this.admin ? (session?.state.sessionId ?? "") : undefined;
    if (sid === this.accessOf) return;
    this.accessOf = sid;
    this.adminAccess = undefined;
    if (sid !== undefined) void this.findAccess();
  }

  /** Finds out whether the administration pages are offered, and whether they can change anything. */
  async findAccess(): Promise<void> {
    const sid = this.accessOf;
    let access = NO_ACCESS;
    try {
      access = (await this.admin?.access()) ?? NO_ACCESS;
    } catch {
      // Not known (offline, `unavailable`): the pages stay hidden; opening one of them asks again.
    }
    if (sid === this.accessOf) this.adminAccess = access;
  }

  private readonly onSetUp = (e: CustomEvent<SignedInUser>): void => {
    this.onSignedIn(e);
    void this.awaitAccess();
  };

  private async awaitAccess(): Promise<void> {
    const sid = this.identity?.session.state.sessionId;
    for (const ms of ACCESS_AFTER_SETUP_MS) {
      await new Promise((resolve) => setTimeout(resolve, ms));
      if (!this.isConnected || sid !== this.accessOf || this.adminAccess?.read === true) return;
      await this.findAccess();
    }
  }

  /**
   * Runs `op`; when it fails with StepUpRequired (§2.3 [R2]) asks for the password again and, after a successful
   * re-authentication, retries `op` once. Rejects with the original StepUpRequired when the user cancels.
   */
  async runWithStepUp<T>(op: () => Promise<T>): Promise<T> {
    try {
      return await op();
    } catch (e) {
      if (!isStepUpRequired(e) || !this.user || !this.identity) throw e;
      const ok = await new Promise<boolean>((resolve) => {
        this.stepUpWaiters.push({ resolve });
        this.stepUpOpen = true;
      });
      if (!ok) throw e;
      return op();
    }
  }

  private settleStepUp(ok: boolean): void {
    this.stepUpOpen = false;
    const waiters = this.stepUpWaiters;
    this.stepUpWaiters = [];
    for (const w of waiters) w.resolve(ok);
  }

  private applyHash(): void {
    const hash = location.hash;
    this.here = `${location.pathname}${hash}`;
    const path = routeFromPath(location.pathname);
    if (path) {
      this.route = path.route;
      if (path.route === "resource") this.resourceUrn = path.urn;
      if (path.route === "app") this.appId = path.appId;
      if (path.route === "link") this.linkToken = path.token;
      return;
    }
    this.route = routeFromHash(hash);
    const section = adminSection(hash);
    if (section !== undefined) {
      this.section = section;
      if (this.adminAccess?.read === false) void this.findAccess();
    }
    if (hash.startsWith(REGISTER_PREFIX)) {
      // The setup link is a bearer secret: take it out of the address bar and history.
      this.setupToken = decodeURIComponent(hash.slice(REGISTER_PREFIX.length));
      history.replaceState(null, "", "#/register");
    }
    if (hash.startsWith(RECOVER_PREFIX)) {
      // The recovery link is a bearer secret as well.
      this.recoveryToken = decodeURIComponent(hash.slice(RECOVER_PREFIX.length));
      history.replaceState(null, "", "#/recover");
    }
  }

  private navigate(hash: string): void {
    if (routeFromPath(location.pathname) !== undefined) {
      // On a path route (/r/…): go back to the root first, or the path would keep winning.
      this.go(`/${hash}`);
      return;
    }
    if (location.hash !== hash) location.hash = hash;
    this.route = routeFromHash(hash);
    this.here = `${location.pathname}${hash}`;
  }

  /** Navigates to a shell URL (path and/or hash) with the History API and moves focus to the main region. */
  go(href: string): void {
    if (`${location.pathname}${location.search}${location.hash}` !== href) history.pushState(null, "", href);
    this.applyHash();
    void this.updateComplete.then(() => {
      this.renderRoot.querySelector<HTMLElement>("main")?.focus();
    });
  }

  private onSignedIn(e: CustomEvent<SignedInUser>): void {
    this.user = e.detail;
    this.userSession = this.identity?.session.state.sessionId;
    this.setupToken = "";
    this.recoveryToken = "";
    // Rev 11: an enrolment-only session (scope read for routing only, never trusted) goes to forced enrolment.
    if (this.identity?.session.scope === MFA_ENROLMENT_SCOPE) this.navigate("#/enrol");
    // A workspace page the user was signed out on (e.g. a /r/ link) stays where it is.
    else if (!WORKSPACE_ROUTES.has(this.route)) this.navigate("#/account");
  }

  /**
   * Identity deps for the sign-in flows: the authenticated client for the rev 9 transparent re-registration, and a
   * listener that shows a non-blocking notice when it fails (it is retried at the next sign-in).
   */
  get signInDeps(): IdentityDeps | undefined {
    const id = this.identity;
    if (!id) return undefined;
    return {
      ...id,
      ...(this.authedClient !== undefined && { authedClient: this.authedClient }),
      onReregister: (o: ReregisterOutcome) => {
        this.notice = o.ok ? undefined : t("auth.reregister_failed");
      },
    };
  }

  /**
   * Call once when the page has been loaded: goes on with the session this browser has, if any (M1 §3, §7: the
   * access token does not survive a reload, the refresh cookie does). Resolves when it is known who is signed in.
   */
  async resume(): Promise<void> {
    const session = this.identity?.session;
    if (!session) return;
    this.resuming = true;
    try {
      if (await session.resume()) await this.identify();
    } finally {
      this.resuming = false;
    }
    await this.updateComplete;
  }

  /** Finds out whose session this tab has got without a sign-in on this page. */
  private identify(): Promise<void> {
    const session = this.identity?.session;
    const client = this.authedClient;
    const sid = session?.state.sessionId;
    if (!session || !client || sid === undefined || sid === this.userSession) return Promise.resolve();
    if (this.identifying?.sid === sid) return this.identifying.done;
    const find = async (): Promise<void> => {
      // The login is needed for a step-up. If it cannot be read now the session is still good for everything else.
      const me = await getMe(client).catch(() => undefined);
      if (session.state.sessionId !== sid || this.userSession === sid) return;
      this.user = { tenant: me?.tenant_id ?? session.tenantId ?? "", login: me?.login ?? "" };
      this.userSession = sid;
      if (session.scope === MFA_ENROLMENT_SCOPE) this.navigate("#/enrol");
    };
    const done = find().finally(() => {
      if (this.identifying?.sid === sid) this.identifying = undefined;
    });
    this.identifying = { sid, done };
    return done;
  }

  private readonly stepUpRunner = <T,>(op: () => Promise<T>): Promise<T> => this.runWithStepUp(op);

  private onSignedOut(): void {
    this.user = undefined;
    this.userSession = undefined;
    this.navigate("#/sign-in");
  }

  /** Re-checks GET /readyz. Resolves when the status has been rendered. */
  async refreshReadiness(): Promise<void> {
    const client = this.client;
    if (!client) return;
    this.abort?.abort();
    const ctl = new AbortController();
    this.abort = ctl;
    this.readiness = "checking";
    try {
      const r = await checkReadiness(client, ctl.signal);
      if (!ctl.signal.aborted) this.readiness = r;
    } catch {
      // Aborted because a newer check started or the shell was removed.
    }
    await this.updateComplete;
  }

  override render(): TemplateResult {
    return html`
      <a class="skip-link" href="#main" @click=${this.skipToMain}>${t("shell.skip_to_main")}</a>
      <header>
        <span class="brand">${t("shell.product_name")}</span>
        <nav aria-label=${t("shell.global_nav")}>
          <ul>
            <li>
              <cs-button variant="ghost" class="launcher" aria-haspopup="dialog" @click=${this.openLauncher}
                >${t("shell.launcher")}</cs-button
              >
            </li>
            ${this.identity && !this.resuming
              ? this.signedIn
                ? html`<li><a href="/#/account">${t("auth.account_link")}</a></li>
                    <li><a href="/#/security">${t("security.link")}</a></li>`
                : html`<li><a href="/#/sign-in">${t("auth.signin_link")}</a></li>`
              : nothing}
            ${this.showDevLink ? html`<li><a href="/#/dev/errors">${t("shell.dev_link")}</a></li>` : nothing}
          </ul>
        </nav>
      </header>
      ${this.renderTabNotice()}
      <section class="notifications" aria-labelledby="notifications-heading">
        <h2 id="notifications-heading">${t("shell.notifications")}</h2>
        <div role="log" aria-live="polite">
          ${this.notice
            ? html`<p class="notice">${this.notice}</p>
                <cs-button variant="ghost" class="dismiss-notice" @click=${() => {
                  this.notice = undefined;
                }}>${t("shell.dismiss")}</cs-button>`
            : t("shell.notifications_empty")}
        </div>
      </section>
      ${this.workspaceAvailable
        ? html`<div class="workspace">
            <cs-nav-rail .resources=${this.resources} current=${this.here} ?admin=${this.adminAccess?.read === true}></cs-nav-rail>
            <main id="main" tabindex="-1">${this.renderRoute()}</main>
          </div>`
        : html`<main id="main" tabindex="-1">${this.renderRoute()}</main>`}
      <cs-dialog heading=${t("shell.launcher_heading")} ?open=${this.launcherOpen} @cs-close=${this.onLauncherClose}>
        <p>${t("shell.launcher_placeholder")}</p>
      </cs-dialog>
      ${this.identity
        ? html`<cs-step-up-dialog
            ?open=${this.stepUpOpen}
            .user=${this.user}
            .identity=${this.identity}
            .authedClient=${this.authedClient}
            .credentials=${this.credentials}
            @cs-step-up-done=${() => {
              this.settleStepUp(true);
            }}
            @cs-step-up-cancel=${() => {
              this.settleStepUp(false);
            }}
          ></cs-step-up-dialog>`
        : nothing}
    `;
  }

  /** Signed in with the resource API wired: the navigation rail and workspace pages are offered. */
  private get workspaceAvailable(): boolean {
    return this.resources !== undefined && this.signedIn && this.identity?.session.scope !== MFA_ENROLMENT_SCOPE;
  }

  private get signedIn(): boolean {
    return this.user !== undefined && this.identity?.session.state.authenticated === true;
  }

  /**
   * Contract M1 §3 [R1]: without Web Locks the SDK serializes refreshes with a localStorage lease (or not at all),
   * and the UI degrades to a single active tab, so the user is told to keep one tab open.
   */
  private renderTabNotice(): TemplateResult | typeof nothing {
    const mode = this.identity?.session.crossTabMode;
    if (!this.signedIn || mode === undefined || mode === "web-locks") return nothing;
    return html`<p class="tab-notice" role="status">${t("auth.single_tab_notice")}</p>`;
  }

  private renderRoute(): TemplateResult {
    const id = this.identity;
    if (this.resuming && SESSION_ROUTES.has(this.route)) return html`<cs-spinner label=${t("browser.loading")}></cs-spinner>`;
    switch (this.route) {
      case "dev-errors":
        return html`<cs-dev-errors></cs-dev-errors>`;
      case "sign-in":
        if (id) return this.renderSignIn();
        break;
      case "recover":
        if (id)
          return html`<cs-recovery-page .identity=${this.signInDeps} .token=${this.recoveryToken} @cs-signed-in=${this.onSignedIn}></cs-recovery-page>`;
        break;
      case "security":
        if (id && this.signedIn)
          return html`<cs-security-page .user=${this.user} .identity=${id} .authedClient=${this.authedClient} .credentials=${this.credentials}
            .runWithStepUp=${this.stepUpRunner} @cs-signed-out=${this.onSignedOut}></cs-security-page>`;
        if (id) return this.renderSignIn();
        break;
      case "enrol":
        if (id && this.signedIn)
          return html`<cs-enrolment-page .session=${id.session} .authedClient=${this.authedClient} .credentials=${this.credentials}
            .runWithStepUp=${this.stepUpRunner} @cs-signed-out=${this.onSignedOut}></cs-enrolment-page>`;
        if (id) return this.renderSignIn();
        break;
      case "register":
        if (id)
          return html`<cs-register-page .identity=${id} .token=${this.setupToken} @cs-signed-in=${this.onSetUp}></cs-register-page>`;
        break;
      case "account":
        if (id && this.signedIn)
          return html`<cs-account-page .user=${this.user} .session=${id.session} .authedClient=${this.authedClient}
            @cs-signed-out=${this.onSignedOut}></cs-account-page>`;
        if (id) return this.renderSignIn();
        break;
      case "resource":
        if (this.workspaceAvailable)
          return html`<cs-resource-browser .resources=${this.resources} .sharing=${this.sharing} .directory=${this.directory}
            .runWithStepUp=${this.stepUpRunner} urn=${this.resourceUrn}></cs-resource-browser>`;
        if (id && !this.signedIn) return this.renderSignIn();
        break;
      case "trash":
        if (this.workspaceAvailable) return html`<cs-trash-page .resources=${this.resources}></cs-trash-page>`;
        if (id && !this.signedIn) return this.renderSignIn();
        break;
      case "admin":
        if (this.workspaceAvailable) return this.renderAdmin();
        if (id && !this.signedIn) return this.renderSignIn();
        break;
      case "link":
        return html`<cs-link-page .links=${this.links} token=${this.linkToken} ?signed-in=${this.signedIn}></cs-link-page>`;
      case "app":
        return html`<cs-app-not-found app-id=${this.appId}></cs-app-not-found>`;
      case "home":
        break;
    }
    return this.renderHome();
  }

  /** A caller without `admin_read` is told what the API tells them: there is nothing here (contract M2 §10). */
  private renderAdmin(): TemplateResult {
    const access = this.adminAccess;
    if (access === undefined) return html`<cs-spinner label=${t("browser.loading")}></cs-spinner>`;
    if (!access.read) {
      return html`<section class="card" data-state="not-found"><h1>${t("browser.not_found_title")}</h1><p>${t("browser.not_found_body")}</p></section>`;
    }
    switch (this.section) {
      case "users":
        return html`<cs-admin-users-page .admin=${this.admin} ?writable=${access.write} .runWithStepUp=${this.stepUpRunner}></cs-admin-users-page>`;
      case "groups":
        return html`<cs-admin-groups-page .admin=${this.admin} ?writable=${access.write} .runWithStepUp=${this.stepUpRunner}></cs-admin-groups-page>`;
      case "roles":
        return html`<cs-admin-roles-page .admin=${this.admin} ?writable=${access.write} .runWithStepUp=${this.stepUpRunner}></cs-admin-roles-page>`;
      case "policy":
        return html`<cs-admin-policy-page .admin=${this.admin} ?writable=${access.write} .runWithStepUp=${this.stepUpRunner}></cs-admin-policy-page>`;
    }
  }

  private renderSignIn(): TemplateResult {
    return html`<cs-sign-in-page .identity=${this.signInDeps} .credentials=${this.credentials} @cs-signed-in=${this.onSignedIn}></cs-sign-in-page>`;
  }

  private renderHome(): TemplateResult {
    const r = this.readiness;
    let status: TemplateResult;
    if (r === "checking") status = html`<cs-spinner label=${t("shell.status_checking")}></cs-spinner>`;
    else if (r.state === "ready") status = html`<p class="ready" role="status">${t("shell.status_ready")}</p>`;
    else
      status = html`<p>${t("shell.status_not_ready")}</p>
        <cs-error-banner .problem=${r.problem}></cs-error-banner>`;
    return html`<h1>${t("shell.home_heading")}</h1>
      <section class="card" aria-labelledby="status-heading">
        <h2 id="status-heading">${t("shell.status_heading")}</h2>
        <div class="status">${status}</div>
        <div class="actions">
          <cs-button class="recheck" ?busy=${r === "checking"} @click=${() => void this.refreshReadiness()}
            >${t("shell.status_recheck")}</cs-button
          >
        </div>
      </section>`;
  }

  private skipToMain(e: Event): void {
    e.preventDefault();
    this.renderRoot.querySelector<HTMLElement>("main")?.focus();
  }

  private openLauncher(): void {
    this.launcherOpen = true;
  }

  private onLauncherClose(): void {
    this.launcherOpen = false;
  }
}

if (!customElements.get("cs-shell-app")) customElements.define("cs-shell-app", CsShellApp);

declare global {
  interface HTMLElementTagNameMap {
    "cs-shell-app": CsShellApp;
  }
}
