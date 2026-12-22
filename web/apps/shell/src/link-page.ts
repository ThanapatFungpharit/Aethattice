// `/s/{token}` (contract M2 §5.2, §5.3, §10; spec §14.1): opens a link share.
import "@cs/components";
import { LocaleController, formatTime, problemOf, typeLabel, type ListingEntryDetail, type ListingSource } from "@cs/components";
import { can, isLinkPasswordRequired, t, type LinkAccess, type LinkSession, type Problem, type Resource } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";
import { CONTAINER_TYPES, resourcePageStyles } from "./resource-common";

type LinkState =
  | { readonly kind: "opening" }
  | { readonly kind: "password"; readonly wrong: boolean }
  | { readonly kind: "unavailable" }
  | { readonly kind: "error"; readonly problem: Problem }
  | { readonly kind: "ready"; readonly access: LinkAccess; readonly resource: Resource; readonly path: readonly Resource[] };

/**
 * Opens the link and shows its resource with the link's own access token, never with the user's.
 * - An unknown, revoked, expired or altered link, and a link for members opened by anyone else, are one and the same
 *   "not available": the API does not tell them apart. Signed-out visitors are told that signing in may help.
 * - A link with a password asks for it, and again when it was wrong.
 * - Other failures (`rate_limited`, `unavailable`) show the problem with a retry.
 * - The link's token lives in the LinkSession's memory only; leaving the page forgets it, as does signing out. The
 *   password is not kept: when a password link's access ends (15 minutes), it is asked for again.
 * - The resource is read-only here: details, and for folders the children, opened in place.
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
    resourcePageStyles,
    css`
      form {
        display: grid;
        gap: var(--cs-space-2);
        max-width: 24rem;
      }
      .error {
        margin: 0;
        color: var(--cs-color-danger-text);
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
    this.state = { kind: "opening" };
    this.password = "";
    this.busy = false;
    new LocaleController(this);
  }

  override disconnectedCallback(): void {
    this.attempt++;
    this.password = "";
    this.links?.clear();
    super.disconnectedCallback();
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if ((changed.has("token") || changed.has("links")) && this.isConnected) void this.open(undefined);
  }

  /** Opens the link, with a password when given. Resolves when rendered. */
  async open(password: string | undefined): Promise<void> {
    const { links, token } = this;
    if (!links || token.length === 0) {
      this.state = { kind: "unavailable" };
      return;
    }
    const attempt = ++this.attempt;
    this.busy = true;
    if (password === undefined) this.state = { kind: "opening" };
    try {
      const access = await links.open(token, password);
      if (attempt !== this.attempt) return;
      this.show(access, access.resource, []);
    } catch (e) {
      if (attempt !== this.attempt) return;
      this.fail(problemOf(e), password !== undefined);
    } finally {
      if (attempt === this.attempt) {
        this.busy = false;
        this.password = "";
      }
    }
    await this.updateComplete;
  }

  private fail(problem: Problem, wrong: boolean): void {
    if (isLinkPasswordRequired(problem)) this.state = { kind: "password", wrong };
    else if (problem.code === "not_found") this.state = { kind: "unavailable" };
    else this.state = { kind: "error", problem };
  }

  private show(access: LinkAccess, resource: Resource, path: readonly Resource[]): void {
    const rc = access.resources;
    this.listingSource = CONTAINER_TYPES.includes(resource.type)
      ? {
          fetchPage: (order, direction, cursor, signal) =>
            rc
              .listChildren(resource.id, { order, direction, ...(cursor !== undefined && { cursor }), ...(signal !== undefined && { signal }) })
              .catch((e: unknown) => {
                this.onAccessEnded(e);
                throw e;
              }),
        }
      : undefined;
    this.state = { kind: "ready", access, resource, path };
  }

  /** The link's token ended and could not be renewed: open the link again, which asks for the password if it has one. */
  private onAccessEnded(e: unknown): boolean {
    if (problemOf(e).code !== "unauthenticated") return false;
    void this.open(undefined);
    return true;
  }

  private async openChild(entry: Resource): Promise<void> {
    const st = this.state;
    if (st.kind !== "ready") return;
    const attempt = this.attempt;
    try {
      const child = await st.access.resources.getResource(entry.id);
      if (attempt === this.attempt) this.show(st.access, child, [...st.path, st.resource]);
    } catch (e) {
      if (attempt === this.attempt && !this.onAccessEnded(e)) this.fail(problemOf(e), false);
    }
  }

  override render(): TemplateResult {
    const st = this.state;
    switch (st.kind) {
      case "opening":
        return html`<cs-spinner label=${t("link.opening")}></cs-spinner>`;
      case "password":
        return this.renderPassword(st.wrong);
      case "unavailable":
        return html`<section class="message" data-state="link-unavailable" role="status">
          <h1>${t("link.unavailable_title")}</h1>
          <p>${t("link.unavailable_body")}</p>
          ${this.signedIn ? nothing : html`<p class="sign-in-hint">${t("link.sign_in_hint")} <a href="/#/sign-in">${t("auth.signin_link")}</a></p>`}
        </section>`;
      case "error":
        return html`<section class="message" data-state="link-error">
          <h1>${t("link.heading")}</h1>
          <cs-error-banner .problem=${st.problem}></cs-error-banner>
          <cs-button class="retry" @click=${() => void this.open(undefined)}>${t("listing.retry")}</cs-button>
        </section>`;
      case "ready":
        return this.renderReady(st.access, st.resource, st.path);
    }
  }

  private renderPassword(wrong: boolean): TemplateResult {
    const submit = (e: Event): void => {
      e.preventDefault();
      if (!this.busy && this.password.length > 0) void this.open(this.password);
    };
    return html`<section class="message" data-state="link-password">
      <h1>${t("link.password_title")}</h1>
      <p>${t("link.password_body")}</p>
      <form @submit=${submit}>
        <cs-text-field class="link-password" type="password" autocomplete="off" label=${t("link.password")} .value=${this.password}
          .error=${wrong ? t("link.password_wrong") : undefined} @input=${(e: Event) => {
            this.password = (e.target as HTMLInputElement).value;
          }} @keydown=${(e: KeyboardEvent) => {
            if (e.key === "Enter") submit(e);
          }}></cs-text-field>
        <cs-button variant="primary" class="open-link" ?busy=${this.busy} @click=${submit}>${t("link.open")}</cs-button>
      </form>
    </section>`;
  }

  private renderReady(access: LinkAccess, r: Resource, path: readonly Resource[]): TemplateResult {
    const parent = path.at(-1);
    return html`<p class="link-scope">${t(can(r, "edit") ? "link.scope_edit" : can(r, "comment") ? "link.scope_comment" : "link.scope_view")}</p>
      <h1>${r.name}</h1>
      ${parent
        ? html`<p><cs-button variant="ghost" class="up" @click=${() => {
            this.show(access, parent, path.slice(0, -1));
          }}>${t("browser.up")}</cs-button></p>`
        : nothing}
      ${CONTAINER_TYPES.includes(r.type)
        ? html`<cs-listing label=${t("browser.contents", { name: r.name })} .source=${this.listingSource}
            @cs-open=${(e: CustomEvent<ListingEntryDetail>) => void this.openChild(e.detail.entry)}></cs-listing>`
        : html`<dl>
            <dt>${t("browser.type")}</dt>
            <dd>${typeLabel(r.type)}</dd>
            <dt>${t("browser.modified")}</dt>
            <dd>${formatTime(r.modified_at) ?? t("listing.unknown_date")}</dd>
          </dl>`}`;
  }
}

if (!customElements.get("cs-link-page")) customElements.define("cs-link-page", CsLinkPage);

declare global {
  interface HTMLElementTagNameMap {
    "cs-link-page": CsLinkPage;
  }
}
