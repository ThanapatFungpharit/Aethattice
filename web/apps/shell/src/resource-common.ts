// Shared by the shell's resource, link and administration pages (contract M2 §10).
import { LocaleController, problemOf, type PickerEntry, type PickerSource } from "@cs/components";
import { t, type Problem, type Resource, type ResourcesClient, type Space } from "@cs/sdk";
import { LitElement, css, html, nothing, type PropertyValues, type TemplateResult } from "lit";

/** Types the built-in browser opens in M2; the API exposes no type registry, so this list is configuration. */
export const SPACE_TYPE = "core.space";
export const FOLDER_TYPE = "drive.folder";
export const FILE_TYPE = "drive.file";
export const CONTAINER_TYPES: readonly string[] = [SPACE_TYPE, FOLDER_TYPE];
export const BROWSABLE_TYPES: readonly string[] = [SPACE_TYPE, FOLDER_TYPE, FILE_TYPE];

/** The name the system gives to every personal space (contract M2 §7.4, D7); shown translated until it is renamed. */
const PERSONAL_NAME = "Personal";

export function spaceName(s: Space): string {
  return s.kind === "personal" && s.name === PERSONAL_NAME ? t("nav.personal") : s.name;
}

/** A resource's display name. Only the list of spaces tells a personal space from a shared one of the same name. */
export async function displayName(rc: ResourcesClient, r: Resource, signal?: AbortSignal): Promise<string> {
  if (r.type !== SPACE_TYPE || r.name !== PERSONAL_NAME) return r.name;
  const page = await rc.listSpaces({ pageSize: 1000, ...(signal !== undefined && { signal }) });
  const space = page.items.find((s) => s.id === r.id);
  return space ? spaceName(space) : r.name;
}

/** Shell-relative URL of a resource page. */
export function resourceHref(urn: string): string {
  return `/r/${urn}`;
}

/** Asks the shell to navigate (it owns the history). */
export interface NavigateDetail {
  readonly href: string;
}

export function navigate(from: HTMLElement, href: string): void {
  from.dispatchEvent(new CustomEvent<NavigateDetail>("cs-navigate", { detail: { href }, bubbles: true, composed: true }));
}

/** The caller's spaces and folders for cs-resource-picker. */
export function pickerSourceFor(rc: ResourcesClient): PickerSource {
  const opts = (cursor: string | undefined, signal: AbortSignal | undefined): { cursor?: string; signal?: AbortSignal } => ({
    ...(cursor !== undefined && { cursor }),
    ...(signal !== undefined && { signal }),
  });
  const entry = (r: Resource, name = r.name): PickerEntry => ({ id: r.id, type: r.type, name });
  return {
    listSpaces: async (cursor, signal) => {
      const page = await rc.listSpaces(opts(cursor, signal));
      return { items: page.items.map((s) => entry(s, spaceName(s))), next_cursor: page.next_cursor };
    },
    listChildren: async (id, cursor, signal) => {
      const page = await rc.listChildren(id, opts(cursor, signal));
      return { items: page.items.map((r) => entry(r)), next_cursor: page.next_cursor };
    },
  };
}

export const resourcePageStyles = css`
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
  .reload-row {
    display: flex;
    gap: var(--cs-space-2);
    margin-bottom: var(--cs-space-3);
  }
  .choice {
    display: flex;
    align-items: center;
    gap: var(--cs-space-2);
    min-height: var(--cs-target-min);
  }
  progress {
    width: 100%;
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

const NAME_MAX = 255;

/** Why `name` cannot be a resource name (contract M2 §7.1), or undefined. The server decides. */
export function nameError(name: string): string | undefined {
  if (name.length === 0) return t("name.required");
  if (Array.from(name).length > NAME_MAX) return t("name.too_long", { max: NAME_MAX });
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f]/.test(name)) return t("name.control");
  return undefined;
}

/**
 * Dialog that asks for one name (new folder, new space, rename, new group) and does something with it. It stays
 * open while `run` fails, with the reason. Fires `cs-close` like every dialog.
 */
export class CsNameDialog extends LitElement {
  static override properties = {
    open: { type: Boolean, reflect: true },
    heading: { type: String },
    label: { type: String },
    submitLabel: { type: String, attribute: "submit-label" },
    initial: { type: String },
    run: { attribute: false },
    name: { state: true },
    error: { state: true },
    problem: { state: true },
    busy: { state: true },
  };

  static override styles = [resourcePageStyles];

  declare open: boolean;
  declare heading: string;
  declare label: string;
  declare submitLabel: string;
  declare initial: string;
  /** Resolves when it is done; the dialog then closes. */
  declare run: ((name: string) => Promise<void>) | undefined;
  declare name: string;
  declare error: string | undefined;
  declare problem: Problem | undefined;
  declare busy: boolean;

  constructor() {
    super();
    this.open = false;
    this.heading = "";
    this.label = "";
    this.submitLabel = "";
    this.initial = "";
    this.run = undefined;
    this.name = "";
    this.error = undefined;
    this.problem = undefined;
    this.busy = false;
    new LocaleController(this);
  }

  protected override willUpdate(changed: PropertyValues<this>): void {
    if (!changed.has("open")) return;
    this.name = this.initial;
    this.error = undefined;
    this.problem = undefined;
  }

  async submit(): Promise<void> {
    if (this.busy || !this.open || !this.run) return;
    const name = this.name.trim();
    this.error = nameError(name);
    if (this.error !== undefined) return;
    this.busy = true;
    this.problem = undefined;
    try {
      await this.run(name);
      this.renderRoot.querySelector("cs-dialog")?.close();
    } catch (e) {
      this.problem = problemOf(e);
    } finally {
      this.busy = false;
    }
  }

  override render(): TemplateResult {
    return html`<cs-dialog heading=${this.heading} ?open=${this.open} @cs-close=${() => {
      this.open = false;
    }}>
      ${this.problem ? html`<cs-error-banner .problem=${this.problem}></cs-error-banner>` : nothing}
      <cs-text-field class="name-field" label=${this.label.length > 0 ? this.label : t("name.label")} required .value=${this.name} .error=${this.error}
        @input=${(e: Event) => {
          this.name = (e.target as HTMLInputElement).value;
        }}
        @keydown=${(e: KeyboardEvent) => {
          if (e.key === "Enter") void this.submit();
        }}></cs-text-field>
      <div class="dialog-actions" slot="footer">
        <cs-button class="cancel" @click=${() => this.renderRoot.querySelector("cs-dialog")?.close()}>${t("browser.cancel")}</cs-button>
        <cs-button variant="primary" class="submit" ?busy=${this.busy} @click=${() => void this.submit()}>${this.submitLabel}</cs-button>
      </div>
    </cs-dialog>`;
  }
}

if (!customElements.get("cs-name-dialog")) customElements.define("cs-name-dialog", CsNameDialog);

declare global {
  interface HTMLElementTagNameMap {
    "cs-name-dialog": CsNameDialog;
  }
}
