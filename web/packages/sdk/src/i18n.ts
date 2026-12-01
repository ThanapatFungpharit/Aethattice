// Localization (spec §14.3, §14.6). Every user-facing string goes through t() from day one.
import { CORE_ERROR_CODES, isCoreErrorCode, type CoreErrorCode, type ErrorCode } from "./errors";

export type MessageParams = Readonly<Record<string, string | number>>;
export type Catalog = Readonly<Record<string, string>>;

type ErrorKeys = `error.${CoreErrorCode}.title` | `error.${CoreErrorCode}.description`;

const errorMessages: Record<CoreErrorCode, readonly [title: string, description: string]> = {
  invalid_request: ["The request was not valid", "Check the highlighted fields and try again."],
  unauthenticated: ["You are signed out", "Sign in again to continue."],
  permission_denied: ["You do not have permission", "Ask the owner or an administrator for access."],
  not_found: ["Not found", "The item does not exist or you do not have access to it."],
  method_not_allowed: ["This action is not supported", "The action cannot be performed on this item."],
  conflict: ["The change conflicts with the current state", "Refresh to see the latest state, then try again."],
  resource_trashed: ["The item is in the trash", "Restore it from the trash to make changes."],
  cursor_expired: ["Sync needs to start over", "Your local copy is out of date and will be reloaded from the server."],
  precondition_failed: ["The item was changed by someone else", "Reload it to get the latest version, then try again."],
  payload_too_large: ["The upload is too large", "Choose a smaller file or split the content."],
  unsupported_media_type: ["This file type is not supported", "Choose a different file type."],
  idempotency_mismatch: ["The request was already used for a different change", "Start the action again."],
  locked: ["The item is locked", "A retention rule, legal hold or lock prevents this change."],
  client_upgrade_required: ["Update required", "This version of the app is no longer supported. Reload or update to continue."],
  rate_limited: ["Too many requests", "Wait a moment and try again."],
  quota_exceeded: ["Storage quota exceeded", "Free up space or ask an administrator for more."],
  internal: ["Something went wrong", "Try again. If the problem continues, contact support."],
  dependency_unavailable: ["A required service is unavailable", "Try again later."],
  unavailable: ["The service is unavailable", "The service may be busy or under maintenance. Try again later."],
  timeout: ["The request timed out", "Try again. If it was a change, check whether it was applied."],
  outcome_unknown: ["The result is unknown", "The change may have been applied. Retrying is safe."],
};

const generatedErrors = Object.fromEntries(
  CORE_ERROR_CODES.flatMap((c) => [
    [`error.${c}.title`, errorMessages[c][0]],
    [`error.${c}.description`, errorMessages[c][1]],
  ]),
) as Record<ErrorKeys, string>;

/** English catalog: the source of truth for core message keys. */
export const EN_MESSAGES = {
  ...generatedErrors,
  "error.app.title": "The application reported a problem",
  "error.app.description": "Try again. If the problem continues, contact support.",
  "error.request_id": "Reference: {id}",
  "error.request_id_label": "Reference:",
  "error.copy_request_id": "Copy reference",
  "error.copied": "Reference copied",
  "error.dismiss": "Dismiss",
  "error.field_errors": "Problems with this request:",
  "spinner.loading": "Loading…",
  "dialog.close": "Close",
  "field.required": "required",
  "listing.label": "Contents",
  "listing.col_name": "Name",
  "listing.col_type": "Type",
  "listing.col_modified": "Modified",
  "listing.sort_label": "Sort by",
  "listing.sort_name": "Name",
  "listing.sort_modified": "Modified",
  "listing.sort_type": "Type",
  "listing.load_more": "Load more",
  "listing.loading": "Loading items…",
  "listing.count": "{count} items",
  "listing.count_more": "{count} items loaded, more available",
  "listing.empty": "This folder is empty.",
  "listing.restarted": "The list was out of date and has been reloaded.",
  "listing.retry": "Try again",
  "listing.state_forbidden_title": "You no longer have access",
  "listing.state_forbidden_body": "Your access to this folder was removed. Ask the owner for access.",
  "listing.state_trashed_title": "This folder is in the trash",
  "listing.state_trashed_body": "Restore it from the trash to see its contents.",
  "listing.state_not_found_title": "Folder not found",
  "listing.state_not_found_body": "It does not exist, or you do not have access to it.",
  "listing.unknown_date": "—",
  "trash.label": "Trash",
  "trash.col_name": "Name",
  "trash.col_type": "Type",
  "trash.col_trashed": "Moved to trash",
  "trash.col_actions": "Actions",
  "trash.empty": "The trash is empty.",
  "trash.restore": "Restore",
  "trash.restore_named": "Restore: {name}",
  "trash.restore_to": "Restore to…",
  "trash.restore_to_named": "Restore to…: {name}",
  "trash.purge": "Delete forever",
  "trash.purge_named": "Delete forever: {name}",
  "trash.purge_heading": "Delete forever?",
  "trash.purge_body": "“{name}” and everything in it will be deleted permanently. This cannot be undone.",
  "trash.purge_confirm": "Delete forever",
  "trash.cancel": "Cancel",
  "trash.rename_heading": "Choose a new name",
  "trash.rename_body": "An item named “{name}” already exists in the original folder. Restore it under a different name.",
  "trash.rename_label": "New name",
  "trash.rename_confirm": "Restore",
  "trash.name_required": "Enter a name.",
  "trash.restored": "“{name}” was restored.",
  "trash.purged": "“{name}” was deleted forever.",
  "picker.heading": "Choose a location",
  "picker.spaces": "Spaces",
  "picker.breadcrumb": "Location",
  "picker.list_label": "Items in {name}",
  "picker.spaces_list_label": "Your spaces",
  "picker.up": "Up one level",
  "picker.choose_here": "Choose this folder",
  "picker.choose": "Choose",
  "picker.cancel": "Cancel",
  "picker.empty": "Nothing to choose here.",
  "picker.open_hint": "Press Enter to open a folder.",
  "picker.selected": "Selected: {name}",
} as const satisfies Catalog;

export type CoreMessageKey = keyof typeof EN_MESSAGES;

export const DEFAULT_LOCALE = "en";

const catalogs = new Map<string, Record<string, string>>([[DEFAULT_LOCALE, { ...EN_MESSAGES }]]);
let currentLocale = DEFAULT_LOCALE;
const listeners = new Set<(locale: string) => void>();

function normalize(locale: string): string {
  return locale.trim().toLowerCase();
}

/** Adds (or overrides) messages for a locale. Applications and the shell register their own keys. */
export function registerMessages(locale: string, messages: Catalog): void {
  const key = normalize(locale);
  catalogs.set(key, { ...(catalogs.get(key) ?? {}), ...messages });
  if (key === currentLocale || key === currentLocale.split("-")[0]) notify();
}

export function setLocale(locale: string): void {
  const next = normalize(locale);
  if (next === currentLocale) return;
  currentLocale = next;
  notify();
}

export function getLocale(): string {
  return currentLocale;
}

/** Subscribes to locale or catalog changes; returns an unsubscribe function. */
export function onLocaleChange(listener: (locale: string) => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function notify(): void {
  for (const l of listeners) l(currentLocale);
}

/** True when the key exists in the current locale chain (locale, language, English). */
export function hasMessage(key: string): boolean {
  return lookup(key) !== undefined;
}

function lookup(key: string): string | undefined {
  const lang = currentLocale.split("-")[0] ?? currentLocale;
  for (const loc of [currentLocale, lang, DEFAULT_LOCALE]) {
    const msg = catalogs.get(loc)?.[key];
    if (msg !== undefined) return msg;
  }
  return undefined;
}

/**
 * Translates `key` with `{name}` placeholders replaced by `params`.
 * Falls back from `th-TH` to `th` to English; a missing key returns the key itself so it is visible in review.
 */
export function t(key: CoreMessageKey | (string & {}), params?: MessageParams): string {
  const msg = lookup(key) ?? key;
  if (!params) return msg;
  return msg.replace(/\{([a-zA-Z0-9_]+)\}/g, (whole, name: string) => {
    const v = params[name];
    return v === undefined ? whole : String(v);
  });
}

/** Message keys for a problem's localized title and description. */
export function problemMessageKeys(code: ErrorCode): { title: CoreMessageKey; description: CoreMessageKey } {
  if (isCoreErrorCode(code)) return { title: `error.${code}.title`, description: `error.${code}.description` };
  return { title: "error.app.title", description: "error.app.description" };
}
