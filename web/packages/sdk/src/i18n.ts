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
  "people.label": "Add people, groups or email addresses",
  "people.selected": "Chosen",
  "people.remove": "Remove {name}",
  "people.suggestions": "Suggestions",
  "people.kind_user": "Person",
  "people.kind_group": "Group",
  "people.kind_email": "Email address",
  "people.hint": "Type a name to search the directory. Use the arrow keys to choose, then press Enter.",
  "people.hint_email": "Type a name to search the directory, or an email address. Use the arrow keys to choose, then press Enter.",
  "people.directory_unavailable": "You cannot search the directory.",
  "people.searching": "Searching…",
  "people.no_results": "No matches",
  "people.results": "Suggestions: {count}",
  "people.unnamed_user": "Unnamed person",
  "share.heading": "Share “{name}”",
  "share.done": "Done",
  "share.loading": "Loading…",
  "share.inherit_heading": "Inherited access",
  "share.inherit_on": "People with access to the folder that contains this item also have access to it.",
  "share.inherit_off_badge": "Inheritance off",
  "share.inherit_off": "Access is not inherited from the containing folder. Only the people and links listed here have access.",
  "share.inherit_toggle": "Inherit access from the containing folder",
  "share.inherit_restored": "Access is inherited again.",
  "share.inherit_broken": "Access is no longer inherited.",
  "share.add_heading": "Add people",
  "share.role": "Role",
  "share.role_viewer": "Viewer",
  "share.role_commenter": "Commenter",
  "share.role_editor": "Editor",
  "share.role_manager": "Manager",
  "share.role_owner": "Owner",
  "share.message": "Message (optional)",
  "share.expiry": "Access ends (optional)",
  "share.expiry_hint": "Access ends at the end of the chosen day.",
  "share.add": "Share",
  "share.added": "Sharing updated. Added: {count}.",
  "share.invitations_heading": "Invitations",
  "share.invite_sent": "Invitation sent",
  "share.invite_pending_approval": "Waiting for administrator approval",
  "share.invite_rejected": "Not shared: sharing outside the organization is turned off",
  "share.resend": "Resend invitation",
  "share.resend_named": "Resend invitation to {email}",
  "share.resent": "A new invitation was sent to {email}.",
  "share.people_heading": "People with access",
  "share.pending_summary": "Waiting for administrator approval: {count}",
  "share.pending_badge": "Waiting for approval",
  "share.no_shares": "Nobody has been given access directly.",
  "share.expires": "Until {date}",
  "share.role_for": "Role for {name}",
  "share.remove": "Remove",
  "share.remove_named": "Remove access for {name}",
  "share.role_changed": "{name} is now {role}.",
  "share.removed": "Access removed for {name}.",
  "share.unknown_user": "Person",
  "share.unknown_group": "Group",
  "share.links_heading": "Links",
  "share.no_links": "No links.",
  "share.link_label": "Link",
  "share.audience": "Who can open the link",
  "share.audience_tenant": "People in your organization",
  "share.audience_anyone": "Anyone with the link",
  "share.link_password_protected": "Password protected",
  "share.edit_link": "Edit",
  "share.edit_link_named": "Edit link: {summary}",
  "share.revoke_link": "Delete link",
  "share.revoke_link_named": "Delete link: {summary}",
  "share.link_password": "Password",
  "share.password_keep": "Keep the current password",
  "share.password_none": "No password",
  "share.password_set": "Set a new password",
  "share.password_remove": "Remove the password",
  "share.new_password": "New password",
  "share.save_link": "Save link",
  "share.link_updated": "The link was updated.",
  "share.link_revoked": "The link was deleted. It no longer opens anything.",
  "share.new_link_heading": "Create a link",
  "share.link_password_optional": "Password (optional)",
  "share.password_hint": "{min} to {max} characters. Share it separately from the link.",
  "share.create_link": "Create link",
  "share.link_created": "Link created",
  "share.link_address": "Link address",
  "share.link_once": "Copy the link now. For security it is shown only once and cannot be shown again.",
  "share.copy_link": "Copy link",
  "share.link_copied": "Link copied.",
  "share.link_copy_failed": "The link could not be copied. It is selected: copy it with your keyboard.",
  "share.link_withheld_heading": "The link address cannot be shown",
  "share.link_withheld": "The link was created, but its address can only be shown once and that response was lost. Create a new link instead; the old one is deleted.",
  "share.recreate_link": "Create a new link",
  "share.err_role_above_own": "You cannot give a role higher than your own.",
  "share.err_external_disabled": "Sharing with people outside your organization is not allowed.",
  "share.err_link_disabled": "Your organization does not allow links with this audience.",
  "share.err_would_lock_out": "You would lose your own permission to share this item. Give yourself access directly first.",
  "share.err_expiry_past": "Choose a date in the future.",
  "share.err_password_length": "The password must have {min} to {max} characters.",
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
