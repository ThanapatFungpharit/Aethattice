// @cs/components — shared platform web components (spec §3.5, §14.3, §14.6; contract M0 §10).
// Importing this module registers the custom elements. Components consume only @cs/sdk public types.
export { CsButton, type ButtonVariant } from "./cs-button";
export { CsDialog, type DialogCloseDetail, type DialogCloseReason } from "./cs-dialog";
export { CsErrorBanner } from "./cs-error-banner";
export { CsSpinner } from "./cs-spinner";
export { CsTextField, type TextFieldType } from "./cs-text-field";
export { CsListing, type ListingAction, type ListingActionDetail, type ListingEntryDetail, type ListingSource, type ListingState } from "./cs-listing";
export { CsTrashView, type TrashEntryDetail, type TrashSource } from "./cs-trash-view";
export { CsResourcePicker, type PickDetail, type PickerEntry, type PickerMode, type PickerSource } from "./cs-resource-picker";
export { LocaleController, deepActiveElement, formatMicros, problemOf, tabbableElements, typeLabel } from "./shared";
export { CsPeoplePicker, looksLikeEmail, userLabel, type PeopleChangeDetail, type PeopleSource, type PersonPick } from "./cs-people-picker";
export { CsShareDialog, endOfDayMicros, microsToDate, sharingDetailMessage, type ShareDialogSource } from "./cs-share-dialog";
