# M2 gate — proposed row splits

Owner: QA Engineer. Decision: Team Leader, as a contract revision. State: proposal, 2026-12-24. Neither docs/traceability.md nor the contract has been changed for it.

These are the rows of group C in docs/qa/M2-gate.md §9.2: M2 has built its part, and the rest needs a later milestone. The form is that of the freeze (contract §12, `[R22]`): the row keeps its ID and its M2 portion, and the rest gets new rows at the end of its section. A split says nothing about the status. A row becomes `tested` only when its M2 portion has passed.

## 1. Points to decide

1. **19.1-8 (retention of the journal) is in M3, as ruled, but row 19.1-7 (archiving) says M8.** Contract §1.4 says that sealed journal segments arrive in M3. One of the two has to change.
2. **3.4-6 (gRPC-web) is in M6 because no streaming endpoint is planned before realtime.** Neither the plan nor a contract names a milestone for it.
3. **6.6-21 (cache policy for public data) is in M3, with the first content that can be public.** The spec names no milestone for it.
4. M4 to M9 are planned and not approved, so those milestones are provisional, as everywhere in the matrix.

## 2. Rows and their M2 portion

The text in the second column goes into the requirement of the row as "(M2 portion: …)".

| Row | M2 portion | Rest |
|---|---|---|
| 14.1-1 | sign-in, navigation, account menu and the tenant administration pages | 14.1-3 (M4), 14.1-4 (M5), 14.1-5 (M7), 14.1-6 (M8) |
| WEB.14.1-1 | main region, global navigation, account menu and routing to the pages of the platform | no new row: 14.1-3 (notifications), 14.1-4 (launcher), 14.1-5 (search), 14.1-7 (routing to applications) |
| 14.1-2 | `/r/{resource-urn}` and `/s/{share-token}` | 14.1-7 (M5) |
| 14.3-2 | share dialog, resource and people pickers, listing, trash view, shell header | 14.3-4 (M3), 14.3-5 (M4), 14.3-6 (M5) |
| 3.4-1 | REST over HTTPS under `/api/v2`, described by the OpenAPI document that the build checks | 3.4-6 (M6) |
| 3.5-1 | web shell, sign-in, account, security and recovery pages, tenant administration, shared components, SDK | 3.5-5 (M8) |
| 4.1-1 | spaces, folders and files of `core-preview` | 4.1-6 (M5) |
| 4.1-3 | the whole record; retention and hold flags are stored and respected, nothing sets them | 4.1-7 (M3) |
| 4.1-5 | the record is authoritative for identity, hierarchy, lifecycle and permissions | 4.1-8 (M5) |
| 4.3-1 | personal and shared spaces; the kind `app_private` exists and no operation creates one | 4.3-10 (M5) |
| 4.4-1 | trash with the subtree, permissions kept, restore | no new row: F.1-5 (M3: purge when the trash retention has passed) |
| 4.6-1 | created, moved, renamed, trashed, restored, permissions changed, and the events of shares and link shares; no operation of M2 changes a resource without one of them | 4.6-2 (M3) |
| 5.7-1 | users, groups and guests with their profile fields | 5.7-3 (M6) |
| 6.1-4 | schemas and mappings are seeded by the migration; everything else changes only through outbox events | 6.1-12 (M5) |
| 6.2-1 | the language, its validation, and the schemas that the core seeds | 6.2-5 (M5) |
| 6.3-2 | lookup within one folder | 6.3-4 (M7) |
| 6.5-1 | the service, the API and the dialog, used by the resource browser of the shell | 6.5-8 (M5) |
| 6.5-4 | `allow` and `deny` per tenant | 6.5-9 (M4) |
| 6.6-2 | revocations of the resources and identity domains | 6.6-20 (M5) |
| 6.6-12 | the api role | no new row: 6.6-9 (M3, storage), 6.6-10 (M6, realtime), 6.6-11 (M7, search and sync): a stale node of these roles refuses all, so it uses no cached allow |
| 6.6-16 | protected reads and writes of the api role | 6.6-21 (M3); has rows already: 6.6-9 (M3), 6.6-10 (M6), 6.6-11 (M7) for transfers, edits, sync and search |
| 6.8-2 | administration on the tenant resource | 6.8-5 (M5) |
| 15.2-1 | records of the core, events and cache keys | 15.2-6 (M3), 15.2-7 (M5), 15.2-8 (M6), 15.2-9 (M7) |
| 19.1-6 | the low watermark is recorded, and nothing is removed | 19.1-8 (M3) |
| 19.3-3 | bulk moves | 19.3-8 (M3) |
| A.3-3 | everything but quotas | A.3-12 (M3) |
| E-7 | resources become the tombstone `purged`; ended shares and links keep their rows | E-16 (M3) |
| F.1-3 | trashed by a user | F.1-9 (M3), F.1-10 (M5) |

Rows of group C that are not split:
- **6.1-1** waits for the owner's decision N13 (`folder#viewer` subjects).
- **WEB.M2-18** is deferred as a whole. This is already in the matrix.
- **6.5-5** has no part in a later milestone. Sharing by inheritance and its break are tested over the API. That the break is visible in the UI is tested in the components, against fakes. The TL decides whether that is enough for `tested`.

## 3. New rows for docs/traceability.md

| ID | Spec ref | Requirement | Milestone | Status | Code | Tests |
|---|---|---|---|---|---|---|
| 14.1-3 | §14.1 | Web shell provides notifications and activity (split from 14.1-1 at the M2 gate) | M4 | deferred(M4) | — | — |
| 14.1-4 | §14.1 | Web shell provides the launcher and the settings of installed applications (split from 14.1-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 14.1-5 | §14.1 | Web shell provides search (split from 14.1-1 at the M2 gate) | M7 | deferred(M7) | — | — |
| 14.1-6 | §14.1 | Web shell provides the administration of the platform (cluster) (split from 14.1-1 at the M2 gate) | M8 | deferred(M8) | — | — |
| 14.1-7 | §14.1 | Shell owns `/{app-id}/...` and routes it to the application (split from 14.1-2 at the M2 gate) | M5 | deferred(M5) | — | — |
| 14.3-4 | §14.3 | Shared components: upload, version history (split from 14.3-2 at the M2 gate) | M3 | deferred(M3) | — | — |
| 14.3-5 | §14.3 | Shared components: comments, activity, notifications (split from 14.3-2 at the M2 gate) | M4 | deferred(M4) | — | — |
| 14.3-6 | §14.3 | Shared component: preview (split from 14.3-2 at the M2 gate) | M5 | deferred(M5) | — | — |
| 3.4-6 | §3.4 | gRPC-web for the streaming endpoints of the public client API (split from 3.4-1 at the M2 gate) | M6 | deferred(M6) | — | — |
| 3.5-5 | §3.5 | Core ships the administration console of the platform (cluster) (split from 3.5-1 at the M2 gate) | M8 | deferred(M8) | — | — |
| 4.1-6 | §4.1 | Every nameable, shareable, trashable or linkable object of an installed application is a resource in the core registry (split from 4.1-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 4.1-7 | §4.1 | Resource record: retention and hold flags are set by rules and holds; content bindings (split from 4.1-3 at the M2 gate) | M3 | deferred(M3) | — | — |
| 4.1-8 | §4.1 | The owning application is authoritative for type-specific content (split from 4.1-5 at the M2 gate) | M5 | deferred(M5) | — | — |
| 4.3-10 | §4.3 | Application-private spaces (split from 4.3-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 4.6-2 | §4.6 | Events `updated`, `purged` and `version published` through the resources outbox (split from 4.6-1 at the M2 gate) | M3 | deferred(M3) | — | — |
| 5.7-3 | §5.7 | Core directory shows presence (split from 5.7-1 at the M2 gate) | M6 | deferred(M6) | — | — |
| 6.1-12 | §6.1 | Schemas and share-role mappings change with the installation of a plugin, in one authz transaction (split from 6.1-4 at the M2 gate) | M5 | deferred(M5) | — | — |
| 6.2-5 | §6.2 | The permission schema of a resource type is validated when its plugin is installed (split from 6.2-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 6.3-4 | §6.3 | lookup over a whole space or tenant (split from 6.3-2 at the M2 gate) | M7 | deferred(M7) | — | — |
| 6.5-8 | §6.5 | Applications share only through the core service, its API and the shared dialog (split from 6.5-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 6.5-9 | §6.5 | Sharing outside the tenant can require approval (`require_admin_approval`) (split from 6.5-4 at the M2 gate) | M4 | deferred(M4) | — | — |
| 6.6-20 | §6.6 | Revocations committed by the plugins domain, with their outbox event in the same transaction (split from 6.6-2 at the M2 gate) | M5 | deferred(M5) | — | — |
| 6.6-21 | §6.6 | Public, explicitly non-sensitive data uses a cache policy of its own (split from 6.6-16 at the M2 gate) | M3 | deferred(M3) | — | — |
| 6.8-5 | §6.8 | Administrative actions on application resources are authorized by the same model (split from 6.8-2 at the M2 gate) | M5 | deferred(M5) | — | — |
| 15.2-6 | §15.2 | Every object carries the tenant ID from the authenticated context (split from 15.2-1 at the M2 gate) | M3 | deferred(M3) | — | — |
| 15.2-7 | §15.2 | Every application record carries the tenant ID from the authenticated context (split from 15.2-1 at the M2 gate) | M5 | deferred(M5) | — | — |
| 15.2-8 | §15.2 | Every live document carries the tenant ID from the authenticated context (split from 15.2-1 at the M2 gate) | M6 | deferred(M6) | — | — |
| 15.2-9 | §15.2 | Every index entry carries the tenant ID from the authenticated context (split from 15.2-1 at the M2 gate) | M7 | deferred(M7) | — | — |
| 19.1-8 | §19.1 | Retention of the journal ≥ max(recovery window, cursor lifetime, max snapshot build time) (split from 19.1-6 at the M2 gate) | M3 | deferred(M3) | — | — |
| 19.3-8 | §19.3 | Imports are chunked and resumable, with explicit pivots and progress per batch (split from 19.3-3 at the M2 gate) | M3 | deferred(M3) | — | — |
| A.3-12 | App. A.3 | Malicious tenant user: quotas (split from A.3-3 at the M2 gate) | M3 | deferred(M3) | — | — |
| E-16 | App. E | Tombstones are removed physically after the recovery window (split from E-7 at the M2 gate) | M3 | deferred(M3) | — | — |
| F.1-9 | App. F.1 | Resource active → trashed by a policy (split from F.1-3 at the M2 gate) | M3 | deferred(M3) | — | — |
| F.1-10 | App. F.1 | Resource active → trashed by an application (split from F.1-3 at the M2 gate) | M5 | deferred(M5) | — | — |

## 4. Paragraph for contract §12

> The M2 gate split more rows, in the same way: each keeps its M2 portion and the rest gets new rows. 14.1-1 → 14.1-3 (M4), 14.1-4 (M5), 14.1-5 (M7), 14.1-6 (M8); 14.1-2 → 14.1-7 (M5); 14.3-2 → 14.3-4 (M3), 14.3-5 (M4), 14.3-6 (M5); 3.4-1 → 3.4-6 (M6); 3.5-1 → 3.5-5 (M8); 4.1-1 → 4.1-6 (M5); 4.1-3 → 4.1-7 (M3); 4.1-5 → 4.1-8 (M5); 4.3-1 → 4.3-10 (M5); 4.6-1 → 4.6-2 (M3); 5.7-1 → 5.7-3 (M6); 6.1-4 → 6.1-12 (M5); 6.2-1 → 6.2-5 (M5); 6.3-2 → 6.3-4 (M7); 6.5-1 → 6.5-8 (M5); 6.5-4 → 6.5-9 (M4); 6.6-2 → 6.6-20 (M5); 6.6-16 → 6.6-21 (M3); 6.8-2 → 6.8-5 (M5); 15.2-1 → 15.2-6 (M3), 15.2-7 (M5), 15.2-8 (M6), 15.2-9 (M7); 19.1-6 → 19.1-8 (M3); 19.3-3 → 19.3-8 (M3); A.3-3 → A.3-12 (M3); E-7 → E-16 (M3); F.1-3 → F.1-9 (M3), F.1-10 (M5). Three rows keep only their M2 portion, because rows for the rest exist: WEB.14.1-1 (14.1-3 to 14.1-5 and 14.1-7), 4.4-1 (F.1-5) and 6.6-12 (6.6-9 to 6.6-11). WEB.M2-18 is deferred to a later milestone (§15).
