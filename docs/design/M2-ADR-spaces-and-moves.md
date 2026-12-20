# M2 decision record: space move policy and personal spaces

**Status:** accepted, 2026-12-19, as M2 contract rev 13 (D4–D8). QA reviewed it on 2026-12-20; rev 15 carries the changes.
**Decided by:** the TL, under the owner's instruction of 2026-12-19 to resolve the contract's open points by what is best, not by what is easiest to build.

## Context

Building create, rename, move, trash and restore (contract §7.1–§7.4) showed two places where the frozen contract says nothing usable:

1. Spec §4.3 allows a move across spaces "when the types **and policies of both spaces** permit them". The contract repeats this (§7.4) and §8.3 lists an error for it, but no such policy was defined: no field, no default, no way to set it. Row 4.3-8 belongs to M2, so it cannot be met without one.
2. Every user has one personal space (spec §4.3), and `spaces_personal_idx` allows one per owner. The contract lets it be trashed. A trashed personal space still occupies the index, so the reconciler cannot replace it, and from M3 it could be purged with everything in it.

Forces: a policy must hold under concurrent writes, as every other rule in §4.5 does; no tenant-wide lock or counter on the write path; several `api` processes; no setting that exists but cannot be changed.

## Decision 1: each space has its own move policy, checked inside the move

`spaces` gets `moves_in` and `moves_out`, each `allow` or `deny`. A move or a restore to another space needs `moves_out = allow` on the source and `moves_in = allow` on the destination. The space's owner changes them through `GET`/`PATCH /spaces/{id}/policy`. Personal and shared spaces start with `allow`, application-private spaces with `deny`.

### Options

| | A: types only | B: one tenant setting | C: two fields per space (chosen) |
|---|---|---|---|
| Meets spec §4.3 | No: "policies of both spaces" | No: one value cannot differ per space | Yes |
| Work | None | Small | One table change, two endpoints, one check |
| Cost per move | None | One row read | Two shared row locks, only when the space changes |
| Protects a sensitive space | No | Only by blocking the whole tenant | Yes, in each direction |

- **A** is what the code did. It is the easiest, and it is a silent deviation from the spec.
- **B** is simple to administer, but one sensitive space would stop moves everywhere, so in practice it would stay on `allow`.
- **C** separates the two directions because they protect different things: `moves_out` keeps content from leaving the space's control, `moves_in` keeps foreign content, with its own shares, from arriving.

A list of allowed partner spaces was left out: the spec does not ask for it, and the two fields can be extended later without changing their meaning.

**Why the check sits in the transaction.** The move locks both `spaces` rows `FOR SHARE` and the policy change locks its row `FOR UPDATE`. So no move commits after a `deny` on the old value. A check before the transaction would leave that window open. Moves do not wait on each other, and a move inside one space reads no policy.

**Why `permission_denied`.** The request is well formed and a policy refuses it, as with `external_sharing_disabled`. Rev 12 put it under `invalid_request`, which tells a client to correct its input. The code is `cross_space_move_denied`.

**Why the default is `allow`.** A move already needs Manager on the resource and `create_child` on the destination. A `deny` default would break ordinary work between a personal and a team space. Application-private spaces hold data users do not browse directly, so there the default is `deny`.

## Decision 2: a personal space cannot be trashed

Trashing a personal or an application-private space is `conflict` with `invalid_transition`, the same as for a type that is not trashable. `capabilities` leaves `trash` out, so clients show no such action. Its contents can be trashed as usual.

### Options

| | A: allow it | B: allow it and create a new one | C: refuse (chosen) |
|---|---|---|---|
| "Each user has a personal space" | Broken until restored | Holds | Always holds |
| Risk of losing data | High: purged from M3 with all content | Two personal spaces per user after a restore, or the restore is refused | None |
| Complexity | None | Index, saga and reconciler change | One check |

Here the safest option is also the small one. Offboarding a user (what happens to the space of someone who leaves) is a different question and needs its own design; disabling a user leaves the space as it is.

## Smaller points settled in the same revision

- **Restore needs `If-Match`** (§8.1 already said so for every write that changes a resource). Shares can change while a resource is in the trash. Without the version check, a restore could bring it back under sharing its user has not seen.
- **Error order, no-op writes and `generation`** are written down, so each client and endpoint sees the same behaviour (§7.5).
- **Names:** the personal space is stored as `Personal` and the tenant resource as `Tenant`. Copying the user's name would put identity data into the resources domain and go stale.
- **Folder layout:** every container has a layout row from activation, and entry writes hold it `FOR SHARE`. With "no row means one bucket" there is nothing to lock, and an entry written during a rebucket could be missed by it and disappear from listings.

## Consequences

- Row 4.3-8 can be completed in M2. Bulk move reports a refusal per item.
- The HTTP surface grows by two operations; the share dialog's space settings (slice 8) need a control for them.
- A space shared by many owners has one policy; each of them can change it.
- **To revisit:** M5 (application removal) and M8 (tenant deletion): their sagas need a system path that brings application-private spaces, personal spaces and the tenant resource to `purged`, because Decision 2 refuses the ordinary trash operation (contract §7.3). Offboarding a user needs the same once it is designed. M3, when retention rules and legal holds apply to spaces (spec §4.4): a resource under a space-level hold must not escape it by moving out. The check belongs next to this one. M5, when applications own private spaces and need to set their policy.

## Actions

1. Contract rev 13, `openapi/m2.yaml`, the C13 row and the pending list.
2. Schema, move, restore and trash checks, and the policy read and change in `cs-resources`.
3. HTTP endpoints in slice 6, frontend in slice 8.
4. QA review of rev 13, then tests 24–27 of contract §13.1.
