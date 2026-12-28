# postfiatd validator list / UNL and manifest handling

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`.
Static source analysis plus a synthetic Python standard-library model.
The harness does **not** execute postfiatd; signatures are abstracted as
booleans and the miniature rules below are checked against hand-derived
expectations (60 cases, `passed 60/60`,
digest `sha256:6a0a69986a3cf2c59eedbcb3153616d66b9755f0346e9fc9983bcc8a3cf69fd1`).

## Manifest structure and verification

- A manifest carries a master key, an optional ephemeral signing key, a
  sequence, and an optional domain; a revoked manifest has no signing
  key (`src/xrpld/app/misc/Manifest.h:88`, `Manifest.h:91`,
  `Manifest.h:96`, `Manifest.h:99`).
- Revocation is sequence `0xFFFFFFFF`, the maximum `uint32`, so no later
  manifest can supersede it (`Manifest.h:71`,
  `src/xrpld/app/misc/detail/Manifest.cpp:236`,
  `detail/Manifest.cpp:239`).
- Deserialization requires master key, master signature, and sequence;
  version defaults to 0 and domain/signing fields are optional
  (`detail/Manifest.cpp:59`, `detail/Manifest.cpp:62`,
  `detail/Manifest.cpp:65`, `detail/Manifest.cpp:69`).
- Only version 0 is understood; a non-zero version is rejected
  (`detail/Manifest.cpp:89`, `detail/Manifest.cpp:90`).
- A malformed domain is rejected (`detail/Manifest.cpp:106`,
  `detail/Manifest.cpp:114`).
- A revocation manifest must not carry a signing key or its signature,
  while a regular manifest must carry both
  (`detail/Manifest.cpp:120`, `detail/Manifest.cpp:123`,
  `detail/Manifest.cpp:133`, `detail/Manifest.cpp:136`).
- Signing and master keys must differ (`detail/Manifest.cpp:148`,
  `detail/Manifest.cpp:150`); both key types are validated
  (`detail/Manifest.cpp:95`, `detail/Manifest.cpp:142`).
- Verification requires the ephemeral signature (unless revoked) and
  always the master signature (`detail/Manifest.cpp:196`,
  `detail/Manifest.cpp:204`, `detail/Manifest.cpp:209`,
  `detail/Manifest.cpp:212`).

## Manifest cache

- Dispositions are `accepted`, `stale`, `badMasterKey`,
  `badEphemeralKey`, `invalid`, `untrustedCapacity`
  (`Manifest.h:217`, `Manifest.h:234`).
- A manifest whose sequence is not strictly greater than the cached one
  is `stale`, checked before signature verification in the prewrite
  check (`detail/Manifest.cpp:412`, `detail/Manifest.cpp:427`).
- Cross-key reuse is rejected: a master key already used as another
  manifest's ephemeral key is `badMasterKey`
  (`detail/Manifest.cpp:449`); an ephemeral key already used as an
  ephemeral or master key is `badEphemeralKey`
  (`detail/Manifest.cpp:470`, `detail/Manifest.cpp:481`).
- Peer-gossip (`capped`) manifests from unlisted keys are bounded,
  default 1000, oldest evicted first; listed/configured/database
  (`uncapped`) manifests bypass the bound
  (`Manifest.h:259`, `Manifest.h:265`, `Manifest.h:284`,
  `detail/Manifest.cpp:596`, `detail/Manifest.cpp:624`).
- A capped first manifest with a zero bound returns
  `untrustedCapacity` (`detail/Manifest.cpp:541`,
  `detail/Manifest.cpp:546`); promotion frees an untrusted slot
  (`detail/Manifest.cpp:624`, `detail/Manifest.cpp:632`).
- Accessors hide revoked entries: signing key, sequence, domain, and
  manifest lookups return empty for revoked keys, while a separate
  accessor includes them (`detail/Manifest.cpp:311`,
  `detail/Manifest.cpp:316`, `detail/Manifest.cpp:371`,
  `detail/Manifest.cpp:381`).

## Publisher lists: disposition and verification

- `ListDisposition` is ordered by desirability: `accepted`, `expired`,
  `pending`, `same_sequence`, `known_sequence`, `stale`, `untrusted`,
  `unsupported_version`, `invalid`
  (`src/xrpld/app/misc/ValidatorList.h:55`, `ValidatorList.h:59`,
  `ValidatorList.h:65`, `ValidatorList.h:74`, `ValidatorList.h:81`).
- `PublisherStatus` is `available`, `expired`, `unavailable`, `revoked`
  (`ValidatorList.h:87`, `ValidatorList.h:97`).
- Each publisher's collection keeps a `current` list (largest sequence
  that has been effective) and `remaining` future lists; an expired
  current list does not reactivate older sequences
  (`ValidatorList.h:174`, `ValidatorList.h:194`, `ValidatorList.h:199`,
  `ValidatorList.h:209`).
- Supported list versions are 1 and 2; a collection holds at most 5
  blobs (`ValidatorList.h:269`, `ValidatorList.h:272`).
- `applyLists` rejects other versions as `unsupported_version` before
  processing blobs (`src/xrpld/app/misc/detail/ValidatorList.cpp:1001`,
  `detail/ValidatorList.cpp:1009`, `detail/ValidatorList.cpp:1012`).
- Blob parsing is strict about version fields: v1 requires `blob` and
  `signature` and forbids `blobs_v2`; v2 requires a `blobs_v2` array of
  at most 5 entries and forbids v1 fields
  (`detail/ValidatorList.cpp:403`, `detail/ValidatorList.cpp:410`,
  `detail/ValidatorList.cpp:428`, `detail/ValidatorList.cpp:431`).
- `verify` first requires the publisher master key to be configured,
  else `untrusted` (`detail/ValidatorList.cpp:1376`,
  `detail/ValidatorList.cpp:1384`).
- The publisher manifest is applied to the cache uncapped; an accepted
  revocation removes the publisher list, clears pending lists, and the
  result is `untrusted` (`detail/ValidatorList.cpp:1389`,
  `detail/ValidatorList.cpp:1392`, `detail/ValidatorList.cpp:1401`).
- A missing signing key or invalid manifest disposition is also
  `untrusted`; a bad blob signature or unparseable blob JSON is
  `invalid` (`detail/ValidatorList.cpp:1401`,
  `detail/ValidatorList.cpp:1406`, `detail/ValidatorList.cpp:1410`).
- Required blob fields are integer `sequence` and `expiration`,
  optional integer `effective`, and a `validators` array
  (`detail/ValidatorList.cpp:1414`).
- Sequence/time classification, in order: `validUntil <= validFrom` is
  `invalid`; older sequence `stale`; equal sequence `same_sequence`;
  past expiration `expired`; future effective `pending` or
  `known_sequence` depending on max/remaining sequences; otherwise
  `accepted` (`detail/ValidatorList.cpp:1426`,
  `detail/ValidatorList.cpp:1428`, `detail/ValidatorList.cpp:1430`,
  `detail/ValidatorList.cpp:1432`, `detail/ValidatorList.cpp:1434`,
  `detail/ValidatorList.cpp:1460`).
- `applyList` stores accepted/expired lists as `current` and pending
  lists in `remaining`, sorts validator keys, and skips entries whose
  validation key does not decode or has an invalid type
  (`detail/ValidatorList.cpp:1143`, `detail/ValidatorList.cpp:1211`,
  `detail/ValidatorList.cpp:1248`, `detail/ValidatorList.cpp:1281`,
  `detail/ValidatorList.cpp:1297`).
- After processing, `remaining` entries at or below the current
  sequence, or superseded by a following entry with the same or earlier
  effective date, are erased (`detail/ValidatorList.cpp:1043`,
  `detail/ValidatorList.cpp:1058`).

## Threshold, trusted set, quorum

- Configured publisher keys must decode with a valid type; duplicates
  are skipped and already-revoked publishers start `revoked`
  (`detail/ValidatorList.cpp:139`, `detail/ValidatorList.cpp:168`,
  `detail/ValidatorList.cpp:175`, `detail/ValidatorList.cpp:186`).
- The default list threshold is 1 for fewer than 3 publishers, else
  `n/2 + 1` truncated; a configured threshold overrides it
  (`detail/ValidatorList.cpp:195`, `detail/ValidatorList.cpp:209`,
  `detail/ValidatorList.cpp:212`).
- Config-listed and local validator keys are inserted at the threshold
  so they count as trusted, and config keys never expire
  (`detail/ValidatorList.cpp:226`, `detail/ValidatorList.cpp:232`,
  `detail/ValidatorList.cpp:279`, `detail/ValidatorList.cpp:282`).
- `updateTrusted` rotates the last ready pending list into `current`,
  clears an already-expired rotated list, and removes an expired
  available list, marking UNL blocked
  (`detail/ValidatorList.cpp:1951`, `detail/ValidatorList.cpp:1979`,
  `detail/ValidatorList.cpp:1997`, `detail/ValidatorList.cpp:2024`,
  `detail/ValidatorList.cpp:2026`).
- A master key is trusted only while its listing count meets the
  threshold and it is not revoked; trusted signing keys are rebuilt
  from validator manifests when membership changes
  (`detail/ValidatorList.cpp:2046`, `detail/ValidatorList.cpp:2069`,
  `detail/ValidatorList.cpp:2073`).
- Negative-UNL members reduce the effective UNL and seen counts, and
  their validations are filtered out
  (`detail/ValidatorList.cpp:2089`, `detail/ValidatorList.cpp:2158`).
- Quorum: a command-line minimum overrides; if unavailable publishers
  reach `min(threshold, publishers - threshold + 1)`, quorum is
  disabled (`size_t` max); otherwise quorum is
  `max(ceil(0.67 * effective), ceil(0.6 * unl))`
  (`detail/ValidatorList.cpp:1845`, `detail/ValidatorList.cpp:1851`,
  `detail/ValidatorList.cpp:1889`, `detail/ValidatorList.cpp:1895`,
  `detail/ValidatorList.cpp:1931`).
- The 67% value is a fork-specific choice documented in source, with
  the 60% negative-UNL floor (`detail/ValidatorList.cpp:1898`,
  `detail/ValidatorList.cpp:1929`).
- With publishers or config keys present but zero trusted validators,
  UNL is blocked (`detail/ValidatorList.cpp:2126`).

## Sites and broadcast

- Validator sites fetch lists on a refresh interval, default 5 minutes
  (`src/xrpld/app/misc/ValidatorSite.h:42`,
  `src/xrpld/app/misc/detail/ValidatorSite.cpp:34`).
- A site response must be an object with string `manifest` and integer
  `version`, and must parse to non-empty blobs, else it is rejected as
  missing fields (`detail/ValidatorSite.cpp:372`,
  `detail/ValidatorSite.cpp:388`, `detail/ValidatorSite.cpp:405`).
- A numeric `refresh_interval` is clamped to 1 minute through 24 hours
  (`detail/ValidatorSite.cpp:481`, `detail/ValidatorSite.cpp:485`).
- Broadcast happens only when the best disposition is at most
  `known_sequence`, publisher status is at most `expired`, and a
  publisher key with a max sequence exists; UNL-blocked clears only on
  `accepted` with every publisher `available`
  (`detail/ValidatorList.cpp:942`, `detail/ValidatorList.cpp:957`,
  `detail/ValidatorList.cpp:971`, `detail/ValidatorList.cpp:978`).

## Model coverage

60 cases: manifest deserialize/verify (10), manifest cache (12),
publisher-list disposition (14), blob parsing/version/threshold (8),
quorum (7), trusted set/negative UNL/pending rotation/cleanup/
broadcast/refresh (9). The model is synthetic and does not execute
postfiatd; network fetching, real cryptography, cache-file persistence,
and overlay gossip are described from source, not modelled.
