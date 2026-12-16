# MindCore security design

This document describes the security design of MindCore, the open-source security core of milliMind, an end-to-end encrypted journal for iPhone, iPad and Mac. It is written from the source in this package. Every mechanism names the file that implements it, so each claim can be checked against the code.

Where the sync server's behaviour matters, it is described in sections marked **Server behaviour**. The server is not part of this package. Those sections say what the server does today. They are not guarantees that this package can enforce: the design assumes the server may be hostile.

**Status.** The design has **not** been independently audited. Do not rely on it for real data until it has been. See [Known limitations](#14-known-limitations-and-what-is-not-built-yet).

**Companion documents.** [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) lists what must stay true, how each is enforced and which tests check it; [`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md) says how MindCore is tested; [`SECURITY_REVIEW_GUIDE.md`](SECURITY_REVIEW_GUIDE.md) is for anyone changing it. [Where each guarantee is enforced](#where-each-guarantee-is-enforced), below, separates what MindCore checks from what it leaves to its caller, the server or the person.

Paths are relative to `Sources/`. Byte layouts use `‖` for concatenation, `BE` for big-endian, and `lp(x)` for a 4-byte big-endian length followed by `x` (`Data.appendLengthPrefixed`, `MindCrypto/Extensions/Data+CanonicalEncoding.swift`). A UUID in a byte layout is its 16 raw bytes (`UUID.rawBytes`).

## Contents

- [Modules](#modules)
- [Where each guarantee is enforced](#where-each-guarantee-is-enforced)

1. [Threat model and goals](#1-threat-model-and-goals)
2. [Key hierarchy](#2-key-hierarchy)
3. [Record encryption](#3-record-encryption)
4. [Device list and signatures](#4-device-list-and-signatures)
5. [Pairing](#5-pairing)
6. [Recovery](#6-recovery)
7. [Sync envelopes and hash chains](#7-sync-envelopes-and-hash-chains)
8. [Signed checkpoints](#8-signed-checkpoints)
9. [Post-quantum hybrid design](#9-post-quantum-hybrid-design)
10. [Backups, device transfer and the capture inbox](#10-backups-device-transfer-and-the-capture-inbox)
11. [Job leases](#11-job-leases)
12. [MindAPI: the network client](#12-mindapi-the-network-client)
13. [What the server can and cannot see](#13-what-the-server-can-and-cannot-see)
14. [Known limitations and what is not built yet](#14-known-limitations-and-what-is-not-built-yet)
15. [Appendix: fixed labels and constants](#15-appendix-fixed-labels-and-constants)

## Modules

| Module | Responsibility |
|---|---|
| `MindCrypto` | Key epochs, HKDF domain separation, AES-GCM sealing, padding, X-Wing HPKE, hybrid signatures, recovery secret, backups, device transfer, capture inbox |
| `MindSecurity` | Keychain storage, key tiers and access control |
| `MindSync` | Device list, sync envelopes, hash chains, pairing, checkpoints, compaction |
| `MindAPI` | The only networking code: HTTPS to one allowlisted host |

The package has no third-party dependencies, and only `MindAPI` may use networking APIs. Nothing reads what a URL points to (`Data(contentsOf:)`, `String(contentsOf:)` and the like, which would fetch a remote URL) except `Data(contentsOfLocalFile:)` (`MindCrypto/Extensions/Data+LocalFile.swift`), which refuses any URL that isn't a file URL. `Scripts/check-boundary.sh` enforces all three.

## Where each guarantee is enforced

Each guarantee below is tagged with where it is enforced, using the tags defined in [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md#how-each-invariant-is-enforced): **cryptographic**, **type system**, **library runtime** (MindCore checks it), **persistent state**, **caller** (the code using MindCore must do it; in milliMind, the app), **server**, **operational** and **user**. A guarantee is as strong as its weakest tag. Where a section says **Caller duty**, the caller's part is stated there. Sections marked **Server behaviour** describe what the server does; devices don't rely on it.

| Guarantee | Sections | Enforced by | Invariants |
|---|---|---|---|
| The server can't read content or learn record types | 3, 7 | Cryptographic | |
| Only a trusted device's membership key, or the recovery key, changes who is in the account | 2.1, 4.3, 5.3 | Cryptographic, library runtime; user approves a pairing | INV-020 |
| Keys are wrapped only to devices in the verified list | 2.4, 4.3, 5.3 | Library runtime | INV-020 |
| Epoch keys are used only once they match the list's commitments | 2.2, 2.4, 7.2 | Cryptographic, library runtime; caller for key history | INV-003, INV-009 |
| Records can't be forged, replayed, reordered or dropped from the middle of a chain without detection | 7.2–7.4 | Cryptographic, library runtime | INV-020, INV-021 |
| Records withheld from the end of a chain are caught once another device's checkpoint covers them | 8 | Cryptographic, library runtime; limits in 14 | |
| Nothing new is written under old keys after a removal or new recovery words | 4.6, 6.5, 7.1, 7.2 | Library runtime; caller finishes the rotation | INV-007 |
| A recovery envelope is sealed only to the verified recovery key | 6.3 | Library runtime, type system | INV-008 |
| Compaction never makes history unreadable | 7.6 | Library runtime; caller; server deletes | INV-014, INV-015 |
| Stored keys are never lost, replaced or weakened by a failure | 2.1, 2.7 | Persistent state | INV-003, INV-004, INV-005, INV-025, INV-029, INV-034 |
| Strict-tier keys need the person present | 2.7 | Persistent state (the system keychain); checked on devices | INV-034 |
| An interrupted setup or rotation resumes with the same keys | 2.7, 4.6 | Persistent state; caller resumes | INV-006, INV-019, INV-026, INV-027 |
| A pairing code is accepted once, for at most five minutes | 5.1, 5.2 | Type system, library runtime | INV-011 |
| The device paired with, or sent the journal, is the one in the person's hand | 5.4, 10.2 | Caller, user | INV-012 |
| No nonce is used twice with one key | 3.2, 5.2, 10.2 | Cryptographic, type system, library runtime | INV-013 |
| A version 5 backup's maker vouches for its contents | 10.1 | Cryptographic | INV-010 |
| A capture can't be read back on a locked device | 10.3 | Cryptographic | |
| A capture is never lost during import | 10.3 | Persistent state; caller | INV-016 |
| Captures come only from the app | 10.3 | Caller | |
| A call never carries on under a later sign-in | 12.3 | Library runtime | INV-001 |
| The client talks only to the one service, pinned | 12.1, 12.2, 12.6 | Library runtime, operational | INV-035 |
| Malformed input from outside is an error, not a crash | Throughout; exceptions in 14 | Library runtime | INV-018, INV-031 |
| The recovery words always derive the same keys; shipped formats never change meaning | 6.2, 15 | Operational, with pinned vectors | INV-032, INV-036 |
| Hybrid signatures need both halves | 9.2 | Cryptographic | INV-033 |

## 1. Threat model and goals

### What it protects against

The sync server is treated as untrusted for confidentiality, key distribution, device membership and the completeness of the change log. The same applies to anyone who controls or copies the server's storage, and to anyone on the network. The design aims to ensure that such a party cannot:

- read journal content or learn record types (sections 3 and 7);
- add a device to an account, or cause key material to be wrapped to a key it controls (sections 4 and 5);
- silently drop, reorder, replay or roll back records, or fork the device list, without detection (sections 4, 7 and 8);
- open anything it stores today with a future quantum computer (section 9).

Each is enforced cryptographically and by MindCore's own checks on the device, not by the server; the table above says which parts depend on the caller or the person.

On the device, keys live in the keychain as `ThisDeviceOnly` items, never synchronised through iCloud Keychain and never included in device backups. A strict tier of keys needs the person present to be read (section 2.7). The strict tier, and an app's Strict Mode and own passcode built on it, protect this device's local copy of the content and its keys. They do not protect the epoch keys that reach the device in key envelopes, which open with a background-tier device key (section 2.7, "What the tiers protect").

### Stated limits

The design does not protect against:

- a compromised, jailbroken or malware-infected device, or someone using an unlocked one;
- metadata the server must see to work (section 13);
- the integrity of the app binary itself. Whoever controls the signed app could ship code that reads keys or text. Publishing this package lets the security code be inspected; it cannot prove that a given binary was built from it;
- the loss of every device and the recovery secret. Nothing can then restore the journal;
- copies made outside this package's formats, such as plaintext exports.

Further limits are listed in section 14.

## 2. Key hierarchy

```
Device identity (per device, never leaves it)
├── P-256 ECDSA signing key          ── record signatures; classical half of hybrid signatures
├── ML-DSA-65 signing key            ── post-quantum half of hybrid signatures
├── P-256 key-agreement key          ── pairing channel only
└── X-Wing envelope key              ── receives key envelopes

Key epoch N (per account, random, shared by trusted devices)
├── root key (256-bit)  ── HKDF ──> journal-records, derived-records, device-list-details,
│                                    checkpoints, job-keys, key-history, key-commitment, backups,
│                                    large-objects
└── Session key (256-bit) ── HKDF ──> session-records, session-key-commitment

Recovery secret (256-bit, written as 24 words)
├── P-256 + ML-DSA-65 recovery signing key  ── signs the recovery certificate and the entry that brings it into
│                                              the device list; may sign device-list entries
├── X-Wing recovery key                     ── opens the recovery envelope, backups, Session space key copies
└── P-256 recovery key-agreement key        ── opens version 1 backups and older Session space key copies only

Local keys (per device, never synced)
├── Session space key  ── seals Session space records at rest
├── capture inbox key  ── seals Quick Capture files
└── database key       ── (used by the app; MindCore only names its keychain item)
```

### 2.1 Device identity

`MindCrypto/Models/DeviceIdentity.swift` holds a device ID, four everyday keys and a membership key. All are generated on the device when sync is turned on or pairing starts. The private keys never leave the device.

| Key | Type | Where it lives | Public form | Used for |
|---|---|---|---|---|
| `signingKey` (`DeviceSigningKey.swift`) | P-256 ECDSA | Secure Enclave when available, else software | Compressed point, 33 bytes | Sync envelope signatures; classical half of hybrid signatures |
| `postQuantumSigningKey` (`DevicePostQuantumSigningKey.swift`) | ML-DSA-65 (FIPS 204) | Secure Enclave if it will generate one, else software | Raw, 1,952 bytes | Post-quantum half of hybrid signatures |
| `keyAgreementKey` (`DeviceKeyAgreementKey.swift`) | P-256 key agreement | Secure Enclave when available, else software | Compressed point, 33 bytes | First message of the pairing channel |
| `envelopeKey` (`DeviceEnvelopeKey.swift`) | X-Wing (ML-KEM-768 + X25519) | Always software (the Secure Enclave cannot hold X-Wing keys) | Raw, 1,216 bytes | Receiving key envelopes |
| `membershipSigningKey` (hybrid: P-256 ECDSA + ML-DSA-65) | As the signing keys, but needing the owner (below) | Secure Enclave when available (P-256 half), else software; behind user presence | 33 + 1,952 bytes | Signing `addDevice`, `revokeDevice` and `rotateRecovery` entries (section 4.3) |

- Secure Enclave keys are created with access control `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and `.privateKeyUsage` (`DeviceKeyAccess.backgroundUse()`, `MindCrypto/Models/DeviceKeyAccess.swift`), so background sync can sign without a prompt. The keychain stores only the enclave's encrypted handle, which is useless on any other device.
- Each key's stored form is a kind byte (`DeviceKeyKind`: `1` software, `2` Secure Enclave) followed by the raw key, the enclave handle or, for ML-DSA and X-Wing software keys, the 32-byte seed.
- `MindSecurity/Models/DeviceIdentityStore.swift` stores the four everyday keys, with the membership key's two public halves, as one keychain item at the background tier: `0x03 ‖ lp(signing) ‖ lp(key agreement) ‖ lp(ML-DSA) ‖ lp(X-Wing) ‖ lp(membership P-256 public) ‖ lp(membership ML-DSA public)`. A version 1 item (two P-256 keys only) gains newly generated post-quantum keys the next time it is loaded; a version 1 or 2 item gains a membership key.
- **The membership key** is kept apart, in `device-membership.v1` (`0x01 ‖ lp(P-256 stored form) ‖ lp(ML-DSA stored form)`) at the strict tier (`.userPresence`), and its Secure Enclave half is created with `DeviceKeyAccess.membershipUse`: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` with `[.privateKeyUsage, .userPresence]`. So using it needs biometrics or the device passcode each time. `DeviceIdentityStore.load(deviceID:)`, which background work calls, never reads it and returns an identity without it (`membershipSigningKey` nil); `load(deviceID:authenticatedBy:)` reads it with an `LAContext` the owner has just authenticated, which also opens the Secure Enclave half without a second prompt. A device without a passcode can't store a strict-tier item, so its membership key is kept at the background tier (section 14). The Simulator can't use Secure Enclave keys with user presence, so there it is a software key in the same keychain item. Debug builds have an internal switch (`DeviceIdentityStore.treatsDeviceAsWithoutOwner`) that makes new membership keys as on a device without a passcode, so automated tests can sign device-list changes unattended, and a debug-only `loadOrCreate(deviceID:preferSecureEnclave:needsOwner:)` lets a test ask for the owner regardless; both are compiled out of release builds, which always go by whether the device has a passcode. The identity and membership key are two keychain items, so making, upgrading and deleting them hold one lock for the whole app process and look again once they have it: two first callers at once (automatic backup and turning on sync, say) get the same identity, and its membership key is never replaced by another's.
- `DevicePublicKeys` (`MindCrypto/Models/DevicePublicKeys.swift`) is everything about a device that may appear in the clear: its ID, the four everyday public keys and the membership public key. A well-formed set has a membership key different from the everyday signing keys.

A **hybrid signing key** (`HybridSigningKey.swift`, `HybridPublicKey.swift`) pairs the P-256 ECDSA key with the ML-DSA-65 key. A hybrid signature is the raw 64-byte ECDSA signature (`r ‖ s`, over SHA-256 of the message) followed by the 3,309-byte ML-DSA-65 signature: 3,373 bytes in all. `HybridPublicKey.isValidSignature` returns true only if the length is exact and **both** halves verify.

### 2.2 Key epochs

`MindCrypto/Models/KeyEpoch.swift`. An account's content keys are organised in numbered epochs (`UInt32`). Each epoch has:

- a **root key**: 256 bits from the system CSPRNG (`SymmetricKey(size: .bits256)`);
- a **Session key**: a second, independent 256-bit random key. It is not derived from the root key, so holding the root key does not give the Session key.

`KeyEpoch.generate(number:)` always draws fresh randomness. A new epoch is never derived from an earlier one, so holding epoch N reveals nothing about epoch N+1.

**Epoch commitments.** Each epoch has two, one per key, both 32 bytes:

- `KeyEpoch.commitment` = `HMAC-SHA256(key: key(for: .keyCommitment), message: "milliMind.v1.epoch-commitment" ‖ BE32(number))`, keyed from the root key;
- `KeyEpoch.sessionKeyCommitment` = `HMAC-SHA256(key: key(for: .sessionKeyCommitment), message: "milliMind.v1.session-key-commitment" ‖ BE32(number))`, keyed from the Session key (`nil` for an epoch loaded without it).

Both are published in the signed device list (`epochCommitment` and `sessionKeyCommitment` in the genesis entry for epoch 1, a `rotateEpoch` entry after that). A device that receives epoch keys from any source checks them with `VerifiedDeviceList.confirms(_:)` before using them: the root key always, and the Session key whenever the epoch has one, which every epoch opened from a key envelope, key history or recovery envelope does. So it can confirm it holds the right keys without the keys being revealed, and whoever hands over an epoch cannot pair the right root key with a Session key of their own choosing. (Before device-list version 3 only the root key was committed to.) An epoch loaded from this device's own keychain for background work has only the root key, and only that is checked. Asking such an epoch for a Session-domain key throws `sessionKeyUnavailable` rather than stopping the app (`KeyEpoch.key(for:)`).

### 2.3 HKDF domain separation

`KeyEpoch.key(for:)` derives a 32-byte key per domain with HKDF-SHA256:

- input key material: the root key, or the Session key for `sessionRecords` and `sessionKeyCommitment`;
- salt: none;
- info: the domain's UTF-8 label followed by `BE32(epoch number)`.

The labels are in `MindCrypto/Enums/KeyDomain.swift`. Each is fixed once shipped.

| `KeyDomain` case | Info label | Input key | Used by (in MindCore) |
|---|---|---|---|
| `journalRecords` | `milliMind.v1.journal-records` | root | `EnvelopeAuthor`, `EnvelopeReader`: every sync record not listed below, and every record while a listed device doesn't open the other two (section 7.1) |
| `derivedRecords` | `milliMind.v1.derived-records` | root | `EnvelopeAuthor`, `EnvelopeReader`: the record types the app names as derived (`RecordDomains`; in milliMind, a model's work: reflections, memories, questions, suggested reminders, which tasks ran on an entry, what memory making looked at) |
| `deviceListDetails` | `milliMind.v1.device-list-details` | root | `DeviceDetails`: device names and models |
| `checkpoints` | `milliMind.v1.checkpoints` | root | `EnvelopeAuthor`, `EnvelopeReader`: signed checkpoint records (section 8) |
| `jobKeys` | `milliMind.v1.job-keys` | root | `JobKey` |
| `keyHistory` | `milliMind.v1.key-history` | root | `KeyHistoryEnvelope` |
| `sessionRecords` | `milliMind.v1.session-records` | Session | `SessionRecordKey`: Session space records between devices (section 2.8) |
| `keyCommitment` | `milliMind.v1.key-commitment` | root | `KeyEpoch.commitment` |
| `sessionKeyCommitment` | `milliMind.v1.session-key-commitment` | Session | `KeyEpoch.sessionKeyCommitment` |
| `backups` | `milliMind.v1.backups` | root | `JournalBackup` epoch recipient |
| `largeObjects` | `milliMind.v1.large-objects` | root | `LargeObjectSealer`: records too large for an envelope (section 7.7) |

An epoch loaded for background work holds only the root key (`KeyEpoch.init(number:rootKey:)`); asking it for `sessionRecords` or `sessionKeyCommitment` throws `sessionKeyUnavailable`, and `KeyEpoch.sessionKeyCommitment` returns `nil`.

**Record keys.** Three domains seal sync records: `journalRecords`, `derivedRecords` and `checkpoints` (`RecordDomains.sealingDomains`, `MindSync/Models/RecordDomains.swift`). Every device holds all three, as they come from the same root key, so the separation doesn't keep anything from a device; it means no key opens another domain's records, and a record type's domain is checked when it is read (section 7.2). Records were sealed only under `journalRecords` before this was built; a device moves to the other two only once every device in its list opens them (section 7.1), and readers accept every type under `journalRecords` for good.

### 2.4 Key envelopes and key history

**Key envelope** (`MindCrypto/Models/KeyEnvelope.swift`, version 2). An epoch's keys wrapped to one device:

- plaintext: `BE32(epoch number) ‖ root key (32) ‖ Session key (32)`, 68 bytes;
- HPKE base mode with X-Wing (`PostQuantumKEM`) to the recipient's envelope public key, info `"milliMind key envelope v2"`;
- associated data: `lp("milliMind key envelope v2") ‖ accountID ‖ recipientDeviceID ‖ BE32(epoch number)`;
- stored form: `accountID`, `recipientDeviceID`, `epochNumber`, `encapsulatedKey` (1,120 bytes), `ciphertext` (84 bytes).

Opening checks that the recipient is this device and that the epoch number inside matches the one outside. An envelope says nothing about who made it. The recipient trusts the keys only after checking both commitments against its own verified device list (`VerifiedDeviceList.confirms`). Envelopes are sealed only to devices in the sealing device's own verified list (`VerifiedDeviceList` is the only source of device keys; section 4).

**Key history envelope** (`MindCrypto/Models/KeyHistoryEnvelope.swift`). Published with each rotation, so a device added later, which receives only the current epoch, can still read older records:

- plaintext: for each earlier epoch, in ascending order, the same 68-byte record as above;
- AES-256-GCM under `key(for: .keyHistory)` of the newer epoch, random 96-bit nonce;
- associated data: `lp("milliMind key history v1") ‖ accountID ‖ BE32(epoch number)`.

It holds every earlier epoch still in use, each once: the numbers run one by one, from at least 1, and end at the envelope's own epoch minus 1. They needn't start at 1, as history re-encryption retires the oldest (section 7.6). `seal` and `open` both refuse anything else (`invalidKeyEnvelope`).

Each epoch recovered from a key history must be checked against both its commitments in the verified device list before use; the envelope itself does not do this.

### 2.5 Session space key

`MindCrypto/Models/SessionSpaceKey.swift`. A local, per-device key for Session space content at rest. It is distinct from the epoch Session key and never leaves the device in the clear.

- 256 bits from the system CSPRNG, created the first time Session space opens.
- Record key: HKDF-SHA256 with info `"milliMind.v1.session-space"`, no salt.
- Each record: `0x01 ‖ nonce (12) ‖ ciphertext ‖ tag (16)`, AES-256-GCM with associated data `"milliMind.v1.session-space" ‖ 0x01 ‖ recordID`. A sealed record cannot be moved to another record ID.
- Stored only at the strict tier (`MindSecurity/Models/SessionSpaceKeyStore.swift`; section 2.7). Adding it fails on a device without a passcode.

A copy that only the recovery secret opens, so encrypted backups can carry sealed sessions, is described in section 6.4.

### 2.6 Capture inbox key

`MindCrypto/Models/CaptureInboxKey.swift`. A per-device key pair that Quick Capture seals to while the app is locked. New keys are X-Wing. An older X25519 key is still read, and kept only until the captures sealed to it are opened. Stored form: X25519 raw (32 bytes), or `0x02 ‖ X-Wing seed (32)`. Section 10.3 describes the file format.

### 2.7 Keychain storage and tiers

`MindSecurity/Models/KeychainStore.swift`, `KeychainQuery.swift`, `Enums/KeyTier.swift`, `Enums/KeyProtection.swift`.

Every item is a generic password in service `milliMind.keys`, with `kSecUseDataProtectionKeychain = true` (never the legacy macOS file keychain) and `kSecAttrSynchronizable = false`. Every accessibility class is `ThisDeviceOnly`. Adding an item never overwrites an existing one (`KeychainError.duplicateItem`). Protection changes use a single in-place `SecItemUpdate` (`updateProtection`), so a key is never deleted and re-added.

| Protection (`KeyProtection`) | Accessibility | Access control flags | Meaning |
|---|---|---|---|
| `.background` (`KeyTier.background`) | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | none | Readable by background work once the device has been unlocked since start-up |
| `.userPresence` (`KeyTier.strict`) | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.userPresence` | Device unlocked now, and biometrics or the device passcode |
| `.biometryOnly` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.biometryCurrentSet` | Biometrics only; invalidated if enrolled biometrics change |
| `.appPassword` | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | `.applicationPassword` | The app's own passcode, supplied through an `LAContext`; the device passcode is not enough |

There is no "biometrics or passcode" protection: the keychain asks for biometrics first even when the passcode is supplied, so a key that either opens is kept as two copies, one `.biometryOnly` and one `.appPassword`. Items an earlier build made that way still open.

Where each key is kept, as MindSecurity stores it:

| Item (`KeyAccount`) | Stored by | Protection |
|---|---|---|
| `device-identity.v1` | `DeviceIdentityStore` | Background |
| `device-membership.v1` | `DeviceIdentityStore` | Strict (user presence); background on a device without a passcode |
| `epoch-root.<n>.v1` | `EpochKeyStore.save` | Background |
| `epoch-root.<n>.v1.passcode` | `EpochKeyStore.savePasscodeCopy` | App passcode only |
| `epoch-session.<n>.v1` | Nothing | **Not stored.** Builds before December 2026 kept the epoch Session key here (user presence, no passcode copy, never read). `EpochKeyStore.deleteLegacySessionCopies` removes those copies, and `EpochKeyStore.delete` removes one with its epoch. The Session key stays in this device's key envelope on the server |
| `session-space.v1` | `SessionSpaceKeyStore.create()` | Strict (user presence) |
| `session-space.v1` and `.passcode` | `SessionSpaceKeyStore.create(passcodeContext:biometrics:)` | Biometrics-only main copy (if biometrics are on), plus a passcode-only copy |
| `sync-setup-pending.v1` | `PendingSyncSetupStore` | Strict (user presence); background only on a device confirmed to have no passcode, where a strict item can't be stored. Any other failure to store it strictly is an error, never a weaker item. Holds the account ID, the recovery secret and epoch 1 until sync setup has uploaded them, then deleted. Never replaced: a second setup is refused until the first is deleted, and one is loaded only for its own account. That is usually seconds, but an upload stopped part-way (offline, or waiting for a subscription) keeps it until setup finishes, which then asks for the person |
| `epoch-pending.v1` | `PendingEpochStore` | Background; holds a new epoch, Session key included, until a rotation is fully published, then deleted. Never replaced, and deleted only by naming the epoch it holds. Background, because background sync finishes an interrupted rotation; the same keys are in this device's key envelope, which opens at the background tier too (below) |

Stored keys are never silently replaced: adding an item that exists fails, and the stores that save again on a retry (`EpochKeyStore.save`, `PendingEpochStore.save`, `PendingSyncSetupStore.save`) accept only the same contents, refusing anything else with `KeychainError.conflictingItem`. Where the stored item can't be read without asking (an epoch key with Strict Mode on), an existing epoch key is kept unchecked; an unreadable pending setup is refused. `EpochKeyStore.savePasscodeCopy` replaces a passcode copy only when the current passcode can't open it. `KeychainStore.replace`, for values that change (sync state and tokens), matches only background-tier items and changes only their value, so it can't overwrite or weaken a protected one; protection changes only through `updateProtection`. `loadOrCreateKey`'s tier is the tier a new key is created at; an existing key keeps its protection and is never remade, and one of the wrong length is reported, not replaced. Whether an item exists is answered with an error, never "no", when the keychain can't say.

`EpochKeyStore.delete` removes an epoch's root key, its passcode copy and any older Session key copy together. `EpochKeyStore.deleteAll(through:)` removes every epoch's items: those the keychain lists (`KeychainStore.accounts`, which on macOS lists only items it can show without asking), and by name every epoch up to a number the caller knows, at most 4,096 of them (`maximumEpochsByName`), so a corrupt number can't make it try billions of deletions. Accounts reach a handful of epochs.

**What the tiers protect.** Every epoch's keys, the Session key included, also reach a device in its key envelope (section 2.4), which stays on the server and opens with the device's X-Wing envelope key. That key is in `device-identity.v1`, at the background tier, so sync and pairing work while the device is locked, and the session tokens that fetch envelopes are background tier too. So someone who can read this app's background-tier items (on a device that has been unlocked once since start-up) can fetch the envelopes and open the synced content, sessions included. The strict tier, and an app's Strict Mode or own passcode built on it, therefore protect this device's local copy of the content and its keys: the local database key, the Session space key, the root key copies in the keychain. They don't raise the bar for the synced copy. Wrapping epoch keys to a second, strict-tier device key would close this; it is not built.

`KeyAccount.swift` also names items the app stores outside this package (the database key, device ID, capture inbox keys, the app-lock item, Strict Mode and passcode markers, the sync session and sync state). Its comments state their intended tiers; MindCore does not enforce them. The markers record whether a feature is on; deleting one cannot weaken a key, because the protection lives on the key items.

### 2.8 Session records between devices

`MindCrypto/Models/SessionRecordKey.swift`. Session space records travel between an account's devices sealed under the epoch Session key, not under a device's local Session space key.

- Key: `KeyEpoch.key(for: .sessionRecords)`, derived from the epoch's Session key (section 2.3). It can be made only from a full epoch (from a key envelope or key history), never from a background load of the root key (`MindCryptoError.sessionKeyUnavailable`).
- Each record: `0x01 ‖ AES-GCM combined box` (nonce, ciphertext, tag), AES-256-GCM with associated data `lp("milliMind.v1.session-record") ‖ 0x01 ‖ accountID ‖ BE32(epoch number) ‖ recordID`. A sealed session cannot be moved to another session, epoch or account.
- The sealed bytes then travel as the payload of an ordinary sync record, inside an envelope under `journalRecords` (section 7). Sync therefore never needs the Session key and can run while the device is locked; the server sees one more envelope.
- **Kept on a device** only sealed under that device's Session space key (`sealed(under:)`), with a record ID derived from `"milliMind.v1.session-record-key" ‖ accountID ‖ BE32(epoch number)`, so it is protected exactly as Session space is (section 2.5), and a kept key cannot be passed off as another epoch's or account's.

When the app fetches the Session key, and when it opens and re-seals received sessions, is the app's decision; MindCore supplies only the key and the format. milliMind fetches it from this device's key envelope and key history only while Session space is open, and keeps the derived key sealed under the Session space key; the epoch Session key itself is not kept in the keychain (section 2.7). The key envelope opens at the background tier, so this protects the copies kept on the device, not the synced ones (section 2.7, "What the tiers protect").

## 3. Record encryption

### 3.1 Envelope header

`MindCrypto/Models/EnvelopeHeader.swift`. The server-visible header of a sync envelope:

| Field | Type | Notes |
|---|---|---|
| `envelopeID` | UUID | Random per envelope (`UUID()`), unrelated to the record's ID |
| `authorDeviceID` | UUID | The signing device |
| `deviceSeq` | UInt64 | Position in the author's chain, from 1 |
| `prevEnvelopeHash` | 32 bytes | Hash of the author's previous envelope; 32 zero bytes for the first |
| `keyEpoch` | UInt32 | The epoch whose key sealed it |

The header's canonical encoding, used as AEAD associated data (`authenticatedData(accountID:)`):

```
"milliMind.v1.envelope" ‖ 0x01 (format version) ‖ accountID ‖ envelopeID ‖ authorDeviceID
  ‖ BE64(deviceSeq) ‖ lp(prevEnvelopeHash) ‖ BE32(keyEpoch)
```

### 3.2 Sealing

`MindCrypto/Models/EnvelopeSealer.swift`:

1. Pad the plaintext (section 3.3).
2. AES-256-GCM under one of the epoch's record keys, `journalRecords`, `derivedRecords` or `checkpoints` (`MindSync/Models/EnvelopeAuthor.swift`; section 7.1), with a fresh random 96-bit nonce (`AES.GCM.Nonce()`). The associated data is the header encoding above, followed for `derivedRecords` and `checkpoints` by `lp(domain label)` (for example `lp("milliMind.v1.derived-records")`); under `journalRecords` it is the header encoding alone, as every envelope had before separate record keys. The account ID is bound in, so a ciphertext cannot be moved to another header, epoch, account or domain.
3. Output the combined form: `nonce (12) ‖ ciphertext ‖ tag (16)`.

Opening verifies the tag, then removes and checks the padding. Any mismatch of ciphertext, header, account, key or domain throws.

### 3.3 Padding

`MindCrypto/Models/Padding.swift`. Format: `BE32(plaintext length) ‖ plaintext ‖ zero bytes`, up to the padded size.

- Buckets: 1, 2, 4, 8, 16, 32 and 64 KiB (1,024 to 65,536 bytes).
- Rule: `needed = plaintext length + 4`. The padded size is the smallest bucket that is at least `needed`. Above 64 KiB, `needed` is rounded up to the next multiple of 65,536 bytes.
- The largest accepted plaintext is 16 MiB minus 4 bytes (`maximumPlaintextSize`).
- Unpadding accepts only what padding makes: an input of at most the largest padded size (checked before anything is copied), a length of at most `maximumPlaintextSize`, a total that is exactly that length's bucket, and zeros after the plaintext.

So an envelope's ciphertext is the padded size plus 28 bytes (nonce and tag). The buckets have not changed since the first release, which is why unpadding can insist on them; changing them would need a new record format.

Padding is applied to sync records, device details (section 4.1) and captures (section 10.3). It is not applied to backup contents, Session space records, pairing messages or transfer messages.

**Server behaviour.** The server refuses envelope ciphertext over 1 MiB + 64 bytes, so in practice a sync record's padded plaintext is at most 1 MiB.

### 3.4 What is inside and outside the ciphertext

`MindSync/Models/SyncRecord.swift` is the plaintext of every envelope, encoded as JSON with sorted keys.

| Outside: visible to the server | Inside: sealed |
|---|---|
| `envelopeID`, `authorDeviceID`, `deviceSeq`, `prevEnvelopeHash`, `keyEpoch` | `recordType` (for example a journal entry, a tombstone or a checkpoint) |
| Ciphertext length (a padding bucket + 28) | `recordID` |
| `signature` (64 bytes) | `schemaVersion` |
| `serverSeq` and `receivedDay`, both assigned by the server and not authenticated | `deviceListHead`: the device-list head the author had verified |
| | `payload`, whose format belongs to the record type |

Timestamps, tombstone state and any relationships between records are part of the payload. Their format is defined by the app, not by MindCore.

## 4. Device list and signatures

The device list decides which devices belong to an account. It is an append-only, hash-chained log of entries that devices create and sign. The server stores and relays it but cannot author an entry that devices will accept.

### 4.1 Entry format

`MindSync/Models/DeviceListEntry.swift`. Actions (`MindSync/Enums/DeviceListAction.swift`): `genesis`, `addDevice`, `revokeDevice`, `rotateEpoch`, `rotateRecovery`.

Fields: `seq`, `prevEntryHash`, `action`, and, depending on the action, `subjectDeviceID`, the subject's four public keys, the two halves of its membership key (`subjectMembershipSigningPublicKey`, `subjectMembershipPostQuantumSigningPublicKey`), both halves of a recovery signing key, `epochNumber`, `epochCommitment`, `sessionKeyCommitment`, `revokedAfterDeviceSeq`, `revokedAfterEnvelopeHash`, then `signerDeviceID` (`nil` when the recovery key signs), `timestamp` (signed at millisecond precision), `encryptedDetails`, `recoverySignature` (`genesis` and `rotateRecovery` only; hybrid) and `signature` (hybrid, 3,373 bytes).

This is version 4 of the format (December 2026). Version 3 had no membership keys or `revokedAfterEnvelopeHash` and signed under `milliMind.v3.device-list-entry`; version 2 had no `sessionKeyCommitment` or `recoverySignature` either. Both were used only in TestFlight, and those sync accounts were reset; neither is accepted now. A build that knows only an earlier version ignores the new fields, finds every signature invalid under its own label, and refuses the list (`badSignature`) without changing anything.

The signed content (`signedContent(accountID:)`) is every field except the two signatures, in a fixed encoding. Each optional field is a presence byte (`0` or `1`) followed by the value, so an absent field can never be confused with an empty one:

```
lp("milliMind.v4.device-list-entry") ‖ accountID ‖ BE64(seq) ‖ lp(prevEntryHash) ‖ lp(action)
  ‖ opt(subjectDeviceID) ‖ opt(lp(subject signing key)) ‖ opt(lp(subject key-agreement key))
  ‖ opt(lp(subject ML-DSA key)) ‖ opt(lp(subject X-Wing key))
  ‖ opt(lp(subject membership P-256 key)) ‖ opt(lp(subject membership ML-DSA key))
  ‖ opt(lp(recovery P-256 key)) ‖ opt(lp(recovery ML-DSA key))
  ‖ opt(BE32(epochNumber)) ‖ opt(lp(epochCommitment)) ‖ opt(lp(sessionKeyCommitment))
  ‖ opt(BE64(revokedAfterDeviceSeq)) ‖ opt(lp(revokedAfterEnvelopeHash)) ‖ opt(signerDeviceID) ‖ BE64(timestamp in ms) ‖ opt(lp(encryptedDetails))
```

The account ID is bound in, so an entry cannot be replayed into another account's list.

**Recovery proof.** `recoverySignature` is a hybrid signature by the recovery signing key the entry brings in (the genesis entry's, or the new one in `rotateRecovery`) over `recoveryProofContent(accountID:)`:

```
lp("milliMind.v4.device-list-recovery-proof") ‖ signed content
```

Its own label keeps it from being taken for the entry's main signature, or the other way round. It covers `prevEntryHash`, so it vouches for the whole list before the entry. The first device holds the words when it makes the genesis entry, and the device that replaces the secret holds the new words, so both can sign it; nobody without the words can.

**Device details** (`MindSync/Models/DeviceDetails.swift`). A device's name and model appear only in `encryptedDetails`: `BE32(epoch number) ‖ AES-GCM combined box` over the padded JSON, under the epoch's `deviceListDetails` key, with associated data `lp("milliMind.v1.device-details") ‖ accountID ‖ deviceID ‖ BE32(epoch number)`.

### 4.2 Hash chain

`hash(accountID:)` is SHA-256 of the signed content. The signatures are left out, so re-encoding a valid ECDSA signature cannot make an entry look like a different one. Each entry's `prevEntryHash` is the previous entry's hash; the genesis entry's is 32 zero bytes. `DeviceListHead` (`seq`, `entryHash`) names a position.

### 4.3 Verification rules

`MindSync/Models/VerifiedDeviceList.swift` verifies a list entry by entry from the genesis entry. It is the only source of truth for which devices are trusted. Code that wraps keys to a device, or accepts its records, must look the device up here and never trust a server-supplied list, authorisation state or public key.

**Genesis entry.** It must have `seq` 1, the zero `prevEntryHash` and action `genesis`; a complete, well-formed set of subject keys; `signerDeviceID` equal to the subject (self-signed); both recovery key halves, well formed; `epochNumber` 1 with both 32-byte commitments; no `revokedAfterDeviceSeq`; a valid hybrid signature by the subject's keys; and a valid recovery proof by the recovery key it names (`missingRecoveryProof`, `badRecoveryProof`).

**Every later entry** must have `seq` one more than the head and `prevEntryHash` equal to the head's hash. Then:

- **Timestamp.** Every entry, genesis included, must have a timestamp whose milliseconds fit a signed 64-bit integer (`DeviceListEntry.hasValidTimestamp`), checked before the signature. One that doesn't (a server-made `1e308`, say) is `invalidEntry`; building the signed content of such an entry pins the value to the nearest end rather than stopping the process.

- **Signer.** If `signerDeviceID` is set, that device must be trusted at this point (not revoked, not unknown). If it is `nil`, the current recovery signing key is the signer. Both halves of the hybrid signature must verify against the signer's keys: for `addDevice`, `revokeDevice` and `rotateRecovery` (`DeviceListAction.changesMembership`), a device's **membership key**; for `genesis` and `rotateEpoch`, its everyday signing key. So the keys background sync holds can't change who is in the journal: that needs the owner at the key layer (section 2.1). A key rotation stays on the everyday key because background work makes one after a removal; the most it allows is an unneeded rotation.
- **Pending rotation.** After a `revokeDevice`, only another `revokeDevice` or a `rotateEpoch` may follow (`DeviceListError.rotationRequired`).
- **Extra fields.** Only `rotateRecovery` may carry a recovery proof after position 1, only `rotateEpoch` a Session key commitment, and only `revokeDevice` a cutoff hash.
- **`genesis`** is refused after position 1.
- **`addDevice`**: a complete, well-formed set of subject keys, membership key included; no recovery, epoch or revocation fields; a device ID never used before (trusted or revoked); and P-256 signing and membership keys not used by any listed device (either key), any revoked device or the recovery key.
- **`revokeDevice`**: the subject is currently trusted; `revokedAfterDeviceSeq` is present (the last of its envelopes to accept; the app takes it from its own verified position for that device after a pull, never from the server's `heads`, section 4.6); `revokedAfterEnvelopeHash` is 32 bytes, the hash of that envelope, and the zero hash exactly when the cutoff is 0; the subject signing key is absent or matches; no other key, recovery or epoch fields. The device moves to `revoked` and the list then requires a rotation.
- **`rotateEpoch`**: `epochNumber` is exactly the current epoch plus one, with both 32-byte commitments, and no subject, key, recovery or revocation fields. The list records the epoch's commitments and the position where it began (`epochStartSeqs`).
- **`rotateRecovery`**: both halves of a new recovery signing key, well formed, each different from the current one, no other fields, and a valid recovery proof by the **new** key. The list records the position (`recoveryKeySeq`); until a `rotateEpoch` follows, `epochPredatesRecoveryKey` is true (section 6.5). The entry is signed by a trusted device or the old recovery key; the old key is not required to co-sign it (section 14).

On any failure the list is unchanged and a `DeviceListError` is thrown (`MindSync/Enums/DeviceListError.swift`). Every case except `empty` is marked as a security alert, to be shown and never resolved automatically.

**Who may sign what.** Any currently trusted device may sign any non-genesis action, including revoking itself or another device, membership changes with its membership key. The recovery signing key may also sign any non-genesis action. In practice it is used for the `addDevice` entry of a recovering device when no trusted device remains (section 6).

### 4.4 Pinned head, forks and rollback

Each device pins the head it last verified. `VerifiedDeviceList.verify(_:accountID:pinnedHead:)` throws:

- `fork` if the entry at the pinned position has a different hash;
- `rollback` if the list ends before the pinned position.

A device that has no pin yet (a first verification) accepts the genesis entry it is given. Pairing anchors that first verification with the head received over the authenticated pairing channel (section 5). A recovering device anchors it with its words: it compares the list's current recovery signing key with the one its words derive (`RecoverySecret.hybridSigningPublicKey`; that comparison is the caller's job). Comparing alone would not be enough, because the recovery public key is in the list for anyone to copy: a server could make its own genesis entry with its own device and epoch, name the person's recovery key, and seal its epoch to their recovery public key, and every check would pass. Verification therefore requires the recovery proof (section 4.1) on every entry that brings in a recovery key, so the current key in a verified list was put there by someone holding the words that derive it, along with every entry before it.

What the words cannot rule out without state on the recovering device: a server can serve a genuine but **older** list, cut short, with the recovery envelope that went with it (from before a removal or a recovery-secret change). The recovering device then joins a past state of the account. Words replaced since no longer match, so this needs the words that were current at that point.

### 4.5 Making entries

`MindSync/Models/DeviceListAuthor.swift` makes signed entries and checks each against the author's own verified list before returning it, so a device cannot publish an entry other devices would reject. `DeviceListSigner` is either a device (its everyday key, and its membership key if the identity was loaded with the owner's authentication) or the recovery hybrid key. Asked to sign a membership change without the membership key, it throws `membershipKeyNotLoaded`.

### 4.6 Revocation and rotation

A revocation records `revokedAfterDeviceSeq` and `revokedAfterEnvelopeHash`: the last of the removed device's envelopes to accept, by position and by hash (`RevokedDevice.cutoff`). Envelopes from the revoked device along the chain that reaches that envelope are still accepted; anything else is not (section 7.2). The removing device pulls first and takes the cutoff from its own verified position for that device (a device removing itself, from the last of its own envelopes the server accepted: the one before the first still waiting to be pushed, or its newest sealed one if none is waiting, never one only sealed locally, which other devices could never reach), never from the server's `GET /v1/sync/heads`, which a hostile server could answer with any number. Because the hash is signed, a device that had verified the removed device's chain only to an earlier position can't be given other envelopes the removed device signs afterwards: they don't lead to the named envelope.

An envelope the removed device pushed after the removing device's last pull but before the revocation is past the cutoff. Every device refuses it (`afterRevocation`), and the app skips it without an alert: it is never applied anywhere, so the devices still agree, and it is what an ordinary removal of a device that happened to be syncing looks like. The list then refuses anything but further revocations or a `rotateEpoch`. A rotation:

1. generates a fresh epoch (`KeyEpoch.generate`), held in `PendingEpochStore` until every later step is on the server;
2. appends `rotateEpoch` with the new epoch's two commitments;
3. seals a key envelope to each device in the returned verified list;
4. seals a key history envelope holding all earlier epochs under the new epoch;
5. seals a new recovery envelope to the certified recovery public key (section 6.3).

A revoked device can no longer read anything sealed under the new epoch. It keeps whatever it downloaded before. Older envelopes remain readable to anyone who holds the old keys and a copy of the server's data, until they are compacted (section 7.6).

**Server behaviour.** The server re-verifies each appended entry with the same rules as a port of `VerifiedDeviceList`, including both halves of each hybrid signature and of each recovery proof (section 9.2), and the sizes of the post-quantum keys. Each append is verified against the verified state stored beside the list (its head, the listed devices' keys, the removed devices' keys and cutoffs, the recovery key), so it costs one entry's checks. As defence in depth it refuses a `revokeDevice` whose `revokedAfterDeviceSeq` is past the newest envelope it holds for that device, counting a compaction's chain anchor (`422 cutoff_beyond_head`), or whose `revokedAfterEnvelopeHash` differs from the envelope or anchor it stores at that position (`422 cutoff_mismatch`); cutoff 0 always passes. Only the device named in a genesis entry may start a list. A second, different entry at an existing position is refused. The server keeps an advisory table of listed and revoked devices, which it uses to refuse revoked devices' tokens and to refuse sync calls from devices not in the list. Clients never trust that table.

## 5. Pairing

Pairing adds a device to an account. It requires a QR code scan: one device shows the code, the other scans it, in whichever direction has a usable camera.

### 5.1 QR invitation

`MindSync/Models/PairingInvitation.swift`. Binary form, 143 bytes:

| Bytes | Field |
|---|---|
| 3 | `"MMP"` |
| 1 | Version (`1`) |
| 1 | Role of the displaying device (`PairingRole`: `1` new device, `2` trusted device) |
| 16 | Request ID (the server's pairing relay request) |
| 16 | Displaying device's ID |
| 33 | Displaying device's P-256 signing public key |
| 33 | Displaying device's P-256 key-agreement public key |
| 32 | One-time pairing secret, 256 bits from the system CSPRNG |
| 8 | Expiry, `BE64` seconds since 1970, at most 253402300799 (the end of 9999); a code stating a later one is refused (`invalidCode`) |

The QR text is `"MMPAIR:"` followed by base64url of the binary form, without padding. `PairingInvitation.create` clamps the lifetime to between 1 second and 5 minutes. A scanning device also caps it: it uses the code until the expiry the code states, but never more than 5 minutes after the scan (`PairingInvitation(text:scannedAt:)`, `usableUntil`), so a code stating a later expiry doesn't last longer. The stated expiry is unchanged in the binary form, which every message authenticates. The post-quantum public keys are too large for a QR code; they travel inside the channel (section 5.3). The pairing secret is never sent to the server.

### 5.2 Channel cryptography

`MindSync/Models/PairingChannel.swift`.

**First message** (scanner to displayer). HPKE in PSK mode (RFC 9180) with ciphersuite `P256_SHA256_AES_GCM_256` (DHKEM(P-256), HKDF-SHA256, AES-256-GCM):

- recipient: the displaying device's key-agreement public key from the code;
- info: `"milliMind pairing v1"`;
- PSK: the pairing secret; PSK ID: the request ID;
- associated data: the whole binary invitation;
- wire form: `encapsulated key (65) ‖ ciphertext ‖ tag`.

So the first message opens only on the device that showed the code, and only if it was sealed by someone who saw the code. Both ends refuse an expired invitation. `PairingHost` (`MindSync/Models/PairingHost.swift`) accepts exactly one first message per code; a second is refused even if valid (`PairingError.alreadyUsed`). It is non-copyable, so no copy taken before `accept` can accept a second scanner.

**Later messages**, in both directions. Both ends export a 32-byte secret from the HPKE context with context `"milliMind pairing channel v1"`, then derive one key per direction with HKDF-SHA256 and info `"milliMind pairing scanner-to-displayer"` or `"milliMind pairing displayer-to-scanner"`. Each message is:

```
BE64(counter) ‖ AES-256-GCM ciphertext ‖ tag
nonce = 4 zero bytes ‖ BE64(counter);  associated data = requestID ‖ BE64(counter)
```

Counters start at 1 in each direction. A message is opened only if its counter is exactly one more than the last one received, so a replayed, dropped or reordered message is refused. `PairingChannel` is non-copyable (`~Copyable`): its counters are the nonces, so a copy that sealed again would reuse one. If sealing ever fails, the channel closes for good and seals or opens nothing more (`PairingError.channelClosed`), rather than carry on from a counter that may have been used. `PairingChannel.start` and `PairingHost.accept` return it inside a `PairingOpening` with the first message.

**Confirmation code.** Both ends also derive six decimal digits from the exported secret: HKDF-SHA256 with info `"milliMind pairing confirmation code v1"`, 8 bytes read as a big-endian integer, modulo 1,000,000, zero-padded (`PairingChannel.confirmationCode`). Only the two ends of this channel hold that secret.

### 5.3 Message flow

Messages (`MindSync/Enums/PairingMessage.swift`) are `scanned`, `hello`, `welcome` and `declined`, JSON-encoded inside the channel.

1. The new device signs in and the server opens a relay request (`PairingTicket`).
2. One device shows the code; the other scans it.
   - If the new device scans, it sends `hello` as the first message.
   - If the trusted device scans, it sends `scanned` as the first message, and the new device answers with `hello`.
3. `hello` (`PairingHello`) carries the new device's full `DevicePublicKeys`, including its ML-DSA-65 and X-Wing keys, and its `DeviceDetails` (name and model) for the trusted device to show.
4. The trusted device's user confirms. The app then calls `Pairing.approve` (`MindSync/Models/Pairing.swift`), which:
   - if the new device showed the code, checks that the `hello` keys match the code's device ID and P-256 keys (`keyMismatch` otherwise), so a relayed `hello` cannot swap them;
   - checks that every key in the `hello` is well formed;
   - checks that the epoch it holds is the list's current epoch and matches its commitment;
   - appends a signed `addDevice` entry, with the details sealed under the epoch's device-details key;
   - seals a key envelope for the current epoch to the new device's X-Wing envelope key.
5. The trusted device sends `welcome` (`PairingWelcome`: account ID, the new device-list head, the key envelope), or `declined`.
6. The new device calls `Pairing.complete`, which:
   - fetches and verifies the whole device list, pinned at the `welcome` head;
   - checks that the list trusts this device with exactly its own public keys (`notAdded` otherwise);
   - opens the key envelope and checks the epoch against the list's commitment (`wrongEpochKeys` otherwise).

   Only then may sync begin.

### 5.4 What proves possession

- **The QR secret.** Every relayed message needs it. Without it, a party (including the server) can neither read nor forge any pairing message. This is what proves the other device was physically present.
- **The displaying device's key-agreement private key.** Only that device can open the first message. Its public key is in the code, so it cannot be substituted.
- **The new device's keys** are bound by the channel and, when the new device shows the code, by the match against the code. The `hello` is not signed by the new device's own keys, so pairing does not separately prove possession of those private keys. A device that does not hold them cannot use the resulting membership.
- **Which device scanned, when the trusted device shows the code.** Whoever scans the code first and posts to the relay opens the channel; the trusted device accepts one first message per code. So both screens show the channel's confirmation code (section 5.2): the trusted device beside the new device's name and model, the new device while it waits. Someone else who saw the code and scanned it first gets a channel with other digits than the device in the person's hand, and the person declines. When the new device shows the code, its keys are checked against the code instead, and no digits are shown. The digits are only as good as the comparison: six digits leave a one-in-a-million chance that a different channel shows the same ones, and an attacker who saw the code, can post to the relay and can see the genuine device's digits before sending its own first message could try about a million first messages to match them.
- **The epoch keys** are bound to the signed device list by the commitment check on both sides.

**Server behaviour.** The relay stores ciphertext only. A request expires 10 minutes after it is opened; expired requests and their messages are deleted when the account next opens one, or by a daily clean-up. Each request holds at most 16 messages of up to 64 KiB, and an account may have 5 open requests.

## 6. Recovery

### 6.1 The recovery secret

`MindCrypto/Models/RecoverySecret.swift`. The secret is 256 bits from the system CSPRNG. It is always generated by the app, never chosen by the person: the recovery envelope it protects is stored on the server, so a guessable secret could be attacked offline there.

It is written as 24 words using the BIP-39 encoding: 256 bits of entropy plus an 8-bit checksum (the first byte of SHA-256 of the entropy), 11 bits per word. The word list (`MindCrypto/Enums/RecoveryWordList.swift`) is the BIP-39 English list of 2,048 words; its source file's SHA-256 is recorded in the file header. Nothing else from BIP-39 is used: the words are not run through PBKDF2.

Reading words ignores case, surrounding spaces and line breaks (`init(words:)`), or any non-letter characters when pasted as text (`init(text:)`). Errors distinguish a wrong word count, an unknown word at a position, and a checksum mismatch (`RecoverySecretError`).

### 6.2 Keys derived from the secret

All by HKDF-SHA256 with the 32-byte entropy as input key material and no salt:

| Key | Info | Notes |
|---|---|---|
| Recovery signing key, P-256 half | `"milliMind.v1.recovery-signing"` ‖ counter byte | Counter from 0 until the output is a valid P-256 scalar |
| Recovery signing key, ML-DSA-65 half | `"milliMind.v2.recovery-mldsa"` | 32-byte seed |
| X-Wing recovery key | `"milliMind.v2.recovery-xwing"` | 32-byte seed |
| P-256 recovery key-agreement key (legacy) | `"milliMind.v1.recovery-key-agreement"` ‖ counter byte | Kept only to open version 1 backups and older Session space key copies |

The two signing halves form the recovery `HybridSigningKey`. Its public halves are recorded in the genesis entry and replaced by `rotateRecovery`. `RecoverySecret.matches` compares the derived P-256 signing public keys, not the words.

### 6.3 Recovery certificate and recovery envelope

**Recovery key certificate** (`MindCrypto/Models/RecoveryKeyCertificate.swift`). The X-Wing recovery public key, hybrid-signed by the recovery signing key:

```
signed content = lp("milliMind recovery key v2") ‖ accountID ‖ lp(X-Wing public key)
```

The device holding the secret makes it when sync is turned on. `isValid(recoverySigningKey:accountID:)` checks the account, that the key is a well-formed X-Wing key, and both signature halves against the recovery signing key in the verified device list. With a valid certificate, any trusted device can seal a new epoch to the recovery key after a rotation without knowing the secret, and a substituted key is caught.

**Recovery envelope** (`MindCrypto/Models/RecoveryEnvelope.swift`, version 3). The current epoch's keys, sealed to the certified recovery key and stored on the server:

- plaintext: `BE32(epoch number) ‖ root key ‖ Session key` (68 bytes);
- HPKE base mode with X-Wing, info `"milliMind recovery envelope v3"`;
- associated data: `lp("milliMind recovery envelope v1") ‖ accountID ‖ BE32(epoch number)`;
- carries the certificate it was sealed to.

Outside MindCore it is sealed only with `RecoveryEnvelope.seal(_:to:verifiedBy:)` (`MindSync/Extensions/RecoveryEnvelope+VerifiedList.swift`), which checks the certificate against the verified list's recovery key and account (`invalidRecoveryCertificate`), and that the epoch is a full one, the list's current epoch, matching both its commitments (`notCurrentEpoch`). MindCrypto's unchecked `seal(_:to:)` is package-only.

The envelope says nothing about who made it. A recovering device trusts the keys only after checking both commitments against the verified device list, whose recovery key it has checked against its words (section 4.4).

### 6.4 What the words open

- **The recovery envelope**: the current epoch, and through the key history envelopes on the server, every earlier epoch still held there.
- **Encrypted backups**: through the recovery recipient (section 10.1).
- **Session space key copies** (`MindCrypto/Models/WrappedSessionSpaceKey.swift`): the Session space key HPKE-sealed with X-Wing to the recovery public key, info `"milliMind.v2.session-space-backup"`, with the recovery public key itself as associated data. Older copies sealed to the P-256 key (info `"milliMind.v1.session-space-backup"`) still open. On restore the copy is opened, each session is opened and sealed again under the new device's own key, and the copy is never stored as the new device's key.
- **Account membership**: the recovery signing key can sign device-list entries, such as adding a recovering device when no trusted device remains. Joining with the words does **not** by itself remove anyone or rotate: MindCore leaves that to the app. milliMind, once joined, lists the journal's other devices (all selected) and asks which are lost; each one the person leaves selected is removed by the newly joined device with `revokeDevice`, signed by the recovery key from the words it was given (so no further prompt; section 4.3), followed by a rotation (section 4.6). The person can skip this, and a device not removed then keeps the current keys until a trusted device removes it. Each removal's cutoff is the joined device's own verified position for that device, so the joined device syncs first.

Anyone who holds the 24 words therefore holds the whole journal and control of the account's device list.

**Server behaviour.** The server keeps one recovery envelope per account and never replaces it with one for an older epoch. It can be downloaded by any signed-in session on the account with an active subscription, because a recovering device is not yet in the device list. The server checks the field sizes but cannot open the envelope.

### 6.5 Replacing the recovery secret

When new words replace the old (for example because someone may have seen them), the app:

1. appends `rotateRecovery` with the new recovery signing key, signed by a trusted device and proven by the new key (section 4.1);
2. rotates to a new epoch, as after a removal (section 4.6), but with every device kept;
3. seals the recovery envelope for the new epoch to a certificate from the new words.

Step 2 matters because the old recovery envelope holds the epoch that was current, and a hostile server, or a copy of its storage, can keep it. Without a new epoch, the old words would still open everything written afterwards. With it, the old words open only epochs from before the change. `VerifiedDeviceList.epochPredatesRecoveryKey` is true from step 1 until step 2 is in the list, so if the app stops in between, the next sync on any trusted device makes the rotation. Until step 3 is done, the app asks for the new words once (as after a removal, when the recovery envelope cannot be moved).

What stays open to the old words: epochs from before the change (through an old recovery envelope and their key history) until history re-encryption retires them (section 7.6), and backups made before the change, which are sealed to the old recovery key by design.

## 7. Sync envelopes and hash chains

### 7.1 Writing

`MindSync/Models/EnvelopeAuthor.swift`, `SyncEnvelope.swift`. `EnvelopeAuthor.seal(_:list:identity:epoch:after:domain:)` takes this device's verified device list, and writes nothing a reader would refuse or the list doesn't allow:

- this device is in the list with these keys (`MindSyncError.notListed`);
- no rotation is owed: none after a removal (`needsEpochRotation`), and none after new recovery words while the current epoch predates them (`epochPredatesRecoveryKey`, section 6.5) (`rotationRequired`);
- the epoch is the list's current one and matches its commitments (`notCurrentEpoch`);
- the record names the list's head (`notListHead`), so never a head from before the author was added;
- the position to write after is this device's own (`invalidCheckpoint`).

The account is the list's. A device whose list is behind refreshes it first; one that owes a rotation finishes it first. Then:

1. Build the header: `deviceSeq` is the previous position plus 1 (1 for the first); `prevEnvelopeHash` is the previous envelope's hash (32 zero bytes for the first).
2. Seal the encoded `SyncRecord` under one of the epoch's record keys (section 3), chosen as below.
3. Sign `signedContent = header encoding ‖ ciphertext` with the device's P-256 ECDSA key (encrypt-then-sign). The signature is raw `r ‖ s`, 64 bytes.
4. The envelope hash is `SHA-256(signedContent)`; it becomes the next envelope's `prevEnvelopeHash`, and the author's new `SyncCheckpoint`.

Because the signature covers the ciphertext and the header, holding the shared content key is not enough to forge a record from another device.

**Which key.** `RecordDomains` maps record types to domains: `CheckpointRecord` to `checkpoints`; the types the app lists as derived to `derivedRecords`; the app's other types, and large-object pointers (section 7.7), to `journalRecords`. `EnvelopeAuthor.seal(…, domain:)` accepts only these three domains (`MindSyncError.invalidKeyDomain` otherwise).

**Transition.** Builds from before separate record keys open only `journalRecords`; an envelope they can't open stops their sync as a security problem (section 7.2). So a device seals under `derivedRecords` and `checkpoints` only while **every device trusted now in its verified list** has said that it opens them (`RecordDomains.allOpen`). A device says so in its capabilities record, an ordinary encrypted sync record that always travels under `journalRecords` (in milliMind, `DeviceCapabilities.opensRecordDomains`, false when missing, as in records from older builds). Until every listed device has said it, including a device just added that hasn't yet synced, everything is sealed under `journalRecords`, exactly as before. Revoked devices don't count, as nothing new is written for them. The rule is checked again each time a device seals, so adding a device that hasn't said it moves new records back to `journalRecords`. Nothing already written is sealed again, except by history re-encryption (section 7.6), which seals under whichever keys the rule then allows.

### 7.2 Reading

`MindSync/Models/EnvelopeReader.swift` takes the account from the verified list, never separately, and checks, in this order, decrypting nothing until the first four pass:

0. **Position.** `deviceSeq` is at least 1: chains start at 1, so an envelope at 0 is refused (`invalidPosition`) before anything else. Otherwise position 0 would sit under every revocation cutoff and, from a reader with no position for the author, could repeat without end.
1. **Author.** The author is trusted in this device's verified list, or was revoked and this envelope's `deviceSeq` is at or before the revocation cutoff. Otherwise `unknownAuthor` or `afterRevocation`. For a revoked author, after the chain check: an envelope at the cutoff must be the one the revocation names, by hash (`notTheCutoffEnvelope`), and one below it is returned as `.held`, not `.record`. The caller keeps held records unapplied until that author's chain reaches the cutoff envelope, and drops them if it doesn't (the app stops as missing changes, keeping its cursor before them).
2. **Signature.** ECDSA by the author's listed signing key. Otherwise `badSignature`.
3. **Chain.** `ChainVerifier` (section 7.3).
4. **Epoch.** The epoch is in the list, and this device's keys for it match the list's commitment. Otherwise `unknownEpoch`.
5. **Decrypt** and decode the `SyncRecord`, trying the record keys in a fixed order, `journalRecords`, `derivedRecords`, `checkpoints`, each with its own associated data (section 3.2). The domain is not in the header, so the server can't choose it: only the right key passes AES-GCM authentication, and a wrong one fails before any plaintext is released. If none opens it, `unreadable`.
6. **Domain.** A record opened under `derivedRecords` or `checkpoints` whose type the reader's `RecordDomains` assigns to another domain is refused (`wrongKeyDomain`): a journal entry, a capabilities record or a large-object pointer can't arrive under the derived-records key, nor a derived record under the checkpoints key. A type the reader doesn't know (from a newer app) is accepted there, to be skipped like any unknown type. Under `journalRecords` every type is accepted, since every record travelled there before.
7. **Author's addition.** The record's device-list head is at or after the entry that added its author, kept for revoked devices too (`RevokedDevice.addedAtSeq`). An author never saw a list without itself in it, so an older head is refused (`beforeAuthorAdded`): it would let a device write under an epoch from before it joined.
8. **Stale epoch.** If the author had already seen a `rotateEpoch` to a newer epoch (judged from the device-list head inside the record), a record under the older epoch is refused (`staleEpoch`). After a removal, nothing new uses old keys.
9. **Head.** The record's device-list head must be in this device's list. A head beyond this device's list means its list is behind (`needsNewerDeviceList`); a head at a known position with a different hash is refused.

Rejections (`MindSync/Enums/EnvelopeRejection.swift`) are security problems to surface, never to skip quietly, except `afterRevocation` (section 4.6). A record that passes every check but whose payload this app version can't decode (a known type with a value a newer app added, such as a new enum case) is not a rejection: the app skips it, like an unknown type, and history re-encryption won't compact its envelope away, so a later version can still read it.

### 7.3 Per-author chains

`MindSync/Models/ChainVerifier.swift` compares an envelope with the author's last verified position (`SyncCheckpoint`: author, `deviceSeq`, envelope hash):

| Condition | Result |
|---|---|
| `deviceSeq` 0, or a checkpoint at 0 | `fork`: no chain has a position 0 |
| Same `deviceSeq` as the checkpoint, same hash | `replay`: ignore |
| Same `deviceSeq` as the checkpoint, different hash | `fork`: security alert |
| `deviceSeq` below the checkpoint | `replay` (history before the checkpoint is not kept here) |
| `deviceSeq` more than one past the checkpoint | `gap(expected:)`: earlier envelopes missing |
| Next `deviceSeq`, `prevEnvelopeHash` matches | `accept` |
| Next `deviceSeq`, `prevEnvelopeHash` differs | `fork` |

### 7.4 What this detects

- **Forged records:** the signature fails, or the author is not in the verified list.
- **Replayed records:** an already-seen position is ignored. Ordering of record versions lives inside the authenticated payload.
- **Reordered records:** an envelope out of order is a gap until the earlier ones arrive.
- **Withheld records in the middle of a chain:** the next envelope shows a gap. Deletions are tombstone records in the same chain, so withholding one also leaves a gap.
- **Two histories for one author:** a fork.
- **Records from a revoked device after its cutoff:** rejected, and skipped. The cutoff is the removing device's own verified position (section 4.6), and no envelope at position 0 is accepted from anyone, so none slips under it (section 7.2).
- **Records a revoked device signs below its cutoff after the fact:** the revocation names the cutoff envelope's hash, so a chain that doesn't reach it is never applied, whether the reader had verified less of it or starts from scratch.
- **Old keys after a removal:** stale-epoch records are refused.

What chains alone cannot detect is the server stopping before the **end** of a chain. Signed checkpoints address that (section 8).

### 7.5 Server behaviour

On push the server checks that the caller is a listed device, that no rotation is pending, that each envelope's author is the caller, that its epoch is not above the current one or below a retired one, the ECDSA signature against the caller's listed key, and chain continuity (refusing gaps and forks). It can't tell which record key sealed an envelope. It then assigns `serverSeq`, the account-wide order, and `receivedDay` (a UTC date). A batch is all or nothing, and pushing the same envelope again returns its original `serverSeq`. Clients verify everything again on pull.

### 7.6 Compaction

`MindSync/Models/CompactionRecord.swift`. After a device has sealed everything again under a newer epoch, it signs a statement that the server may delete every envelope under an epoch below `retireBelowEpoch`, up to `throughServerSeq`.

- Deleting the start of a chain would leave readers unable to link the rest, so the record carries an **anchor** for every author whose chain no longer starts at its first envelope: the last deleted position, as the signer verified it. A reader that starts from scratch begins each author's chain at its anchor instead of at the zero hash. Anchors from earlier compactions are carried forward, so the newest record is enough.
- Signed content:

  ```
  "milliMind.v2.compaction" ‖ 0x02 ‖ accountID ‖ signerDeviceID ‖ BE64(head seq) ‖ lp(head hash)
    ‖ BE32(retireBelowEpoch) ‖ BE64(throughServerSeq) ‖ BE32(anchor count)
    ‖ for each anchor, ordered by author ID: authorDeviceID ‖ BE64(deviceSeq) ‖ lp(envelope hash)
  ```

- The signature is hybrid. `isValid(in:)` requires: the same account; a device-list head this device's list contains; `2 ≤ retireBelowEpoch ≤` the current epoch, with that epoch already started at or before the record's head; unique anchors, each at position 1 or later and belonging to a device the list trusts now or revoked, and for a revoked device at or before its cutoff (with the cutoff's hash when at it), as a reader starting from a later anchor would refuse the rest of that chain; and a signer who is **trusted now**. Both signature halves must verify.
- **Why trusted now.** The signer chooses the head it names. Accepting a signer "revoked only after the record's head" would let a removed device sign a new compaction at any later time by naming an old head, and a hostile server could hand it to a device reading from scratch, which would start every chain at anchors of the removed device's choosing and silently skip history. So a compaction stops checking out once its signer is removed.
- **Signing it again.** `statement` is a hash of what a compaction says apart from its signer (account, `retireBelowEpoch`, `throughServerSeq`, anchors); `resigned(by:list:vouchedStatement:)` signs the same statement as another device: it refuses (`notVouched`) unless the compaction's statement is the one the caller kept, and unless the result is valid in the caller's list. A device that verified a compaction while its signer was trusted keeps its statement; when that signer is later removed, the device signs the same compaction again so that devices added later still accept it. It never signs one again that it didn't verify while its signer was trusted. A server that hid the removal from that device while showing it the removed device's later compaction could get that compaction signed again; that needs the list withheld, which section 4.4 covers.

**Server behaviour.** The server accepts a compaction only from the signing device, checks both halves of the hybrid signature against the signer's keys in the stored device list, verified again, checks the head, refuses a record older than the last one, and deletes the covered envelopes only if they form a prefix of each author's chain and the anchors match the last deleted positions. When no envelope under a retired epoch remains, it also deletes those epochs' key envelopes, key history and older recovery envelopes, and refuses later pushes under them. Pull responses then carry `compactedThrough` and `keysRetiredBelow`.

### 7.7 Large objects

`MindCrypto/Models/LargeObjectSealer.swift`, `LargeObjectPointer.swift`; `MindSync/Models/LargeObjectRecord.swift`. A record whose envelope would be larger than the server accepts is sealed as a separate object, stored by the server as fixed-size chunks, and the envelope carries only a pointer to it.

- **Pointer.** A sync record of type `largeObject`, always sealed under `journalRecords` whatever the record it points to, holding the object ID (random, never reused), the epoch, the chunk count, the record's length, a 32-byte random seed and the record's SHA-256. It is sealed, signed and chained like any other record, so only devices that can open the envelope learn the seed, and the author's signature covers the digest.
- **Key.** HKDF-SHA256 with the epoch's `largeObjects` key as input, the object's seed as salt, and as info `lp("milliMind.v1.large-object-key") ‖ format ‖ accountID ‖ objectID ‖ BE32(epoch)`. Every object has its own key; it goes when the epoch's keys go.
- **Chunks.** The record is cut into 1 MiB pieces, the last padded with zeros, so every chunk is exactly `1 + 12 + 1 MiB + 16` bytes (format byte, nonce, ciphertext, tag). Each is AES-256-GCM with a random nonce and associated data `lp("milliMind.v1.large-object-chunk") ‖ format ‖ accountID ‖ objectID ‖ BE32(epoch) ‖ BE32(index) ‖ BE32(chunk count)`. A chunk can't be moved to another position, object, epoch or account, and dropping or adding chunks fails. At most 32 chunks (32 MiB).
- **Opening.** The pointer must be well formed and name the envelope's epoch; every chunk must open; the padding must be zeros; and the record must match the digest. Any failure is `invalidLargeObject`, treated like a tampered envelope.
- **Order.** The author uploads the chunks before pushing the envelope that points to them. A reader that can't fetch a chunk stops before that envelope and tries again later, as for any gap.

**What the server sees:** the object ID, the account, the uploading device, the number of chunks (so the record's size to within 1 MiB) and when they were stored. It doesn't learn which envelope's record they hold beyond the push that names the object. The server counts chunks toward the account's storage, deletes them with their envelope (compaction, account deletion) and deletes objects never claimed by an envelope after a few days.

## 8. Signed checkpoints

`MindSync/Models/CheckpointRecord.swift`, `CheckpointAudit.swift`.

A checkpoint is a device's signed statement of how far it has verified every author's chain. It travels as an ordinary sync record (`recordType` `"syncCheckpoint"`, schema version 1) in the signer's own chain, so the server cannot tell it from any other record. It is sealed under the `checkpoints` key once every listed device opens it, and under `journalRecords` until then (section 7.1).

### 8.1 What is signed

- the account and signer;
- the device-list head the signer had verified;
- `throughServerSeq`: the signer's pull cursor when it signed;
- `positions`: each author's last verified position (`deviceSeq` and envelope hash), ordered by author ID. The signer's own position is the envelope just before the one carrying the checkpoint.

```
"milliMind.v2.checkpoint" ‖ 0x01 ‖ accountID ‖ signerDeviceID ‖ BE64(head seq) ‖ lp(head hash)
  ‖ BE64(throughServerSeq) ‖ BE32(position count)
  ‖ for each position: authorDeviceID ‖ BE64(deviceSeq) ‖ lp(envelope hash)
```

The signature is hybrid. `isValid(in:header:)` requires: the same account; a signer equal to the carrying envelope's author; a head this device's list contains; unique authors, each position at least 1 with a 32-byte hash; the signer's own position equal to the carrying envelope's predecessor (absent if the carrying envelope is the signer's first); and a signer trusted now, or revoked only after the checkpoint's head **and** carried in an envelope at or before its revocation cutoff (`lastAcceptedDeviceSeq`, section 4.6). The head alone is the signer's choice, so it can't bound when a removed device signed; the cutoff can, because `EnvelopeReader` refuses the removed device's envelopes after it, and holds those before it until the chain reaches the envelope the revocation names by hash (section 7.2): a checkpoint counts only in an envelope on that chain, and milliMind uses a held one only once the chain is confirmed. Both signature halves must verify.

### 8.2 What it detects

`CheckpointAudit` compares other devices' checkpoints with this device's own verified positions. Each finding is evidence, not a guess, but evidence that signed claims disagree, not proof of who caused it:

- **Fork** (`contradicts`): a trusted device verified a different envelope at a position this device also verified. Either the server showed the two devices different histories, or one of them signed something false (a bug, or a device someone else controls). Both are reasons to stop.
- **Withheld from this device** (`withheldAuthors`): another device has verified more of an author's chain than this device has, although this device has read the whole log past that checkpoint, so the server didn't deliver what that device vouches for (or that device's checkpoint is false). A revoked author counts only up to its cutoff; an author the verified list has never held is ignored, since nothing from it would be accepted. Call it only after a pull that reached the end of the log without a problem.
- **Withheld from another device** (`wasWithheld`): this device's next envelope was stored at a `serverSeq` at or before the other device's `throughServerSeq`, yet the other device vouches for less of this device's chain. The author can see what the victim cannot.

Because each position names an envelope hash, and each envelope hash commits to the whole chain before it, a checkpoint's hybrid signature also covers every earlier record in every chain it lists. This gives a post-quantum signature over many records at once, while each envelope's own signature stays ECDSA only (section 9).

When a device publishes checkpoints, and how the app acts on findings, is decided outside MindCore. The limits of this mechanism are in section 14.

## 9. Post-quantum hybrid design

The aim is that nothing stored on the server or in a backup today can be opened by a future quantum computer ("harvest now, decrypt later"), and that forging a membership change would need both a classical and a post-quantum algorithm broken.

### 9.1 X-Wing HPKE

`MindCrypto/Models/PostQuantumKEM.swift`. HPKE base mode (RFC 9180) with ciphersuite `XWingMLKEM768X25519_SHA256_AES_GCM_256`: the X-Wing KEM (ML-KEM-768 combined with X25519), HKDF-SHA256 and AES-256-GCM. Opening needs both ML-KEM-768 and X25519 broken. Public key 1,216 bytes; encapsulation 1,120 bytes; private keys are kept as 32-byte seeds.

Used everywhere a key is locked to a public key:

| Where | File | HPKE info |
|---|---|---|
| Key envelopes (epoch keys to a device) | `KeyEnvelope.swift` | `milliMind key envelope v2` |
| Recovery envelope | `RecoveryEnvelope.swift` | `milliMind recovery envelope v3` |
| Backup recovery recipient (versions 2 and 3) | `JournalBackup.swift` | `milliMind backup v2` |
| Session space key copy | `WrappedSessionSpaceKey.swift` | `milliMind.v2.session-space-backup` |
| Capture inbox (version 2) | `CaptureSealer.swift` | `milliMind capture inbox v2` |

Older formats are still read, but not written: version 1 backups and older Session space key copies (P-256 HPKE), and version 1 captures (X25519 HPKE). They are not protected against a future quantum computer.

### 9.2 Hybrid signatures

A hybrid signature is valid only if both the ECDSA P-256 and the ML-DSA-65 halves verify (`HybridPublicKey.isValidSignature`). Used on:

- device-list entries (`DeviceListEntry`, verified by `VerifiedDeviceList`), and their recovery proofs (section 4.1);
- the recovery key certificate (`RecoveryKeyCertificate`);
- compaction records (`CompactionRecord`);
- checkpoint records (`CheckpointRecord`);
- backups, by the device that made them (`JournalBackup`, versions 4 and 5, section 10.1).

**Server behaviour.** Where the server sees a hybrid signature and the signer's keys, it checks **both** halves and refuses if either fails: device-list entries and their recovery proofs (section 4) and compaction records (section 7.6). It uses the runtime's own WebCrypto ML-DSA-65 (pure ML-DSA with an empty context, as CryptoKit signs; Cloudflare's `webcrypto_modern_algorithms` compatibility flag), and refuses every signature if the runtime can't verify ML-DSA. Verification takes about 0.1 ms per signature. It checks the recovery certificate's size only, and never sees checkpoint records, which are encrypted. Devices check both halves of everything themselves, and the security rests on their check.

### 9.3 What stays classical, and why

| Mechanism | Algorithm | Reason |
|---|---|---|
| All content encryption | AES-256-GCM with 256-bit keys | A quantum computer is not known to weaken a 256-bit symmetric key below a safe margin |
| Key derivation, commitments, job keys, hashes | HKDF-SHA256, HMAC-SHA256, SHA-256 | As above |
| Sync envelope signatures | ECDSA P-256 only | An ML-DSA-65 signature would add 3,309 bytes to every record. Forging one needs a quantum computer at the time of the forgery, not later, and the forged record would still need the epoch's content key. Signed checkpoints add a hybrid signature over the chains (section 8) |
| Pairing channel first message | HPKE PSK mode with DHKEM(P-256) | The pairing secret is mixed into the key schedule, so breaking P-256 alone does not open the channel while the QR secret stays off the network |
| Device transfer | HKDF and AES-256-GCM from the QR secret | Symmetric only |
| TLS to the server | System TLS, version 1.3 or later | Protects metadata; content is already end-to-end encrypted |

## 10. Backups, device transfer and the capture inbox

### 10.1 Encrypted backups

`MindCrypto/Models/JournalBackup.swift`. A backup is never protected by a separate password, only by keys the person already has.

**File layout:**

```
"MMBACKUP" (8) ‖ version (1) ‖ BE32(header length) ‖ header (JSON) ‖ [BE32(maker length) ‖ maker (JSON)] ‖ chunk ‖ chunk ‖ ...
chunk = BE32(sealed length) ‖ ciphertext ‖ tag (16)
```

The maker block is in version 4 and 5 files; its length is 0 when the backup is unsigned.

**Limits.** A reader refuses a header over 64 KiB, more than 8 recipients, and a chunk whose sealed length is under 16 bytes or over a full chunk's (1 MiB + 16).

**Header** (JSON, sorted keys, millisecond dates), in the clear but authenticated: `backupID` (random UUID), `createdAt`, optional `accountID`, `recordCount`, and `recipients`. What the contents are is up to the caller.

**Content encryption.** A random 256-bit content key. The contents are split into chunks of up to 1 MiB, each sealed with AES-256-GCM:

- nonce: 12 bytes, the chunk index as `BE64` in bytes 4 to 11, and `0x80` in byte 0 on the last chunk (bytes 1 to 3 are zero);
- associated data: from version 3, `SHA-256(version byte ‖ header JSON)`; versions 1 and 2, `SHA-256(header JSON)`.

Chunks therefore cannot be reordered, dropped, cut short or moved to another backup: a file cut at a chunk boundary fails, because its new last chunk was not sealed with the last-chunk flag, and trailing data after the last chunk is refused. In version 3 the version byte is also bound in, so a file cannot be relabelled as an older version to get past a reader that would refuse it. Empty contents still produce one (empty) chunk.

**Recipients** (the content key, sealed once per recipient):

- `recovery`: HPKE with X-Wing to the recovery public key, info `"milliMind backup v2"`, associated data the 16-byte `backupID`. In version 1 files, HPKE with `P256_SHA256_AES_GCM_256` to the P-256 recovery key, info `"milliMind backup v1"`.
- `epoch` (optional): AES-256-GCM under the epoch's `backups` key, random nonce, associated data `backupID ‖ BE32(epoch number)`. Any device holding that epoch opens it without the words.

**Versions:**

| Version | Recovery recipient | Chunk associated data | Written today |
|---|---|---|---|
| 1 | P-256 HPKE | SHA-256 of header | No (read only) |
| 2 | X-Wing HPKE | SHA-256 of header | No (read only) |
| 3 | X-Wing HPKE | SHA-256 of version byte and header | No (read only) |
| 4 | X-Wing HPKE | SHA-256 of version byte and header | No (read only); maker signs the header |
| 5 | X-Wing HPKE | SHA-256 of version byte and header | Yes; maker signs the header and the encrypted chunks |

**The maker** (versions 4 and 5). The recovery recipient is anonymous HPKE to a public key that the server and every backup header reveal, so anyone who knows it can write a complete backup the words open. The device that makes a backup therefore signs it: the maker block is `{"deviceID", "signature"}`, the signature hybrid (ECDSA P-256 and ML-DSA-65, section 9.2). In version 5 it is made after the chunks are sealed, over

```
"milliMind.v2.backup-maker" ‖ version (1) ‖ SHA-256(version byte ‖ header JSON) ‖ SHA-256(chunks as stored) ‖ deviceID (16)
```

so it vouches for the header and the exact encrypted contents. In version 4 it is over `"milliMind.v1.backup-maker" ‖ version (1) ‖ SHA-256(version byte ‖ header JSON) ‖ deviceID (16)`: the header only. The chunks authenticate the header hash, but anyone holding the content key (the 24 words, or a device holding the backup's epoch) can seal other contents under the same header, and a version 4 maker's signature still checks out on them (external review MC-008). Such a holder already controls the journal, so version 4 backups still restore and still show their maker, but what that proves is narrower. Relabelling a version 5 file as version 4 doesn't get round this: the version byte is bound into every chunk. The block itself is outside the chunks' associated data: removing it or putting another in its place makes a backup whose maker can't be checked, never one that passes for another maker. `isMade(by:)` checks the block against a device's public keys; MindCore does not decide whose keys to trust. milliMind checks against keys the restoring device has verified: its own identity ("made by this iPhone"), then, when the backup's account is its sync account, the device list it verifies (a listed device, or a revoked one, by name). Anything else, including every unsigned backup from before version 4, is shown as "couldn't check which device made this backup" and still restores. A device that doesn't sync signs with the same identity it would use for sync, made for the purpose, so its backups can be checked on that device and, after it turns sync on, on the journal's other devices; another device without sync can't check them.

Version 3 is version 2's encryption with the version bound in. Version 4 is version 3 with the maker block; readers that stop at version 3 refuse it as newer. Version 5 changes only what the maker signs; readers that stop at version 4 (TestFlight builds before December 15, 2026) refuse it as newer. Version 3 was first written because the contents gained records that readers limited to version 2 would only partly restore; those readers refuse it as newer (`unsupportedBackupVersion`) instead. Writing a new backup to a P-256 recovery key is refused (`legacyRecoveryKey`). Backups are local files; MindAPI has no endpoint that uploads them.

### 10.2 Direct device transfer

`MindCrypto/Models/TransferCode.swift`, `TransferChannel.swift`, `TransferFrame.swift`, `Enums/TransferRole.swift`. Moves a journal from one device to another without the sync server. MindCore provides the cryptography; finding the other device on the local network and choosing what to send are done by the app.

**Transfer code.** Shown as a QR code by the old device (the sender) and scanned by the new one (the receiver). It is the only thing that authenticates the link.

- Payload: `"millimind-transfer:1:" ‖ id ‖ ":" ‖ base64url(secret)`.
- `id`: 8 characters from `abcdefghijkmnpqrstuvwxyz23456789`. It names the transfer on the local network and is not secret.
- `secret`: 32 random bytes.
- Made only by `TransferCode.generate` or by reading a scanned payload; there is no public initialiser that takes an ID and secret.
- Lifetime: 5 minutes, measured on each device from when it made or scanned the code, since the two clocks need not agree (`isExpired`). It ends when either the wall clock or the monotonic clock (`ContinuousClock`) says 5 minutes have passed, so setting the clock back doesn't extend it. No connection starts after that: `TransferHandshake` throws `transferCodeExpired`. A connection already open carries on. The code is never stored.

**Greetings.** Every connection starts with a greeting from each end, before anything sealed: 32 fresh random bytes from the system CSPRNG (`TransferHandshake`, `MindCrypto/Models/TransferHandshake.swift`). Each end makes a new one for every connection. They are exchanged in two steps:

1. Each end sends its commitment, `SHA-256("milliMind transfer commitment v1" ‖ id ‖ role ‖ greeting)` with role `0x01` for the sender and `0x02` for the receiver, and reads the other's.
2. Only after the other end's commitment has arrived does an end get its greeting to send (`greeting(afterPeerCommitment:)`); it then reads the other's greeting, which must match the commitment received.

A commitment or greeting that isn't 32 bytes, is the end's own sent back, or a greeting that doesn't match its commitment, is refused (`transferRejected`), and no channel is made before the other end's commitment. `TransferHandshake` is non-copyable and is consumed when it makes the channel, so a greeting serves one connection.

**Confirmation code.** Both ends derive six digits from the same inputs as the keys: HKDF-SHA256 with the secret, the same salt, info `"milliMind transfer confirmation code v1"`, 8 bytes read as a big-endian integer, modulo 1,000,000, zero-padded (`TransferChannel.confirmationCode`). The app shows them on both screens, and each device asks the person to confirm before any journal data is sent. The QR secret alone doesn't say which device connected: anyone who saw the code holds it. The digits do, because they depend on this connection's greetings. A second device that connects instead shows nothing on the person's other device, or different digits; someone between the two devices, holding the code, runs two connections whose digits match only by chance, because the commitments bind each greeting before the other end's is seen (one in a million per attempt).

**Channel.** Both ends derive one key per direction with HKDF-SHA256: input key material the secret, salt `"milliMind transfer v3" ‖ id ‖ sender's greeting ‖ receiver's greeting`, info `"sender to receiver"` or `"receiver to sender"`, 32 bytes. Each message is sealed with AES-256-GCM:

```
nonce = 4 zero bytes ‖ BE64(position);  associated data = id ‖ BE64(position);  wire = ciphertext ‖ tag
```

Positions start at 0 in each direction, and a message opens only at the expected next position. A message cannot be replayed, dropped, reordered or moved to another transfer, and a device that did not scan the code cannot make a message the other end accepts. Because both greetings are in the keys, every connection under a code has its own: someone on the local network who records a genuine connection and replays its greeting and first message on a new connection gets new keys from the listening device's fresh greeting, so the replayed message doesn't open. For the same reason no nonce is used twice under one key, however many connections a code serves. `TransferChannel` is non-copyable, so its positions can't be used twice by a copy either. If sealing ever fails, the channel closes for good (`transferChannelClosed`).

Positions detect a message missing from the middle, not one missing from the end: a connection that ends looks the same whether or not the sender meant to stop. **Caller duty:** end every transfer with a message that says it is complete and what it carried, and treat a transfer without one as failed. (The app's last message carries the record count and a SHA-256 of what was sent.) The listening device still accepts connections until one sends a first message that opens, so a stranger's connection doesn't end the transfer.

**Framing.** Over a byte stream, each sealed message is `BE32(length) ‖ message`. A length over 8 MiB is refused, so a peer cannot make the other end hold an unbounded buffer.

### 10.3 Capture inbox

`MindCrypto/Models/CaptureSealer.swift`, `CaptureInbox.swift`, `CaptureRecord.swift`, `CaptureInboxKey.swift`. Quick Capture writes thoughts while the app is locked. Sealing needs only the inbox public key, so a locked app can write a capture but can never read one back, not even its own.

**File format:** `"MMCI" ‖ version (1) ‖ encapsulated key ‖ ciphertext ‖ tag`.

- Version 2: HPKE with X-Wing, info `"milliMind capture inbox v2"`, 1,120-byte encapsulated key.
- Version 1 (still written to, and read with, an older X25519 inbox key): HPKE with `Curve25519_SHA256_ChachaPoly`, info `"milliMind capture inbox v1"`, 32-byte encapsulated key.
- Associated data: `"MMCI" ‖ version ‖ capture ID`. A file renamed to another capture's ID fails to open (`captureMismatch` if it opens but names another ID).
- Plaintext: the `CaptureRecord` as JSON (sorted keys, millisecond dates), padded (section 3.3). The record's ID, timestamps, time zone, source, text and saved flag are all inside.

A fresh encapsulation per seal gives every file its own key. Files are named `<capture ID>.mmcapture`, written atomically, and replaced on each autosave, so at most one sealed copy of each capture exists. The inbox folder is excluded from device backups, and on iOS uses `completeUnlessOpen` file protection, so a capture can be finished as the device locks but not opened again until the next unlock; both are checked, and set if missing, on every write. Importing removes only the version of a file it read (`CaptureInbox.read` gives a digest of the file; `remove(id:ifUnchanged:)` moves the file aside in one step, then deletes it only if it is that version), so a capture autosaved after it was read stays for the next import. A file set aside when the app stopped is put back before the next import.

**What the inbox key does not prove.** Sealing needs only the public key, so anything that can write to the inbox folder can add a capture that opens and imports, and a capture's `source` is only what its writer said. The folder is inside the app's own container, which other apps can't write. A capture is untrusted text: it only ever becomes an entry or a draft, never a setting, command or key, so a forged one can add words to the journal but nothing more. **Caller duty:** keep the inbox in a location only the app (and its own extensions, if any write captures) can write, and never act on a capture's contents beyond saving them.

## 11. Job leases

When several of a person's devices hold the same journal, one of them should run each inference job (for example, a reflection). The server arbitrates leases on names it cannot read.

### 11.1 Job keys

`MindCrypto/Models/JobKey.swift`:

```
jobKey = HMAC-SHA256(key: epoch.key(for: .jobKeys), message: "milliMind.v1.job|" ‖ UTF-8(identity))
```

The identity string (the job's kind, period, inputs and prompt version, built by the caller) is compared byte for byte, so every device holding the epoch names the same job the same way and the server can match their claims. The result is 32 bytes. Without the epoch key the server cannot tell which job a key names, or what kind of job it is. Because the key depends on the epoch, a rotation changes every job key.

### 11.2 What goes to the server

`MindAPI/Models/MindAPIClient.swift` (`claimJob`, `completeJob`, `releaseJob`), `Models/JobClaimRequest.swift`, `Models/JobLease.swift`, `Enums/JobClaim.swift`, `Enums/Endpoint.swift`.

- `POST /v1/jobs/claim` with body `{jobKey, leaseSeconds, reopenAfterToken?}`, and nothing else about the job. The answer is a lease (`leaseID`, `fencingToken`, `expiresAt`), `heldUntil` (another device holds it), or `completed` (with the completing lease's fencing token and time).
- `POST /v1/jobs/{leaseID}/complete` and `.../release`, each with `{fencingToken}`.

A fencing token comes from a per-account counter, so a lease granted later, for any job, has a larger token. Devices keep the result with the larger token. Results travel as ordinary encrypted sync records.

**Server behaviour.** The server stores, per job key: the lease ID, the holding device, the fencing token, the status (`leased`, `released` or `completed`), the expiry and the last update time. It clamps leases to between 30 seconds and 15 minutes, keeps at most 5,000 job rows per account, and deletes rows untouched for 30 days. It does not receive a job descriptor, inputs, results or device capabilities.

## 12. MindAPI: the network client

`MindAPI` is the only module allowed to use networking APIs (`Scripts/check-boundary.sh` fails the build otherwise).

### 12.1 Host allowlist

`MindAPI/Models/APIConfiguration.swift`. The allowlist is a single host, `api.millimind.online`. A URL is allowed only if it uses `https`, has no port or port 443, carries no user name or password, and its lower-cased host is on the allowlist. Requests are built only from the `Endpoint` enumeration (`MindAPI/Enums/Endpoint.swift`), which lists every path the client may call, with caching disabled.

### 12.2 Transport

`MindAPI/Models/URLSessionTransport.swift`, `RedirectRefusal.swift`:

- an ephemeral `URLSession`: no cookies, no cache, no stored credentials;
- TLS 1.3 minimum (`tlsMinimumSupportedProtocolVersion = .TLSv13`);
- every redirect refused, so a response cannot send the client to another host;
- every request re-checked against the allowlist, whoever built it;
- 20-second request timeout, 60-second resource timeout;
- a size limit on every response (`Endpoint.maximumResponseSize`: 16 MiB, 32 MiB for a page of envelopes, 4 MiB for a large-object chunk). The body is read as it arrives and the request cancelled once it passes the limit, or at once if its declared length does, throwing `responseTooLarge`; a device never holds a longer one whole. A page of envelopes over the limit is asked for again with an eighth as many, down to one.

`MindAPIClient.pull` also checks each page before returning it: no more envelopes than asked for, each with a `serverSeq` above the one before and above the cursor asked from, the page's cursor at its last envelope, and `hasMore` only on a page with envelopes (`invalidResponse` otherwise). So a client looping while `hasMore` always moves forward. An app should still bound how many pages one sync pulls, since a server can keep serving ever-higher numbers.

The server's certificate is checked against the system's trust store and, for `api.millimind.online`, must also lead to one of a set of pinned root certificate authorities (section 12.6). The transport's `ServerTrustCheck` task delegate applies this to every request; `Scripts/check-boundary.sh` fails if requests are made anywhere else or without it.

### 12.3 Sessions

`MindAPI/Models/MindAPIClient.swift`, `APISession.swift`, `APICredentialStore.swift`.

- **Sign in.** The client sends a Sign in with Apple identity token, the raw nonce whose SHA-256 went into the Apple request, and this install's device ID. The session names that device ID, but signing in proves only the Apple Account, so the session is **unproven**: it may read the device list and the recovery envelope, use the pairing relay, report App Store transactions and append signed device-list entries (each carries its own signature), and nothing that a device in the list may do.
- **Device proof.** `MindAPI/Models/ServerChallenge.swift`, `SessionKey.swift`. When the server answers `403 device_proof_required` (a session naming a listed device asks for something only a listed device may do), the client asks for a challenge (`POST /v1/auth/challenge`, purpose `device-session`), signs it with the device's **everyday** hybrid key from its `SessionKeyProvider`, sends it (`POST /v1/auth/device-proof`), keeps the proven session it gets back, and tries the call once more. The server keeps only a hash of the 32-byte random challenge, for five minutes, and deletes it when used. What's signed is `length-prefixed "milliMind.v1.server-challenge" ‖ length-prefixed purpose ‖ account ID ‖ device ID ‖ length-prefixed challenge ‖ expiry (ms, 64-bit)`, so a proof is bound to one account, one device, one purpose and one challenge. The server checks both halves against the device's keys in its verified list. The everyday key is background tier, so a proof never asks the person; the membership key (§4.3) is never used for it, so proving a session can't stand in for a membership change. The client refuses to sign a challenge naming another device or account. A proven session's refresh tokens stay proven as they rotate. Why the everyday key and both halves: it's the key background sync holds anyway, and a proven session lasts as long as its refresh tokens (60 days), so it shouldn't rest on ECDSA alone (D74).
- **A removed device signing in.** The server answers with `deviceRevoked: true` and a session that can only read the list; the client reads the whole list, keeps no session and throws `MindAPIError.deviceRevoked(accountID:deviceList:)`. The app acts on it only if that list verifies from the head it pinned and holds a signed `revokeDevice` for it; otherwise it keeps its keys and says it couldn't confirm.
- **Deleting the account** needs a proven listed device; a device that isn't in the list may instead pass the recovery key (`deleteAccount(recoveryKey:)`), which signs a `delete-account` challenge checked against the list's recovery key. That key comes from the 24 words (`RecoverySecret.hybridSigningKey`, the key that signs device-list entries), so someone who has lost every device can still delete the account; the server answers `422 bad_signature` when the words aren't the account's. An account with no device list may be deleted by any of its sessions. `Tests/MindAPITests/Fixtures/recovery-delete-vector.json` (fixed words, their key, a signed `delete-account` challenge) is checked by MindCore and, from a copy, by the server's tests.
- **Tokens.** Each call carries the access token, renewed one minute before it expires. Its expiry is computed from the server's `Date` header and capped at 15 minutes, so a wrong device clock cannot make it renew constantly or keep an expired token. Concurrent renewals are shared, so the same refresh token is never spent twice.
- **One sign-in per call.** Signing in or out, or a session ending, starts a new sign-in inside the client. A call, renewal or device proof started under an earlier sign-in stops at its next step: it is never retried with the newer sign-in's token, a late refusal never ends the newer session, a late proof never replaces it, and a late account deletion never signs it out. This holds even when the newer sign-in is to the same account. A device proof's own calls are never answered with another proof, which would wait on itself.
- **401.** A 401 renews once and retries. A 401 with `device_revoked` or `account_deleted` deletes the stored session and throws `sessionEnded`. A 401 with `invalid_challenge` (a spent or expired challenge) is passed on as it is: the session is fine, and the same proof can't pass again. A refused refresh token also ends the session.
- **Sign-out** forgets the session on the device at once, then asks the server once to revoke the refresh-token family.
- Tokens grant access to ciphertext only. They never make a device trusted: trust comes only from the verified device list. A proof only lets the server refuse a session that merely names a device; devices still check every signature and commitment themselves.
- **Device list pages.** The server sends a long list a page at a time (`hasMore`); `deviceList(after:)` reads every page, each moving forward, at most 64.

The app stores `APISession` through an `APICredentialStore`; the keychain item it uses is named in `KeyAccount.syncSession`.

**Server behaviour.** Access tokens last 15 minutes. Refresh tokens rotate on each use and are stored only as hashes; reusing a spent one revokes its whole family, except for a retry within 60 seconds whose replacement was never used. Each Sign in with Apple nonce is accepted once. The server stores the Apple user ID only as an HMAC under a server-held key, and does not store an email address. Only a proven session of a listed device may push, pull, store or read key envelopes and key history, store the recovery envelope (whose certificate the server also checks against the list's recovery key), upload large objects, claim jobs or compact; devices check key envelopes against the list's epoch commitments and open key history only under keys they hold, so a replaced one is caught when read. The server keeps the device list's verified state beside it and checks each new entry against that state rather than the whole list again; it caps the list at 1,000 entries (64 more for removals and the rotations they need) and 32 devices at once, and past genesis an append needs a subscription unless it removes a device or is the rotation a removal calls for.

### 12.4 Retries

`MindAPI/Models/RetryPolicy.swift`. A `Retry-After` that isn't a finite, non-negative number (`nan`, `inf`, `-1`) counts as absent. Server sequence numbers (`serverSeq`, a pull's `cursor` and `compactedThrough`) and fencing tokens above `Int64.max` make the reply invalid (`invalidResponse`), since devices and the server store them as signed 64-bit integers. Standard policy: at most 3 attempts, a 0.5-second first delay doubling to at most 8 seconds, each wait half fixed and half random. Retried: network failures (not "offline" or cancellation), 5xx except 501, and short 429s, but only for endpoints that are safe to repeat (`Endpoint.isRetrySafe`: everything except the Apple exchange, sign-out and the device proof, whose challenge works once). Every `POST` carries an `Idempotency-Key` (a random UUID) that stays the same across its retries.

### 12.5 Rate limits and quotas

- A 429 whose `Retry-After` is within the retry ceiling (8 seconds) is retried.
- A 429 `rate_limited` with a longer wait throws `MindAPIError.rateLimited`. Calls in the same group (`auth`, `proof`, `account`, `list` (appending to the device list), `relay`, `jobs` or `sync`; `Endpoint.rateLimitGroup`) then fail at once, without using the network, for the server's `Retry-After`, or 60 seconds if it gave none, capped at 15 minutes. Sign-out is never held back.
- Other 429s (such as too many open pairing requests) are passed on as server errors.
- `402` throws `subscriptionRequired`; `507 storage_full` throws `storageFull` and is never retried.

**Server behaviour.** Requests are counted in fixed 10-minute windows per device, per account and, for the authentication calls (sign-in, token refresh and sign-out) only, per client address (kept only as a truncated keyed HMAC, for one window). Each account may store at most 200,000 envelopes and 512 MiB of ciphertext.

### 12.6 Certificate pinning

`MindAPI/Models/ServerTrustPolicy.swift`, `ServerTrustCheck.swift`, `SubjectPublicKeyInfo.swift`; `MindAPI/Enums/CertificatePins.swift`.

**What it protects against.** A certificate for `api.millimind.online` that a public authority issued by mistake or under compulsion, or a root certificate installed on the device (a configuration profile, a "VPN" or filtering app, a network that inspects TLS). Either could otherwise stand in for the sync service. It does **not** protect against the real server or Cloudflare, which terminates TLS for the service: the server is untrusted anyway (section 13), and nothing in the design depends on TLS for confidentiality or integrity of journal content. What it adds is that tokens and metadata go only to the service, and a stand-in can't see or block sync quietly.

**The check.** For a pinned host, `ServerTrustPolicy.evaluate` first runs the system's evaluation (`SecTrustEvaluateWithError`, with the host name the URL loading system set). A chain the system refuses is left to the system, and fails as it always would. A chain the system accepts is then trusted only if some certificate in the evaluated chain (`SecTrustCopyCertificateChain`) has a SubjectPublicKeyInfo whose SHA-256 is pinned; otherwise the handshake is cancelled and the transport throws `MindAPIError.untrustedServerCertificate`. That error is never retried, and while pins are in force there is no fallback to the system's evaluation alone. Hosts other than those in `APIConfiguration.allowedHosts` are not pinned.

**What is pinned.** The sync service sits behind Cloudflare, whose edge certificates come from Let's Encrypt, Google Trust Services or SSL.com, with backups from Sectigo, and Cloudflare may switch among them at any time ("This list is not exhaustive"; it also discourages pinning). So the pins are the **root** public keys of all four authorities' TLS hierarchies, and of the roots that cross-sign them, never an intermediate or a leaf, which change with every renewal. In December 2026 the service's chain was leaf ← Google Trust Services WE1 ← GTS Root R4 (cross-signed by GlobalSign Root CA). Each value is the base64 SHA-256 of the root's DER SubjectPublicKeyInfo, as `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64` prints it, computed from the authority's published certificate and checked against macOS's system roots (Let's Encrypt's Root YE and Root YR, announced for 2026, are not in Apple's store yet and are pinned ahead of time).

| Authority | Root | SPKI SHA-256 (base64) | Source |
|---|---|---|---|
| Let's Encrypt | ISRG Root X1 | `C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=` | letsencrypt.org/certificates |
| Let's Encrypt | ISRG Root X2 | `diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=` | letsencrypt.org/certificates |
| Let's Encrypt | ISRG Root YE | `sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=` | letsencrypt.org/certificates (not yet in Apple's store) |
| Let's Encrypt | ISRG Root YR | `fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=` | letsencrypt.org/certificates (not yet in Apple's store) |
| Google Trust Services | GTS Root R1 | `hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=` | pki.goog/repository |
| Google Trust Services | GTS Root R2 | `Vfd95BwDeSQo+NUYxVEEIlvkOlWY2SalKK1lPhzOx78=` | pki.goog/repository |
| Google Trust Services | GTS Root R3 | `QXnt2YHvdHR3tJYmQIr0Paosp6t/nggsEGD4QJZ3Q0g=` | pki.goog/repository |
| Google Trust Services | GTS Root R4 | `mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=` | pki.goog/repository |
| Google Trust Services (cross-sign) | GlobalSign Root CA | `K87oWBWM9UZfyddvDfoxL+8lpNyoUB2ptGtn0fv6G2Q=` | pki.goog/repository |
| SSL.com | SSL.com TLS RSA Root CA 2022 | `K89VOmb1cJAN3TK6bf4ezAbJGC1mLcG2Dh97dnwr3VQ=` | ssl.com/repository |
| SSL.com | SSL.com TLS ECC Root CA 2022 | `G/ANXI8TwJTdF+AFBM8IiIUPEv0Gf6H5LA/b9guG4yE=` | ssl.com/repository |
| SSL.com | SSL.com Root Certification Authority RSA | `0cRTd+vc1hjNFlHcLgLCHXUeWqn80bNDH/bs9qMTSPo=` | ssl.com/repository |
| SSL.com | SSL.com Root Certification Authority ECC | `oyD01TTXvpfBro3QSZc1vIlcMjrdLTiL/M9mLCPX+Zo=` | ssl.com/repository |
| SSL.com (cross-sign) | SSL.com EV Root Certification Authority RSA R2 | `fNZ8JI9p2D/C+bsB3LH3rWejY9BGBDeW0JhMOiMfa7A=` | ssl.com/repository |
| SSL.com (cross-sign) | SSL.com EV Root Certification Authority ECC | `NIdnza073SiyuN1TUa7DDGjOxc1p0nbfOCfbxPWAZGQ=` | ssl.com/repository |
| Sectigo | USERTrust RSA Certification Authority | `x4QzPSC810K5/cMjb05Qm4k3Bw5zBn4lTdO/nEW/Td4=` | crt.sh (run by Sectigo) |
| Sectigo | USERTrust ECC Certification Authority | `ICGRfpgmOUXIWcQ/HXPLQTkFPEFPoDyjvH7ohhQpjzs=` | crt.sh |
| Sectigo | Sectigo Public Server Authentication Root R46 | `Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q=` | crt.sh |
| Sectigo | Sectigo Public Server Authentication Root E46 | `sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE=` | crt.sh |
| Sectigo (cross-sign) | AAA Certificate Services | `vRU+17BDT2iGsXvOi76E7TQMcTLXAqj0+jGPdW7L1vM=` | ssl.com/repository |
| Sectigo | COMODO RSA Certification Authority | `grX4Ta9HpZx6tSHkmCrvpApTQGo67CYDnvprLg5yRME=` | crt.sh |
| Sectigo | COMODO ECC Certification Authority | `58qRu/uxh4gFezqAcERupSkRYBlBAvfcw7mEjGPLnNU=` | crt.sh |

The certificates themselves are in `Tests/MindAPITests/Fixtures/roots`. `CertificatePinTests` checks that every pin is the key of the published root it names and that each (but Root YE and Root YR) is in the system trust store, so a typo can't ship. SSL.com's 2022 roots are also cross-signed by SecureTrust CA, which is not pinned: the system builds the chain to the 2022 roots themselves, which every supported OS version carries.

**Expiry.** Pins apply only until `CertificatePins.enforcedUntil` (2028-01-01 for the December 2026 releases), after which the system's evaluation alone decides. A build nobody updates can't be cut off from sync for good by a change of authority; it loses the extra check instead. Each release sets the date about 13 months ahead; `Scripts/check-pins.sh`, which the app's release script runs, fails with fewer than 180 days left or more than about 15 months.

**Tests.** `ServerTrustPolicyTests` uses throwaway roots and leaves (`Fixtures/chains`, keys discarded): a chain to a pinned key is trusted; a chain the system accepts to another root is refused, including by the production policy; after the expiry, and for other hosts, the system decides; a chain the system refuses is left to it. With `MINDCORE_NETWORK_TESTS=1`, two more tests connect to the real service: it passes the production pins, and a policy pinned to a test root only refuses it with `untrustedServerCertificate`.

**What the app shows.** A refusal pauses sync with a calm message (nothing was sent, the journal is safe on the device, networks that inspect secure connections can cause it), not a security alert or a generic network failure. Sync carries on by itself once a connection checks out.

## 13. What the server can and cannot see

Checked against MindCore's formats and the server's database schema. "Server" includes anyone who controls or copies its storage.

| Item | Can see | Notes |
|---|---|---|
| Account ID | Yes | A random UUID |
| Apple account | Partly | The identity token is verified at sign-in; the server keeps only an HMAC of the Apple user ID under a server-held key, and no email address |
| Device IDs | Yes | In the device list, envelope headers and tokens |
| Device proofs | Yes | That a session proved a device's key (section 12.3), and when; the challenge only as a hash, for five minutes |
| Device public keys | Yes | All four, in the device list |
| Device names and models | No | Sealed in `encryptedDetails` under the epoch's device-details key, padded |
| Device-list actions and history | Yes | Which device was added, revoked or rotated, by which signer, with millisecond timestamps; epoch numbers and commitments; recovery signing public keys |
| Number of devices and of epochs | Yes | From the device list |
| Journal content | No | AES-256-GCM, keys never sent |
| Record types, record IDs, schema versions, timestamps | No | Inside the ciphertext |
| Which envelope is an entry, tombstone, checkpoint, job result or other record | No | All are ordinary envelopes; only their size bucket differs |
| Which record key sealed an envelope | No | Not in the header; readers find it by which key opens the envelope (section 7.2) |
| Envelope sizes | Yes, bucketed | Padded size + 28 bytes (section 3.3) |
| Envelope header | Yes | Envelope ID, author device, per-author sequence, previous hash, epoch number, signature |
| Counts and timing | Yes | How many envelopes each device writes, batch sizes, request times |
| Receipt date | Yes | `receivedDay`, a UTC date set by the server |
| IP addresses | Yes, at the edge | Seen with each request; stored only as a truncated keyed HMAC for rate limits on authentication calls, for one 10-minute window. The server's request logging is turned off |
| Epoch keys, content keys | No | Only inside key envelopes, the recovery envelope and key history, which the server cannot open |
| Key envelopes | Metadata only | Recipient device and epoch number |
| Recovery envelope | Metadata only | Epoch number, and the certified X-Wing recovery public key, which stays the same for the life of the 24 words |
| Recovery secret | No | Never sent; held on the device only during sync setup |
| Compaction records | Yes | Signer, device-list head, retired epoch, `throughServerSeq` and chain anchors, in the clear |
| Signed checkpoints | No | They are encrypted sync records |
| Large objects | Metadata only | Object ID, uploading device, chunk count (the record's size to within 1 MiB), timing, and which push named it. Not the content or record type (section 7.7) |
| Session space records | No | Sealed under the epoch Session key, then carried in ordinary envelopes (section 2.8) |
| Pairing | Metadata only | Request IDs, which device posted, message count, sizes (not padded) and timing. Not the QR secret or contents |
| Job leases | Metadata only | Opaque 32-byte job key, holding device, lease ID, fencing token, expiry, status and timing; whether two devices claimed the same key. Not the job's kind, period, inputs or result |
| Subscription | Yes | Entitlement state and expiry, as verified from Apple's signed transactions |
| Encrypted backups | No | Not sent to the server by MindCore |
| Direct transfers | No | Local network only; the server is not involved |
| Quick Capture | No | Local files only |

**Server behaviour: retention.** Deleting an account deletes everything the server stores for it: the device list, envelopes, key envelopes, key history, recovery envelopes, sign-in sessions, pairing requests, job leases and large-object chunks. The server's daily clean-up does the same to an account whose subscription lapsed more than 30 days ago (counted from the entitlement's expiry, waiting while the App Store retries a failed renewal, for at most 60 days), and to an account that never had a subscription 30 days after it was created. The server's database keeps point-in-time recovery data for its own retention window, so deleted ciphertext is not gone at once.

## 14. Known limitations and what is not built yet

### Not audited

The cryptographic design has **not** been independently audited (see `README.md`, Status). Treat every claim here as unverified by a third party.

### Limitations of the design as built

- **Metadata.** The server sees what section 13 lists, including when the app is in use, how much it writes, and day-level receipt dates.
- **Withholding the newest records.** A hash chain cannot show that a chain was stopped short. Signed checkpoints catch this only after another device has verified more and published a checkpoint, so the server can delay the newest records until then. A server that partitions devices completely, showing each only its own envelopes, is not caught by checkpoints, which travel through the same server.
- **Server-assigned fields are not authenticated.** `serverSeq` and `receivedDay` are outside the AEAD associated data and the signature. `CheckpointAudit.wasWithheld` relies on `serverSeq` values the server reports. A server that shows devices different numberings is forking the log; these checks may then not fire, but nothing unverified is applied.
- **Record signatures are classical.** Sync envelope signatures are ECDSA P-256 only. Records written after a device's most recent checkpoint are covered by no post-quantum signature until the next one.
- **Server-side checks are partial.** The server verifies both halves of hybrid signatures on device-list entries and compaction records, but only the ECDSA signature of each envelope, the recovery certificate's size, and nothing of checkpoints, which it can't see. Devices verify everything.
- **Separate record keys and older builds.** A build from before separate record keys can't open records under `derivedRecords` or `checkpoints` and stops syncing at the first one, as for any unreadable envelope. The transition rule (section 7.1) prevents this for every device listed when records are written, but not for a device on an older build that **joins later** (it must read history already sealed under the new keys), or one **taken back** to an older build after saying it opens them. Either must be updated before it can sync. Records sealed under `journalRecords` before the switch stay there until history re-encryption.
- **Record keys separate domains, not devices.** Every device holds all record keys, as they derive from the same epoch root key. The separation means no key opens another domain's records, not that any device is kept from them.
- **First verification.** A device verifying a device list with no pinned head trusts the genesis entry it is given, unless the caller anchors it (the pairing `welcome` head, or the recovery key from the words, whose recovery proof shows the words made that list). A recovering device can still be shown a genuine but older list, cut short, with its matching recovery envelope (section 4.4).
- **Pairing proof of possession.** The `hello` is not signed with the new device's keys; it is authenticated by the channel (section 5.4). The name and model shown for approval are what the new device claims. When the trusted device shows the code, the six-digit confirmation code is what tells the person the right device scanned it; it protects only if they compare it, and it can be matched by an attacker who can try about a million first messages after seeing the genuine device's digits (section 5.4).
- **Forward secrecy.** The transfer channel's keys come only from the QR secret and the two greetings, which are sent in the clear: someone who recorded the traffic and later obtained the code could decrypt it. The pairing channel's first message depends on the QR secret and the displaying device's long-term key-agreement key.
- **Transfer confirmation code.** Anyone who saw the transfer QR code holds the whole secret. What tells the person that the device that connected is the one in their hand is the six-digit confirmation code both screens show (section 10.2); it protects only if they compare it. Someone between the two devices matches it by chance one time in a million per attempt, since the commitments stop them choosing a greeting after seeing the other end's.
- **Transfer code expiry** is counted on each device from when it made or scanned the code, since the code itself carries no expiry time. A connection opened in time carries on past it.
- **Background tier.** Background-tier keys (epoch root keys, device identity keys) can be read whenever the device has been unlocked once since start-up.
- **An envelope pushed during a removal is lost.** One the removed device pushed after the removing device's last pull, but before the revocation, is past the cutoff: no device applies it, and nobody is told (section 4.6).
- **Membership keys on devices without a passcode.** Such a device can't keep a key behind user presence, so its membership key is background tier, like its everyday keys. If a passcode is set later, the key stays as it was until the device is paired again. Someone with such a device, unlocked once since start-up, can still change membership from it.
- **Membership needs the owner, not a second device.** One trusted device, with its owner's biometrics or device passcode, still controls the account's membership: it can add or remove devices and replace the recovery key (section 4.3).
- **The strict tier protects local copies only.** Every epoch key, the Session key included, reaches a device in a key envelope that opens with its background-tier X-Wing key (section 2.7, "What the tiers protect"). The strict tier, and an app's Strict Mode or own passcode, protect the content and keys stored on the device, not the synced copy, from someone who can read background-tier items.
- **Rotation protects future content only.** A revoked device keeps what it already downloaded. Old envelopes stay readable to anyone with the old keys and a copy of the server's data until compacted, and the server's own backups may keep deleted ciphertext for their retention window. Compaction depends on the server actually deleting; that cannot be verified by devices.
- **Key history.** Any device holding the current epoch can open every earlier epoch still held in key history. This is deliberate, so later devices can read old records.
- **The 24 words are everything.** They open the recovery envelope and every backup, and the recovery signing key may sign any device-list entry. They are also stored in the keychain (strict tier where the device has a passcode) until sync setup has uploaded them, then deleted. That is usually seconds; an upload stopped part-way keeps them until setup finishes.
- **Backup headers are not encrypted.** A backup reveals its creation time, account ID (if synced), record count, epoch numbers and recovery public key, and from version 4 the making device's ID. The same recovery public key links all of one person's backups. A backup's maker can be checked only against keys the restoring device has verified (section 10.1): restored with the words on a device that doesn't sync, a backup is shown as unchecked even when it is genuine. Backup contents are not padded, so file size reflects content size.
- **Random nonces.** Envelope sealing uses random 96-bit nonces under a per-epoch key. This is safe only while the number of messages sealed under one epoch key stays far below the usual limit of 2³² per key.
- **Certificate pinning is to authorities, not to the service.** The pins (section 12.6) are the roots of every authority Cloudflare may use, so a certificate any of them issues for `api.millimind.online` is accepted, and Cloudflare itself is trusted with TLS. Pins expire with each build (about 13 months after its release), after which only the system's trust store applies. If Cloudflare moves to an authority that isn't pinned, builds still enforcing pins can't sync until updated or until their pins expire. Pinning to a certificate the service uploads to Cloudflare itself would be narrower, but isn't done.
- **Checks that stop the app instead of throwing.** A few remain where the input can't occur, kept as they are: recovery-key derivation stops if 256 HKDF outputs in a row aren't valid P-256 keys (odds about 2⁻⁸¹⁹²), and treats X-Wing and ML-DSA seeds as always valid (any 32 bytes are). Changing that code risks changing what existing words derive, which must never happen; `derivedKeysNeverChange` pins its outputs. Length prefixes and item counts in signed encodings are 4 bytes, and would stop the app past 4 GiB or 2³² items; every input to them is a fixed-size key or hash, or arrives in a server response capped by `Endpoint.maximumResponseSize`, so none comes near. `SignedEncodingVectorTests` pins every signed encoding's bytes.
- **Passcode guess limiting.** MindSecurity binds keys to an application password through the keychain. MindCore makes no claim about how many guesses the system allows.
- **Session space needs a device passcode.** Its key is strict tier and cannot be stored without one.
- **The app binary.** MindCore being open does not prove that a given app build contains this code. Each milliMind release records, in a release manifest published with the app's release tag, the MindCore commit it was built from and a SHA-256 of MindCore's tracked files, which anyone can recompute from a checkout of this repository at that commit:

  ```sh
  git ls-files -z | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256
  ```

  A match shows which published source the developer states was used; it is not proof. App Store builds are re-signed by Apple, and iOS builds are also thinned and encrypted, so a downloaded binary does not match the archived one byte for byte, and nobody else can rebuild the app to compare. On a Mac, the binary's LC_UUIDs (`dwarfdump --uuid`) should match the manifest's.

### Not yet built

| Item | Status in the code |
|---|---|
| An encrypted job descriptor on the server | **Not built, by design.** The claim carries only the job key, lease length and reopen token |
| Recovery secret written as grouped Base32 | **Not built.** Only the 24-word form exists |
| A separate "key-history key" sent with pairing or inside the recovery envelope | **Not built.** Key envelopes and the recovery envelope carry the epoch root and Session keys only; earlier epochs come from key history envelopes under the current epoch's key-history key |
| Revoking old recovery envelopes on a recovery-secret rotation | **Not possible against a hostile server**, which can keep a copy. Instead a new epoch follows the change (section 6.5), so an old envelope opens only epochs from before it; the honest server keeps one recovery envelope per account and replaces it when a new one is stored |
| The old recovery key co-signing `rotateRecovery` | **Not built, by choice.** The new key must sign it (section 4.1), but a trusted device can replace the words without the old ones, so that someone who has lost them can still replace them. It signs with its membership key, which needs the owner (section 4.3) |
| An encrypted audit record of pairing attempts | **Not in MindCore.** Any such record is an ordinary sync record written by the app |

## 15. Appendix: fixed labels and constants

These strings are part of the formats. Changing one would make existing data unreadable or signatures invalid.

| Label | Use | File |
|---|---|---|
| `milliMind.v1.journal-records` … `milliMind.v1.large-objects` | HKDF info per key domain (section 2.3) | `MindCrypto/Enums/KeyDomain.swift` |
| `milliMind.v1.epoch-commitment` | Epoch (root key) commitment message | `KeyEpoch.swift` |
| `milliMind.v1.session-key-commitment` | Session key commitment message (and its HKDF info, section 2.3) | `KeyEpoch.swift` |
| `milliMind.v1.envelope` | Envelope header associated data | `EnvelopeHeader.swift` |
| `milliMind.v1.derived-records`, `milliMind.v1.checkpoints` | Also appended, length-prefixed, to the envelope associated data under those keys | `EnvelopeSealer.swift` |
| `milliMind key envelope v2` | Key envelope HPKE info and associated data | `KeyEnvelope.swift` |
| `milliMind key history v1` | Key history associated data | `KeyHistoryEnvelope.swift` |
| `milliMind recovery envelope v3` | Recovery envelope HPKE info | `RecoveryEnvelope.swift` |
| `milliMind recovery envelope v1` | Recovery envelope associated data | `RecoveryEnvelope.swift` |
| `milliMind recovery key v2` | Recovery certificate signed content | `RecoveryKeyCertificate.swift` |
| `milliMind.v1.recovery-signing` | Recovery P-256 signing key | `RecoverySecret.swift` |
| `milliMind.v2.recovery-mldsa` | Recovery ML-DSA-65 seed | `RecoverySecret.swift` |
| `milliMind.v2.recovery-xwing` | Recovery X-Wing seed | `RecoverySecret.swift` |
| `milliMind.v1.recovery-key-agreement` | Legacy P-256 recovery key | `RecoverySecret.swift` |
| `milliMind.v1.session-space` | Session space record key and associated data | `SessionSpaceKey.swift` |
| `milliMind.v1.session-record`, `milliMind.v1.session-record-key` | Session record associated data; ID of the kept Session record key | `SessionRecordKey.swift` |
| `milliMind.v2.session-space-backup`, `milliMind.v1.session-space-backup` | Session space key copy HPKE info | `WrappedSessionSpaceKey.swift` |
| `MMBACKUP`, `milliMind backup v2`, `milliMind backup v1` | Backup magic and HPKE info | `JournalBackup.swift` |
| `milliMind.v1.backup-maker` | Backup maker signed content (version 4) | `JournalBackup.swift` |
| `milliMind.v2.backup-maker` | Backup maker signed content (version 5) | `JournalBackup.swift` |
| `MMCI`, `milliMind capture inbox v2`, `milliMind capture inbox v1` | Capture file magic and HPKE info | `CaptureSealer.swift` |
| `millimind-transfer:1:` | Transfer QR prefix | `TransferCode.swift` |
| `milliMind transfer v3`, `sender to receiver`, `receiver to sender` | Transfer HKDF salt prefix (before the ID and both greetings; `v2` without commitments, and `v1` without greetings, earlier in December 2026) and info | `TransferChannel.swift` |
| `milliMind transfer commitment v1` | Transfer greeting commitment (section 10.2) | `TransferHandshake.swift` |
| `milliMind transfer confirmation code v1` | Transfer confirmation code (section 10.2) | `TransferChannel.swift` |
| `MMP`, `MMPAIR:` | Pairing QR magic and text prefix | `PairingInvitation.swift` |
| `milliMind pairing v1` | Pairing HPKE info | `PairingChannel.swift` |
| `milliMind pairing channel v1` | Pairing HPKE export context | `PairingChannel.swift` |
| `milliMind pairing scanner-to-displayer`, `milliMind pairing displayer-to-scanner` | Pairing direction keys | `PairingChannel.swift` |
| `milliMind pairing confirmation code v1` | Pairing confirmation code (section 5.2) | `PairingChannel.swift` |
| `milliMind.v4.device-list-entry` | Device-list entry signed content (version 4; `v3` and `v2` earlier in December 2026) | `DeviceListEntry.swift` |
| `milliMind.v4.device-list-recovery-proof` | Device-list recovery proof (section 4.1) | `DeviceListEntry.swift` |
| `milliMind.v1.device-details` | Device details associated data | `DeviceDetails.swift` |
| `milliMind.v2.checkpoint` | Checkpoint signed content | `CheckpointRecord.swift` |
| `milliMind.v2.compaction` | Compaction signed content | `CompactionRecord.swift` |
| `milliMind.v1.job\|` | Job key message prefix | `JobKey.swift` |
| `milliMind.v1.large-object-key`, `milliMind.v1.large-object-chunk` | Large object key info and chunk associated data | `LargeObjectSealer.swift` |
| `milliMind.keys` | Keychain service | `MindSecurity/Models/KeychainQuery.swift` |

| Constant | Value | File |
|---|---|---|
| X-Wing public key / encapsulation / seed | 1,216 / 1,120 / 32 bytes | `PostQuantumKEM.swift` |
| ML-DSA-65 public key / signature | 1,952 / 3,309 bytes | `DevicePostQuantumSigningKey.swift` |
| Hybrid signature | 64 + 3,309 = 3,373 bytes | `HybridPublicKey.swift` |
| Record keys, in the order a reader tries them | `journalRecords`, `derivedRecords`, `checkpoints` | `RecordDomains.swift` |
| P-256 public keys | 33 bytes, compressed | `DevicePublicKeys.swift` |
| Padding buckets | 1, 2, 4, 8, 16, 32, 64 KiB, then multiples of 64 KiB | `Padding.swift` |
| Largest padded plaintext | 16 MiB − 4 bytes | `Padding.swift` |
| Backup chunk | 1 MiB | `JournalBackup.swift` |
| Large object chunk / most chunks | 1 MiB plaintext (1,048,605 bytes sealed) / 32 | `LargeObjectSealer.swift` |
| Pairing and transfer code lifetime | 5 minutes | `PairingInvitation.swift`, `TransferCode.swift` |
| Largest transfer frame | 8 MiB | `TransferFrame.swift` |
| Job key | 32 bytes | `JobKey.swift` |
| Access-token renewal margin | 60 seconds | `MindAPIClient.swift` |
| Retry policy | 3 attempts, 0.5 s doubling to 8 s | `RetryPolicy.swift` |
| Certificate pins | 22 root SPKI SHA-256 values, enforced until 2028-01-01 | `CertificatePins.swift` |

## Checking this document

```sh
swift build
swift test
Scripts/test-keychain.sh
Scripts/check-boundary.sh
Scripts/check-pins.sh     # before a release: the certificate pins' expiry
Scripts/check-security-docs.sh   # every test the security documents name exists
```

The tests under `Tests/` cover round trips, tampering and wrong keys for each format, device-list verification (including a list with one bad signature half, and a genesis entry a server made from public values, which the recovery proof refuses), epoch commitments to both keys, chain checks, record keys (each domain's round trip, no key opening another's records, records under the wrong key refused, the transition), checkpoints, compaction, pairing, backups of every version, the transfer channel and the network client. `Tests/MindSecurityTests` also covers §2.7's keychain rules against a real keychain: adding never overwrites, background items' accessibility and that nothing syncs, strict items' access control, checking for an item without a prompt, listing items, the device identity item (§2.1), the Session space key with and without the app passcode (§2.5), which epoch key items are kept and that deleting leaves none behind, and the held recovery secret's strict tier. Those suites need the data protection keychain, which an unsigned `swift test` bundle can't use, so they skip themselves there; `Scripts/test-keychain.sh` runs them hosted by `TestHost/KeychainTestHost` on an iOS Simulator (signed locally, no developer team), where a missing keychain fails the run instead. The Simulator doesn't enforce access control, so refusing a strict item without authentication is checked only on a device with a passcode. `KeyEpochTests.everyDerivedKeyIsAsShipped` pins every key domain's derived key and both epoch commitments, computed independently. `HybridSignatureTests` covers hybrid signatures and X-Wing with wrong lengths, slices, mixed keys and malformed keys. `Tests/MindSyncTests/SignedEncodingVectorTests.swift` pins the bytes of every signed encoding (device-list entries and recovery proofs, envelopes, checkpoints, compaction records and statements, the recovery certificate, and backup maker signatures), so a change to any of them fails a test. `Tests/MindSyncTests/InteropVectorTests.swift` writes reference data so the server's port of the device-list, envelope and compaction encodings can be checked against what MindCore produces.

Keychain failures are tested without waiting for them to happen. `KeychainStore` makes its keychain calls through a backend: release builds always use the system keychain, while debug builds also have an in-memory keychain (`MemoryKeychainBackend`, which runs under `swift test` without a signed app) and a wrapper that fails the calls a test names and records every call (`FaultInjectingKeychainBackend`). With them, tests stop a write part-way, or make a read report an error, and check that no key is lost, replaced or stored with less protection (`KeychainFailureTests`). Both are compiled out of release builds. The in-memory keychain only imitates the access rules; what the real keychain enforces is checked by `Scripts/test-keychain.sh` and on devices.

[`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md) describes the tests in full, including interruption points and what only a device can check.

To report a vulnerability, see `SECURITY.md`.
