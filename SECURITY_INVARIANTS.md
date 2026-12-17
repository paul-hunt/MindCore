# MindCore security invariants

[`SECURITY_DESIGN.md`](SECURITY_DESIGN.md) explains how MindCore works. This document lists what must stay true however the code changes. Each invariant says how it is enforced, where, and which tests fail if it breaks.

A change that would make an invariant untrue is a security change, whatever else it is: it needs a new format version or a design decision, written down, not a quiet edit. A change to the code an invariant names should come with a test, or keep the tests listed passing for the same reason. [`SECURITY_REVIEW_GUIDE.md`](SECURITY_REVIEW_GUIDE.md) says how to check a change against this list, and [`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md) how the invariants are tested.

The numbering follows the external review of December 2026, which proposed INV-001 to INV-034; some are reworded to fit MindCore, and INV-035 and INV-036 are added. Numbers are never reused.

## How each invariant is enforced

| Tag | Meaning |
|---|---|
| **Cryptographic** | Authenticated encryption or a signature fails if it is broken |
| **Type system** | The public API can't express the unsafe operation |
| **Library runtime** | MindCore checks it and throws |
| **Persistent state** | What MindCore stores keeps it across failures and interruption |
| **Caller** | The code using MindCore must keep it (in milliMind, the app). MindCore can't check it, so it is stated here as a duty |
| **Server** | The sync server keeps it. Devices don't rely on it for security, as the design assumes the server may be hostile |
| **Operational** | A release or maintenance procedure keeps it |
| **User** | It depends on the person, such as comparing confirmation digits or keeping the 24 words |

An invariant is only as strong as its weakest tag. Those that depend on a **Caller** say exactly what the caller must do, so the duty can be checked in the app and listed as an assumption of any review of MindCore.

## Summary

| ID | Invariant | Enforced by |
|---|---|---|
| INV-001 | An authenticated call belongs to exactly one sign-in | Library runtime |
| INV-002 | Security state from different accounts is never combined | Cryptographic, library runtime, persistent state |
| INV-003 | An epoch number identifies exactly one set of keys | Cryptographic, persistent state |
| INV-004 | Every stored device identity has its own membership key | Persistent state, library runtime |
| INV-005 | A failed operation never destroys the last usable copy of a key | Persistent state; caller |
| INV-006 | A rotation keeps its new keys until it is complete | Persistent state; caller |
| INV-007 | A rotation that is owed stops new writes under the old keys | Library runtime, cryptographic; server |
| INV-008 | Recovery envelopes are sealed only to the verified recovery key | Library runtime, type system |
| INV-009 | Key history is complete, and every epoch from it is checked | Library runtime; caller |
| INV-010 | A backup's maker signature covers the whole backup | Cryptographic |
| INV-011 | A pairing code is accepted at most once | Type system, library runtime |
| INV-012 | Journal data moves only after the person confirms | Caller, user |
| INV-013 | A nonce is never used twice with one key | Cryptographic, type system, library runtime |
| INV-014 | Compaction deletes only records that are safely superseded | Library runtime; caller; server |
| INV-015 | Signing a statement again never makes it trusted | Library runtime; caller |
| INV-016 | Importing a capture never deletes one it didn't import | Persistent state; caller |
| INV-017 | Missing, unreadable, invalid and conflicting keys stay distinct | Library runtime |
| INV-018 | Malformed input from outside is an error, never a crash | Library runtime |
| INV-019 | Security operations can be resumed after an interruption | Persistent state; caller |
| INV-020 | Authenticated is not authorised | Library runtime, cryptographic |
| INV-021 | A device never writes as a member from before it was added | Library runtime |
| INV-022 | A retried operation is the same operation | Library runtime; server; caller |
| INV-023 | A failed set-up is never taken for a finished one | Persistent state, library runtime |
| INV-024 | An older job lease's result never replaces a newer one | Caller; server |
| INV-025 | A failure to get stronger protection never chooses weaker | Persistent state |
| INV-026 | A pending setup keeps its recovery secret and keys until done | Persistent state; caller |
| INV-027 | Pending operations are bound to their account and operation | Persistent state; caller |
| INV-028 | Loading a key promises nothing about how it is protected | Library runtime; caller |
| INV-029 | Updating a value never changes its protection | Persistent state |
| INV-030 | Failing to read security state never means it is absent | Library runtime |
| INV-031 | Decoders enforce documented formats and limits | Library runtime |
| INV-032 | Recovery-key derivation never changes | Operational, library runtime |
| INV-033 | A hybrid signature is valid only if both halves verify | Cryptographic |
| INV-034 | Changing a key's protection keeps it recoverable at every step | Persistent state; caller |
| INV-035 | Only MindAPI uses the network, and only to the one service | Library runtime, operational |
| INV-036 | Shipped labels, formats and constants never change meaning | Operational |

## The invariants

### INV-001: An authenticated call belongs to exactly one sign-in

A call, token renewal or device proof started under one sign-in never continues under another, even another sign-in to the same account: it is not retried with the newer token, a late refusal doesn't end the newer session, a late proof doesn't replace it, and a late account deletion doesn't sign it out.

- **Enforced by:** library runtime. `MindAPIClient` counts sign-ins and checks the count at each step (§12.3).
- **Tests:** `SignInChangeTests` (every test).

### INV-002: Security state from different accounts is never combined

- **Enforced by:**
  - cryptographic: the account ID is in the associated data or signed content of envelopes, key envelopes, key history, the recovery envelope and certificate, Session records, large objects and device-list entries (§2–§7);
  - library runtime: `EnvelopeReader` takes the account from the verified list, never separately (§7.2); a device list verifies only for its account;
  - persistent state: a pending setup loads only for its own account (`PendingSyncSetupStore.load(accountID:)`, §2.7).
- **Caller:** keep each account's sync state, pinned device-list head and cursors together, and discard them when leaving the account.
- **Tests:** `EnvelopeSealerTests.otherAccountFails`, `DeviceListTests.anotherAccountsListDoesNotVerify`, `SessionRecordKeyTests.aSessionOpensOnlyForItsOwnSessionEpochAndAccount`, `KeychainFailureTests.aSetupLoadsOnlyForItsAccount`.

### INV-003: An epoch number identifies exactly one set of keys

- **Enforced by:**
  - cryptographic: the signed device list commits to each epoch's root key and Session key; keys are used only once they match (`VerifiedDeviceList.confirms`, §2.2);
  - persistent state: `EpochKeyStore.save` and `PendingEpochStore.save` accept the same keys again and refuse different ones (`conflictingItem`, §2.7). With Strict Mode, a stored key that can't be read without asking is kept unchecked; it is still checked against the list's commitment when used.
- **Tests:** `KeychainFailureTests.anEpochKeyIsNeverReplacedByAnother`, `.aStrictEpochKeyIsKeptUnchecked`, `.aPendingRotationIsNeverReplacedOrRemovedByAnother`, `EnvelopeTests.keysMustMatchTheListsCommitment`, `RecoveryBindingTests.theListCommitsToTheSessionKeyAsWellAsTheRootKey`.

### INV-004: Every stored device identity has its own membership key

The identity and its membership key are two keychain items. Making, upgrading and deleting them hold one lock and look again once they have it, so callers at once get the same identity, and its membership key is never replaced by another's (§2.1).

- **Enforced by:** persistent state, library runtime (`DeviceIdentityStore`).
- **Caller:** the lock covers one process. Make the identity from one process only (in milliMind, the app, not its extensions).
- **Tests:** `DeviceIdentityStoreTests.callersAtOnceShareOneIdentityAndItsMembershipKey`, `.callersAtOnceUpgradeOnce`, `.anEarlierIdentityGetsAMembershipKey`, `.aDamagedItemIsReportedNotReplaced`.

### INV-005: A failed operation never destroys the last usable copy of a key

No key is deleted before its replacement is in place. Adding never overwrites; protection changes in place (`updateProtection`); a passcode copy is replaced only when the current passcode can't open it; deleting an epoch removes only the epoch named (§2.7).

- **Enforced by:** persistent state.
- **Caller:** delete an epoch's keys only when nothing still needs them: the account is left, or the epoch is retired on the server.
- **Tests:** `KeychainFailureTests.thePasscodeCopyIsReplacedOnlyWhenItCantBeOpened`, `.aFailedRotationSaveLeavesNothingBehind`, `.aStoredKeyOfTheWrongLengthIsReportedNotReplaced`, `.anEpochKeyIsNeverReplacedByAnother`, `DeviceIdentityStoreTests.aDamagedItemIsReportedNotReplaced`, `EpochKeyStoreTests.deletingAnEpochRemovesEveryCopy`.

### INV-006: A rotation keeps its new keys until it is complete

Once a `rotateEpoch` entry may have reached the server, every later step must use the keys it commits to (§4.6).

- **Enforced by:** persistent state. `PendingEpochStore` holds one epoch, is never replaced by another, and is deleted only by naming the epoch it holds.
- **Caller:** save the new epoch before appending `rotateEpoch`; resume with the held epoch after an interruption; delete it only when every step is on the server, or when another device's rotation to the same number won.
- **Tests:** `KeychainFailureTests.aPendingRotationIsNeverReplacedOrRemovedByAnother`, `.aFailedRotationSaveLeavesNothingBehind`.

### INV-007: A rotation that is owed stops new writes under the old keys

After a removal, or new recovery words, nothing new is written until a new epoch is in the list.

- **Enforced by:**
  - library runtime: the device list accepts only further removals or a `rotateEpoch` after a removal (`rotationRequired`, §4.3); the checked seal refuses while a rotation is owed, and for any epoch but the current one (§7.1); readers refuse a record under an epoch its author knew was superseded (`staleEpoch`, §7.2);
  - cryptographic: the new epoch's keys are fresh, so a removed device can't read what is sealed under them;
  - server: refuses pushes while a rotation is pending (defence in depth only).
- **Caller:** finish an owed rotation before anything else, so sync isn't held up.
- **Tests:** `DeviceListTests.revocationMustBeFollowedByRotation`, `EnvelopeTests.theCheckedSealWritesOnlyWhatTheListAllows`, `.afterARotationOldKeysAreRefusedFromAuthorsWhoKnew`, `RecoveryBindingTests.anEpochOlderThanTheRecoveryKeyIsOwedARotation`.

### INV-008: Recovery envelopes are sealed only to the verified recovery key

- **Enforced by:** library runtime and type system. Outside MindCore, `RecoveryEnvelope.seal(_:to:verifiedBy:)` is the only seal: it checks the certificate against the verified list's recovery key and account, and that the epoch is the list's current one with both commitments; the unchecked seal is package-only (§6.3).
- **Tests:** `RecoveryBindingTests.theRecoveryEnvelopeIsCheckedAgainstTheList`, `RecoveryEnvelopeTests.aSubstitutedRecoveryKeyIsCaught`.

### INV-009: Key history is complete, and every epoch from it is checked

A key history envelope holds every earlier epoch still kept, each once, numbered one by one from the oldest still kept (not necessarily 1, as re-encryption retires the oldest) to its own epoch minus 1 (§2.4).

- **Enforced by:** library runtime: `KeyHistoryEnvelope.seal` and `open` refuse anything else.
- **Caller:** confirm each epoch from a key history against both commitments in the verified list (`VerifiedDeviceList.confirms`) before using it; the envelope doesn't.
- **Tests:** `KeyHistoryEnvelopeTests.aHistoryHasEveryEpochOnceUpToItsOwn`, `.theNewEpochUnlocksEveryEarlierOne`.

### INV-010: A backup's maker signature covers the whole backup

From backup version 5, the maker signs the version, the header hash, a hash of the encrypted chunks and its device ID, after sealing, so the signature vouches for exactly what is restored (§10.1). Versions 1 to 4 still open; a version 4 signature covers the header only, as §10.1 says.

- **Enforced by:** cryptographic.
- **Tests:** `JournalBackupTests.theMakerVouchesForTheContentsFromVersionFive`, `.largeContentsSpanChunksAndAnyChangeIsCaught`, `.theMakingDeviceSignsAndOnlyItsKeysCheckOut`, `SignedEncodingVectorTests.recoveryCertificateAndBackupMaker`.

### INV-011: A pairing code is accepted at most once

- **Enforced by:** type system (`PairingHost` is non-copyable, so no copy can accept a second scanner) and library runtime (a second first message is refused, `alreadyUsed`; codes expire within 5 minutes on both sides) (§5.1, §5.2).
- **Tests:** `PairingTests.theCodeWorksOnce`, `.expiredCodesAreRefusedOnBothSides`, `.theScannerCapsACodesLifetimeAtFiveMinutes`.

### INV-012: Journal data moves only after the person confirms

MindCore authenticates the channel and gives both ends the same six digits; only the person can tell that the device in their hand is the one that connected (§5.4, §10.2).

- **Enforced by:** caller and user.
- **Caller:** for a transfer, show the digits on both devices and send no journal data until the person confirms on both; for pairing, call `Pairing.approve` only after the person confirms the device and, when the trusted device showed the code, its digits.
- **User:** compare the digits.
- **Tests:** `TransferChannelTests.bothEndsShowTheSameConfirmationCodeAndOtherConnectionsDont`, `PairingTests.anInterlopersConfirmationCodeDiffers`.

### INV-013: A nonce is never used twice with one key

- **Enforced by:**
  - cryptographic: envelopes, key history, large-object chunks, Session records and Session space records use random 96-bit nonces; HPKE and capture files use a fresh encapsulation each time;
  - type system: the pairing and transfer channels, whose counters are their nonces, are non-copyable;
  - library runtime: a channel closes for good if sealing fails (§5.2, §10.2); every transfer connection derives its own keys from fresh greetings.
- **Limit:** random nonces are safe while far fewer than 2³² messages are sealed under one key (§14).
- **Tests:** `PairingTests.messagesCannotBeReplayedReorderedOrAltered`, `.aChannelThatFailsToSealStaysClosed`, `TransferChannelTests.eachConnectionHasItsOwnKeys`, `.aChannelThatFailsToSealStaysClosed`, `CaptureInboxTests.sealingTwiceGivesDifferentCiphertext`.

### INV-014: Compaction deletes only records that are safely superseded

- **Enforced by:**
  - library runtime: a compaction is valid only from a signer trusted now, for an epoch range already started, with unique anchors that belong to the list's devices, or a removed device's at or before its cutoff (§7.6);
  - server: deletes only a prefix of each author's chain, matching the anchors. Devices can't verify that the server deletes, or what it keeps.
- **Caller:** sign a compaction only after every record it retires has been sealed again under a newer epoch.
- **Tests:** `CompactionRecordTests` (every test), `SignedEncodingVectorTests.checkpointAndCompaction`.

### INV-015: Signing a statement again never makes it trusted

- **Enforced by:** library runtime. `CompactionRecord.resigned(by:list:vouchedStatement:)` refuses (`notVouched`) unless the statement is the one the caller kept, and unless the result is valid in the caller's list (§7.6).
- **Caller:** keep a compaction's statement only after verifying the compaction while its signer was trusted.
- **Tests:** `CompactionRecordTests.onlyTheVouchedCompactionIsSignedAgain`.

### INV-016: Importing a capture never deletes one it didn't import

- **Enforced by:** persistent state. `CaptureInbox.read` gives the version it read; `remove(id:ifUnchanged:)` moves the file aside in one step and deletes it only if it is that version; a file set aside when the app stopped is put back (§10.3).
- **Caller:** save the capture durably before removing it.
- **Tests:** `CaptureInboxTests.anAutosaveAfterTheReadIsKept`, `.aCaptureSetAsideIsPutBack`, `.autosaveReplacesTheSameCapture`.

### INV-017: Missing, unreadable, invalid and conflicting keys stay distinct

Loading a missing item returns `nil`. Every other outcome is its own error: one that can't be read now (`interactionNotAllowed`, `authenticationFailed`, `userCancelled`, `unexpectedStatus`), one that isn't what was stored (`invalidItem`), one that differs from what is being saved (`conflictingItem`). None of them is treated as "missing" or "make a new one".

- **Enforced by:** library runtime (`KeychainError`, `MindSecurity`).
- **Tests:** `KeychainFailureTests.whetherAnEpochIsHeldIsNeverGuessed`, `.whetherASetupIsHeldIsNeverGuessed`, `.aStoredKeyOfTheWrongLengthIsReportedNotReplaced`, `DeviceIdentityStoreTests.aDamagedItemIsReportedNotReplaced`, `DeviceIdentityTests.malformedStoredKeysAreRefused`.

### INV-018: Malformed input from outside is an error, never a crash

Server responses, QR codes, files, peers' messages and stored items are checked before use, and anything wrong throws.

- **Enforced by:** library runtime.
- **Exceptions:** a few traps remain where the input can't occur, listed in §14 ("Checks that stop the app instead of throwing"). Adding another needs the same argument, written there.
- **Tests:** `DeviceListTests.aTimestampThatCantBeSignedIsAnInvalidEntry`, `PairingTests.aCodeWithAnImpossibleExpiryIsRefused`, `TransferChannelTests.aBadGreetingIsRefused`, `.framesStopAtTheMaximumTheReceiverTakes`, `CaptureInboxTests.truncatedFilesAreRejected`, `MindAPIClientTests.aServerSeqOutOfRangeIsAnInvalidResponse`, `ChainVerifierTests.theLargestPositionsDontOverflow`, `PaddingTests`, `ResponseSizeLimitTests`.

### INV-019: Security operations can be resumed after an interruption

An app can be stopped between any two steps. Each multi-step operation keeps what it needs to finish or to be undone safely.

- **Enforced by:** persistent state: the pending setup (§2.7), the pending rotation (§4.6), a capture set aside during import (§10.3); the device list owing a rotation after new recovery words until one is made (§6.5).
- **Caller:** resume each operation from what is held, and remove held state only when the operation has finished. [`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md) lists each operation's interruption points.
- **Tests:** `KeychainFailureTests` (the pending setup and rotation tests), `CaptureInboxTests.aCaptureSetAsideIsPutBack`.

### INV-020: Authenticated is not authorised

A valid signature or tag shows who made something, not that they may. Trust comes only from the verified device list (§4.3): sessions and tokens never make a device trusted (§12.3); key and recovery envelopes are trusted only once their keys match the list's commitments; a compaction needs a signer trusted now; membership changes need the membership key.

- **Enforced by:** library runtime, cryptographic.
- **Tests:** `DeviceListTests.onlyAuthorizedDevicesMaySign`, `MembershipKeyTests.theEverydayKeyCantAddRemoveOrReplaceTheRecoveryKey`, `EnvelopeTests.aRevokedDevicesLaterEnvelopesAreRejected`, `CompactionRecordTests.anchorsBelongToTheListsDevices`, `PairingTests.completionChecksItWasReallyAdded`.

### INV-021: A device never writes as a member from before it was added

- **Enforced by:** library runtime. Readers refuse a record naming a device-list head from before its author was added, for revoked authors too (`beforeAuthorAdded`, §7.2); the checked seal writes only the list's head (§7.1).
- **Tests:** `EnvelopeTests.aRecordFromBeforeItsAuthorJoinedIsRefused`, `.theCheckedSealWritesOnlyWhatTheListAllows`.

### INV-022: A retried operation is the same operation

- **Enforced by:**
  - library runtime: within one call, retries carry the same `Idempotency-Key`, and only endpoints safe to repeat are retried (§12.4);
  - server: the operations that change security state are repeatable by their content: a device-list append names the position it extends, and a different entry at an existing position is refused; pushing the same envelope again returns its original position (§4.6, §7.5).
- **Caller:** after a restart, repeat an operation from its held state (INV-019), not by making a new one.
- **Tests:** `MindAPIClientTests.transientFailuresAreRetriedWithTheSameIdempotencyKey`, `.eachCallGetsItsOwnIdempotencyKey`, `.theAppleExchangeIsNeverRetried`, `.refusalsAreNotRetried`.

### INV-023: A failed set-up is never taken for a finished one

- **Enforced by:** persistent state and library runtime. The capture inbox's backup exclusion and file protection are checked on every write, not only when the folder is made (§10.3); a pending setup is removed only when setup finishes; whether one is held is never guessed (INV-030).
- **Tests:** `CaptureInboxTests.aHalfMadeInboxIsFinished`, `KeychainFailureTests.whetherASetupIsHeldIsNeverGuessed`.

### INV-024: An older job lease's result never replaces a newer one

- **Enforced by:**
  - server: fencing tokens come from a per-account counter, so a later lease has a larger token (§11.2);
  - library runtime: a fencing token out of range is an invalid response.
- **Caller:** keep the result with the larger fencing token.
- **Tests:** `JobLeaseClientTests.aFencingTokenOutOfRangeIsAnInvalidResponse`, `.completingALostLeaseSaysSo`.

### INV-025: A failure to get stronger protection never chooses weaker

- **Enforced by:** persistent state. A pending setup is stored at the background tier only on a device confirmed to have no passcode; any other failure to store it strictly is an error (§2.7). `replace` changes only background-tier items. An existing key keeps its protection.
- **Tests:** `KeychainFailureTests.aFailedStrictWriteIsNeverWeakened`, `.thePendingSetupIsStrictWhereThereIsAPasscode`, `.thePendingSetupIsBackgroundOnlyWithoutAPasscode`, `.replaceNeverTouchesAStrictItem`.

### INV-026: A pending setup keeps its recovery secret and keys until done

- **Enforced by:** persistent state. `PendingSyncSetupStore.save` accepts only the setup already held, and a different one is refused until the first is deleted (§2.7).
- **Caller:** delete the pending setup only once setup has uploaded everything, or when abandoning a setup nothing was sent for.
- **Tests:** `KeychainFailureTests.aHeldSetupIsNeverReplaced`, `.anEarlierSetupStillLoads`, `PendingSyncSetupStoreTests.theWordsWaitAtTheStrictTier`.

### INV-027: Pending operations are bound to their account and operation

- **Enforced by:** persistent state. A pending setup holds its account ID and loads only for that account. A pending rotation holds one epoch and is deleted only by naming it.
- **Caller:** the pending rotation holds no account. Resume it only if the list's `rotateEpoch` commits to its keys, and delete it when leaving the account.
- **Tests:** `KeychainFailureTests.aSetupLoadsOnlyForItsAccount`, `.aPendingRotationIsNeverReplacedOrRemovedByAnother`.

### INV-028: Loading a key promises nothing about how it is protected

`loadOrCreateKey(creationTier:)` sets the tier of a key it creates; an existing key is returned with whatever protection it has (§2.7).

- **Enforced by:** library runtime.
- **Caller:** where a key's protection matters, create it with `add`, which never overwrites, or through the store that sets it; don't infer it from a load.
- **Tests:** `KeychainFailureTests.anExistingKeyKeepsItsProtection`.

### INV-029: Updating a value never changes its protection

- **Enforced by:** persistent state. `KeychainStore.replace` matches only background-tier items and changes only their value; protection changes only through `updateProtection` (§2.7).
- **Tests:** `KeychainFailureTests.replaceNeverTouchesAStrictItem`, `.anExistingKeyKeepsItsProtection`.

### INV-030: Failing to read security state never means it is absent

Whether an item exists is answered with an error, never "no", when the keychain can't say.

- **Enforced by:** library runtime (`exists` and `hasEpoch` throw).
- **Caller:** `(try? …) ?? false` is acceptable only to choose what to show, never to decide whether to create, replace or delete.
- **Tests:** `KeychainFailureTests.whetherAnEpochIsHeldIsNeverGuessed`, `.whetherASetupIsHeldIsNeverGuessed`.

### INV-031: Decoders enforce documented formats and limits

Every decoder accepts exactly what its encoder makes, within stated size limits, checked before allocating for it. Older formats are accepted only where the design says so, by version (backups 1 to 4, the X25519 inbox key, Session space copies sealed to the P-256 key). Each sync record type the reader knows is accepted only under its own record key.

- **Enforced by:** library runtime.
- **Tests:** `PaddingTests.acceptsOnlyTheBucketForTheLength`, `JournalBackupTests.oversizedHeadersRecipientsAndChunksAreRefused`, `.versionTwoBackupsStillOpenAndVersionThreeCantPassForOne`, `TransferChannelTests.framesStopAtTheMaximumTheReceiverTakes`, `ResponseSizeLimitTests`, `DeviceListTests.aDeviceWithoutItsPostQuantumKeysIsNotAdded`, `RecordDomainTests.aDerivedRecordOrCheckpointUnderTheJournalKeyIsRefused`, `.theCheckedSealChoosesTheKeyFromTheType`.

### INV-032: Recovery-key derivation never changes

The same 24 words give the same keys in every version, or existing words would stop opening the journal.

- **Enforced by:** operational (never edited; a new derivation would be a new, versioned format alongside the old) and library runtime (pinned outputs).
- **Tests:** `RecoverySecretTests.derivedKeysNeverChange`, `RecoveryDeleteVectorTests.theWordsGiveTheKeyInTheSharedVectorAndItsSignatureHolds`.

### INV-033: A hybrid signature is valid only if both halves verify

- **Enforced by:** cryptographic. `HybridPublicKey.isValidSignature` needs the exact length and both the ECDSA and ML-DSA halves valid (§9.2).
- **Tests:** `RecoverySecretTests.theHybridSigningKeyNeedsBothHalves`, `HybridSignatureTests`, `DeviceListTests.anEntryWithOnlyOneGoodSignatureHalfIsRefused`.

### INV-034: Changing a key's protection keeps it recoverable at every step

- **Enforced by:** persistent state. Protection changes are one in-place update, never delete and add; a key that either biometrics or the app passcode opens is two copies, and one is replaced only when it can't be opened (§2.7).
- **Caller:** when turning Strict Mode or an app passcode on or off, make the new copy before removing the old.
- **Tests:** `KeychainFailureTests.thePasscodeCopyIsReplacedOnlyWhenItCantBeOpened`, `KeychainStoreTests.strictItemsCarryUserPresenceAccessControl`. Whether the system enforces each protection is checked on devices ([`SECURITY_TEST_PLAN.md`](SECURITY_TEST_PLAN.md), "On devices").

### INV-035: Only MindAPI uses the network, and only to the one service

Only `MindAPI` uses networking APIs; it calls one HTTPS host over TLS 1.3, refuses redirects, and checks the server's certificate against pinned roots (§12). Nothing else reads what a URL points to except local files.

- **Enforced by:** library runtime and operational (`Scripts/check-boundary.sh`, `Scripts/check-pins.sh` before a release).
- **Tests:** `AllowlistTests`, `ServerTrustPolicyTests`, `CertificatePinTests`.

### INV-036: Shipped labels, formats and constants never change meaning

HKDF labels, signed-content layouts, version bytes and enumerated values, once shipped, are never changed or reused (§15). A change is a new version, with the old one still read where needed.

- **Enforced by:** operational, with pinned vectors.
- **Tests:** `SignedEncodingVectorTests`, `InteropVectorTests`, `RecoverySecretTests.derivedKeysNeverChange`, `KeyEpochTests.derivationIsDeterministic`.
