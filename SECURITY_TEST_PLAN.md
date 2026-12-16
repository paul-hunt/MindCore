# MindCore security test plan

How MindCore's security properties are tested: what runs where, how failures and interruptions are tested, which values are pinned, what only a real device can check, and what must pass before a release. The properties themselves are in [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md); each invariant names its tests.

## What runs where

| Command | Runs | Where |
|---|---|---|
| `swift test` | Every suite. The keychain suites that need the data protection keychain skip themselves, as an unsigned test bundle can't use it | Mac, no signing |
| `Scripts/test-keychain.sh` | `MindSecurityTests` hosted by `TestHost/KeychainTestHost`, where a missing keychain fails the run instead of skipping | iOS Simulator (iOS 26 or later runtime), signed locally, no developer team |
| `Scripts/check-boundary.sh` | Only `MindAPI` uses networking APIs; requests go only through the transport and its trust check; no remote URL reads | Any |
| `Scripts/check-pins.sh` | The certificate pins' expiry | Before a release |
| `Scripts/check-security-docs.sh` | Every test named in `SECURITY_INVARIANTS.md` and this plan exists | Any |
| On devices | Keychain access control and the Secure Enclave ("On devices", below) | iPhone and Mac with a passcode |

The Simulator doesn't enforce keychain access control or have a Secure Enclave, so `KeychainStoreTests.strictItemsRequireAuthentication` skips itself there, and `DeviceIdentityStoreTests.usesTheSecureEnclaveWhereThereIsOne` checks the Secure Enclave only where there is one. Both are fully checked only on a Mac or device.

## Kinds of test

- **Round trips and refusals, for every format.** Each format has tests that it opens what it sealed, and refuses tampering, the wrong key, the wrong account, the wrong domain, and truncated or oversized input. Suites are named after the type they test.
- **Verification rules.** `DeviceListTests`, `RecoveryBindingTests`, `MembershipKeyTests`, `RevocationCutoffTests`, `EnvelopeTests`, `ChainVerifierTests`, `CheckpointRecordTests` and `CompactionRecordTests` build lists and chains that break one rule each and check that it is refused with the right error.
- **Concurrency.** `DeviceIdentityStoreTests.callersAtOnceShareOneIdentityAndItsMembershipKey` and `.callersAtOnceUpgradeOnce` run many rounds of callers at once. `SignInChangeTests` signs in again from inside `FakeTransport`'s answer to a call, so the sign-in changes at a chosen step of that call.
- **Failure injection** (below).
- **Fixed vectors** (below).

## Failure injection

Failures are made to happen on demand, never waited for.

- **Keychain.** `KeychainStore` makes its calls through a backend. Debug builds have `MemoryKeychainBackend`, an in-memory keychain that imitates the access rules and runs under `swift test`, and `FaultInjectingKeychainBackend`, which fails the calls a test names (by operation and account) and records every call. Both are compiled out of release builds. `KeychainFailureTests` uses them to stop a write part-way, make a read report an error, or make an existence check fail, and checks that no key is lost, replaced or stored with less protection.
- **Network.** `FakeTransport` answers each request as a test's script says, which can do anything first (sign in again, throw, wait), and records what was sent. `MemoryCredentialStore` stands in for the session's keychain item.
- **Files.** `CaptureInboxTests` writes, replaces and sets aside files at chosen moments, including an autosave between a read and its removal.

## Interruption points

An app can be stopped between any two steps of an operation (INV-019). For each operation, the state that survives and what MindCore guarantees about it:

| Operation | Stopped | What is held | MindCore guarantees | Tested by |
|---|---|---|---|---|
| Making the device identity | Between its two keychain items, or while another caller makes it | The identity item, maybe without a membership key | Made under one lock and looked at again; a missing membership key is made; a damaged item is reported, not replaced | `DeviceIdentityStoreTests` |
| Sync setup | After the words are shown, before or during upload | The pending setup: account, recovery secret, epoch 1 | Never replaced by another setup; loads only for its account; never strict-to-background on an error; whether it exists is never guessed | `KeychainFailureTests` (setup tests) |
| Epoch rotation | After saving the new epoch, after `rotateEpoch`, between envelopes | The pending epoch | Never replaced; removed only by naming it; a failed save leaves nothing | `KeychainFailureTests.aPendingRotationIsNeverReplacedOrRemovedByAnother`, `.aFailedRotationSaveLeavesNothingBehind` |
| New recovery words | After `rotateRecovery`, before the rotation | The device list | `epochPredatesRecoveryKey` stays true, so a rotation is owed and nothing new is written until it is made | `RecoveryBindingTests.anEpochOlderThanTheRecoveryKeyIsOwedARotation`, `EnvelopeTests.theCheckedSealWritesOnlyWhatTheListAllows` |
| Removing a device | After `revokeDevice`, before the rotation | The device list | Only further removals or a rotation may follow; nothing new is written | `DeviceListTests.revocationMustBeFollowedByRotation` |
| Capture import | Between reading a capture and removing it | The capture file, or the file set aside | Only the version read is deleted; a file set aside is put back | `CaptureInboxTests.anAutosaveAfterTheReadIsKept`, `.aCaptureSetAsideIsPutBack` |
| Writing a capture | Before the folder is fully set up | The folder | Exclusion and protection are checked on every write | `CaptureInboxTests.aHalfMadeInboxIsFinished` |
| Saving an epoch key again | With a different key stored, or an unreadable one | The stored key | A different key is refused; a strict one is kept unchecked | `KeychainFailureTests.anEpochKeyIsNeverReplacedByAnother`, `.aStrictEpochKeyIsKeptUnchecked` |
| Passcode copy | While replacing it | The old copy | Replaced only when it can't be opened | `KeychainFailureTests.thePasscodeCopyIsReplacedOnlyWhenItCantBeOpened` |
| Sign-in change | Mid-call, mid-renewal, mid-proof | The newer sign-in | The older call stops at its next step and can't affect the newer one | `SignInChangeTests` |
| Pairing | After a first message is accepted | The host, now used | A second first message is refused; a channel that fails to seal stays closed | `PairingTests.theCodeWorksOnce`, `.aChannelThatFailsToSealStaysClosed` |
| Device transfer | Mid-stream | Nothing; the code isn't stored | A missing middle message is refused; a missing last message is the caller's to detect | `TransferChannelTests.alteredReplayedOrReorderedMessagesAreRejected` |

The sequences around these (which step comes next, when held state is removed, resuming at start-up) are the caller's (INV-019). milliMind's own tests cover an interrupted removal, sync-setup upload, push and recovery-secret change finishing with the same keys, and a keychain error while resuming setup keeping the setup.

## Fixed vectors

A vector is never regenerated to make a test pass. A changed value means a changed format, which needs a new version (INV-036).

| Test | Pins |
|---|---|
| `SignedEncodingVectorTests` | The bytes (as SHA-256) of every signed encoding: device-list entries of each action and the recovery proof, envelopes, checkpoints, compaction records and statements, the recovery certificate, backup maker signatures of versions 4 and 5 |
| `KeyEpochTests.everyDerivedKeyIsAsShipped` | Every `KeyDomain` key and both epoch commitments for a fixed epoch, computed independently from RFC 5869 |
| `RecoverySecretTests.derivedKeysNeverChange` | Every key the 24 words derive |
| `RecoveryDeleteVectorTests` | The account-deletion challenge signed with the recovery key, shared with the server's tests |
| `InteropVectorTests` | Writes reference device-list, envelope and compaction data for the server's port to check |
| `CertificatePinTests` | The pinned roots and their hashes |

## Checking that a test can fail

A test for a security check is trusted only once it has been seen to fail. When adding or changing a check:

1. Turn the check off (comment it out, or make it always pass).
2. Run its tests and confirm at least one fails, for the reason expected.
3. Restore the check, and confirm they pass.

For a race or an interruption, the test must fail or hang on the code before the fix. The December 2026 review fixes were checked this way.

## On devices

These need the system's own keychain and Secure Enclave, so they run on a Mac or an iPhone with a passcode set. Automated ones run in `swift test` on a Mac when the keychain is available, and in the app's test runs on a Mac; the rest are checked by hand before a release that changes `MindSecurity`.

| Scenario | Expected | How |
|---|---|---|
| A strict item read with interaction not allowed | Refused (`interactionNotAllowed`), never "missing" | `KeychainStoreTests.strictItemsRequireAuthentication` |
| A strict item while the device is locked | Refused; background items still readable after first unlock | By hand |
| Authentication cancelled | `userCancelled`, and nothing created or deleted | By hand |
| Wrong device passcode, or Touch ID or Face ID failed | `authenticationFailed`; nothing changed | By hand |
| Enrolled biometrics changed | A `.biometryOnly` copy no longer opens; the app passcode copy still does | By hand |
| App passcode | Only the app passcode opens `.appPassword` items; the device passcode doesn't | The app's tests on a Mac (Touch ID present), and by hand |
| Strict Mode turned on or off, stopped part-way | Every key still opens with one of its protections | By hand |
| Secure Enclave keys | Made in the Secure Enclave where there is one; the membership key needs the owner each time | `DeviceIdentityStoreTests.usesTheSecureEnclaveWhereThereIsOne`, `.theMembershipKeyIsLoadedOnlyWithTheOwnersContext` |
| A device without a passcode | Strict items can't be stored; the pending setup and membership key are background tier | `KeychainFailureTests.thePendingSetupIsBackgroundOnlyWithoutAPasscode`, and by hand |

## Before a release

1. `swift build -c release`, `swift test`, `Scripts/test-keychain.sh`, `Scripts/check-boundary.sh`, `Scripts/check-pins.sh` and `Scripts/check-security-docs.sh` all pass.
2. The app's tests pass on an iPhone Simulator and on a Mac.
3. If `MindSecurity` changed, the "On devices" scenarios are checked.
4. If a format, label or derivation changed, it has a new version, older versions are still read where the design says, and `SECURITY_DESIGN.md` describes both.
5. `SECURITY_DESIGN.md` and `SECURITY_INVARIANTS.md` say nothing the code doesn't do.

## Writing a new test

- Name it for the behaviour, as a sentence: `aHeldSetupIsNeverReplaced`, not `testSave2`.
- If it covers an invariant, list it under that invariant in `SECURITY_INVARIANTS.md`, and say which in the test's doc comment.
- Test the refusal as well as the success, with the specific error expected.
- Prefer a failure made on demand (a faulty backend, a held request) over timing.
- Never weaken an existing assertion to make a change pass; if it no longer holds, that is a design change, and the documents change with it.
