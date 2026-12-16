// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto
import Security
import Testing
@testable import MindSecurity

/// Keychain calls that fail, through `FaultInjectingKeychainBackend` over an
/// in-memory keychain, so these run anywhere, `swift test` included. What
/// the real keychain does is checked by the suites `Scripts/test-keychain.sh`
/// runs.
struct KeychainFailureTests {
    let memory: MemoryKeychainBackend
    let faults: FaultInjectingKeychainBackend
    let keychain: KeychainStore

    init() {
        memory = MemoryKeychainBackend()
        faults = FaultInjectingKeychainBackend(wrapping: memory)
        keychain = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)", backend: faults)
    }

    // MARK: The in-memory keychain itself

    @Test func theMemoryKeychainBehavesAsTheStoreExpects() throws {
        let account = KeyAccount(rawValue: "value")
        #expect(try keychain.read(account: account) == nil)
        #expect(try !keychain.exists(account: account))
        try keychain.add(Data([1]), account: account, tier: .background)
        #expect(throws: KeychainError.duplicateItem) { try keychain.add(Data([2]), account: account, tier: .background) }
        try keychain.replace(Data([3]), account: account)
        #expect(try keychain.read(account: account) == Data([3]))
        #expect(try keychain.accounts() == [account])

        // A strict item exists, but can't be read without interaction.
        let strict = KeyAccount(rawValue: "strict")
        try keychain.add(Data([4]), account: strict, tier: .strict)
        #expect(try keychain.exists(account: strict))
        let background = LAContext()
        background.interactionNotAllowed = true
        #expect(throws: KeychainError.interactionNotAllowed) { try keychain.read(account: strict, context: background) }
        #expect(try keychain.read(account: strict) == Data([4]))

        try keychain.deleteAll()
        #expect(try keychain.accounts().isEmpty)
    }

    @Test func aFaultFailsOnlyTheCallsItNames() throws {
        let account = KeyAccount(rawValue: "value")
        faults.fail(.add, account: account, with: errSecNotAvailable, after: 1)
        try keychain.add(Data([1]), account: account, tier: .background)
        try keychain.delete(account: account)
        #expect(throws: KeychainError.unexpectedStatus(errSecNotAvailable)) {
            try keychain.add(Data([1]), account: account, tier: .background)
        }
        try keychain.add(Data([1]), account: account, tier: .background)
        #expect(faults.calls.filter { $0.operation == .add }.map(\.status) == [errSecSuccess, errSecNotAvailable, errSecSuccess])
    }

    // MARK: Replacing and loading values (MC-044, MC-017, MC-042)

    /// `replace` only ever touches a background-tier item: a strict one is
    /// neither overwritten nor weakened.
    @Test func replaceNeverTouchesAStrictItem() throws {
        let account = KeyAccount(rawValue: "strict")
        try keychain.add(Data([1]), account: account, tier: .strict)
        #expect(throws: KeychainError.duplicateItem) { try keychain.replace(Data([2]), account: account) }
        let item = try #require(memory.item(service: keychain.service, account: account))
        #expect(item.hasAccessControl && item.data == Data([1]))
    }

    @Test func aStoredKeyOfTheWrongLengthIsReportedNotReplaced() throws {
        try keychain.add(Data([1, 2, 3]), account: .databaseKey, tier: .background)
        #expect(throws: KeychainError.invalidItem) { try keychain.loadOrCreateKey(account: .databaseKey, creationTier: .background) }
        #expect(try keychain.read(account: .databaseKey) == Data([1, 2, 3]))
    }

    /// The creation tier applies to a new key only: an existing one keeps
    /// its protection, and is never remade.
    @Test func anExistingKeyKeepsItsProtection() throws {
        let key = try keychain.loadOrCreateKey(account: .databaseKey, creationTier: .strict)
        #expect(try keychain.loadOrCreateKey(account: .databaseKey, creationTier: .background) == key)
        #expect(try #require(memory.item(service: keychain.service, account: .databaseKey)).hasAccessControl)
    }

    // MARK: Epoch keys (MC-010, MC-012)

    private var epochs: EpochKeyStore { EpochKeyStore(keychain: keychain) }

    @Test func anEpochKeyIsNeverReplacedByAnother() throws {
        let first = KeyEpoch.generate(number: 3)
        try epochs.save(first)
        try epochs.save(first)
        #expect(throws: KeychainError.conflictingItem) { try epochs.save(KeyEpoch.generate(number: 3)) }
        #expect(try epochs.loadRoot(3)?.commitment == first.commitment)
    }

    /// With Strict Mode the stored key can't be read without asking: kept,
    /// unchecked, and not replaced.
    @Test func aStrictEpochKeyIsKeptUnchecked() throws {
        let first = KeyEpoch.generate(number: 3)
        try epochs.save(first)
        try keychain.updateProtection(account: .epochRootKey(3), to: .userPresence, context: nil)
        try epochs.save(KeyEpoch.generate(number: 3))
        #expect(try epochs.loadRoot(3)?.commitment == first.commitment)
    }

    @Test func whetherAnEpochIsHeldIsNeverGuessed() throws {
        faults.fail(.copyMatching, account: .epochRootKey(1))
        #expect(throws: KeychainError.self) { try epochs.hasEpoch(1) }
    }

    /// The passcode copy: the same key is kept as it is, without deleting
    /// it first; a different one the passcode opens is refused; only one
    /// the passcode can't open (an earlier passcode's) is replaced.
    /// MC-015: a corrupt "newest epoch" doesn't make sign-out try every
    /// number up to it; listed epochs still go whatever their number.
    @Test func removingEveryEpochByNameIsBounded() throws {
        let store = EpochKeyStore(keychain: keychain)
        try store.save(.generate(number: 2))
        try store.save(.generate(number: 70_000))
        try store.deleteAll(through: .max)
        #expect(try store.storedEpochNumbers().isEmpty)
        #expect(faults.calls.filter { $0.operation == .delete }.count <= 3 * (Int(EpochKeyStore.maximumEpochsByName) + 2))
        try store.deleteLegacySessionCopies(through: .max)
    }

    @Test func thePasscodeCopyIsReplacedOnlyWhenItCantBeOpened() throws {
        let epoch = KeyEpoch.generate(number: 2)
        let account = KeyAccount.epochRootKey(2).passcodeCopy
        try epochs.savePasscodeCopy(epoch, context: LAContext())
        try epochs.savePasscodeCopy(epoch, context: LAContext())
        #expect(!faults.calls.contains { $0.operation == .delete })

        let passcodeCopy = { try epochs.loadRoot(2) { _ in memory.item(service: keychain.service, account: account)?.data }?.commitment }
        #expect(throws: KeychainError.conflictingItem) { try epochs.savePasscodeCopy(KeyEpoch.generate(number: 2), context: LAContext()) }
        #expect(try passcodeCopy() == epoch.commitment)

        faults.fail(.copyMatching, account: account, with: errSecAuthFailed)
        try epochs.savePasscodeCopy(epoch, context: LAContext())
        #expect(faults.calls.filter { $0.operation == .delete }.count == 1)
        #expect(try passcodeCopy() == epoch.commitment)
    }

    // MARK: Pending rotation (MC-011)

    private var rotation: PendingEpochStore { PendingEpochStore(keychain: keychain) }

    @Test func aPendingRotationIsNeverReplacedOrRemovedByAnother() throws {
        let held = KeyEpoch.generate(number: 4)
        let other = KeyEpoch.generate(number: 4)
        try rotation.save(held)
        try rotation.save(held)
        #expect(throws: KeychainError.conflictingItem) { try rotation.save(other) }
        #expect(throws: KeychainError.conflictingItem) { try rotation.delete(other) }
        #expect(try rotation.load()?.commitment == held.commitment)

        try rotation.delete(held)
        #expect(try rotation.load() == nil)
        try rotation.delete(held)
        try rotation.save(other)
        #expect(try rotation.load()?.commitment == other.commitment)
    }

    /// A save that fails stores nothing, and a later one succeeds.
    @Test func aFailedRotationSaveLeavesNothingBehind() throws {
        let epoch = KeyEpoch.generate(number: 4)
        faults.fail(.add, account: .pendingEpoch)
        #expect(throws: KeychainError.self) { try rotation.save(epoch) }
        #expect(try rotation.load() == nil)
        try rotation.save(epoch)
        #expect(try rotation.load()?.commitment == epoch.commitment)
    }

    // MARK: Pending sync setup (external review MC-040, MC-041, MC-043, MC-045)

    /// MC-041: another setup never replaces the one held, and nothing is
    /// deleted on the way.
    @Test func aHeldSetupIsNeverReplaced() throws {
        let accountID = UUID()
        let secret = RecoverySecret.generate()
        let epoch = KeyEpoch.generate(number: 1)
        try pending.save(secret: secret, epoch: epoch, accountID: accountID)
        #expect(throws: KeychainError.conflictingItem) {
            try pending.save(secret: RecoverySecret.generate(), epoch: KeyEpoch.generate(number: 1), accountID: accountID)
        }
        #expect(!faults.calls.contains { $0.operation == .delete })
        let loaded = try #require(try pending.load(accountID: accountID))
        #expect(loaded.secret.words == secret.words && loaded.epoch.commitment == epoch.commitment)

        // Ended explicitly, a new one can start.
        try pending.delete()
        try savePending()
    }

    /// MC-043: a setup is loaded only for its own account.
    @Test func aSetupLoadsOnlyForItsAccount() throws {
        let accountID = UUID()
        try pending.save(secret: RecoverySecret.generate(), epoch: KeyEpoch.generate(number: 1), accountID: accountID)
        #expect(throws: KeychainError.conflictingItem) { try pending.load(accountID: UUID()) }
        #expect(try pending.load(accountID: accountID) != nil)
    }

    /// A setup an earlier build held (version 1, no account) still finishes.
    @Test func anEarlierSetupStillLoads() throws {
        let secret = RecoverySecret.generate()
        let epoch = KeyEpoch.generate(number: 1)
        // Version 2 without its account ID is version 1.
        try pending.save(secret: secret, epoch: epoch, accountID: UUID())
        let current = try #require(memory.item(service: keychain.service, account: .pendingSyncSetup)).data
        try pending.delete()
        try keychain.add(Data([1]) + current.dropFirst(17), account: .pendingSyncSetup, tier: .strict)
        let loaded = try #require(try pending.load(accountID: UUID()))
        #expect(loaded.secret.words == secret.words && loaded.epoch.commitment == epoch.commitment)
    }

    // MARK: Pending sync setup (external review MC-040, MC-045)

    private var pending: PendingSyncSetupStore { PendingSyncSetupStore(keychain: keychain) }

    private func savePending() throws {
        try pending.save(secret: RecoverySecret.generate(), epoch: KeyEpoch.generate(number: 1), accountID: UUID())
    }

    /// A device with a passcode keeps the recovery secret strict.
    @Test func thePendingSetupIsStrictWhereThereIsAPasscode() throws {
        try savePending()
        let item = try #require(memory.item(service: keychain.service, account: .pendingSyncSetup))
        #expect(item.hasAccessControl)
    }

    /// Without a passcode a strict item can't be stored, so it's background.
    @Test func thePendingSetupIsBackgroundOnlyWithoutAPasscode() throws {
        memory.deviceHasOwnerAuthentication = false
        try savePending()
        let item = try #require(memory.item(service: keychain.service, account: .pendingSyncSetup))
        #expect(!item.hasAccessControl)
        #expect(item.accessible == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }

    /// MC-040: a strict write that fails for any other reason is an error,
    /// and nothing is stored with less protection.
    @Test(arguments: [errSecInternalComponent, errSecNotAvailable, errSecUserCanceled, errSecAuthFailed, errSecParam])
    func aFailedStrictWriteIsNeverWeakened(status: OSStatus) throws {
        faults.fail(.add, account: .pendingSyncSetup, with: status)
        #expect(throws: KeychainError.self) { try savePending() }
        #expect(memory.item(service: keychain.service, account: .pendingSyncSetup) == nil)
        let adds = faults.calls.filter { $0.operation == .add }
        #expect(adds.count == 1 && adds[0].withAccessControl)
    }

    /// MC-045: a keychain that can't say whether a setup is held throws,
    /// rather than answer "none".
    @Test func whetherASetupIsHeldIsNeverGuessed() throws {
        try savePending()
        faults.fail(.copyMatching, account: .pendingSyncSetup, with: errSecInternalComponent)
        #expect(throws: KeychainError.unexpectedStatus(errSecInternalComponent)) { try pending.exists() }
        #expect(try pending.exists())
    }
}
