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

    // MARK: Pending sync setup (external review MC-040, MC-045)

    private var pending: PendingSyncSetupStore { PendingSyncSetupStore(keychain: keychain) }

    private func savePending() throws {
        try pending.save(secret: RecoverySecret.generate(), epoch: KeyEpoch.generate(number: 1))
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
