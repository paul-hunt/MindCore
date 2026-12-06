// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSecurity

/// Which epoch key items are kept, and that removing them leaves none
/// behind (SECURITY_DESIGN.md §2.7). Needs a keychain: see `KeychainAvailability`.
@Suite(.enabled(if: KeychainAvailability.isAvailable, "Data protection keychain unavailable in this test host"))
struct EpochKeyStoreTests {
    let keychain = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)")
    var store: EpochKeyStore { EpochKeyStore(keychain: keychain) }

    func has(_ account: KeyAccount) throws -> Bool {
        try keychain.exists(account: account)
    }

    @Test func onlyTheRootKeyIsKept() throws {
        defer { try? keychain.deleteAll() }
        let epoch = KeyEpoch.generate(number: 3)
        try store.save(epoch)
        try store.save(epoch)
        #expect(try has(.epochRootKey(3)))
        #expect(try !has(.epochSessionKey(3)))
        #expect(try store.loadRoot(3)?.commitment == epoch.commitment)
    }

    @Test func deletingAnEpochRemovesEveryCopy() throws {
        defer { try? keychain.deleteAll() }
        try store.save(.generate(number: 2))
        // The passcode copy and an older build's Session key copy (stored
        // here at simpler tiers: deleting goes by name).
        try keychain.add(Data(count: 32), account: KeyAccount.epochRootKey(2).passcodeCopy, tier: .background)
        try keychain.add(Data(count: 32), account: .epochSessionKey(2), tier: .strict)
        try store.delete(2)
        #expect(try !has(.epochRootKey(2)))
        #expect(try !has(KeyAccount.epochRootKey(2).passcodeCopy))
        #expect(try !has(.epochSessionKey(2)))
    }

    @Test func olderBuildsSessionKeyCopiesAreRemovedAndRootKeysKept() throws {
        defer { try? keychain.deleteAll() }
        try store.save(.generate(number: 1))
        try keychain.add(Data(count: 32), account: .epochSessionKey(1), tier: .strict)
        // Past the newest epoch the app knows of: found by listing.
        try keychain.add(Data(count: 32), account: .epochSessionKey(90), tier: .strict)
        try store.deleteLegacySessionCopies(through: 1)
        #expect(try !has(.epochSessionKey(1)))
        #expect(try !has(.epochSessionKey(90)))
        #expect(try has(.epochRootKey(1)))
    }

    @Test func everyEpochGoesWhateverItsNumber() throws {
        defer { try? keychain.deleteAll() }
        for number: UInt32 in [1, 65, 300] {
            try store.save(.generate(number: number))
        }
        try keychain.add(Data(count: 32), account: KeyAccount.epochRootKey(300).passcodeCopy, tier: .background)
        try keychain.add(Data(count: 32), account: .epochSessionKey(200), tier: .strict)
        let other = KeyAccount(rawValue: "epoch-root.notanumber.v1")
        try keychain.add(Data([1]), account: other, tier: .background)
        #expect(try store.storedEpochNumbers() == [1, 65, 200, 300])

        try store.deleteAll(through: 0)
        #expect(try store.storedEpochNumbers().isEmpty)
        #expect(try !has(KeyAccount.epochRootKey(300).passcodeCopy))
        #expect(try has(other))
    }
}
