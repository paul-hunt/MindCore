// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto
import Security
import Testing
@testable import MindSecurity

/// The recovery secret held while sync setup uploads (SECURITY_DESIGN.md
/// §2.7): strict tier, so it can't be read while the device is locked,
/// however long the upload waits. Needs a keychain: see `KeychainAvailability`.
@Suite(.enabled(if: KeychainAvailability.isAvailable, "Data protection keychain unavailable in this test host"))
struct PendingSyncSetupStoreTests {
    let keychain = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)")

    @Test func theWordsWaitAtTheStrictTier() throws {
        let store = PendingSyncSetupStore(keychain: keychain)
        defer { try? store.delete() }
        let secret = RecoverySecret.generate()
        let epoch = KeyEpoch.generate(number: 1)
        try store.save(secret: secret, epoch: epoch)
        // Saving again (a retried upload) replaces it.
        try store.save(secret: secret, epoch: epoch)
        #expect(try store.exists())

        #if os(iOS)
        var query = KeychainQuery.baseAttributes(account: KeyAccount.pendingSyncSetup.rawValue, service: keychain.service)
        query[kSecReturnAttributes as String] = true
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
        let attributes = try #require(result as? [String: Any])
        #expect(attributes[kSecAttrAccessControl as String] != nil)
        #expect(attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #endif

        #if targetEnvironment(simulator)
        // The simulator doesn't enforce access control, so it reads back.
        let loaded = try #require(try store.load())
        #expect(loaded.secret.words == secret.words)
        #expect(loaded.epoch.commitment == epoch.commitment && loaded.epoch.hasSessionKey)
        #endif

        try store.delete()
        #expect(try !store.exists())
    }
}
