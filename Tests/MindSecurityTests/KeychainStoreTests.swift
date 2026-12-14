// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import Security
import Testing
@testable import MindSecurity

/// Keychain storage rules (SECURITY_DESIGN.md §2.7). Needs a keychain:
/// see `KeychainAvailability`.
@Suite(.enabled(if: KeychainAvailability.isAvailable, "Data protection keychain unavailable in this test host"))
struct KeychainStoreTests {
    let store = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)")
    let account = KeyAccount(rawValue: "test-key")

    @Test func addReadDeleteRoundTrip() throws {
        defer { try? store.delete(account: account) }
        let key = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        try store.add(key, account: account, tier: .background)
        #expect(try store.read(account: account) == key)
        try store.delete(account: account)
        #expect(try store.read(account: account) == nil)
    }

    @Test func neverOverwritesExistingKey() throws {
        defer { try? store.delete(account: account) }
        try store.add(Data([1, 2, 3]), account: account, tier: .background)
        #expect(throws: KeychainError.duplicateItem) {
            try store.add(Data([9, 9, 9]), account: account, tier: .background)
        }
        #expect(try store.read(account: account) == Data([1, 2, 3]))
    }

    @Test func loadOrCreateIsStable() throws {
        defer { try? store.delete(account: account) }
        let first = try store.loadOrCreateKey(account: account, creationTier: .background)
        let second = try store.loadOrCreateKey(account: account, creationTier: .background)
        #expect(first.count == 32)
        #expect(first == second)
    }

    @Test func deletingMissingItemSucceeds() throws {
        try store.delete(account: KeyAccount(rawValue: "never-created"))
    }

    @Test func backgroundItemsUseDeviceOnlyAfterFirstUnlock() throws {
        defer { try? store.delete(account: account) }
        try store.add(Data([1]), account: account, tier: .background)
        let attributes = try copyAttributes()
        #expect(attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
        #expect((attributes[kSecAttrSynchronizable as String] as? Bool ?? false) == false)
    }

    @Test func strictItemsCarryUserPresenceAccessControl() throws {
        defer { try? store.delete(account: account) }
        try store.add(Data([7]), account: account, tier: .strict)
        #if os(macOS)
        // macOS asks for authentication even to read an access-controlled
        // item's attributes. Being refused without a prompt (while background
        // items' attributes read fine) shows the user-presence control is there.
        #expect(throws: KeychainError.interactionNotAllowed) {
            try copyAttributes()
        }
        #else
        let attributes = try copyAttributes()
        #expect(attributes[kSecAttrAccessControl as String] != nil)
        #expect(attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #endif
    }

    /// Listing finds every item, an access-controlled one too (iOS),
    /// without asking and without reading any key.
    @Test func listsItemsWithoutPrompting() throws {
        let other = KeyAccount(rawValue: "other-key")
        defer { try? store.delete(account: account); try? store.delete(account: other) }
        #expect(try store.accounts().isEmpty)
        try store.add(Data([1]), account: account, tier: .background)
        try store.add(Data([2]), account: other, tier: .strict)
        #if os(macOS)
        #expect(try store.accounts().contains(account))
        #else
        #expect(Set(try store.accounts()) == [account, other])
        #endif
    }

    /// Checking for an item never prompts, even for an access-controlled one.
    @Test func existsReportsItemsWithoutPrompting() throws {
        defer { try? store.delete(account: account) }
        #expect(try !store.exists(account: account))
        try store.add(Data([7]), account: account, tier: .strict)
        #expect(try store.exists(account: account))
        try store.delete(account: account)
        try store.add(Data([7]), account: account, tier: .background)
        #expect(try store.exists(account: account))
    }

    /// The simulator has no Secure Enclave and does not enforce keychain access
    /// control, so enforcement is only verifiable on a device with a passcode set.
    @Test(.enabled(if: !Self.isSimulator, "Keychain access control is not enforced in the simulator"))
    func strictItemsRequireAuthentication() throws {
        defer { try? store.delete(account: account) }
        try store.add(Data([7]), account: account, tier: .strict)

        let background = LAContext()
        background.interactionNotAllowed = true
        #expect(throws: KeychainError.self) {
            try store.read(account: account, context: background)
        }
    }

    static var isSimulator: Bool {
        #if targetEnvironment(simulator)
        true
        #else
        false
        #endif
    }

    func copyAttributes() throws -> [String: Any] {
        var query = KeychainQuery.baseAttributes(account: account.rawValue, service: store.service)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        // Never show an authentication prompt from a test: reading attributes
        // doesn't need the secret, and a prompt would stall an unattended run.
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let attributes = result as? [String: Any] else {
            throw KeychainError(status: status)
        }
        return attributes
    }
}
