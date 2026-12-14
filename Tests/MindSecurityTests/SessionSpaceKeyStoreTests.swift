// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto
import Testing
@testable import MindSecurity

/// The Session space key (SECURITY_DESIGN.md §2.5, §2.7). Needs a keychain:
/// see `KeychainAvailability`.
// Serialized: two tests here store app-passcode items with the same
// passcode, and on the Simulator doing both at once sometimes fails with
// authenticationFailed (seen 2026-12-13 once other suites changed the timing).
@Suite(.serialized, .enabled(if: KeychainAvailability.isAvailable, "Data protection keychain unavailable in this test host"))
struct SessionSpaceKeyStoreTests {
    let keychain = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)")

    @Test func madeOnceAtTheStrictTierAndNeverReplaced() throws {
        let store = SessionSpaceKeyStore(keychain: keychain)
        defer { try? store.delete() }
        #expect(!store.exists())
        let key = try store.create()
        #expect(store.exists())
        #expect(throws: KeychainError.duplicateItem) { try store.create() }

        #if os(iOS)
        // The access control that makes reading it ask for the person.
        var query = KeychainQuery.baseAttributes(account: KeyAccount.sessionSpaceKey.rawValue, service: keychain.service)
        query[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
        let attributes = try #require(result as? [String: Any])
        #expect(attributes[kSecAttrAccessControl as String] != nil)
        #expect(attributes[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #endif

        #if targetEnvironment(simulator)
        // The simulator doesn't enforce access control, so the key reads back.
        let id = UUID()
        let sealed = try key.seal(Data("topic".utf8), recordID: id)
        let loaded = try #require(try store.load(context: LAContext()))
        #expect(try loaded.open(sealed, recordID: id) == Data("topic".utf8))
        #endif

        try store.delete()
        #expect(!store.exists())
    }

    /// With only the passcode copy, a key behind user presence isn't made
    /// beside it: the two would hold different keys.
    @Test func noSecondKeyBesideThePasscodeCopy() throws {
        let store = SessionSpaceKeyStore(keychain: keychain)
        defer { try? store.delete() }
        let context = LAContext()
        context.setCredential(Data("246810".utf8), type: .applicationPassword)
        context.interactionNotAllowed = true
        _ = try store.create(passcodeContext: context, biometrics: false)
        #expect(!store.hasMainCopy())
        #expect(throws: KeychainError.duplicateItem) { try store.create() }
        #expect(!store.hasMainCopy())
    }

    /// With a milliMind passcode (and no biometrics): only the passcode
    /// copy, which that passcode opens; deleting removes every copy.
    @Test func withTheMilliMindPasscodeOnlyItsCopyIsMade() throws {
        let store = SessionSpaceKeyStore(keychain: keychain)
        defer { try? store.delete() }
        let context = LAContext()
        context.setCredential(Data("246810".utf8), type: .applicationPassword)
        context.interactionNotAllowed = true
        let key = try store.create(passcodeContext: context, biometrics: false)
        #expect(store.exists())
        #expect(store.hasPasscodeCopy())
        #expect(!store.hasMainCopy())
        #expect(throws: KeychainError.duplicateItem) { try store.create(passcodeContext: context, biometrics: false) }

        let id = UUID()
        let sealed = try key.seal(Data("topic".utf8), recordID: id)
        let loaded = try #require(try store.loadPasscodeCopy(context: context))
        #expect(try loaded.open(sealed, recordID: id) == Data("topic".utf8))

        try store.delete()
        #expect(!store.exists())
    }
}
