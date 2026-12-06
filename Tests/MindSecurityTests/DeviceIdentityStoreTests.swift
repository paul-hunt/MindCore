// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSecurity

/// The device identity item (SECURITY_DESIGN.md §2.1, §2.7). Needs a keychain:
/// see `KeychainAvailability`.
@Suite(.enabled(if: KeychainAvailability.isAvailable, "Data protection keychain unavailable in this test host"))
struct DeviceIdentityStoreTests {
    let keychain = KeychainStore(service: "milliMind.tests.\(UUID().uuidString)")
    var store: DeviceIdentityStore { DeviceIdentityStore(keychain: keychain) }

    @Test func createsOnceThenLoadsTheSameKeys() throws {
        defer { try? store.delete() }
        let deviceID = UUID()
        #expect(try store.load(deviceID: deviceID) == nil)

        let created = try store.loadOrCreate(deviceID: deviceID)
        let loaded = try #require(try store.load(deviceID: deviceID))
        #expect(loaded.publicKeys == created.publicKeys)
        #expect(try store.loadOrCreate(deviceID: deviceID).publicKeys == created.publicKeys)

        // The loaded key still signs as the published public key.
        let message = Data("entry".utf8)
        #expect(SignatureVerifier.isValid(try loaded.signingKey.signature(for: message), for: message, publicKey: created.publicKeys.signingKey))
    }

    @Test func usesTheSecureEnclaveWhereThereIsOne() throws {
        defer { try? store.delete() }
        let identity = try store.loadOrCreate(deviceID: UUID())
        let expected: DeviceKeyKind = SecureEnclave.isAvailable ? .secureEnclave : .software
        #expect(identity.signingKey.kind == expected)
        #expect(identity.keyAgreementKey.kind == expected)
    }

    @Test func deleteForgetsIt() throws {
        let deviceID = UUID()
        let first = try store.loadOrCreate(deviceID: deviceID)
        try store.delete()
        #expect(try store.load(deviceID: deviceID) == nil)
        let second = try store.loadOrCreate(deviceID: deviceID)
        defer { try? store.delete() }
        #expect(second.publicKeys != first.publicKeys)
    }

    @Test func aDamagedItemIsReportedNotReplaced() throws {
        defer { try? store.delete() }
        try keychain.add(Data([1, 0, 0]), account: .deviceIdentity, tier: .background)
        #expect(throws: KeychainError.invalidItem) { try store.loadOrCreate(deviceID: UUID()) }
    }
}
