// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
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

    /// Security review 2026-12, finding 13: the membership key is a separate
    /// item, left out of every load background work makes, and read only
    /// with an authentication context (SECURITY_DESIGN.md §4.3). The
    /// Simulator doesn't enforce access control, so here an unevaluated
    /// context reads it; on a device it would ask for the owner.
    @Test func theMembershipKeyIsLoadedOnlyWithTheOwnersContext() throws {
        defer { try? store.delete() }
        let deviceID = UUID()
        let created = try store.loadOrCreate(deviceID: deviceID)
        #expect(created.membershipSigningKey == nil)
        #expect(try store.load(deviceID: deviceID)?.membershipSigningKey == nil)
        #expect(try keychain.exists(account: .deviceMembershipKey))

        let owner = try #require(try store.load(deviceID: deviceID, authenticatedBy: LAContext()))
        let key = try #require(owner.membershipSigningKey)
        #expect(owner.publicKeys == created.publicKeys)
        let message = Data("addDevice".utf8)
        #expect(created.membershipKey.isValidSignature(try key.signature(for: message), for: message))
        #expect(!created.publicKeys.hybridSigningKey.isValidSignature(try key.signature(for: message), for: message))

        try store.delete()
        #expect(try !keychain.exists(account: .deviceMembershipKey))
    }

    /// External review MC-009: callers making the identity at the same time
    /// (automatic backup and turning on sync, say) all get the same one, and
    /// the stored membership key is still the one it names. A race, so many
    /// rounds of several callers each.
    @Test func callersAtOnceShareOneIdentityAndItsMembershipKey() throws {
        let store = store
        defer { try? store.delete() }
        for _ in 0..<40 {
            try store.delete()
            let deviceID = UUID()
            let results = Results()
            DispatchQueue.concurrentPerform(iterations: 8) { _ in
                results.add(Result { try store.loadOrCreate(deviceID: deviceID, preferSecureEnclave: false).publicKeys })
            }
            let keys = try results.all.map { try $0.get() }
            #expect(Set(keys.map(\.signingKey)).count == 1)

            let owner = try #require(try store.load(deviceID: deviceID, authenticatedBy: LAContext()))
            let membership = try #require(owner.membershipSigningKey)
            let message = Data("addDevice".utf8)
            try #require(membership.publicKey == keys[0].membershipKey)
            #expect(keys[0].membershipKey.isValidSignature(try membership.signature(for: message), for: message))
        }
    }

    /// The same for an earlier identity upgraded by callers at once.
    @Test func callersAtOnceUpgradeOnce() throws {
        let store = store
        defer { try? store.delete() }
        for _ in 0..<40 {
            try store.delete()
            let deviceID = UUID()
            let old = try DeviceIdentity.generate(deviceID: deviceID, preferSecureEnclave: false)
            var data = Data([2])
            for field in [old.signingKey.storedRepresentation, old.keyAgreementKey.storedRepresentation,
                          old.postQuantumSigningKey.storedRepresentation, old.envelopeKey.storedRepresentation] {
                data.append(contentsOf: withUnsafeBytes(of: UInt32(field.count).bigEndian, Array.init))
                data.append(field)
            }
            try keychain.add(data, account: .deviceIdentity, tier: .background)
            let results = Results()
            DispatchQueue.concurrentPerform(iterations: 8) { _ in
                results.add(Result { try #require(try store.load(deviceID: deviceID)).publicKeys })
            }
            let keys = try results.all.map { try $0.get() }
            #expect(Set(keys.map(\.membershipKey)).count == 1)
            let owner = try #require(try store.load(deviceID: deviceID, authenticatedBy: LAContext()))
            try #require(owner.membershipSigningKey?.publicKey == keys[0].membershipKey)
        }
    }

    final class Results: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: [Result<DevicePublicKeys, any Error>] = []
        func add(_ result: Result<DevicePublicKeys, any Error>) { lock.withLock { stored.append(result) } }
        var all: [Result<DevicePublicKeys, any Error>] { lock.withLock { stored } }
    }

    /// An identity from before membership keys gets one when next loaded.
    @Test func anEarlierIdentityGetsAMembershipKey() throws {
        defer { try? store.delete() }
        let deviceID = UUID()
        let old = try DeviceIdentity.generate(deviceID: deviceID, preferSecureEnclave: false)
        var data = Data([2])
        for field in [old.signingKey.storedRepresentation, old.keyAgreementKey.storedRepresentation,
                      old.postQuantumSigningKey.storedRepresentation, old.envelopeKey.storedRepresentation] {
            data.append(contentsOf: withUnsafeBytes(of: UInt32(field.count).bigEndian, Array.init))
            data.append(field)
        }
        try keychain.add(data, account: .deviceIdentity, tier: .background)

        let upgraded = try #require(try store.load(deviceID: deviceID))
        #expect(upgraded.signingKey.publicKey == old.signingKey.publicKey)
        #expect(upgraded.membershipKey != old.membershipKey)
        #expect(try store.load(deviceID: deviceID)?.publicKeys == upgraded.publicKeys)
        #expect(try store.load(deviceID: deviceID, authenticatedBy: LAContext())?.membershipSigningKey?.publicKey == upgraded.membershipKey)
    }

    @Test func aDamagedItemIsReportedNotReplaced() throws {
        defer { try? store.delete() }
        try keychain.add(Data([1, 0, 0]), account: .deviceIdentity, tier: .background)
        #expect(throws: KeychainError.invalidItem) { try store.loadOrCreate(deviceID: UUID()) }
    }
}
