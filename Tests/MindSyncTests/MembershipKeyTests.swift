// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Security review 2026-12, finding 13: a device changes who's in the
/// journal only with its membership key, which needs the device owner; the
/// key background sync holds can't (SECURITY_DESIGN.md §4.3).
struct MembershipKeyTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let mac: DeviceIdentity
    let iPad: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    let list: VerifiedDeviceList

    init() throws {
        phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        iPad = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: .generateForTests(), epoch: epoch)
        list = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone)).list
    }

    /// What someone with only the background-tier keys can sign: the
    /// everyday key in place of the membership key.
    var everydayOnly: DeviceListSigner {
        DeviceListSigner(deviceID: phone.deviceID, key: phone.hybridSigningKey, membershipKey: phone.hybridSigningKey)
    }

    @Test func theEverydayKeyCantAddRemoveOrReplaceTheRecoveryKey() throws {
        #expect(throws: DeviceListError.badSignature(seq: 3)) {
            try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch, to: list, signer: everydayOnly)
        }
        #expect(throws: DeviceListError.badSignature(seq: 3)) {
            try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash, in: list, signer: everydayOnly)
        }
        #expect(throws: DeviceListError.badSignature(seq: 3)) {
            try DeviceListAuthor.rotateRecovery(to: .generateForTests(), in: list, signer: everydayOnly)
        }
        // With the membership key, each is fine.
        _ = try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch, to: list, signer: .device(phone))
        _ = try DeviceListAuthor.rotateRecovery(to: .generateForTests(), in: list, signer: .device(phone))
    }

    /// Loaded for background work, an identity has no membership key, and
    /// says so rather than signing with something else.
    @Test func withoutTheOwnerThereIsNoMembershipKey() throws {
        let background = phone.withoutMembershipSigningKey
        #expect(background.membershipSigningKey == nil)
        #expect(background.publicKeys == phone.publicKeys)
        #expect(throws: MindSyncError.membershipKeyNotLoaded) {
            try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash, in: list, signer: .device(background))
        }
        #expect(throws: (any Error).self) { try background.withMembershipSigningKey(mac.membershipSigningKey!) }
        #expect(try background.withMembershipSigningKey(phone.membershipSigningKey!).membershipSigningKey != nil)
    }

    /// New keys after a removal or to free space run in background sync,
    /// so they never need the owner: the everyday key signs them, and the
    /// membership key can't stand in.
    @Test func aKeyRotationNeedsNoOwner() throws {
        let revoked = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash,
                                                        in: list, signer: .device(phone)).list
        let rotated = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: revoked, signer: .device(phone.withoutMembershipSigningKey))
        #expect(rotated.list.currentEpoch == 2)

        let membershipOnly = DeviceListSigner(deviceID: phone.deviceID, key: try #require(phone.membershipSigningKey), membershipKey: nil)
        #expect(throws: DeviceListError.badSignature(seq: 4)) {
            try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: revoked, signer: membershipOnly)
        }
    }

    /// A device's membership key is its own: not its everyday key, and not
    /// one any device has used.
    @Test func aMembershipKeyMustBeNew() throws {
        let keys = iPad.publicKeys
        let reusingOwn = DevicePublicKeys(deviceID: keys.deviceID, signingKey: keys.signingKey, keyAgreementKey: keys.keyAgreementKey,
                                          postQuantumSigningKey: keys.postQuantumSigningKey, envelopeKey: keys.envelopeKey,
                                          membershipSigningKey: keys.signingKey, membershipPostQuantumSigningKey: keys.postQuantumSigningKey)
        let reusingMacs = DevicePublicKeys(deviceID: keys.deviceID, signingKey: keys.signingKey, keyAgreementKey: keys.keyAgreementKey,
                                           postQuantumSigningKey: keys.postQuantumSigningKey, envelopeKey: keys.envelopeKey,
                                           membershipSigningKey: mac.membershipKey.classical, membershipPostQuantumSigningKey: keys.membershipPostQuantumSigningKey)
        #expect(!reusingOwn.isWellFormed)
        for subject in [reusingOwn, reusingMacs] {
            #expect(throws: DeviceListError.invalidEntry(seq: 3)) {
                try DeviceListAuthor.addDevice(subject, details: nil, epoch: epoch, to: list, signer: .device(phone))
            }
        }
    }

    /// The recovery key still signs any entry, with no device needed.
    @Test func theRecoveryKeySignsMembershipChanges() throws {
        let recovery = try HybridSigningKey.generateForTests()
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: recovery, epoch: epoch)
        let added = try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .recovery(recovery))
        #expect(added.list.authorizedKeys(for: iPad.deviceID) == iPad.publicKeys)
    }
}
