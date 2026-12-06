// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

struct DeviceListTests {
    let accountID = UUID()
    let first: DeviceIdentity
    let second: DeviceIdentity
    let third: DeviceIdentity
    let recovery: HybridSigningKey
    let epoch1 = KeyEpoch.generate(number: 1)

    init() throws {
        first = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        second = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        third = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        recovery = try .generateForTests()
    }

    /// genesis(first) → add(second)
    func twoDevices() throws -> (entries: [DeviceListEntry], list: VerifiedDeviceList) {
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: recovery, epoch: epoch1, details: DeviceDetails(name: "Sam’s Mac", model: "MacBook Air"))
        let add = try DeviceListAuthor.addDevice(second.publicKeys, details: DeviceDetails(name: "Sam’s iPhone", model: "iPhone"), epoch: epoch1, to: genesis.list, signer: .device(first))
        return ([genesis.entry, add.entry], add.list)
    }

    @Test func aBuiltListVerifiesFromScratch() throws {
        let (entries, built) = try twoDevices()
        let verified = try VerifiedDeviceList.verify(entries, accountID: accountID)
        #expect(verified.head == built.head)
        #expect(verified.head.seq == 2)
        #expect(verified.authorizedKeys(for: first.deviceID) == first.publicKeys)
        #expect(verified.authorizedKeys(for: second.deviceID) == second.publicKeys)
        #expect(verified.currentEpoch == 1)
        #expect(verified.epochCommitments[1] == epoch1.commitment)
        #expect(verified.recoverySigningKey == recovery.publicKey)
    }

    @Test func entriesSurviveJSONAndStillVerify() throws {
        let (entries, _) = try twoDevices()
        let decoded = try JSONDecoder().decode([DeviceListEntry].self, from: JSONEncoder().encode(entries))
        #expect(try VerifiedDeviceList.verify(decoded, accountID: accountID).head.seq == 2)
    }

    @Test func namesAreOnlyEverEncrypted() throws {
        let (entries, list) = try twoDevices()
        let json = String(decoding: try JSONEncoder().encode(entries), as: UTF8.self)
        // Whole names: a short word like "Sam" turns up in ~17 KB of base64 keys
        // by chance, but nothing with a space or "’" can.
        for name in ["Sam’s Mac", "Sam’s iPhone", "MacBook Air", "Sam\\u2019s", "\"iPhone\""] {
            #expect(!json.contains(name))
        }

        let sealed = try #require(list.devices[second.deviceID]?.encryptedDetails)
        let details = try DeviceDetails.open(sealed, accountID: accountID, deviceID: second.deviceID) { $0 == 1 ? epoch1 : nil }
        #expect(details == DeviceDetails(name: "Sam’s iPhone", model: "iPhone"))
        // Details moved onto another device's entry don't open.
        #expect(throws: MindSyncError.invalidDeviceDetails) {
            try DeviceDetails.open(sealed, accountID: accountID, deviceID: first.deviceID) { _ in epoch1 }
        }
    }

    @Test func anotherAccountsListDoesNotVerify() throws {
        let (entries, _) = try twoDevices()
        #expect(throws: DeviceListError.badSignature(seq: 1)) { try VerifiedDeviceList.verify(entries, accountID: UUID()) }
    }

    @Test func alteredEntriesAreRejected() throws {
        let (entries, _) = try twoDevices()
        let add = entries[1]
        // The server swaps in its own key-agreement key for the new device.
        let attacker = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let swapped = DeviceListEntry(
            seq: add.seq, prevEntryHash: add.prevEntryHash, action: .addDevice,
            subjectDeviceID: add.subjectDeviceID, subjectSigningPublicKey: add.subjectSigningPublicKey,
            subjectKeyAgreementPublicKey: attacker.publicKeys.keyAgreementKey,
            signerDeviceID: add.signerDeviceID, timestamp: add.timestamp, encryptedDetails: add.encryptedDetails, signature: add.signature
        )
        #expect(throws: DeviceListError.badSignature(seq: 2)) { try VerifiedDeviceList.verify([entries[0], swapped], accountID: accountID) }
    }

    /// `entry` with another timestamp, its signature unchanged.
    func retimed(_ entry: DeviceListEntry, _ timestamp: Date) -> DeviceListEntry {
        DeviceListEntry(
            seq: entry.seq, prevEntryHash: entry.prevEntryHash, action: entry.action,
            subjectDeviceID: entry.subjectDeviceID, subjectSigningPublicKey: entry.subjectSigningPublicKey,
            subjectKeyAgreementPublicKey: entry.subjectKeyAgreementPublicKey,
            subjectPostQuantumSigningPublicKey: entry.subjectPostQuantumSigningPublicKey,
            subjectEnvelopePublicKey: entry.subjectEnvelopePublicKey,
            recoverySigningPublicKey: entry.recoverySigningPublicKey,
            recoveryPostQuantumSigningPublicKey: entry.recoveryPostQuantumSigningPublicKey,
            epochNumber: entry.epochNumber, epochCommitment: entry.epochCommitment,
            revokedAfterDeviceSeq: entry.revokedAfterDeviceSeq, signerDeviceID: entry.signerDeviceID,
            timestamp: timestamp, encryptedDetails: entry.encryptedDetails, signature: entry.signature
        )
    }

    /// Security review 2026-12, finding 6a: a timestamp too large (or not a
    /// number) to sign is an invalid entry, refused before the signature
    /// check, never a crash. The server can send one as JSON (`1e308`).
    @Test func aTimestampThatCantBeSignedIsAnInvalidEntry() throws {
        let (entries, _) = try twoDevices()
        for timestamp in [Date(timeIntervalSince1970: 1e308), Date(timeIntervalSince1970: -1e308), Date(timeIntervalSince1970: .nan), Date(timeIntervalSince1970: .infinity)] {
            #expect(throws: DeviceListError.invalidEntry(seq: 1)) { try VerifiedDeviceList.verify([retimed(entries[0], timestamp), entries[1]], accountID: accountID) }
            #expect(throws: DeviceListError.invalidEntry(seq: 2)) { try VerifiedDeviceList.verify([entries[0], retimed(entries[1], timestamp)], accountID: accountID) }
            // Hashing one doesn't stop the process either.
            #expect(retimed(entries[1], timestamp).hash(accountID: accountID).count == 32)
        }
        // As JSON from the server.
        var json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(entries)) as? [[String: Any]])
        json[0]["timestamp"] = 1e308
        let decoded = try JSONDecoder().decode([DeviceListEntry].self, from: JSONSerialization.data(withJSONObject: json))
        #expect(throws: DeviceListError.invalidEntry(seq: 1)) { try VerifiedDeviceList.verify(decoded, accountID: accountID) }
    }

    @Test func onlyAuthorizedDevicesMaySign() throws {
        let (entries, list) = try twoDevices()
        // A device that isn't in the list signs an entry adding itself.
        let outsider = DeviceListSigner(deviceID: third.deviceID, key: third.hybridSigningKey, membershipKey: third.membershipSigningKey)
        #expect(throws: DeviceListError.unauthorizedSigner(seq: 3)) {
            try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: outsider)
        }
        // An outsider claiming to be a trusted device fails the signature check.
        let forged = DeviceListSigner(deviceID: first.deviceID, key: third.hybridSigningKey, membershipKey: third.membershipSigningKey)
        #expect(throws: DeviceListError.badSignature(seq: 3)) {
            try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: forged)
        }
        #expect(entries.count == 2)
    }

    /// Both halves of the hybrid signature must hold (SECURITY_DESIGN.md §9.2):
    /// an attacker who could break only P-256, or only ML-DSA, adds nothing.
    @Test func anEntryWithOnlyOneGoodSignatureHalfIsRefused() throws {
        let (entries, list) = try twoDevices()
        let (add, _) = try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: .device(first))
        let message = add.signedContent(accountID: accountID)
        let impostor = try HybridSigningKey.generateForTests()
        let membership = try #require(first.membershipSigningKey)
        let classicalOnly = try membership.classical.signature(for: message) + impostor.postQuantum.signature(for: message)
        let postQuantumOnly = try impostor.classical.signature(for: message) + membership.postQuantum.signature(for: message)
        for signature in [classicalOnly, postQuantumOnly, add.signature.prefix(HybridPublicKey.classicalSignatureSize)] {
            let forged = DeviceListEntry(
                seq: add.seq, prevEntryHash: add.prevEntryHash, action: .addDevice,
                subjectDeviceID: add.subjectDeviceID, subjectSigningPublicKey: add.subjectSigningPublicKey,
                subjectKeyAgreementPublicKey: add.subjectKeyAgreementPublicKey,
                subjectPostQuantumSigningPublicKey: add.subjectPostQuantumSigningPublicKey,
                subjectEnvelopePublicKey: add.subjectEnvelopePublicKey,                subjectMembershipSigningPublicKey: add.subjectMembershipSigningPublicKey,                subjectMembershipPostQuantumSigningPublicKey: add.subjectMembershipPostQuantumSigningPublicKey,
                signerDeviceID: add.signerDeviceID, timestamp: add.timestamp, signature: Data(signature)
            )
            #expect(throws: DeviceListError.badSignature(seq: 3)) { try VerifiedDeviceList.verify(entries + [forged], accountID: accountID) }
        }
        #expect(try VerifiedDeviceList.verify(entries + [add], accountID: accountID).authorizedKeys(for: third.deviceID) == third.publicKeys)
    }

    @Test func aDeviceWithoutItsPostQuantumKeysIsNotAdded() throws {
        let (entries, list) = try twoDevices()
        let keys = third.publicKeys
        let unsigned = DeviceListEntry(
            seq: 3, prevEntryHash: list.head.entryHash, action: .addDevice,
            subjectDeviceID: keys.deviceID, subjectSigningPublicKey: keys.signingKey, subjectKeyAgreementPublicKey: keys.keyAgreementKey,
            subjectPostQuantumSigningPublicKey: keys.postQuantumSigningKey,
            signerDeviceID: first.deviceID, timestamp: DeviceListEntry.wholeMilliseconds(.now), signature: Data()
        )
        let entry = unsigned.signed(try #require(first.membershipSigningKey).signature(for: unsigned.signedContent(accountID: accountID)))
        #expect(throws: DeviceListError.invalidEntry(seq: 3)) { try VerifiedDeviceList.verify(entries + [entry], accountID: accountID) }
    }

    @Test func revocationMustBeFollowedByRotation() throws {
        let (_, list) = try twoDevices()
        let revoke = try DeviceListAuthor.revokeDevice(second.deviceID, lastAcceptedDeviceSeq: 41, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: list, signer: .device(first))
        #expect(revoke.list.needsEpochRotation)
        #expect(revoke.list.authorizedKeys(for: second.deviceID) == nil)
        #expect(revoke.list.revoked[second.deviceID]?.lastAcceptedDeviceSeq == 41)

        #expect(throws: DeviceListError.rotationRequired(seq: 4)) {
            try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: revoke.list, signer: .device(first))
        }
        let epoch2 = KeyEpoch.generate(number: 2)
        let rotate = try DeviceListAuthor.rotateEpoch(to: epoch2, in: revoke.list, signer: .device(first))
        #expect(!rotate.list.needsEpochRotation)
        #expect(rotate.list.currentEpoch == 2)
        #expect(rotate.list.epochCommitments[2] == epoch2.commitment)
    }

    @Test func aRevokedDeviceCanNoLongerSignOrComeBack() throws {
        let (_, list) = try twoDevices()
        let revoke = try DeviceListAuthor.revokeDevice(second.deviceID, lastAcceptedDeviceSeq: 1, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: list, signer: .device(first))
        let rotate = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: revoke.list, signer: .device(first))

        #expect(throws: DeviceListError.unauthorizedSigner(seq: 5)) {
            try DeviceListAuthor.rotateEpoch(to: .generate(number: 3), in: rotate.list, signer: .device(second))
        }
        #expect(throws: DeviceListError.invalidEntry(seq: 5)) {
            try DeviceListAuthor.addDevice(second.publicKeys, details: nil, epoch: epoch1, to: rotate.list, signer: .device(first))
        }
    }

    @Test func epochsOnlyMoveForwardOneAtATime() throws {
        let (_, list) = try twoDevices()
        #expect(throws: DeviceListError.invalidEntry(seq: 3)) {
            try DeviceListAuthor.rotateEpoch(to: .generate(number: 3), in: list, signer: .device(first))
        }
        #expect(throws: DeviceListError.invalidEntry(seq: 3)) {
            try DeviceListAuthor.rotateEpoch(to: .generate(number: 1), in: list, signer: .device(first))
        }
    }

    /// With no trusted device left, the recovery key can add a new one (SECURITY_DESIGN.md §6).
    @Test func theRecoveryKeyCanSign() throws {
        let (_, list) = try twoDevices()
        let add = try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: .recovery(recovery))
        #expect(add.list.authorizedKeys(for: third.deviceID) == third.publicKeys)

        let newRecovery = try HybridSigningKey.generateForTests()
        let rotated = try DeviceListAuthor.rotateRecovery(to: newRecovery, in: add.list, signer: .recovery(recovery))
        // The old recovery key stops working.
        #expect(throws: DeviceListError.badSignature(seq: 5)) {
            try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: rotated.list, signer: .recovery(recovery))
        }
    }

    @Test func rollbackAndForkAgainstThePinnedHeadAreAlerts() throws {
        let (entries, list) = try twoDevices()
        let add = try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: .device(first))
        let pinned = add.list.head

        // The server drops the newest entry.
        let error = #expect(throws: DeviceListError.self) { try VerifiedDeviceList.verify(entries, accountID: accountID, pinnedHead: pinned) }
        #expect(error == .rollback(pinnedSeq: 3, receivedSeq: 2))
        #expect(error?.isSecurityAlert == true)

        // A different, validly signed entry at the pinned position.
        let rival = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: list, signer: .device(first))
        #expect(throws: DeviceListError.fork(seq: 3)) {
            try VerifiedDeviceList.verify(entries + [rival.entry], accountID: accountID, pinnedHead: pinned)
        }

        // The same list, extended, is fine.
        let next = try DeviceListAuthor.rotateRecovery(to: try HybridSigningKey.generateForTests(), in: add.list, signer: .device(first))
        let extended = try VerifiedDeviceList.verify(entries + [add.entry, next.entry], accountID: accountID, pinnedHead: pinned)
        #expect(extended.head.seq == 4)
        #expect(extended.contains(pinned))
        #expect(!extended.contains(rival.list.head))
    }

    @Test func gapsAndBrokenLinksAreRejected() throws {
        let (entries, list) = try twoDevices()
        let add = try DeviceListAuthor.addDevice(third.publicKeys, details: nil, epoch: epoch1, to: list, signer: .device(first))
        #expect(throws: DeviceListError.sequenceGap(expected: 2, found: 3)) {
            try VerifiedDeviceList.verify([entries[0], add.entry], accountID: accountID)
        }
        #expect(throws: DeviceListError.empty) { try VerifiedDeviceList.verify([], accountID: accountID) }
        #expect(DeviceListError.empty.isSecurityAlert == false)
    }

    @Test func aDeviceCannotBeAddedTwice() throws {
        let (_, list) = try twoDevices()
        #expect(throws: DeviceListError.invalidEntry(seq: 3)) {
            try DeviceListAuthor.addDevice(second.publicKeys, details: nil, epoch: epoch1, to: list, signer: .device(first))
        }
        // A new ID reusing a known signing key.
        let copy = DevicePublicKeys(deviceID: UUID(), signingKey: second.publicKeys.signingKey, keyAgreementKey: third.publicKeys.keyAgreementKey,
                                    postQuantumSigningKey: third.publicKeys.postQuantumSigningKey, envelopeKey: third.publicKeys.envelopeKey,
                                    membershipSigningKey: third.publicKeys.membershipSigningKey, membershipPostQuantumSigningKey: third.publicKeys.membershipPostQuantumSigningKey)
        #expect(throws: DeviceListError.invalidEntry(seq: 3)) {
            try DeviceListAuthor.addDevice(copy, details: nil, epoch: epoch1, to: list, signer: .device(first))
        }
    }
}
