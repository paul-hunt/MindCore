// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// The recovery key proves it introduced itself (security review finding 1;
/// SECURITY_DESIGN.md §4.4): a list a server made from public values alone
/// doesn't pass for the person's journal when they recover with the words.
struct RecoveryBindingTests {
    let accountID = UUID()
    let secret = RecoverySecret.generate()

    /// The server's own genesis entry: its device, its epoch, and the
    /// person's real recovery signing public key, which the genuine list
    /// shows to anyone.
    func hostileGenesis(recoverySignature: Data? = nil) throws -> (entry: DeviceListEntry, epoch: KeyEpoch) {
        let server = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let epoch = KeyEpoch.generate(number: 1)
        let keys = server.publicKeys
        let recoveryKey = secret.hybridSigningPublicKey
        let unsigned = DeviceListEntry(
            seq: 1, prevEntryHash: DeviceListEntry.genesisPrevHash, action: .genesis,
            subjectDeviceID: keys.deviceID, subjectSigningPublicKey: keys.signingKey,
            subjectKeyAgreementPublicKey: keys.keyAgreementKey,
            subjectPostQuantumSigningPublicKey: keys.postQuantumSigningKey,
            subjectEnvelopePublicKey: keys.envelopeKey,
            subjectMembershipSigningPublicKey: keys.membershipSigningKey,
            subjectMembershipPostQuantumSigningPublicKey: keys.membershipPostQuantumSigningKey,
            recoverySigningPublicKey: recoveryKey.classical,
            recoveryPostQuantumSigningPublicKey: recoveryKey.postQuantum,
            epochNumber: 1, epochCommitment: epoch.commitment, sessionKeyCommitment: epoch.sessionKeyCommitment,
            signerDeviceID: keys.deviceID, timestamp: DeviceListEntry.wholeMilliseconds(.now),
            recoverySignature: recoverySignature, signature: Data()
        )
        let entry = unsigned.signed(try server.hybridSigningKey.signature(for: unsigned.signedContent(accountID: accountID)))
        return (entry, epoch)
    }

    /// The attack the review confirmed: every check a recovering device made
    /// passed, so it trusted the server's device and wrote under its keys.
    @Test func aServerMadeGenesisWithTheRealRecoveryKeyIsRefused() throws {
        let (entry, epoch) = try hostileGenesis()
        // What the server can do with public values: seal its epoch to the
        // person's real recovery public key.
        let envelope = try RecoveryEnvelope.seal(epoch, to: .make(for: secret, accountID: accountID))
        #expect(try envelope.open(with: secret).commitment == entry.epochCommitment)

        #expect(throws: DeviceListError.missingRecoveryProof(seq: 1)) {
            try VerifiedDeviceList.verify([entry], accountID: accountID)
        }
    }

    @Test func aRecoveryProofFromTheRealGenesisDoesntCarryOver() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let real = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: .generate(number: 1))
        let copied = try #require(real.entry.recoverySignature)
        let (entry, _) = try hostileGenesis(recoverySignature: copied)
        #expect(throws: DeviceListError.badRecoveryProof(seq: 1)) {
            try VerifiedDeviceList.verify([entry], accountID: accountID)
        }
        // Nor does a proof by some other key.
        let (other, _) = try hostileGenesis(recoverySignature: try RecoverySecret.generate().hybridSigningKey.signature(for: Data("anything".utf8)))
        #expect(throws: DeviceListError.badRecoveryProof(seq: 1)) {
            try VerifiedDeviceList.verify([other], accountID: accountID)
        }
    }

    @Test func theGenuineGenesisCarriesAndPassesTheProof() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: .generate(number: 1))
        let list = try VerifiedDeviceList.verify([genesis.entry], accountID: accountID)
        #expect(list.recoverySigningKey == secret.hybridSigningPublicKey)
        #expect(list.recoveryKeySeq == 1)
        // The server strips it: refused.
        let stripped = genesis.entry.withRecoverySignature(nil)
        #expect(throws: DeviceListError.missingRecoveryProof(seq: 1)) { try VerifiedDeviceList.verify([stripped], accountID: accountID) }
    }

    @Test func aRotateRecoveryNeedsTheNewKeysProof() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: .generate(number: 1))
        let next = RecoverySecret.generate()
        let rotated = try DeviceListAuthor.rotateRecovery(to: next.hybridSigningKey, in: genesis.list, signer: .device(first))
        #expect(rotated.list.recoverySigningKey == next.hybridSigningPublicKey)
        #expect(rotated.list.recoveryKeySeq == 2)
        #expect(try VerifiedDeviceList.verify([genesis.entry, rotated.entry], accountID: accountID).head == rotated.list.head)

        // A trusted device that doesn't hold the new words can't put a key in.
        let stripped = rotated.entry.withRecoverySignature(nil)
        #expect(throws: DeviceListError.missingRecoveryProof(seq: 2)) { try VerifiedDeviceList.verify([genesis.entry, stripped], accountID: accountID) }
        let wrong = rotated.entry.withRecoverySignature(try RecoverySecret.generate().hybridSigningKey.signature(for: rotated.entry.recoveryProofContent(accountID: accountID)))
        #expect(throws: DeviceListError.badRecoveryProof(seq: 2)) { try VerifiedDeviceList.verify([genesis.entry, wrong], accountID: accountID) }
    }

    @Test func onlyEntriesThatIntroduceARecoveryKeyCarryAProof() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let second = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let epoch = KeyEpoch.generate(number: 1)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: epoch)
        let add = try DeviceListAuthor.addDevice(second.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(first))
        #expect(add.entry.recoverySignature == nil)
        let proof = try secret.hybridSigningKey.signature(for: add.entry.recoveryProofContent(accountID: accountID))
        #expect(throws: DeviceListError.invalidEntry(seq: 2)) {
            try VerifiedDeviceList.verify([genesis.entry, add.entry.withRecoverySignature(proof)], accountID: accountID)
        }
    }

    /// Security review finding 7: the list commits to the Session key too.
    @Test func theListCommitsToTheSessionKeyAsWellAsTheRootKey() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let epoch = KeyEpoch.generate(number: 1)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: epoch)
        let list = genesis.list
        #expect(list.sessionKeyCommitments[1] == epoch.sessionKeyCommitment)
        #expect(list.confirms(epoch))

        // The right root key with another Session key: what a malicious
        // paired device could put in a key envelope.
        let swapped = KeyEpoch(number: 1, rootKey: SymmetricKey(data: epoch.rootKeyMaterial), sessionKey: SymmetricKey(size: .bits256))
        #expect(swapped.commitment == epoch.commitment)
        #expect(!list.confirms(swapped))
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let opened = try KeyEnvelope.seal(swapped, accountID: accountID, to: device.publicKeys).open(with: device)
        #expect(!list.confirms(opened))
        let recovered = try RecoveryEnvelope.seal(swapped, to: .make(for: secret, accountID: accountID)).open(with: secret)
        #expect(!list.confirms(recovered))

        // A background load (root key only) still checks its root key.
        #expect(list.confirms(KeyEpoch(number: 1, rootKey: SymmetricKey(data: epoch.rootKeyMaterial))))
        #expect(!list.confirms(KeyEpoch(number: 1, rootKey: SymmetricKey(size: .bits256))))
        #expect(!list.confirms(KeyEpoch.generate(number: 2)))
    }

    @Test func aRotateEpochWithoutTheSessionKeyCommitmentIsRefused() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: .generate(number: 1))
        let epoch2 = KeyEpoch.generate(number: 2)
        let unsigned = DeviceListEntry(
            seq: 2, prevEntryHash: genesis.list.head.entryHash, action: .rotateEpoch,
            epochNumber: 2, epochCommitment: epoch2.commitment,
            signerDeviceID: first.deviceID, timestamp: DeviceListEntry.wholeMilliseconds(.now), signature: Data()
        )
        let entry = unsigned.signed(try first.hybridSigningKey.signature(for: unsigned.signedContent(accountID: accountID)))
        #expect(throws: DeviceListError.invalidEntry(seq: 2)) { try VerifiedDeviceList.verify([genesis.entry, entry], accountID: accountID) }
    }

    /// Security review finding 5: a new recovery key that came after the
    /// current epoch began means the epoch is owed a rotation.
    @Test func anEpochOlderThanTheRecoveryKeyIsOwedARotation() throws {
        let first = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: first, recoverySigningKey: secret.hybridSigningKey, epoch: .generate(number: 1))
        #expect(!genesis.list.epochPredatesRecoveryKey)
        let rotated = try DeviceListAuthor.rotateRecovery(to: RecoverySecret.generate().hybridSigningKey, in: genesis.list, signer: .device(first))
        #expect(rotated.list.epochPredatesRecoveryKey)
        let renewed = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: rotated.list, signer: .device(first))
        #expect(!renewed.list.epochPredatesRecoveryKey)
    }

    /// External review MC-020: a device locks only the list's current epoch,
    /// and only to words the list's recovery key certified for its account.
    @Test func theRecoveryEnvelopeIsCheckedAgainstTheList() throws {
        let phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let one = KeyEpoch.generate(number: 1)
        let list = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: secret.hybridSigningKey, epoch: one).list
        let certificate = try RecoveryKeyCertificate.make(for: secret, accountID: accountID)

        let sealed = try RecoveryEnvelope.seal(one, to: certificate, verifiedBy: list)
        #expect(try sealed.open(with: secret).commitment == one.commitment)

        // Other words, or these words for another account.
        let otherWords = try RecoveryKeyCertificate.make(for: .generate(), accountID: accountID)
        #expect(throws: MindSyncError.invalidRecoveryCertificate) { try RecoveryEnvelope.seal(one, to: otherWords, verifiedBy: list) }
        let otherAccount = try RecoveryKeyCertificate.make(for: secret, accountID: UUID())
        #expect(throws: MindSyncError.invalidRecoveryCertificate) { try RecoveryEnvelope.seal(one, to: otherAccount, verifiedBy: list) }
        // Keys the list didn't commit to, or only a background load of them.
        #expect(throws: MindSyncError.notCurrentEpoch) { try RecoveryEnvelope.seal(.generate(number: 1), to: certificate, verifiedBy: list) }
        let background = KeyEpoch(number: 1, rootKey: SymmetricKey(data: one.rootKeyMaterial))
        #expect(throws: MindSyncError.notCurrentEpoch) { try RecoveryEnvelope.seal(background, to: certificate, verifiedBy: list) }

        // After a rotation, only the new epoch.
        let two = KeyEpoch.generate(number: 2)
        let rotated = try DeviceListAuthor.rotateEpoch(to: two, in: list, signer: .device(phone)).list
        #expect(throws: MindSyncError.notCurrentEpoch) { try RecoveryEnvelope.seal(one, to: certificate, verifiedBy: rotated) }
        _ = try RecoveryEnvelope.seal(two, to: certificate, verifiedBy: rotated)
    }
}
