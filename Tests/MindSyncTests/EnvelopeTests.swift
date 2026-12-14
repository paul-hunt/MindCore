// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSync

struct EnvelopeTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let mac: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    let list: VerifiedDeviceList

    init() throws {
        phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: RecoverySecret.generate().hybridSigningKey, epoch: epoch)
        list = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone)).list
    }

    func record(_ text: String = "Hello", head: DeviceListHead? = nil) -> SyncRecord {
        SyncRecord(recordType: "journalEntry", recordID: UUID(), schemaVersion: 1, deviceListHead: head ?? list.head, payload: Data(text.utf8))
    }

    /// The background load a syncing device uses: root key only.
    var backgroundEpoch: KeyEpoch { KeyEpoch(number: 1, rootKey: SymmetricKey(data: epoch.rootKeyMaterial)) }

    func read(_ envelope: SyncEnvelope, checkpoint: SyncCheckpoint? = nil, in list: VerifiedDeviceList? = nil, keys: KeyEpoch? = nil) -> EnvelopeReading {
        EnvelopeReader.read(envelope, accountID: accountID, list: list ?? self.list, checkpoint: checkpoint) { $0 == 1 ? (keys ?? backgroundEpoch) : nil }
    }

    @Test func anotherDeviceReadsWhatThisOneWrote() throws {
        let sent = record("A walk by the river.")
        let first = try EnvelopeAuthor.seal(sent, accountID: accountID, identity: phone, epoch: backgroundEpoch, after: nil)
        #expect(first.envelope.header.deviceSeq == 1)
        #expect(first.envelope.header.prevEnvelopeHash == SyncCheckpoint.genesisHash)

        guard case .record(let received, let checkpoint) = read(first.envelope) else {
            Issue.record("Not accepted")
            return
        }
        #expect(received == sent)
        #expect(checkpoint == first.checkpoint)

        // The next one continues the chain.
        let second = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: backgroundEpoch, after: first.checkpoint)
        #expect(second.envelope.header.prevEnvelopeHash == first.checkpoint.envelopeHash)
        if case .record = read(second.envelope, checkpoint: checkpoint) {} else { Issue.record("Second not accepted") }
    }

    /// Only after one of this device's own positions: another device's, a
    /// zero or last sequence number, or a malformed hash (corrupt or wrongly
    /// restored state) throws instead of writing a broken chain or trapping.
    @Test func onlyAfterAPositionOfThisDevice() throws {
        let first = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: nil).checkpoint
        let invalid = [
            SyncCheckpoint(authorDeviceID: mac.deviceID, deviceSeq: first.deviceSeq, envelopeHash: first.envelopeHash),
            SyncCheckpoint(authorDeviceID: phone.deviceID, deviceSeq: 0, envelopeHash: first.envelopeHash),
            SyncCheckpoint(authorDeviceID: phone.deviceID, deviceSeq: .max, envelopeHash: first.envelopeHash),
            SyncCheckpoint(authorDeviceID: phone.deviceID, deviceSeq: 1, envelopeHash: Data(count: 31)),
        ]
        for checkpoint in invalid {
            #expect(throws: MindSyncError.invalidCheckpoint) {
                try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: checkpoint)
            }
        }
        #expect(try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: first).checkpoint.deviceSeq == 2)
    }

    @Test func theServerSeesNoTextAndPaddedSizes() throws {
        let short = try EnvelopeAuthor.seal(record("Hi"), accountID: accountID, identity: phone, epoch: epoch, after: nil).envelope
        let longer = try EnvelopeAuthor.seal(record(String(repeating: "a", count: 300)), accountID: accountID, identity: phone, epoch: epoch, after: nil).envelope
        #expect(short.ciphertext.count == longer.ciphertext.count)
        #expect(short.ciphertext.range(of: Data("journalEntry".utf8)) == nil)
    }

    @Test func repeatsGapsAndForksAreCaught() throws {
        let one = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: nil)
        let two = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: one.checkpoint)
        let three = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: two.checkpoint)

        #expect(read(one.envelope, checkpoint: one.checkpoint) == .replay)
        #expect(read(three.envelope, checkpoint: one.checkpoint) == .gap(expected: 2))
        // A different envelope claiming position 2.
        let rival = try EnvelopeAuthor.seal(record("other"), accountID: accountID, identity: phone, epoch: epoch, after: one.checkpoint)
        #expect(read(rival.envelope, checkpoint: two.checkpoint) == .fork)
    }

    @Test func forgeriesAreRejected() throws {
        let sealed = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: nil).envelope

        // Ciphertext changed: the signature covers it.
        var bytes = sealed.ciphertext
        bytes[bytes.count - 1] ^= 1
        #expect(read(SyncEnvelope(header: sealed.header, ciphertext: bytes, signature: sealed.signature)) == .rejected(.badSignature))

        // Signed by a device that isn't in the list.
        let stranger = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let foreign = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: stranger, epoch: epoch, after: nil).envelope
        #expect(read(foreign) == .rejected(.unknownAuthor))

        // The Mac's ID, the phone's signature.
        let header = EnvelopeHeader(authorDeviceID: mac.deviceID, deviceSeq: 1, prevEnvelopeHash: SyncCheckpoint.genesisHash, keyEpoch: 1)
        #expect(read(SyncEnvelope(header: header, ciphertext: sealed.ciphertext, signature: sealed.signature)) == .rejected(.badSignature))

        // Moved to another account.
        #expect(EnvelopeReader.read(sealed, accountID: UUID(), list: list, checkpoint: nil) { _ in epoch } == .rejected(.badSignature))
    }

    @Test func keysMustMatchTheListsCommitment() throws {
        let sealed = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: nil).envelope
        // A server-supplied or wrong key for epoch 1.
        #expect(read(sealed, keys: KeyEpoch.generate(number: 1)) == .rejected(.unknownEpoch(1)))
        let later = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: .generate(number: 2), after: nil).envelope
        #expect(read(later) == .rejected(.unknownEpoch(2)))
    }

    @Test func aRevokedDevicesLaterEnvelopesAreRejected() throws {
        let one = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: mac, epoch: epoch, after: nil)
        let two = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: mac, epoch: epoch, after: one.checkpoint)
        let revoked = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 1, lastAcceptedEnvelopeHash: one.checkpoint.envelopeHash, in: list, signer: .device(phone)).list

        if case .record = read(one.envelope, in: revoked) {} else { Issue.record("Before the cutoff should be accepted") }
        #expect(read(two.envelope, checkpoint: one.checkpoint, in: revoked) == .rejected(.afterRevocation))
    }

    /// An envelope at `deviceSeq` 0, properly signed, linking to `previous`
    /// (EnvelopeAuthor never writes one).
    func sealAtZero(_ identity: DeviceIdentity, after previous: Data) throws -> SyncEnvelope {
        let header = EnvelopeHeader(authorDeviceID: identity.deviceID, deviceSeq: 0, prevEnvelopeHash: previous, keyEpoch: 1)
        let ciphertext = try EnvelopeSealer.seal(try record().encoded(), header: header, accountID: accountID, using: epoch.key(for: .journalRecords))
        let unsigned = SyncEnvelope(header: header, ciphertext: ciphertext, signature: Data())
        return SyncEnvelope(header: header, ciphertext: ciphertext, signature: try identity.signingKey.signature(for: unsigned.signedContent(accountID: accountID)))
    }

    /// Security review 2026-12, finding 3: a removed device (cut off at 0,
    /// having written nothing) signs envelope after envelope at position 0.
    /// None is accepted, from a reader with no position for it or with one.
    @Test func positionZeroCantGetRoundACutoff() throws {
        let revoked = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash, in: list, signer: .device(phone)).list
        var previous = SyncCheckpoint.genesisHash
        var checkpoint: SyncCheckpoint?
        for _ in 0..<5 {
            let envelope = try sealAtZero(mac, after: previous)
            #expect(read(envelope, checkpoint: checkpoint, in: revoked) == .rejected(.invalidPosition))
            previous = envelope.hash(accountID: accountID)
            checkpoint = SyncCheckpoint(authorDeviceID: mac.deviceID, deviceSeq: 0, envelopeHash: previous)
        }
        // From a trusted author too: position 0 is never a real envelope.
        #expect(read(try sealAtZero(phone, after: SyncCheckpoint.genesisHash)) == .rejected(.invalidPosition))
    }

    @Test func anAuthorAheadOfThisDevicesListAsksForARefresh() throws {
        let newer = try DeviceListAuthor.addDevice(try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false).publicKeys, details: nil, epoch: epoch, to: list, signer: .device(phone)).list
        let sealed = try EnvelopeAuthor.seal(record(head: newer.head), accountID: accountID, identity: phone, epoch: epoch, after: nil).envelope
        #expect(read(sealed) == .needsNewerDeviceList)
        if case .record = read(sealed, in: newer) {} else { Issue.record("Accepted with the newer list") }
    }

    @Test func afterARotationOldKeysAreRefusedFromAuthorsWhoKnew() throws {
        // The Mac is removed and the keys rotated to epoch 2.
        let revoked = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash, in: list, signer: .device(phone)).list
        let epoch2 = KeyEpoch.generate(number: 2)
        let rotated = try DeviceListAuthor.rotateEpoch(to: epoch2, in: revoked, signer: .device(phone)).list
        #expect(rotated.epochStartSeqs[2] == rotated.head.seq)
        let keys: (UInt32) -> KeyEpoch? = { $0 == 1 ? epoch : $0 == 2 ? epoch2 : nil }

        // Written under epoch 1 before the phone saw the rotation: fine.
        let before = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: phone, epoch: epoch, after: nil)
        guard case .record = EnvelopeReader.read(before.envelope, accountID: accountID, list: rotated, checkpoint: nil, epoch: keys) else {
            Issue.record("Old envelope from before the rotation should be readable")
            return
        }
        // Under epoch 1 by an author that had seen the rotation: refused.
        let stale = try EnvelopeAuthor.seal(record(head: rotated.head), accountID: accountID, identity: phone, epoch: epoch, after: before.checkpoint)
        #expect(EnvelopeReader.read(stale.envelope, accountID: accountID, list: rotated, checkpoint: before.checkpoint, epoch: keys) == .rejected(.staleEpoch))
        // Under epoch 2: fine.
        let fresh = try EnvelopeAuthor.seal(record(head: rotated.head), accountID: accountID, identity: phone, epoch: epoch2, after: before.checkpoint)
        if case .record = EnvelopeReader.read(fresh.envelope, accountID: accountID, list: rotated, checkpoint: before.checkpoint, epoch: keys) {} else {
            Issue.record("New-epoch envelope should be readable")
        }
    }
}

