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
    /// The list before the Mac was added.
    let genesisHead: DeviceListHead

    init() throws {
        phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: RecoverySecret.generate().hybridSigningKey, epoch: epoch)
        genesisHead = genesis.list.head
        list = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone)).list
    }

    func record(_ text: String = "Hello", head: DeviceListHead? = nil) -> SyncRecord {
        SyncRecord(recordType: "journalEntry", recordID: UUID(), schemaVersion: 1, deviceListHead: head ?? list.head, payload: Data(text.utf8))
    }

    /// The background load a syncing device uses: root key only.
    var backgroundEpoch: KeyEpoch { KeyEpoch(number: 1, rootKey: SymmetricKey(data: epoch.rootKeyMaterial)) }

    func read(_ envelope: SyncEnvelope, checkpoint: SyncCheckpoint? = nil, in list: VerifiedDeviceList? = nil, keys: KeyEpoch? = nil) -> EnvelopeReading {
        EnvelopeReader.read(envelope, list: list ?? self.list, checkpoint: checkpoint) { $0 == 1 ? (keys ?? backgroundEpoch) : nil }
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

        // Moved to another account: the same device and keys, another
        // account's list (the reader takes the account from the list).
        let elsewhere = try DeviceListAuthor.genesis(accountID: UUID(), identity: phone, recoverySigningKey: RecoverySecret.generate().hybridSigningKey, epoch: epoch).list
        #expect(read(sealed, in: elsewhere) == .rejected(.badSignature))
    }

    /// External review MC-019, MC-022 and the writer's side of MC-018:
    /// the checked seal writes only what this device's own list allows.
    @Test func theCheckedSealWritesOnlyWhatTheListAllows() throws {
        let sealed = try EnvelopeAuthor.seal(record(), list: list, identity: phone, epoch: epoch, after: nil)
        if case .record = read(sealed.envelope) {} else { Issue.record("Not accepted") }
        // A background load of the current epoch is enough.
        _ = try EnvelopeAuthor.seal(record(), list: list, identity: mac, epoch: backgroundEpoch, after: nil)

        let stranger = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(throws: MindSyncError.notListed) { try EnvelopeAuthor.seal(record(), list: list, identity: stranger, epoch: epoch, after: nil) }
        // Another epoch 1, and one the list hasn't got.
        #expect(throws: MindSyncError.notCurrentEpoch) { try EnvelopeAuthor.seal(record(), list: list, identity: phone, epoch: .generate(number: 1), after: nil) }
        #expect(throws: MindSyncError.notCurrentEpoch) { try EnvelopeAuthor.seal(record(), list: list, identity: phone, epoch: .generate(number: 2), after: nil) }
        // A head that isn't the list's, older or unknown.
        #expect(throws: MindSyncError.notListHead) { try EnvelopeAuthor.seal(record(head: genesisHead), list: list, identity: phone, epoch: epoch, after: nil) }
        #expect(throws: MindSyncError.notListHead) {
            try EnvelopeAuthor.seal(record(head: DeviceListHead(seq: 9, entryHash: Data(repeating: 1, count: 32))), list: list, identity: phone, epoch: epoch, after: nil)
        }

        // After a removal, nothing until the keys are rotated.
        let removed = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 0, lastAcceptedEnvelopeHash: SyncCheckpoint.genesisHash, in: list, signer: .device(phone)).list
        #expect(throws: MindSyncError.rotationRequired) { try EnvelopeAuthor.seal(record(head: removed.head), list: removed, identity: phone, epoch: epoch, after: nil) }
        let second = KeyEpoch.generate(number: 2)
        let rotated = try DeviceListAuthor.rotateEpoch(to: second, in: removed, signer: .device(phone)).list
        #expect(throws: MindSyncError.notCurrentEpoch) { try EnvelopeAuthor.seal(record(head: rotated.head), list: rotated, identity: phone, epoch: epoch, after: nil) }
        _ = try EnvelopeAuthor.seal(record(head: rotated.head), list: rotated, identity: phone, epoch: second, after: nil)

        // After new recovery words, nothing until the keys are rotated
        // (SECURITY_DESIGN.md §6.5).
        let newWords = try DeviceListAuthor.rotateRecovery(to: RecoverySecret.generate().hybridSigningKey, in: rotated, signer: .device(phone)).list
        #expect(throws: MindSyncError.rotationRequired) { try EnvelopeAuthor.seal(record(head: newWords.head), list: newWords, identity: phone, epoch: second, after: nil) }
        let third = KeyEpoch.generate(number: 3)
        let renewed = try DeviceListAuthor.rotateEpoch(to: third, in: newWords, signer: .device(phone)).list
        _ = try EnvelopeAuthor.seal(record(head: renewed.head), list: renewed, identity: phone, epoch: third, after: nil)
    }

    /// External review MC-018: a record can't name a device-list head from
    /// before its author was added, even once the author is removed.
    @Test func aRecordFromBeforeItsAuthorJoinedIsRefused() throws {
        // The Mac was added at position 2.
        let early = try EnvelopeAuthor.seal(record(head: genesisHead), accountID: accountID, identity: mac, epoch: epoch, after: nil)
        #expect(read(early.envelope) == .rejected(.beforeAuthorAdded))
        // The phone, there from the start, may.
        let phones = try EnvelopeAuthor.seal(record(head: genesisHead), accountID: accountID, identity: phone, epoch: epoch, after: nil)
        if case .record = read(phones.envelope) {} else { Issue.record("Not accepted") }

        // Removed, keeping that envelope: still refused.
        let removed = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 1, lastAcceptedEnvelopeHash: early.checkpoint.envelopeHash, in: list, signer: .device(phone)).list
        #expect(removed.revoked[mac.deviceID]?.addedAtSeq == 2)
        #expect(read(early.envelope, in: removed) == .rejected(.beforeAuthorAdded))
        let onTime = try EnvelopeAuthor.seal(record(), accountID: accountID, identity: mac, epoch: epoch, after: nil)
        let keptList = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 1, lastAcceptedEnvelopeHash: onTime.checkpoint.envelopeHash, in: list, signer: .device(phone)).list
        if case .record = read(onTime.envelope, in: keptList) {} else { Issue.record("Not accepted") }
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
        guard case .record = EnvelopeReader.read(before.envelope, list: rotated, checkpoint: nil, epoch: keys) else {
            Issue.record("Old envelope from before the rotation should be readable")
            return
        }
        // Under epoch 1 by an author that had seen the rotation: refused.
        let stale = try EnvelopeAuthor.seal(record(head: rotated.head), accountID: accountID, identity: phone, epoch: epoch, after: before.checkpoint)
        #expect(EnvelopeReader.read(stale.envelope, list: rotated, checkpoint: before.checkpoint, epoch: keys) == .rejected(.staleEpoch))
        // Under epoch 2: fine.
        let fresh = try EnvelopeAuthor.seal(record(head: rotated.head), accountID: accountID, identity: phone, epoch: epoch2, after: before.checkpoint)
        if case .record = EnvelopeReader.read(fresh.envelope, list: rotated, checkpoint: before.checkpoint, epoch: keys) {} else {
            Issue.record("New-epoch envelope should be readable")
        }
    }
}

