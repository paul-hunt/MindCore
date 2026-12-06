// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Security review 2026-12, finding 2 (second half): a revocation's cutoff
/// names an envelope by hash, not only a position, so a removed device
/// working with a hostile server can't put envelopes it signed after its
/// removal at or below that position (SECURITY_DESIGN.md §4.6, §7.4).
struct RevocationCutoffTests {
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

    func record(_ text: String) -> SyncRecord {
        SyncRecord(recordType: "journalEntry", recordID: UUID(), schemaVersion: 1, deviceListHead: list.head, payload: Data(text.utf8))
    }

    /// `count` envelopes from the Mac, in one chain.
    func chain(_ count: Int, _ text: String) throws -> [(envelope: SyncEnvelope, checkpoint: SyncCheckpoint)] {
        var out: [(envelope: SyncEnvelope, checkpoint: SyncCheckpoint)] = []
        for index in 0..<count {
            out.append(try EnvelopeAuthor.seal(record("\(text) \(index)"), accountID: accountID, identity: mac, epoch: epoch, after: out.last?.checkpoint))
        }
        return out
    }

    func read(_ envelope: SyncEnvelope, after checkpoint: SyncCheckpoint?, in list: VerifiedDeviceList) -> EnvelopeReading {
        EnvelopeReader.read(envelope, accountID: accountID, list: list, checkpoint: checkpoint) { $0 == 1 ? epoch : nil }
    }

    func revoked(through position: SyncCheckpoint) throws -> VerifiedDeviceList {
        try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: position.deviceSeq, lastAcceptedEnvelopeHash: position.envelopeHash,
                                          in: list, signer: .device(phone)).list
    }

    /// The phone verified the Mac's three envelopes and removed it there. A
    /// device that had verified only the first is then shown a second and
    /// third the Mac signed after its removal: held, then refused at the
    /// cutoff. The real ones are held and then accepted.
    @Test func onlyTheChainTheRevocationKeptReachesTheCutoff() throws {
        let real = try chain(3, "Real")
        let list = try revoked(through: real[2].checkpoint)
        #expect(list.revoked[mac.deviceID]?.cutoff == real[2].checkpoint)

        // Signed by the removed Mac after its removal, continuing from the first.
        var forged = [real[0]]
        for index in 1...2 {
            forged.append(try EnvelopeAuthor.seal(record("Forged \(index)"), accountID: accountID, identity: mac, epoch: epoch, after: forged.last?.checkpoint))
        }
        guard case .held(_, let heldAt) = read(forged[1].envelope, after: real[0].checkpoint, in: list) else {
            Issue.record("Below the cutoff, a removed device's envelope is held, not applied")
            return
        }
        #expect(read(forged[2].envelope, after: heldAt, in: list) == .rejected(.notTheCutoffEnvelope))

        // The real chain: held, then accepted at the cutoff.
        guard case .held = read(real[1].envelope, after: real[0].checkpoint, in: list) else {
            Issue.record("Held until the cutoff")
            return
        }
        guard case .record(_, let checkpoint) = read(real[2].envelope, after: real[1].checkpoint, in: list) else {
            Issue.record("The cutoff envelope is accepted")
            return
        }
        #expect(checkpoint == real[2].checkpoint)
    }

    /// A reader with no position for the Mac (paired later, say) holds even
    /// the first envelope.
    @Test func aReaderStartingFromScratchHoldsFromTheFirst() throws {
        let real = try chain(2, "Real")
        let list = try revoked(through: real[1].checkpoint)
        guard case .held = read(real[0].envelope, after: nil, in: list) else {
            Issue.record("Held")
            return
        }
        let forgedFirst = try EnvelopeAuthor.seal(record("Forged"), accountID: accountID, identity: mac, epoch: epoch, after: nil)
        let forgedSecond = try EnvelopeAuthor.seal(record("Forged again"), accountID: accountID, identity: mac, epoch: epoch, after: forgedFirst.checkpoint)
        #expect(read(forgedSecond.envelope, after: forgedFirst.checkpoint, in: list) == .rejected(.notTheCutoffEnvelope))
        // Past the cutoff: refused as before.
        let later = try EnvelopeAuthor.seal(record("Later"), accountID: accountID, identity: mac, epoch: epoch, after: real[1].checkpoint)
        #expect(read(later.envelope, after: real[1].checkpoint, in: list) == .rejected(.afterRevocation))
    }

    /// The hash is signed: the server can't swap it for the hash of an
    /// envelope it prefers.
    @Test func theCutoffHashIsSigned() throws {
        let real = try chain(1, "Real")
        let entry = try DeviceListAuthor.revokeDevice(mac.deviceID, lastAcceptedDeviceSeq: 1, lastAcceptedEnvelopeHash: real[0].checkpoint.envelopeHash,
                                                      in: list, signer: .device(phone)).entry
        let swapped = DeviceListEntry(
            seq: entry.seq, prevEntryHash: entry.prevEntryHash, action: .revokeDevice, subjectDeviceID: entry.subjectDeviceID,
            revokedAfterDeviceSeq: 1, revokedAfterEnvelopeHash: Data(repeating: 9, count: 32),
            signerDeviceID: entry.signerDeviceID, timestamp: entry.timestamp, signature: entry.signature
        )
        var copy = list
        #expect(throws: DeviceListError.badSignature(seq: 3)) { try copy.append(swapped) }
        try copy.append(entry)
    }

    /// A revocation must name its cutoff envelope: 32 bytes, zero exactly
    /// when nothing is kept.
    @Test func aRevocationWithoutAProperHashIsRefused() throws {
        let phoneSigner = DeviceListSigner.device(phone)
        for (seq, hash) in [(UInt64(3), Data?.none), (3, SyncCheckpoint.genesisHash), (0, Data(repeating: 1, count: 32)), (3, Data(repeating: 1, count: 31))] {
            let unsigned = DeviceListEntry(
                seq: 3, prevEntryHash: list.head.entryHash, action: .revokeDevice, subjectDeviceID: mac.deviceID,
                revokedAfterDeviceSeq: seq, revokedAfterEnvelopeHash: hash,
                signerDeviceID: phone.deviceID, timestamp: DeviceListEntry.wholeMilliseconds(.now), signature: Data()
            )
            let key = try #require(phoneSigner.membershipKey)
            let entry = unsigned.signed(try key.signature(for: unsigned.signedContent(accountID: accountID)))
            var copy = list
            #expect(throws: DeviceListError.invalidEntry(seq: 3)) { try copy.append(entry) }
        }
    }
}
