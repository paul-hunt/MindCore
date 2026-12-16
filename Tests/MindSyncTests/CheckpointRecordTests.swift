// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Signed checkpoints and what they prove (SECURITY_DESIGN.md §8).
struct CheckpointRecordTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let mac: DeviceIdentity
    let iPad: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    /// genesis(phone) → add(mac) → add(iPad).
    let list: VerifiedDeviceList

    init() throws {
        phone = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        iPad = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: try HybridSigningKey.generateForTests(), epoch: epoch)
        let withMac = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone))
        list = try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch, to: withMac.list, signer: .device(phone)).list
    }

    func position(_ device: DeviceIdentity, _ seq: UInt64, hash: UInt8? = nil) -> SyncCheckpoint {
        SyncCheckpoint(authorDeviceID: device.deviceID, deviceSeq: seq, envelopeHash: Data(repeating: hash ?? UInt8(seq), count: 32))
    }

    /// The header of the signer's envelope that follows `own`.
    func header(after own: SyncCheckpoint?, by device: DeviceIdentity) -> EnvelopeHeader {
        EnvelopeHeader(authorDeviceID: device.deviceID, deviceSeq: (own?.deviceSeq ?? 0) + 1, prevEnvelopeHash: own?.envelopeHash ?? SyncCheckpoint.genesisHash, keyEpoch: 1)
    }

    @Test func aTrustedDevicesCheckpointVerifiesAndSurvivesTheRecord() throws {
        let own = position(mac, 4)
        let record = try CheckpointRecord.make(throughServerSeq: 30, positions: [position(phone, 9), own], list: list, identity: mac)
        #expect(record.isValid(in: list, header: header(after: own, by: mac)))
        #expect(record.positions.map(\.authorDeviceID) == record.positions.map(\.authorDeviceID).sorted { $0.uuidString < $1.uuidString })
        // Carried as an ordinary record and read back.
        let decoded = try CheckpointRecord.decode(record.payload())
        #expect(decoded == record && decoded.isValid(in: list, header: header(after: own, by: mac)))
        // A device's first envelope can carry one too, with no position of its own.
        let first = try CheckpointRecord.make(throughServerSeq: 30, positions: [position(phone, 9)], list: list, identity: iPad)
        #expect(first.isValid(in: list, header: header(after: nil, by: iPad)))
    }

    @Test func alteredMisplacedOrUntrustedCheckpointsAreRefused() throws {
        let own = position(mac, 4)
        let record = try CheckpointRecord.make(throughServerSeq: 30, positions: [position(phone, 9), own], list: list, identity: mac)
        let next = header(after: own, by: mac)
        func altered(through: UInt64? = nil, positions: [SyncCheckpoint]? = nil, signer: UUID? = nil, signature: Data? = nil) -> CheckpointRecord {
            CheckpointRecord(accountID: record.accountID, signerDeviceID: signer ?? record.signerDeviceID, deviceListHead: record.deviceListHead,
                             throughServerSeq: through ?? record.throughServerSeq, positions: positions ?? record.positions, signature: signature ?? record.signature)
        }
        #expect(!altered(through: 31).isValid(in: list, header: next))
        #expect(!altered(positions: [position(phone, 10), own].sorted { $0.authorDeviceID.uuidString < $1.authorDeviceID.uuidString }).isValid(in: list, header: next))
        #expect(!altered(positions: [own]).isValid(in: list, header: next))

        // Each half of the hybrid signature has to hold.
        var classicalBroken = record.signature
        classicalBroken[classicalBroken.startIndex] ^= 1
        #expect(!altered(signature: classicalBroken).isValid(in: list, header: next))
        var postQuantumBroken = record.signature
        postQuantumBroken[postQuantumBroken.endIndex - 1] ^= 1
        #expect(!altered(signature: postQuantumBroken).isValid(in: list, header: next))

        // Carried in someone else's envelope, or not where the signer's chain is.
        #expect(!record.isValid(in: list, header: header(after: position(phone, 9), by: phone)))
        #expect(!record.isValid(in: list, header: header(after: position(mac, 5), by: mac)))
        #expect(!record.isValid(in: list, header: header(after: nil, by: mac)))
        // Another account's list.
        let other = try DeviceListAuthor.genesis(accountID: UUID(), identity: mac, recoverySigningKey: try HybridSigningKey.generateForTests(), epoch: epoch).list
        #expect(!record.isValid(in: other, header: next))
    }

    @Test func aRemovedDevicesCheckpointCountsOnlyFromBeforeItsRemoval() throws {
        let own = position(iPad, 2)
        let before = try CheckpointRecord.make(throughServerSeq: 12, positions: [own], list: list, identity: iPad)
        let revoked = try DeviceListAuthor.revokeDevice(iPad.deviceID, lastAcceptedDeviceSeq: 3, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: list, signer: .device(phone)).list
        #expect(before.isValid(in: revoked, header: header(after: own, by: iPad)))
        let after = try CheckpointRecord.make(throughServerSeq: 12, positions: [own], list: revoked, identity: iPad)
        #expect(!after.isValid(in: revoked, header: header(after: own, by: iPad)))
    }

    /// Security review 2026-12, finding 8: the removed iPad signs a new
    /// checkpoint later, naming the head from before its removal, and puts
    /// it in an envelope past its cutoff. The old head alone used to pass.
    @Test func aRemovedDevicesCheckpointNamingAnOldHeadPastItsCutoffIsRefused() throws {
        let own = position(iPad, 7)
        let late = try CheckpointRecord.make(throughServerSeq: 500, positions: [own, position(phone, 40)], list: list, identity: iPad)
        let revoked = try DeviceListAuthor.revokeDevice(iPad.deviceID, lastAcceptedDeviceSeq: 3, lastAcceptedEnvelopeHash: Data(repeating: 3, count: 32), in: list, signer: .device(phone)).list
        #expect(late.deviceListHead.seq < (revoked.revoked[iPad.deviceID]?.revokedAtSeq ?? 0))
        #expect(!late.isValid(in: revoked, header: header(after: own, by: iPad)))
        // Still fine while the iPad is trusted.
        #expect(late.isValid(in: list, header: header(after: own, by: iPad)))
    }

    // MARK: Audit

    @Test func aPositionVerifiedDifferentlyIsAFork() {
        #expect(CheckpointAudit.contradicts(position(phone, 5, hash: 1), verified: position(phone, 5, hash: 2)))
        #expect(!CheckpointAudit.contradicts(position(phone, 5), verified: position(phone, 5)))
        // Different positions can't be compared.
        #expect(!CheckpointAudit.contradicts(position(phone, 5, hash: 1), verified: position(phone, 6, hash: 2)))
        #expect(!CheckpointAudit.contradicts(position(phone, 5), verified: nil))
    }

    @Test func aChainAnotherDeviceVerifiedFurtherIsBeingWithheld() throws {
        let mine = [phone.deviceID: position(phone, 5), mac.deviceID: position(mac, 3)]
        // The iPad has seen the phone at 7: the server is keeping 6 and 7 from this Mac.
        #expect(CheckpointAudit.withheldAuthors(claims: [position(phone, 7), position(mac, 3)], positions: mine, list: list, selfID: mac.deviceID) == [phone.deviceID])
        // Behind or level is fine, and the Mac's own chain isn't judged here.
        #expect(CheckpointAudit.withheldAuthors(claims: [position(phone, 5), position(phone, 2), position(mac, 9)], positions: mine, list: list, selfID: mac.deviceID).isEmpty)
        // An author this device has never seen anything from.
        #expect(CheckpointAudit.withheldAuthors(claims: [position(iPad, 1)], positions: mine, list: list, selfID: mac.deviceID) == [iPad.deviceID])
        // A removed author counts only up to its cutoff.
        let revoked = try DeviceListAuthor.revokeDevice(phone.deviceID, lastAcceptedDeviceSeq: 5, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: list, signer: .device(mac)).list
        #expect(CheckpointAudit.withheldAuthors(claims: [position(phone, 7)], positions: mine, list: revoked, selfID: mac.deviceID).isEmpty)
        // MC-023: an author the list never held is no one's chain to withhold.
        let stranger = SyncCheckpoint(authorDeviceID: UUID(), deviceSeq: 4, envelopeHash: Data(repeating: 1, count: 32))
        #expect(CheckpointAudit.withheldAuthors(claims: [stranger], positions: mine, list: list, selfID: mac.deviceID).isEmpty)
    }

    @Test func anEnvelopeStoredBeforeTheSignersCursorButUnseenWasWithheld() {
        // The phone's 6th envelope was stored at 20; the Mac had pulled through 25 but saw only 5.
        #expect(CheckpointAudit.wasWithheld(claimedSeq: 5, throughServerSeq: 25, nextServerSeq: 20))
        // Stored after the Mac's pull: not yet seen, not withheld.
        #expect(!CheckpointAudit.wasWithheld(claimedSeq: 5, throughServerSeq: 25, nextServerSeq: 26))
        // Not known (written before this device kept receipts).
        #expect(!CheckpointAudit.wasWithheld(claimedSeq: 5, throughServerSeq: 25, nextServerSeq: nil))
    }
}
