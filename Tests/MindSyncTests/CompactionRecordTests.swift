// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Compaction after history re-encryption (SECURITY_DESIGN.md §7.6).
struct CompactionRecordTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let iPad: DeviceIdentity
    let recovery: HybridSigningKey

    init() throws {
        phone = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        iPad = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        recovery = try .generateForTests()
    }

    /// genesis(phone) → add(iPad) → revoke(iPad) → rotate to 2.
    func afterRemoval() throws -> (beforeRotation: VerifiedDeviceList, list: VerifiedDeviceList) {
        let epoch1 = KeyEpoch.generate(number: 1)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: recovery, epoch: epoch1, details: nil)
        let add = try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch1, to: genesis.list, signer: .device(phone))
        // Kept through position 3, whose hash `anchor(iPad, 3)` names.
        let revoke = try DeviceListAuthor.revokeDevice(iPad.deviceID, lastAcceptedDeviceSeq: 3, lastAcceptedEnvelopeHash: Data(repeating: 3, count: 32), in: add.list, signer: .device(phone))
        let rotate = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: revoke.list, signer: .device(phone))
        return (add.list, rotate.list)
    }

    func anchor(_ device: DeviceIdentity, _ seq: UInt64) -> SyncCheckpoint {
        SyncCheckpoint(authorDeviceID: device.deviceID, deviceSeq: seq, envelopeHash: Data(repeating: UInt8(seq), count: 32))
    }

    @Test func aTrustedDevicesCompactionVerifiesAndSurvivesJSON() throws {
        let (_, list) = try afterRemoval()
        let record = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [anchor(iPad, 3), anchor(phone, 12)], list: list, identity: phone)
        #expect(record.isValid(in: list))
        let decoded = try JSONDecoder().decode(CompactionRecord.self, from: JSONEncoder().encode(record))
        #expect(decoded == record && decoded.isValid(in: list))
        #expect(record.anchors.map(\.authorDeviceID) == record.anchors.map(\.authorDeviceID).sorted { $0.uuidString < $1.uuidString })
    }

    @Test func alteredOrUntrustedCompactionsAreRefused() throws {
        let (beforeRotation, list) = try afterRemoval()
        let record = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [anchor(phone, 12)], list: list, identity: phone)
        func altered(through: UInt64? = nil, anchors: [SyncCheckpoint]? = nil, retire: UInt32? = nil) -> CompactionRecord {
            CompactionRecord(accountID: record.accountID, signerDeviceID: record.signerDeviceID, deviceListHead: record.deviceListHead,
                             retireBelowEpoch: retire ?? record.retireBelowEpoch, throughServerSeq: through ?? record.throughServerSeq,
                             anchors: anchors ?? record.anchors, signature: record.signature)
        }
        #expect(!altered(through: 41).isValid(in: list))
        #expect(!altered(anchors: [anchor(phone, 13)]).isValid(in: list))
        #expect(!altered(anchors: []).isValid(in: list))

        // The removed iPad can't make one now.
        #expect(try !CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [], list: list, identity: iPad).isValid(in: list))
        // Only an epoch the list has rotated to, never the first.
        #expect(try !CompactionRecord.make(retireBelowEpoch: 3, throughServerSeq: 40, anchors: [], list: list, identity: phone).isValid(in: list))
        #expect(try !CompactionRecord.make(retireBelowEpoch: 1, throughServerSeq: 40, anchors: [], list: list, identity: phone).isValid(in: list))
        // Not one signed before the rotation it claims.
        #expect(try !CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [], list: beforeRotation, identity: phone).isValid(in: list))
        // Not for another account.
        let other = CompactionRecord(accountID: UUID(), signerDeviceID: record.signerDeviceID, deviceListHead: record.deviceListHead, retireBelowEpoch: 2,
                                     throughServerSeq: 40, anchors: record.anchors, signature: record.signature)
        #expect(!other.isValid(in: list))
    }

    /// Security review 2026-12, finding 3: an anchor at position 0 would
    /// start a chain where none starts; even signed, the compaction is invalid.
    @Test func anAnchorAtPositionZeroIsRefused() throws {
        let (_, list) = try afterRemoval()
        #expect(try !CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [anchor(iPad, 0)], list: list, identity: phone).isValid(in: list))
        let shortHash = SyncCheckpoint(authorDeviceID: iPad.deviceID, deviceSeq: 3, envelopeHash: Data(count: 4))
        #expect(try !CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [shortHash], list: list, identity: phone).isValid(in: list))
    }

    /// Security review 2026-12, finding 8: a removed device signs a new
    /// compaction naming a head from before its removal, with anchors of
    /// its choosing. It used to check out (the head was before the
    /// revocation); only a device trusted now may sign one.
    @Test func aRemovedDevicesCompactionNamingAnOldHeadIsRefused() throws {
        let epoch1 = KeyEpoch.generate(number: 1)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: recovery, epoch: epoch1, details: nil)
        let add = try DeviceListAuthor.addDevice(iPad.publicKeys, details: nil, epoch: epoch1, to: genesis.list, signer: .device(phone))
        let rotated = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: add.list, signer: .device(phone))
        let revoke = try DeviceListAuthor.revokeDevice(iPad.deviceID, lastAcceptedDeviceSeq: 3, lastAcceptedEnvelopeHash: Data(repeating: 3, count: 32), in: rotated.list, signer: .device(phone))
        let list = try DeviceListAuthor.rotateEpoch(to: .generate(number: 3), in: revoke.list, signer: .device(phone)).list

        // Signed after its removal, against the list from while it was trusted.
        let late = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 900, anchors: [anchor(phone, 80)], list: rotated.list, identity: iPad)
        #expect(late.deviceListHead.seq < (list.revoked[iPad.deviceID]?.revokedAtSeq ?? 0))
        #expect(!late.isValid(in: list))
        // While the iPad was trusted, the same record checked out.
        #expect(late.isValid(in: rotated.list))

        // A device that verified it then can sign the same compaction again.
        let again = try late.resigned(by: phone, list: list, vouchedStatement: late.statement)
        #expect(again.isValid(in: list) && again.signerDeviceID == phone.deviceID)
        #expect(again.statement == late.statement)
        #expect(again.anchors == late.anchors && again.throughServerSeq == late.throughServerSeq && again.retireBelowEpoch == late.retireBelowEpoch)
        // Any change to what it says changes the statement.
        let other = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 901, anchors: [anchor(phone, 80)], list: list, identity: phone)
        #expect(other.statement != late.statement)
    }

    /// External review MC-029: only the compaction this device vouched for
    /// is signed again, and only by a device the list trusts.
    @Test func onlyTheVouchedCompactionIsSignedAgain() throws {
        let (_, list) = try afterRemoval()
        let vouched = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: [anchor(phone, 12)], list: list, identity: phone)
        let other = try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 41, anchors: [anchor(phone, 12)], list: list, identity: phone)
        #expect(throws: MindSyncError.notVouched) { try other.resigned(by: phone, list: list, vouchedStatement: vouched.statement) }
        // The removed iPad can't sign it again either.
        #expect(throws: MindSyncError.notVouched) { try vouched.resigned(by: iPad, list: list, vouchedStatement: vouched.statement) }
        // Nor one that wouldn't check out: epoch 3 isn't in the list.
        let ahead = try CompactionRecord.make(retireBelowEpoch: 3, throughServerSeq: 40, anchors: [], list: list, identity: phone)
        #expect(throws: MindSyncError.notVouched) { try ahead.resigned(by: phone, list: list, vouchedStatement: ahead.statement) }
        #expect(try vouched.resigned(by: phone, list: list, vouchedStatement: vouched.statement).isValid(in: list))
    }

    /// External review MC-033: every anchor is a listed device's, and a
    /// removed device's lies no later than the envelope its removal kept.
    @Test func anchorsBelongToTheListsDevices() throws {
        let (_, list) = try afterRemoval()
        func valid(_ anchors: [SyncCheckpoint]) throws -> Bool {
            try CompactionRecord.make(retireBelowEpoch: 2, throughServerSeq: 40, anchors: anchors, list: list, identity: phone).isValid(in: list)
        }
        let stranger = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(try !valid([anchor(stranger, 2)]))
        // The iPad's removal kept position 3, with that hash.
        #expect(try valid([anchor(iPad, 2), anchor(phone, 12)]))
        #expect(try valid([anchor(iPad, 3)]))
        #expect(try !valid([anchor(iPad, 4)]))
        #expect(try !valid([SyncCheckpoint(authorDeviceID: iPad.deviceID, deviceSeq: 3, envelopeHash: Data(repeating: 9, count: 32))]))
    }
}
