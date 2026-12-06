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
        let revoke = try DeviceListAuthor.revokeDevice(iPad.deviceID, lastAcceptedDeviceSeq: 3, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: add.list, signer: .device(phone))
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
}
