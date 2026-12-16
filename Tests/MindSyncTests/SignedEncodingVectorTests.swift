// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto
@testable import MindSync

/// Every signed encoding from fixed inputs, pinned by its SHA-256 (external
/// review, MC-037). Signatures and hashes already made depend on these exact
/// bytes, so a change to field order, a label, a length prefix or an
/// integer's width must fail here rather than quietly split devices running
/// different versions. Pinned from the formats as they stood in December
/// 2026; never update one to make a test pass.
struct SignedEncodingVectorTests {
    static let account = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    static let deviceA = UUID(uuidString: "aaaaaaaa-0000-0000-0000-000000000001")!
    static let deviceB = UUID(uuidString: "bbbbbbbb-0000-0000-0000-000000000002")!
    static let time = Date(timeIntervalSince1970: 1_800_000_000)
    static func bytes(_ value: UInt8, _ count: Int) -> Data { Data(repeating: value, count: count) }

    func digest(_ data: Data) -> String {
        Data(SHA256.hash(data: data)).map { String(format: "%02x", $0) }.joined()
    }

    @Test func deviceListEntries() {
        let add = DeviceListEntry(
            seq: 2, prevEntryHash: Self.bytes(1, 32), action: .addDevice, subjectDeviceID: Self.deviceB,
            subjectSigningPublicKey: Self.bytes(2, 33), subjectKeyAgreementPublicKey: Self.bytes(3, 33),
            subjectPostQuantumSigningPublicKey: Self.bytes(4, 64), subjectEnvelopePublicKey: Self.bytes(5, 64),
            subjectMembershipSigningPublicKey: Self.bytes(6, 33), subjectMembershipPostQuantumSigningPublicKey: Self.bytes(7, 64),
            signerDeviceID: Self.deviceA, timestamp: Self.time, encryptedDetails: Self.bytes(8, 40), signature: Data()
        )
        #expect(digest(add.signedContent(accountID: Self.account)) == "7fa86294ee166d3ca8052fc28a525e5291b4e33cbced1d6e5a591dc8b46842f6")

        let revoke = DeviceListEntry(
            seq: 3, prevEntryHash: Self.bytes(9, 32), action: .revokeDevice, subjectDeviceID: Self.deviceB,
            revokedAfterDeviceSeq: 7, revokedAfterEnvelopeHash: Self.bytes(10, 32),
            signerDeviceID: Self.deviceA, timestamp: Self.time, signature: Data()
        )
        #expect(digest(revoke.signedContent(accountID: Self.account)) == "3e1f34c5ef3298d164ba0c814cdb47706675bd9da4214bb2caf6b62e2f942c64")

        let rotate = DeviceListEntry(
            seq: 4, prevEntryHash: Self.bytes(11, 32), action: .rotateEpoch, epochNumber: 2,
            epochCommitment: Self.bytes(12, 32), sessionKeyCommitment: Self.bytes(13, 32),
            signerDeviceID: Self.deviceA, timestamp: Self.time, signature: Data()
        )
        #expect(digest(rotate.signedContent(accountID: Self.account)) == "53251ffda720321cfea088771a461bfd95310795e319dd25b7a2c56a8557f499")

        let recovery = DeviceListEntry(
            seq: 5, prevEntryHash: Self.bytes(14, 32), action: .rotateRecovery,
            recoverySigningPublicKey: Self.bytes(15, 33), recoveryPostQuantumSigningPublicKey: Self.bytes(16, 64),
            signerDeviceID: Self.deviceA, timestamp: Self.time, signature: Data()
        )
        #expect(digest(recovery.signedContent(accountID: Self.account)) == "19c4ba0db071be7893607b71661e53ccefa2e344dab89ff68f8cae7ebedd8127")
        #expect(digest(recovery.recoveryProofContent(accountID: Self.account)) == "6461a8177aa996f3ac3396db569f8d03fc03620f6d574c955c6ebaff0f6e8472")
    }

    @Test func syncEnvelope() {
        let header = EnvelopeHeader(envelopeID: Self.deviceB, authorDeviceID: Self.deviceA, deviceSeq: 9,
                                    prevEnvelopeHash: Self.bytes(17, 32), keyEpoch: 3)
        let envelope = SyncEnvelope(header: header, ciphertext: Self.bytes(18, 100), signature: Data())
        #expect(digest(envelope.signedContent(accountID: Self.account)) == "40ad92c1ecbddc3372a04f351aaa82edeb1cc341fdd47db840b94c4c3d42f451")
    }

    @Test func checkpointAndCompaction() {
        let head = DeviceListHead(seq: 4, entryHash: Self.bytes(19, 32))
        let positions = [
            SyncCheckpoint(authorDeviceID: Self.deviceA, deviceSeq: 9, envelopeHash: Self.bytes(20, 32)),
            SyncCheckpoint(authorDeviceID: Self.deviceB, deviceSeq: 3, envelopeHash: Self.bytes(21, 32)),
        ]
        let checkpoint = CheckpointRecord(accountID: Self.account, signerDeviceID: Self.deviceA, deviceListHead: head,
                                          throughServerSeq: 40, positions: positions, signature: Data())
        #expect(digest(checkpoint.signedContent) == "d9893aaf9560119b682993571bf3bf626a350eae95b1e2044eb0e52c79144455")

        let compaction = CompactionRecord(accountID: Self.account, signerDeviceID: Self.deviceA, deviceListHead: head,
                                          retireBelowEpoch: 2, throughServerSeq: 40, anchors: positions, signature: Data())
        #expect(digest(compaction.signedContent) == "57025331477e9ebc5ac79c89c0101cfc7790b42b554c684ded5ae710af9a46a2")
        #expect(digest(compaction.statement) == "3500f5e4ca8375dc50b8b20350835c5db491ac9ac517a1fcb1097a88e1b2212d")
    }

    @Test func recoveryCertificateAndBackupMaker() {
        #expect(digest(RecoveryKeyCertificate.signedContent(accountID: Self.account, publicKey: Self.bytes(22, 1216))) == "617cabea92db0677d56d0abb109a750020fafded2857eb579b9a4adb3a2b5e2a")
        let header = Self.bytes(23, 200), body = Self.bytes(24, 300)
        #expect(digest(JournalBackup.makerSignedContent(header: header, version: 4, deviceID: Self.deviceA, body: body)) == "e1fd58a45b3891579d94e6841abadfb712f1bfac000922990e7446c7ba18e360")
        #expect(digest(JournalBackup.makerSignedContent(header: header, version: 5, deviceID: Self.deviceA, body: body)) == "be9fe08a6f20c5b272bebbe0f3ca45af1f398f12149b640b761809d1af4f4bf5")
    }
}
