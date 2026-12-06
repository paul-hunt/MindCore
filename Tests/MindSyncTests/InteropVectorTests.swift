// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Writes reference data for the sync server's tests, so the TypeScript port
/// is checked against what MindCore really produces. Runs only when
/// `MILLIMIND_INTEROP_OUT` names an output file:
///
///     MILLIMIND_INTEROP_OUT=../../../CloudFlareServer/test/vectors/swift-interop.json \
///         swift test --filter InteropVectorTests
struct InteropVectorTests {
    @Test(.enabled(if: ProcessInfo.processInfo.environment["MILLIMIND_INTEROP_OUT"] != nil))
    func writeVectors() throws {
        let path = try #require(ProcessInfo.processInfo.environment["MILLIMIND_INTEROP_OUT"])
        let accountID = UUID()
        let a = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let b = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let c = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let recovery = HybridSigningKey(classical: try .generate(preferSecureEnclave: false), postQuantum: try .generate(preferSecureEnclave: false))
        let newRecovery = HybridSigningKey(classical: try .generate(preferSecureEnclave: false), postQuantum: try .generate(preferSecureEnclave: false))
        let epoch1 = KeyEpoch.generate(number: 1)

        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: a, recoverySigningKey: recovery, epoch: epoch1, details: DeviceDetails(name: "Mac", model: "Mac"))
        let addB = try DeviceListAuthor.addDevice(b.publicKeys, details: DeviceDetails(name: "iPhone", model: "iPhone"), epoch: epoch1, to: genesis.list, signer: .device(a))
        let revokeB = try DeviceListAuthor.revokeDevice(b.deviceID, lastAcceptedDeviceSeq: 7, lastAcceptedEnvelopeHash: Data(repeating: 7, count: 32), in: addB.list, signer: .device(a))
        let rotate = try DeviceListAuthor.rotateEpoch(to: .generate(number: 2), in: revokeB.list, signer: .device(a))
        let addC = try DeviceListAuthor.addDevice(c.publicKeys, details: nil, epoch: epoch1, to: rotate.list, signer: .recovery(recovery))
        let rotateRecovery = try DeviceListAuthor.rotateRecovery(to: newRecovery, in: addC.list, signer: .device(c))
        let entries = [genesis.entry, addB.entry, revokeB.entry, rotate.entry, addC.entry, rotateRecovery.entry]

        // Two envelopes in A's chain.
        let first = try envelope(seq: 1, prev: SyncCheckpoint.genesisHash, author: a, accountID: accountID, body: "first")
        let second = try envelope(seq: 2, prev: first.hash(accountID: accountID), author: a, accountID: accountID, body: "second")

        let vectors = Vectors(
            accountID: accountID,
            entries: entries,
            entryHashes: entries.map { $0.hash(accountID: accountID) },
            signedContent: entries.map { $0.signedContent(accountID: accountID) },
            envelopes: [first, second],
            envelopeHashes: [first.hash(accountID: accountID), second.hash(accountID: accountID)],
            keyEnvelope: try KeyEnvelope.seal(epoch1, accountID: accountID, to: b.publicKeys),
            compaction: try CompactionRecord.make(
                retireBelowEpoch: 2, throughServerSeq: 9,
                anchors: [
                    SyncCheckpoint(authorDeviceID: a.deviceID, deviceSeq: 2, envelopeHash: second.hash(accountID: accountID)),
                    SyncCheckpoint(authorDeviceID: b.deviceID, deviceSeq: 7, envelopeHash: Data(repeating: 7, count: 32)),
                ],
                list: rotateRecovery.list, identity: a
            )
        )
        let compaction = vectors.compaction
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(vectors).write(to: URL(fileURLWithPath: path))
        #expect(compaction.isValid(in: rotateRecovery.list))
    }

    func envelope(seq: UInt64, prev: Data, author: DeviceIdentity, accountID: UUID, body: String) throws -> SyncEnvelope {
        let header = EnvelopeHeader(authorDeviceID: author.deviceID, deviceSeq: seq, prevEnvelopeHash: prev, keyEpoch: 1)
        let ciphertext = try EnvelopeSealer.seal(Data(body.utf8), header: header, accountID: accountID, using: KeyEpoch.generate(number: 1).key(for: .journalRecords))
        let unsigned = SyncEnvelope(header: header, ciphertext: ciphertext, signature: Data())
        return SyncEnvelope(header: header, ciphertext: ciphertext, signature: try author.signingKey.signature(for: unsigned.signedContent(accountID: accountID)))
    }

    struct Vectors: Encodable {
        let accountID: UUID
        let entries: [DeviceListEntry]
        let entryHashes: [Data]
        let signedContent: [Data]
        let envelopes: [SyncEnvelope]
        let envelopeHashes: [Data]
        let keyEnvelope: KeyEnvelope
        let compaction: CompactionRecord
    }
}
