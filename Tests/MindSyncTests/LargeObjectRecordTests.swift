// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// A record too large for an envelope travels as a signed pointer and
/// chunks (design/LARGE_OBJECTS.md).
struct LargeObjectRecordTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let mac: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    let list: VerifiedDeviceList

    init() throws {
        phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: RecoverySecret.generate().hybridSigningPublicKey, epoch: epoch)
        list = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone)).list
    }

    @Test func aLongEntryTravelsAsASignedPointerAndChunks() throws {
        let text = String(repeating: "A long day, written out in full. ", count: 60_000)
        let entry = SyncRecord(recordType: "journalEntry", recordID: UUID(), schemaVersion: 1, deviceListHead: list.head, payload: Data(text.utf8))
        let wrapped = try LargeObjectRecord.wrap(entry, accountID: accountID, epoch: epoch)
        #expect(wrapped.chunks.count == wrapped.object.chunkCount && wrapped.chunks.count >= 2)

        // The pointer is small and goes in an ordinary envelope.
        let sealed = try EnvelopeAuthor.seal(wrapped.pointer, accountID: accountID, identity: phone, epoch: epoch, after: nil)
        #expect(sealed.envelope.ciphertext.count <= 2 * 1024 + 28)
        guard case .record(let pointer, _) = EnvelopeReader.read(sealed.envelope, accountID: accountID, list: list, checkpoint: nil, epoch: { _ in epoch }) else {
            Issue.record("The pointer didn't read")
            return
        }
        #expect(pointer.recordType == LargeObjectRecord.recordType && pointer.recordID == wrapped.object.objectID)
        let opened = try LargeObjectRecord.unwrap(pointer, chunks: wrapped.chunks, keyEpoch: sealed.envelope.header.keyEpoch, accountID: accountID, epoch: epoch)
        #expect(opened == entry)

        // The chunks of another object, or the pointer moved to another epoch, don't open.
        let other = try LargeObjectRecord.wrap(entry, accountID: accountID, epoch: epoch)
        #expect(throws: MindCryptoError.invalidLargeObject) { try LargeObjectRecord.unwrap(pointer, chunks: other.chunks, keyEpoch: 1, accountID: accountID, epoch: epoch) }
        #expect(throws: MindCryptoError.invalidLargeObject) { try LargeObjectRecord.unwrap(pointer, chunks: wrapped.chunks, keyEpoch: 2, accountID: accountID, epoch: epoch) }
        // A pointer can't point to a pointer.
        #expect(throws: MindCryptoError.invalidLargeObject) { try LargeObjectRecord.wrap(wrapped.pointer, accountID: accountID, epoch: epoch) }
    }
}
