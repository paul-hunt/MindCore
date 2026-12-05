// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Records too large for an envelope (design/LARGE_OBJECTS.md).
///
/// The record is encoded as usual and sealed as a large object
/// (`LargeObjectSealer`); the envelope then carries a small pointer record
/// of type `largeObject` in its place, signed and chained like any other.
/// The server sees one more small envelope and, separately, a number of
/// fixed-size chunks; it never learns which record they hold.
///
/// A reader that meets a pointer fetches the chunks it names and opens
/// them with `unwrap`. Older apps skip the pointer, as they skip any record
/// type they don't know.
public enum LargeObjectRecord {
    public static let recordType = "largeObject"
    public static let schemaVersion: UInt16 = 1

    /// The pointer record to seal in the record's place, and the chunks to
    /// upload before the envelope is pushed.
    public static func wrap(_ record: SyncRecord, objectID: UUID = UUID(), accountID: UUID, epoch: KeyEpoch) throws -> (pointer: SyncRecord, object: LargeObjectPointer, chunks: [Data]) {
        guard record.recordType != recordType else { throw MindCryptoError.invalidLargeObject }
        let sealed = try LargeObjectSealer.seal(try record.encoded(), objectID: objectID, accountID: accountID, epoch: epoch)
        let pointer = SyncRecord(
            recordType: recordType,
            recordID: objectID,
            schemaVersion: schemaVersion,
            deviceListHead: record.deviceListHead,
            payload: try SyncRecord.encoder.encode(sealed.pointer)
        )
        return (pointer, sealed.pointer, sealed.chunks)
    }

    /// The object a pointer record names. Throws `invalidLargeObject` if it
    /// isn't a well-formed pointer for the envelope's epoch.
    public static func pointer(in record: SyncRecord, keyEpoch: UInt32) throws -> LargeObjectPointer {
        guard record.recordType == recordType, record.schemaVersion == schemaVersion,
              let pointer = try? JSONDecoder().decode(LargeObjectPointer.self, from: record.payload),
              pointer.isWellFormed, pointer.keyEpoch == keyEpoch, pointer.objectID == record.recordID
        else { throw MindCryptoError.invalidLargeObject }
        return pointer
    }

    /// The record the chunks hold. It must have been written with the same
    /// device-list head as its pointer, and can't itself be a pointer.
    public static func unwrap(_ pointerRecord: SyncRecord, chunks: [Data], keyEpoch: UInt32, accountID: UUID, epoch: KeyEpoch) throws -> SyncRecord {
        let pointer = try pointer(in: pointerRecord, keyEpoch: keyEpoch)
        let plaintext = try LargeObjectSealer.open(chunks, pointer: pointer, accountID: accountID, epoch: epoch)
        guard let inner = try? SyncRecord.decode(plaintext), inner.recordType != recordType, inner.deviceListHead == pointerRecord.deviceListHead else {
            throw MindCryptoError.invalidLargeObject
        }
        return inner
    }
}
