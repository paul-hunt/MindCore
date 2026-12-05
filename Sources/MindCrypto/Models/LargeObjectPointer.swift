// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// What an envelope carries in place of a record too large for it
/// (design/LARGE_OBJECTS.md): enough to fetch the record's chunks from the
/// sync service and open them. It travels only inside an envelope, so it is
/// encrypted under the epoch's journal-records key and signed by its author.
///
/// The seed is fresh for each object and known only to devices that can
/// open the envelope, so holding the epoch key alone isn't enough to make
/// chunks that open; the digest covers the whole record as sealed.
public struct LargeObjectPointer: Sendable, Hashable, Codable {
    /// Random, never reused; the name the chunks are stored under.
    public let objectID: UUID
    /// The epoch the chunks are sealed under: always the envelope's own.
    public let keyEpoch: UInt32
    public let chunkCount: Int
    /// The record's length in bytes, before the last chunk's padding.
    public let length: Int
    /// 32 random bytes mixed into the object's key.
    public let seed: Data
    /// SHA-256 of the record.
    public let digest: Data

    public init(objectID: UUID, keyEpoch: UInt32, chunkCount: Int, length: Int, seed: Data, digest: Data) {
        self.objectID = objectID
        self.keyEpoch = keyEpoch
        self.chunkCount = chunkCount
        self.length = length
        self.seed = seed
        self.digest = digest
    }

    /// Whether its sizes agree with each other and the format's limits.
    public var isWellFormed: Bool {
        seed.count == 32 && digest.count == 32
            && length > 0 && length <= LargeObjectSealer.maximumSize
            && chunkCount == (length + LargeObjectSealer.chunkSize - 1) / LargeObjectSealer.chunkSize
    }
}
