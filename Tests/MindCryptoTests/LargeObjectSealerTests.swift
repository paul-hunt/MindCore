// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
@testable import MindCrypto
import Testing

/// Records too large for an envelope, as fixed-size chunks (SECURITY_DESIGN.md §7.7).
struct LargeObjectSealerTests {
    let account = UUID()
    let epoch = KeyEpoch.generate(number: 3)

    /// 2.5 chunks of text that isn't all zeros.
    func record(_ size: Int = LargeObjectSealer.chunkSize * 5 / 2) -> Data {
        Data((0..<size).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) })
    }

    @Test func aRecordRoundTripsInFixedSizeChunks() throws {
        let plaintext = record()
        let (pointer, chunks) = try LargeObjectSealer.seal(plaintext, accountID: account, epoch: epoch)
        #expect(chunks.count == 3 && pointer.chunkCount == 3 && pointer.length == plaintext.count && pointer.keyEpoch == 3)
        // Every chunk is the same size, the last one too: only the count shows.
        #expect(chunks.allSatisfy { $0.count == LargeObjectSealer.sealedChunkSize })
        #expect(chunks[0].range(of: plaintext.prefix(64)) == nil)
        // Another device with the same epoch (root key only, as background sync loads it).
        let background = KeyEpoch(number: 3, rootKey: SymmetricKey(data: epoch.rootKeyMaterial))
        #expect(try LargeObjectSealer.open(chunks, pointer: pointer, accountID: account, epoch: background) == plaintext)
        // A record of exactly one chunk, and one byte more.
        for size in [LargeObjectSealer.chunkSize, LargeObjectSealer.chunkSize + 1] {
            let data = record(size)
            let sealed = try LargeObjectSealer.seal(data, accountID: account, epoch: epoch)
            #expect(sealed.chunks.count == (size == LargeObjectSealer.chunkSize ? 1 : 2))
            #expect(try LargeObjectSealer.open(sealed.chunks, pointer: sealed.pointer, accountID: account, epoch: epoch) == data)
        }
        #expect(throws: MindCryptoError.plaintextTooLarge) { try LargeObjectSealer.seal(Data(count: LargeObjectSealer.maximumSize + 1), accountID: account, epoch: epoch) }
    }

    @Test func chunksCantBeReorderedSwappedDroppedOrAltered() throws {
        let (pointer, chunks) = try LargeObjectSealer.seal(record(), accountID: account, epoch: epoch)
        func refuses(_ chunks: [Data], pointer: LargeObjectPointer, account: UUID? = nil, epoch: KeyEpoch? = nil) {
            #expect(throws: MindCryptoError.invalidLargeObject) {
                try LargeObjectSealer.open(chunks, pointer: pointer, accountID: account ?? self.account, epoch: epoch ?? self.epoch)
            }
        }
        // Reordered.
        refuses([chunks[1], chunks[0], chunks[2]], pointer: pointer)
        // Dropped from the end, or one added.
        refuses(Array(chunks.prefix(2)), pointer: pointer)
        refuses(chunks + [chunks[2]], pointer: pointer)
        // A pointer that claims fewer chunks (and length) than were sealed.
        let shorter = LargeObjectPointer(objectID: pointer.objectID, keyEpoch: 3, chunkCount: 2, length: 2 * LargeObjectSealer.chunkSize, seed: pointer.seed, digest: pointer.digest)
        refuses(Array(chunks.prefix(2)), pointer: shorter)
        // One bit changed.
        var altered = chunks
        altered[1][500] ^= 0x01
        refuses(altered, pointer: pointer)
        // A chunk from another object of the same account and epoch.
        let other = try LargeObjectSealer.seal(record(), accountID: account, epoch: epoch)
        refuses([chunks[0], other.chunks[1], chunks[2]], pointer: pointer)
        // The same chunks under another object ID, account or epoch.
        let renamed = LargeObjectPointer(objectID: UUID(), keyEpoch: 3, chunkCount: 3, length: pointer.length, seed: pointer.seed, digest: pointer.digest)
        refuses(chunks, pointer: renamed)
        refuses(chunks, pointer: pointer, account: UUID())
        let rebadged = KeyEpoch(number: 3, rootKey: SymmetricKey(size: .bits256))
        refuses(chunks, pointer: pointer, epoch: rebadged)
        refuses(chunks, pointer: pointer, epoch: KeyEpoch.generate(number: 4))
        // Without the pointer's seed, the epoch key alone opens nothing.
        let reseeded = LargeObjectPointer(objectID: pointer.objectID, keyEpoch: 3, chunkCount: 3, length: pointer.length, seed: Data(count: 32), digest: pointer.digest)
        refuses(chunks, pointer: reseeded)
        // A wrong length or digest in the pointer.
        let longer = LargeObjectPointer(objectID: pointer.objectID, keyEpoch: 3, chunkCount: 3, length: pointer.length + 1, seed: pointer.seed, digest: pointer.digest)
        refuses(chunks, pointer: longer)
        let wrongDigest = LargeObjectPointer(objectID: pointer.objectID, keyEpoch: 3, chunkCount: 3, length: pointer.length, seed: pointer.seed, digest: Data(count: 32))
        refuses(chunks, pointer: wrongDigest)
        // Cut short.
        refuses([chunks[0], chunks[1], chunks[2].prefix(1000)], pointer: pointer)
    }
}
