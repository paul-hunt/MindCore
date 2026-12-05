// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Seals a record too large for an envelope as fixed-size encrypted chunks
/// (PROJECT.md §6.2, "R2 objects are split into fixed-size encrypted
/// chunks"; design/LARGE_OBJECTS.md).
///
/// - **Key.** HKDF-SHA256 from the epoch's large-objects key, salted with
///   the object's random seed, with the account, object ID and epoch in
///   the info. A new key for every object; gone with the epoch's keys.
/// - **Chunks.** The record is cut into `chunkSize` pieces, the last padded
///   with zeros, so every chunk is exactly `sealedChunkSize` bytes and the
///   server learns only how many there are. Each is AES-256-GCM with a
///   random nonce, and the account, object ID, epoch, its index and the
///   chunk count bound in as associated data: a chunk can't be moved to
///   another position, object, epoch or account, and dropping or adding
///   chunks fails.
/// - **Whole.** After opening, the padding must be zeros and the record must
///   match the pointer's SHA-256 digest.
public enum LargeObjectSealer {
    /// Plaintext bytes per chunk (1 MiB).
    public static let chunkSize = 1024 * 1024
    /// A format byte, the nonce, a chunk and the tag.
    public static let sealedChunkSize = 1 + 12 + chunkSize + 16
    /// The most chunks in one object.
    public static let maximumChunks = 32
    /// The largest record a large object holds (32 MiB).
    public static let maximumSize = chunkSize * maximumChunks

    static let format: UInt8 = 1
    static let keyDomain = Data("milliMind.v1.large-object-key".utf8)
    static let chunkDomain = Data("milliMind.v1.large-object-chunk".utf8)

    /// Seals `plaintext` as a new object under `epoch`.
    public static func seal(_ plaintext: Data, objectID: UUID = UUID(), accountID: UUID, epoch: KeyEpoch) throws -> (pointer: LargeObjectPointer, chunks: [Data]) {
        guard !plaintext.isEmpty else { throw MindCryptoError.invalidLargeObject }
        guard plaintext.count <= maximumSize else { throw MindCryptoError.plaintextTooLarge }
        let seed = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let pointer = LargeObjectPointer(
            objectID: objectID,
            keyEpoch: epoch.number,
            chunkCount: (plaintext.count + chunkSize - 1) / chunkSize,
            length: plaintext.count,
            seed: seed,
            digest: Data(SHA256.hash(data: plaintext))
        )
        let key = objectKey(pointer, accountID: accountID, epoch: epoch)
        var chunks: [Data] = []
        chunks.reserveCapacity(pointer.chunkCount)
        for index in 0..<pointer.chunkCount {
            let start = plaintext.startIndex + index * chunkSize
            var piece = Data(plaintext[start..<min(start + chunkSize, plaintext.endIndex)])
            piece.append(Data(count: chunkSize - piece.count))
            let box = try AES.GCM.seal(piece, using: key, authenticating: associatedData(pointer, index: index, accountID: accountID))
            guard let combined = box.combined else { throw MindCryptoError.invalidLargeObject }
            chunks.append(Data([format]) + combined)
        }
        return (pointer, chunks)
    }

    /// Opens every chunk of the object `pointer` names, in order, and checks
    /// the whole against its digest. Throws `invalidLargeObject` for
    /// anything that doesn't match.
    public static func open(_ chunks: [Data], pointer: LargeObjectPointer, accountID: UUID, epoch: KeyEpoch) throws -> Data {
        guard pointer.isWellFormed, pointer.keyEpoch == epoch.number, chunks.count == pointer.chunkCount else {
            throw MindCryptoError.invalidLargeObject
        }
        let key = objectKey(pointer, accountID: accountID, epoch: epoch)
        var plaintext = Data(capacity: pointer.chunkCount * chunkSize)
        for (index, sealed) in chunks.enumerated() {
            guard sealed.count == sealedChunkSize, sealed.first == format else { throw MindCryptoError.invalidLargeObject }
            do {
                let box = try AES.GCM.SealedBox(combined: sealed.dropFirst())
                plaintext.append(try AES.GCM.open(box, using: key, authenticating: associatedData(pointer, index: index, accountID: accountID)))
            } catch {
                throw MindCryptoError.invalidLargeObject
            }
        }
        let record = plaintext.prefix(pointer.length)
        guard plaintext.dropFirst(pointer.length).allSatisfy({ $0 == 0 }),
              Data(SHA256.hash(data: record)) == pointer.digest
        else { throw MindCryptoError.invalidLargeObject }
        return Data(record)
    }

    static func objectKey(_ pointer: LargeObjectPointer, accountID: UUID, epoch: KeyEpoch) -> SymmetricKey {
        var info = Data()
        info.appendLengthPrefixed(keyDomain)
        info.append(format)
        info.append(accountID.rawBytes)
        info.append(pointer.objectID.rawBytes)
        info.appendBigEndian(epoch.number)
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: epoch.key(for: .largeObjects), salt: pointer.seed, info: info, outputByteCount: 32)
    }

    static func associatedData(_ pointer: LargeObjectPointer, index: Int, accountID: UUID) -> Data {
        var data = Data()
        data.appendLengthPrefixed(chunkDomain)
        data.append(format)
        data.append(accountID.rawBytes)
        data.append(pointer.objectID.rawBytes)
        data.appendBigEndian(pointer.keyEpoch)
        data.appendBigEndian(UInt32(index))
        data.appendBigEndian(UInt32(pointer.chunkCount))
        return data
    }
}
