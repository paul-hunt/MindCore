// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Pads plaintext to fixed size buckets before encryption so the server sees
/// only bucketed sizes (SECURITY_DESIGN.md §3.3).
///
/// Format: 4-byte big-endian plaintext length, plaintext, zero bytes up to the bucket size.
public enum Padding {
    /// Bucket sizes in bytes; above the largest, sizes round up to multiples of it.
    /// Provisional values, to be finalised after measuring real entry sizes.
    public static let buckets: [Int] = [1, 2, 4, 8, 16, 32, 64].map { $0 * 1024 }

    /// Maximum plaintext size accepted (16 MiB minus the length prefix).
    public static let maximumPlaintextSize = 16 * 1024 * 1024 - 4

    static let lengthPrefixSize = 4

    /// The largest padded size: the bucket for `maximumPlaintextSize`.
    static let maximumPaddedSize = paddedSize(forPlaintextCount: maximumPlaintextSize)

    /// The padded size for a plaintext of the given length, which the
    /// caller has checked is in `0...maximumPlaintextSize`.
    static func paddedSize(forPlaintextCount count: Int) -> Int {
        precondition((0...maximumPlaintextSize).contains(count), "Plaintext size checked by the caller")
        let needed = count + lengthPrefixSize
        if let bucket = buckets.first(where: { $0 >= needed }) {
            return bucket
        }
        let step = buckets[buckets.count - 1]
        return (needed + step - 1) / step * step
    }

    public static func pad(_ plaintext: Data) throws -> Data {
        guard plaintext.count <= maximumPlaintextSize else {
            throw MindCryptoError.plaintextTooLarge
        }
        var padded = Data(capacity: paddedSize(forPlaintextCount: plaintext.count))
        padded.appendBigEndian(UInt32(plaintext.count))
        padded.append(plaintext)
        padded.append(Data(count: paddedSize(forPlaintextCount: plaintext.count) - padded.count))
        return padded
    }

    /// Reads back exactly what `pad` makes: a length no more than
    /// `maximumPlaintextSize`, zeros after it, and a total that is that
    /// length's bucket (the buckets have never changed; changing them would
    /// need a new format). Checked before anything is copied.
    public static func unpad(_ padded: Data) throws -> Data {
        guard padded.count >= lengthPrefixSize, padded.count <= maximumPaddedSize else { throw MindCryptoError.invalidPadding }
        let start = padded.startIndex
        let length = padded[start..<(start + lengthPrefixSize)].reduce(0) { $0 << 8 | Int($1) }
        guard length <= maximumPlaintextSize, padded.count == paddedSize(forPlaintextCount: length) else {
            throw MindCryptoError.invalidPadding
        }
        let end = start + lengthPrefixSize + length
        guard padded[end...].allSatisfy({ $0 == 0 }) else { throw MindCryptoError.invalidPadding }
        return Data(padded[(start + lengthPrefixSize)..<end])
    }
}
