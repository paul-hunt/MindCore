// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

extension Data {
    /// Appends a fixed-width big-endian integer.
    package mutating func appendBigEndian<T: FixedWidthInteger>(_ value: T) {
        Swift.withUnsafeBytes(of: value.bigEndian) { append(contentsOf: $0) }
    }

    /// Appends a 4-byte big-endian length followed by the bytes, so that
    /// concatenated fields can never be ambiguous.
    package mutating func appendLengthPrefixed(_ bytes: Data) {
        appendBigEndian(UInt32(bytes.count))
        append(bytes)
    }
}
