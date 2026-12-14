// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Length-prefixed framing for a transfer's sealed messages over a byte
/// stream: a 4-byte big-endian length, then the message.
public enum TransferFrame {
    /// The largest message accepted, so a peer can't make the other end
    /// hold an unbounded buffer.
    public static let maximumLength = 8 << 20

    /// Frames `message`. Throws for one over `maximumLength`, which the
    /// other end would refuse.
    public static func frame(_ message: Data) throws(MindCryptoError) -> Data {
        guard message.count <= maximumLength else { throw .transferRejected }
        var data = Data()
        withUnsafeBytes(of: UInt32(message.count).bigEndian) { data.append(contentsOf: $0) }
        return data + message
    }

    /// Takes the whole messages from the front of `buffer`, leaving any
    /// partial one. Throws on a length over the maximum.
    public static func take(from buffer: inout Data) throws(MindCryptoError) -> [Data] {
        var messages: [Data] = []
        while buffer.count >= 4 {
            let start = buffer.startIndex
            let length = buffer[start..<start + 4].reduce(0) { $0 << 8 | Int($1) }
            guard length <= maximumLength else { throw .transferRejected }
            guard buffer.count >= 4 + length else { break }
            messages.append(Data(buffer[start + 4 ..< start + 4 + length]))
            buffer = Data(buffer[(start + 4 + length)...])
        }
        return messages
    }
}
