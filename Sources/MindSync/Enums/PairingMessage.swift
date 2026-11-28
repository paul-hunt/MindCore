// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// Messages sent over a `PairingChannel`.
///
/// When the new device scans, it sends `hello` first. When the trusted device
/// scans, it sends `scanned` first and the new device answers with `hello`.
/// Either way the trusted device ends with `welcome` or `declined`.
public enum PairingMessage: Sendable, Hashable, Codable {
    case scanned
    case hello(PairingHello)
    case welcome(PairingWelcome)
    case declined

    public func encoded() throws -> Data {
        try JSONEncoder.sorted.encode(self)
    }

    public init(decoding data: Data) throws(PairingError) {
        do {
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .millisecondsSince1970
            self = try decoder.decode(PairingMessage.self, from: data)
        } catch {
            throw .unexpectedMessage
        }
    }
}
