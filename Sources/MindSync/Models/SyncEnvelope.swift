// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// A sync envelope as stored by the server (SECURITY_DESIGN.md §3.1, §7).
public struct SyncEnvelope: Sendable, Hashable, Codable {
    public let header: EnvelopeHeader
    /// Combined nonce + padded ciphertext + tag from `EnvelopeSealer`.
    public let ciphertext: Data
    /// Author device signature over header and ciphertext.
    public let signature: Data
    /// Assigned by the server on push.
    public let serverSeq: UInt64?
    /// Day-granularity receipt date assigned by the server (yyyy-MM-dd, UTC).
    public let receivedDay: String?

    public init(header: EnvelopeHeader, ciphertext: Data, signature: Data, serverSeq: UInt64? = nil, receivedDay: String? = nil) {
        self.header = header
        self.ciphertext = ciphertext
        self.signature = signature
        self.serverSeq = serverSeq
        self.receivedDay = receivedDay
    }

    /// The bytes the author device signs, and the input to the envelope hash.
    public func signedContent(accountID: UUID) -> Data {
        header.authenticatedData(accountID: accountID) + ciphertext
    }

    /// SHA-256 of the signed content; the next envelope's `prevEnvelopeHash`.
    public func hash(accountID: UUID) -> Data {
        Data(SHA256.hash(data: signedContent(accountID: accountID)))
    }
}
