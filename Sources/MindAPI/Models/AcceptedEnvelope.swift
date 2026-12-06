// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// An envelope the server stored (or already had), with its `serverSeq`.
public struct AcceptedEnvelope: Sendable, Hashable, Decodable {
    public let envelopeID: UUID
    public let serverSeq: UInt64

    /// The largest `serverSeq` a reply may give: the server keeps them as
    /// signed 64-bit integers, and so do devices. A larger one is an
    /// invalid reply, never a number to store.
    public static let maximumServerSeq = UInt64(Int64.max)

    private enum CodingKeys: String, CodingKey {
        case envelopeID, serverSeq
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        envelopeID = try container.decode(UUID.self, forKey: .envelopeID)
        serverSeq = try container.decode(UInt64.self, forKey: .serverSeq)
        guard serverSeq <= Self.maximumServerSeq else {
            throw DecodingError.dataCorruptedError(forKey: .serverSeq, in: container, debugDescription: "serverSeq out of range")
        }
    }
}
