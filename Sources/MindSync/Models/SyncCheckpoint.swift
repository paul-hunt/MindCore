// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The highest verified position in one author device's hash chain (SECURITY_DESIGN.md §7.3).
public struct SyncCheckpoint: Sendable, Hashable, Codable {
    /// `prevEnvelopeHash` of an author's first envelope.
    public static let genesisHash = Data(count: 32)

    public let authorDeviceID: UUID
    /// Last verified sequence number; device sequences start at 1.
    public let deviceSeq: UInt64
    public let envelopeHash: Data

    public init(authorDeviceID: UUID, deviceSeq: UInt64, envelopeHash: Data) {
        self.authorDeviceID = authorDeviceID
        self.deviceSeq = deviceSeq
        self.envelopeHash = envelopeHash
    }
}
