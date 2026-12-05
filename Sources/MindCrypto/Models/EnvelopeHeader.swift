// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// The server-visible header of a sync envelope (SECURITY_DESIGN.md §3.1).
///
/// Everything else (record ID, type, timestamps, tombstone state) lives inside
/// the ciphertext. All header fields are bound to the ciphertext as AEAD
/// associated data, together with the account ID.
public struct EnvelopeHeader: Sendable, Hashable, Codable {
    /// Current header format version. Bump only with a migration plan.
    public static let formatVersion: UInt8 = 1

    public let envelopeID: UUID
    public let authorDeviceID: UUID
    public let deviceSeq: UInt64
    /// SHA-256 of the author's previous envelope; 32 zero bytes for the first.
    public let prevEnvelopeHash: Data
    public let keyEpoch: UInt32

    public init(envelopeID: UUID = UUID(), authorDeviceID: UUID, deviceSeq: UInt64, prevEnvelopeHash: Data, keyEpoch: UInt32) {
        self.envelopeID = envelopeID
        self.authorDeviceID = authorDeviceID
        self.deviceSeq = deviceSeq
        self.prevEnvelopeHash = prevEnvelopeHash
        self.keyEpoch = keyEpoch
    }

    /// Canonical, unambiguous encoding used as AEAD associated data.
    public func authenticatedData(accountID: UUID) -> Data {
        var data = Data("milliMind.v1.envelope".utf8)
        data.append(Self.formatVersion)
        data.append(accountID.rawBytes)
        data.append(envelopeID.rawBytes)
        data.append(authorDeviceID.rawBytes)
        data.appendBigEndian(deviceSeq)
        data.appendLengthPrefixed(prevEnvelopeHash)
        data.appendBigEndian(keyEpoch)
        return data
    }
}
