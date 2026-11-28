// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A device's ID and compressed P-256 public keys: everything about a device
/// that may appear in the clear (PROJECT.md §5.4).
public struct DevicePublicKeys: Sendable, Hashable, Codable {
    public let deviceID: UUID
    /// Compressed P-256 ECDSA public key (33 bytes).
    public let signingKey: Data
    /// Compressed P-256 key-agreement public key (33 bytes).
    public let keyAgreementKey: Data

    public init(deviceID: UUID, signingKey: Data, keyAgreementKey: Data) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
    }

    /// Whether both keys decode as P-256 points.
    public var isWellFormed: Bool {
        Self.isWellFormedKey(signingKey) && Self.isWellFormedKey(keyAgreementKey)
    }

    /// Whether `key` is a compressed P-256 public key.
    public static func isWellFormedKey(_ key: Data) -> Bool {
        (try? P256.Signing.PublicKey(compressedRepresentation: key)) != nil
    }
}
