// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// The keys of the device showing a pairing QR code, as the code carries
/// them: its ID and its two P-256 public keys.
///
/// The post-quantum keys (3 KB together) don't fit in a QR code. They travel
/// in the hello instead, inside the pairing channel, which needs the code's
/// secret as well as the P-256 key, so a quantum attacker who could break
/// P-256 still can't read or change them (SECURITY_DESIGN.md §9.3).
public struct PairingDisplayer: Sendable, Hashable {
    public let deviceID: UUID
    /// Compressed P-256 ECDSA public key (33 bytes).
    public let signingKey: Data
    /// Compressed P-256 key-agreement public key (33 bytes): the pairing
    /// channel's first message is sealed to it.
    public let keyAgreementKey: Data

    public init(deviceID: UUID, signingKey: Data, keyAgreementKey: Data) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
    }

    public init(_ keys: DevicePublicKeys) {
        self.init(deviceID: keys.deviceID, signingKey: keys.signingKey, keyAgreementKey: keys.keyAgreementKey)
    }

    /// Whether both keys decode as P-256 points.
    public var isWellFormed: Bool {
        DevicePublicKeys.isWellFormedKey(signingKey) && DevicePublicKeys.isWellFormedKey(keyAgreementKey)
    }

    /// Whether `keys` (from a hello) are this device's.
    public func matches(_ keys: DevicePublicKeys) -> Bool {
        self == PairingDisplayer(keys)
    }
}
