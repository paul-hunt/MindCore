// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// One device's identity (PROJECT.md §5.2): its ID, signing key and
/// key-agreement key. Created when the user turns on sync, or when a new
/// device starts pairing, and never leaves the device.
public struct DeviceIdentity: Sendable {
    public let deviceID: UUID
    public let signingKey: DeviceSigningKey
    public let keyAgreementKey: DeviceKeyAgreementKey

    public init(deviceID: UUID, signingKey: DeviceSigningKey, keyAgreementKey: DeviceKeyAgreementKey) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
    }

    /// Generates both key pairs, in the Secure Enclave where available.
    public static func generate(deviceID: UUID, preferSecureEnclave: Bool = true) throws -> DeviceIdentity {
        DeviceIdentity(
            deviceID: deviceID,
            signingKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            keyAgreementKey: try .generate(preferSecureEnclave: preferSecureEnclave)
        )
    }

    public var publicKeys: DevicePublicKeys {
        DevicePublicKeys(deviceID: deviceID, signingKey: signingKey.publicKey, keyAgreementKey: keyAgreementKey.publicKey)
    }
}
