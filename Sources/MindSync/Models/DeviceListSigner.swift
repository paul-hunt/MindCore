// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Who signs a new device-list entry: an authorized device, or the recovery
/// signing key (SECURITY_DESIGN.md §6) when no trusted device remains.
public struct DeviceListSigner: Sendable {
    /// `nil` for the recovery key.
    public let deviceID: UUID?
    public let key: HybridSigningKey

    public static func device(_ identity: DeviceIdentity) -> DeviceListSigner {
        DeviceListSigner(deviceID: identity.deviceID, key: identity.hybridSigningKey)
    }

    public static func recovery(_ key: HybridSigningKey) -> DeviceListSigner {
        DeviceListSigner(deviceID: nil, key: key)
    }
}
