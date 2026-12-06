// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Who signs a new device-list entry: an authorized device, or the recovery
/// signing key (SECURITY_DESIGN.md §6) when no trusted device remains.
public struct DeviceListSigner: Sendable {
    /// `nil` for the recovery key.
    public let deviceID: UUID?
    /// Signs entries that don't change membership (genesis, `rotateEpoch`).
    public let key: HybridSigningKey
    /// Signs `addDevice`, `revokeDevice` and `rotateRecovery`
    /// (SECURITY_DESIGN.md §4.3): a device's membership key, `nil` unless
    /// its identity was loaded with the owner's authentication.
    public let membershipKey: HybridSigningKey?

    /// A device. For a membership change its identity must carry the
    /// membership key (`DeviceIdentityStore.load(deviceID:authenticatedBy:)`).
    public static func device(_ identity: DeviceIdentity) -> DeviceListSigner {
        DeviceListSigner(deviceID: identity.deviceID, key: identity.hybridSigningKey, membershipKey: identity.membershipSigningKey)
    }

    /// The recovery key, which signs any entry.
    public static func recovery(_ key: HybridSigningKey) -> DeviceListSigner {
        DeviceListSigner(deviceID: nil, key: key, membershipKey: key)
    }

    /// The key for `action`.
    func key(for action: DeviceListAction) throws(MindSyncError) -> HybridSigningKey {
        guard action.changesMembership else { return key }
        guard let membershipKey else { throw .membershipKeyNotLoaded }
        return membershipKey
    }
}
