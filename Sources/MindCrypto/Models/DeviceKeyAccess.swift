// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security

/// Shared helpers for device identity keys.
enum DeviceKeyAccess {
    /// Secure Enclave access control for identity keys: usable once the device
    /// has been unlocked since it started, never migrated, with no prompt, so
    /// background sync can sign and receive key envelopes (SECURITY_DESIGN.md §2.1).
    static func backgroundUse() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return access
    }

    /// Secure Enclave access control for membership-signing keys
    /// (SECURITY_DESIGN.md §2.1, §4.3): only while the device is unlocked, never
    /// migrated, and each use needs the device owner (Face ID, Touch ID or
    /// the device passcode). Without `userPresence` (a device with no
    /// passcode, where there's no owner check to ask for) it's as
    /// `backgroundUse`.
    static func membershipUse(userPresence: Bool) throws -> SecAccessControl {
        guard userPresence else { return try backgroundUse() }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return access
    }

    /// Splits a stored key into its kind and body.
    static func split(_ data: Data) throws -> (DeviceKeyKind, Data) {
        guard let first = data.first, let kind = DeviceKeyKind(rawValue: first), data.count > 1 else {
            throw MindCryptoError.invalidStoredKey
        }
        return (kind, Data(data.dropFirst()))
    }
}
