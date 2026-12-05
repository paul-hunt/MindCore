// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Security

/// Local key-protection tiers (SECURITY_DESIGN.md §2.7).
public enum KeyTier: Sendable, CaseIterable {
    /// Ordinary journal and derived-record keys, needed by background sync and inference.
    /// Available whenever the device has been unlocked once since boot.
    case background
    /// Session keys, and all content keys when Strict Mode is on.
    /// Available only in the foreground after user authentication.
    case strict

    /// The keychain accessibility class. Always `ThisDeviceOnly`, so items are
    /// never included in backups or migrated to another device.
    public var accessibility: CFString {
        switch self {
        case .background: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .strict: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
    }

    /// Whether reading the item requires user presence (biometrics or passcode).
    public var requiresUserPresence: Bool {
        self == .strict
    }

    /// Whether background work (sync decryption, indexing, inference) may use this tier.
    public var isAvailableToBackgroundWork: Bool {
        self == .background
    }
}
