// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Security

/// How one keychain item is protected (SECURITY_DESIGN.md §2.7). Every level is
/// `ThisDeviceOnly`: never in backups, never migrated to another device.
public enum KeyProtection: Sendable, Equatable {
    /// Readable after the first unlock since boot, so background work can use it.
    case background
    /// Needs the device unlocked and user presence: biometrics, or the device
    /// passcode / Mac password.
    case userPresence
    /// Needs the device unlocked and the biometrics enrolled when the item
    /// was added (no device-passcode fallback). Adding or removing a face or
    /// finger, which the device passcode allows, invalidates it, so the
    /// device passcode can't be turned into a way in. The biometric copy
    /// when a milliMind passcode is set; the passcode copy remakes it.
    case biometryOnly
    /// Needs the device unlocked and the milliMind passcode, supplied through
    /// the authentication context. The device passcode is not enough.
    ///
    /// `allowsBiometry` combines it with biometrics as "either", which the
    /// keychain satisfies by asking for biometrics first even when the
    /// passcode is supplied; milliMind uses separate copies instead.
    case appPassword(allowsBiometry: Bool)

    public var accessibility: CFString {
        switch self {
        case .background: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .userPresence, .biometryOnly, .appPassword: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
    }

    /// Access-control flags, or nil for plain accessibility.
    public var accessControlFlags: SecAccessControlCreateFlags? {
        switch self {
        case .background: nil
        case .userPresence: .userPresence
        case .biometryOnly: .biometryCurrentSet
        case .appPassword(let allowsBiometry):
            allowsBiometry ? [.biometryAny, .or, .applicationPassword] : .applicationPassword
        }
    }

    /// The access-control object for this protection, or nil for plain
    /// accessibility. Also used to evaluate the protection up front with
    /// LocalAuthentication, so one prompt covers every item that shares it.
    public func accessControl() -> SecAccessControl? {
        guard let flags = accessControlFlags else { return nil }
        return SecAccessControlCreateWithFlags(nil, accessibility, flags, nil)
    }

    /// The protection matching a tier.
    public init(_ tier: KeyTier) {
        self = tier == .background ? .background : .userPresence
    }
}
