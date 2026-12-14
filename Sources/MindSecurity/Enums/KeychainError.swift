// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Security

/// Errors raised by `KeychainStore`.
public enum KeychainError: Error, Sendable, Equatable {
    /// An item already exists for this account. Key material is never silently
    /// overwritten, because replacing a database key would make data unreadable.
    case duplicateItem
    /// The user cancelled the authentication prompt.
    case userCancelled
    /// Authentication failed.
    case authenticationFailed
    /// The item needs user authentication, but interaction was not allowed
    /// (e.g. background work trying to read a strict-tier key).
    case interactionNotAllowed
    /// The process lacks the entitlements the data protection keychain requires
    /// (e.g. an unsigned command-line test runner on macOS).
    case missingEntitlement
    /// A different item is already stored for this account. Keys and the
    /// state of an operation in progress are never replaced by others:
    /// whoever stored the first must remove it explicitly (external review
    /// MC-010, MC-011, MC-041).
    case conflictingItem
    /// The stored item was not the expected data.
    case invalidItem
    /// The system random number generator failed.
    case randomGenerationFailed(OSStatus)
    case unexpectedStatus(OSStatus)

    init(status: OSStatus) {
        switch status {
        case errSecDuplicateItem: self = .duplicateItem
        case errSecUserCanceled: self = .userCancelled
        case errSecAuthFailed: self = .authenticationFailed
        case errSecInteractionNotAllowed: self = .interactionNotAllowed
        case errSecMissingEntitlement: self = .missingEntitlement
        default: self = .unexpectedStatus(status)
        }
    }
}
