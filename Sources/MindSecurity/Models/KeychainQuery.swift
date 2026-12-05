// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security

/// Builds keychain queries that follow milliMind's key-storage rules (SECURITY_DESIGN.md §2.7).
public enum KeychainQuery {
    /// Keychain service name for all milliMind key items.
    public static let service = "milliMind.keys"

    /// Base attributes for a generic-password item holding key material.
    ///
    /// Always uses the data protection keychain (never the legacy macOS file
    /// keychain) and never synchronizes through iCloud Keychain.
    public static func baseAttributes(account: String, service: String = service) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }
}
