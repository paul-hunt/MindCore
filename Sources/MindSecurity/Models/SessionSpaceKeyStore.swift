// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto

/// This device's Session space key in the keychain (PROJECT.md §9.4, §5.6).
///
/// Always strict tier: user presence, and only while the device is
/// unlocked, never in backups or on another device. Adding it fails on a
/// device without a passcode, so Session space needs one.
public struct SessionSpaceKeyStore: Sendable {
    private let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Whether the key exists, checked without asking the person.
    public func exists() -> Bool {
        (try? keychain.exists(account: .sessionSpaceKey)) ?? false
    }

    /// The key, read with `context` after the person authenticated with it.
    /// Nil when there's no key yet.
    public func load(context: LAContext) throws -> SessionSpaceKey? {
        guard let data = try keychain.read(account: .sessionSpaceKey, context: context) else { return nil }
        return try SessionSpaceKey(material: data)
    }

    /// Makes and stores a new key. Fails without a device passcode, and if
    /// a key already exists (an existing key is never replaced here).
    public func create() throws -> SessionSpaceKey {
        let key = SessionSpaceKey.generate()
        try keychain.add(key.material, account: .sessionSpaceKey, tier: .strict)
        return key
    }

    /// Removes the key, so sealed sessions can never be opened again.
    public func delete() throws {
        try keychain.delete(account: .sessionSpaceKey)
    }
}
