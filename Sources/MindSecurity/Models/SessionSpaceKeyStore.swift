// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto

/// This device's Session space key in the keychain (SECURITY_DESIGN.md §2.5, §2.7).
///
/// Always strict: only while the device is unlocked, never in backups or on
/// another device. Adding it fails on a device without a passcode, so
/// Session space needs one.
///
/// - Without a milliMind passcode, one copy, protected by user presence
///   (biometrics or the device passcode).
/// - With one, as the app lock's secrets: a main copy for biometrics only
///   (absent without biometrics) and a passcode copy (`passcodeCopy`) that
///   only the milliMind passcode opens. The device passcode opens neither.
public struct SessionSpaceKeyStore: Sendable {
    private let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Whether either copy of the key exists, checked without asking the person.
    public func exists() -> Bool {
        has(.sessionSpaceKey) || has(KeyAccount.sessionSpaceKey.passcodeCopy)
    }

    /// Whether the main copy exists (biometrics, or user presence).
    public func hasMainCopy() -> Bool { has(.sessionSpaceKey) }

    /// Whether the milliMind passcode's copy exists.
    public func hasPasscodeCopy() -> Bool { has(KeyAccount.sessionSpaceKey.passcodeCopy) }

    /// The main copy, read with `context` after the person authenticated
    /// with it. Nil when there's no key yet.
    public func load(context: LAContext) throws -> SessionSpaceKey? {
        guard let data = try keychain.read(account: .sessionSpaceKey, context: context) else { return nil }
        return try SessionSpaceKey(material: data)
    }

    /// The passcode copy, read with a context carrying the milliMind
    /// passcode as its application password. Nil when there's no such copy.
    public func loadPasscodeCopy(context: LAContext) throws -> SessionSpaceKey? {
        guard let data = try keychain.read(account: KeyAccount.sessionSpaceKey.passcodeCopy, context: context) else { return nil }
        return try SessionSpaceKey(material: data)
    }

    /// Makes and stores a new key behind user presence. Fails without a
    /// device passcode, and if either copy of a key already exists (an
    /// existing key is never replaced or joined by a different one here).
    public func create() throws -> SessionSpaceKey {
        try requireNoKey()
        let key = SessionSpaceKey.generate()
        try keychain.add(key.material, account: .sessionSpaceKey, tier: .strict)
        return key
    }

    /// Makes and stores a new key with a milliMind passcode set: the
    /// passcode copy, with `passcodeContext` carrying the passcode, and a
    /// biometrics-only main copy when `biometrics` is true. Fails if a key
    /// already exists.
    public func create(passcodeContext: LAContext, biometrics: Bool) throws -> SessionSpaceKey {
        try requireNoKey()
        let key = SessionSpaceKey.generate()
        let copy = KeyAccount.sessionSpaceKey.passcodeCopy
        try keychain.add(key.material, account: copy, protection: .appPassword(allowsBiometry: false), context: passcodeContext)
        if biometrics {
            do {
                try keychain.add(key.material, account: .sessionSpaceKey, protection: .biometryOnly)
            } catch {
                try? keychain.delete(account: copy)
                throw error
            }
        }
        return key
    }

    /// Removes both copies, so sealed sessions can never be opened again.
    public func delete() throws {
        try keychain.delete(account: .sessionSpaceKey)
        try keychain.delete(account: KeyAccount.sessionSpaceKey.passcodeCopy)
    }

    /// Before making a key: neither copy exists. A keychain that can't say
    /// is an error, not a missing key, so a second key is never made
    /// beside the first.
    private func requireNoKey() throws {
        if try keychain.exists(account: .sessionSpaceKey) || keychain.exists(account: KeyAccount.sessionSpaceKey.passcodeCopy) {
            throw KeychainError.duplicateItem
        }
    }

    private func has(_ account: KeyAccount) -> Bool {
        (try? keychain.exists(account: account)) ?? false
    }
}
