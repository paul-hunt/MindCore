// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
import MindCrypto

/// This device's copies of the account's epoch keys (SECURITY_DESIGN.md §2.2, §2.7).
///
/// The root key is background tier, so sync can work while the device is
/// locked. The Session key is always strict tier; on a device without a
/// passcode it can't be stored, and stays only in this device's key envelope
/// on the server until Session Mode needs it.
public struct EpochKeyStore: Sendable {
    private let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Stores an epoch's keys. Storing the same epoch again is a no-op.
    ///
    /// - Returns: whether the Session key was stored too (needs a passcode).
    @discardableResult
    public func save(_ epoch: KeyEpoch) throws -> Bool {
        try addUnlessPresent(epoch.rootKeyMaterial, account: .epochRootKey(epoch.number), tier: .background)
        guard let session = epoch.sessionKeyMaterial else { return false }
        do {
            try addUnlessPresent(session, account: .epochSessionKey(epoch.number), tier: .strict)
            return true
        } catch {
            return false
        }
    }

    /// An epoch's root key, for sealing and opening ordinary records
    /// (no Session key). Background tier, or with Strict Mode on, the
    /// unlock's authentication `context`.
    public func loadRoot(_ number: UInt32, context: LAContext? = nil) throws -> KeyEpoch? {
        guard let data = try keychain.read(account: .epochRootKey(number), context: context) else { return nil }
        guard data.count == 32 else { throw KeychainError.invalidItem }
        return KeyEpoch(number: number, rootKey: SymmetricKey(data: data))
    }

    /// An epoch's root key read by the caller, which chooses the copy the
    /// unlock opened when Strict Mode and a milliMind passcode protect it.
    public func loadRoot(_ number: UInt32, read: (KeyAccount) throws -> Data?) throws -> KeyEpoch? {
        guard let data = try read(.epochRootKey(number)) else { return nil }
        guard data.count == 32 else { throw KeychainError.invalidItem }
        return KeyEpoch(number: number, rootKey: SymmetricKey(data: data))
    }

    /// Whether this device holds an epoch's root key.
    public func hasEpoch(_ number: UInt32) -> Bool {
        (try? keychain.exists(account: .epochRootKey(number))) ?? false
    }

    /// Adds the passcode copy of an epoch's root key (with a milliMind
    /// passcode, SECURITY_DESIGN.md §2.7), replacing any earlier one. `context` must
    /// carry the passcode as its application password.
    public func savePasscodeCopy(_ epoch: KeyEpoch, context: LAContext) throws {
        let account = KeyAccount.epochRootKey(epoch.number).passcodeCopy
        try keychain.delete(account: account)
        try keychain.add(epoch.rootKeyMaterial, account: account, protection: .appPassword(allowsBiometry: false), context: context)
    }

    /// Removes an epoch's keys (signing out of sync, or a setup that was
    /// abandoned before anything reached the server).
    public func delete(_ number: UInt32) throws {
        try keychain.delete(account: .epochRootKey(number))
        try keychain.delete(account: .epochSessionKey(number))
    }

    private func addUnlessPresent(_ data: Data, account: KeyAccount, tier: KeyTier) throws {
        do {
            try keychain.add(data, account: account, tier: tier)
        } catch KeychainError.duplicateItem {
            // Already stored (a retried setup). Keys never change once stored.
        }
    }
}
