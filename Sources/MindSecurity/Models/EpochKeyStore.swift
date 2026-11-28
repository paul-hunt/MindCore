// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// This device's copies of the account's epoch keys (PROJECT.md §5.2, §5.6).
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
        do {
            try addUnlessPresent(epoch.sessionKeyMaterial, account: .epochSessionKey(epoch.number), tier: .strict)
            return true
        } catch {
            return false
        }
    }

    /// Whether this device holds an epoch's root key.
    public func hasEpoch(_ number: UInt32) -> Bool {
        (try? keychain.exists(account: .epochRootKey(number))) ?? false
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
