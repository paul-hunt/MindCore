// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
import MindCrypto

/// This device's copies of the account's epoch keys (SECURITY_DESIGN.md §2.2, §2.7).
///
/// Only the root key is kept, background tier, so sync can work while the
/// device is locked (or with Strict Mode, at the strict tier, plus a passcode
/// copy with a milliMind passcode). The Session key isn't kept: it stays in
/// this device's key envelope on the server, which the app fetches when
/// Session space needs it. Builds before December 2026 also kept it as
/// `epoch-session.<n>.v1`, which nothing read; `deleteLegacySessionCopies`
/// removes those.
public struct EpochKeyStore: Sendable {
    private let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Stores an epoch's root key. Storing the same epoch again is a no-op.
    /// The Session key, if `epoch` has one, is not stored.
    public func save(_ epoch: KeyEpoch) throws {
        do {
            try keychain.add(epoch.rootKeyMaterial, account: .epochRootKey(epoch.number), tier: .background)
        } catch KeychainError.duplicateItem {
            // Already stored (a retried setup). Keys never change once stored.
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

    /// Removes every copy of an epoch's keys: the root key, its passcode
    /// copy, and a Session key copy an older build kept (signing out of
    /// sync, a setup abandoned before anything reached the server, or keys
    /// the account retired).
    public func delete(_ number: UInt32) throws {
        try keychain.delete(account: .epochRootKey(number))
        try keychain.delete(account: KeyAccount.epochRootKey(number).passcodeCopy)
        try keychain.delete(account: .epochSessionKey(number))
    }

    /// Removes every epoch key on this device, whatever its number: those
    /// the keychain lists, and by name every epoch up to `newest` (macOS
    /// doesn't list access-controlled items without asking).
    public func deleteAll(through newest: UInt32) throws {
        var numbers = try storedEpochNumbers()
        if newest > 0 { numbers.formUnion(1...newest) }
        for number in numbers.sorted() {
            try delete(number)
        }
    }

    /// Removes the `epoch-session.<n>.v1` copies older builds kept
    /// (SECURITY_DESIGN.md §2.7): every one listed, and by name every epoch
    /// up to `newest`. The root keys stay.
    public func deleteLegacySessionCopies(through newest: UInt32) throws {
        var numbers = Set(try keychain.accounts().compactMap { Self.epochNumber(in: $0, prefix: Self.sessionPrefix) })
        if newest > 0 { numbers.formUnion(1...newest) }
        for number in numbers.sorted() {
            try keychain.delete(account: .epochSessionKey(number))
        }
    }

    /// The numbers of the epochs this device holds any key item for, as far
    /// as the keychain lists them without asking.
    public func storedEpochNumbers() throws -> Set<UInt32> {
        Set(try keychain.accounts().compactMap { account in
            Self.epochNumber(in: account, prefix: Self.rootPrefix) ?? Self.epochNumber(in: account, prefix: Self.sessionPrefix)
        })
    }

    private static let rootPrefix = "epoch-root."
    private static let sessionPrefix = "epoch-session."

    /// `n` from `<prefix><n>.v1`, or its passcode copy `<prefix><n>.v1.passcode`.
    private static func epochNumber(in account: KeyAccount, prefix: String) -> UInt32? {
        guard account.rawValue.hasPrefix(prefix) else { return nil }
        let rest = account.rawValue.dropFirst(prefix.count)
        guard let dot = rest.firstIndex(of: "."), let number = UInt32(rest[..<dot]) else { return nil }
        let suffix = rest[dot...]
        return suffix == ".v1" || suffix == ".v1.passcode" ? number : nil
    }
}
