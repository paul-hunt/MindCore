// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// Holds a new epoch while a rotation is published (SECURITY_DESIGN.md §4.6): the
/// `rotateEpoch` entry commits to it, so every later step must use the same
/// keys, even after the app was stopped part-way. Background tier, this
/// device only, removed when the rotation is complete.
///
/// It holds the Session key too, because the key envelopes and recovery
/// envelope still to publish carry it, and background sync finishes an
/// interrupted rotation. That is no weaker than the Session key's other
/// copy on this device: its key envelope, which opens with the
/// background-tier device identity (SECURITY_DESIGN.md §2.7).
///
/// One rotation at a time, and its keys never change: saving a different
/// epoch while one is held is refused, and only the epoch held can be
/// deleted, so a stale step can't remove or replace a newer rotation's keys
/// (external review MC-011).
public struct PendingEpochStore: Sendable {
    private let keychain: KeychainStore
    static let version: UInt8 = 1

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Holds `epoch`. Saving the epoch already held is a no-op; another is
    /// refused with `.conflictingItem` until the held one is deleted.
    public func save(_ epoch: KeyEpoch) throws {
        let data = try Self.encode(epoch)
        do {
            try keychain.add(data, account: .pendingEpoch, tier: .background)
        } catch KeychainError.duplicateItem {
            guard try keychain.read(account: .pendingEpoch) == data else { throw KeychainError.conflictingItem }
        }
    }

    private static func encode(_ epoch: KeyEpoch) throws -> Data {
        guard let session = epoch.sessionKeyMaterial else { throw MindCryptoError.sessionKeyUnavailable }
        var data = Data([version])
        data.append(contentsOf: withUnsafeBytes(of: epoch.number.bigEndian) { Array($0) })
        data.append(epoch.rootKeyMaterial)
        data.append(session)
        return data
    }

    public func load() throws -> KeyEpoch? {
        guard let data = try keychain.read(account: .pendingEpoch) else { return nil }
        let bytes = [UInt8](data)
        guard bytes.count == 1 + 4 + 32 + 32, bytes[0] == Self.version else { throw KeychainError.invalidItem }
        let number = bytes[1..<5].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[5..<37]), sessionKey: SymmetricKey(data: bytes[37..<69]))
    }

    /// Removes the held epoch if it is `epoch` (the rotation finished, or
    /// lost to another device's). Succeeds if none is held; refuses with
    /// `.conflictingItem` if another is.
    public func delete(_ epoch: KeyEpoch) throws {
        guard let stored = try keychain.read(account: .pendingEpoch) else { return }
        guard stored == (try Self.encode(epoch)) else { throw KeychainError.conflictingItem }
        try keychain.delete(account: .pendingEpoch)
    }
}
