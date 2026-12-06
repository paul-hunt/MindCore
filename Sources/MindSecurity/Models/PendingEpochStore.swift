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
public struct PendingEpochStore: Sendable {
    private let keychain: KeychainStore
    static let version: UInt8 = 1

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    public func save(_ epoch: KeyEpoch) throws {
        guard let session = epoch.sessionKeyMaterial else { throw MindCryptoError.sessionKeyUnavailable }
        var data = Data([Self.version])
        data.append(contentsOf: withUnsafeBytes(of: epoch.number.bigEndian) { Array($0) })
        data.append(epoch.rootKeyMaterial)
        data.append(session)
        try keychain.replace(data, account: .pendingEpoch)
    }

    public func load() throws -> KeyEpoch? {
        guard let data = try keychain.read(account: .pendingEpoch) else { return nil }
        let bytes = [UInt8](data)
        guard bytes.count == 1 + 4 + 32 + 32, bytes[0] == Self.version else { throw KeychainError.invalidItem }
        let number = bytes[1..<5].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[5..<37]), sessionKey: SymmetricKey(data: bytes[37..<69]))
    }

    public func delete() throws {
        try keychain.delete(account: .pendingEpoch)
    }
}
