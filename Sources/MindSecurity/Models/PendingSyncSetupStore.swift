// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// Holds the new recovery secret and first epoch while turning on sync
/// uploads the genesis entry and envelopes (SECURITY_DESIGN.md §2.7, §6).
///
/// The upload takes seconds, but if the app is stopped part-way it must finish
/// with the same keys: the genesis entry already on the server commits to
/// them. Background tier, this device only, and deleted as soon as the upload
/// is done.
public struct PendingSyncSetupStore: Sendable {
    private let keychain: KeychainStore
    static let version: UInt8 = 1

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    public func save(secret: RecoverySecret, epoch: KeyEpoch) throws {
        guard let session = epoch.sessionKeyMaterial else { throw MindCryptoError.sessionKeyUnavailable }
        var data = Data([Self.version])
        data.append(secret.entropyMaterial)
        data.append(contentsOf: withUnsafeBytes(of: epoch.number.bigEndian) { Array($0) })
        data.append(epoch.rootKeyMaterial)
        data.append(session)
        try keychain.replace(data, account: .pendingSyncSetup)
    }

    public func load() throws -> (secret: RecoverySecret, epoch: KeyEpoch)? {
        guard let data = try keychain.read(account: .pendingSyncSetup) else { return nil }
        let bytes = [UInt8](data)
        guard bytes.count == 1 + 32 + 4 + 32 + 32, bytes[0] == Self.version,
              let secret = RecoverySecret(entropyMaterial: Data(bytes[1..<33]))
        else { throw KeychainError.invalidItem }
        let number = bytes[33..<37].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let epoch = KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[37..<69]), sessionKey: SymmetricKey(data: bytes[69..<101]))
        return (secret, epoch)
    }

    public func delete() throws {
        try keychain.delete(account: .pendingSyncSetup)
    }
}
