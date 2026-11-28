// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// One key epoch: an independent random root key and Session key (PROJECT.md §5.2).
///
/// A new epoch is always generated from fresh randomness, never derived from a
/// previous epoch, so holding epoch N reveals nothing about epoch N+1.
public struct KeyEpoch: Sendable {
    public let number: UInt32
    let rootKey: SymmetricKey
    let sessionKey: SymmetricKey

    /// Generates a new epoch from the system CSPRNG.
    public static func generate(number: UInt32) -> KeyEpoch {
        KeyEpoch(
            number: number,
            rootKey: SymmetricKey(size: .bits256),
            sessionKey: SymmetricKey(size: .bits256)
        )
    }

    /// Reconstructs an epoch from unwrapped key material (e.g. a key envelope).
    public init(number: UInt32, rootKey: SymmetricKey, sessionKey: SymmetricKey) {
        self.number = number
        self.rootKey = rootKey
        self.sessionKey = sessionKey
    }

    /// The raw root key, for this device's keychain (MindSecurity) only.
    package var rootKeyMaterial: Data { rootKey.withUnsafeBytes { Data($0) } }

    /// The raw Session key, for this device's strict-tier keychain item only.
    package var sessionKeyMaterial: Data { sessionKey.withUnsafeBytes { Data($0) } }

    /// Derives the content key for a domain. Session records use the Session key
    /// (strict tier, §5.6); every other domain uses the root key (background tier).
    public func key(for domain: KeyDomain) -> SymmetricKey {
        let input = domain == .sessionRecords ? sessionKey : rootKey
        var info = Data(domain.rawValue.utf8)
        info.appendBigEndian(number)
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: input, info: info, outputByteCount: 32)
    }

    /// A public commitment to this epoch's root key, published in the signed
    /// `rotateEpoch` device-list entry so devices can confirm they received the
    /// right key without the key being revealed.
    public var commitment: Data {
        var message = Data("milliMind.v1.epoch-commitment".utf8)
        message.appendBigEndian(number)
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: key(for: .keyCommitment))
        return Data(mac)
    }
}
