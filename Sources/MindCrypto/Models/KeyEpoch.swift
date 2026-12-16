// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// One key epoch: an independent random root key and Session key (SECURITY_DESIGN.md §2.2).
///
/// A new epoch is always generated from fresh randomness, never derived from a
/// previous epoch, so holding epoch N reveals nothing about epoch N+1.
public struct KeyEpoch: Sendable {
    public let number: UInt32
    let rootKey: SymmetricKey
    /// Absent when loaded for background work: the Session key is strict
    /// tier and only read after the person unlocks (SECURITY_DESIGN.md §2.7).
    let sessionKey: SymmetricKey?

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

    /// The root key alone, as background work loads it from the keychain.
    /// Journal and other ordinary records work; Session records and
    /// wrapping the epoch for another device need the full epoch.
    package init(number: UInt32, rootKey: SymmetricKey) {
        self.number = number
        self.rootKey = rootKey
        self.sessionKey = nil
    }

    /// Whether the Session key is here (not a background-only load).
    public var hasSessionKey: Bool { sessionKey != nil }

    /// The raw root key, for this device's keychain (MindSecurity) only.
    package var rootKeyMaterial: Data { rootKey.withUnsafeBytes { Data($0) } }

    /// The raw Session key, for this device's strict-tier keychain item only.
    package var sessionKeyMaterial: Data? { sessionKey?.withUnsafeBytes { Data($0) } }

    /// Derives the content key for a domain. Session records and the Session
    /// key's commitment use the Session key (strict tier, SECURITY_DESIGN.md §2.7);
    /// every other domain uses the root key (background tier). A Session
    /// domain on an epoch loaded without its Session key (a background load)
    /// throws `sessionKeyUnavailable`.
    public func key(for domain: KeyDomain) throws(MindCryptoError) -> SymmetricKey {
        if domain == .sessionRecords || domain == .sessionKeyCommitment {
            guard let sessionKey else { throw .sessionKeyUnavailable }
            return derive(domain, from: sessionKey)
        }
        return derive(domain, from: rootKey)
    }

    /// The job-key domain's key: always from the root key, so it never throws.
    var jobKeysKey: SymmetricKey { derive(.jobKeys, from: rootKey) }

    private func derive(_ domain: KeyDomain, from input: SymmetricKey) -> SymmetricKey {
        var info = Data(domain.rawValue.utf8)
        info.appendBigEndian(number)
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: input, info: info, outputByteCount: 32)
    }

    /// A public commitment to this epoch's root key, published in the signed
    /// genesis or `rotateEpoch` device-list entry so devices can confirm they
    /// received the right key without the key being revealed.
    public var commitment: Data {
        var message = Data("milliMind.v1.epoch-commitment".utf8)
        message.appendBigEndian(number)
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: derive(.keyCommitment, from: rootKey))
        return Data(mac)
    }

    /// The same for the Session key, published beside `commitment` in the
    /// same entry (SECURITY_DESIGN.md §2.2), so whoever hands over an epoch
    /// can't pair the right root key with a Session key of their own. `nil`
    /// for a background load, which has no Session key to check.
    public var sessionKeyCommitment: Data? {
        guard let sessionKey else { return nil }
        var message = Data("milliMind.v1.session-key-commitment".utf8)
        message.appendBigEndian(number)
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: derive(.sessionKeyCommitment, from: sessionKey))
        return Data(mac)
    }
}
