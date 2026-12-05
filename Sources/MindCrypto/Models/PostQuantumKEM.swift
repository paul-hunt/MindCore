// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// X-Wing (ML-KEM-768 with X25519, draft-connolly-cfrg-xwing-kem), the
/// hybrid KEM milliMind uses everywhere it locks a key to a public key
/// (SECURITY_DESIGN.md §9.1): key envelopes, the recovery envelope, backups,
/// the Session space key copy and the Quick Capture inbox.
///
/// Hybrid means opening a sealed key needs both ML-KEM and X25519 broken,
/// so it's never weaker than the elliptic-curve HPKE it replaces, and a
/// recording of it can't be opened by a future quantum computer.
///
/// HPKE base mode (RFC 9180) with X-Wing, HKDF-SHA256 and AES-256-GCM.
public enum PostQuantumKEM {
    public static let ciphersuite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    /// An X-Wing public key, raw.
    public static let publicKeySize = 1216
    /// An X-Wing encapsulation.
    public static let encapsulatedKeySize = 1120
    /// The private key's seed, from which the whole pair is derived.
    public static let seedSize = 32

    /// Whether `key` is a raw X-Wing public key.
    public static func isWellFormedKey(_ key: Data) -> Bool {
        (try? publicKey(key)) != nil
    }

    static func publicKey(_ data: Data) throws -> XWingMLKEM768X25519.PublicKey {
        guard data.count == publicKeySize, let key = try? XWingMLKEM768X25519.PublicKey(rawRepresentation: data) else {
            throw MindCryptoError.invalidPublicKey
        }
        return key
    }

    /// The key pair from a 32-byte seed (from HKDF, or as stored).
    static func privateKey(seed: Data) throws -> XWingMLKEM768X25519.PrivateKey {
        guard seed.count == seedSize, let key = try? XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil) else {
            throw MindCryptoError.invalidStoredKey
        }
        return key
    }

    /// Seals `plaintext` to the raw X-Wing `publicKey`.
    static func seal(_ plaintext: Data, to publicKey: Data, info: Data, authenticating associatedData: Data) throws -> (encapsulatedKey: Data, ciphertext: Data) {
        var sender = try HPKE.Sender(recipientKey: try Self.publicKey(publicKey), ciphersuite: ciphersuite, info: info)
        let ciphertext = try sender.seal(plaintext, authenticating: associatedData)
        return (sender.encapsulatedKey, ciphertext)
    }

    /// Opens what `seal` made. Throws whatever HPKE throws; callers map it
    /// to their own error.
    static func open(_ ciphertext: Data, encapsulatedKey: Data, with privateKey: XWingMLKEM768X25519.PrivateKey, info: Data, authenticating associatedData: Data) throws -> Data {
        guard encapsulatedKey.count == encapsulatedKeySize else { throw MindCryptoError.invalidPublicKey }
        var recipient = try HPKE.Recipient(privateKey: privateKey, ciphersuite: ciphersuite, info: info, encapsulatedKey: encapsulatedKey)
        return try recipient.open(ciphertext, authenticating: associatedData)
    }
}
