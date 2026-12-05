// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The private key Quick Capture seals to (SECURITY_DESIGN.md §2.6, §10.3). New ones are
/// X-Wing (`PostQuantumKEM`); a key made before that is X25519, and is
/// kept only until the captures sealed to it are opened.
public enum CaptureInboxKey: Sendable {
    case legacy(Curve25519.KeyAgreement.PrivateKey)
    case postQuantum(XWingMLKEM768X25519.PrivateKey)

    /// Marks an X-Wing key in storage; an X25519 key is its 32 raw bytes.
    static let postQuantumTag: UInt8 = 2

    public static func generate() throws -> CaptureInboxKey {
        .postQuantum(try XWingMLKEM768X25519.PrivateKey.generate())
    }

    /// Whether it's the older X25519 kind, to be replaced once its captures are in.
    public var isLegacy: Bool {
        if case .legacy = self { true } else { false }
    }

    /// The public half, for sealing: raw X-Wing (1,216 bytes) or X25519 (32).
    public var publicKey: Data {
        switch self {
        case .legacy(let key): key.publicKey.rawRepresentation
        case .postQuantum(let key): key.publicKey.rawRepresentation
        }
    }

    /// Bytes for the keychain: X25519 raw (32 bytes), or the tag then the
    /// X-Wing seed (33).
    public var storedRepresentation: Data {
        switch self {
        case .legacy(let key): key.rawRepresentation
        case .postQuantum(let key): Data([Self.postQuantumTag]) + key.seedRepresentation
        }
    }

    public init(storedRepresentation data: Data) throws {
        if data.count == PostQuantumKEM.seedSize + 1, data.first == Self.postQuantumTag {
            self = .postQuantum(try PostQuantumKEM.privateKey(seed: Data(data.dropFirst())))
        } else if let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data) {
            self = .legacy(key)
        } else {
            throw MindCryptoError.invalidStoredKey
        }
    }

    /// Whether `publicKey` is one a capture can be sealed to.
    public static func isWellFormedPublicKey(_ publicKey: Data) -> Bool {
        PostQuantumKEM.isWellFormedKey(publicKey) || (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)) != nil
    }
}
