// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The public half of a `HybridSigningKey`: a P-256 ECDSA key and an
/// ML-DSA-65 key (SECURITY_DESIGN.md §2.1, §9.2).
///
/// A hybrid signature is the raw ECDSA signature (64 bytes) followed by the
/// ML-DSA-65 one (3,309 bytes). It's valid only if **both** are, so forging
/// one needs both P-256 and ML-DSA broken. Devices check both; so does the
/// server, where it checks a signature at all (SECURITY_DESIGN.md §9.2).
public struct HybridPublicKey: Sendable, Hashable, Codable {
    /// Compressed P-256 ECDSA public key (33 bytes).
    public let classical: Data
    /// Raw ML-DSA-65 public key (1,952 bytes).
    public let postQuantum: Data

    public static let classicalSignatureSize = 64
    public static let signatureSize = classicalSignatureSize + DevicePostQuantumSigningKey.signatureSize

    public init(classical: Data, postQuantum: Data) {
        self.classical = classical
        self.postQuantum = postQuantum
    }

    /// Whether both halves decode.
    public var isWellFormed: Bool {
        DevicePublicKeys.isWellFormedKey(classical) && Self.isWellFormedPostQuantumKey(postQuantum)
    }

    public static func isWellFormedPostQuantumKey(_ key: Data) -> Bool {
        key.count == DevicePostQuantumSigningKey.publicKeySize && (try? MLDSA65.PublicKey(rawRepresentation: key)) != nil
    }

    /// Whether `signature` is a hybrid signature over `message` by this key,
    /// with both halves valid.
    public func isValidSignature(_ signature: Data, for message: Data) -> Bool {
        guard signature.count == Self.signatureSize,
              let key = try? MLDSA65.PublicKey(rawRepresentation: postQuantum)
        else { return false }
        let split = signature.startIndex + Self.classicalSignatureSize
        return SignatureVerifier.isValid(Data(signature[..<split]), for: message, publicKey: classical)
            && key.isValidSignature(Data(signature[split...]), for: message)
    }
}
