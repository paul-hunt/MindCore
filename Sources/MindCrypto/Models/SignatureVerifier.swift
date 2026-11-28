// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Checks P-256 ECDSA signatures made by `DeviceSigningKey` or a recovery
/// signing key.
public enum SignatureVerifier {
    /// - Parameters:
    ///   - signature: A raw 64-byte (r ‖ s) signature.
    ///   - publicKey: A compressed P-256 public key.
    public static func isValid(_ signature: Data, for message: Data, publicKey: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(compressedRepresentation: publicKey),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
        else { return false }
        return key.isValidSignature(signature, for: message)
    }
}
