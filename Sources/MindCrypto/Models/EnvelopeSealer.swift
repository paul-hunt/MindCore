// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Encrypts and decrypts envelope payloads with AES-GCM, binding the header and
/// account ID as associated data and padding the plaintext (PROJECT.md §5.2, §6.2).
public enum EnvelopeSealer {
    /// Pads and encrypts `plaintext`. Returns the combined nonce + ciphertext + tag.
    public static func seal(_ plaintext: Data, header: EnvelopeHeader, accountID: UUID, using key: SymmetricKey) throws -> Data {
        let padded = try Padding.pad(plaintext)
        let box = try AES.GCM.seal(padded, using: key, nonce: AES.GCM.Nonce(), authenticating: header.authenticatedData(accountID: accountID))
        guard let combined = box.combined else {
            // Only nil for non-standard nonce sizes, which we never use.
            preconditionFailure("AES.GCM combined representation unavailable")
        }
        return combined
    }

    /// Verifies and decrypts a combined box produced by `seal`, then removes padding.
    /// Throws if the ciphertext, header, account ID, or key do not match.
    public static func open(_ combined: Data, header: EnvelopeHeader, accountID: UUID, using key: SymmetricKey) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: combined)
        let padded = try AES.GCM.open(box, using: key, authenticating: header.authenticatedData(accountID: accountID))
        return try Padding.unpad(padded)
    }
}
