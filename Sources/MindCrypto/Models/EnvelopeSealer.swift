// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Encrypts and decrypts envelope payloads with AES-GCM, binding the header and
/// account ID as associated data and padding the plaintext (SECURITY_DESIGN.md §3).
public enum EnvelopeSealer {
    /// Pads and encrypts `plaintext`. Returns the combined nonce + ciphertext + tag.
    ///
    /// - Parameter domain: the key domain `key` was derived for. Anything but
    ///   `journalRecords` is also named in the associated data
    ///   (SECURITY_DESIGN.md §3.2), so a record can't be passed off as
    ///   another domain's even if the keys were ever the same.
    public static func seal(_ plaintext: Data, header: EnvelopeHeader, accountID: UUID, using key: SymmetricKey, domain: KeyDomain = .journalRecords) throws -> Data {
        let padded = try Padding.pad(plaintext)
        let box = try AES.GCM.seal(padded, using: key, nonce: AES.GCM.Nonce(), authenticating: associatedData(header: header, accountID: accountID, domain: domain))
        guard let combined = box.combined else {
            // Only nil for non-standard nonce sizes, which we never use.
            preconditionFailure("AES.GCM combined representation unavailable")
        }
        return combined
    }

    /// Verifies and decrypts a combined box produced by `seal`, then removes padding.
    /// Throws if the ciphertext, header, account ID, key or domain do not match.
    public static func open(_ combined: Data, header: EnvelopeHeader, accountID: UUID, using key: SymmetricKey, domain: KeyDomain = .journalRecords) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: combined)
        let padded = try AES.GCM.open(box, using: key, authenticating: associatedData(header: header, accountID: accountID, domain: domain))
        return try Padding.unpad(padded)
    }

    /// The header's encoding; for any domain but `journalRecords`, followed by
    /// `lp(domain label)`. Journal records keep the header alone, as every
    /// envelope had before records were sealed under separate domains.
    static func associatedData(header: EnvelopeHeader, accountID: UUID, domain: KeyDomain) -> Data {
        var data = header.authenticatedData(accountID: accountID)
        if domain != .journalRecords {
            data.appendLengthPrefixed(Data(domain.rawValue.utf8))
        }
        return data
    }
}
