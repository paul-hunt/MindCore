// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Seals quick captures to the device's capture inbox key (PROJECT.md §2.4).
///
/// Sealing needs only the inbox *public* key, so a locked app can write a
/// capture but can never read one back, not even its own. Opening needs the
/// inbox private key, which is kept at the same keychain tier as the database
/// key and is read only after unlock.
///
/// HPKE base mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
/// ChaCha20-Poly1305. A fresh ephemeral key per seal gives every file its own
/// key. The capture ID is authenticated as associated data, so a file renamed
/// to another capture's ID fails to open.
///
/// File format: `"MMCI"` · version (1 byte) · encapsulated key (32 bytes) ·
/// ciphertext (padded JSON record plus 16-byte tag).
public enum CaptureSealer {
    static let magic = Data("MMCI".utf8)
    static let version: UInt8 = 1
    static let encapsulatedKeySize = 32
    static let ciphersuite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    static let info = Data("milliMind capture inbox v1".utf8)

    /// Seals a capture. Text is padded to a size bucket first, so file sizes
    /// reveal little about how much was written.
    public static func seal(_ record: CaptureRecord, to publicKey: Curve25519.KeyAgreement.PublicKey) throws -> Data {
        let plaintext = try Padding.pad(encoder.encode(record))
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: ciphersuite, info: info)
        let ciphertext = try sender.seal(plaintext, authenticating: associatedData(for: record.id))
        var sealed = header
        sealed.append(sender.encapsulatedKey)
        sealed.append(ciphertext)
        return sealed
    }

    /// Opens a sealed capture, checking it belongs to `id`.
    public static func open(_ sealed: Data, id: UUID, with privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> CaptureRecord {
        let bytes = Data(sealed)
        guard bytes.count > header.count + encapsulatedKeySize, bytes.prefix(header.count) == header else {
            throw MindCryptoError.invalidCaptureFormat
        }
        let keyStart = bytes.startIndex + header.count
        let encapsulatedKey = bytes[keyStart..<keyStart + encapsulatedKeySize]
        let ciphertext = bytes[(keyStart + encapsulatedKeySize)...]

        var recipient = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: ciphersuite,
            info: info,
            encapsulatedKey: Data(encapsulatedKey)
        )
        let padded = try recipient.open(Data(ciphertext), authenticating: associatedData(for: id))
        let record = try decoder.decode(CaptureRecord.self, from: Padding.unpad(padded))
        guard record.id == id else { throw MindCryptoError.captureMismatch }
        return record
    }

    static var header: Data {
        var header = magic
        header.append(version)
        return header
    }

    static func associatedData(for id: UUID) -> Data {
        var data = header
        data.append(id.rawBytes)
        return data
    }

    private static var encoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .millisecondsSince1970
        encoder.outputFormatting = .sortedKeys
        return encoder
    }

    private static var decoder: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        return decoder
    }
}
