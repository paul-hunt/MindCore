// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Seals quick captures to the device's capture inbox key (SECURITY_DESIGN.md §10.3).
///
/// Sealing needs only the inbox *public* key, so a locked app can write a
/// capture but can never read one back, not even its own. Opening needs the
/// inbox private key, which is kept at the same keychain tier as the database
/// key and is read only after unlock.
///
/// Version 2: HPKE with X-Wing (`PostQuantumKEM`). Version 1 (to an older
/// X25519 inbox key): HPKE with DHKEM(X25519, HKDF-SHA256) and
/// ChaCha20-Poly1305; still written to such a key until it's replaced, and
/// still opened. A fresh encapsulation per seal gives every file its own
/// key. The capture ID is authenticated as associated data, so a file renamed
/// to another capture's ID fails to open.
///
/// File format: `"MMCI"` · version (1 byte) · encapsulated key (1,120 bytes,
/// or 32 in version 1) · ciphertext (padded JSON record plus 16-byte tag).
public enum CaptureSealer {
    static let magic = Data("MMCI".utf8)
    static let version: UInt8 = 2
    static let info = Data("milliMind capture inbox v2".utf8)
    static let legacyVersion: UInt8 = 1
    static let legacyEncapsulatedKeySize = 32
    static let legacyCiphersuite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
    static let legacyInfo = Data("milliMind capture inbox v1".utf8)

    /// Seals a capture. Text is padded to a size bucket first, so file sizes
    /// reveal little about how much was written.
    ///
    /// - Parameter publicKey: The inbox public key: raw X-Wing, or X25519.
    public static func seal(_ record: CaptureRecord, to publicKey: Data) throws -> Data {
        let plaintext = try Padding.pad(encoder.encode(record))
        if let legacyKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey) {
            var sender = try HPKE.Sender(recipientKey: legacyKey, ciphersuite: legacyCiphersuite, info: legacyInfo)
            let ciphertext = try sender.seal(plaintext, authenticating: associatedData(for: record.id, version: legacyVersion))
            return header(legacyVersion) + sender.encapsulatedKey + ciphertext
        }
        let sealed = try PostQuantumKEM.seal(plaintext, to: publicKey, info: info, authenticating: associatedData(for: record.id, version: version))
        return header(version) + sealed.encapsulatedKey + sealed.ciphertext
    }

    /// Opens a sealed capture, checking it belongs to `id`.
    public static func open(_ sealed: Data, id: UUID, with privateKey: CaptureInboxKey) throws -> CaptureRecord {
        let bytes = Data(sealed)
        let fileVersion: UInt8
        let encapsulatedKeySize: Int
        switch privateKey {
        case .legacy: (fileVersion, encapsulatedKeySize) = (legacyVersion, legacyEncapsulatedKeySize)
        case .postQuantum: (fileVersion, encapsulatedKeySize) = (version, PostQuantumKEM.encapsulatedKeySize)
        }
        let header = header(fileVersion)
        guard bytes.count > header.count + encapsulatedKeySize, bytes.prefix(header.count) == header else {
            throw MindCryptoError.invalidCaptureFormat
        }
        let keyStart = bytes.startIndex + header.count
        let encapsulatedKey = Data(bytes[keyStart..<keyStart + encapsulatedKeySize])
        let ciphertext = Data(bytes[(keyStart + encapsulatedKeySize)...])
        let associatedData = associatedData(for: id, version: fileVersion)
        let padded: Data
        switch privateKey {
        case .legacy(let key):
            var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: legacyCiphersuite, info: legacyInfo, encapsulatedKey: encapsulatedKey)
            padded = try recipient.open(ciphertext, authenticating: associatedData)
        case .postQuantum(let key):
            padded = try PostQuantumKEM.open(ciphertext, encapsulatedKey: encapsulatedKey, with: key, info: info, authenticating: associatedData)
        }
        let record = try decoder.decode(CaptureRecord.self, from: Padding.unpad(padded))
        guard record.id == id else { throw MindCryptoError.captureMismatch }
        return record
    }

    static func header(_ version: UInt8) -> Data {
        magic + [version]
    }

    static func associatedData(for id: UUID, version: UInt8) -> Data {
        header(version) + id.rawBytes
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
