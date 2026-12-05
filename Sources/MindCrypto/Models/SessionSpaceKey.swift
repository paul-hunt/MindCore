// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// This device's key for Session space content at rest (SECURITY_DESIGN.md §2.5,
/// §2.7): random, 256 bits, kept only in this device's strict-tier keychain
/// and read only after the person authenticates to open Session space.
///
/// It is local, like the database key: it never leaves the device and is
/// made the first time Session space opens, whether or not sync is on. It
/// is separate from the epoch Session key, which protects Session records
/// on their way between devices.
///
/// Each record is sealed with AES-256-GCM under a key derived from this one
/// for Session space, with the record's ID as associated data, so a sealed
/// record can't be moved to another record.
public struct SessionSpaceKey: Sendable {
    private let key: SymmetricKey

    static let byteCount = 32
    static let domain = Data("milliMind.v1.session-space".utf8)
    static let format: UInt8 = 1

    /// A new key from the system CSPRNG.
    public static func generate() -> SessionSpaceKey {
        SessionSpaceKey(key: SymmetricKey(size: .bits256))
    }

    private init(key: SymmetricKey) {
        self.key = key
    }

    /// The key as stored in this device's keychain (MindSecurity only).
    package init(material: Data) throws {
        guard material.count == Self.byteCount else { throw MindCryptoError.invalidStoredKey }
        key = SymmetricKey(data: material)
    }

    /// The raw key, for this device's strict-tier keychain item only.
    package var material: Data { key.withUnsafeBytes { Data($0) } }

    private var recordKey: SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: key, info: Self.domain, outputByteCount: 32)
    }

    private static func associatedData(for recordID: UUID) -> Data {
        var data = domain
        data.append(format)
        withUnsafeBytes(of: recordID.uuid) { data.append(contentsOf: $0) }
        return data
    }

    /// Seals one record: a format byte, then the AES-GCM nonce, ciphertext and tag.
    public func seal(_ plaintext: Data, recordID: UUID) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: recordKey, authenticating: Self.associatedData(for: recordID))
        guard let combined = box.combined else { throw MindCryptoError.invalidSessionRecord }
        return Data([Self.format]) + combined
    }

    /// Opens a record sealed by `seal(_:recordID:)` for the same record ID.
    public func open(_ sealed: Data, recordID: UUID) throws -> Data {
        guard sealed.first == Self.format else { throw MindCryptoError.invalidSessionRecord }
        do {
            let box = try AES.GCM.SealedBox(combined: sealed.dropFirst())
            return try AES.GCM.open(box, using: recordKey, authenticating: Self.associatedData(for: recordID))
        } catch {
            throw MindCryptoError.invalidSessionRecord
        }
    }
}
