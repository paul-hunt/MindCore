// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// A device's envelope key (SECURITY_DESIGN.md §2.1, §9.1): receives key envelopes,
/// the epoch keys other devices wrap to it. X-Wing, so a recording of an
/// envelope can't be opened by a future quantum computer.
///
/// It's a software key: the Secure Enclave can't hold X-Wing keys. It's kept
/// in the keychain at the background tier (`ThisDeviceOnly`), the same as
/// the epoch keys it unwraps, so holding it in the enclave would add nothing.
public struct DeviceEnvelopeKey: Sendable {
    let privateKey: XWingMLKEM768X25519.PrivateKey

    public static func generate() throws -> DeviceEnvelopeKey {
        DeviceEnvelopeKey(privateKey: try XWingMLKEM768X25519.PrivateKey.generate())
    }

    /// The raw X-Wing public key (1,216 bytes), as published in the device list.
    public var publicKey: Data { privateKey.publicKey.rawRepresentation }

    /// Bytes for the keychain: the kind (always software), then the 32-byte seed.
    public var storedRepresentation: Data {
        Data([DeviceKeyKind.software.rawValue]) + privateKey.seedRepresentation
    }

    public init(storedRepresentation data: Data) throws {
        let (kind, body) = try DeviceKeyAccess.split(data)
        guard kind == .software else { throw MindCryptoError.invalidStoredKey }
        privateKey = try PostQuantumKEM.privateKey(seed: body)
    }

    init(privateKey: XWingMLKEM768X25519.PrivateKey) {
        self.privateKey = privateKey
    }
}
