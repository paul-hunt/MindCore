// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Security

/// A device's key-agreement key (SECURITY_DESIGN.md §2.1): receives the first pairing
/// message. (Key envelopes go to the X-Wing envelope key.) P-256, in the Secure Enclave where available.
public enum DeviceKeyAgreementKey: Sendable {
    case software(P256.KeyAgreement.PrivateKey)
    case secureEnclave(SecureEnclave.P256.KeyAgreement.PrivateKey)

    public static func generate(preferSecureEnclave: Bool = true) throws -> DeviceKeyAgreementKey {
        if preferSecureEnclave, SecureEnclave.isAvailable {
            return .secureEnclave(try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: DeviceKeyAccess.backgroundUse()))
        }
        return .software(P256.KeyAgreement.PrivateKey())
    }

    public var kind: DeviceKeyKind {
        switch self {
        case .software: .software
        case .secureEnclave: .secureEnclave
        }
    }

    /// The compressed public key (33 bytes), as published in the device list.
    public var publicKey: Data {
        switch self {
        case .software(let key): key.publicKey.compressedRepresentation
        case .secureEnclave(let key): key.publicKey.compressedRepresentation
        }
    }

    /// An HPKE recipient context for a message sealed to this key.
    package func recipient(
        ciphersuite: HPKE.Ciphersuite,
        info: Data,
        encapsulatedKey: Data,
        presharedKey: SymmetricKey? = nil,
        presharedKeyIdentifier: Data? = nil
    ) throws -> HPKE.Recipient {
        switch (self, presharedKey, presharedKeyIdentifier) {
        case (.software(let key), let psk?, let pskID?):
            try HPKE.Recipient(privateKey: key, ciphersuite: ciphersuite, info: info, encapsulatedKey: encapsulatedKey, presharedKey: psk, presharedKeyIdentifier: pskID)
        case (.secureEnclave(let key), let psk?, let pskID?):
            try HPKE.Recipient(privateKey: key, ciphersuite: ciphersuite, info: info, encapsulatedKey: encapsulatedKey, presharedKey: psk, presharedKeyIdentifier: pskID)
        case (.software(let key), _, _):
            try HPKE.Recipient(privateKey: key, ciphersuite: ciphersuite, info: info, encapsulatedKey: encapsulatedKey)
        case (.secureEnclave(let key), _, _):
            try HPKE.Recipient(privateKey: key, ciphersuite: ciphersuite, info: info, encapsulatedKey: encapsulatedKey)
        }
    }

    public var storedRepresentation: Data {
        var data = Data([kind.rawValue])
        switch self {
        case .software(let key): data.append(key.rawRepresentation)
        case .secureEnclave(let key): data.append(key.dataRepresentation)
        }
        return data
    }

    public init(storedRepresentation data: Data) throws {
        let (kind, body) = try DeviceKeyAccess.split(data)
        switch kind {
        case .software:
            guard let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: body) else { throw MindCryptoError.invalidStoredKey }
            self = .software(key)
        case .secureEnclave:
            guard SecureEnclave.isAvailable else { throw MindCryptoError.secureEnclaveUnavailable }
            guard let key = try? SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: body) else { throw MindCryptoError.invalidStoredKey }
            self = .secureEnclave(key)
        }
    }
}
