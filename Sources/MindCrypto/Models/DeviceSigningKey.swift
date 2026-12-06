// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A device's signing key (SECURITY_DESIGN.md §2.1): signs sync envelopes and
/// device-list entries. P-256 ECDSA, in the Secure Enclave where available.
public enum DeviceSigningKey: Sendable {
    case software(P256.Signing.PrivateKey)
    case secureEnclave(SecureEnclave.P256.Signing.PrivateKey)

    /// Generates a new key, in the Secure Enclave when `preferSecureEnclave`
    /// is set and the device has one.
    public static func generate(preferSecureEnclave: Bool = true) throws -> DeviceSigningKey {
        try generate(preferSecureEnclave: preferSecureEnclave, accessControl: DeviceKeyAccess.backgroundUse)
    }

    /// `accessControl` is asked for only when the key goes in the Secure Enclave.
    static func generate(preferSecureEnclave: Bool, accessControl: () throws -> SecAccessControl) throws -> DeviceSigningKey {
        if preferSecureEnclave, SecureEnclave.isAvailable {
            return .secureEnclave(try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl()))
        }
        return .software(P256.Signing.PrivateKey())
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

    /// A raw (r ‖ s, 64-byte) ECDSA signature over SHA-256 of `message`.
    public func signature(for message: Data) throws -> Data {
        switch self {
        case .software(let key): try key.signature(for: message).rawRepresentation
        case .secureEnclave(let key): try key.signature(for: message).rawRepresentation
        }
    }

    /// Bytes for the keychain: the kind, then the raw key or the enclave handle.
    public var storedRepresentation: Data {
        var data = Data([kind.rawValue])
        switch self {
        case .software(let key): data.append(key.rawRepresentation)
        case .secureEnclave(let key): data.append(key.dataRepresentation)
        }
        return data
    }

    /// - Parameter context: for an enclave key whose use needs the device
    ///   owner, an already evaluated context, so using it doesn't ask again.
    public init(storedRepresentation data: Data, authenticationContext context: LAContext? = nil) throws {
        let (kind, body) = try DeviceKeyAccess.split(data)
        switch kind {
        case .software:
            guard let key = try? P256.Signing.PrivateKey(rawRepresentation: body) else { throw MindCryptoError.invalidStoredKey }
            self = .software(key)
        case .secureEnclave:
            guard SecureEnclave.isAvailable else { throw MindCryptoError.secureEnclaveUnavailable }
            guard let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: body, authenticationContext: context) else { throw MindCryptoError.invalidStoredKey }
            self = .secureEnclave(key)
        }
    }
}
