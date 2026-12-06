// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// A device's ML-DSA-65 signing key (FIPS 204, SECURITY_DESIGN.md §2.1, §9.2): the
/// post-quantum half of its hybrid signatures on device-list entries and
/// compaction records. In the Secure Enclave where it can be.
public enum DevicePostQuantumSigningKey: Sendable {
    case software(MLDSA65.PrivateKey)
    case secureEnclave(SecureEnclave.MLDSA65.PrivateKey)

    /// An ML-DSA-65 public key, raw.
    public static let publicKeySize = 1952
    /// An ML-DSA-65 signature.
    public static let signatureSize = 3309

    /// Generates a new key, in the Secure Enclave when `preferSecureEnclave`
    /// is set and the enclave takes it. An enclave that can't make ML-DSA
    /// keys gets a software one, kept at the same keychain tier.
    public static func generate(preferSecureEnclave: Bool = true) throws -> DevicePostQuantumSigningKey {
        try generate(preferSecureEnclave: preferSecureEnclave, accessControl: DeviceKeyAccess.backgroundUse)
    }

    /// `accessControl` is asked for only when the key goes in the Secure Enclave.
    static func generate(preferSecureEnclave: Bool, accessControl: () throws -> SecAccessControl) throws -> DevicePostQuantumSigningKey {
        if preferSecureEnclave, SecureEnclave.isAvailable,
           let key = try? SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl()) {
            return .secureEnclave(key)
        }
        return .software(try MLDSA65.PrivateKey())
    }

    /// The key a recovery secret derives, from a 32-byte seed.
    static func derived(seed: Data) throws -> DevicePostQuantumSigningKey {
        guard let key = try? MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil) else { throw MindCryptoError.invalidStoredKey }
        return .software(key)
    }

    public var kind: DeviceKeyKind {
        switch self {
        case .software: .software
        case .secureEnclave: .secureEnclave
        }
    }

    /// The raw public key (1,952 bytes), as published in the device list.
    public var publicKey: Data {
        switch self {
        case .software(let key): key.publicKey.rawRepresentation
        case .secureEnclave(let key): key.publicKey.rawRepresentation
        }
    }

    /// An ML-DSA-65 signature (3,309 bytes) over `message`.
    public func signature(for message: Data) throws -> Data {
        switch self {
        case .software(let key): try key.signature(for: message)
        case .secureEnclave(let key): try key.signature(for: message)
        }
    }

    /// Bytes for the keychain: the kind, then the seed or the enclave handle.
    public var storedRepresentation: Data {
        var data = Data([kind.rawValue])
        switch self {
        case .software(let key): data.append(key.seedRepresentation)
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
            self = try .derived(seed: body)
        case .secureEnclave:
            guard SecureEnclave.isAvailable else { throw MindCryptoError.secureEnclaveUnavailable }
            guard let key = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: body, authenticationContext: context) else { throw MindCryptoError.invalidStoredKey }
            self = .secureEnclave(key)
        }
    }
}
