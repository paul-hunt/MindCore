// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Keeps this device's identity keys in the keychain (SECURITY_DESIGN.md §2.1, §2.7).
///
/// Stored form: version (2) · length-prefixed signing key · key-agreement
/// key · ML-DSA signing key · X-Wing envelope key, each in
/// `storedRepresentation` form. Version 1 had only the first two; such an
/// identity gets the post-quantum keys added the next time it's loaded
/// (SECURITY_DESIGN.md §9).
public struct DeviceIdentityStore: Sendable {
    static let version: UInt8 = 2
    static let firstVersion: UInt8 = 1
    let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// This device's identity, if it has one.
    public func load(deviceID: UUID) throws -> DeviceIdentity? {
        guard let data = try keychain.read(account: .deviceIdentity) else { return nil }
        if data.first == Self.firstVersion {
            let identity = try Self.upgrade(data, deviceID: deviceID)
            try keychain.replace(Self.encode(identity), account: .deviceIdentity)
            return identity
        }
        return try Self.decode(data, deviceID: deviceID)
    }

    /// The existing identity, or a new one (Secure Enclave where available).
    /// Safe if two callers race: the first one stored wins.
    public func loadOrCreate(deviceID: UUID, preferSecureEnclave: Bool = true) throws -> DeviceIdentity {
        if let existing = try load(deviceID: deviceID) {
            return existing
        }
        let identity = try DeviceIdentity.generate(deviceID: deviceID, preferSecureEnclave: preferSecureEnclave)
        do {
            try keychain.add(Self.encode(identity), account: .deviceIdentity, tier: .background)
            return identity
        } catch KeychainError.duplicateItem {
            guard let winner = try load(deviceID: deviceID) else { throw KeychainError.invalidItem }
            return winner
        }
    }

    /// Forgets the identity: a new journal or an erased device starts afresh.
    public func delete() throws {
        try keychain.delete(account: .deviceIdentity)
    }

    static func encode(_ identity: DeviceIdentity) -> Data {
        var data = Data([version])
        data.appendLengthPrefixed(identity.signingKey.storedRepresentation)
        data.appendLengthPrefixed(identity.keyAgreementKey.storedRepresentation)
        data.appendLengthPrefixed(identity.postQuantumSigningKey.storedRepresentation)
        data.appendLengthPrefixed(identity.envelopeKey.storedRepresentation)
        return data
    }

    static func decode(_ data: Data, deviceID: UUID) throws -> DeviceIdentity {
        let fields = try fields(of: data, version: version, count: 4)
        return DeviceIdentity(
            deviceID: deviceID,
            signingKey: try DeviceSigningKey(storedRepresentation: fields[0]),
            keyAgreementKey: try DeviceKeyAgreementKey(storedRepresentation: fields[1]),
            postQuantumSigningKey: try DevicePostQuantumSigningKey(storedRepresentation: fields[2]),
            envelopeKey: try DeviceEnvelopeKey(storedRepresentation: fields[3])
        )
    }

    /// A version 1 identity with new post-quantum keys, the ML-DSA one in the
    /// Secure Enclave if its P-256 keys are.
    static func upgrade(_ data: Data, deviceID: UUID) throws -> DeviceIdentity {
        let fields = try fields(of: data, version: firstVersion, count: 2)
        let signing = try DeviceSigningKey(storedRepresentation: fields[0])
        return DeviceIdentity(
            deviceID: deviceID,
            signingKey: signing,
            keyAgreementKey: try DeviceKeyAgreementKey(storedRepresentation: fields[1]),
            postQuantumSigningKey: try .generate(preferSecureEnclave: signing.kind == .secureEnclave),
            envelopeKey: try .generate()
        )
    }

    static func fields(of data: Data, version: UInt8, count: Int) throws -> [Data] {
        let bytes = [UInt8](data)
        guard bytes.first == version else { throw KeychainError.invalidItem }
        var offset = 1
        func field() throws -> Data {
            guard bytes.count >= offset + 4 else { throw KeychainError.invalidItem }
            let length = bytes[offset..<offset + 4].reduce(0) { $0 << 8 | Int($1) }
            offset += 4
            guard bytes.count >= offset + length else { throw KeychainError.invalidItem }
            defer { offset += length }
            return Data(bytes[offset..<offset + length])
        }
        let fields = try (0..<count).map { _ in try field() }
        guard offset == bytes.count else { throw KeychainError.invalidItem }
        return fields
    }
}
