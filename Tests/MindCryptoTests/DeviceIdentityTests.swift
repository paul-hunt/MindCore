// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct DeviceIdentityTests {
    @Test func softwareKeysSignAndRoundTripThroughStorage() throws {
        let identity = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(identity.signingKey.kind == .software)
        #expect(identity.publicKeys.isWellFormed)
        #expect(identity.publicKeys.signingKey.count == 33)

        let message = Data("device list entry".utf8)
        let signature = try identity.signingKey.signature(for: message)
        #expect(signature.count == 64)
        #expect(SignatureVerifier.isValid(signature, for: message, publicKey: identity.publicKeys.signingKey))
        #expect(!SignatureVerifier.isValid(signature, for: Data("other".utf8), publicKey: identity.publicKeys.signingKey))

        let restored = try DeviceSigningKey(storedRepresentation: identity.signingKey.storedRepresentation)
        #expect(restored.publicKey == identity.signingKey.publicKey)
        let restoredAgreement = try DeviceKeyAgreementKey(storedRepresentation: identity.keyAgreementKey.storedRepresentation)
        #expect(restoredAgreement.publicKey == identity.keyAgreementKey.publicKey)
    }

    @Test func anotherDevicesKeyDoesNotVerify() throws {
        let a = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let b = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let message = Data("hello".utf8)
        #expect(!SignatureVerifier.isValid(try a.signingKey.signature(for: message), for: message, publicKey: b.publicKeys.signingKey))
        #expect(!SignatureVerifier.isValid(Data(count: 64), for: message, publicKey: Data([1, 2, 3])))
    }

    @Test func malformedStoredKeysAreRefused() {
        #expect(throws: MindCryptoError.invalidStoredKey) { try DeviceSigningKey(storedRepresentation: Data()) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try DeviceSigningKey(storedRepresentation: Data([9, 1, 2])) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try DeviceKeyAgreementKey(storedRepresentation: Data([1, 1, 2])) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try DeviceEnvelopeKey(storedRepresentation: Data([1, 1, 2])) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try DeviceEnvelopeKey(storedRepresentation: Data([2]) + Data(count: 32)) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try DevicePostQuantumSigningKey(storedRepresentation: Data([1, 1, 2])) }
    }

    @Test func postQuantumKeysRoundTripThroughStorage() throws {
        let identity = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let keys = identity.publicKeys
        #expect(keys.isWellFormed)
        #expect(keys.envelopeKey.count == PostQuantumKEM.publicKeySize)
        #expect(keys.postQuantumSigningKey.count == DevicePostQuantumSigningKey.publicKeySize)

        let envelopeKey = try DeviceEnvelopeKey(storedRepresentation: identity.envelopeKey.storedRepresentation)
        #expect(envelopeKey.publicKey == keys.envelopeKey)
        #expect(identity.envelopeKey.storedRepresentation.count == 1 + PostQuantumKEM.seedSize)

        let signingKey = try DevicePostQuantumSigningKey(storedRepresentation: identity.postQuantumSigningKey.storedRepresentation)
        #expect(signingKey.publicKey == keys.postQuantumSigningKey)
        let message = Data("entry".utf8)
        let hybrid = HybridSigningKey(classical: identity.signingKey, postQuantum: signingKey)
        #expect(keys.hybridSigningKey.isValidSignature(try hybrid.signature(for: message), for: message))
        let other = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(!other.publicKeys.hybridSigningKey.isValidSignature(try hybrid.signature(for: message), for: message))

        let broken = DevicePublicKeys(deviceID: keys.deviceID, signingKey: keys.signingKey, keyAgreementKey: keys.keyAgreementKey,
                                      postQuantumSigningKey: keys.postQuantumSigningKey, envelopeKey: Data(count: 33),
                                      membershipSigningKey: keys.membershipSigningKey, membershipPostQuantumSigningKey: keys.membershipPostQuantumSigningKey)
        #expect(!broken.isWellFormed)
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, "No Secure Enclave"))
    func secureEnclaveKeysSignAndReopen() throws {
        let identity = try DeviceIdentity.generate(deviceID: UUID())
        #expect(identity.signingKey.kind == .secureEnclave)
        #expect(identity.keyAgreementKey.kind == .secureEnclave)
        let message = Data("enclave".utf8)
        let reopened = try DeviceSigningKey(storedRepresentation: identity.signingKey.storedRepresentation)
        #expect(SignatureVerifier.isValid(try reopened.signature(for: message), for: message, publicKey: identity.publicKeys.signingKey))
        // ML-DSA in the enclave where it can be; either way it reopens and signs.
        let postQuantum = try DevicePostQuantumSigningKey(storedRepresentation: identity.postQuantumSigningKey.storedRepresentation)
        #expect(postQuantum.kind == identity.postQuantumSigningKey.kind)
        let hybrid = HybridSigningKey(classical: reopened, postQuantum: postQuantum)
        #expect(identity.publicKeys.hybridSigningKey.isValidSignature(try hybrid.signature(for: message), for: message))
    }
}
