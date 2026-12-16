// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

/// Negative cases for hybrid signatures and X-Wing beyond each format's own
/// tests (SECURITY_INVARIANTS.md INV-033, INV-018, INV-031).
struct HybridSignatureTests {
    private let message = Data("rotateEpoch".utf8)

    @Test func onlyTheExactLengthIsAccepted() throws {
        let key = RecoverySecret.generate().hybridSigningKey
        let signature = try key.signature(for: message)
        #expect(key.publicKey.isValidSignature(signature, for: message))
        #expect(!key.publicKey.isValidSignature(signature + Data([0]), for: message))
        #expect(!key.publicKey.isValidSignature(Data([0]) + signature, for: message))
        #expect(!key.publicKey.isValidSignature(signature.dropLast(), for: message))
        #expect(!key.publicKey.isValidSignature(Data(), for: message))
        #expect(!key.publicKey.isValidSignature(Data(count: HybridPublicKey.signatureSize), for: message))
    }

    @Test func aSignatureOrKeyHeldInASliceStillVerifies() throws {
        let key = RecoverySecret.generate().hybridSigningKey
        let signature = try key.signature(for: message)
        let sliced = (Data([1, 2, 3]) + signature).dropFirst(3)
        #expect(sliced.startIndex == 3)
        #expect(key.publicKey.isValidSignature(sliced, for: message))
        #expect(key.publicKey.isValidSignature(signature, for: (Data([9]) + message).dropFirst()))
        let publicKey = HybridPublicKey(
            classical: (Data([0]) + key.publicKey.classical).dropFirst(),
            postQuantum: (Data([0]) + key.publicKey.postQuantum).dropFirst()
        )
        #expect(publicKey.isWellFormed)
        #expect(publicKey.isValidSignature(signature, for: message))
    }

    @Test func aKeyMadeOfTwoKeysHalvesVerifiesNeithersSignatures() throws {
        let first = RecoverySecret.generate().hybridSigningKey
        let second = RecoverySecret.generate().hybridSigningKey
        let mixed = HybridPublicKey(classical: first.publicKey.classical, postQuantum: second.publicKey.postQuantum)
        #expect(mixed.isWellFormed)
        #expect(!mixed.isValidSignature(try first.signature(for: message), for: message))
        #expect(!mixed.isValidSignature(try second.signature(for: message), for: message))
    }

    @Test func malformedKeysVerifyNothing() throws {
        let key = RecoverySecret.generate().hybridSigningKey
        let signature = try key.signature(for: message)
        let good = key.publicKey
        let malformed = [
            HybridPublicKey(classical: good.classical.dropLast(), postQuantum: good.postQuantum),
            HybridPublicKey(classical: Data(count: 33), postQuantum: good.postQuantum),
            HybridPublicKey(classical: good.classical, postQuantum: good.postQuantum.dropLast()),
            HybridPublicKey(classical: good.classical, postQuantum: good.postQuantum + Data([0])),
            HybridPublicKey(classical: Data(), postQuantum: Data()),
        ]
        for key in malformed {
            #expect(!key.isWellFormed)
            #expect(!key.isValidSignature(signature, for: message))
        }
    }

    @Test func xWingRefusesKeysAndEncapsulationsOfTheWrongSize() throws {
        let secret = RecoverySecret.generate()
        let publicKey = secret.envelopePublicKey
        #expect(PostQuantumKEM.isWellFormedKey(publicKey))
        #expect(PostQuantumKEM.isWellFormedKey((Data([0]) + publicKey).dropFirst()))
        for bad in [publicKey.dropLast(), publicKey + Data([0]), Data(), Data(count: 32)] {
            #expect(!PostQuantumKEM.isWellFormedKey(bad))
            #expect(throws: MindCryptoError.invalidPublicKey) {
                try PostQuantumKEM.seal(message, to: bad, info: Data("test".utf8), authenticating: Data())
            }
        }
        #expect(throws: MindCryptoError.invalidStoredKey) { try PostQuantumKEM.privateKey(seed: Data(count: 31)) }
        #expect(throws: MindCryptoError.invalidStoredKey) { try PostQuantumKEM.privateKey(seed: Data(count: 33)) }
    }

    @Test func xWingOpensOnlyForItsKeyInfoAndAssociatedData() throws {
        let info = Data("test info".utf8)
        let associated = Data("test aad".utf8)
        let recipient = try PostQuantumKEM.privateKey(seed: Data(repeating: 7, count: 32))
        let other = try PostQuantumKEM.privateKey(seed: Data(repeating: 8, count: 32))
        let sealed = try PostQuantumKEM.seal(message, to: recipient.publicKey.rawRepresentation, info: info, authenticating: associated)
        #expect(try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, with: recipient, info: info, authenticating: associated) == message)
        #expect(throws: (any Error).self) { try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, with: other, info: info, authenticating: associated) }
        #expect(throws: (any Error).self) { try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, with: recipient, info: Data("other".utf8), authenticating: associated) }
        #expect(throws: (any Error).self) { try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey, with: recipient, info: info, authenticating: Data("other".utf8)) }
        var tampered = sealed.encapsulatedKey
        tampered[tampered.startIndex + 100] ^= 1
        #expect(throws: (any Error).self) { try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: tampered, with: recipient, info: info, authenticating: associated) }
        #expect(throws: MindCryptoError.invalidPublicKey) { try PostQuantumKEM.open(sealed.ciphertext, encapsulatedKey: sealed.encapsulatedKey.dropLast(), with: recipient, info: info, authenticating: associated) }
    }
}
