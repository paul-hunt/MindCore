// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindAPI

/// Deleting the account with the 24 words (SECURITY_DESIGN.md §12.3; the
/// app's D80): the words give the recovery signing key, the same one the
/// device list records, and it signs a `delete-account` challenge.
///
/// `Fixtures/recovery-delete-vector.json` holds fixed words, the key they
/// give and one signature over a fixed challenge. The sync server's test
/// `test/recoveryDelete.test.ts` checks the same file (a copy in
/// `test/vectors/`) with its own encoder and verifier. Write it again with:
///
///     MILLIMIND_RECOVERY_DELETE_OUT=Tests/MindAPITests/Fixtures/recovery-delete-vector.json \
///         swift test --filter RecoveryDeleteVectorTests
struct RecoveryDeleteVectorTests {
    struct Vector: Codable {
        let words: [String]
        let accountID: UUID
        let deviceID: UUID
        let challenge: Data
        let expiresAt: Int64
        let recoverySigningKey: HybridPublicKey
        let signedContent: Data
        let signature: Data
    }

    static let accountID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    static let deviceID = UUID(uuidString: "00000000-0000-0000-0000-000000000002")!

    static var challenge: ServerChallenge {
        ServerChallenge(challenge: Data(repeating: 7, count: 32), expiresAt: 1_800_000_000_000, purpose: .deleteAccount, accountID: accountID, deviceID: deviceID)
    }

    /// The server's test checks these bytes too.
    @Test func deleteAccountSignedContentIsStable() {
        let hex = Self.challenge.signedContent.map { String(format: "%02x", $0) }.joined()
        #expect(hex == "0000001d6d696c6c694d696e642e76312e7365727665722d6368616c6c656e6765"
            + "0000000e64656c6574652d6163636f756e74"
            + "00000000000000000000000000000001" + "00000000000000000000000000000002"
            + "00000020" + String(repeating: "07", count: 32)
            + "000001a3185c5000")
    }

    @Test func theWordsGiveTheKeyInTheSharedVectorAndItsSignatureHolds() throws {
        let url = try #require(Bundle.module.resourceURL).appending(path: "Fixtures/recovery-delete-vector.json")
        let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
        let secret = try RecoverySecret(words: vector.words)
        // Derivation from the words is fixed forever: the list records this key.
        #expect(secret.hybridSigningPublicKey == vector.recoverySigningKey)
        let digest = SHA256.hash(data: vector.recoverySigningKey.classical + vector.recoverySigningKey.postQuantum)
        #expect(Data(digest).base64EncodedString() == "9yzC6a64eozJ5+1ctTaDAdQ6hlE28wVFpFbn03uqOnE=")
        let challenge = ServerChallenge(challenge: vector.challenge, expiresAt: vector.expiresAt, purpose: .deleteAccount, accountID: vector.accountID, deviceID: vector.deviceID)
        #expect(challenge.signedContent == vector.signedContent)
        #expect(vector.recoverySigningKey.isValidSignature(vector.signature, for: vector.signedContent))
        // Bound to its purpose: not a device-session proof.
        let session = ServerChallenge(challenge: vector.challenge, expiresAt: vector.expiresAt, purpose: .deviceSession, accountID: vector.accountID, deviceID: vector.deviceID)
        #expect(!vector.recoverySigningKey.isValidSignature(vector.signature, for: session.signedContent))
        // And what the client sends is made the same way.
        let proof = try challenge.proof(signedBy: secret.hybridSigningKey)
        #expect(proof.challenge == vector.challenge)
        #expect(vector.recoverySigningKey.isValidSignature(proof.signature, for: vector.signedContent))
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["MILLIMIND_RECOVERY_DELETE_OUT"] != nil))
    func writeVector() throws {
        let path = try #require(ProcessInfo.processInfo.environment["MILLIMIND_RECOVERY_DELETE_OUT"])
        let secret = try #require(RecoverySecret(entropyMaterial: Data((0..<32).map { UInt8($0) })))
        let challenge = Self.challenge
        let vector = Vector(
            words: secret.words,
            accountID: challenge.accountID,
            deviceID: challenge.deviceID,
            challenge: challenge.challenge,
            expiresAt: challenge.expiresAt,
            recoverySigningKey: secret.hybridSigningPublicKey,
            signedContent: challenge.signedContent,
            signature: try secret.hybridSigningKey.signature(for: challenge.signedContent)
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(vector).write(to: URL(fileURLWithPath: path))
    }
}
