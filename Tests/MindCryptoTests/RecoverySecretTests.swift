// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct RecoverySecretTests {
    static func secret(repeating byte: UInt8) -> RecoverySecret {
        RecoverySecret(entropy: SymmetricKey(data: Data(repeating: byte, count: 32)))
    }

    // Test vectors from BIP-39 (vectors.json, 256-bit entropy).
    static let vectors: [(UInt8, String)] = [
        (0x00, String(repeating: "abandon ", count: 23) + "art"),
        (0x7f, "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"),
        (0x80, "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"),
        (0xff, String(repeating: "zoo ", count: 23) + "vote"),
    ]

    @Test(arguments: vectors)
    func encodesTheStandardVectors(byte: UInt8, phrase: String) throws {
        let words = phrase.split(separator: " ").map(String.init)
        let secret = Self.secret(repeating: byte)
        #expect(secret.words == words)
        let read = try RecoverySecret(words: words)
        #expect(read.words == words)
        #expect(read.matches(secret))
    }

    @Test func theWordListIsTheStandardOne() {
        let list = RecoveryWordList.words
        #expect(list.count == 2048)
        #expect(list == list.sorted())
        #expect(Set(list).count == 2048)
        #expect(Set(list.map { $0.prefix(4) }).count == 2048)
        #expect(list.first == "abandon" && list.last == "zoo")
    }

    @Test func aNewSecretIsTwentyFourWordsThatReadBack() throws {
        let secret = RecoverySecret.generate()
        #expect(secret.words.count == 24)
        #expect(try RecoverySecret(words: secret.words).matches(secret))
        #expect(!RecoverySecret.generate().matches(secret))
    }

    @Test func readsWordsWrittenLoosely() throws {
        let secret = RecoverySecret.generate()
        let messy = secret.words.enumerated()
            .map { "\($0.offset + 1). \($0.element.uppercased())" }
            .joined(separator: ",\n ")
        #expect(try RecoverySecret(text: "  " + messy + "\n").matches(secret))
        #expect(try RecoverySecret(words: secret.words.map { " \($0.capitalized) " }).matches(secret))
    }

    @Test func saysWhatIsWrongWithTypedWords() {
        var words = Self.secret(repeating: 0x7f).words
        #expect(throws: RecoverySecretError.wrongWordCount(23)) { try RecoverySecret(words: Array(words.dropLast())) }

        words[10] = "milllimind"
        #expect(throws: RecoverySecretError.unknownWord(position: 11)) { try RecoverySecret(words: words) }

        // Two real words swapped: caught by the checksum.
        words = Self.secret(repeating: 0x7f).words
        words.swapAt(0, 1)
        #expect(throws: RecoverySecretError.checksumMismatch) { try RecoverySecret(words: words) }
    }

    @Test func autocompletesFromTheWordList() {
        #expect(RecoverySecret.completions(for: "zo") == ["zone", "zoo"])
        #expect(RecoverySecret.completions(for: "ab", limit: 2) == ["abandon", "ability"])
        #expect(RecoverySecret.completions(for: "Abando ") == ["abandon"])
        #expect(RecoverySecret.completions(for: "").isEmpty)
        #expect(RecoverySecret.completions(for: "qx").isEmpty)
        #expect(RecoverySecret.isWord(" Zoo"))
        #expect(!RecoverySecret.isWord("zooo"))
    }

    /// The derived keys are fixed forever: if these change, every recovery
    /// envelope and genesis entry already made stops matching its secret.
    @Test func derivedKeysNeverChange() {
        let secret = Self.secret(repeating: 0x7f)
        let kek = secret.keyEncryptionKey.withUnsafeBytes { Data($0) }
        #expect(kek.hexString == "aee7d75e2f1817264df8729ac3e7deb873cc3c8ade43b1bf1ead832488d1f5cf")
        #expect(secret.signingPublicKey.hexString == "03a7e11c9fecb7f83ef8a8e8d875a16bcb592dec295ea9444af6eef2375990e77a")
        #expect(secret.signingPublicKey.count == 33)
    }

    @Test func theSigningKeySignsLikeADeviceKey() throws {
        let secret = RecoverySecret.generate()
        let message = Data("addDevice".utf8)
        let signature = try secret.signingKey.signature(for: message)
        let publicKey = try P256.Signing.PublicKey(compressedRepresentation: secret.signingPublicKey)
        #expect(publicKey.isValidSignature(try .init(rawRepresentation: signature), for: message))
        // The same words give the same key on any device.
        #expect(try RecoverySecret(words: secret.words).signingPublicKey == secret.signingPublicKey)
    }
}

struct RecoveryEnvelopeTests {
    let accountID = UUID()

    @Test func theRecoverySecretOpensIt() throws {
        let secret = RecoverySecret.generate()
        let epoch = KeyEpoch.generate(number: 1)
        let envelope = try RecoveryEnvelope.seal(epoch, accountID: accountID, with: secret)
        #expect(envelope.epochNumber == 1)

        // A person types their words on a new device.
        let typed = try RecoverySecret(words: secret.words)
        let opened = try envelope.open(with: typed)
        #expect(opened.number == 1)
        #expect(opened.commitment == epoch.commitment)
        #expect(opened.key(for: .journalRecords) == epoch.key(for: .journalRecords))
        #expect(opened.key(for: .sessionRecords) == epoch.key(for: .sessionRecords))
    }

    @Test func nothingElseOpensIt() throws {
        let secret = RecoverySecret.generate()
        let envelope = try RecoveryEnvelope.seal(.generate(number: 2), accountID: accountID, with: secret)

        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try envelope.open(with: .generate()) }
        // Relabelled to another account or epoch by the server.
        let moved = RecoveryEnvelope(accountID: UUID(), epochNumber: 2, sealedBox: envelope.sealedBox)
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try moved.open(with: secret) }
        let renumbered = RecoveryEnvelope(accountID: accountID, epochNumber: 3, sealedBox: envelope.sealedBox)
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try renumbered.open(with: secret) }
        var tampered = envelope.sealedBox
        tampered[tampered.count - 1] ^= 1
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) {
            try RecoveryEnvelope(accountID: accountID, epochNumber: 2, sealedBox: tampered).open(with: secret)
        }
    }

    @Test func itNeverContainsTheKeysInTheClear() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let envelope = try RecoveryEnvelope.seal(epoch, accountID: accountID, with: .generate())
        let root = epoch.rootKey.withUnsafeBytes { Data($0) }
        #expect(envelope.sealedBox.range(of: root) == nil)
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
