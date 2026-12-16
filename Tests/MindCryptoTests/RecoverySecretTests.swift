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

    @Test func theWordListIsTheStandardOne() throws {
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

    @Test func saysWhatIsWrongWithTypedWords() throws {
        var words = Self.secret(repeating: 0x7f).words
        #expect(throws: RecoverySecretError.wrongWordCount(23)) { try RecoverySecret(words: Array(words.dropLast())) }

        words[10] = "milllimind"
        #expect(throws: RecoverySecretError.unknownWord(position: 11)) { try RecoverySecret(words: words) }

        // Two real words swapped: caught by the checksum.
        words = Self.secret(repeating: 0x7f).words
        words.swapAt(0, 1)
        #expect(throws: RecoverySecretError.checksumMismatch) { try RecoverySecret(words: words) }
    }

    @Test func autocompletesFromTheWordList() throws {
        #expect(RecoverySecret.completions(for: "zo") == ["zone", "zoo"])
        #expect(RecoverySecret.completions(for: "ab", limit: 2) == ["abandon", "ability"])
        #expect(RecoverySecret.completions(for: "Abando ") == ["abandon"])
        #expect(RecoverySecret.completions(for: "").isEmpty)
        #expect(RecoverySecret.completions(for: "qx").isEmpty)
        #expect(RecoverySecret.completions(for: "ab", limit: 0).isEmpty)
        #expect(RecoverySecret.completions(for: "ab", limit: -1).isEmpty)
        #expect(RecoverySecret.isWord(" Zoo"))
        #expect(!RecoverySecret.isWord("zooo"))
    }

    /// The derived keys are fixed forever: if these change, every recovery
    /// envelope and genesis entry already made stops matching its secret.
    @Test func derivedKeysNeverChange() throws {
        let secret = Self.secret(repeating: 0x7f)
        #expect(secret.signingPublicKey.hexString == "03a7e11c9fecb7f83ef8a8e8d875a16bcb592dec295ea9444af6eef2375990e77a")
        #expect(secret.signingPublicKey.count == 33)
        #expect(secret.envelopePublicKey.count == PostQuantumKEM.publicKeySize)
        #expect(secret.hybridSigningPublicKey.postQuantum.count == DevicePostQuantumSigningKey.publicKeySize)
        #expect(Data(SHA256.hash(data: secret.envelopePublicKey)).hexString == "2c934853baa51d010e491d0524382835bbabe2cd46b23927f73e81d6dedd70d8")
        #expect(Data(SHA256.hash(data: secret.hybridSigningPublicKey.postQuantum)).hexString == "9a8df390e90fd59f42f0940c90addd0061fcbe1cce9e90b9c8f94cd1ba62a733")
        #expect(secret.keyAgreementPublicKey.hexString == "02ad33ea7d6068b53284981ae123631c377bafe5bfdff319ff76bc7b0cafc4c151")
    }

    @Test func theHybridSigningKeyNeedsBothHalves() throws {
        let secret = RecoverySecret.generate()
        let message = Data("addDevice".utf8)
        let signature = try secret.hybridSigningKey.signature(for: message)
        #expect(signature.count == HybridPublicKey.signatureSize)
        let publicKey = try RecoverySecret(words: secret.words).hybridSigningPublicKey
        #expect(publicKey == secret.hybridSigningPublicKey)
        #expect(publicKey.isWellFormed)
        #expect(publicKey.isValidSignature(signature, for: message))
        #expect(!publicKey.isValidSignature(signature, for: Data("removeDevice".utf8)))
        // Either half damaged, missing or swapped for another key's.
        var classical = signature
        classical[classical.startIndex + 10] ^= 1
        #expect(!publicKey.isValidSignature(classical, for: message))
        var postQuantum = signature
        postQuantum[postQuantum.endIndex - 10] ^= 1
        #expect(!publicKey.isValidSignature(postQuantum, for: message))
        #expect(!publicKey.isValidSignature(signature.prefix(64), for: message))
        let other = try RecoverySecret.generate().hybridSigningKey.signature(for: message)
        #expect(!publicKey.isValidSignature(signature.prefix(64) + other.dropFirst(64), for: message))
        #expect(!publicKey.isValidSignature(other.prefix(64) + signature.dropFirst(64), for: message))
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

    @Test func anyDeviceLocksANewEpochThatOnlyTheWordsOpen() throws {
        let secret = RecoverySecret.generate()
        // Made once, by the device holding the secret.
        let certificate = try RecoveryKeyCertificate.make(for: secret, accountID: accountID)
        #expect(certificate.isValid(recoverySigningKey: secret.hybridSigningPublicKey, accountID: accountID))

        // Later, another device rotates without knowing the words.
        let epoch = KeyEpoch.generate(number: 2)
        let envelope = try RecoveryEnvelope.seal(epoch, to: certificate)
        #expect(envelope.epochNumber == 2 && envelope.certificate == certificate)
        #expect(envelope.encapsulatedKey.count == PostQuantumKEM.encapsulatedKeySize)

        // A person types their words on a new device.
        let opened = try envelope.open(with: try RecoverySecret(words: secret.words))
        #expect(opened.commitment == epoch.commitment)
        #expect(try opened.key(for: .sessionRecords) == epoch.key(for: .sessionRecords))
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try envelope.open(with: .generate()) }
    }

    @Test func aSubstitutedRecoveryKeyIsCaught() throws {
        let secret = RecoverySecret.generate()
        let impostor = RecoverySecret.generate()
        let signer = secret.hybridSigningPublicKey
        // The server swaps in a key it controls, "signed" by its own key.
        let forged = try RecoveryKeyCertificate.make(for: impostor, accountID: accountID)
        #expect(!forged.isValid(recoverySigningKey: signer, accountID: accountID))
        // The right key, moved to another account.
        let real = try RecoveryKeyCertificate.make(for: secret, accountID: accountID)
        #expect(!real.isValid(recoverySigningKey: signer, accountID: UUID()))
        // The right signature over a different key.
        let swapped = RecoveryKeyCertificate(accountID: accountID, envelopePublicKey: impostor.envelopePublicKey, signature: real.signature)
        #expect(!swapped.isValid(recoverySigningKey: signer, accountID: accountID))
        // Only the ECDSA half right: as if P-256 alone were broken.
        let halfForged = RecoveryKeyCertificate(accountID: accountID, envelopePublicKey: impostor.envelopePublicKey,
                                                signature: try secret.signingKey.signature(for: RecoveryKeyCertificate.signedContent(accountID: accountID, publicKey: impostor.envelopePublicKey))
                                                    + forged.signature.dropFirst(HybridPublicKey.classicalSignatureSize))
        #expect(!halfForged.isValid(recoverySigningKey: signer, accountID: accountID))
    }

    @Test func nothingElseOpensIt() throws {
        let secret = RecoverySecret.generate()
        let certificate = try RecoveryKeyCertificate.make(for: secret, accountID: accountID)
        let envelope = try RecoveryEnvelope.seal(.generate(number: 2), to: certificate)
        // Relabelled to another account or epoch by the server.
        let moved = RecoveryEnvelope(accountID: UUID(), epochNumber: 2, sealedBox: envelope.sealedBox, encapsulatedKey: envelope.encapsulatedKey, certificate: certificate)
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try moved.open(with: secret) }
        let renumbered = RecoveryEnvelope(accountID: accountID, epochNumber: 3, sealedBox: envelope.sealedBox, encapsulatedKey: envelope.encapsulatedKey, certificate: certificate)
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) { try renumbered.open(with: secret) }
        var tampered = envelope.sealedBox
        tampered[tampered.count - 1] ^= 1
        #expect(throws: MindCryptoError.invalidRecoveryEnvelope) {
            try RecoveryEnvelope(accountID: accountID, epochNumber: 2, sealedBox: tampered, encapsulatedKey: envelope.encapsulatedKey, certificate: certificate).open(with: secret)
        }
    }

    @Test func itNeverContainsTheKeysInTheClear() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let envelope = try RecoveryEnvelope.seal(epoch, to: .make(for: .generate(), accountID: accountID))
        #expect(envelope.sealedBox.range(of: epoch.rootKeyMaterial) == nil)
    }
}

struct KeyHistoryEnvelopeTests {
    let accountID = UUID()

    @Test func theNewEpochUnlocksEveryEarlierOne() throws {
        let one = KeyEpoch.generate(number: 1), two = KeyEpoch.generate(number: 2), three = KeyEpoch.generate(number: 3)
        let history = try KeyHistoryEnvelope.seal([two, one], under: three, accountID: accountID)
        #expect(history.epochNumber == 3)
        // A device added after the rotation has only epoch 3, background-loaded.
        let background = KeyEpoch(number: 3, rootKey: SymmetricKey(data: three.rootKeyMaterial))
        let earlier = try history.open(with: background)
        #expect(earlier.map(\.number) == [1, 2])
        #expect(earlier.map(\.commitment) == [one.commitment, two.commitment])
        #expect(try earlier[1].key(for: .sessionRecords) == two.key(for: .sessionRecords))
    }

    @Test func onlyThatEpochOpensItAndItCantBeMoved() throws {
        let history = try KeyHistoryEnvelope.seal([.generate(number: 1)], under: .generate(number: 2), accountID: accountID)
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try history.open(with: .generate(number: 2)) }
        let moved = KeyHistoryEnvelope(accountID: UUID(), epochNumber: 2, sealedBox: history.sealedBox)
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try moved.open(with: .generate(number: 2)) }
        // An epoch can't hide a later one inside.
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try KeyHistoryEnvelope.seal([.generate(number: 3)], under: .generate(number: 2), accountID: accountID) }
    }

    /// External review MC-021: a history holds each earlier epoch still in
    /// use once, with none missing, up to the one before its own. It may
    /// start after epoch 1, as re-encryption retires the oldest.
    @Test func aHistoryHasEveryEpochOnceUpToItsOwn() throws {
        let epochs = (0...5).map { KeyEpoch.generate(number: UInt32($0)) }
        let five = epochs[5]
        // From the oldest kept, not necessarily 1.
        #expect(try KeyHistoryEnvelope.seal([epochs[3], epochs[4]], under: five, accountID: accountID).open(with: five).map(\.number) == [3, 4])
        for bad in [[epochs[1], epochs[2], epochs[4]], [epochs[3]], [epochs[3], epochs[4], epochs[4]], [epochs[0], epochs[1], epochs[2], epochs[3], epochs[4]], []] {
            #expect(throws: MindCryptoError.invalidKeyEnvelope) { try KeyHistoryEnvelope.seal(bad, under: five, accountID: accountID) }
        }

        // One sealed by something else is refused when opened, too.
        func forged(_ numbers: [UInt32]) throws -> KeyHistoryEnvelope {
            let plaintext = try numbers.reduce(into: Data()) { $0.append(try RecoveryEnvelope.plaintext(.generate(number: $1))) }
            let box = try AES.GCM.seal(plaintext, using: five.key(for: .keyHistory), authenticating: KeyHistoryEnvelope.associatedData(accountID: accountID, epochNumber: 5))
            return KeyHistoryEnvelope(accountID: accountID, epochNumber: 5, sealedBox: try #require(box.combined))
        }
        #expect(try forged([3, 4]).open(with: five).count == 2)
        for numbers: [UInt32] in [[4, 3], [1, 2, 4], [4, 4], [0, 1, 2, 3, 4], [2, 3], []] {
            #expect(throws: MindCryptoError.invalidKeyEnvelope) { try forged(numbers).open(with: five) }
        }
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
