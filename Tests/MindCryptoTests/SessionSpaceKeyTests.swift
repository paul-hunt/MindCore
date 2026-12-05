// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
@testable import MindCrypto
import Testing

struct SessionSpaceKeyTests {
    let text = Data("Talk about sleep and the late meetings.".utf8)

    @Test func sealedRecordsOpenOnlyForTheirOwnRecord() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        #expect(try key.open(sealed, recordID: id) == text)
        #expect(sealed.range(of: Data("sleep".utf8)) == nil)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(sealed, recordID: UUID()) }
    }

    @Test func anotherKeyCannotOpenIt() throws {
        let id = UUID()
        let sealed = try SessionSpaceKey.generate().seal(text, recordID: id)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionSpaceKey.generate().open(sealed, recordID: id) }
    }

    @Test func tamperingIsDetected() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        var sealed = try key.seal(text, recordID: id)
        sealed[sealed.count - 1] ^= 0x01
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(sealed, recordID: id) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(Data([2]) + sealed.dropFirst(), recordID: id) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(Data(), recordID: id) }
    }

    @Test func storedMaterialRoundTrips() throws {
        let key = SessionSpaceKey.generate()
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        let restored = try SessionSpaceKey(material: key.material)
        #expect(try restored.open(sealed, recordID: id) == text)
        #expect(throws: MindCryptoError.invalidStoredKey) { try SessionSpaceKey(material: Data(count: 16)) }
    }

    @Test func aWrappedCopyOpensOnlyWithItsRecoveryWords() throws {
        let key = SessionSpaceKey.generate()
        let secret = RecoverySecret.generate()
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        let wrapped = try WrappedSessionSpaceKey(key, recoveryPublicKey: secret.envelopePublicKey)
        let stored = try WrappedSessionSpaceKey(encoded: try wrapped.encoded())
        #expect(stored == wrapped)
        #expect(try stored.open(with: secret).open(sealed, recordID: id) == text)
        #expect(wrapped.sealedKey.range(of: key.material) == nil)
        #expect(throws: MindCryptoError.wrongRecoverySecret) { try stored.open(with: RecoverySecret.generate()) }
    }

    @Test func aDamagedWrappedCopyIsRefused() throws {
        let secret = RecoverySecret.generate()
        let wrapped = try WrappedSessionSpaceKey(SessionSpaceKey.generate(), recoveryPublicKey: secret.envelopePublicKey)
        var sealedKey = wrapped.sealedKey
        sealedKey[sealedKey.startIndex] ^= 0x01
        let damaged = WrappedSessionSpaceKey(recoveryPublicKey: wrapped.recoveryPublicKey, encapsulatedKey: wrapped.encapsulatedKey, sealedKey: sealedKey)
        #expect(throws: MindCryptoError.invalidStoredKey) { try damaged.open(with: secret) }
        #expect(throws: MindCryptoError.invalidPublicKey) { try WrappedSessionSpaceKey(SessionSpaceKey.generate(), recoveryPublicKey: Data(count: 33)) }
        #expect(throws: MindCryptoError.legacyRecoveryKey) { try WrappedSessionSpaceKey(SessionSpaceKey.generate(), recoveryPublicKey: secret.keyAgreementPublicKey) }
    }

    @Test func aCopySealedToTheOlderP256KeyStillOpens() throws {
        let key = SessionSpaceKey.generate()
        let secret = RecoverySecret.generate()
        let publicKey = secret.keyAgreementPublicKey
        var sender = try HPKE.Sender(recipientKey: try P256.KeyAgreement.PublicKey(compressedRepresentation: publicKey),
                                     ciphersuite: JournalBackup.legacyCiphersuite, info: WrappedSessionSpaceKey.legacyHPKEInfo)
        let sealedKey = try sender.seal(key.material, authenticating: publicKey)
        let legacy = WrappedSessionSpaceKey(recoveryPublicKey: publicKey, encapsulatedKey: sender.encapsulatedKey, sealedKey: sealedKey)
        #expect(legacy.isLegacy)
        #expect(try legacy.open(with: RecoverySecret(words: secret.words)).material == key.material)
        #expect(!(try WrappedSessionSpaceKey(key, recoveryPublicKey: secret.envelopePublicKey)).isLegacy)
    }
}
