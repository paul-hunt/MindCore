// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
@testable import MindCrypto
import Testing

/// Sessions between devices under the epoch Session key (SECURITY_DESIGN.md §2.8).
struct SessionRecordKeyTests {
    let text = Data("How did it go? Better than last time.".utf8)
    let account = UUID()

    @Test func aSessionOpensOnlyForItsOwnSessionEpochAndAccount() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let key = try SessionRecordKey(epoch: epoch, accountID: account)
        let id = UUID()
        let sealed = try key.seal(text, recordID: id)
        #expect(sealed.range(of: Data("Better".utf8)) == nil)
        // Another device holding the same epoch opens it.
        #expect(try SessionRecordKey(epoch: epoch, accountID: account).open(sealed, recordID: id) == text)

        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(sealed, recordID: UUID()) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(epoch: epoch, accountID: UUID()).open(sealed, recordID: id) }
        let rebadged = KeyEpoch(number: 2, rootKey: SymmetricKey(size: .bits256), sessionKey: SymmetricKey(size: .bits256))
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(epoch: rebadged, accountID: account).open(sealed, recordID: id) }
        var tampered = sealed
        tampered[tampered.count - 1] ^= 0x01
        #expect(throws: MindCryptoError.invalidSessionRecord) { try key.open(tampered, recordID: id) }
    }

    @Test func aNewEpochIsANewKeyAndTheRootKeyAloneIsNotEnough() throws {
        let first = KeyEpoch.generate(number: 1)
        let second = KeyEpoch.generate(number: 2)
        let id = UUID()
        let sealed = try SessionRecordKey(epoch: first, accountID: account).seal(text, recordID: id)
        // A removed device holding only epoch 1 can't read what's sealed under epoch 2.
        let later = try SessionRecordKey(epoch: second, accountID: account).seal(text, recordID: id)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(epoch: first, accountID: account).open(later, recordID: id) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(epoch: second, accountID: account).open(sealed, recordID: id) }
        // Background work loads only the root key: no Session records.
        let background = KeyEpoch(number: 1, rootKey: first.rootKey)
        #expect(throws: MindCryptoError.sessionKeyUnavailable) { try SessionRecordKey(epoch: background, accountID: self.account) }
    }

    @Test func theSessionKeyTravelsInTheKeyEnvelope() throws {
        let epoch = KeyEpoch.generate(number: 3)
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let envelope = try KeyEnvelope.seal(epoch, accountID: account, to: device.publicKeys)
        let id = UUID()
        let sealed = try SessionRecordKey(epoch: epoch, accountID: account).seal(text, recordID: id)
        let opened = try envelope.open(with: device)
        #expect(try SessionRecordKey(epoch: opened, accountID: account).open(sealed, recordID: id) == text)
    }

    @Test func keptUnderTheSessionSpaceKeyOnlyThatKeyOpensIt() throws {
        let epoch = KeyEpoch.generate(number: 4)
        let key = try SessionRecordKey(epoch: epoch, accountID: account)
        let space = SessionSpaceKey.generate()
        let kept = try key.sealed(under: space)
        let restored = try SessionRecordKey(sealed: kept, accountID: account, epochNumber: 4, under: space)
        let id = UUID()
        #expect(try restored.open(key.seal(text, recordID: id), recordID: id) == text)
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(sealed: kept, accountID: account, epochNumber: 5, under: space) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(sealed: kept, accountID: UUID(), epochNumber: 4, under: space) }
        #expect(throws: MindCryptoError.invalidSessionRecord) { try SessionRecordKey(sealed: kept, accountID: account, epochNumber: 4, under: .generate()) }
    }
}
