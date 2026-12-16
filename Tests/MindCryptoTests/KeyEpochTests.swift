// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct KeyEpochTests {
    @Test func domainsDeriveDistinctKeys() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let keys = try KeyDomain.allCases.map { try epoch.key(for: $0).withUnsafeBytes { Data($0) } }
        #expect(Set(keys).count == KeyDomain.allCases.count)
    }

    @Test func derivationIsDeterministic() throws {
        let epoch = KeyEpoch.generate(number: 3)
        let copy = KeyEpoch(number: 3, rootKey: epoch.rootKey, sessionKey: epoch.sessionKey!)
        #expect(try epoch.key(for: .journalRecords) == copy.key(for: .journalRecords))
        #expect(epoch.commitment == copy.commitment)
    }

    @Test func newEpochsAreIndependent() throws {
        let first = KeyEpoch.generate(number: 1)
        let second = KeyEpoch.generate(number: 2)
        #expect(try first.key(for: .journalRecords) != second.key(for: .journalRecords))
        #expect(first.commitment != second.commitment)
    }

    @Test func sessionKeyIsSeparateFromRootKey() throws {
        let epoch = KeyEpoch.generate(number: 1)
        let swapped = KeyEpoch(number: 1, rootKey: epoch.rootKey, sessionKey: SymmetricKey(size: .bits256))
        #expect(try epoch.key(for: .journalRecords) == swapped.key(for: .journalRecords))
        #expect(try epoch.key(for: .sessionRecords) != swapped.key(for: .sessionRecords))
    }

    /// Security review finding 7: a second commitment, keyed from the Session key.
    @Test func theSessionKeyHasItsOwnCommitment() throws {
        let epoch = KeyEpoch.generate(number: 4)
        let swapped = KeyEpoch(number: 4, rootKey: epoch.rootKey, sessionKey: SymmetricKey(size: .bits256))
        #expect(epoch.commitment == swapped.commitment)
        #expect(epoch.sessionKeyCommitment != nil && epoch.sessionKeyCommitment != swapped.sessionKeyCommitment)
        #expect(epoch.sessionKeyCommitment != epoch.commitment)
        #expect(KeyEpoch(number: 4, rootKey: epoch.rootKey, sessionKey: epoch.sessionKey!).sessionKeyCommitment == epoch.sessionKeyCommitment)
        #expect(KeyEpoch(number: 4, rootKey: epoch.rootKey).sessionKeyCommitment == nil)
    }

    @Test func aBackgroundLoadHasOnlyTheRootKey() throws {
        let epoch = KeyEpoch.generate(number: 2)
        let background = KeyEpoch(number: 2, rootKey: epoch.rootKey)
        #expect(!background.hasSessionKey && epoch.hasSessionKey)
        #expect(try background.key(for: .journalRecords) == epoch.key(for: .journalRecords))
        #expect(background.commitment == epoch.commitment)
        // MC-025: a Session key asked of it is an error, not a crash.
        #expect(throws: MindCryptoError.sessionKeyUnavailable) { try background.key(for: .sessionRecords) }
        #expect(throws: MindCryptoError.sessionKeyUnavailable) { try SessionRecordKey(epoch: background, accountID: UUID()) }
        // It can't be wrapped for another device or the recovery envelope.
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(throws: MindCryptoError.sessionKeyUnavailable) { try KeyEnvelope.seal(background, accountID: UUID(), to: device.publicKeys) }
        #expect(throws: MindCryptoError.sessionKeyUnavailable) { try RecoveryEnvelope.seal(background, to: .make(for: .generate(), accountID: UUID())) }
    }
}
