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

    /// Every domain's key and both commitments for a fixed epoch, computed
    /// independently (Python's hmac and hashlib, RFC 5869). A changed label,
    /// info layout or input key fails here (SECURITY_INVARIANTS.md INV-036).
    @Test func everyDerivedKeyIsAsShipped() throws {
        let epoch = KeyEpoch(number: 7, rootKey: SymmetricKey(data: Data(0..<32)), sessionKey: SymmetricKey(data: Data(32..<64)))
        let expected: [(KeyDomain, String)] = [
            (.journalRecords, "35b604ad26f3959ce6318d89af82e466d945a8e2c32a2e0aef20e465abcc35cd"),
            (.derivedRecords, "0a731ca8446a249da46b4b3b8cd48a9087c6ddc67c91880c2fa2a5da3fca1ce6"),
            (.deviceListDetails, "993368b22ab0610640950a30b09a83f2daf4aa20ccdc805d70b3405b3b66dffe"),
            (.checkpoints, "8c6edc888768d5e5a828249f7db1e3379dc4c9e0f3b84e5c51b67af88e384522"),
            (.jobKeys, "23972b371892547b5825bc2b466b22120174ba420a481ec671e20e32077ccbad"),
            (.keyHistory, "94ba62ca90b44d7f54e1870b01cf66b9e8e13ae15e4074dc2fe35c70d00c379c"),
            (.sessionRecords, "0258cdaadde0cd1839a8f35a510808edf406cee9576b5f392399f4bae3d8a73f"),
            (.keyCommitment, "e613959ddb887f68baf5b5eafc56f427430e112d98c02ff9996f522dc45e474e"),
            (.sessionKeyCommitment, "51429a030e2e91111ff4c1ba9b596415594674178f2e01b2e9aadc7029683cde"),
            (.backups, "d0f6fdd7b589876590b009747c08bcc6ac4fc7acb7ab3ee11b85587aa435fded"),
            (.largeObjects, "d687ae9da39f9456f8e2abee43f54f041b3b39fc12030d8a7424eb693ac0082b"),
        ]
        #expect(Set(expected.map(\.0)) == Set(KeyDomain.allCases), "A new domain needs its vector here")
        for (domain, hex) in expected {
            #expect(Self.hex(try epoch.key(for: domain)) == hex, "\(domain)")
        }
        #expect(Self.hex(epoch.commitment) == "905041c6309cad42a7b50ef18afe8b6f606c06cdb2a39663c4535ab0d2d37042")
        #expect(Self.hex(try #require(epoch.sessionKeyCommitment)) == "c9788030a6ca30ee784a44a56aba5f00530c21fdbcfc6e028939aceb0a0047fa")
        #expect(Self.hex(epoch.jobKeysKey) == Self.hex(try epoch.key(for: .jobKeys)))
    }

    private static func hex(_ key: SymmetricKey) -> String {
        key.withUnsafeBytes { hex(Data($0)) }
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
