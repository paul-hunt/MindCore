// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

/// Encrypted backups (SECURITY_DESIGN.md §10.1).
struct JournalBackupTests {
    let secret = RecoverySecret.generate()
    let epoch = KeyEpoch.generate(number: 3)

    @Test func theWordsOrTheEpochOpenItAndNothingElse() throws {
        let contents = Data("Every entry, as records.".utf8)
        let file = try JournalBackup.seal(contents, recordCount: 7, recoveryPublicKey: secret.envelopePublicKey, epoch: epoch, accountID: UUID())
        #expect(file.range(of: contents) == nil)

        let backup = try JournalBackup(file)
        #expect(backup.header.recordCount == 7)
        #expect(backup.epochNumbers == [3])
        #expect(try backup.open(with: secret) == contents)
        #expect(try backup.open(with: epoch) == contents)

        #expect(throws: MindCryptoError.wrongRecoverySecret) { try backup.open(with: RecoverySecret.generate()) }
        #expect(throws: MindCryptoError.invalidBackup) { try backup.open(with: KeyEpoch.generate(number: 3)) }
        #expect(throws: MindCryptoError.invalidBackup) { try backup.open(with: KeyEpoch.generate(number: 4)) }
    }

    @Test func largeContentsSpanChunksAndAnyChangeIsCaught() throws {
        let contents = Data((0..<(2_500_000)).map { UInt8($0 % 251) })
        let file = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.envelopePublicKey)
        #expect(try JournalBackup(file).open(with: secret) == contents)

        // A flipped byte anywhere in the contents.
        var flipped = file
        flipped[flipped.count - 100] ^= 1
        #expect(throws: (any Error).self) { try JournalBackup(flipped).open(with: secret) }
        // The last chunk cut off: the one before isn't marked last.
        let headerEnd = file.count - (contents.count - 2 * (1 << 20)) - 16 - 4
        #expect(throws: (any Error).self) { try JournalBackup(file.prefix(headerEnd)).open(with: secret) }
        // Something appended.
        #expect(throws: (any Error).self) { try JournalBackup(file + Data([0, 0, 0, 16]) + Data(count: 16)).open(with: secret) }
        // Not a backup at all, or from a newer version.
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(Data("hello".utf8)) }
        var newer = file
        newer[8] = 4
        #expect(throws: MindCryptoError.unsupportedBackupVersion) { try JournalBackup(newer) }
    }

    @Test func versionOneBackupsToTheOlderP256KeyStillOpen() throws {
        let contents = Data("Made before X-Wing.".utf8)
        let file = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.keyAgreementPublicKey,
                                          epoch: nil, accountID: nil, createdAt: .now, version: 1)
        #expect(file[8] == 1)
        #expect(try JournalBackup(file).open(with: RecoverySecret(words: secret.words)) == contents)
        #expect(throws: MindCryptoError.wrongRecoverySecret) { try JournalBackup(file).open(with: RecoverySecret.generate()) }
    }

    @Test func newBackupsAreXWingAndRefuseTheOlderKey() throws {
        let file = try JournalBackup.seal(Data("x".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey)
        #expect(file[8] == 3)
        guard case .recovery(let publicKey, let encapsulatedKey, _)? = try JournalBackup(file).header.recipients.first else {
            Issue.record("No recovery recipient")
            return
        }
        #expect(publicKey.count == PostQuantumKEM.publicKeySize)
        #expect(encapsulatedKey.count == PostQuantumKEM.encapsulatedKeySize)
        #expect(throws: MindCryptoError.legacyRecoveryKey) {
            try JournalBackup.seal(Data(), recordCount: 0, recoveryPublicKey: secret.keyAgreementPublicKey)
        }
    }

    @Test func versionTwoBackupsStillOpenAndVersionThreeCantPassForOne() throws {
        let contents = Data("Made before insights were in backups.".utf8)
        let older = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.envelopePublicKey,
                                           epoch: epoch, accountID: nil, createdAt: .now, version: 2)
        #expect(older[8] == 2)
        #expect(try JournalBackup(older).version == 2)
        #expect(try JournalBackup(older).open(with: secret) == contents)
        #expect(try JournalBackup(older).open(with: epoch) == contents)

        // A version 3 file relabelled as version 2, so an older reader would
        // take it: the contents no longer open.
        let newer = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, epoch: epoch)
        #expect(try JournalBackup(newer).version == 3)
        var relabelled = newer
        relabelled[8] = 2
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(relabelled).open(with: secret) }
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(relabelled).open(with: epoch) }
    }

    @Test func anEmptyJournalStillMakesABackup() throws {
        let file = try JournalBackup.seal(Data(), recordCount: 0, recoveryPublicKey: secret.envelopePublicKey)
        #expect(try JournalBackup(file).open(with: secret).isEmpty)
    }
}
