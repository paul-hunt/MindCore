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
        newer[8] = 6
        #expect(throws: MindCryptoError.unsupportedBackupVersion) { try JournalBackup(newer) }
        // Relabelled as version 4, whose maker signs less: the contents
        // no longer open, as the version is bound into every chunk.
        var older = file
        older[8] = 4
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(older).open(with: secret) }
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
        #expect(file[8] == 5)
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
        let newer = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.envelopePublicKey,
                                           epoch: epoch, accountID: nil, createdAt: .now, version: 3)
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

    // MARK: The maker (security review finding 11)

    let maker = try! DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)

    @Test func theMakingDeviceSignsAndOnlyItsKeysCheckOut() throws {
        let contents = Data("Signed by the device that made it.".utf8)
        let file = try JournalBackup.seal(contents, recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, epoch: epoch, maker: maker)
        let backup = try JournalBackup(file)
        #expect(backup.version == 5)
        #expect(backup.maker?.deviceID == maker.deviceID)
        #expect(backup.isMade(by: maker.publicKeys))
        #expect(try backup.open(with: secret) == contents)
        #expect(try backup.open(with: epoch) == contents)

        // Another device's keys don't check out, even under the maker's ID.
        let other = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(!backup.isMade(by: other.publicKeys))
        let impostor = try DeviceIdentity.generate(deviceID: maker.deviceID, preferSecureEnclave: false)
        #expect(!backup.isMade(by: impostor.publicKeys))
    }

    /// Anyone who knows the recovery public key can write a backup the words
    /// open. Unsigned, or signed by a device of their own, it doesn't pass
    /// for the person's device; nor does a real signature moved onto it.
    @Test func aBackupWrittenToTheRecoveryKeyByAnyoneElseDoesntPassForTheMakers() throws {
        let unsigned = try JournalBackup(try JournalBackup.seal(Data("Not yours.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey))
        #expect(unsigned.version == 5 && unsigned.maker == nil)
        #expect(!unsigned.isMade(by: maker.publicKeys))
        #expect(try unsigned.open(with: secret) == Data("Not yours.".utf8))

        let attacker = try DeviceIdentity.generate(deviceID: maker.deviceID, preferSecureEnclave: false)
        let forged = try JournalBackup(try JournalBackup.seal(Data("Not yours.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, maker: attacker))
        #expect(!forged.isMade(by: maker.publicKeys))

        // The real maker block spliced onto another backup's header.
        let real = try JournalBackup.seal(Data("Yours.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, maker: maker)
        let fake = try JournalBackup.seal(Data("Not yours.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey)
        let spliced = Self.replacingMaker(of: fake, with: Self.makerBlock(of: real))
        let backup = try JournalBackup(spliced)
        #expect(backup.maker?.deviceID == maker.deviceID)
        #expect(!backup.isMade(by: maker.publicKeys))
        #expect(try backup.open(with: secret) == Data("Not yours.".utf8))

        // A changed header (here its record count) breaks the signature.
        var edited = real
        let range = try #require(edited.range(of: Data("\"recordCount\":1".utf8)))
        edited.replaceSubrange(range, with: Data("\"recordCount\":9".utf8))
        #expect(!(try JournalBackup(edited)).isMade(by: maker.publicKeys))
    }

    @Test func olderUnsignedBackupsStillOpenWithNoMaker() throws {
        for version: UInt8 in [2, 3] {
            let file = try JournalBackup.seal(Data("Older.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey,
                                              epoch: nil, accountID: nil, createdAt: .now, version: version, maker: maker)
            let backup = try JournalBackup(file)
            #expect(backup.maker == nil && !backup.isMade(by: maker.publicKeys))
            #expect(try backup.open(with: secret) == Data("Older.".utf8))
        }
    }

    @Test func aDamagedMakerBlockIsRefused() throws {
        let file = try JournalBackup.seal(Data("x".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, maker: maker)
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(Self.replacingMaker(of: file, with: Data("not json".utf8))) }
        // A length running past the end.
        let headerLength = Int(JournalBackup.readUInt32(file, at: 9))
        var long = file
        long.replaceSubrange((13 + headerLength)..<(17 + headerLength), with: Data([0xFF, 0xFF, 0xFF, 0xFF]))
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(long) }
    }

    /// External review MC-008: from version 5 the maker signs the encrypted
    /// contents, so other contents sealed under the same header and content
    /// key (by someone holding the words or the epoch) don't pass for the
    /// maker's. In version 4 the signature covers the header only.
    @Test func theMakerVouchesForTheContentsFromVersionFive() throws {
        for version: UInt8 in [4, 5] {
            let file = try JournalBackup.seal(Data("Yours.".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey,
                                              epoch: epoch, accountID: nil, createdAt: .now, version: version, maker: maker)
            let real = try JournalBackup(file)
            #expect(real.isMade(by: maker.publicKeys))

            // The content key, from the epoch's recipient, and other
            // contents sealed with it in place of the real chunks.
            let key = try Self.contentKey(of: real, epoch: epoch)
            let headerData = Self.headerData(of: file)
            let box = try AES.GCM.seal(Data("Not yours.".utf8), using: key, nonce: JournalBackup.nonce(0, last: true),
                                       authenticating: JournalBackup.associatedData(header: headerData, version: version))
            let start = Self.bodyStart(of: file)
            var swapped = file.prefix(start)
            swapped.append(JournalBackup.bigEndian(UInt32(box.ciphertext.count + 16)))
            swapped.append(box.ciphertext + box.tag)

            let backup = try JournalBackup(swapped)
            #expect(try backup.open(with: secret) == Data("Not yours.".utf8))
            #expect(backup.maker?.deviceID == maker.deviceID)
            #expect(backup.isMade(by: maker.publicKeys) == (version == 4))
        }
    }

    /// External review MC-014: bounds on what a reader takes.
    @Test func oversizedHeadersRecipientsAndChunksAreRefused() throws {
        let file = try JournalBackup.seal(Data("x".utf8), recordCount: 1, recoveryPublicKey: secret.envelopePublicKey, epoch: epoch, maker: maker)

        // A chunk longer than a full one, properly sealed with the content key.
        let key = try Self.contentKey(of: try JournalBackup(file), epoch: epoch)
        let box = try AES.GCM.seal(Data(count: JournalBackup.chunkSize + 1), using: key, nonce: JournalBackup.nonce(0, last: true),
                                   authenticating: JournalBackup.associatedData(header: Self.headerData(of: file), version: 5))
        var long = file.prefix(Self.bodyStart(of: file))
        long.append(JournalBackup.bigEndian(UInt32(box.ciphertext.count + 16)))
        long.append(box.ciphertext + box.tag)
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(long).open(with: epoch) }

        // A header over 64 KiB, and one with too many recipients.
        func withHeader(_ header: Data) -> Data {
            var out = JournalBackup.magic
            out.append(5)
            out.append(JournalBackup.bigEndian(UInt32(header.count)))
            out.append(header)
            out.append(file.suffix(from: Self.headerEnd(of: file)))
            return out
        }
        let original = try JSONSerialization.jsonObject(with: Self.headerData(of: file)) as! [String: Any]
        var padded = original
        padded["padding"] = String(repeating: "x", count: JournalBackup.maximumHeaderSize)
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(withHeader(try JSONSerialization.data(withJSONObject: padded))) }
        var crowded = original
        let recipients = try #require(original["recipients"] as? [Any])
        crowded["recipients"] = Array(repeating: recipients[0], count: JournalBackup.maximumRecipients + 1)
        #expect(throws: MindCryptoError.invalidBackup) { try JournalBackup(withHeader(try JSONSerialization.data(withJSONObject: crowded))) }
        crowded["recipients"] = Array(repeating: recipients[0], count: JournalBackup.maximumRecipients)
        #expect(try JournalBackup(withHeader(try JSONSerialization.data(withJSONObject: crowded))).header.recipients.count == JournalBackup.maximumRecipients)
    }

    /// The content key, from a backup's epoch recipient.
    static func contentKey(of backup: JournalBackup, epoch: KeyEpoch) throws -> SymmetricKey {
        guard case .epoch(let number, let sealedKey)? = backup.header.recipients.last else { throw MindCryptoError.invalidBackup }
        return SymmetricKey(data: try AES.GCM.open(AES.GCM.SealedBox(combined: sealedKey), using: epoch.key(for: .backups),
                                                   authenticating: backup.header.backupID.rawBytes + JournalBackup.bigEndian(number)))
    }

    static func headerData(of file: Data) -> Data {
        file.subdata(in: 13..<headerEnd(of: file))
    }

    static func headerEnd(of file: Data) -> Int {
        13 + Int(JournalBackup.readUInt32(file, at: 9))
    }

    /// Where the chunks start in a version 4 or 5 file.
    static func bodyStart(of file: Data) -> Int {
        let start = headerEnd(of: file)
        return start + 4 + Int(JournalBackup.readUInt32(file, at: start))
    }

    /// The maker block of a version 4 or 5 file, and the file with it replaced.
    static func makerBlock(of file: Data) -> Data {
        let start = 13 + Int(JournalBackup.readUInt32(file, at: 9))
        let length = Int(JournalBackup.readUInt32(file, at: start))
        return file.subdata(in: (start + 4)..<(start + 4 + length))
    }

    static func replacingMaker(of file: Data, with block: Data) -> Data {
        let start = 13 + Int(JournalBackup.readUInt32(file, at: 9))
        let length = Int(JournalBackup.readUInt32(file, at: start))
        var out = file.prefix(start)
        out.append(JournalBackup.bigEndian(UInt32(block.count)))
        out.append(block)
        out.append(file.suffix(from: start + 4 + length))
        return out
    }
}
