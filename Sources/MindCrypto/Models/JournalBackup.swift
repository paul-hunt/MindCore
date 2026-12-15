// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// An encrypted, restorable backup of a journal (SECURITY_DESIGN.md §10.1): never
/// protected by a separate password, only by keys the person already has.
///
/// File layout:
///
///     "MMBACKUP" | version (1 byte) | header length (4 bytes, big-endian) |
///     header (JSON) | [maker length (4 bytes) | maker (JSON)] | chunks
///
/// The maker block is in version 4 and 5 files, empty when unsigned.
///
/// The contents are sealed under a random 256-bit content key, in chunks of
/// up to 1 MiB with AES-256-GCM. Each chunk's nonce is its index, with a
/// flag in the first byte on the last chunk, and the SHA-256 of the version
/// byte and header is the associated data (version 1 and 2 files: the
/// header's alone): chunks can't be reordered, dropped, cut short or moved
/// to another backup, and the version can't be rewritten to get past a
/// reader that would refuse the file. The content key is locked for each
/// recipient in the header:
/// - the recovery public key, with HPKE and X-Wing (`PostQuantumKEM`), so
///   the 24 words always open it and a future quantum computer can't
///   (version 2; version 1 files used DHKEM(P-256) and still open);
/// - optionally an epoch's backup key, so any device holding that epoch
///   opens it without the words.
///
/// Version 3 is version 2's encryption with the version bound in, written
/// when the contents gained records that older readers would only partly
/// restore (milliMind's insights): apps that read up to version 2 refuse
/// it as from a newer version rather than restore part of it. What the
/// contents are is the caller's; versions only change when a reader that
/// skips what it doesn't know would get something wrong.
///
/// Version 4 adds the maker block: the device that made the backup signs
/// the version byte and the header's hash with its hybrid key (ECDSA P-256
/// and ML-DSA-65, `HybridPublicKey`), so a restore can tell a backup made
/// by one of the person's devices from one written by anyone who knows the
/// recovery public key (SECURITY_DESIGN.md §10.1). It covers the header
/// (backup ID, recipients and so on) but not the encrypted chunks: anyone
/// holding the content key (the 24 words, or a device with the epoch) could
/// put other contents under a version 4 maker's signature.
///
/// Version 5 signs after sealing, over the version byte, the header's hash,
/// the SHA-256 of the encrypted chunks as stored, and the device ID, under
/// its own label (external review MC-008): the maker vouches for the
/// contents too. The maker block itself isn't covered: removing or
/// replacing it only makes the backup one whose maker can't be checked.
///
/// Readers refuse a header over 64 KiB or with more than 8 recipients, and
/// a chunk longer than a full one (external review MC-014).
public struct JournalBackup: Sendable {
    public struct Header: Sendable, Hashable, Codable {
        public let backupID: UUID
        public let createdAt: Date
        /// The sync account, when the journal syncs.
        public let accountID: UUID?
        /// What's inside, for the restore screen.
        public let recordCount: Int
        public let recipients: [Recipient]
    }

    public enum Recipient: Sendable, Hashable, Codable {
        /// The content key, HPKE-sealed to this recovery public key: X-Wing
        /// (1,216 bytes) from version 2, P-256 (33 bytes) in version 1.
        case recovery(publicKey: Data, encapsulatedKey: Data, sealedKey: Data)
        /// The content key under an epoch's backup key (AES-GCM combined).
        case epoch(number: UInt32, sealedKey: Data)
    }

    /// Who made a version 4 or 5 backup: a device ID and its hybrid signature
    /// over `makerSignedContent`. Which device that is, and whether to
    /// trust it, is for the restoring device to settle from keys it has
    /// verified (its device list, or its own identity).
    public struct Maker: Sendable, Hashable, Codable {
        public let deviceID: UUID
        public let signature: Data
    }

    static let magic = Data("MMBACKUP".utf8)
    static let version: UInt8 = 5
    static let readableVersions: Set<UInt8> = [1, 2, 3, 4, 5]
    /// Version 4's maker label: header only.
    static let makerLabel = Data("milliMind.v1.backup-maker".utf8)
    /// Version 5's: header and encrypted chunks.
    static let contentsMakerLabel = Data("milliMind.v2.backup-maker".utf8)
    /// Far more than two recipients' keys need.
    static let maximumHeaderSize = 64 * 1024
    static let maximumRecipients = 8
    /// Far more than a device ID and a hybrid signature need.
    static let maximumMakerSize = 16 * 1024
    static let chunkSize = 1 << 20
    /// Versions 2 and 3 (the same encryption).
    static let hpkeInfo = Data("milliMind backup v2".utf8)
    /// Version 1's recovery recipient.
    static let legacyHPKEInfo = Data("milliMind backup v1".utf8)
    static let legacyCiphersuite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        encoder.dateEncodingStrategy = .millisecondsSince1970
        return encoder
    }()

    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .millisecondsSince1970
        return decoder
    }()

    // MARK: Making one

    /// Seals `contents` for the X-Wing recovery public key and, optionally, an
    /// epoch, signed by `maker` (this device's identity) when given. Throws
    /// `legacyRecoveryKey` for a P-256 recovery key.
    public static func seal(
        _ contents: Data,
        recordCount: Int,
        recoveryPublicKey: Data,
        epoch: KeyEpoch? = nil,
        accountID: UUID? = nil,
        createdAt: Date = .now,
        maker: DeviceIdentity? = nil
    ) throws -> Data {
        try seal(contents, recordCount: recordCount, recoveryPublicKey: recoveryPublicKey, epoch: epoch, accountID: accountID, createdAt: createdAt, version: version, maker: maker)
    }

    /// `version` 1 seals to a P-256 recovery key, as the first builds did,
    /// 2 without the version bound in, 3 without a maker block, and 4 with
    /// a maker who signs the header only: only so tests can prove those
    /// files still open.
    static func seal(
        _ contents: Data,
        recordCount: Int,
        recoveryPublicKey: Data,
        epoch: KeyEpoch?,
        accountID: UUID?,
        createdAt: Date,
        version: UInt8,
        maker: DeviceIdentity? = nil
    ) throws -> Data {
        let backupID = UUID()
        let contentKey = SymmetricKey(size: .bits256)
        let keyBytes = contentKey.withUnsafeBytes { Data($0) }

        var recipients: [Recipient]
        if version == 1 {
            var sender = try HPKE.Sender(recipientKey: try P256.KeyAgreement.PublicKey(compressedRepresentation: recoveryPublicKey),
                                         ciphersuite: legacyCiphersuite, info: legacyHPKEInfo)
            recipients = [.recovery(publicKey: recoveryPublicKey, encapsulatedKey: sender.encapsulatedKey, sealedKey: try sender.seal(keyBytes, authenticating: backupID.rawBytes))]
        } else {
            guard !DevicePublicKeys.isWellFormedKey(recoveryPublicKey) else { throw MindCryptoError.legacyRecoveryKey }
            let sealed = try PostQuantumKEM.seal(keyBytes, to: recoveryPublicKey, info: hpkeInfo, authenticating: backupID.rawBytes)
            recipients = [.recovery(publicKey: recoveryPublicKey, encapsulatedKey: sealed.encapsulatedKey, sealedKey: sealed.ciphertext)]
        }
        if let epoch {
            let box = try AES.GCM.seal(keyBytes, using: epoch.key(for: .backups), authenticating: backupID.rawBytes + bigEndian(epoch.number))
            guard let combined = box.combined else { throw MindCryptoError.invalidBackup }
            recipients.append(.epoch(number: epoch.number, sealedKey: combined))
        }

        let header = Header(backupID: backupID, createdAt: createdAt, accountID: accountID, recordCount: recordCount, recipients: recipients)
        let headerData = try encoder.encode(header)

        // The chunks first, so a version 5 maker can sign them.
        let aad = Self.associatedData(header: headerData, version: version)
        let chunks = stride(from: 0, to: max(contents.count, 1), by: chunkSize).map { start in
            contents.subdata(in: start..<min(start + chunkSize, contents.count))
        }
        var body = Data()
        for (index, chunk) in chunks.enumerated() {
            let box = try AES.GCM.seal(chunk, using: contentKey, nonce: nonce(index, last: index == chunks.count - 1), authenticating: aad)
            let sealed = box.ciphertext + box.tag
            body.append(bigEndian(UInt32(sealed.count)))
            body.append(sealed)
        }

        var out = magic
        out.append(version)
        out.append(bigEndian(UInt32(headerData.count)))
        out.append(headerData)
        if version >= 4 {
            var block = Data()
            if let maker {
                let signed = makerSignedContent(header: headerData, version: version, deviceID: maker.deviceID, body: body)
                block = try encoder.encode(Maker(deviceID: maker.deviceID, signature: try maker.hybridSigningKey.signature(for: signed)))
            }
            out.append(bigEndian(UInt32(block.count)))
            out.append(block)
        }
        out.append(body)
        return out
    }

    // MARK: Reading one

    public let header: Header
    /// The file's format version.
    public let version: UInt8
    /// Who signed it, if anyone (version 4 on). Not to be believed until
    /// `isMade(by:)` checks it against keys this device has verified.
    public let maker: Maker?
    private let headerData: Data
    private let body: Data

    /// Reads the header; nothing is decrypted yet.
    public init(_ file: Data) throws {
        let bytes = Data(file)
        guard bytes.count > Self.magic.count + 5, bytes.prefix(Self.magic.count) == Self.magic else { throw MindCryptoError.invalidBackup }
        var offset = Self.magic.count
        version = bytes[bytes.startIndex + offset]
        guard Self.readableVersions.contains(version) else { throw MindCryptoError.unsupportedBackupVersion }
        offset += 1
        let length = Int(Self.readUInt32(bytes, at: offset))
        offset += 4
        guard length > 0, length <= Self.maximumHeaderSize, offset + length <= bytes.count else { throw MindCryptoError.invalidBackup }
        headerData = bytes.subdata(in: bytes.startIndex + offset ..< bytes.startIndex + offset + length)
        offset += length
        var maker: Maker?
        if version >= 4 {
            guard offset + 4 <= bytes.count else { throw MindCryptoError.invalidBackup }
            let makerLength = Int(Self.readUInt32(bytes, at: offset))
            offset += 4
            guard makerLength <= Self.maximumMakerSize, offset + makerLength <= bytes.count else { throw MindCryptoError.invalidBackup }
            if makerLength > 0 {
                let block = bytes.subdata(in: bytes.startIndex + offset ..< bytes.startIndex + offset + makerLength)
                guard let decoded = try? Self.decoder.decode(Maker.self, from: block) else { throw MindCryptoError.invalidBackup }
                maker = decoded
            }
            offset += makerLength
        }
        self.maker = maker
        body = bytes.subdata(in: bytes.startIndex + offset ..< bytes.endIndex)
        do {
            header = try Self.decoder.decode(Header.self, from: headerData)
        } catch {
            throw MindCryptoError.invalidBackup
        }
        guard header.recipients.count <= Self.maximumRecipients else { throw MindCryptoError.invalidBackup }
    }

    /// Whether the device with `keys` signed this backup: its maker block
    /// names that device and holds both halves of a valid signature by it.
    /// `false` for an unsigned backup, or one from before version 4. From
    /// version 5 that vouches for the encrypted contents; in version 4, for
    /// the header only (see the type's notes).
    public func isMade(by keys: DevicePublicKeys) -> Bool {
        guard let maker, maker.deviceID == keys.deviceID else { return false }
        let signed = Self.makerSignedContent(header: headerData, version: version, deviceID: maker.deviceID, body: body)
        return keys.hybridSigningKey.isValidSignature(maker.signature, for: signed)
    }

    /// The epochs a device could open it with.
    public var epochNumbers: [UInt32] {
        header.recipients.compactMap { if case .epoch(let number, _) = $0 { number } else { nil } }
    }

    /// Opens it with the 24 words.
    public func open(with secret: RecoverySecret) throws -> Data {
        let postQuantum = secret.envelopePublicKey
        let legacy = secret.keyAgreementPublicKey
        for case .recovery(let publicKey, let encapsulatedKey, let sealedKey) in header.recipients where publicKey == postQuantum || publicKey == legacy {
            do {
                let key: Data
                if publicKey == postQuantum {
                    key = try PostQuantumKEM.open(sealedKey, encapsulatedKey: encapsulatedKey, with: secret.envelopeKey, info: Self.hpkeInfo, authenticating: header.backupID.rawBytes)
                } else {
                    var recipient = try HPKE.Recipient(privateKey: secret.keyAgreementKey, ciphersuite: Self.legacyCiphersuite, info: Self.legacyHPKEInfo, encapsulatedKey: encapsulatedKey)
                    key = try recipient.open(sealedKey, authenticating: header.backupID.rawBytes)
                }
                return try contents(with: SymmetricKey(data: key))
            } catch {
                throw MindCryptoError.invalidBackup
            }
        }
        throw MindCryptoError.wrongRecoverySecret
    }

    /// Opens it with an epoch this device holds.
    public func open(with epoch: KeyEpoch) throws -> Data {
        for case .epoch(let number, let sealedKey) in header.recipients where number == epoch.number {
            do {
                let key = try AES.GCM.open(AES.GCM.SealedBox(combined: sealedKey), using: epoch.key(for: .backups), authenticating: header.backupID.rawBytes + Self.bigEndian(number))
                return try contents(with: SymmetricKey(data: key))
            } catch {
                throw MindCryptoError.invalidBackup
            }
        }
        throw MindCryptoError.invalidBackup
    }

    private func contents(with key: SymmetricKey) throws -> Data {
        let aad = Self.associatedData(header: headerData, version: version)
        var out = Data()
        var offset = 0
        var index = 0
        var sawLast = false
        while offset < body.count {
            guard !sawLast, offset + 4 <= body.count else { throw MindCryptoError.invalidBackup }
            let length = Int(Self.readUInt32(body, at: offset))
            offset += 4
            guard length >= 16, length <= Self.chunkSize + 16, offset + length <= body.count else { throw MindCryptoError.invalidBackup }
            let sealed = body.subdata(in: body.startIndex + offset ..< body.startIndex + offset + length)
            offset += length
            let isLast = offset == body.count
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(index, last: isLast), ciphertext: sealed.dropLast(16), tag: sealed.suffix(16))
            out.append(try AES.GCM.open(box, using: key, authenticating: aad))
            sawLast = isLast
            index += 1
        }
        guard sawLast else { throw MindCryptoError.invalidBackup }
        return out
    }

    // MARK: Helpers

    /// What every chunk authenticates: from version 3 the version byte and
    /// the header, before that the header alone.
    static func associatedData(header: Data, version: UInt8) -> Data {
        Data(SHA256.hash(data: version >= 3 ? Data([version]) + header : header))
    }

    /// What the maker signs: a label, the version byte, the hash every chunk
    /// authenticates (so the header), from version 5 the SHA-256 of the
    /// encrypted chunks as stored, and its own device ID.
    static func makerSignedContent(header: Data, version: UInt8, deviceID: UUID, body: Data) -> Data {
        var data = version >= 5 ? contentsMakerLabel : makerLabel
        data.append(version)
        data.append(associatedData(header: header, version: version))
        if version >= 5 { data.append(Data(SHA256.hash(data: body))) }
        data.append(deviceID.rawBytes)
        return data
    }

    /// The chunk index, big-endian, with 0x80 in the first byte on the last.
    static func nonce(_ index: Int, last: Bool) -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        withUnsafeBytes(of: UInt64(index).bigEndian) { bytes.replaceSubrange(4..<12, with: $0) }
        if last { bytes[0] = 0x80 }
        return try! AES.GCM.Nonce(data: bytes)
    }

    static func bigEndian<T: FixedWidthInteger>(_ value: T) -> Data {
        withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }

    static func readUInt32(_ data: Data, at offset: Int) -> UInt32 {
        data[data.startIndex + offset ..< data.startIndex + offset + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
    }
}
