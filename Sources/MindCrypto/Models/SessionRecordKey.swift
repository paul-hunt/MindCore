// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The key for Session space records on their way between the person's
/// devices (PROJECT.md §5.2, §9.4; design/SESSION_SYNC.md): derived from an
/// epoch's Session key, which travels to every listed device in its key
/// envelope (X-Wing) and is never derived from the root key.
///
/// A session is sealed under it as a whole (AES-256-GCM), with the
/// account, the epoch and the session's ID bound in as associated data, so
/// a sealed session can't be moved to another session, epoch or account.
/// The sealed bytes then travel inside an ordinary envelope under the root
/// key, so sync never needs this key and can run while the device is locked.
///
/// On a device it's kept only sealed under that device's Session space key
/// (`sealed(under:)`), so it's protected exactly as Session space is.
public struct SessionRecordKey: Sendable {
    public let accountID: UUID
    public let epochNumber: UInt32
    private let key: SymmetricKey

    static let format: UInt8 = 1
    static let domain = Data("milliMind.v1.session-record".utf8)
    static let cacheDomain = "milliMind.v1.session-record-key"

    /// The key for `epoch`, which must be the full epoch (from a key
    /// envelope or the key history), not a background load of its root key.
    public init(epoch: KeyEpoch, accountID: UUID) throws {
        guard epoch.hasSessionKey else { throw MindCryptoError.sessionKeyUnavailable }
        self.accountID = accountID
        self.epochNumber = epoch.number
        self.key = epoch.key(for: .sessionRecords)
    }

    private init(accountID: UUID, epochNumber: UInt32, key: SymmetricKey) {
        self.accountID = accountID
        self.epochNumber = epochNumber
        self.key = key
    }

    private func associatedData(for recordID: UUID) -> Data {
        var data = Data()
        data.appendLengthPrefixed(Self.domain)
        data.append(Self.format)
        data.append(accountID.rawBytes)
        data.appendBigEndian(epochNumber)
        data.append(recordID.rawBytes)
        return data
    }

    /// Seals one session: a format byte, then the AES-GCM nonce, ciphertext and tag.
    public func seal(_ plaintext: Data, recordID: UUID) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, authenticating: associatedData(for: recordID))
        guard let combined = box.combined else { throw MindCryptoError.invalidSessionRecord }
        return Data([Self.format]) + combined
    }

    /// Opens a session sealed by `seal(_:recordID:)` for the same session,
    /// epoch and account.
    public func open(_ sealed: Data, recordID: UUID) throws -> Data {
        guard sealed.first == Self.format else { throw MindCryptoError.invalidSessionRecord }
        do {
            let box = try AES.GCM.SealedBox(combined: sealed.dropFirst())
            return try AES.GCM.open(box, using: key, authenticating: associatedData(for: recordID))
        } catch {
            throw MindCryptoError.invalidSessionRecord
        }
    }

    // MARK: Kept on this device under the Session space key

    /// The ID this key is sealed under in the Session space, one per
    /// account and epoch, so a cached key can't be passed off as another's.
    static func cacheRecordID(accountID: UUID, epochNumber: UInt32) -> UUID {
        var input = Data(cacheDomain.utf8)
        input.append(accountID.rawBytes)
        input.appendBigEndian(epochNumber)
        var bytes = Array(SHA256.hash(data: input).prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x50 // a name-based UUID shape
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                           bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }

    /// This key sealed under the device's Session space key, to keep.
    public func sealed(under spaceKey: SessionSpaceKey) throws -> Data {
        let material = key.withUnsafeBytes { Data($0) }
        return try spaceKey.seal(material, recordID: Self.cacheRecordID(accountID: accountID, epochNumber: epochNumber))
    }

    /// A key kept by `sealed(under:)`, for the same account and epoch.
    public init(sealed: Data, accountID: UUID, epochNumber: UInt32, under spaceKey: SessionSpaceKey) throws {
        let material = try spaceKey.open(sealed, recordID: Self.cacheRecordID(accountID: accountID, epochNumber: epochNumber))
        guard material.count == 32 else { throw MindCryptoError.invalidStoredKey }
        self.init(accountID: accountID, epochNumber: epochNumber, key: SymmetricKey(data: material))
    }
}
