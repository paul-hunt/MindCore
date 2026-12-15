// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Every earlier epoch's keys, locked under a newer epoch's key-history key
/// (SECURITY_DESIGN.md §2.4, §4.6 step 4). Published with each rotation, so a
/// device added later, which receives only the current epoch, can still read
/// the journal's history.
///
/// AES-256-GCM under `KeyEpoch.key(for: .keyHistory)` of `epochNumber`, with
/// the account and epoch number bound in. A device trusts each epoch inside
/// only after checking its commitments against the verified device list.
public struct KeyHistoryEnvelope: Sendable, Hashable, Codable {
    public let accountID: UUID
    /// The epoch whose key locks it. It holds every earlier epoch still in
    /// use: contiguous, ending at `epochNumber - 1`, from the oldest kept
    /// (history re-encryption retires older ones, so not always epoch 1).
    public let epochNumber: UInt32
    /// AES-GCM combined box.
    public let sealedBox: Data

    static let label = Data("milliMind key history v1".utf8)
    static let recordSize = 4 + 32 + 32

    public init(accountID: UUID, epochNumber: UInt32, sealedBox: Data) {
        self.accountID = accountID
        self.epochNumber = epochNumber
        self.sealedBox = sealedBox
    }

    /// Locks `earlier` (each a full epoch) under `current`. Throws
    /// `invalidKeyEnvelope` unless their numbers are unique, contiguous, at
    /// least 1 and end at `current.number - 1` (external review MC-021).
    public static func seal(_ earlier: [KeyEpoch], under current: KeyEpoch, accountID: UUID) throws -> KeyHistoryEnvelope {
        let sorted = earlier.sorted(by: { $0.number < $1.number })
        guard isHistory(sorted.map(\.number), below: current.number) else { throw MindCryptoError.invalidKeyEnvelope }
        var plaintext = Data()
        for epoch in sorted {
            plaintext.append(try RecoveryEnvelope.plaintext(epoch))
        }
        let box = try AES.GCM.seal(plaintext, using: current.key(for: .keyHistory), authenticating: associatedData(accountID: accountID, epochNumber: current.number))
        guard let combined = box.combined else { throw MindCryptoError.invalidKeyEnvelope }
        return KeyHistoryEnvelope(accountID: accountID, epochNumber: current.number, sealedBox: combined)
    }

    /// The earlier epochs, unlocked with `current`, held to the same rule as
    /// `seal`.
    public func open(with current: KeyEpoch) throws -> [KeyEpoch] {
        guard current.number == epochNumber else { throw MindCryptoError.invalidKeyEnvelope }
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(AES.GCM.SealedBox(combined: sealedBox), using: current.key(for: .keyHistory), authenticating: Self.associatedData(accountID: accountID, epochNumber: epochNumber))
        } catch {
            throw MindCryptoError.invalidKeyEnvelope
        }
        guard plaintext.count % Self.recordSize == 0 else { throw MindCryptoError.invalidKeyEnvelope }
        let bytes = [UInt8](plaintext)
        let epochs = stride(from: 0, to: bytes.count, by: Self.recordSize).map { start in
            let number = bytes[start..<start + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[start + 4..<start + 36]), sessionKey: SymmetricKey(data: bytes[start + 36..<start + 68]))
        }
        guard Self.isHistory(epochs.map(\.number), below: epochNumber) else { throw MindCryptoError.invalidKeyEnvelope }
        return epochs
    }

    /// Whether `numbers`, in order, run one by one from at least 1 up to
    /// `current - 1`. None at all is allowed only below epoch 2.
    static func isHistory(_ numbers: [UInt32], below current: UInt32) -> Bool {
        guard let first = numbers.first else { return current <= 1 }
        return first >= 1 && numbers.last.map { $0 + 1 == current } == true
            && zip(numbers, numbers.dropFirst()).allSatisfy { $0 + 1 == $1 }
    }

    static func associatedData(accountID: UUID, epochNumber: UInt32) -> Data {
        var data = Data()
        data.appendLengthPrefixed(label)
        data.append(accountID.rawBytes)
        data.appendBigEndian(epochNumber)
        return data
    }
}
