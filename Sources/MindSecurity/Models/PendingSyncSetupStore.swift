// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import LocalAuthentication
import MindCrypto

/// Holds the new recovery secret and first epoch while turning on sync
/// uploads the genesis entry and envelopes (SECURITY_DESIGN.md §2.7, §6).
///
/// The upload usually takes seconds, but if it's stopped part-way (offline,
/// or waiting for a subscription) it must finish with the same keys: the
/// genesis entry already on the server commits to them. That can be days,
/// so the item is strict tier, this device only: it can't be read while the
/// device is locked, and reading it asks for the person (setup only resumes
/// in the foreground, with them there). On a device without a passcode,
/// where a strict-tier item can't be stored and the tiers don't differ, it
/// is background tier. Only then: a strict-tier write that fails on a
/// device with a passcode is an error, never a reason to store it with
/// less protection (external review MC-040).
///
/// One setup at a time, bound to its account, and never replaced: saving
/// another while one is held is refused, so the keys a genesis entry
/// committed to can't be overwritten (MC-041); loading names the account,
/// and another account's setup is refused (MC-043). `delete` is the
/// explicit end of a setup, finished or abandoned. Deleted as soon as the
/// upload is done.
///
/// Version 2: `0x02 ‖ account ID (16) ‖ recovery entropy (32) ‖ epoch number
/// (4, big-endian) ‖ root key (32) ‖ Session key (32)`. Version 1, from
/// earlier builds, has no account ID; it is still read, for the account the
/// caller names, so a setup interrupted before updating can finish.
public struct PendingSyncSetupStore: Sendable {
    private let keychain: KeychainStore
    static let version: UInt8 = 2

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// Holds the setup for `accountID`. Saving the same setup again is a
    /// no-op if it can be checked without asking the person; anything else
    /// while a setup is held is refused with `.conflictingItem`.
    public func save(secret: RecoverySecret, epoch: KeyEpoch, accountID: UUID) throws {
        guard let session = epoch.sessionKeyMaterial else { throw MindCryptoError.sessionKeyUnavailable }
        var data = Data([Self.version])
        data.append(contentsOf: withUnsafeBytes(of: accountID.uuid) { Array($0) })
        data.append(secret.entropyMaterial)
        data.append(contentsOf: withUnsafeBytes(of: epoch.number.bigEndian) { Array($0) })
        data.append(epoch.rootKeyMaterial)
        data.append(session)
        do {
            do {
                try keychain.add(data, account: .pendingSyncSetup, tier: .strict)
            } catch KeychainError.duplicateItem {
                throw KeychainError.duplicateItem
            } catch {
                // Background only once it's known there's no device passcode:
                // any other failure is passed on.
                guard !keychain.deviceHasOwnerAuthentication else { throw error }
                try keychain.add(data, account: .pendingSyncSetup, tier: .background)
            }
        } catch KeychainError.duplicateItem {
            let stored = try? keychain.readWithoutAsking(account: .pendingSyncSetup)
            guard stored == data else { throw KeychainError.conflictingItem }
        }
    }

    /// The held setup for `accountID`, or nil if none is held. Another
    /// account's is refused with `.conflictingItem`. With a strict-tier
    /// item, `context` (one the person has authenticated, or one that says
    /// why it's asking) is used; without one the system asks.
    public func load(accountID: UUID, context: LAContext? = nil) throws -> (secret: RecoverySecret, epoch: KeyEpoch)? {
        guard let data = try keychain.read(account: .pendingSyncSetup, context: context) else { return nil }
        var bytes = [UInt8](data)
        switch bytes.first {
        case 1 where bytes.count == 101:
            bytes.removeFirst()
        case 2 where bytes.count == 117:
            let stored = UUID(uuid: (bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
                                     bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15], bytes[16]))
            guard stored == accountID else { throw KeychainError.conflictingItem }
            bytes.removeFirst(17)
        default:
            throw KeychainError.invalidItem
        }
        guard let secret = RecoverySecret(entropyMaterial: Data(bytes[0..<32])) else { throw KeychainError.invalidItem }
        let number = bytes[32..<36].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let epoch = KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[36..<68]), sessionKey: SymmetricKey(data: bytes[68..<100]))
        return (secret, epoch)
    }

    /// Whether a setup is held, checked without asking the person. Throws
    /// when the keychain can't say: that isn't "no setup", and a setup the
    /// server already committed to must not be discarded or started again
    /// on it (external review MC-045).
    public func exists() throws -> Bool {
        try keychain.exists(account: .pendingSyncSetup)
    }

    /// Ends the held setup: it finished, or it is abandoned by a caller that
    /// knows none of it reached the server.
    public func delete() throws {
        try keychain.delete(account: .pendingSyncSetup)
    }
}
