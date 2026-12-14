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
/// Deleted as soon as the upload is done.
public struct PendingSyncSetupStore: Sendable {
    private let keychain: KeychainStore
    static let version: UInt8 = 1

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    public func save(secret: RecoverySecret, epoch: KeyEpoch) throws {
        guard let session = epoch.sessionKeyMaterial else { throw MindCryptoError.sessionKeyUnavailable }
        var data = Data([Self.version])
        data.append(secret.entropyMaterial)
        data.append(contentsOf: withUnsafeBytes(of: epoch.number.bigEndian) { Array($0) })
        data.append(epoch.rootKeyMaterial)
        data.append(session)
        try keychain.delete(account: .pendingSyncSetup)
        do {
            try keychain.add(data, account: .pendingSyncSetup, tier: .strict)
        } catch KeychainError.duplicateItem {
            throw KeychainError.duplicateItem
        } catch {
            // Background only once it's known there's no device passcode:
            // any other failure is passed on.
            guard !DeviceIdentityStore.deviceHasOwnerAuthentication else { throw error }
            try keychain.add(data, account: .pendingSyncSetup, tier: .background)
        }
    }

    /// The held secret and epoch. With a strict-tier item, `context` (one
    /// the person has authenticated, or one that says why it's asking) is
    /// used; without one the system asks.
    public func load(context: LAContext? = nil) throws -> (secret: RecoverySecret, epoch: KeyEpoch)? {
        guard let data = try keychain.read(account: .pendingSyncSetup, context: context) else { return nil }
        let bytes = [UInt8](data)
        guard bytes.count == 1 + 32 + 4 + 32 + 32, bytes[0] == Self.version,
              let secret = RecoverySecret(entropyMaterial: Data(bytes[1..<33]))
        else { throw KeychainError.invalidItem }
        let number = bytes[33..<37].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let epoch = KeyEpoch(number: number, rootKey: SymmetricKey(data: bytes[37..<69]), sessionKey: SymmetricKey(data: bytes[69..<101]))
        return (secret, epoch)
    }

    /// Whether a setup is held, checked without asking the person. Throws
    /// when the keychain can't say: that isn't "no setup", and a setup the
    /// server already committed to must not be discarded or started again
    /// on it (external review MC-045).
    public func exists() throws -> Bool {
        try keychain.exists(account: .pendingSyncSetup)
    }

    public func delete() throws {
        try keychain.delete(account: .pendingSyncSetup)
    }
}
