// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// One device's identity (SECURITY_DESIGN.md §2.1): its ID
/// and keys. Created when the user turns on sync, or when a new device
/// starts pairing, and never leaves the device.
///
/// The membership key (SECURITY_DESIGN.md §2.1, §4.3) is separate from the
/// keys background sync uses: it alone signs the device-list entries that
/// change who's in the journal, and each use needs the device owner. Its
/// private half is here only when it was just made, or loaded for such a
/// change with the owner's authentication (`MindSecurity.DeviceIdentityStore`).
public struct DeviceIdentity: Sendable {
    public let deviceID: UUID
    /// P-256 ECDSA: record envelopes, and the classical half of hybrid signatures.
    public let signingKey: DeviceSigningKey
    /// P-256: the pairing channel.
    public let keyAgreementKey: DeviceKeyAgreementKey
    /// ML-DSA-65: the post-quantum half of hybrid signatures.
    public let postQuantumSigningKey: DevicePostQuantumSigningKey
    /// X-Wing: receives key envelopes.
    public let envelopeKey: DeviceEnvelopeKey
    /// The membership key's public half, P-256 and ML-DSA-65.
    public let membershipKey: HybridPublicKey
    /// The membership key's private half, when loaded with the owner's
    /// authentication; `nil` for background work.
    public let membershipSigningKey: HybridSigningKey?

    public init(deviceID: UUID, signingKey: DeviceSigningKey, keyAgreementKey: DeviceKeyAgreementKey,
                postQuantumSigningKey: DevicePostQuantumSigningKey, envelopeKey: DeviceEnvelopeKey,
                membershipKey: HybridPublicKey, membershipSigningKey: HybridSigningKey? = nil) {
        self.deviceID = deviceID
        self.signingKey = signingKey
        self.keyAgreementKey = keyAgreementKey
        self.postQuantumSigningKey = postQuantumSigningKey
        self.envelopeKey = envelopeKey
        self.membershipKey = membershipKey
        self.membershipSigningKey = membershipSigningKey
    }

    /// Generates every key, in the Secure Enclave where it can be.
    ///
    /// - Parameter membershipNeedsOwner: whether using the membership key
    ///   needs the device owner (Face ID, Touch ID or passcode). Only a
    ///   device with no passcode, which has no owner check, passes `false`.
    ///   It decides the enclave key's access control; a software key's
    ///   protection is the keychain item's (`DeviceIdentityStore`).
    public static func generate(deviceID: UUID, preferSecureEnclave: Bool = true, membershipNeedsOwner: Bool = true) throws -> DeviceIdentity {
        let membership = try generateMembershipKey(preferSecureEnclave: preferSecureEnclave, needsOwner: membershipNeedsOwner)
        return DeviceIdentity(
            deviceID: deviceID,
            signingKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            keyAgreementKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            postQuantumSigningKey: try .generate(preferSecureEnclave: preferSecureEnclave),
            envelopeKey: try .generate(),
            membershipKey: membership.publicKey,
            membershipSigningKey: membership
        )
    }

    /// A new membership key: both halves in the Secure Enclave where they
    /// can be, each use needing the device owner when `needsOwner`. A half
    /// the enclave won't make that way (ML-DSA on an enclave without it; the
    /// Simulator, which can't make enclave keys that ask for the owner) is
    /// a software key, which `DeviceIdentityStore` keeps in a keychain item
    /// that needs the owner just the same.
    public static func generateMembershipKey(preferSecureEnclave: Bool = true, needsOwner: Bool = true) throws -> HybridSigningKey {
        let access = { try DeviceKeyAccess.membershipUse(userPresence: needsOwner) }
        #if targetEnvironment(simulator)
        // Asking it to fails, after a long wait.
        let preferSecureEnclave = preferSecureEnclave && !needsOwner
        #endif
        let classical: DeviceSigningKey
        if let enclave = try? DeviceSigningKey.generate(preferSecureEnclave: preferSecureEnclave, accessControl: access) {
            classical = enclave
        } else {
            classical = try .generate(preferSecureEnclave: false)
        }
        return HybridSigningKey(
            classical: classical,
            postQuantum: try .generate(preferSecureEnclave: preferSecureEnclave, accessControl: access)
        )
    }

    /// The same identity with the membership key's private half, which
    /// must match its public half.
    public func withMembershipSigningKey(_ key: HybridSigningKey) throws -> DeviceIdentity {
        guard key.publicKey == membershipKey else { throw MindCryptoError.invalidStoredKey }
        return DeviceIdentity(deviceID: deviceID, signingKey: signingKey, keyAgreementKey: keyAgreementKey,
                              postQuantumSigningKey: postQuantumSigningKey, envelopeKey: envelopeKey,
                              membershipKey: membershipKey, membershipSigningKey: key)
    }

    /// The same identity without the membership key's private half.
    public var withoutMembershipSigningKey: DeviceIdentity {
        DeviceIdentity(deviceID: deviceID, signingKey: signingKey, keyAgreementKey: keyAgreementKey,
                       postQuantumSigningKey: postQuantumSigningKey, envelopeKey: envelopeKey, membershipKey: membershipKey)
    }

    /// Signs compaction records, checkpoints and the device-list entries
    /// that don't change who's in the journal (genesis, `rotateEpoch`).
    /// Never needs the owner, so background sync can use it.
    public var hybridSigningKey: HybridSigningKey {
        HybridSigningKey(classical: signingKey, postQuantum: postQuantumSigningKey)
    }

    public var publicKeys: DevicePublicKeys {
        DevicePublicKeys(deviceID: deviceID, signingKey: signingKey.publicKey, keyAgreementKey: keyAgreementKey.publicKey,
                         postQuantumSigningKey: postQuantumSigningKey.publicKey, envelopeKey: envelopeKey.publicKey,
                         membershipSigningKey: membershipKey.classical, membershipPostQuantumSigningKey: membershipKey.postQuantum)
    }
}
