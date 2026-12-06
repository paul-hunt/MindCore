// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// A keychain account name for one piece of key material.
///
/// Raw values are stored in the keychain; never rename or reuse one.
public struct KeyAccount: RawRepresentable, Hashable, Sendable {
    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    /// The copy of this item opened by the milliMind passcode (SECURITY_DESIGN.md §2.7). With a
    /// passcode set, a protected item has two copies: this one, protected by
    /// the passcode alone, and the main one, protected by biometrics alone.
    public var passcodeCopy: KeyAccount {
        KeyAccount(rawValue: rawValue + ".passcode")
    }

    /// The local SQLCipher database key (SECURITY_DESIGN.md §2.7; the app opens its database with it).
    public static let databaseKey = KeyAccount(rawValue: "database-key.v1")

    /// This install's device ID (a random UUID string). Not secret, but kept in the
    /// keychain as `ThisDeviceOnly` so a restored backup or Quick Start never
    /// gives two devices the same ID (their hash chains would collide, SECURITY_DESIGN.md §7.3).
    /// Created together with the database key and replaced with it.
    public static let deviceID = KeyAccount(rawValue: "device-id.v1")

    /// Quick Capture inbox public key (X-Wing; older ones X25519), SECURITY_DESIGN.md §2.6. Background
    /// tier, so a locked app can seal captures to it.
    public static let captureInboxPublicKey = KeyAccount(rawValue: "capture-inbox-public.v1")

    /// Quick Capture inbox private key. Stored at the same tier as the database
    /// key and read only to import captures after unlock; the locked capture
    /// path never reads it.
    public static let captureInboxPrivateKey = KeyAccount(rawValue: "capture-inbox-private.v1")

    /// The app-lock item (SECURITY_DESIGN.md §2.7): random bytes at the strict
    /// tier. Unlocking means reading it, so the keychain, not the app's UI,
    /// decides whether authentication succeeded. Its existence is what turns
    /// the lock on, so a restored or edited preference can't turn it off.
    public static let appLock = KeyAccount(rawValue: "app-lock.v1")

    /// Present when Strict Mode is on (SECURITY_DESIGN.md §2.7): the database key and
    /// inbox private key then need the same authentication as the lock. A
    /// marker only; deleting it can't weaken the keys, whose protection lives
    /// on the keys themselves.
    public static let strictModeMarker = KeyAccount(rawValue: "strict-mode.v1")

    /// Present when the milliMind passcode is set, so the unlock screen offers
    /// it. As above, the protection itself lives on the protected items.
    public static let appPasscodeMarker = KeyAccount(rawValue: "app-passcode.v1")

    /// This device's identity keys (SECURITY_DESIGN.md §2.1): the signing,
    /// key-agreement, ML-DSA and X-Wing private keys as one item, so none can exist without
    /// the others. Secure Enclave keys are stored as the enclave's encrypted
    /// handle. Background tier: sync signs and receives key envelopes while
    /// the app is in the background. Created when sync is turned on or
    /// pairing starts, and replaced with the device ID.
    public static let deviceIdentity = KeyAccount(rawValue: "device-identity.v1")

    /// This device's membership key (SECURITY_DESIGN.md §2.1, §4.3): the
    /// private P-256 and ML-DSA keys that sign device-list entries changing
    /// who's in the journal. User-presence tier, so reading it, and using an
    /// enclave half, needs the device owner; background tier only on a
    /// device with no passcode. Made, kept and deleted with `deviceIdentity`,
    /// whose item holds its public half.
    public static let deviceMembershipKey = KeyAccount(rawValue: "device-membership.v1")

    /// This device's sync session (SECURITY_DESIGN.md §12.3): the account ID and the
    /// access and refresh tokens, as JSON. Background tier, so sync can renew
    /// them in the background. The tokens reach ciphertext only, never keys.
    /// Removed on sign-out, when the server ends the session, and with the
    /// device ID, to which the session is bound.
    public static let syncSession = KeyAccount(rawValue: "sync-session.v1")

    /// The Sign in with Apple user identifier for this app, kept only so the
    /// app can ask Apple whether the person revoked milliMind's access, and
    /// sign out if they did. Never sent anywhere.
    public static let appleUserID = KeyAccount(rawValue: "apple-user.v1")

    /// An epoch's root key (SECURITY_DESIGN.md §2.2), 32 bytes. Background tier, so
    /// sync can decrypt in the background (SECURITY_DESIGN.md §2.7).
    public static func epochRootKey(_ number: UInt32) -> KeyAccount {
        KeyAccount(rawValue: "epoch-root.\(number).v1")
    }

    /// An epoch's Session key, as builds before December 2026 kept it
    /// (strict tier, no passcode copy, never read). No longer stored
    /// (SECURITY_DESIGN.md §2.7): the name is kept so old copies can be
    /// deleted (`EpochKeyStore.deleteLegacySessionCopies`).
    public static func epochSessionKey(_ number: UInt32) -> KeyAccount {
        KeyAccount(rawValue: "epoch-session.\(number).v1")
    }

    /// This device's Session space key (SECURITY_DESIGN.md §2.5): 32 bytes, always
    /// strict tier, so it can't be stored on a device without a
    /// passcode. Local, like the database key; made the first time Session
    /// space opens. Removing the device passcode removes it, and with it the
    /// way to open this device's sessions.
    public static let sessionSpaceKey = KeyAccount(rawValue: "session-space.v1")

    /// This device's sync state (account, pinned device-list head, recovery
    /// signing public key, whether the recovery secret was checked), as JSON.
    /// Background tier. Not secret, but it pins the device list, so it lives
    /// with the keys rather than in preferences a backup could restore.
    public static let syncState = KeyAccount(rawValue: "sync-state.v1")

    /// The recovery secret and epoch 1's keys, held only until turning on
    /// sync has uploaded them (usually seconds; longer if the upload is
    /// interrupted), so an interrupted upload can finish with the same keys.
    /// Strict tier where the device has a passcode (`PendingSyncSetupStore`).
    /// Removed as soon as the upload completes; the app never keeps the
    /// recovery secret otherwise (SECURITY_DESIGN.md §6.1).
    public static let pendingSyncSetup = KeyAccount(rawValue: "sync-setup-pending.v1")

    /// A new epoch made for a rotation (removing a device, or freeing
    /// space), held until the `rotateEpoch` entry, the new key envelopes, key
    /// history and recovery envelope are all on the server, so an
    /// interrupted rotation finishes with the same keys. Background tier
    /// (`PendingEpochStore`).
    public static let pendingEpoch = KeyAccount(rawValue: "epoch-pending.v1")
}
