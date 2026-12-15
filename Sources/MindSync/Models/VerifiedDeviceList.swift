// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// A device list this device has verified itself, entry by entry, from the
/// genesis entry (SECURITY_DESIGN.md §4.3).
///
/// Every entry's signature is hybrid, ECDSA and ML-DSA-65, and both halves
/// must verify (SECURITY_DESIGN.md §9.2): adding a device needs both broken.
///
/// This is the only source of truth for which devices are trusted. Before
/// wrapping keys to a device or accepting its records, check it here: never
/// trust a server-supplied list, authorization state or public key.
public struct VerifiedDeviceList: Sendable {
    public let accountID: UUID
    public private(set) var head: DeviceListHead
    /// Trusted devices, by ID.
    public private(set) var devices: [UUID: AuthorizedDevice] = [:]
    /// Revoked devices, by ID. A revoked ID is never trusted again.
    public private(set) var revoked: [UUID: RevokedDevice] = [:]
    /// The current recovery signing key, both halves (SECURITY_DESIGN.md §6.2).
    public private(set) var recoverySigningKey: HybridPublicKey
    /// The newest key epoch.
    public private(set) var currentEpoch: UInt32
    /// `KeyEpoch.commitment` for every epoch, by number.
    public private(set) var epochCommitments: [UInt32: Data]
    /// `KeyEpoch.sessionKeyCommitment` for every epoch, by number.
    public private(set) var sessionKeyCommitments: [UInt32: Data]
    /// The list position where each epoch began (genesis or its `rotateEpoch`).
    public private(set) var epochStartSeqs: [UInt32: UInt64] = [1: 1]
    /// The list position of the entry that introduced the current recovery
    /// key (genesis or the newest `rotateRecovery`).
    public private(set) var recoveryKeySeq: UInt64 = 1
    /// A device was revoked and the keys haven't been rotated yet. Until they
    /// are, nothing but another revocation or the rotation may be appended,
    /// and no new content should be written (SECURITY_DESIGN.md §4.6).
    public private(set) var needsEpochRotation = false

    /// Entry hashes by position (`entryHashes[seq - 1]`).
    private var entryHashes: [Data]

    /// Verifies a whole list.
    ///
    /// - Parameter pinnedHead: The head this device verified last, if any. A
    ///   list that stops short of it is a rollback; one whose entry at that
    ///   position has a different hash is a fork.
    public static func verify(_ entries: [DeviceListEntry], accountID: UUID, pinnedHead: DeviceListHead? = nil) throws(DeviceListError) -> VerifiedDeviceList {
        guard let genesis = entries.first else { throw .empty }
        var list = try VerifiedDeviceList(genesis: genesis, accountID: accountID)
        try list.checkPin(pinnedHead)
        for entry in entries.dropFirst() {
            try list.append(entry)
            try list.checkPin(pinnedHead)
        }
        if let pinnedHead, list.head.seq < pinnedHead.seq {
            throw .rollback(pinnedSeq: pinnedHead.seq, receivedSeq: list.head.seq)
        }
        return list
    }

    /// Starts a list from its genesis entry.
    public init(genesis entry: DeviceListEntry, accountID: UUID) throws(DeviceListError) {
        let seq = entry.seq
        guard seq == 1 else { throw .sequenceGap(expected: 1, found: seq) }
        guard entry.prevEntryHash == DeviceListEntry.genesisPrevHash else { throw .brokenLink(seq: seq) }
        guard entry.action == .genesis, entry.hasValidTimestamp,
              let keys = entry.subjectKeys, keys.isWellFormed,
              entry.signerDeviceID == keys.deviceID,
              let recoveryKey = entry.recoverySigningKey, recoveryKey.isWellFormed,
              entry.epochNumber == 1,
              let commitment = entry.epochCommitment, commitment.count == 32,
              let sessionCommitment = entry.sessionKeyCommitment, sessionCommitment.count == 32,
              entry.revokedAfterDeviceSeq == nil
        else { throw .invalidEntry(seq: seq) }
        guard keys.hybridSigningKey.isValidSignature(entry.signature, for: entry.signedContent(accountID: accountID)) else {
            throw .badSignature(seq: seq)
        }
        try Self.checkRecoveryProof(entry, by: recoveryKey, accountID: accountID)
        let hash = entry.hash(accountID: accountID)
        self.accountID = accountID
        self.head = DeviceListHead(seq: 1, entryHash: hash)
        self.entryHashes = [hash]
        self.devices = [keys.deviceID: AuthorizedDevice(keys: keys, addedAtSeq: 1, encryptedDetails: entry.encryptedDetails)]
        self.recoverySigningKey = recoveryKey
        self.currentEpoch = 1
        self.epochCommitments = [1: commitment]
        self.sessionKeyCommitments = [1: sessionCommitment]
    }

    /// Verifies and applies the next entry. On error the list is unchanged.
    public mutating func append(_ entry: DeviceListEntry) throws(DeviceListError) {
        let seq = entry.seq
        guard seq == head.seq + 1 else { throw .sequenceGap(expected: head.seq + 1, found: seq) }
        guard entry.prevEntryHash == head.entryHash else { throw .brokenLink(seq: seq) }
        guard entry.hasValidTimestamp else { throw .invalidEntry(seq: seq) }

        // Who signed it, and are they allowed to? A device changes who's in
        // the journal only with its membership key, which needs its owner;
        // its everyday key, which background sync holds, can't (§4.3).
        let signerKey: HybridPublicKey
        if let signer = entry.signerDeviceID {
            guard let device = devices[signer] else { throw .unauthorizedSigner(seq: seq) }
            signerKey = entry.action.changesMembership ? device.keys.membershipKey : device.keys.hybridSigningKey
        } else {
            signerKey = recoverySigningKey
        }
        guard signerKey.isValidSignature(entry.signature, for: entry.signedContent(accountID: accountID)) else {
            throw .badSignature(seq: seq)
        }
        if needsEpochRotation, entry.action != .revokeDevice, entry.action != .rotateEpoch {
            throw .rotationRequired(seq: seq)
        }
        // Only the entries that need them carry a recovery proof or a
        // Session key commitment.
        if entry.action != .rotateRecovery, entry.recoverySignature != nil { throw .invalidEntry(seq: seq) }
        if entry.action != .rotateEpoch, entry.sessionKeyCommitment != nil { throw .invalidEntry(seq: seq) }
        if entry.action != .revokeDevice, entry.revokedAfterEnvelopeHash != nil { throw .invalidEntry(seq: seq) }

        var next = self
        switch entry.action {
        case .genesis:
            throw .invalidEntry(seq: seq)

        case .addDevice:
            guard let keys = entry.subjectKeys, keys.isWellFormed,
                  !entry.hasRecoveryKey, entry.epochNumber == nil,
                  entry.epochCommitment == nil, entry.revokedAfterDeviceSeq == nil,
                  devices[keys.deviceID] == nil, revoked[keys.deviceID] == nil,
                  !knownSigningKeys.contains(keys.signingKey), !knownSigningKeys.contains(keys.membershipSigningKey)
            else { throw .invalidEntry(seq: seq) }
            next.devices[keys.deviceID] = AuthorizedDevice(keys: keys, addedAtSeq: seq, encryptedDetails: entry.encryptedDetails)

        case .revokeDevice:
            // The cutoff names its envelope by hash too; none kept is the
            // zero hash a chain starts from.
            guard let subject = entry.subjectDeviceID, let device = devices[subject],
                  let lastSeq = entry.revokedAfterDeviceSeq,
                  let lastHash = entry.revokedAfterEnvelopeHash, lastHash.count == 32,
                  (lastSeq == 0) == (lastHash == SyncCheckpoint.genesisHash),
                  entry.subjectSigningPublicKey == nil || entry.subjectSigningPublicKey == device.keys.signingKey,
                  entry.subjectKeyAgreementPublicKey == nil, entry.subjectPostQuantumSigningPublicKey == nil, entry.subjectEnvelopePublicKey == nil,
                  entry.subjectMembershipSigningPublicKey == nil, entry.subjectMembershipPostQuantumSigningPublicKey == nil,
                  !entry.hasRecoveryKey, entry.epochNumber == nil, entry.epochCommitment == nil
            else { throw .invalidEntry(seq: seq) }
            next.devices[subject] = nil
            next.revoked[subject] = RevokedDevice(keys: device.keys, addedAtSeq: device.addedAtSeq, revokedAtSeq: seq, lastAcceptedDeviceSeq: lastSeq, lastAcceptedEnvelopeHash: lastHash)
            next.needsEpochRotation = true

        case .rotateEpoch:
            guard let number = entry.epochNumber, number == currentEpoch + 1,
                  let commitment = entry.epochCommitment, commitment.count == 32,
                  let sessionCommitment = entry.sessionKeyCommitment, sessionCommitment.count == 32,
                  entry.subjectDeviceID == nil, !entry.hasSubjectKeys, !entry.hasRecoveryKey, entry.revokedAfterDeviceSeq == nil
            else { throw .invalidEntry(seq: seq) }
            next.currentEpoch = number
            next.epochCommitments[number] = commitment
            next.sessionKeyCommitments[number] = sessionCommitment
            next.epochStartSeqs[number] = seq
            next.needsEpochRotation = false

        case .rotateRecovery:
            guard let key = entry.recoverySigningKey, key.isWellFormed,
                  key.classical != recoverySigningKey.classical, key.postQuantum != recoverySigningKey.postQuantum,
                  entry.subjectDeviceID == nil, !entry.hasSubjectKeys, entry.epochNumber == nil, entry.epochCommitment == nil, entry.revokedAfterDeviceSeq == nil
            else { throw .invalidEntry(seq: seq) }
            // Signed by a device or the old recovery key, and proven by the new one.
            try Self.checkRecoveryProof(entry, by: key, accountID: accountID)
            next.recoverySigningKey = key
            next.recoveryKeySeq = seq
        }

        let hash = entry.hash(accountID: accountID)
        next.head = DeviceListHead(seq: seq, entryHash: hash)
        next.entryHashes.append(hash)
        self = next
    }

    /// Whether this list includes `head`: the same entry at the same position.
    public func contains(_ head: DeviceListHead) -> Bool {
        guard head.seq >= 1, head.seq <= UInt64(entryHashes.count) else { return false }
        return entryHashes[Int(head.seq - 1)] == head.entryHash
    }

    /// Whether an author who had seen `head` should already have been
    /// writing under a newer epoch than `epoch` (SECURITY_DESIGN.md §7.2): its record
    /// under the old epoch is then refused.
    public func isStale(_ epoch: UInt32, seenHead head: DeviceListHead) -> Bool {
        epochStartSeqs.contains { $0.key > epoch && $0.value <= head.seq }
    }

    /// Whether `epoch` is the one this list committed to under its number:
    /// the root key always, and the Session key too when the epoch has one
    /// (every epoch from a key envelope, key history or recovery envelope
    /// does; a background load from this device's keychain doesn't).
    /// Check this before trusting keys from anywhere but this device.
    public func confirms(_ epoch: KeyEpoch) -> Bool {
        guard let commitment = epochCommitments[epoch.number], commitment == epoch.commitment else { return false }
        guard let sessionCommitment = epoch.sessionKeyCommitment else { return true }
        return sessionKeyCommitments[epoch.number] == sessionCommitment
    }

    /// The current epoch began before the current recovery key was put in
    /// (SECURITY_DESIGN.md §6.5): the words it replaced, and any recovery
    /// envelope sealed to them, can still open it. Rotate to a new epoch.
    public var epochPredatesRecoveryKey: Bool {
        (epochStartSeqs[currentEpoch] ?? 1) < recoveryKeySeq
    }

    /// The public keys of `deviceID` if it is trusted now.
    public func authorizedKeys(for deviceID: UUID) -> DevicePublicKeys? {
        devices[deviceID]?.keys
    }

    /// The recovery key an entry introduces must have signed it
    /// (SECURITY_DESIGN.md §4.4), so a list can't name the person's recovery
    /// key, which anyone can read, without someone who held the words.
    private static func checkRecoveryProof(_ entry: DeviceListEntry, by key: HybridPublicKey, accountID: UUID) throws(DeviceListError) {
        guard let proof = entry.recoverySignature else { throw .missingRecoveryProof(seq: entry.seq) }
        guard key.isValidSignature(proof, for: entry.recoveryProofContent(accountID: accountID)) else {
            throw .badRecoveryProof(seq: entry.seq)
        }
    }

    private func checkPin(_ pin: DeviceListHead?) throws(DeviceListError) {
        guard let pin, pin.seq == head.seq else { return }
        guard pin.entryHash == head.entryHash else { throw .fork(seq: pin.seq) }
    }

    /// Signing and membership keys (P-256 halves) of every device ever
    /// listed, trusted or revoked, and the recovery key's.
    private var knownSigningKeys: Set<Data> {
        let keys = devices.values.map(\.keys) + revoked.values.map(\.keys)
        return Set(keys.map(\.signingKey) + keys.map(\.membershipSigningKey) + [recoverySigningKey.classical])
    }
}
