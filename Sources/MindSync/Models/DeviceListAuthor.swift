// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Makes signed device-list entries (SECURITY_DESIGN.md §4.5).
///
/// Every entry is checked against the author's own verified list before it is
/// returned, so a device can't publish an entry other devices would reject.
public enum DeviceListAuthor {
    /// The first entry of a new account's list, made by its first device when
    /// the user turns on sync. It is self-signed and carries the recovery
    /// signing key and epoch 1's commitment.
    public static func genesis(
        accountID: UUID,
        identity: DeviceIdentity,
        recoverySigningKey: HybridPublicKey,
        epoch: KeyEpoch,
        details: DeviceDetails? = nil,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        precondition(epoch.number == 1, "The genesis entry starts epoch 1")
        let keys = identity.publicKeys
        let unsigned = DeviceListEntry(
            seq: 1,
            prevEntryHash: DeviceListEntry.genesisPrevHash,
            action: .genesis,
            subjectDeviceID: keys.deviceID,
            subjectSigningPublicKey: keys.signingKey,
            subjectKeyAgreementPublicKey: keys.keyAgreementKey,
            subjectPostQuantumSigningPublicKey: keys.postQuantumSigningKey,
            subjectEnvelopePublicKey: keys.envelopeKey,
            recoverySigningPublicKey: recoverySigningKey.classical,
            recoveryPostQuantumSigningPublicKey: recoverySigningKey.postQuantum,
            epochNumber: 1,
            epochCommitment: epoch.commitment,
            signerDeviceID: keys.deviceID,
            timestamp: DeviceListEntry.wholeMilliseconds(date),
            encryptedDetails: try details?.seal(accountID: accountID, deviceID: keys.deviceID, epoch: epoch),
            signature: Data()
        )
        let entry = unsigned.signed(try identity.hybridSigningKey.signature(for: unsigned.signedContent(accountID: accountID)))
        return (entry, try VerifiedDeviceList(genesis: entry, accountID: accountID))
    }

    /// Adds a paired device (SECURITY_DESIGN.md §5.3). `epoch` must be the list's current
    /// epoch; its key encrypts the device's name and model.
    public static func addDevice(
        _ device: DevicePublicKeys,
        details: DeviceDetails?,
        epoch: KeyEpoch,
        to list: VerifiedDeviceList,
        signer: DeviceListSigner,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        let encryptedDetails = try details?.seal(accountID: list.accountID, deviceID: device.deviceID, epoch: epoch)
        return try append(to: list, signer: signer, at: date) { seq, prev, timestamp in
            DeviceListEntry(
                seq: seq, prevEntryHash: prev, action: .addDevice,
                subjectDeviceID: device.deviceID,
                subjectSigningPublicKey: device.signingKey,
                subjectKeyAgreementPublicKey: device.keyAgreementKey,
                subjectPostQuantumSigningPublicKey: device.postQuantumSigningKey,
                subjectEnvelopePublicKey: device.envelopeKey,
                signerDeviceID: signer.deviceID, timestamp: timestamp,
                encryptedDetails: encryptedDetails, signature: Data()
            )
        }
    }

    /// Revokes a device. Follow it straight away with `rotateEpoch` (SECURITY_DESIGN.md §4.6);
    /// until then the list reports `needsEpochRotation`.
    ///
    /// - Parameter lastAcceptedDeviceSeq: The last of its envelopes to keep;
    ///   later ones are rejected.
    public static func revokeDevice(
        _ deviceID: UUID,
        lastAcceptedDeviceSeq: UInt64,
        in list: VerifiedDeviceList,
        signer: DeviceListSigner,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        try append(to: list, signer: signer, at: date) { seq, prev, timestamp in
            DeviceListEntry(
                seq: seq, prevEntryHash: prev, action: .revokeDevice,
                subjectDeviceID: deviceID,
                revokedAfterDeviceSeq: lastAcceptedDeviceSeq,
                signerDeviceID: signer.deviceID, timestamp: timestamp, signature: Data()
            )
        }
    }

    /// Publishes a new epoch's commitment. The caller then wraps the epoch to
    /// every device in the *returned* list (SECURITY_DESIGN.md §4.6 step 3).
    public static func rotateEpoch(
        to epoch: KeyEpoch,
        in list: VerifiedDeviceList,
        signer: DeviceListSigner,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        try append(to: list, signer: signer, at: date) { seq, prev, timestamp in
            DeviceListEntry(
                seq: seq, prevEntryHash: prev, action: .rotateEpoch,
                epochNumber: epoch.number, epochCommitment: epoch.commitment,
                signerDeviceID: signer.deviceID, timestamp: timestamp, signature: Data()
            )
        }
    }

    /// Replaces the recovery signing key (SECURITY_DESIGN.md §6).
    public static func rotateRecovery(
        to recoverySigningKey: HybridPublicKey,
        in list: VerifiedDeviceList,
        signer: DeviceListSigner,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        try append(to: list, signer: signer, at: date) { seq, prev, timestamp in
            DeviceListEntry(
                seq: seq, prevEntryHash: prev, action: .rotateRecovery,
                recoverySigningPublicKey: recoverySigningKey.classical,
                recoveryPostQuantumSigningPublicKey: recoverySigningKey.postQuantum,
                signerDeviceID: signer.deviceID, timestamp: timestamp, signature: Data()
            )
        }
    }

    private static func append(
        to list: VerifiedDeviceList,
        signer: DeviceListSigner,
        at date: Date,
        make: (UInt64, Data, Date) -> DeviceListEntry
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList) {
        let unsigned = make(list.head.seq + 1, list.head.entryHash, DeviceListEntry.wholeMilliseconds(date))
        let entry = unsigned.signed(try signer.key.signature(for: unsigned.signedContent(accountID: list.accountID)))
        var next = list
        try next.append(entry)
        return (entry, next)
    }
}
