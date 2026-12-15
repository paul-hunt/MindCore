// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

extension RecoveryEnvelope {
    /// Locks `epoch` to the certified recovery public key, checked against
    /// this device's verified device list (SECURITY_DESIGN.md §6.3; external
    /// review MC-020): the certificate is signed by the list's recovery key
    /// for its account, and the epoch is the list's current one and matches
    /// its commitments. So nothing is ever locked to words the list doesn't
    /// name, or for keys it doesn't hold.
    ///
    /// - Throws: `MindSyncError.invalidRecoveryCertificate` or
    ///   `.notCurrentEpoch`.
    public static func seal(_ epoch: KeyEpoch, to certificate: RecoveryKeyCertificate, verifiedBy list: VerifiedDeviceList) throws -> RecoveryEnvelope {
        guard certificate.isValid(recoverySigningKey: list.recoverySigningKey, accountID: list.accountID) else {
            throw MindSyncError.invalidRecoveryCertificate
        }
        guard epoch.number == list.currentEpoch, epoch.sessionKeyCommitment != nil, list.confirms(epoch) else {
            throw MindSyncError.notCurrentEpoch
        }
        return try seal(epoch, to: certificate)
    }
}
