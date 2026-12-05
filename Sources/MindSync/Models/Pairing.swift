// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// The two decisions in pairing (PROJECT.md §5.5 steps 4–6): the trusted
/// device approving, and the new device checking what it was given.
public enum Pairing {
    /// Trusted device, after the user confirmed the new device's name and
    /// model and reauthenticated: adds it to the device list and wraps the
    /// current epoch to it.
    ///
    /// - Parameters:
    ///   - invitation: The code, when the new device showed it. Its keys must
    ///     match the hello's, so a relayed hello can't swap them.
    ///   - epoch: The list's current epoch.
    /// - Returns: The entry to publish, the updated list to pin, and the
    ///   welcome to send.
    public static func approve(
        _ hello: PairingHello,
        shownIn invitation: PairingInvitation?,
        list: VerifiedDeviceList,
        epoch: KeyEpoch,
        identity: DeviceIdentity,
        at date: Date = .now
    ) throws -> (entry: DeviceListEntry, list: VerifiedDeviceList, welcome: PairingWelcome) {
        if let invitation, invitation.displayerRole == .newDevice, !invitation.displayer.matches(hello.device) {
            throw PairingError.keyMismatch
        }
        guard hello.device.isWellFormed else { throw PairingError.keyMismatch }
        guard epoch.number == list.currentEpoch, list.epochCommitments[epoch.number] == epoch.commitment else {
            throw PairingError.wrongEpochKeys
        }
        let (entry, updated) = try DeviceListAuthor.addDevice(hello.device, details: hello.details, epoch: epoch, to: list, signer: .device(identity), at: date)
        let envelope = try KeyEnvelope.seal(epoch, accountID: list.accountID, to: hello.device)
        return (entry, updated, PairingWelcome(accountID: list.accountID, head: updated.head, keyEnvelope: envelope))
    }

    /// New device: verifies the whole device list against the welcome's head
    /// (pinning it), confirms it was added with its own keys, and unwraps the
    /// epoch, checking it against the list's commitment. Only then may sync
    /// begin.
    ///
    /// - Parameters:
    ///   - entries: The full device list, fetched from the server. It may
    ///     extend past the welcome's head, but must include it.
    public static func complete(
        _ welcome: PairingWelcome,
        entries: [DeviceListEntry],
        identity: DeviceIdentity
    ) throws -> (list: VerifiedDeviceList, epoch: KeyEpoch) {
        let list = try VerifiedDeviceList.verify(entries, accountID: welcome.accountID, pinnedHead: welcome.head)
        guard list.authorizedKeys(for: identity.deviceID) == identity.publicKeys else { throw PairingError.notAdded }
        guard welcome.keyEnvelope.accountID == welcome.accountID else { throw PairingError.wrongEpochKeys }
        let epoch: KeyEpoch
        do {
            epoch = try welcome.keyEnvelope.open(with: identity)
        } catch {
            throw PairingError.wrongEpochKeys
        }
        guard let commitment = list.epochCommitments[epoch.number], commitment == epoch.commitment else {
            throw PairingError.wrongEpochKeys
        }
        return (list, epoch)
    }
}
