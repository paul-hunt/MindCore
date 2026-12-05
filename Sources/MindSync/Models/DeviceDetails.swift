// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto

/// A device's name and model. In the device list these are only ever
/// encrypted, under the epoch's device-list-details key (SECURITY_DESIGN.md §4.1).
public struct DeviceDetails: Sendable, Hashable, Codable {
    /// The name the user knows it by, e.g. "Sam's iPhone".
    public let name: String
    /// A model description, e.g. "iPhone 17 Pro" or "MacBook Air".
    public let model: String

    public init(name: String, model: String) {
        self.name = name
        self.model = model
    }

    /// Sealed form: epoch number (4 bytes, big-endian) · AES-GCM combined box
    /// over the padded JSON. The account, device and epoch are bound in.
    func seal(accountID: UUID, deviceID: UUID, epoch: KeyEpoch) throws -> Data {
        let plaintext = try Padding.pad(JSONEncoder.sorted.encode(self))
        let box = try AES.GCM.seal(plaintext, using: epoch.key(for: .deviceListDetails), authenticating: Self.associatedData(accountID: accountID, deviceID: deviceID, epochNumber: epoch.number))
        var sealed = Data()
        sealed.appendBigEndian(epoch.number)
        sealed.append(box.combined!)
        return sealed
    }

    /// Opens sealed details, looking up the epoch they were sealed under.
    public static func open(_ sealed: Data, accountID: UUID, deviceID: UUID, epoch: (UInt32) -> KeyEpoch?) throws -> DeviceDetails {
        let bytes = [UInt8](sealed)
        guard bytes.count > 4 else { throw MindSyncError.invalidDeviceDetails }
        let number = bytes[0..<4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard let key = epoch(number) else { throw MindSyncError.missingEpoch(number) }
        do {
            let box = try AES.GCM.SealedBox(combined: Data(bytes[4...]))
            let padded = try AES.GCM.open(box, using: key.key(for: .deviceListDetails), authenticating: associatedData(accountID: accountID, deviceID: deviceID, epochNumber: number))
            return try JSONDecoder().decode(DeviceDetails.self, from: Padding.unpad(padded))
        } catch {
            throw MindSyncError.invalidDeviceDetails
        }
    }

    static func associatedData(accountID: UUID, deviceID: UUID, epochNumber: UInt32) -> Data {
        var data = Data()
        data.appendLengthPrefixed(Data("milliMind.v1.device-details".utf8))
        data.append(accountID.rawBytes)
        data.append(deviceID.rawBytes)
        data.appendBigEndian(epochNumber)
        return data
    }
}
