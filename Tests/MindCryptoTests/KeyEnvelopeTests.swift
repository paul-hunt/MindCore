// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct KeyEnvelopeTests {
    let accountID = UUID()

    @Test func wrapsAnEpochToOneDevice() throws {
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let epoch = KeyEpoch.generate(number: 3)
        let envelope = try KeyEnvelope.seal(epoch, accountID: accountID, to: device.publicKeys)

        let opened = try envelope.open(with: device)
        #expect(opened.number == 3)
        #expect(opened.commitment == epoch.commitment)
        #expect(try opened.key(for: .sessionRecords) == epoch.key(for: .sessionRecords))
        #expect(try opened.key(for: .journalRecords) == epoch.key(for: .journalRecords))
    }

    @Test func onlyTheRecipientCanOpenIt() throws {
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let other = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let envelope = try KeyEnvelope.seal(.generate(number: 1), accountID: accountID, to: device.publicKeys)

        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try envelope.open(with: other) }
        // Same ID, different keys: as if the server substituted a key.
        let impostor = DeviceIdentity(deviceID: device.deviceID, signingKey: other.signingKey, keyAgreementKey: other.keyAgreementKey,
                                      postQuantumSigningKey: other.postQuantumSigningKey, envelopeKey: other.envelopeKey, membershipKey: other.membershipKey)
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try envelope.open(with: impostor) }
    }

    @Test func relabelledEnvelopesDoNotOpen() throws {
        let device = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let envelope = try KeyEnvelope.seal(.generate(number: 2), accountID: accountID, to: device.publicKeys)

        let otherAccount = KeyEnvelope(accountID: UUID(), recipientDeviceID: envelope.recipientDeviceID, epochNumber: 2, encapsulatedKey: envelope.encapsulatedKey, ciphertext: envelope.ciphertext)
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try otherAccount.open(with: device) }
        let otherEpoch = KeyEnvelope(accountID: accountID, recipientDeviceID: envelope.recipientDeviceID, epochNumber: 5, encapsulatedKey: envelope.encapsulatedKey, ciphertext: envelope.ciphertext)
        #expect(throws: MindCryptoError.invalidKeyEnvelope) { try otherEpoch.open(with: device) }
    }

    @Test(.enabled(if: SecureEnclave.isAvailable, "No Secure Enclave"))
    func secureEnclaveRecipientOpensIt() throws {
        let device = try DeviceIdentity.generate(deviceID: UUID())
        let epoch = KeyEpoch.generate(number: 1)
        let opened = try KeyEnvelope.seal(epoch, accountID: accountID, to: device.publicKeys).open(with: device)
        #expect(opened.commitment == epoch.commitment)
    }
}
