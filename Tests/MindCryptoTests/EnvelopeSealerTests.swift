// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

struct EnvelopeSealerTests {
    let accountID = UUID()
    let epoch = KeyEpoch.generate(number: 1)
    let header = EnvelopeHeader(authorDeviceID: UUID(), deviceSeq: 1, prevEnvelopeHash: Data(count: 32), keyEpoch: 1)

    @Test func roundTrip() throws {
        let plaintext = Data("A thought worth keeping.".utf8)
        let key = try epoch.key(for: .journalRecords)
        let sealed = try EnvelopeSealer.seal(plaintext, header: header, accountID: accountID, using: key)
        #expect(try EnvelopeSealer.open(sealed, header: header, accountID: accountID, using: key) == plaintext)
    }

    @Test func ciphertextSizeIsBucketed() throws {
        let key = try epoch.key(for: .journalRecords)
        let short = try EnvelopeSealer.seal(Data("hi".utf8), header: header, accountID: accountID, using: key)
        let longer = try EnvelopeSealer.seal(Data(repeating: 0x41, count: 900), header: header, accountID: accountID, using: key)
        #expect(short.count == longer.count)
    }

    @Test func tamperedHeaderFails() throws {
        let key = try epoch.key(for: .journalRecords)
        let sealed = try EnvelopeSealer.seal(Data("x".utf8), header: header, accountID: accountID, using: key)
        let altered = EnvelopeHeader(envelopeID: header.envelopeID, authorDeviceID: header.authorDeviceID, deviceSeq: 2, prevEnvelopeHash: header.prevEnvelopeHash, keyEpoch: 1)
        #expect(throws: (any Error).self) {
            try EnvelopeSealer.open(sealed, header: altered, accountID: accountID, using: key)
        }
    }

    @Test func otherAccountFails() throws {
        let key = try epoch.key(for: .journalRecords)
        let sealed = try EnvelopeSealer.seal(Data("x".utf8), header: header, accountID: accountID, using: key)
        #expect(throws: (any Error).self) {
            try EnvelopeSealer.open(sealed, header: header, accountID: UUID(), using: key)
        }
    }

    @Test func wrongDomainKeyFails() throws {
        let sealed = try EnvelopeSealer.seal(Data("x".utf8), header: header, accountID: accountID, using: epoch.key(for: .journalRecords))
        #expect(throws: (any Error).self) {
            try EnvelopeSealer.open(sealed, header: header, accountID: accountID, using: epoch.key(for: .derivedRecords))
        }
    }
}
