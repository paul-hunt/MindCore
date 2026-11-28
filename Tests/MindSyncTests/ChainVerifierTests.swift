// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto
import Testing
@testable import MindSync

struct ChainVerifierTests {
    let accountID = UUID()
    let device = UUID()

    func envelope(seq: UInt64, prev: Data, body: String = "x") -> SyncEnvelope {
        let header = EnvelopeHeader(authorDeviceID: device, deviceSeq: seq, prevEnvelopeHash: prev, keyEpoch: 1)
        return SyncEnvelope(header: header, ciphertext: Data(body.utf8), signature: Data())
    }

    @Test func acceptsFirstAndNext() {
        let first = envelope(seq: 1, prev: SyncCheckpoint.genesisHash)
        #expect(ChainVerifier.check(first.header, envelopeHash: first.hash(accountID: accountID), against: nil) == .accept)

        let checkpoint = SyncCheckpoint(authorDeviceID: device, deviceSeq: 1, envelopeHash: first.hash(accountID: accountID))
        let second = envelope(seq: 2, prev: first.hash(accountID: accountID))
        #expect(ChainVerifier.check(second.header, envelopeHash: second.hash(accountID: accountID), against: checkpoint) == .accept)
    }

    @Test func detectsGap() {
        let first = envelope(seq: 1, prev: SyncCheckpoint.genesisHash)
        let checkpoint = SyncCheckpoint(authorDeviceID: device, deviceSeq: 1, envelopeHash: first.hash(accountID: accountID))
        let third = envelope(seq: 3, prev: Data(count: 32))
        #expect(ChainVerifier.check(third.header, envelopeHash: third.hash(accountID: accountID), against: checkpoint) == .gap(expected: 2))
    }

    @Test func detectsReplayAndFork() {
        let first = envelope(seq: 1, prev: SyncCheckpoint.genesisHash)
        let checkpoint = SyncCheckpoint(authorDeviceID: device, deviceSeq: 1, envelopeHash: first.hash(accountID: accountID))
        #expect(ChainVerifier.check(first.header, envelopeHash: first.hash(accountID: accountID), against: checkpoint) == .replay)

        let rival = envelope(seq: 1, prev: SyncCheckpoint.genesisHash, body: "different")
        #expect(ChainVerifier.check(rival.header, envelopeHash: rival.hash(accountID: accountID), against: checkpoint) == .fork)
    }

    @Test func detectsBrokenLink() {
        let first = envelope(seq: 1, prev: SyncCheckpoint.genesisHash)
        let checkpoint = SyncCheckpoint(authorDeviceID: device, deviceSeq: 1, envelopeHash: first.hash(accountID: accountID))
        let wrongParent = envelope(seq: 2, prev: Data(repeating: 7, count: 32))
        #expect(ChainVerifier.check(wrongParent.header, envelopeHash: wrongParent.hash(accountID: accountID), against: checkpoint) == .fork)
    }
}
