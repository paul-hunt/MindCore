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

    /// Security review 2026-12, finding 3: chains start at 1, so position 0
    /// is never accepted, from scratch or linked to an earlier position 0.
    @Test func positionZeroIsNeverAccepted() {
        let zero = envelope(seq: 0, prev: SyncCheckpoint.genesisHash)
        #expect(ChainVerifier.check(zero.header, envelopeHash: zero.hash(accountID: accountID), against: nil) == .fork)
        let atZero = SyncCheckpoint(authorDeviceID: device, deviceSeq: 0, envelopeHash: zero.hash(accountID: accountID))
        let again = envelope(seq: 0, prev: atZero.envelopeHash, body: "again")
        #expect(ChainVerifier.check(again.header, envelopeHash: again.hash(accountID: accountID), against: atZero) == .fork)
        // A stored position at 0 (from an anchor, say) is no starting point either.
        let first = envelope(seq: 1, prev: atZero.envelopeHash)
        #expect(ChainVerifier.check(first.header, envelopeHash: first.hash(accountID: accountID), against: atZero) == .fork)
    }

    /// Positions at the top of the range neither overflow nor wrap.
    @Test func theLargestPositionsDontOverflow() {
        let top = envelope(seq: .max, prev: Data(repeating: 1, count: 32))
        let atTop = SyncCheckpoint(authorDeviceID: device, deviceSeq: .max, envelopeHash: top.hash(accountID: accountID))
        #expect(ChainVerifier.check(top.header, envelopeHash: top.hash(accountID: accountID), against: atTop) == .replay)
        #expect(ChainVerifier.check(top.header, envelopeHash: top.hash(accountID: accountID), against: nil) == .gap(expected: 1))
        let below = SyncCheckpoint(authorDeviceID: device, deviceSeq: .max - 1, envelopeHash: Data(repeating: 1, count: 32))
        #expect(ChainVerifier.check(top.header, envelopeHash: top.hash(accountID: accountID), against: below) == .accept)
    }
}
