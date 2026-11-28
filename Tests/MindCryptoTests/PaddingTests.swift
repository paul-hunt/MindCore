// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindCrypto

struct PaddingTests {
    @Test(arguments: [0, 1, 1020, 1021, 4000, 65_532, 65_533, 200_000])
    func roundTrip(count: Int) throws {
        let plaintext = Data((0..<count).map { UInt8(truncatingIfNeeded: $0) })
        let padded = try Padding.pad(plaintext)
        #expect(padded.count == Padding.paddedSize(forPlaintextCount: count))
        #expect(try Padding.unpad(padded) == plaintext)
    }

    @Test func bucketBoundaries() {
        #expect(Padding.paddedSize(forPlaintextCount: 0) == 1024)
        #expect(Padding.paddedSize(forPlaintextCount: 1020) == 1024)
        #expect(Padding.paddedSize(forPlaintextCount: 1021) == 2048)
        #expect(Padding.paddedSize(forPlaintextCount: 65_533) == 131_072)
    }

    @Test func rejectsNonZeroPadding() throws {
        var padded = try Padding.pad(Data("abc".utf8))
        padded[padded.count - 1] = 1
        #expect(throws: MindCryptoError.invalidPadding) { try Padding.unpad(padded) }
    }

    @Test func rejectsOversizedLength() {
        var padded = Data(count: 1024)
        padded[0] = 0xFF
        #expect(throws: MindCryptoError.invalidPadding) { try Padding.unpad(padded) }
    }
}
