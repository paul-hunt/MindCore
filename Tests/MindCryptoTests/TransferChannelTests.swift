// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Testing
@testable import MindCrypto

/// Moving a journal straight between two devices (SECURITY_DESIGN.md §10.2): the
/// code, and the channel only its holders can use.
struct TransferChannelTests {
    @Test func theCodeRoundTripsThroughItsQRPayload() throws {
        let code = TransferCode.generate()
        #expect(code.secret.count == 32)
        #expect(code.payload.hasPrefix("millimind-transfer:1:"))
        let scanned = try TransferCode(payload: code.payload)
        #expect(scanned.id == code.id)
        #expect(scanned.secret == code.secret)
        #expect(TransferCode.generate().secret != code.secret)
    }

    @Test func otherCodesAreRefused() {
        for payload in ["", "millimind-pairing:abc", "millimind-transfer:1:short:AAAA", "millimind-transfer:1:abcdefgh:AAAA",
                        "millimind-transfer:2:abcdefgh:" + Data(count: 32).base64URLEncoded] {
            #expect(throws: MindCryptoError.invalidTransferCode) { try TransferCode(payload: payload) }
        }
    }

    @Test func aCodeLastsFiveMinutes() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let code = TransferCode.generate(now: start)
        #expect(!code.isExpired(at: start.addingTimeInterval(299)))
        #expect(code.isExpired(at: start.addingTimeInterval(301)))
    }

    @Test func bothEndsTalkInBothDirections() throws {
        let code = TransferCode.generate()
        var sender = TransferChannel(code: code, role: .sender)
        var receiver = TransferChannel(code: try TransferCode(payload: code.payload), role: .receiver)
        let hello = try receiver.seal(Data("hello".utf8))
        #expect(try sender.open(hello) == Data("hello".utf8))
        for text in ["first", "second", "third"] {
            #expect(try receiver.open(try sender.seal(Data(text.utf8))) == Data(text.utf8))
        }
        // The plaintext isn't in what goes over the network.
        let sealed = try sender.seal(Data("Walked to the shop".utf8))
        #expect(sealed.range(of: Data("shop".utf8)) == nil)
    }

    /// A device that didn't scan the code can't send anything accepted.
    @Test func aPeerWithoutTheCodeIsRejected() throws {
        let code = TransferCode.generate()
        var sender = TransferChannel(code: code, role: .sender)
        var impostor = TransferChannel(code: TransferCode(id: code.id, secret: TransferCode.generate().secret), role: .receiver)
        #expect(throws: MindCryptoError.transferRejected) { try sender.open(try impostor.seal(Data("hello".utf8))) }
        // Nor with the right secret but another transfer's ID.
        var otherID = TransferChannel(code: TransferCode(id: "zzzzzzzz", secret: code.secret), role: .receiver)
        #expect(throws: MindCryptoError.transferRejected) { try sender.open(try otherID.seal(Data("hello".utf8))) }
    }

    @Test func alteredReplayedOrReorderedMessagesAreRejected() throws {
        let code = TransferCode.generate()
        var sender = TransferChannel(code: code, role: .sender)
        var receiver = TransferChannel(code: code, role: .receiver)
        let first = try sender.seal(Data("one".utf8))
        let second = try sender.seal(Data("two".utf8))

        var altered = first
        altered[altered.startIndex] ^= 1
        #expect(throws: MindCryptoError.transferRejected) { try receiver.open(altered) }
        #expect(throws: MindCryptoError.transferRejected) { try receiver.open(second) }
        #expect(try receiver.open(first) == Data("one".utf8))
        #expect(throws: MindCryptoError.transferRejected) { try receiver.open(first) }
        #expect(try receiver.open(second) == Data("two".utf8))
        // A message sent back to the side that sealed it doesn't open.
        var echo = TransferChannel(code: code, role: .sender)
        var sameSide = TransferChannel(code: code, role: .sender)
        let own = try sameSide.seal(Data("x".utf8))
        #expect(throws: MindCryptoError.transferRejected) { try echo.open(own) }
    }

    @Test func framesSplitAStreamBackIntoMessages() throws {
        let messages = [Data("a".utf8), Data(count: 70_000), Data()]
        let stream = messages.map(TransferFrame.frame).reduce(Data(), +)
        var buffer = Data()
        var read: [Data] = []
        // Arriving in uneven pieces.
        for start in stride(from: 0, to: stream.count, by: 997) {
            buffer += stream[start..<min(start + 997, stream.count)]
            read += try TransferFrame.take(from: &buffer)
        }
        #expect(read == messages)
        #expect(buffer.isEmpty)

        var huge = Data([0x7f, 0xff, 0xff, 0xff])
        #expect(throws: MindCryptoError.transferRejected) { try TransferFrame.take(from: &huge) }
    }
}
