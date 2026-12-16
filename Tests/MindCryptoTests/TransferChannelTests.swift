// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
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

    /// MC-039: setting the clock back doesn't extend a code's life; the
    /// monotonic clock still ends it after 5 minutes.
    @Test func settingTheClockBackDoesntExtendACode() {
        let now = Date()
        let code = TransferCode(id: "abcdefgh", secret: Data(count: 32), createdAt: now,
                                started: .now.advanced(by: .seconds(-301)))
        #expect(code.isExpired(at: now))
        #expect(code.isExpired(at: now.addingTimeInterval(-3600)))
        #expect(!TransferCode.generate(now: now).isExpired(at: now.addingTimeInterval(-3600)))
    }

    /// One connection's two ends, as two devices make them: each sends its
    /// commitment, then its greeting, then derives the channel from the
    /// other's.
    struct Connection: ~Copyable {
        var sender: TransferChannel
        var receiver: TransferChannel
        let senderGreeting: Data
        let receiverGreeting: Data
        let receiverCommitment: Data

        init(_ code: TransferCode, receiverCode: TransferCode? = nil) throws {
            var sending = TransferHandshake(code: code, role: .sender)
            var receiving = TransferHandshake(code: receiverCode ?? code, role: .receiver)
            let senderCommitment = sending.commitment, receiverCommitment = receiving.commitment
            let senderGreeting = try sending.greeting(afterPeerCommitment: receiverCommitment)
            let receiverGreeting = try receiving.greeting(afterPeerCommitment: senderCommitment)
            let sender = try sending.channel(peerGreeting: receiverGreeting)
            let receiver = try receiving.channel(peerGreeting: senderGreeting)
            self.receiverCommitment = receiverCommitment
            self.sender = sender
            self.receiver = receiver
            self.senderGreeting = senderGreeting
            self.receiverGreeting = receiverGreeting
        }
    }

    @Test func bothEndsTalkInBothDirections() throws {
        let code = TransferCode.generate()
        var link = try Connection(code, receiverCode: try TransferCode(payload: code.payload))
        let hello = try link.receiver.seal(Data("hello".utf8))
        #expect(try link.sender.open(hello) == Data("hello".utf8))
        for text in ["first", "second", "third"] {
            let sealed = try link.sender.seal(Data(text.utf8))
            #expect(try link.receiver.open(sealed) == Data(text.utf8))
        }
        // The plaintext isn't in what goes over the network.
        let sealed = try link.sender.seal(Data("Walked to the shop".utf8))
        #expect(sealed.range(of: Data("shop".utf8)) == nil)
        #expect(link.senderGreeting.count == 32)
        #expect(link.senderGreeting != link.receiverGreeting)
    }

    /// MC-036: once sealing fails the channel is closed for good, so it never
    /// seals again from a position that may already have been used.
    @Test func aChannelThatFailsToSealStaysClosed() throws {
        let code = TransferCode.generate()
        var link = try Connection(code)
        let fine = try link.sender.seal(Data("a".utf8))
        link.sender.sent = .max
        #expect(throws: MindCryptoError.transferChannelClosed) { try link.sender.seal(Data("b".utf8)) }
        link.sender.sent = 1
        #expect(throws: MindCryptoError.transferChannelClosed) { try link.sender.seal(Data("b".utf8)) }
        #expect(throws: MindCryptoError.transferChannelClosed) { try link.sender.open(try link.receiver.seal(Data("c".utf8))) }
        #expect(try link.receiver.open(fine) == Data("a".utf8))
    }

    /// A device that didn't scan the code can't send anything accepted.
    @Test func aPeerWithoutTheCodeIsRejected() throws {
        let code = TransferCode.generate()
        var link = try Connection(code, receiverCode: TransferCode(id: code.id, secret: TransferCode.generate().secret))
        let forged = try link.receiver.seal(Data("hello".utf8))
        #expect(throws: MindCryptoError.transferRejected) { try link.sender.open(forged) }
        // Nor with the right secret but another transfer's ID: its
        // commitments name another transfer, so no channel starts.
        #expect(throws: MindCryptoError.transferRejected) {
            _ = try Connection(code, receiverCode: TransferCode(id: "zzzzzzzz", secret: code.secret))
        }
    }

    /// Security review (server and app) finding 10: both ends of one
    /// connection show the same six digits, and another connection under
    /// the same code (someone else who saw it) shows different ones.
    @Test func bothEndsShowTheSameConfirmationCodeAndOtherConnectionsDont() throws {
        let code = TransferCode.generate()
        let link = try Connection(code, receiverCode: try TransferCode(payload: code.payload))
        #expect(link.sender.confirmationCode == link.receiver.confirmationCode)
        #expect(link.sender.confirmationCode.count == 6)
        #expect(link.sender.confirmationCode.allSatisfy { $0.isNumber })
        var codes: Set<String> = []
        for _ in 0..<20 { codes.insert(try Connection(code).sender.confirmationCode) }
        #expect(codes.count > 15)
        #expect(TransferChannel.sixDigits(SymmetricKey(data: Data(count: 8))) == "000000")
    }

    /// Someone who holds the code and sits between the two devices can't
    /// pick a greeting after seeing the other end's: each end's greeting has
    /// to match the commitment it sent first, and the greeting isn't given
    /// out before the other end's commitment arrives.
    @Test func aGreetingThatDoesntMatchItsCommitmentIsRefused() throws {
        let code = TransferCode.generate()
        var sending = TransferHandshake(code: code, role: .sender)
        var receiving = TransferHandshake(code: code, role: .receiver)
        _ = try receiving.greeting(afterPeerCommitment: sending.commitment)
        _ = try sending.greeting(afterPeerCommitment: receiving.commitment)
        // A greeting chosen afterwards, not the one committed to.
        let chosen = Data(repeating: 9, count: 32)
        do {
            _ = try sending.channel(peerGreeting: chosen)
            Issue.record("A greeting that doesn't match its commitment made a channel")
        } catch {
            #expect(error == .transferRejected)
        }

        // No channel before the other end has committed.
        let early = TransferHandshake(code: code, role: .sender)
        do {
            _ = try early.channel(peerGreeting: chosen)
            Issue.record("A channel started before the other end committed")
        } catch {
            #expect(error == .transferRejected)
        }

        // A commitment can't be swapped once given, nor be this end's own.
        var twice = TransferHandshake(code: code, role: .sender)
        _ = try twice.greeting(afterPeerCommitment: Data(repeating: 1, count: 32))
        #expect(throws: MindCryptoError.transferRejected) { _ = try twice.greeting(afterPeerCommitment: Data(repeating: 2, count: 32)) }
        var reflected = TransferHandshake(code: code, role: .sender)
        let own = reflected.commitment
        #expect(throws: MindCryptoError.transferRejected) { _ = try reflected.greeting(afterPeerCommitment: own) }
        #expect(throws: MindCryptoError.transferRejected) { _ = try reflected.greeting(afterPeerCommitment: Data(count: 31)) }
    }

    @Test func alteredReplayedOrReorderedMessagesAreRejected() throws {
        let code = TransferCode.generate()
        var link = try Connection(code)
        let first = try link.sender.seal(Data("one".utf8))
        let second = try link.sender.seal(Data("two".utf8))

        var altered = first
        altered[altered.startIndex] ^= 1
        #expect(throws: MindCryptoError.transferRejected) { try link.receiver.open(altered) }
        #expect(throws: MindCryptoError.transferRejected) { try link.receiver.open(second) }
        #expect(try link.receiver.open(first) == Data("one".utf8))
        #expect(throws: MindCryptoError.transferRejected) { try link.receiver.open(first) }
        #expect(try link.receiver.open(second) == Data("two".utf8))
        // A message sent back to the side that sealed it doesn't open.
        let own = try link.receiver.seal(Data("x".utf8))
        #expect(throws: MindCryptoError.transferRejected) { try link.receiver.open(own) }
    }

    /// Security review finding 9: someone on the local network records a
    /// genuine connection's greeting and first message, then replays them on
    /// a connection of their own under the same code. The listening device's
    /// new greeting gives that connection new keys, so the replayed message
    /// doesn't open.
    @Test func aRecordedFirstMessageReplayedOnANewConnectionIsRejected() throws {
        let code = TransferCode.generate()
        var genuine = try Connection(code)
        let recordedHello = try genuine.receiver.seal(Data("hello from the new device".utf8))
        #expect(try genuine.sender.open(recordedHello) == Data("hello from the new device".utf8))

        // The replay: the recorded commitment and greeting, then the
        // recorded first message.
        var handshake = TransferHandshake(code: code, role: .sender)
        _ = try handshake.greeting(afterPeerCommitment: genuine.receiverCommitment)
        var listening = try handshake.channel(peerGreeting: genuine.receiverGreeting)
        #expect(throws: MindCryptoError.transferRejected) { try listening.open(recordedHello) }
    }

    /// Two connections under one code never seal under the same key, so a
    /// position (the nonce) is never reused under one key.
    @Test func eachConnectionHasItsOwnKeys() throws {
        let code = TransferCode.generate()
        var one = try Connection(code)
        var two = try Connection(code)
        let message = Data("the same message at the same position".utf8)
        let first = try one.sender.seal(message)
        let second = try two.sender.seal(message)
        #expect(first != second)
        #expect(throws: MindCryptoError.transferRejected) { try two.receiver.open(first) }
        #expect(try two.receiver.open(second) == message)
    }

    /// A greeting that isn't 32 bytes, or is this end's own sent back, is refused.
    @Test func aBadGreetingIsRefused() throws {
        let code = TransferCode.generate()
        #expect(throws: MindCryptoError.transferRejected) {
            _ = try committed(code, .sender, to: Data(count: 31)).channel(peerGreeting: Data(count: 31))
        }
        let own = Data(repeating: 7, count: 32)
        #expect(throws: MindCryptoError.transferRejected) {
            var handshake = TransferHandshake(code: code, role: .receiver, greeting: own)
            _ = try handshake.greeting(afterPeerCommitment: TransferHandshake.commitment(to: own, code: code, role: .sender))
            _ = try handshake.channel(peerGreeting: own)
        }
    }

    /// No connection starts once the code is more than 5 minutes old,
    /// counted from when this device made or scanned it.
    @Test func anExpiredCodeStartsNoConnection() throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let code = TransferCode.generate(now: start)
        let peer = Data(repeating: 3, count: 32)
        _ = try committed(code, .sender, to: peer).channel(peerGreeting: peer, now: start.addingTimeInterval(299))
        #expect(throws: MindCryptoError.transferCodeExpired) {
            _ = try committed(code, .sender, to: peer).channel(peerGreeting: peer, now: start.addingTimeInterval(301))
        }
        let scanned = try TransferCode(payload: code.payload, scannedAt: start.addingTimeInterval(200))
        _ = try committed(scanned, .receiver, to: peer).channel(peerGreeting: peer, now: start.addingTimeInterval(450))
    }

    /// A handshake that has had the other end's commitment to `peerGreeting`.
    func committed(_ code: TransferCode, _ role: TransferRole, to peerGreeting: Data) throws -> TransferHandshake {
        var handshake = TransferHandshake(code: code, role: role)
        _ = try handshake.greeting(afterPeerCommitment: TransferHandshake.commitment(
            to: peerGreeting, code: code, role: role == .sender ? .receiver : .sender
        ))
        return handshake
    }

    @Test func framesSplitAStreamBackIntoMessages() throws {
        let messages = [Data("a".utf8), Data(count: 70_000), Data()]
        let stream = try messages.map { try TransferFrame.frame($0) }.reduce(Data(), +)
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

    /// The sender refuses what the receiver would: no frame over the maximum.
    @Test func framesStopAtTheMaximumTheReceiverTakes() throws {
        var largest = try TransferFrame.frame(Data(count: TransferFrame.maximumLength))
        #expect(try TransferFrame.take(from: &largest).first?.count == TransferFrame.maximumLength)
        #expect(throws: MindCryptoError.transferRejected) { try TransferFrame.frame(Data(count: TransferFrame.maximumLength + 1)) }
    }
}
