// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSync

struct PairingTests {
    let accountID = UUID()
    let trusted: DeviceIdentity
    let newcomer: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    let genesis: (entry: DeviceListEntry, list: VerifiedDeviceList)
    let details = DeviceDetails(name: "Sam’s new iPhone", model: "iPhone Duo")

    init() throws {
        trusted = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        newcomer = try .generate(deviceID: UUID(), preferSecureEnclave: false)
        genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: trusted, recoverySigningKey: try HybridSigningKey.generateForTests(), epoch: epoch)
    }

    @Test func theCodeRoundTripsAndFitsAQRCode() throws {
        let host = PairingHost(identity: trusted, role: .trustedDevice)
        let text = host.invitation.text
        #expect(text.count < 300)
        let scanned = try PairingInvitation(text: text)
        let shown = host.invitation
        #expect(scanned == shown)
        #expect(scanned.displayer == PairingDisplayer(trusted.publicKeys))
        #expect(scanned.expiresAt.timeIntervalSinceNow <= PairingInvitation.maximumLifetime)
    }

    @Test func otherCodesAreRefused() throws {
        #expect(throws: PairingError.invalidCode) { try PairingInvitation(text: "https://example.com") }
        #expect(throws: PairingError.invalidCode) { try PairingInvitation(text: "MMPAIR:AAAA") }
        #expect(throws: PairingError.invalidCode) { try PairingInvitation(text: "MMPAIR:not base64!") }
    }

    /// Security review 2026-12, finding 6b: a code whose expiry bytes are
    /// all `0xFF` (or past the year 9999) is refused, not a crash when the
    /// scanner encodes it again.
    @Test func aCodeWithAnImpossibleExpiryIsRefused() throws {
        let host = PairingHost(identity: trusted, role: .trustedDevice)
        var bytes = host.invitation.binary
        bytes.replaceSubrange(bytes.count - 8 ..< bytes.count, with: Data(repeating: 0xFF, count: 8))
        #expect(throws: PairingError.invalidCode) { try PairingInvitation(text: PairingInvitation.textPrefix + bytes.base64URLEncodedString()) }
        var tooLate = Data()
        tooLate.appendBigEndian(PairingInvitation.maximumExpirySeconds + 1)
        bytes.replaceSubrange(bytes.count - 8 ..< bytes.count, with: tooLate)
        #expect(throws: PairingError.invalidCode) { try PairingInvitation(text: PairingInvitation.textPrefix + bytes.base64URLEncodedString()) }
        // The latest allowed one reads and encodes again unchanged.
        var latest = Data()
        latest.appendBigEndian(PairingInvitation.maximumExpirySeconds)
        bytes.replaceSubrange(bytes.count - 8 ..< bytes.count, with: latest)
        let far = try PairingInvitation(text: PairingInvitation.textPrefix + bytes.base64URLEncodedString())
        #expect(far.binary == bytes)
        // A date no code can state encodes as the nearest one, never a crash.
        #expect(PairingInvitation.expirySeconds(Date(timeIntervalSince1970: 1e300)) == PairingInvitation.maximumExpirySeconds)
        #expect(PairingInvitation.expirySeconds(Date(timeIntervalSince1970: .nan)) == 0)
        #expect(PairingInvitation.expirySeconds(Date(timeIntervalSince1970: -5)) == 0)
    }

    @Test func lifetimeIsCappedAtFiveMinutes() throws {
        let now = Date(timeIntervalSince1970: 1_000_000)
        let invitation = PairingInvitation.create(displayerRole: .trustedDevice, displayer: trusted.publicKeys, lifetime: 3600, now: now)
        #expect(invitation.expiresAt == now.addingTimeInterval(300))
        #expect(!invitation.isExpired(at: now.addingTimeInterval(299)))
        #expect(invitation.isExpired(at: now.addingTimeInterval(300)))
    }

    /// Trusted device shows the code; the new device scans it.
    @Test func newDeviceScansTrustedDevice() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let scanned = try PairingInvitation(text: host.invitation.text)

        let hello = PairingHello(device: newcomer.publicKeys, details: details)
        let start = try PairingChannel.start(scanning: scanned, firstMessage: try PairingMessage.hello(hello).encoded())
        let first = start.message
        var newChannel = start.channel
        let accepted = try host.accept(first)
        let opened = accepted.message
        var trustedChannel = accepted.channel
        guard case .hello(let received) = try PairingMessage(decoding: opened) else { Issue.record("expected hello"); return }
        #expect(received == hello)
        // Both screens show the same six digits.
        #expect(newChannel.confirmationCode == trustedChannel.confirmationCode)
        #expect(newChannel.confirmationCode.count == 6 && newChannel.confirmationCode.allSatisfy(\.isNumber))

        // The user confirmed "Sam’s new iPhone" and reauthenticated.
        let approval = try Pairing.approve(received, shownIn: nil, list: genesis.list, epoch: epoch, identity: trusted)
        let reply = try trustedChannel.seal(try PairingMessage.welcome(approval.welcome).encoded())

        guard case .welcome(let welcome) = try PairingMessage(decoding: try newChannel.open(reply)) else { Issue.record("expected welcome"); return }
        let done = try Pairing.complete(welcome, entries: [genesis.entry, approval.entry], identity: newcomer)
        #expect(done.list.head == approval.list.head)
        #expect(done.epoch.commitment == epoch.commitment)
        #expect(try done.epoch.key(for: .journalRecords) == epoch.key(for: .journalRecords))
    }

    /// New device shows the code (e.g. a Mac without a camera); the trusted
    /// iPhone scans it.
    @Test func trustedDeviceScansNewDevice() throws {
        var host = PairingHost(identity: newcomer, role: .newDevice)
        let scanned = try PairingInvitation(text: host.invitation.text)

        let start = try PairingChannel.start(scanning: scanned, firstMessage: try PairingMessage.scanned.encoded())
        let first = start.message
        var trustedChannel = start.channel
        let accepted = try host.accept(first)
        let opened = accepted.message
        var newChannel = accepted.channel
        #expect(try PairingMessage(decoding: opened) == .scanned)

        let hello = PairingHello(device: newcomer.publicKeys, details: details)
        let sealedHello = try newChannel.seal(try PairingMessage.hello(hello).encoded())
        guard case .hello(let received) = try PairingMessage(decoding: try trustedChannel.open(sealedHello)) else { Issue.record("expected hello"); return }

        let approval = try Pairing.approve(received, shownIn: scanned, list: genesis.list, epoch: epoch, identity: trusted)
        let reply = try trustedChannel.seal(try PairingMessage.welcome(approval.welcome).encoded())
        guard case .welcome(let welcome) = try PairingMessage(decoding: try newChannel.open(reply)) else { Issue.record("expected welcome"); return }
        #expect(try Pairing.complete(welcome, entries: [genesis.entry, approval.entry], identity: newcomer).list.authorizedKeys(for: newcomer.deviceID) == newcomer.publicKeys)
    }

    @Test func theHelloMustCarryTheKeysFromTheCode() throws {
        let host = PairingHost(identity: newcomer, role: .newDevice)
        let attacker = try DeviceIdentity.generate(deviceID: newcomer.deviceID, preferSecureEnclave: false)
        let swapped = PairingHello(device: attacker.publicKeys, details: details)
        #expect(throws: PairingError.keyMismatch) {
            try Pairing.approve(swapped, shownIn: host.invitation, list: genesis.list, epoch: epoch, identity: trusted)
        }
    }

    @Test func withoutTheCodeNothingOpens() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        // Someone who knows the trusted device's public keys and request ID, but not the secret.
        let guess = PairingInvitation(requestID: host.invitation.requestID, displayerRole: .trustedDevice, displayer: PairingDisplayer(trusted.publicKeys), secret: Data(count: 32), expiresAt: host.invitation.expiresAt)
        let first = try PairingChannel.start(scanning: guess, firstMessage: Data("hi".utf8)).message
        #expect(throws: PairingError.invalidMessage) { _ = try host.accept(first) }
        let used = host.isUsed
        #expect(!used)
    }

    @Test func theCodeWorksOnce() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let first = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("hi".utf8)).message
        _ = try host.accept(first)
        #expect(throws: PairingError.alreadyUsed) { _ = try host.accept(first) }
    }

    @Test func expiredCodesAreRefusedOnBothSides() throws {
        let now = Date()
        var host = PairingHost(identity: trusted, role: .trustedDevice, now: now)
        let later = now.addingTimeInterval(301)
        #expect(throws: PairingError.expired) { _ = try PairingChannel.start(scanning: host.invitation, firstMessage: Data(), now: later) }
        let first = try PairingChannel.start(scanning: host.invitation, firstMessage: Data(), now: now).message
        #expect(throws: PairingError.expired) { _ = try host.accept(first, now: later) }
    }

    /// Security review finding 14: a code stating an expiry far ahead is
    /// still used for no more than 5 minutes from when it was scanned.
    @Test func theScannerCapsACodesLifetimeAtFiveMinutes() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let longLived = PairingInvitation(requestID: UUID(), displayerRole: .trustedDevice, displayer: PairingDisplayer(trusted.publicKeys),
                                          secret: Data(count: 32), expiresAt: now.addingTimeInterval(24 * 3600))
        let scanned = try PairingInvitation(text: longLived.text, scannedAt: now)
        #expect(scanned.expiresAt == longLived.expiresAt)
        #expect(scanned.usableUntil == now.addingTimeInterval(300))
        #expect(!scanned.isExpired(at: now.addingTimeInterval(299)))
        #expect(scanned.isExpired(at: now.addingTimeInterval(300)))
        #expect(throws: PairingError.expired) {
            _ = try PairingChannel.start(scanning: scanned, firstMessage: Data(), now: now.addingTimeInterval(301))
        }
        // An earlier stated expiry still applies.
        let shortLived = PairingInvitation.create(displayerRole: .trustedDevice, displayer: trusted.publicKeys, lifetime: 60, now: now)
        #expect(try PairingInvitation(text: shortLived.text, scannedAt: now).usableUntil == now.addingTimeInterval(60))
    }

    /// Security review finding 14: when the trusted device shows the code,
    /// someone else who saw it and scans first gets a channel whose
    /// confirmation code isn't the one on the real new device.
    @Test func anInterlopersConfirmationCodeDiffers() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let interloper = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("hi".utf8))
        let real = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("hi".utf8))
        let interloperFirst = interloper.message
        let accepted = try host.accept(interloperFirst)
        #expect(accepted.channel.confirmationCode == interloper.channel.confirmationCode)
        #expect(accepted.channel.confirmationCode != real.channel.confirmationCode)
    }

    @Test func confirmationCodesAreSixDigits() throws {
        for _ in 0..<50 {
            let code = PairingChannel.confirmationCode(SymmetricKey(size: .bits256))
            #expect(code.count == 6 && code.allSatisfy { ("0"..."9").contains($0) })
        }
        #expect(PairingChannel.confirmationCode(SymmetricKey(data: Data(count: 32))) == PairingChannel.confirmationCode(SymmetricKey(data: Data(count: 32))))
    }

    @Test func messagesCannotBeReplayedReorderedOrAltered() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let start = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("1".utf8))
        let first = start.message
        var scanner = start.channel
        var displayer = try host.accept(first).channel

        // A message can't be reflected back to its sender.
        let reflected = try scanner.seal(Data("c".utf8))
        #expect(throws: PairingError.invalidMessage) { try scanner.open(reflected) }
        #expect(try displayer.open(reflected) == Data("c".utf8))

        let a = try displayer.seal(Data("a".utf8))
        let b = try displayer.seal(Data("b".utf8))
        #expect(throws: PairingError.outOfOrder) { try scanner.open(b) }
        #expect(try scanner.open(a) == Data("a".utf8))
        #expect(throws: PairingError.outOfOrder) { try scanner.open(a) }

        var altered = b
        altered[altered.count - 1] ^= 1
        #expect(throws: PairingError.invalidMessage) { try scanner.open(altered) }
        #expect(try scanner.open(b) == Data("b".utf8))
    }

    /// MC-016: once sealing fails the channel is closed for good, so it never
    /// seals again with a counter that may already have been used.
    @Test func aChannelThatFailsToSealStaysClosed() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let start = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("1".utf8))
        var scanner = start.channel
        var displayer = try host.accept(start.message).channel
        let fine = try displayer.seal(Data("a".utf8))

        displayer.sent = .max
        #expect(throws: PairingError.channelClosed) { try displayer.seal(Data("b".utf8)) }
        displayer.sent = 1
        #expect(throws: PairingError.channelClosed) { try displayer.seal(Data("b".utf8)) }
        #expect(throws: PairingError.channelClosed) { try displayer.open(try scanner.seal(Data("c".utf8))) }
        #expect(try scanner.open(fine) == Data("a".utf8))
    }

    @Test func completionChecksItWasReallyAdded() throws {
        let hello = PairingHello(device: newcomer.publicKeys, details: details)
        let approval = try Pairing.approve(hello, shownIn: nil, list: genesis.list, epoch: epoch, identity: trusted)

        // The server withholds the addDevice entry: the list stops short of the head.
        #expect(throws: DeviceListError.rollback(pinnedSeq: 2, receivedSeq: 1)) {
            try Pairing.complete(approval.welcome, entries: [genesis.entry], identity: newcomer)
        }

        // Another device receives this welcome.
        let other = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        #expect(throws: PairingError.notAdded) {
            try Pairing.complete(approval.welcome, entries: [genesis.entry, approval.entry], identity: other)
        }

        // Keys for an epoch the list never committed to.
        let wrongKeys = PairingWelcome(accountID: accountID, head: approval.welcome.head, keyEnvelope: try KeyEnvelope.seal(.generate(number: 1), accountID: accountID, to: newcomer.publicKeys))
        #expect(throws: PairingError.wrongEpochKeys) {
            try Pairing.complete(wrongKeys, entries: [genesis.entry, approval.entry], identity: newcomer)
        }
    }

    @Test func approvalNeedsTheCurrentEpoch() throws {
        let hello = PairingHello(device: newcomer.publicKeys, details: details)
        #expect(throws: PairingError.wrongEpochKeys) {
            try Pairing.approve(hello, shownIn: nil, list: genesis.list, epoch: .generate(number: 1), identity: trusted)
        }
    }
}
