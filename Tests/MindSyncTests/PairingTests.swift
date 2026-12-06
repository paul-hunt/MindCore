// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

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
        genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: trusted, recoverySigningKey: try HybridSigningKey.generateForTests().publicKey, epoch: epoch)
    }

    @Test func theCodeRoundTripsAndFitsAQRCode() throws {
        let host = PairingHost(identity: trusted, role: .trustedDevice)
        let text = host.invitation.text
        #expect(text.count < 300)
        let scanned = try PairingInvitation(text: text)
        #expect(scanned == host.invitation)
        #expect(scanned.displayer == PairingDisplayer(trusted.publicKeys))
        #expect(scanned.expiresAt.timeIntervalSinceNow <= PairingInvitation.maximumLifetime)
    }

    @Test func otherCodesAreRefused() {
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

    @Test func lifetimeIsCappedAtFiveMinutes() {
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
        var (newChannel, first) = try PairingChannel.start(scanning: scanned, firstMessage: try PairingMessage.hello(hello).encoded())
        var (trustedChannel, opened) = try host.accept(first)
        guard case .hello(let received) = try PairingMessage(decoding: opened) else { Issue.record("expected hello"); return }
        #expect(received == hello)

        // The user confirmed "Sam’s new iPhone" and reauthenticated.
        let approval = try Pairing.approve(received, shownIn: nil, list: genesis.list, epoch: epoch, identity: trusted)
        let reply = try trustedChannel.seal(try PairingMessage.welcome(approval.welcome).encoded())

        guard case .welcome(let welcome) = try PairingMessage(decoding: try newChannel.open(reply)) else { Issue.record("expected welcome"); return }
        let done = try Pairing.complete(welcome, entries: [genesis.entry, approval.entry], identity: newcomer)
        #expect(done.list.head == approval.list.head)
        #expect(done.epoch.commitment == epoch.commitment)
        #expect(done.epoch.key(for: .journalRecords) == epoch.key(for: .journalRecords))
    }

    /// New device shows the code (e.g. a Mac without a camera); the trusted
    /// iPhone scans it.
    @Test func trustedDeviceScansNewDevice() throws {
        var host = PairingHost(identity: newcomer, role: .newDevice)
        let scanned = try PairingInvitation(text: host.invitation.text)

        var (trustedChannel, first) = try PairingChannel.start(scanning: scanned, firstMessage: try PairingMessage.scanned.encoded())
        var (newChannel, opened) = try host.accept(first)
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
        let (_, first) = try PairingChannel.start(scanning: guess, firstMessage: Data("hi".utf8))
        #expect(throws: PairingError.invalidMessage) { try host.accept(first) }
        #expect(!host.isUsed)
    }

    @Test func theCodeWorksOnce() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        let (_, first) = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("hi".utf8))
        _ = try host.accept(first)
        #expect(throws: PairingError.alreadyUsed) { try host.accept(first) }
    }

    @Test func expiredCodesAreRefusedOnBothSides() throws {
        let now = Date()
        var host = PairingHost(identity: trusted, role: .trustedDevice, now: now)
        let later = now.addingTimeInterval(301)
        #expect(throws: PairingError.expired) { try PairingChannel.start(scanning: host.invitation, firstMessage: Data(), now: later) }
        let (_, first) = try PairingChannel.start(scanning: host.invitation, firstMessage: Data(), now: now)
        #expect(throws: PairingError.expired) { try host.accept(first, now: later) }
    }

    @Test func messagesCannotBeReplayedReorderedOrAltered() throws {
        var host = PairingHost(identity: trusted, role: .trustedDevice)
        var (scanner, first) = try PairingChannel.start(scanning: host.invitation, firstMessage: Data("1".utf8))
        var (displayer, _) = try host.accept(first)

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
