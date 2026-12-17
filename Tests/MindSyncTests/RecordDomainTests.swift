// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import MindCrypto
import Testing
@testable import MindSync

/// Derived records and checkpoints under their own keys (SECURITY_DESIGN.md
/// §2.3, §7.1, §7.2): round trips, refusal across domains, and the checked
/// writer choosing the key from the record's type.
struct RecordDomainTests {
    let accountID = UUID()
    let phone: DeviceIdentity
    let mac: DeviceIdentity
    let epoch = KeyEpoch.generate(number: 1)
    let list: VerifiedDeviceList
    let domains = RecordDomains(journalRecordTypes: ["journalEntry", "deviceCapabilities"], derivedRecordTypes: ["reflectionResult", "memory"])

    init() throws {
        phone = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        mac = try DeviceIdentity.generate(deviceID: UUID(), preferSecureEnclave: false)
        let genesis = try DeviceListAuthor.genesis(accountID: accountID, identity: phone, recoverySigningKey: RecoverySecret.generate().hybridSigningKey, epoch: epoch)
        list = try DeviceListAuthor.addDevice(mac.publicKeys, details: nil, epoch: epoch, to: genesis.list, signer: .device(phone)).list
    }

    func record(_ type: String, _ text: String = "Hello") -> SyncRecord {
        SyncRecord(recordType: type, recordID: UUID(), schemaVersion: 1, deviceListHead: list.head, payload: Data(text.utf8))
    }

    /// The background load a syncing device uses: root key only.
    var backgroundEpoch: KeyEpoch { KeyEpoch(number: 1, rootKey: SymmetricKey(data: epoch.rootKeyMaterial)) }

    func seal(_ record: SyncRecord, under domain: KeyDomain, after previous: SyncCheckpoint? = nil) throws -> (envelope: SyncEnvelope, checkpoint: SyncCheckpoint) {
        try EnvelopeAuthor.seal(record, accountID: accountID, identity: phone, epoch: backgroundEpoch, after: previous, domain: domain)
    }

    func read(_ envelope: SyncEnvelope, checkpoint: SyncCheckpoint? = nil) -> EnvelopeReading {
        EnvelopeReader.read(envelope, list: list, checkpoint: checkpoint, domains: domains) { $0 == 1 ? backgroundEpoch : nil }
    }

    // MARK: Round trips

    @Test func eachKindRoundTripsUnderItsOwnKey() throws {
        let sentEntry = record("journalEntry", "A walk.")
        let entry = try seal(sentEntry, under: .journalRecords)
        let memory = try seal(record("memory", "Walks help."), under: .derivedRecords, after: entry.checkpoint)
        let signed = try CheckpointRecord.make(throughServerSeq: 2, positions: [memory.checkpoint], list: list, identity: phone)
        let checkpointRecord = SyncRecord(recordType: CheckpointRecord.recordType, recordID: UUID(), schemaVersion: CheckpointRecord.schemaVersion, deviceListHead: list.head, payload: try signed.payload())
        let checkpoint = try seal(checkpointRecord, under: .checkpoints, after: memory.checkpoint)

        #expect(read(entry.envelope) == .record(sentEntry, checkpoint: entry.checkpoint))
        guard case .record(let readMemory, let position) = read(memory.envelope, checkpoint: entry.checkpoint) else {
            Issue.record("Derived record unread")
            return
        }
        #expect(readMemory.recordType == "memory")
        #expect(readMemory.payload == Data("Walks help.".utf8))
        #expect(position == memory.checkpoint)
        guard case .record(let readCheckpoint, _) = read(checkpoint.envelope, checkpoint: memory.checkpoint) else {
            Issue.record("Checkpoint unread")
            return
        }
        #expect(try CheckpointRecord.decode(readCheckpoint.payload) == signed)
    }

    @Test func theHeaderSignatureAndChainAreUnchanged() throws {
        // Nothing the server sees says which key sealed an envelope.
        let derived = try seal(record("memory"), under: .derivedRecords)
        let journal = try seal(record("journalEntry"), under: .journalRecords)
        #expect(derived.envelope.signature.count == journal.envelope.signature.count)
        #expect(derived.envelope.ciphertext.count == journal.envelope.ciphertext.count)
        #expect(SignatureVerifier.isValid(derived.envelope.signature, for: derived.envelope.signedContent(accountID: accountID), publicKey: phone.publicKeys.signingKey))
        #expect(derived.envelope.header.authenticatedData(accountID: accountID).count == journal.envelope.header.authenticatedData(accountID: accountID).count)
    }

    @Test func aDerivedRecordOrCheckpointUnderTheJournalKeyIsRefused() throws {
        // Every type has one key, the journal key included (external review MC-027).
        #expect(read(try seal(record("memory"), under: .journalRecords).envelope) == .rejected(.wrongKeyDomain))
        #expect(read(try seal(record("reflectionResult"), under: .journalRecords).envelope) == .rejected(.wrongKeyDomain))
        let signed = try CheckpointRecord.make(throughServerSeq: 0, positions: [], list: list, identity: phone)
        let checkpoint = SyncRecord(recordType: CheckpointRecord.recordType, recordID: UUID(), schemaVersion: 1, deviceListHead: list.head, payload: try signed.payload())
        #expect(read(try seal(checkpoint, under: .journalRecords).envelope) == .rejected(.wrongKeyDomain))
        // A newer app's type is still accepted there, to be skipped.
        if case .record = read(try seal(record("topicSummary"), under: .journalRecords).envelope) {} else { Issue.record("Newer type refused") }
    }

    // MARK: Refusal across domains

    @Test func noKeyOpensAnotherDomainsRecords() throws {
        let header = EnvelopeHeader(authorDeviceID: phone.deviceID, deviceSeq: 1, prevEnvelopeHash: SyncCheckpoint.genesisHash, keyEpoch: 1)
        for sealedUnder in RecordDomains.sealingDomains {
            let sealed = try EnvelopeSealer.seal(Data("x".utf8), header: header, accountID: accountID, using: epoch.key(for: sealedUnder), domain: sealedUnder)
            for openedWith in RecordDomains.sealingDomains {
                // Every pairing of key and domain label: only the matching one opens.
                for label in RecordDomains.sealingDomains {
                    let opened = try? EnvelopeSealer.open(sealed, header: header, accountID: accountID, using: epoch.key(for: openedWith), domain: label)
                    #expect((opened != nil) == (openedWith == sealedUnder && label == sealedUnder), "\(sealedUnder) opened with \(openedWith) as \(label)")
                }
            }
        }
    }

    @Test func aRecordUnderAnotherKindsKeyIsRefused() throws {
        // A journal entry, a capability record or a large-object pointer passed off as derived.
        #expect(read(try seal(record("journalEntry"), under: .derivedRecords).envelope) == .rejected(.wrongKeyDomain))
        #expect(read(try seal(record("deviceCapabilities"), under: .derivedRecords).envelope) == .rejected(.wrongKeyDomain))
        #expect(read(try seal(record(LargeObjectRecord.recordType), under: .derivedRecords).envelope) == .rejected(.wrongKeyDomain))
        // A checkpoint under the derived key, a derived record or an entry under the checkpoint key.
        #expect(read(try seal(record(CheckpointRecord.recordType), under: .derivedRecords).envelope) == .rejected(.wrongKeyDomain))
        #expect(read(try seal(record("memory"), under: .checkpoints).envelope) == .rejected(.wrongKeyDomain))
        #expect(read(try seal(record("journalEntry"), under: .checkpoints).envelope) == .rejected(.wrongKeyDomain))
    }

    @Test func aNewerAppsDerivedTypeIsAcceptedToBeSkipped() throws {
        // Unknown here, so not known to belong elsewhere: the app skips it as it skips any unknown type.
        if case .record(let read, _) = read(try seal(record("topicSummary"), under: .derivedRecords).envelope) {
            #expect(read.recordType == "topicSummary")
        } else {
            Issue.record("Newer derived type refused")
        }
    }

    @Test func onlyRecordKeysSealSyncRecords() throws {
        for domain in KeyDomain.allCases where !RecordDomains.sealingDomains.contains(domain) {
            #expect(throws: MindSyncError.invalidKeyDomain) { try seal(record("memory"), under: domain) }
        }
    }

    @Test func aTamperedEnvelopeIsUnreadableUnderEveryKey() throws {
        let sealed = try seal(record("memory"), under: .derivedRecords).envelope
        // The server can't re-sign, so this only checks that a failed open under all three is unreadable.
        var bytes = sealed.ciphertext
        bytes[bytes.startIndex + 20] ^= 1
        let header = sealed.header
        #expect(EnvelopeReader.open(bytes, header: header, accountID: accountID, keys: backgroundEpoch) == nil)
        #expect(EnvelopeReader.open(sealed.ciphertext, header: header, accountID: UUID(), keys: backgroundEpoch) == nil)
        #expect(EnvelopeReader.open(sealed.ciphertext, header: header, accountID: accountID, keys: .generate(number: 1)) == nil)
    }

    // MARK: Domains and sealing choice

    @Test func eachTypeIsSealedUnderItsOwnDomain() {
        #expect(domains.sealingDomain(for: "memory") == .derivedRecords)
        #expect(domains.sealingDomain(for: CheckpointRecord.recordType) == .checkpoints)
        #expect(domains.sealingDomain(for: "journalEntry") == .journalRecords)
        #expect(domains.sealingDomain(for: LargeObjectRecord.recordType) == .journalRecords)
        #expect(domains.sealingDomain(for: "unknown") == .journalRecords)
        #expect(!domains.accepts("memory", openedUnder: .sessionRecords))
    }

    @Test func theCheckedSealChoosesTheKeyFromTheType() throws {
        // The caller names no key, so it can't pick one a reader refuses.
        func sealedUnder(_ record: SyncRecord) throws -> KeyDomain? {
            let sealed = try EnvelopeAuthor.seal(record, list: list, identity: phone, epoch: epoch, after: nil, domains: domains).envelope
            #expect(read(sealed) != .rejected(.wrongKeyDomain))
            return EnvelopeReader.open(sealed.ciphertext, header: sealed.header, accountID: accountID, keys: epoch)?.1
        }
        #expect(try sealedUnder(record("memory")) == .derivedRecords)
        #expect(try sealedUnder(record("journalEntry")) == .journalRecords)
        let signed = try CheckpointRecord.make(throughServerSeq: 0, positions: [], list: list, identity: phone)
        #expect(try sealedUnder(SyncRecord(recordType: CheckpointRecord.recordType, recordID: UUID(), schemaVersion: 1, deviceListHead: list.head, payload: try signed.payload())) == .checkpoints)
    }
}
