// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

/// Quick capture sealing and the inbox folder (SECURITY_DESIGN.md §10.3).
struct CaptureInboxTests {
    static let marker = "zebracornflower"

    let inboxKey = try! CaptureInboxKey.generate()
    let directory = FileManager.default.temporaryDirectory.appending(path: "CaptureInboxTests-\(UUID().uuidString)")
    var inbox: CaptureInbox { CaptureInbox(directory: directory) }

    func record(_ text: String = "Idea for the weekend: \(marker)", saved: Bool = true) -> CaptureRecord {
        CaptureRecord(
            createdAt: Date(timeIntervalSince1970: 1_800_000_000),
            timeZoneID: "Asia/Tokyo",
            source: .transcribed,
            text: text,
            isSaved: saved
        )
    }

    @Test func sealedCaptureRoundTrips() throws {
        let original = record()
        let sealed = try CaptureSealer.seal(original, to: inboxKey.publicKey)
        #expect(try CaptureSealer.open(sealed, id: original.id, with: inboxKey) == original)
    }

    @Test func newKeysAreXWingAndKeepThroughTheKeychain() throws {
        #expect(!inboxKey.isLegacy)
        #expect(inboxKey.publicKey.count == PostQuantumKEM.publicKeySize)
        let stored = try CaptureInboxKey(storedRepresentation: inboxKey.storedRepresentation)
        #expect(stored.publicKey == inboxKey.publicKey)
        let original = record()
        #expect(try CaptureSealer.open(CaptureSealer.seal(original, to: inboxKey.publicKey), id: original.id, with: stored) == original)
    }

    @Test func capturesSealedToAnOlderX25519KeyStillOpen() throws {
        let legacy = Curve25519.KeyAgreement.PrivateKey()
        let key = try CaptureInboxKey(storedRepresentation: legacy.rawRepresentation)
        #expect(key.isLegacy)
        let original = record()
        let sealed = try CaptureSealer.seal(original, to: legacy.publicKey.rawRepresentation)
        #expect(sealed[4] == 1)
        #expect(try CaptureSealer.open(sealed, id: original.id, with: key) == original)
        // Not with the new key, and a new-key capture not with the old.
        #expect(throws: (any Error).self) { try CaptureSealer.open(sealed, id: original.id, with: inboxKey) }
        let current = try CaptureSealer.seal(original, to: inboxKey.publicKey)
        #expect(current[4] == 2)
        #expect(throws: (any Error).self) { try CaptureSealer.open(current, id: original.id, with: key) }
    }

    @Test func sealedCaptureContainsNoPlaintext() throws {
        let sealed = try CaptureSealer.seal(record(), to: inboxKey.publicKey)
        #expect(sealed.range(of: Data(Self.marker.utf8)) == nil)
        #expect(sealed.range(of: Data("Asia/Tokyo".utf8)) == nil)
    }

    @Test func sealingTwiceGivesDifferentCiphertext() throws {
        let capture = record()
        #expect(try CaptureSealer.seal(capture, to: inboxKey.publicKey) != CaptureSealer.seal(capture, to: inboxKey.publicKey))
    }

    @Test func otherKeysCannotOpen() throws {
        let capture = record()
        let sealed = try CaptureSealer.seal(capture, to: inboxKey.publicKey)
        #expect(throws: (any Error).self) {
            try CaptureSealer.open(sealed, id: capture.id, with: CaptureInboxKey.generate())
        }
    }

    @Test func tamperingIsDetected() throws {
        let capture = record()
        var sealed = try CaptureSealer.seal(capture, to: inboxKey.publicKey)
        sealed[sealed.count - 20] ^= 0x01
        #expect(throws: (any Error).self) {
            try CaptureSealer.open(sealed, id: capture.id, with: inboxKey)
        }
    }

    /// The ID is authenticated, so renaming one capture's file to another
    /// capture's name doesn't open.
    @Test func captureIsBoundToItsID() throws {
        let capture = record()
        let sealed = try CaptureSealer.seal(capture, to: inboxKey.publicKey)
        #expect(throws: (any Error).self) {
            try CaptureSealer.open(sealed, id: UUID(), with: inboxKey)
        }
    }

    @Test func truncatedFilesAreRejected() {
        #expect(throws: MindCryptoError.invalidCaptureFormat) {
            try CaptureSealer.open(Data("MMCI".utf8), id: UUID(), with: inboxKey)
        }
    }

    @Test func fileSizesAreBucketed() throws {
        let short = try CaptureSealer.seal(record("Hi"), to: inboxKey.publicKey)
        let longer = try CaptureSealer.seal(record(String(repeating: "word ", count: 100)), to: inboxKey.publicKey)
        #expect(short.count == longer.count)
    }

    @Test func autosaveReplacesTheSameCapture() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        var capture = record("First words", saved: false)
        try inbox.write(capture, to: inboxKey.publicKey)
        capture.text = "First words, then more"
        capture.isSaved = true
        try inbox.write(capture, to: inboxKey.publicKey)

        #expect(try inbox.pendingIDs() == [capture.id])
        #expect(try inbox.open(id: capture.id, with: inboxKey) == capture)
    }

    @Test func removeAndRemoveAll() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        let a = record(), b = record()
        try inbox.write(a, to: inboxKey.publicKey)
        try inbox.write(b, to: inboxKey.publicKey)

        try inbox.remove(id: a.id)
        try inbox.remove(id: a.id)
        #expect(try inbox.pendingIDs() == [b.id])

        try inbox.removeAll()
        #expect(try inbox.pendingIDs().isEmpty)
    }

    /// External review MC-028: removing the version imported never deletes
    /// an autosave written after it was read.
    @Test func anAutosaveAfterTheReadIsKept() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        var capture = record("First words", saved: false)
        try inbox.write(capture, to: inboxKey.publicKey)
        let (read, version) = try inbox.read(id: capture.id, with: inboxKey)
        #expect(read == capture)

        capture.text = "First words, then more"
        try inbox.write(capture, to: inboxKey.publicKey)
        #expect(try !inbox.remove(id: capture.id, ifUnchanged: version))
        #expect(try inbox.pendingIDs() == [capture.id])
        #expect(try inbox.open(id: capture.id, with: inboxKey) == capture)

        let (_, newer) = try inbox.read(id: capture.id, with: inboxKey)
        #expect(try inbox.remove(id: capture.id, ifUnchanged: newer))
        #expect(try inbox.pendingIDs().isEmpty)
        #expect(try inbox.remove(id: capture.id, ifUnchanged: newer))
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).isEmpty)
    }

    /// A capture set aside by a remove the app didn't finish is put back,
    /// to be imported again, not lost; one an autosave has since replaced
    /// gives way to it.
    @Test func aCaptureSetAsideIsPutBack() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        let capture = record()
        try inbox.write(capture, to: inboxKey.publicKey)
        let aside = directory.appending(path: "\(capture.id.uuidString).\(UUID().uuidString).mmremoving")
        try FileManager.default.moveItem(at: inbox.url(for: capture.id), to: aside)
        #expect(try inbox.pendingIDs() == [capture.id])
        #expect(try inbox.open(id: capture.id, with: inboxKey) == capture)

        var newer = capture
        newer.text = "Newer"
        try FileManager.default.copyItem(at: inbox.url(for: capture.id), to: aside)
        try inbox.write(newer, to: inboxKey.publicKey)
        #expect(try inbox.pendingIDs() == [capture.id])
        #expect(try inbox.open(id: capture.id, with: inboxKey) == newer)
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).count == 1)
    }

    /// External review MC-031: a folder whose setup stopped part-way is
    /// finished by the next write.
    @Test func aHalfMadeInboxIsFinished() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        #expect(try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup != true)
        try inbox.write(record(), to: inboxKey.publicKey)
        var fresh = directory
        fresh.removeAllCachedResourceValues()
        #expect(try fresh.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
    }

    @Test func inboxIsExcludedFromBackupAndHoldsNoPlaintext() throws {
        defer { try? FileManager.default.removeItem(at: directory) }
        try inbox.write(record(), to: inboxKey.publicKey)

        #expect(try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        for file in try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
            #expect(try Data(contentsOf: file).range(of: Data(Self.marker.utf8)) == nil)
        }
    }

    @Test func missingInboxHasNothingPending() throws {
        #expect(try inbox.pendingIDs().isEmpty)
    }

    /// Security review finding 14: the one way MindCore reads a URL's
    /// contents refuses anything but a file on this device.
    @Test func onlyLocalFilesAreRead() throws {
        #expect(throws: CocoaError.self) { try Data(contentsOfLocalFile: URL(string: "https://example.com/capture")!) }
        let file = FileManager.default.temporaryDirectory.appending(path: "local-\(UUID().uuidString)")
        try Data("here".utf8).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(try Data(contentsOfLocalFile: file) == Data("here".utf8))
    }
}
