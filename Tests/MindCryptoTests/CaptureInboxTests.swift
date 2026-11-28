// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation
import Testing
@testable import MindCrypto

/// Quick capture sealing and the inbox folder (PROJECT.md §2.4).
struct CaptureInboxTests {
    static let marker = "zebracornflower"

    let inboxKey = Curve25519.KeyAgreement.PrivateKey()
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
            try CaptureSealer.open(sealed, id: capture.id, with: Curve25519.KeyAgreement.PrivateKey())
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
}
