// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The folder of sealed quick captures waiting to be imported (PROJECT.md §2.4).
///
/// One file per capture, named by its random ID. Writing replaces the file for
/// that ID (autosave reseals the whole capture), so at most one sealed copy of
/// each capture exists. The folder is excluded from device backups; on iOS,
/// files use "complete unless open" protection so a capture can be finished
/// as the device locks, then can't be opened again until the next unlock.
public struct CaptureInbox: Sendable {
    public let directory: URL
    public static let fileExtension = "mmcapture"

    public init(directory: URL) {
        self.directory = directory
    }

    /// Seals and stores a capture, replacing any earlier version of it.
    public func write(_ record: CaptureRecord, to publicKey: Curve25519.KeyAgreement.PublicKey) throws {
        try prepareDirectory()
        let sealed = try CaptureSealer.seal(record, to: publicKey)
        #if os(iOS)
        try sealed.write(to: url(for: record.id), options: [.atomic, .completeFileProtectionUnlessOpen])
        #else
        try sealed.write(to: url(for: record.id), options: .atomic)
        #endif
    }

    /// IDs of captures waiting to be imported. Files that aren't captures are ignored.
    public func pendingIDs() throws -> [UUID] {
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        return try FileManager.default
            .contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == Self.fileExtension }
            .compactMap { UUID(uuidString: $0.deletingPathExtension().lastPathComponent) }
    }

    /// Opens one capture. Needs the inbox private key, so only after unlock.
    public func open(id: UUID, with privateKey: Curve25519.KeyAgreement.PrivateKey) throws -> CaptureRecord {
        try CaptureSealer.open(Data(contentsOf: url(for: id)), id: id, with: privateKey)
    }

    /// Deletes a capture's file, once it is safely in the journal. Succeeds if
    /// it is already gone.
    public func remove(id: UUID) throws {
        let url = url(for: id)
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        try FileManager.default.removeItem(at: url)
    }

    /// Deletes every capture, e.g. when the inbox key is replaced and old
    /// captures could never be opened again.
    public func removeAll() throws {
        for id in try pendingIDs() {
            try remove(id: id)
        }
    }

    /// Where the sealed file for a capture lives.
    public func url(for id: UUID) -> URL {
        directory.appending(path: "\(id.uuidString).\(Self.fileExtension)")
    }

    private func prepareDirectory() throws {
        guard !FileManager.default.fileExists(atPath: directory.path) else { return }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var directory = directory
        try directory.setResourceValues(values)
        #if os(iOS)
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUnlessOpen],
            ofItemAtPath: directory.path
        )
        #endif
    }
}
