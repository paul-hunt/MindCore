// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The folder of sealed quick captures waiting to be imported (SECURITY_DESIGN.md §10.3).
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
    public func write(_ record: CaptureRecord, to publicKey: Data) throws {
        try prepareDirectory()
        let sealed = try CaptureSealer.seal(record, to: publicKey)
        #if os(iOS)
        try sealed.write(to: url(for: record.id), options: [.atomic, .completeFileProtectionUnlessOpen])
        #else
        try sealed.write(to: url(for: record.id), options: .atomic)
        #endif
    }

    /// IDs of captures waiting to be imported. Files that aren't captures are
    /// ignored. A capture a conditional remove had set aside when the app
    /// stopped is put back first, so it is imported again (harmless: imports
    /// go by capture ID) rather than lost.
    public func pendingIDs() throws -> [UUID] {
        guard FileManager.default.fileExists(atPath: directory.path) else { return [] }
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        for aside in files where aside.pathExtension == Self.asideExtension {
            guard let id = UUID(uuidString: String(aside.lastPathComponent.prefix(36))) else { continue }
            putBack(aside, id: id)
        }
        return try FileManager.default
            .contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == Self.fileExtension }
            .compactMap { UUID(uuidString: $0.deletingPathExtension().lastPathComponent) }
    }

    /// Opens one capture. Needs the inbox private key, so only after unlock.
    public func open(id: UUID, with privateKey: CaptureInboxKey) throws -> CaptureRecord {
        try read(id: id, with: privateKey).record
    }

    /// Opens one capture, with the version of its file that was read, for
    /// `remove(id:ifUnchanged:)` once it is in the journal.
    public func read(id: UUID, with privateKey: CaptureInboxKey) throws -> (record: CaptureRecord, version: CaptureFileVersion) {
        let sealed = try Data(contentsOfLocalFile: url(for: id))
        return (try CaptureSealer.open(sealed, id: id, with: privateKey), CaptureFileVersion(of: sealed))
    }

    /// Deletes a capture's file once the version read is safely in the
    /// journal, unless it has been written again since (an autosave after
    /// the read), which is kept for the next import. Returns whether it was
    /// removed; true if it is already gone.
    ///
    /// The file is first moved aside in one step, so a write that comes
    /// while it's checked makes a new file rather than being deleted with
    /// the old one (external review MC-028).
    @discardableResult
    public func remove(id: UUID, ifUnchanged version: CaptureFileVersion) throws -> Bool {
        let url = url(for: id)
        let aside = directory.appending(path: "\(id.uuidString).\(UUID().uuidString).\(Self.asideExtension)")
        do {
            try FileManager.default.moveItem(at: url, to: aside)
        } catch CocoaError.fileNoSuchFile, CocoaError.fileReadNoSuchFile {
            return true
        }
        let matches: Bool
        do {
            matches = CaptureFileVersion(of: try Data(contentsOfLocalFile: aside)) == version
        } catch {
            putBack(aside, id: id)
            throw error
        }
        guard matches else {
            putBack(aside, id: id)
            return false
        }
        try FileManager.default.removeItem(at: aside)
        return true
    }

    /// Puts a set-aside file back, unless a newer write has taken its place
    /// (then the set-aside one is older, and goes).
    private func putBack(_ aside: URL, id: UUID) {
        do {
            try FileManager.default.moveItem(at: aside, to: url(for: id))
        } catch {
            if FileManager.default.fileExists(atPath: url(for: id).path) {
                try? FileManager.default.removeItem(at: aside)
            }
        }
    }

    private static let asideExtension = "mmremoving"

    /// Deletes a capture's file whatever version it is: one the person
    /// discarded. Succeeds if it is already gone.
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

    /// Makes the folder if needed, and checks its backup exclusion and
    /// protection every time, so a setup that failed part-way is finished
    /// by the next write instead of staying half done (external review
    /// MC-031).
    private func prepareDirectory() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var directory = directory
        directory.removeAllCachedResourceValues()
        if try directory.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup != true {
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
        }
        #if os(iOS)
        let protection = try FileManager.default.attributesOfItem(atPath: directory.path)[.protectionKey] as? FileProtectionType
        if protection != .completeUnlessOpen {
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUnlessOpen],
                ofItemAtPath: directory.path
            )
        }
        #endif
    }
}
