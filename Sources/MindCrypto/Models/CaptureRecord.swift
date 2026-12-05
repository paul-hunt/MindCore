// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// One thought written with Quick Capture while milliMind was locked
/// (SECURITY_DESIGN.md §10.3). Everything here, including the timestamps, is inside the
/// sealed file; only the file name (the capture's random ID) is visible on disk.
public struct CaptureRecord: Codable, Sendable, Equatable, Identifiable {
    /// Becomes the entry's or draft's ID, so importing twice is harmless.
    public let id: UUID
    /// When the capture started: the entry's capture time.
    public let createdAt: Date
    /// When the text was last sealed (autosave).
    public var updatedAt: Date
    /// Time zone at capture, so the entry lands on the day the person lived.
    public let timeZoneID: String
    public var source: CaptureSource
    public var text: String
    /// True once the person pressed Save. Unsaved text (the app was backgrounded
    /// or closed mid-capture) becomes a draft instead of an entry.
    public var isSaved: Bool

    public init(
        id: UUID = UUID(),
        createdAt: Date = .now,
        updatedAt: Date? = nil,
        timeZoneID: String = TimeZone.current.identifier,
        source: CaptureSource = .typed,
        text: String,
        isSaved: Bool = false
    ) {
        self.id = id
        self.createdAt = createdAt
        self.updatedAt = updatedAt ?? createdAt
        self.timeZoneID = timeZoneID
        self.source = source
        self.text = text
        self.isSaved = isSaved
    }
}
