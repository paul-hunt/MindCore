// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

/// What's inside a sync envelope's ciphertext (SECURITY_DESIGN.md §3.4, §7.1): the record's
/// identity and type, which the server never sees, and its payload.
///
/// The payload's format belongs to the record type and its schema version;
/// MindSync only carries it.
public struct SyncRecord: Sendable, Hashable, Codable {
    /// Such as "journalEntry" or "entryTombstone".
    public let recordType: String
    public let recordID: UUID
    public let schemaVersion: UInt16
    /// The device-list head the author had verified when it wrote this, so
    /// a record under a superseded epoch can be recognised (SECURITY_DESIGN.md §7.2).
    public let deviceListHead: DeviceListHead
    public let payload: Data

    public init(recordType: String, recordID: UUID, schemaVersion: UInt16, deviceListHead: DeviceListHead, payload: Data) {
        self.recordType = recordType
        self.recordID = recordID
        self.schemaVersion = schemaVersion
        self.deviceListHead = deviceListHead
        self.payload = payload
    }

    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return encoder
    }()

    func encoded() throws -> Data {
        try Self.encoder.encode(self)
    }

    static func decode(_ data: Data) throws -> SyncRecord {
        try JSONDecoder().decode(SyncRecord.self, from: data)
    }
}
