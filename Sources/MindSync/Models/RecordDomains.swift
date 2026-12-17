// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import MindCrypto

/// Which epoch key seals each kind of sync record (SECURITY_DESIGN.md §2.3,
/// §7.1, §7.2).
///
/// - Signed checkpoints (`CheckpointRecord`) go under `checkpoints`.
/// - Records the app names as derived (made by a model from the person's
///   entries, such as reflections and memories) go under `derivedRecords`.
/// - Everything else, including large-object pointers and types this app
///   doesn't know, goes under `journalRecords`.
///
/// **Reading.** The domain isn't in the header, so the server can't steer
/// it: a reader tries `sealingDomains` in order, and only the right key
/// opens an envelope (AES-GCM authentication, with the domain also in the
/// associated data). A record whose type this reader knows belongs to
/// another domain is refused, whichever key opened it, so one key never
/// stands in for another's records. A type the reader doesn't know (from a
/// newer app) is accepted under any of the three, to be skipped as unknown.
public struct RecordDomains: Sendable, Hashable {
    /// The domains a sync envelope may be sealed under, in the order a
    /// reader tries them.
    public static let sealingDomains: [KeyDomain] = [.journalRecords, .derivedRecords, .checkpoints]

    /// Record types the app seals under `journalRecords`.
    public let journalRecordTypes: Set<String>
    /// Record types the app seals under `derivedRecords`.
    public let derivedRecordTypes: Set<String>

    /// The two sets must not overlap, and neither may name a checkpoint or
    /// a large-object pointer, whose domains MindCore fixes.
    public init(journalRecordTypes: Set<String> = [], derivedRecordTypes: Set<String> = []) {
        let fixed: Set<String> = [CheckpointRecord.recordType, LargeObjectRecord.recordType]
        precondition(journalRecordTypes.isDisjoint(with: derivedRecordTypes), "A record type can't be in two domains")
        precondition(fixed.isDisjoint(with: journalRecordTypes.union(derivedRecordTypes)), "Checkpoint and large-object domains are fixed")
        self.journalRecordTypes = journalRecordTypes
        self.derivedRecordTypes = derivedRecordTypes
    }

    /// The domain a record of `recordType` belongs to; `nil` for a type this
    /// reader doesn't know.
    public func domain(for recordType: String) -> KeyDomain? {
        if recordType == CheckpointRecord.recordType { return .checkpoints }
        if recordType == LargeObjectRecord.recordType || journalRecordTypes.contains(recordType) { return .journalRecords }
        if derivedRecordTypes.contains(recordType) { return .derivedRecords }
        return nil
    }

    /// The domain a record of `recordType` is sealed under: its own, or
    /// `journalRecords` for a type this app doesn't name.
    public func sealingDomain(for recordType: String) -> KeyDomain {
        domain(for: recordType) ?? .journalRecords
    }

    /// Whether a record of `recordType` that opened under `domain` may be
    /// accepted: a known type only under its own domain; a type this reader
    /// doesn't know under any of the three (accepted here, skipped later as
    /// unknown).
    public func accepts(_ recordType: String, openedUnder domain: KeyDomain) -> Bool {
        guard Self.sealingDomains.contains(domain) else { return false }
        return self.domain(for: recordType).map { $0 == domain } ?? true
    }
}
