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
/// - Everything else, including large-object pointers, goes under
///   `journalRecords`.
///
/// **Transition.** Builds before separate domains open only
/// `journalRecords`, and stop at an envelope they can't open. So a device
/// seals under the other two only once every device trusted in its
/// verified list has said it opens them (`allOpen(_:openers:)`); until then,
/// everything goes under `journalRecords`, as before.
///
/// **Reading.** The domain isn't in the header, so the server can't steer
/// it: a reader tries `sealingDomains` in order, and only the right key
/// opens an envelope (AES-GCM authentication, with the domain also in the
/// associated data). A record opened under `derivedRecords` or `checkpoints`
/// whose type this reader knows belongs to another domain is refused, so one
/// key never stands in for another's records. Under `journalRecords` any type
/// is accepted, as every record travelled there before.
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

    /// The domain a record of `recordType` is sealed under once every device
    /// opens separate domains; `nil` for a type this reader doesn't know.
    public func domain(for recordType: String) -> KeyDomain? {
        if recordType == CheckpointRecord.recordType { return .checkpoints }
        if recordType == LargeObjectRecord.recordType || journalRecordTypes.contains(recordType) { return .journalRecords }
        if derivedRecordTypes.contains(recordType) { return .derivedRecords }
        return nil
    }

    /// The domain to seal a record of `recordType` under now: its own if
    /// `separate` (every device opens them), else `journalRecords`.
    public func sealingDomain(for recordType: String, separate: Bool) -> KeyDomain {
        separate ? (domain(for: recordType) ?? .journalRecords) : .journalRecords
    }

    /// Whether a record of `recordType` that opened under `domain` may be
    /// accepted: anything under `journalRecords`; under the other two, any
    /// type this reader doesn't know belongs elsewhere (a type from a newer
    /// app is accepted here and skipped later as unknown).
    public func accepts(_ recordType: String, openedUnder domain: KeyDomain) -> Bool {
        switch domain {
        case .journalRecords: true
        case .derivedRecords, .checkpoints: self.domain(for: recordType).map { $0 == domain } ?? true
        default: false
        }
    }

    /// Whether every device trusted now in `list` is in `openers`, the devices
    /// that have said they open `derivedRecords` and `checkpoints`. Only then
    /// may a device seal under them. Revoked devices don't count: nothing new
    /// is written for them.
    public static func allOpen(_ list: VerifiedDeviceList, openers: Set<UUID>) -> Bool {
        !list.devices.isEmpty && list.devices.keys.allSatisfy(openers.contains)
    }
}
