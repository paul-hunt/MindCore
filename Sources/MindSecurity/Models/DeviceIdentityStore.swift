// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import MindCrypto

/// Keeps this device's identity keys in the keychain (SECURITY_DESIGN.md §2.1, §2.7).
///
/// Two items. `deviceIdentity`, background tier: version (3) ·
/// length-prefixed signing key · key-agreement key · ML-DSA signing key ·
/// X-Wing envelope key, each in `storedRepresentation` form · then the
/// membership key's public P-256 and ML-DSA halves. And
/// `deviceMembershipKey`, user-presence tier (background only on a device
/// with no passcode): version (1) · the membership key's two private halves
/// in `storedRepresentation` form, enclave halves made so each use needs the
/// device owner too (SECURITY_DESIGN.md §4.3).
///
/// Background work loads the identity without the membership key and can
/// never sign a membership change; `load(deviceID:authenticatedBy:)` adds it
/// with a context the owner has authenticated, so one prompt covers it.
///
/// Version 1 had only the first two keys and version 2 no membership key;
/// such an identity gets what it lacks the next time it's loaded
/// (SECURITY_DESIGN.md §9).
///
/// Making, upgrading and deleting the identity take one lock for the whole
/// process (`writing`), and look again once they have it: two items can't
/// be written as one, so two first callers at once would otherwise leave
/// one's identity with the other's membership key (external review MC-009).
/// Only the app's own process writes these items.
public struct DeviceIdentityStore: Sendable {
    /// Held while the two items are written. Recursive: a create may load,
    /// and a load may upgrade.
    private static let writing = NSRecursiveLock()

    static let version: UInt8 = 3
    static let membershipVersion: UInt8 = 1
    let keychain: KeychainStore

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
    }

    /// This device's identity, if it has one, without the membership key's
    /// private half. Never prompts.
    public func load(deviceID: UUID) throws -> DeviceIdentity? {
        guard let data = try keychain.read(account: .deviceIdentity) else { return nil }
        guard Self.needsUpgrade(data) else { return try Self.decode(data, deviceID: deviceID) }
        return try Self.writing.withLock {
            // Another caller may have upgraded it while this one waited.
            guard let data = try keychain.read(account: .deviceIdentity) else { return nil }
            guard Self.needsUpgrade(data) else { return try Self.decode(data, deviceID: deviceID) }
            let identity = try upgrade(data, deviceID: deviceID)
            try keychain.replace(Self.encode(identity), account: .deviceIdentity)
            return identity.withoutMembershipSigningKey
        }
    }

    private static func needsUpgrade(_ data: Data) -> Bool {
        data.first == 1 || data.first == 2
    }

    /// This device's identity with its membership key, for a change to the
    /// device list (adding or removing a device, a new recovery key).
    ///
    /// - Parameter context: a context the device owner has already
    ///   authenticated (`deviceOwnerAuthentication`), which reads the item
    ///   and unlocks the enclave halves without asking again. One that
    ///   hasn't been evaluated makes the system ask here.
    public func load(deviceID: UUID, authenticatedBy context: LAContext) throws -> DeviceIdentity? {
        guard let identity = try load(deviceID: deviceID) else { return nil }
        guard let data = try keychain.read(account: .deviceMembershipKey, context: context) else { throw KeychainError.invalidItem }
        let fields = try Self.fields(of: data, version: Self.membershipVersion, count: 2)
        let key = HybridSigningKey(
            classical: try DeviceSigningKey(storedRepresentation: fields[0], authenticationContext: context),
            postQuantum: try DevicePostQuantumSigningKey(storedRepresentation: fields[1], authenticationContext: context)
        )
        return try identity.withMembershipSigningKey(key)
    }

    /// The existing identity, or a new one (Secure Enclave where available),
    /// without the membership key's private half. Never prompts: making the
    /// membership key doesn't need the owner, only using it.
    /// Safe if two callers race: the first one stored wins.
    public func loadOrCreate(deviceID: UUID, preferSecureEnclave: Bool = true) throws -> DeviceIdentity {
        if let existing = try load(deviceID: deviceID) {
            return existing
        }
        // Asked only when making one: most calls find an existing identity.
        return try createIfMissing(deviceID: deviceID, preferSecureEnclave: preferSecureEnclave, needsOwner: keychain.deviceHasOwnerAuthentication)
    }

    #if DEBUG
    /// Debug builds only, for tests: `loadOrCreate`, with the owner asked for
    /// or not whatever `treatsDeviceAsWithoutOwner` says. Release builds have
    /// no way to choose.
    func loadOrCreate(deviceID: UUID, preferSecureEnclave: Bool, needsOwner: Bool) throws -> DeviceIdentity {
        if let existing = try load(deviceID: deviceID) {
            return existing
        }
        return try createIfMissing(deviceID: deviceID, preferSecureEnclave: preferSecureEnclave, needsOwner: needsOwner)
    }
    #endif

    /// Under the lock, so the membership key deleted below can only be one
    /// a make that stopped part-way left behind, never a stored identity's.
    private func createIfMissing(deviceID: UUID, preferSecureEnclave: Bool, needsOwner: Bool) throws -> DeviceIdentity {
        try Self.writing.withLock {
            if let existing = try load(deviceID: deviceID) {
                return existing
            }
            return try create(deviceID: deviceID, preferSecureEnclave: preferSecureEnclave, needsOwner: needsOwner)
        }
    }

    private func create(deviceID: UUID, preferSecureEnclave: Bool, needsOwner: Bool) throws -> DeviceIdentity {
        let identity = try DeviceIdentity.generate(deviceID: deviceID, preferSecureEnclave: preferSecureEnclave, membershipNeedsOwner: needsOwner)
        do {
            // The membership key first: an identity item is never without one.
            try keychain.delete(account: .deviceMembershipKey)
            try storeMembershipKey(of: identity, needsOwner: needsOwner)
            try keychain.add(Self.encode(identity), account: .deviceIdentity, tier: .background)
            return identity.withoutMembershipSigningKey
        } catch KeychainError.duplicateItem {
            guard let winner = try load(deviceID: deviceID) else { throw KeychainError.invalidItem }
            return winner
        }
    }

    /// Forgets the identity: a new journal or an erased device starts afresh.
    public func delete() throws {
        try Self.writing.withLock {
            try keychain.delete(account: .deviceIdentity)
            try keychain.delete(account: .deviceMembershipKey)
        }
    }

    /// Whether this device can ask for its owner (it has a passcode). One
    /// without has no owner check to ask for, so its membership key is
    /// background tier: anyone holding the unlocked device is its owner.
    static var deviceHasOwnerAuthentication: Bool {
        #if DEBUG
        if treatsDeviceAsWithoutOwner { return false }
        #endif
        var error: NSError?
        return LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    }

    #if DEBUG
    /// Tests only, and only in debug builds: release builds don't contain it.
    /// Membership keys made while this is on are made as on a device with no
    /// passcode, so tests that sign device-list changes don't ask the person
    /// running them for Touch ID each time. Internal, so only a
    /// `@testable import` can reach it. Set once, as the test host starts and
    /// before any test runs; never written after that.
    nonisolated(unsafe) static var treatsDeviceAsWithoutOwner = false
    #endif

    private func storeMembershipKey(of identity: DeviceIdentity, needsOwner: Bool) throws {
        guard let key = identity.membershipSigningKey else { throw KeychainError.invalidItem }
        var data = Data([Self.membershipVersion])
        data.appendLengthPrefixed(key.classical.storedRepresentation)
        data.appendLengthPrefixed(key.postQuantum.storedRepresentation)
        try keychain.add(data, account: .deviceMembershipKey, protection: needsOwner ? .userPresence : .background)
    }

    static func encode(_ identity: DeviceIdentity) -> Data {
        var data = Data([version])
        data.appendLengthPrefixed(identity.signingKey.storedRepresentation)
        data.appendLengthPrefixed(identity.keyAgreementKey.storedRepresentation)
        data.appendLengthPrefixed(identity.postQuantumSigningKey.storedRepresentation)
        data.appendLengthPrefixed(identity.envelopeKey.storedRepresentation)
        data.appendLengthPrefixed(identity.membershipKey.classical)
        data.appendLengthPrefixed(identity.membershipKey.postQuantum)
        return data
    }

    static func decode(_ data: Data, deviceID: UUID) throws -> DeviceIdentity {
        let fields = try fields(of: data, version: version, count: 6)
        let membershipKey = HybridPublicKey(classical: fields[4], postQuantum: fields[5])
        guard membershipKey.isWellFormed else { throw KeychainError.invalidItem }
        return DeviceIdentity(
            deviceID: deviceID,
            signingKey: try DeviceSigningKey(storedRepresentation: fields[0]),
            keyAgreementKey: try DeviceKeyAgreementKey(storedRepresentation: fields[1]),
            postQuantumSigningKey: try DevicePostQuantumSigningKey(storedRepresentation: fields[2]),
            envelopeKey: try DeviceEnvelopeKey(storedRepresentation: fields[3]),
            membershipKey: membershipKey
        )
    }

    /// A version 1 or 2 identity with the keys it lacks: post-quantum keys
    /// (version 1) and a membership key, in the Secure Enclave if its P-256
    /// keys are. The membership key is stored here.
    func upgrade(_ data: Data, deviceID: UUID) throws -> DeviceIdentity {
        let isFirst = data.first == 1
        let fields = try Self.fields(of: data, version: isFirst ? 1 : 2, count: isFirst ? 2 : 4)
        let signing = try DeviceSigningKey(storedRepresentation: fields[0])
        let enclave = signing.kind == .secureEnclave
        let needsOwner = keychain.deviceHasOwnerAuthentication
        let membership = try DeviceIdentity.generateMembershipKey(preferSecureEnclave: enclave, needsOwner: needsOwner)
        let identity = DeviceIdentity(
            deviceID: deviceID,
            signingKey: signing,
            keyAgreementKey: try DeviceKeyAgreementKey(storedRepresentation: fields[1]),
            postQuantumSigningKey: isFirst ? try .generate(preferSecureEnclave: enclave) : try DevicePostQuantumSigningKey(storedRepresentation: fields[2]),
            envelopeKey: isFirst ? try .generate() : try DeviceEnvelopeKey(storedRepresentation: fields[3]),
            membershipKey: membership.publicKey,
            membershipSigningKey: membership
        )
        try keychain.delete(account: .deviceMembershipKey)
        try storeMembershipKey(of: identity, needsOwner: needsOwner)
        return identity
    }

    static func fields(of data: Data, version: UInt8, count: Int) throws -> [Data] {
        let bytes = [UInt8](data)
        guard bytes.first == version else { throw KeychainError.invalidItem }
        var offset = 1
        func field() throws -> Data {
            guard bytes.count >= offset + 4 else { throw KeychainError.invalidItem }
            let length = bytes[offset..<offset + 4].reduce(0) { $0 << 8 | Int($1) }
            offset += 4
            guard bytes.count >= offset + length else { throw KeychainError.invalidItem }
            defer { offset += length }
            return Data(bytes[offset..<offset + length])
        }
        let fields = try (0..<count).map { _ in try field() }
        guard offset == bytes.count else { throw KeychainError.invalidItem }
        return fields
    }
}
