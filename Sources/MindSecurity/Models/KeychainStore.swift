// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import LocalAuthentication
import Security

/// Stores key material in the keychain according to its tier (SECURITY_DESIGN.md §2.7).
///
/// - Background tier: `AfterFirstUnlockThisDeviceOnly`, readable by background work.
/// - Strict tier: `WhenUnlockedThisDeviceOnly` plus user-presence access control,
///   so reading requires Face ID / Touch ID / passcode; bypassing the app's lock
///   screen does not yield the key.
///
/// Every item uses the data protection keychain, is never synchronized through
/// iCloud Keychain, and never leaves this device in backups.
public struct KeychainStore: Sendable {
    public let service: String
    let backend: any KeychainBackend

    public init(service: String = KeychainQuery.service) {
        self.init(service: service, backend: SystemKeychainBackend())
    }

    /// With other keychain calls: tests only (`MemoryKeychainBackend`,
    /// `FaultInjectingKeychainBackend`).
    init(service: String, backend: any KeychainBackend) {
        self.service = service
        self.backend = backend
    }

    /// Whether this device has a passcode, so an item can require its owner.
    var deviceHasOwnerAuthentication: Bool {
        backend.deviceHasOwnerAuthentication
    }

    /// Adds key material. Fails with `.duplicateItem` rather than overwrite.
    public func add(_ data: Data, account: KeyAccount, tier: KeyTier) throws {
        try add(data, account: account, protection: KeyProtection(tier))
    }

    /// Adds key material with a specific protection. Fails with
    /// `.duplicateItem` rather than overwrite.
    ///
    /// - Parameter context: for `.appPassword`, a context whose credential is
    ///   the milliMind passcode the item will be bound to.
    public func add(_ data: Data, account: KeyAccount, protection: KeyProtection, context: LAContext? = nil) throws {
        var attributes = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        attributes[kSecValueData as String] = data
        try apply(protection, to: &attributes)
        if let context {
            attributes[kSecUseAuthenticationContext as String] = context
        }
        let status = backend.add(attributes)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    #if DEBUG
    /// Tests only: adds an item the way builds before separate copies did,
    /// opening with biometrics or the milliMind passcode, so a test can check
    /// such items still unlock.
    func addEarlierBiometryOrPasscodeItem(_ data: Data, account: KeyAccount, context: LAContext) throws {
        var attributes = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        attributes[kSecValueData as String] = data
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.biometryAny, .or, .applicationPassword], nil
        ) else { throw KeychainError.unexpectedStatus(errSecParam) }
        attributes[kSecAttrAccessControl as String] = accessControl
        attributes[kSecUseAuthenticationContext as String] = context
        let status = backend.add(attributes)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }
    #endif

    /// Changes an item's protection in place, in one keychain operation, so
    /// the key is never deleted and re-added and can't be lost part-way.
    ///
    /// - Parameter context: must satisfy the item's *current* protection
    ///   (already evaluated, or carrying the current milliMind passcode). For a
    ///   new `.appPassword` protection, its credential is the new passcode.
    public func updateProtection(account: KeyAccount, to protection: KeyProtection, context: LAContext?) throws {
        var query = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }
        var changes: [String: Any] = [:]
        try apply(protection, to: &changes)
        let status = backend.update(query, changes)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    private func apply(_ protection: KeyProtection, to attributes: inout [String: Any]) throws {
        if protection.accessControlFlags != nil {
            guard let accessControl = protection.accessControl() else {
                throw KeychainError.unexpectedStatus(errSecParam)
            }
            attributes[kSecAttrAccessControl as String] = accessControl
        } else {
            attributes[kSecAttrAccessible as String] = protection.accessibility
        }
    }

    /// Reads key material, or `nil` if there is none.
    ///
    /// - Parameter context: An authentication context for strict-tier items, e.g.
    ///   one already evaluated by the app lock, or one with
    ///   `interactionNotAllowed = true` for background work.
    public func read(account: KeyAccount, context: LAContext? = nil) throws -> Data? {
        var query = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }

        let (status, result) = backend.copyMatching(query)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw KeychainError.invalidItem }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw KeychainError(status: status)
        }
    }

    /// Whether an item exists, without reading it and without ever showing an
    /// authentication prompt (an access-controlled item reports "interaction
    /// not allowed", which still means it exists).
    public func exists(account: KeyAccount) throws -> Bool {
        var query = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let status = backend.copyMatching(query).status
        switch status {
        case errSecSuccess, errSecInteractionNotAllowed:
            return true
        case errSecItemNotFound:
            return false
        default:
            throw KeychainError(status: status)
        }
    }

    /// Stores a background-tier value, replacing any existing one in a single
    /// keychain operation, so a value that changes (such as sync tokens) is
    /// never briefly missing.
    ///
    /// Only ever matches a background-tier item, and changes only its value:
    /// an item with stronger protection is never overwritten or weakened
    /// here (that fails with `.duplicateItem`); protection changes only
    /// through `updateProtection` (external review MC-044).
    public func replace(_ data: Data, account: KeyAccount) throws {
        var query = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        query[kSecAttrAccessible as String] = KeyProtection.background.accessibility
        let changes: [String: Any] = [kSecValueData as String: data]
        switch backend.update(query, changes) {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            do {
                try add(data, account: account, tier: .background)
            } catch KeychainError.duplicateItem {
                // Added by someone else in between: update theirs, if it's
                // a background-tier item too.
                let status = backend.update(query, changes)
                if status == errSecItemNotFound { throw KeychainError.duplicateItem }
                guard status == errSecSuccess else { throw KeychainError(status: status) }
            }
        case let status:
            throw KeychainError(status: status)
        }
    }

    /// Deletes key material. Succeeds if there was none.
    public func delete(account: KeyAccount) throws {
        let query = KeychainQuery.baseAttributes(account: account.rawValue, service: service)
        let status = backend.delete(query)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status)
        }
    }

    /// The accounts of the items in this service, read without asking the
    /// person and without reading any key. iOS lists every item; macOS
    /// asks for authentication even to list an access-controlled item, so
    /// there only background-tier items are certain to be listed. Callers
    /// that must find every item also delete by name.
    public func accounts() throws -> [KeyAccount] {
        do {
            return try listAccounts(accessibility: nil)
        } catch KeychainError.interactionNotAllowed {
            return try listAccounts(accessibility: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
        }
    }

    private func listAccounts(accessibility: CFString?) throws -> [KeyAccount] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        if let accessibility {
            query[kSecAttrAccessible as String] = accessibility
        }
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let (status, result) = backend.copyMatching(query)
        switch status {
        case errSecSuccess:
            let items = result as? [[String: Any]] ?? []
            return items.compactMap { ($0[kSecAttrAccount as String] as? String).map(KeyAccount.init(rawValue:)) }
        case errSecItemNotFound:
            return []
        default:
            throw KeychainError(status: status)
        }
    }

    /// Deletes every item in this service: erasing milliMind from this
    /// device. Succeeds if there were none.
    public func deleteAll() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        ]
        let status = backend.delete(query)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError(status: status)
        }
    }

    /// Returns the existing key, or generates `byteCount` random bytes, stores
    /// them at `creationTier`, and returns them. Safe if two callers race to
    /// create the key.
    ///
    /// `creationTier` applies only to a key made here: an existing key keeps
    /// the protection it has (Strict Mode changes it with
    /// `updateProtection`), and is never deleted or remade because it
    /// differs (external review MC-042). An existing key of the wrong length
    /// is reported as `.invalidItem`, never replaced (MC-017).
    public func loadOrCreateKey(account: KeyAccount, creationTier: KeyTier, byteCount: Int = 32, context: LAContext? = nil) throws -> Data {
        if let existing = try read(account: account, context: context) {
            return try Self.checked(existing, count: byteCount)
        }
        let key = try Self.randomBytes(count: byteCount)
        do {
            try add(key, account: account, tier: creationTier)
            return key
        } catch KeychainError.duplicateItem {
            guard let winner = try read(account: account, context: context) else { throw KeychainError.invalidItem }
            return try Self.checked(winner, count: byteCount)
        }
    }

    private static func checked(_ key: Data, count: Int) throws -> Data {
        guard key.count == count else { throw KeychainError.invalidItem }
        return key
    }

    /// Reads an item without ever asking the person: nil when there is none,
    /// `.interactionNotAllowed` when reading it would need them.
    func readWithoutAsking(account: KeyAccount) throws -> Data? {
        let context = LAContext()
        context.interactionNotAllowed = true
        return try read(account: account, context: context)
    }

    /// Cryptographically secure random bytes from the system generator.
    static func randomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else { throw KeychainError.randomGenerationFailed(status) }
        return Data(bytes)
    }
}
