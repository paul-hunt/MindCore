// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

#if DEBUG
import Foundation
import LocalAuthentication
import Security

/// Tests only, and only in debug builds: a keychain held in memory, so tests
/// run without a signed app (`swift test` on a Mac) and with
/// `FaultInjectingKeychainBackend` can fail any call. Generic-password items
/// only, matched by service and account, as `KeychainStore` uses them.
///
/// It imitates, and only imitates, the access rules: an item with access
/// control can't be added on a device without a passcode, and can't be read
/// with a context that doesn't allow interaction. What the real keychain
/// does is checked by `Scripts/test-keychain.sh` and on devices.
final class MemoryKeychainBackend: KeychainBackend, @unchecked Sendable {
    struct Item {
        var data: Data
        var accessible: String?
        var hasAccessControl: Bool
    }

    private let lock = NSLock()
    private var items: [String: [String: Item]] = [:]
    private var passcode: Bool

    init(deviceHasOwnerAuthentication: Bool = true) {
        passcode = deviceHasOwnerAuthentication
    }

    var deviceHasOwnerAuthentication: Bool {
        get { lock.withLock { passcode } }
        set { lock.withLock { passcode = newValue } }
    }

    /// The item, for tests to check how it's protected.
    func item(service: String, account: KeyAccount) -> Item? {
        lock.withLock { items[service]?[account.rawValue] }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        guard let service = attributes[kSecAttrService as String] as? String,
              let account = attributes[kSecAttrAccount as String] as? String,
              let data = attributes[kSecValueData as String] as? Data
        else { return errSecParam }
        let hasAccessControl = attributes[kSecAttrAccessControl as String] != nil
        return lock.withLock {
            guard items[service]?[account] == nil else { return errSecDuplicateItem }
            // As on a device: an item that needs the owner needs a passcode.
            guard !hasAccessControl || passcode else { return errSecAuthFailed }
            items[service, default: [:]][account] = Item(
                data: data,
                accessible: attributes[kSecAttrAccessible as String] as? String,
                hasAccessControl: hasAccessControl
            )
            return errSecSuccess
        }
    }

    func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: CFTypeRef?) {
        guard let service = query[kSecAttrService as String] as? String else { return (errSecParam, nil) }
        let account = query[kSecAttrAccount as String] as? String
        let accessible = query[kSecAttrAccessible as String] as? String
        let returnsData = query[kSecReturnData as String] as? Bool ?? false
        let returnsAttributes = query[kSecReturnAttributes as String] as? Bool ?? false
        let all = (query[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String)
        let noInteraction = (query[kSecUseAuthenticationContext as String] as? LAContext)?.interactionNotAllowed ?? false
        return lock.withLock {
            let matches = (items[service] ?? [:])
                .filter { account == nil || $0.key == account }
                .filter { accessible == nil || $0.value.accessible == accessible }
                .sorted { $0.key < $1.key }
            guard !matches.isEmpty else { return (errSecItemNotFound, nil) }
            if noInteraction, matches.contains(where: { $0.value.hasAccessControl }) {
                return (errSecInteractionNotAllowed, nil)
            }
            func attributes(_ match: (key: String, value: Item)) -> [String: Any] {
                var attributes: [String: Any] = [kSecAttrAccount as String: match.key, kSecAttrService as String: service]
                attributes[kSecAttrAccessible as String] = match.value.accessible
                return attributes
            }
            if all {
                return (errSecSuccess, returnsAttributes ? matches.map(attributes) as CFArray : nil)
            }
            let first = matches[0]
            if returnsData && !returnsAttributes { return (errSecSuccess, first.value.data as CFData) }
            if returnsAttributes {
                var result = attributes(first)
                if returnsData { result[kSecValueData as String] = first.value.data }
                return (errSecSuccess, result as CFDictionary)
            }
            return (errSecSuccess, nil)
        }
    }

    func update(_ query: [String: Any], _ changes: [String: Any]) -> OSStatus {
        guard let service = query[kSecAttrService as String] as? String,
              let account = query[kSecAttrAccount as String] as? String
        else { return errSecParam }
        let accessible = query[kSecAttrAccessible as String] as? String
        return lock.withLock {
            guard var item = items[service]?[account], accessible == nil || item.accessible == accessible else { return errSecItemNotFound }
            if let data = changes[kSecValueData as String] as? Data { item.data = data }
            if let accessible = changes[kSecAttrAccessible as String] as? String {
                item.accessible = accessible
                item.hasAccessControl = false
            }
            if changes[kSecAttrAccessControl as String] != nil {
                guard passcode else { return errSecAuthFailed }
                item.accessible = nil
                item.hasAccessControl = true
            }
            items[service]?[account] = item
            return errSecSuccess
        }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        guard let service = query[kSecAttrService as String] as? String else { return errSecParam }
        let account = query[kSecAttrAccount as String] as? String
        return lock.withLock {
            guard let stored = items[service], !stored.isEmpty else { return errSecItemNotFound }
            guard let account else {
                items[service] = nil
                return errSecSuccess
            }
            guard stored[account] != nil else { return errSecItemNotFound }
            items[service]?[account] = nil
            return errSecSuccess
        }
    }
}
#endif
