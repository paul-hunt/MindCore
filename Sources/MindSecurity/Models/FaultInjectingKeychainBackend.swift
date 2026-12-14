// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

#if DEBUG
import Foundation
import Security

/// Tests only, and only in debug builds: passes each call to another
/// backend, except the ones a test has told it to fail, and records every
/// call. So a test can stop a keychain write part-way, or make a read
/// report an error, and check that nothing is lost or weakened (external
/// review, failure injection).
final class FaultInjectingKeychainBackend: KeychainBackend, @unchecked Sendable {
    enum Operation: Sendable, Equatable {
        case add, copyMatching, update, delete
    }

    /// A call that was made: its operation, account (nil for a whole
    /// service), whether it asked for access control, and what it returned.
    struct Call: Sendable, Equatable {
        let operation: Operation
        let account: String?
        let withAccessControl: Bool
        let status: OSStatus
    }

    private struct Fault {
        let operation: Operation
        let account: String?
        var skip: Int
        var remaining: Int
        let status: OSStatus
    }

    private let base: any KeychainBackend
    private let lock = NSLock()
    private var faults: [Fault] = []
    private var recorded: [Call] = []
    private var ownerOverride: Bool?

    init(wrapping base: any KeychainBackend = MemoryKeychainBackend()) {
        self.base = base
    }

    /// Makes the next matching calls return `status` without reaching the
    /// keychain: `times` of them, after letting `after` through.
    func fail(_ operation: Operation, account: KeyAccount? = nil, with status: OSStatus = errSecInternalComponent, after: Int = 0, times: Int = 1) {
        lock.withLock {
            faults.append(Fault(operation: operation, account: account?.rawValue, skip: after, remaining: times, status: status))
        }
    }

    var calls: [Call] { lock.withLock { recorded } }

    var deviceHasOwnerAuthentication: Bool {
        get { lock.withLock { ownerOverride } ?? base.deviceHasOwnerAuthentication }
        set { lock.withLock { ownerOverride = newValue } }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        run(.add, attributes) { base.add(attributes) }
    }

    func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: CFTypeRef?) {
        var result: CFTypeRef?
        let status = run(.copyMatching, query) {
            let answer = base.copyMatching(query)
            result = answer.result
            return answer.status
        }
        return (status, status == errSecSuccess ? result : nil)
    }

    func update(_ query: [String: Any], _ changes: [String: Any]) -> OSStatus {
        run(.update, query.merging(changes) { _, new in new }) { base.update(query, changes) }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        run(.delete, query) { base.delete(query) }
    }

    private func run(_ operation: Operation, _ attributes: [String: Any], _ call: () -> OSStatus) -> OSStatus {
        let account = attributes[kSecAttrAccount as String] as? String
        let injected: OSStatus? = lock.withLock {
            guard let index = faults.firstIndex(where: {
                $0.operation == operation && $0.remaining > 0 && ($0.account == nil || $0.account == account)
            }) else { return nil }
            if faults[index].skip > 0 {
                faults[index].skip -= 1
                return nil
            }
            faults[index].remaining -= 1
            return faults[index].status
        }
        let status = injected ?? call()
        let withAccessControl = attributes[kSecAttrAccessControl as String] != nil
        lock.withLock {
            recorded.append(Call(operation: operation, account: account, withAccessControl: withAccessControl, status: status))
        }
        return status
    }
}
#endif
