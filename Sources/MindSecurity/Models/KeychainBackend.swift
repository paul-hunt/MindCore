// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation
import Security

/// The keychain calls `KeychainStore` makes, so tests can replace them
/// (SECURITY_DESIGN.md, "Checking this document"). Each takes and returns
/// what the `SecItem` function of the same name does. Release builds only
/// ever use `SystemKeychainBackend`; the others are compiled into debug
/// builds alone.
protocol KeychainBackend: Sendable {
    func add(_ attributes: [String: Any]) -> OSStatus
    func copyMatching(_ query: [String: Any]) -> (status: OSStatus, result: CFTypeRef?)
    func update(_ query: [String: Any], _ changes: [String: Any]) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
    /// Whether this device has a passcode, so an item can require its owner.
    var deviceHasOwnerAuthentication: Bool { get }
}
