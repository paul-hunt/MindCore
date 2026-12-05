// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

/// Where a device identity private key lives (SECURITY_DESIGN.md §2.1).
///
/// Raw values are stored with the key; never renumber one.
public enum DeviceKeyKind: UInt8, Sendable, CaseIterable {
    /// A CryptoKit key whose raw bytes are kept in the keychain. Used where
    /// there is no Secure Enclave (the Simulator, older Macs).
    case software = 1
    /// A non-exportable Secure Enclave key. The keychain keeps only the
    /// enclave's encrypted handle, which is useless on any other device.
    case secureEnclave = 2
}
