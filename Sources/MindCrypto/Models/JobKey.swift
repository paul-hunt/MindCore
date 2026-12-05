// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// The opaque name a device gives an inference job when it asks the sync
/// service for a lease on it (PROJECT.md §6.5, §7.4; design/JOB_LEASES.md).
///
/// It's an HMAC-SHA256 of the job's identity (its kind, period, inputs,
/// prompt version) under the epoch's job-key key, so every device holding
/// the epoch names the same job the same way and the server can match them,
/// while learning nothing about which job it is. Identities are compared
/// byte for byte: build them the same way on every device.
public enum JobKey {
    /// The job key's length in bytes.
    public static let byteCount = 32

    /// The key naming `identity` under `epoch`.
    public static func derive(_ identity: String, epoch: KeyEpoch) -> Data {
        var message = Data("milliMind.v1.job|".utf8)
        message.append(Data(identity.utf8))
        return Data(HMAC<SHA256>.authenticationCode(for: message, using: epoch.key(for: .jobKeys)))
    }
}
