// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import CryptoKit
import Foundation

/// Which version of a capture's sealed file was read: a digest of its bytes.
/// `CaptureInbox.remove(id:ifUnchanged:)` takes it, so a capture autosaved
/// after it was read is never deleted with the version imported (external
/// review MC-028).
public struct CaptureFileVersion: Hashable, Sendable {
    let digest: Data

    init(of sealed: Data) {
        digest = Data(SHA256.hash(data: sealed))
    }
}
