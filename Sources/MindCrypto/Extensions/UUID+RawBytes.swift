// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

extension UUID {
    /// The 16 raw bytes of the UUID, for canonical encodings.
    package var rawBytes: Data {
        Swift.withUnsafeBytes(of: uuid) { Data($0) }
    }
}
