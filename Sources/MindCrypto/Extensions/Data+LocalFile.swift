// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

import Foundation

extension Data {
    /// Reads a file on this device. The only place MindCore reads what a URL
    /// points to (`Scripts/check-boundary.sh` refuses `Data(contentsOf:)`
    /// and the like anywhere else): a URL that isn't a file URL is refused,
    /// so no read reaches the network outside MindAPI.
    init(contentsOfLocalFile url: URL) throws {
        guard url.isFileURL else { throw CocoaError(.fileReadUnsupportedScheme) }
        try self.init(contentsOf: url)
    }
}
