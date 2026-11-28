// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The milliMind Authors

extension RandomAccessCollection {
    /// The first index whose element satisfies `predicate`, for a collection
    /// already partitioned by it (binary search).
    func partitioningIndex(where predicate: (Element) -> Bool) -> Index {
        var low = startIndex
        var high = endIndex
        while low != high {
            let mid = index(low, offsetBy: distance(from: low, to: high) / 2)
            if predicate(self[mid]) { high = mid } else { low = index(after: mid) }
        }
        return low
    }
}
