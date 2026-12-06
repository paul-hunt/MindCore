#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The milliMind Authors
#
# Checks the certificate pins' expiry before a release (SECURITY_DESIGN.md §12.6).
# Pins stop applying at CertificatePins.enforcedUntil, so a build nobody
# updates falls back to the system's trust instead of being cut off. A
# release must leave them at least 180 days to run, and no more than about
# 15 months: set it about 13 months after the release.
#   Scripts/check-pins.sh            # against today
#   Scripts/check-pins.sh 2027-06-01 # against another release date
set -eu
cd "$(dirname "$0")/.."
file=Sources/MindAPI/Enums/CertificatePins.swift

until=$(sed -nE 's/.*enforcedUntil = Date\(timeIntervalSince1970: ([0-9_]+)\).*/\1/p' "$file" | tr -d _)
if [ -z "$until" ]; then
    echo "error: couldn't read enforcedUntil from $file." >&2
    exit 1
fi
if [ $# -gt 0 ]; then
    now=$(date -u -j -f %Y-%m-%d "$1" +%s)
else
    now=$(date -u +%s)
fi
days=$(( (until - now) / 86400 ))
expiry=$(date -u -r "$until" +%Y-%m-%d)

if [ "$days" -lt 180 ]; then
    echo "error: certificate pins expire on $expiry, $days days away. Move CertificatePins.enforcedUntil to about 13 months from the release (and check the pinned authorities are still Cloudflare's)." >&2
    exit 1
fi
if [ "$days" -gt 460 ]; then
    echo "error: certificate pins run until $expiry, $days days away. Keep it to about 13 months, so an old build can't be cut off for long." >&2
    exit 1
fi
echo "Certificate pins are enforced until $expiry ($days days)."
