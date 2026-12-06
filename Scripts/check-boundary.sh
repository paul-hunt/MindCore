#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The milliMind Authors
#
# Enforces MindCore's open-source boundary (SECURITY_DESIGN.md, Modules). Run in CI and before release.
#   1. No third-party package dependencies.
#   2. Only Apple frameworks and MindCore's own modules are imported.
#   3. Only MindAPI may use networking APIs.
#   4. Every Swift file carries the SPDX licence header.
#   5. The keychain test host (TestHost/) uses only this repository: no remote
#      packages, no paths outside it, and SwiftUI as its only extra import.
#   6. Requests are made only in URLSessionTransport, each through the
#      certificate-pinning task delegate (SECURITY_DESIGN.md §12.6).
#   7. Nothing reads a URL's contents (Data(contentsOf:) and the like, which
#      would fetch a remote URL) except Data(contentsOfLocalFile:), which
#      refuses anything but a file URL.
set -eu
cd "$(dirname "$0")/.."
fail=0

if grep -nE '\.package\(' Package.swift; then
    echo "error: MindCore must not depend on external packages." >&2
    fail=1
fi

allowed='^(Foundation|CryptoKit|Security|LocalAuthentication|os|Testing|PackageDescription|MindCrypto|MindSecurity|MindSync|MindAPI)$'
hostAllowed='^SwiftUI$'
for f in $(find Sources Tests TestHost -name '*.swift'); do
    for m in $(sed -nE 's/^[[:space:]]*(@testable[[:space:]]+)?import[[:space:]]+([A-Za-z_]+).*/\2/p' "$f"); do
        if ! echo "$m" | grep -qE "$allowed" \
            && ! { case "$f" in TestHost/*) true ;; *) false ;; esac && echo "$m" | grep -qE "$hostAllowed"; }; then
            echo "error: $f imports '$m', which is not on the allowlist." >&2
            fail=1
        fi
    done
    if ! head -1 "$f" | grep -q 'SPDX-License-Identifier: Apache-2.0'; then
        echo "error: $f is missing the SPDX licence header." >&2
        fail=1
    fi
done

if grep -rnE 'XCRemoteSwiftPackageReference|(path|relativePath) = "?\.\./\.\.' TestHost; then
    echo "error: the test host may only use this repository's own files and package." >&2
    fail=1
fi

if grep -rnE 'URLSession|NWConnection|import Network|CFStream|getaddrinfo|socket\(' Sources --include='*.swift' | grep -v '^Sources/MindAPI/'; then
    echo "error: networking is only allowed in Sources/MindAPI." >&2
    fail=1
fi

# Reading a URL's contents can reach the network too (a remote URL given to
# Data(contentsOf:), say). Outside MindAPI, files are read only through
# Data(contentsOfLocalFile:), which refuses any URL that isn't a file URL.
localFile=Sources/MindCrypto/Extensions/Data+LocalFile.swift
if grep -rnE '(Data|NSData|String|NSString|NSAttributedString|NSDictionary|NSArray|NSMutableData|NSMutableString|NSMutableDictionary|NSMutableArray|XMLParser|InputStream|NSImage|UIImage|PropertyListDecoder|JSONDecoder)\((contentsOf|contentsOfURL|url):|\.init\((contentsOf|contentsOfURL):|FileHandle\((forReadingFrom|forUpdating):|CGImageSourceCreateWithURL|CGDataProviderCreateWithURL|CFURLCreateDataAndPropertiesFromResource|NSURLConnection|\.resourceBytes|loadDataRepresentation|NSItemProvider' Sources --include='*.swift' \
    | grep -v "^$localFile:"; then
    echo "error: read files with Data(contentsOfLocalFile:) ($localFile); nothing else may read a URL's contents." >&2
    fail=1
fi
if ! grep -q 'guard url.isFileURL' "$localFile"; then
    echo "error: $localFile must refuse URLs that aren't file URLs." >&2
    fail=1
fi

transport=Sources/MindAPI/Models/URLSessionTransport.swift
if ! grep -q 'ServerTrustCheck(policy: trustPolicy)' "$transport" \
    || ! grep -q 'session.bytes(for: request, delegate: check)' "$transport"; then
    echo "error: every request must go through the certificate-pinning task delegate (ServerTrustCheck) in $transport." >&2
    fail=1
fi
if grep -rnE 'URLSession\(|URLSession\.shared|dataTask|uploadTask|downloadTask|webSocketTask|streamTask|\.data\(for|\.data\(from|\.bytes\(|\.upload\(|\.download\(' Sources --include='*.swift' \
    | grep -v "^$transport:"; then
    echo "error: requests may only be made in $transport, where certificate pins apply." >&2
    fail=1
fi

[ "$fail" -eq 0 ] && echo "MindCore boundary check passed."
exit "$fail"
