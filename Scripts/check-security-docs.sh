#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The milliMind Authors
#
# Checks that every test SECURITY_INVARIANTS.md and SECURITY_TEST_PLAN.md
# name exists, so the documents can't point at a test that was renamed or
# removed. A name is `Suite`, `Suite.test`, or `.test` after a `Suite.test`
# on the same line; a suite name ends in "Tests", or is a test target.
set -eu
cd "$(dirname "$0")/.."
exec python3 -I - SECURITY_INVARIANTS.md SECURITY_TEST_PLAN.md <<'PY'
import glob, os, re, sys

suites = {os.path.basename(d): set() for d in glob.glob("Tests/*") if os.path.isdir(d)}
for path in glob.glob("Tests/**/*.swift", recursive=True):
    current = None
    for line in open(path, encoding="utf-8"):
        match = re.search(r"(?:struct|class|enum|extension)\s+(\w+Tests)\b", line)
        if match:
            current = match.group(1)
            suites.setdefault(current, set())
        match = re.search(r"func (\w+)\(", line)
        if match and current:
            suites[current].add(match.group(1))

problems = 0
for document in sys.argv[1:]:
    for number, line in enumerate(open(document, encoding="utf-8"), 1):
        suite = None
        for name in re.findall(r"`([A-Za-z][\w.]*|\.[a-z]\w*)`", line):
            if name.startswith("."):
                if suite and name[1:] not in suites[suite]:
                    print(f"{document}:{number}: no test {suite}{name}")
                    problems += 1
                continue
            head, _, test = name.partition(".")
            if not head.endswith("Tests"):
                continue
            if head not in suites:
                print(f"{document}:{number}: no suite {head}")
                problems += 1
                continue
            suite = head
            if test and test not in suites[head]:
                print(f"{document}:{number}: no test {name}")
                problems += 1

if problems:
    sys.exit(f"{problems} test names in the security documents don't exist")
print("Every test the security documents name exists.")
PY
