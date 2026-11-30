#!/usr/bin/env python3
"""Verify files listed in SHA256SUMS.txt. Uses only the Python standard library."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "SHA256SUMS.txt"
LINE = re.compile(r"^([0-9a-fA-F]{64})\s+(.+)$")

def main() -> int:
    try:
        lines = MANIFEST.read_text(encoding="utf-8-sig").splitlines()
    except Exception as exc:
        print(f"Cannot read manifest: {exc}")
        return 2
    ok = missing = mismatch = malformed = 0
    for line in lines:
        if not line.strip():
            continue
        match = LINE.match(line)
        if not match:
            malformed += 1
            print(f"BAD MANIFEST LINE: {line!r}")
            continue
        expected, relative = match.groups()
        path = ROOT / Path(relative)
        if not path.is_file():
            missing += 1
            print(f"MISSING: {relative}")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest.lower() != expected.lower():
            mismatch += 1
            print(f"MISMATCH: {relative}")
            continue
        ok += 1
    total = ok + missing + mismatch + malformed
    print(f"Verified: {ok}/{total}")
    print(f"Missing: {missing}; Mismatch: {mismatch}; Malformed: {malformed}")
    return 0 if total > 0 and missing == mismatch == malformed == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
