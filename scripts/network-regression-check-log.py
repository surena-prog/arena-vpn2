#!/usr/bin/env python3
"""Fail on AndroidRuntime fatal process lines in a captured `logcat -v time`.

A FATAL EXCEPTION and its Process line are separate records; searching both
words on one line misses normal Java crashes. This only attributes crashes
explicitly naming the app (including its :vpn process), not system failures.
"""
import pathlib
import re
import sys


def check(path: pathlib.Path, package: str) -> int:
    try:
        # Read in full so the final check includes crashes no longer in logcat's ring buffer.
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        print(f"Cannot read logcat: {exc}", file=sys.stderr)
        return 2
    if not lines:
        print("Logcat capture is empty", file=sys.stderr)
        return 2
    process = re.compile(r"\bProcess:\s*" + re.escape(package) + r"(?=[:,\s]|$)")
    for line in lines:
        if re.search(r"\bE/AndroidRuntime\s*\(", line) and process.search(line):
            print(f"App fatal: {line}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: network-regression-check-log.py LOGCAT PACKAGE")
    sys.exit(check(pathlib.Path(sys.argv[1]), sys.argv[2]))
