#!/usr/bin/env python3
"""Reject common private-session identifiers from the public benchmark tree."""
from __future__ import annotations

import argparse
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
SKIP = {"build", "results", "__pycache__"}
DENY: list[str] = []
PATTERNS = [
    re.compile(r"/Users/[A-Za-z0-9._-]+(?:/|\b)"),
    re.compile(r"/home/[A-Za-z0-9._-]+(?:/|\b)"),
    re.compile(r"[A-Z]:[\\/]Users[\\/][^\\/\s]+(?:[\\/]|\b)", re.I),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I),
]


def files() -> list[Path]:
    return [
        path for path in ROOT.rglob("*")
        if path.is_file() and not any(part in SKIP for part in path.relative_to(ROOT).parts)
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--private-token-file", type=Path)
    args = parser.parse_args()
    deny = list(DENY)
    if args.private_token_file:
        deny.extend(line.strip() for line in args.private_token_file.read_text().splitlines() if line.strip())
    failures = []
    for path in files():
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            failures.append(f"binary file is not allowed: {path.relative_to(ROOT)}")
            continue
        lowered = text.lower()
        for token in deny:
            if token.lower() in lowered:
                failures.append(f"denied token in {path.relative_to(ROOT)}")
        for pattern in PATTERNS:
            if pattern.search(text):
                failures.append(f"private identifier pattern in {path.relative_to(ROOT)}")
    for failure in sorted(set(failures)):
        print(failure)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
