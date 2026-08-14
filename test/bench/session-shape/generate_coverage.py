#!/usr/bin/env python3
"""Generate the public workload-family and workflow-pair index."""
from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path

from bench import workflow_pairs, workloads


def document() -> dict[str, object]:
    families: dict[str, list[str]] = {}
    for workload in workloads():
        for family in workload.families:
            families.setdefault(family, []).append(workload.name)
    families["process_observation"] = [
        "harness wait4, optional ps monitor, sample(1), or perf record"
    ]
    return {
        "schema_version": 2,
        "families": families,
        "workflow_pairs": [dataclasses.asdict(pair) for pair in workflow_pairs()],
        "negative_space": [
            "No r2 debugger mode was observed.",
            "No write mode was observed.",
            "No rap, HTTP, r2pipe, or long-lived interactive server was observed.",
            "No rasm2, ragg2, rahash2, or rarun2 payload was observed.",
            "The catalog contains /text literals, but the current command reports help; the public suite uses a stable hex marker search instead.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    if bool(args.output) == bool(args.check):
        parser.error("use exactly one of --output or --check")
    rendered = json.dumps(document(), indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered)
        return 0
    current = args.check.read_text() if args.check.is_file() else ""
    if current != rendered:
        print(f"coverage metadata is stale: run {Path(__file__).name} --output {args.check}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
