#!/usr/bin/env python3
"""Render a compact Markdown table from a session-shape JSON report."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def number(value: object, digits: int = 3) -> str:
    if value is None:
        return "-"
    return f"{float(value):.{digits}f}"


def boolean(value: object) -> str:
    return "-" if value is None else str(bool(value)).lower()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    engines = [engine["label"] for engine in report["engines"]]
    print(f"# r2 benchmark: {report['status']}")
    print()
    print("| Case | Status | Engine | Wall s | CPU s | RSS MiB | B speedup vs A | Wall signal |")
    print("|---|---|---|---:|---:|---:|---:|---|")
    for case in report["cases"]:
        if case["status"] == "skipped":
            print(f"| {case['name']} | skipped | - | - | - | - | - | - |")
            continue
        comparison = case.get("comparison") or {}
        speedup = comparison.get("wall_speedup_second_over_first") if case["status"] == "passed" else None
        signal = comparison.get("wall_effect_exceeds_2x_combined_mad") if case["status"] == "passed" else None
        for index, label in enumerate(engines):
            summary = case["engines"][label]["summary"]
            rss = summary["maxrss_median_kib"]
            print(
                f"| {case['name'] if index == 0 else ''} | "
                f"{case['status'] if index == 0 else ''} | {label} | "
                f"{number(summary['wall_median_seconds'])} | "
                f"{number(summary['cpu_median_seconds'])} | "
                f"{number(float(rss) / 1024 if rss is not None else None, 1)} | "
                f"{number(speedup) if index == 0 else ''} | "
                f"{str(signal).lower() if index == 0 and signal is not None else ''} |"
            )
    policy = [item for item in report.get("workflow_comparisons", []) if item["status"] != "not-run"]
    if policy:
        print()
        print("## Workflow comparisons")
        print()
        print("| Pair | Status | Engine | Wall speedup | CPU speedup | RSS ratio | Wall signal | stdout equal | stderr equal |")
        print("|---|---|---|---:|---:|---:|---|---|---|")
        for item in policy:
            if item["status"] == "skipped":
                print(f"| {item['name']} | skipped | - | - | - | - | - | - | - |")
                continue
            for index, label in enumerate(engines):
                engine = item["engines"].get(label, {})
                comparison = engine.get("comparison") or {}
                stdout_equal = engine.get("stdout_equivalent")
                stderr_equal = engine.get("stderr_equivalent")
                print(
                    f"| {item['name'] if index == 0 else ''} | "
                    f"{item['status'] if index == 0 else ''} | {label} | "
                    f"{number(comparison.get('wall_speedup_improved_over_inefficient'))} | "
                    f"{number(comparison.get('cpu_speedup_improved_over_inefficient'))} | "
                    f"{number(comparison.get('rss_ratio_improved_over_inefficient'))} | "
                    f"{boolean(comparison.get('wall_effect_exceeds_2x_combined_mad')) if comparison else '-'} | "
                    f"{str(stdout_equal).lower() if stdout_equal is not None else 'not-required'} | "
                    f"{str(stderr_equal).lower() if stderr_equal is not None else 'not-required'} |"
                )
    return 1 if report["status"] == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())
