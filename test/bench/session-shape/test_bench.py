#!/usr/bin/env python3
"""Unit tests for report integrity and policy comparison helpers."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from bench import (
    Engine,
    WorkflowPair,
    aggregate_run,
    build_workflow_comparisons,
    effect_exceeds_noise,
    parse_engine,
    public_command,
    run_process,
    summarize,
)


class BenchTest(unittest.TestCase):
    def engine(self) -> Engine:
        return Engine(
            label="test", r2=Path("/opt/a/custom-r2"), rabin2=Path("/opt/a/custom-rabin"),
            version="test", rabin2_version="test", plugin_dir=Path("/opt/a/plugins"),
            r2_sha256="0" * 64, rabin2_sha256="1" * 64,
            runtime_sha256="2" * 64, runtime_file_count=2, runtime_bytes=2,
            runtime_unresolved_dependencies=0,
        )

    def test_nonstandard_engine_paths_are_redacted(self) -> None:
        engine = self.engine()
        output = Path("/tmp/result/case")
        fixture = Path("/tmp/input.bin")
        command = [str(engine.r2), "-c", "q", str(fixture), "/tmp/result/scratch/a.r2"]
        self.assertEqual(
            public_command(command, output, fixture, engine),
            ["$R2", "-c", "q", "$FIXTURE", "$SCRATCH/a.r2"],
        )

    def test_engine_label_rejects_path_components(self) -> None:
        with self.assertRaises(ValueError):
            parse_engine("../escape=/missing")

    def test_aggregate_hashes_exact_concatenated_output(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw)
            (output / "a.stdout").write_bytes(b"a")
            (output / "b.stdout").write_bytes(b"bc")
            (output / "a.stderr").write_bytes(b"")
            (output / "b.stderr").write_bytes(b"")

            def part(stem: str, stdout: bytes) -> dict[str, object]:
                return {
                    "exit_code": 0, "timed_out": False, "residual_process_group": False,
                    "wall_seconds": 1.0,
                    "cpu_seconds": 0.5, "maxrss_kib": 1024,
                    "stdout_bytes": len(stdout), "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                    "stderr_bytes": 0, "stderr_sha256": hashlib.sha256(b"").hexdigest(),
                    "sample": None,
                    "artifacts": {"stdout": f"{stem}.stdout", "stderr": f"{stem}.stderr"},
                }

            result = aggregate_run([part("a", b"a"), part("b", b"bc")], output)
            self.assertEqual(result["stdout_concat_sha256"], hashlib.sha256(b"abc").hexdigest())
            self.assertEqual(result["wall_seconds"], 2.0)
            self.assertEqual(result["cpu_seconds"], 1.0)
            parallel = aggregate_run(
                [part("a", b"a"), part("b", b"bc")], output,
                parallel=True, parallel_wall_seconds=1.25,
            )
            self.assertEqual(parallel["wall_seconds"], 1.25)

    def test_residual_process_group_is_invalidatable(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw)
            engine = self.engine()
            engine = Engine(
                label=engine.label, r2=Path("/bin/sh"), rabin2=engine.rabin2,
                version=engine.version, rabin2_version=engine.rabin2_version,
                plugin_dir=engine.plugin_dir, r2_sha256=engine.r2_sha256,
                rabin2_sha256=engine.rabin2_sha256,
                runtime_sha256=engine.runtime_sha256,
                runtime_file_count=engine.runtime_file_count,
                runtime_bytes=engine.runtime_bytes,
                runtime_unresolved_dependencies=engine.runtime_unresolved_dependencies,
            )
            result = run_process(
                ["/bin/sh", "-c", "sleep 5 &"], os.environ.copy(), output,
                "orphan", 2.0, False, 1, output / "fixture", engine,
            )
            self.assertTrue(result["residual_process_group"])
            self.assertLess(result["wall_seconds"], 2.0)

    def test_all_invalid_summary_has_concat_fields(self) -> None:
        result = summarize([{"valid": False}])
        self.assertEqual(result["valid_runs"], 0)
        self.assertEqual(result["stdout_concat_sha256_values"], [])
        self.assertEqual(result["stderr_concat_sha256_values"], [])

    def test_workflow_pair_checks_concat_equivalence(self) -> None:
        summary = {
            "valid_runs": 4,
            "wall_median_seconds": 2.0, "cpu_median_seconds": 1.0,
            "wall_mad_seconds": 0.01, "cpu_mad_seconds": 0.01,
            "maxrss_median_kib": 1024,
            "stdout_concat_sha256_values": ["same"],
            "stderr_concat_sha256_values": ["empty"],
        }
        cases = [
            {"name": "bad", "status": "passed", "engines": {"test": {"summary": summary}}},
            {"name": "good", "status": "passed", "engines": {"test": {"summary": summary}}},
        ]
        pairs = [WorkflowPair("pair", "bad", "good", "intent", True)]
        comparisons, failures = build_workflow_comparisons(cases, [self.engine()], pairs)
        self.assertEqual(failures, [])
        self.assertEqual(comparisons[0]["status"], "passed")
        self.assertTrue(comparisons[0]["engines"]["test"]["stdout_equivalent"])
        self.assertTrue(comparisons[0]["engines"]["test"]["stderr_equivalent"])

    def test_noise_gate_requires_repetition(self) -> None:
        left = {
            "valid_runs": 1, "wall_median_seconds": 1.0,
            "wall_mad_seconds": 0.0,
        }
        right = {
            "valid_runs": 1, "wall_median_seconds": 1.000001,
            "wall_mad_seconds": 0.0,
        }
        self.assertIsNone(effect_exceeds_noise(left, right, "wall"))


if __name__ == "__main__":
    unittest.main()
