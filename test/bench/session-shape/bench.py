#!/usr/bin/env python3
"""Run sanitized r2 session-shape and flagspace-cache benchmarks.

The harness uses only generated data. It records wall time, CPU time, peak RSS,
output hashes, and optional macOS sample(1) stacks. It compares semantic output
between engines before reporting speed ratios.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable

ROOT = Path(__file__).resolve().parent
MARKER = "PUBLIC_BENCH_MARKER_7D3A9F21"
MARKER_HEX = MARKER.encode().hex()


@dataclasses.dataclass(frozen=True)
class Engine:
    label: str
    r2: Path
    rabin2: Path
    version: str
    rabin2_version: str
    plugin_dir: Path


@dataclasses.dataclass
class Context:
    fixture: Path
    arch: str
    bits: int
    entry: int
    complex_function: int
    marker: int
    scratch: Path
    allow_plugins: bool


@dataclasses.dataclass(frozen=True)
class Workload:
    name: str
    suite: str
    families: tuple[str, ...]
    commands: Callable[[Engine, Context], list[list[str]]]
    equivalent: bool = True
    optional: str | None = None
    timeout: float = 60.0
    parallel: bool = False
    accepted_exit_codes: tuple[int, ...] = (0,)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def find_rabin2(r2: Path) -> Path:
    candidates = [
        r2.with_name("rabin2"),
        r2.parent.parent / "rabin2" / "rabin2",
        r2.parent / "rabin2",
    ]
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()
    raise FileNotFoundError(f"cannot find a build-paired rabin2 for {r2}")


def parse_engine(value: str) -> Engine:
    if "=" not in value:
        raise ValueError("--engine must use LABEL=/path/to/radare2")
    label, raw = value.split("=", 1)
    if not label or not raw:
        raise ValueError("--engine must use LABEL=/path/to/radare2")
    resolved = shutil.which(raw) if "/" not in raw else raw
    if not resolved:
        raise FileNotFoundError(raw)
    r2 = Path(resolved).resolve()
    if not r2.is_file():
        raise FileNotFoundError(r2)
    env = os.environ.copy()
    env["R2_NOPLUGINS"] = "1"
    version = subprocess.run([str(r2), "-v"], env=env, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    plugin_dir = Path(subprocess.run(
        [str(r2), "-H", "R2_LIBR_PLUGINS"], env=env,
        capture_output=True, text=True, check=True,
    ).stdout.strip()).resolve()
    rabin2 = find_rabin2(r2)
    rabin2_version = subprocess.run([str(rabin2), "-v"], env=env, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    return Engine(
        label=label, r2=r2, rabin2=rabin2, version=version,
        rabin2_version=rabin2_version, plugin_dir=plugin_dir,
    )


def isolated_env(scratch: Path, allow_plugins: bool) -> dict[str, str]:
    env = os.environ.copy()
    for name in tuple(env):
        if name.startswith(("R2_", "R2PM_")) or name in ("R2RC", "SLEIGHHOME"):
            env.pop(name)
    env.update({
        "HOME": str(scratch / "home"),
        "XDG_CACHE_HOME": str(scratch / "xdg-cache"),
        "XDG_CONFIG_HOME": str(scratch / "xdg-config"),
        "XDG_DATA_HOME": str(scratch / "xdg-data"),
        "TMPDIR": str(scratch / "tmp"),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "NO_COLOR": "1",
    })
    if not allow_plugins:
        env["R2_NOPLUGINS"] = "1"
    else:
        env.pop("R2_NOPLUGINS", None)
    for name in ("home", "xdg-cache", "xdg-config", "xdg-data", "tmp"):
        (scratch / name).mkdir(parents=True, exist_ok=True)
    return env


def engine_env(engine: Engine, scratch: Path, allow_plugins: bool) -> dict[str, str]:
    env = isolated_env(scratch, allow_plugins)
    if allow_plugins:
        env["R2_LIBR_PLUGINS"] = str(engine.plugin_dir)
        sleigh = engine.plugin_dir / "r2ghidra_sleigh"
        if sleigh.is_dir():
            env["SLEIGHHOME"] = str(sleigh)
    return env


def rabin_json(engine: Engine, env: dict[str, str], flag: str, fixture: Path) -> object:
    process = subprocess.run(
        [str(engine.rabin2), flag, str(fixture)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(process.stdout)


def resolve_context(engine: Engine, fixture: Path, scratch: Path, allow_plugins: bool) -> Context:
    env = isolated_env(scratch, allow_plugins=False)
    info_obj = rabin_json(engine, env, "-Ij", fixture)
    info = info_obj.get("info", info_obj) if isinstance(info_obj, dict) else {}
    symbols_obj = rabin_json(engine, env, "-sj", fixture)
    symbols = symbols_obj.get("symbols", []) if isinstance(symbols_obj, dict) else symbols_obj
    def symbol_address(suffix: str) -> int:
        for item in symbols:
            if str(item.get("name", "")).endswith(suffix):
                return int(item["vaddr"])
        raise RuntimeError(f"fixture symbol not found: {suffix}")

    marker_address = symbol_address("bench_public_marker")
    return Context(
        fixture=fixture,
        arch=str(info.get("arch", "arm")),
        bits=int(info.get("bits", 64)),
        entry=symbol_address("bench_entry"),
        complex_function=symbol_address("bench_complex"),
        marker=marker_address,
        scratch=scratch,
        allow_plugins=allow_plugins,
    )


def r2_command(engine: Engine, context: Context, script: str, *, extra: list[str] | None = None, target: str | None = None) -> list[str]:
    return [
        str(engine.r2),
        "-2q",
        "-N",
        "-e", "scr.color=false",
        *(extra or []),
        "-c", script,
        target or str(context.fixture),
    ]


def script_path(context: Context, name: str, lines: list[str]) -> Path:
    path = context.scratch / f"{name}.r2"
    path.write_text("\n".join(lines) + "\n")
    return path


def flag_churn_script(context: Context, count: int = 5000) -> Path:
    lines = ["fs public"]
    for index in range(1, count + 1):
        offset = index * 16
        lines.extend([f"f public.flag.{index} @ {offset}", f"s {offset + 1}", "fdq"])
    lines.append("q")
    return script_path(context, "flag-churn", lines)


def workloads() -> list[Workload]:
    def load_info(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "iI;iSj;isj;iij;iEj;iRj;omj;?e 1+1;q")]

    def rabin_info(e: Engine, c: Context) -> list[list[str]]:
        return [
            [str(e.rabin2), flag, str(c.fixture)]
            for flag in ("-I", "-H", "-f", "-Sj", "-sj", "-ij", "-ej")
        ] + [[str(e.rabin2), str(c.fixture)]]

    def plugins_projects(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.r2), "-v"], r2_command(e, c, "?V;L;P?;Pl;q")]

    def strings_r2(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"izzq~{MARKER};izq~{MARKER};psz @ {c.marker};q")]

    def strings_rabin(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.rabin2), "-zzz", str(c.fixture)]]

    def memory(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"s {c.marker};psz;ps 32;psb 32;px 128;pxq 128;pv8;q")]

    def search(e: Engine, c: Context) -> list[list[str]]:
        script = (
            f"e search.in=bin.sections;e search.maxhits=64;"
            f"/x {MARKER_HEX};/ad ret;/R {c.entry};"
            f"/ra {c.entry};/rc {c.entry};/r {c.entry};q"
        )
        return [r2_command(e, c, script)]

    def disassembly(e: Engine, c: Context) -> list[list[str]]:
        script = f"s {c.complex_function};pd 256;pD 1024;pdr;aoj;q"
        return [r2_command(e, c, script)]

    def raw_arch(e: Engine, c: Context) -> list[list[str]]:
        extra = ["-n", "-a", c.arch, "-b", str(c.bits), "-m", "0"]
        return [r2_command(e, c, "s 0x1000;pd 512;q", extra=extra)]

    def aa_default(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "aa;aflc;q")]

    def aa_no_vars(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "aa;aflc;q", extra=["-e", "anal.vars=false"])]

    def aaa(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "e anal.timeout=30;aaa;aflc;q")]

    def aaaa(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "e anal.timeout=30;aaaa;aflc;q")]

    def analysis_A(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"s {c.complex_function};pdf;q", extra=["-A"])]

    def functions(e: Engine, c: Context) -> list[list[str]]:
        script = f"s {c.complex_function};af;afi;afij;pdf;agfj;q"
        return [r2_command(e, c, script)]

    addresses = lambda c: (c.marker, c.complex_function, c.entry)

    def xrefs_batched(e: Engine, c: Context) -> list[list[str]]:
        queries = ";".join(f"axtj @ {address}" for address in addresses(c))
        return [r2_command(e, c, f"aa;{queries};q", extra=["-e", "anal.vars=false"])]

    def xrefs_fresh(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"aa;axtj @ {address};q", extra=["-e", "anal.vars=false"]) for address in addresses(c)]

    def relocs_off(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "iI;iRj;q", extra=["-e", "bin.relocs.apply=false"])]

    def relocs_on(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "iI;iRj;q", extra=["-e", "bin.relocs.apply=true"])]

    def config_matrix(e: Engine, c: Context) -> list[list[str]]:
        extra = [
            "-e", "bin.cache=true", "-e", "io.cache=true",
            "-e", "anal.hasnext=true", "-e", "asm.demangle=true",
            "-e", "log.level=0",
        ]
        return [r2_command(e, c, f"s {c.complex_function};pd 128;q", extra=extra)]

    def input_script(e: Engine, c: Context) -> list[list[str]]:
        script = script_path(c, "session-input", [
            "e scr.color=false", f"s {c.complex_function}", "af", "afi", "pdf",
            f"axtj @ {c.marker}", "q",
        ])
        return [[str(e.r2), "-2q", "-N", "-i", str(script), str(c.fixture)]]

    def parallel_analysis(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "aa;aflc;q", extra=["-e", "anal.vars=false"]) for _ in range(4)]

    def pdg(e: Engine, c: Context) -> list[list[str]]:
        script = f"s {c.complex_function};af;e r2ghidra.timeout=10000;pdg;q"
        return [r2_command(e, c, script)]

    def pdd(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"s {c.complex_function};af;pdd;q")]

    def parallel_pdg(e: Engine, c: Context) -> list[list[str]]:
        script = f"s {c.complex_function};af;e r2ghidra.timeout=10000;pdg;q"
        return [r2_command(e, c, script) for _ in range(4)]

    def flag_sparse(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(
            e, c, "/x 00;s 50000;fs symbols;pd 1000;q",
            target="malloc://50000",
        )]

    def flag_dense(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(
            e, c, "/x 00;s 50000;fs search;pd 1000;q",
            target="malloc://50000",
        )]

    def flag_churn(e: Engine, c: Context) -> list[list[str]]:
        script = flag_churn_script(c)
        return [[str(e.r2), "-2q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://100000"]]

    def flag_invalidation(e: Engine, c: Context) -> list[list[str]]:
        script = script_path(c, "flag-invalidation", [
            "fs main", "f a @ 0x100", "fs other", "f b @ 0x200",
            "fs main", "s 0x300", "fdq", "fsm 0x200", "fdq", "q",
        ])
        return [[str(e.r2), "-2q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://1024"]]

    def flag_space_isolation(e: Engine, c: Context) -> list[list[str]]:
        lines = ["fs alpha"]
        for index in range(1, 4001):
            lines.append(f"f alpha.{index} @ {index * 8}")
        lines.extend(["fs beta", "f beta.anchor @ 0x100", "s 0x7000", "fdq"])
        for index in range(32):
            lines.extend(["fs alpha", f"f alpha.mutation.{index} @ {0x9000 + index * 8}", "fs beta", "fdq"])
        lines.append("q")
        script = script_path(c, "flag-space-isolation", lines)
        return [[str(e.r2), "-2q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://65536"]]

    return [
        Workload("load-info", "session", ("tooling", "load_info", "io_maps", "expression_help"), load_info),
        Workload("rabin-info", "session", ("load_info",), rabin_info, accepted_exit_codes=(0, 1)),
        Workload("plugins-projects", "session", ("plugins_projects", "expression_help"), plugins_projects, equivalent=False),
        Workload("strings-r2", "session", ("strings",), strings_r2),
        Workload("strings-rabin", "session", ("strings", "load_info"), strings_rabin),
        Workload("memory", "session", ("memory",), memory),
        Workload("search", "session", ("search",), search),
        Workload("disassembly", "session", ("disassembly",), disassembly),
        Workload("raw-arch-map", "session", ("architecture_map_config", "disassembly"), raw_arch),
        Workload("analysis-aa", "session", ("global_analysis", "functions"), aa_default),
        Workload("analysis-aa-no-vars", "session", ("global_analysis", "analysis_output_config"), aa_no_vars),
        Workload("analysis-aaa", "session", ("global_analysis",), aaa, timeout=40),
        Workload("analysis-aaaa", "session", ("global_analysis",), aaaa, timeout=40),
        Workload("analysis-cli-A", "session", ("global_analysis",), analysis_A, timeout=40),
        Workload("target-functions", "session", ("functions", "disassembly"), functions),
        Workload("xrefs-batched", "session", ("global_analysis", "xrefs", "batch_script"), xrefs_batched),
        Workload("xrefs-fresh", "session", ("global_analysis", "xrefs", "fresh_process_loop"), xrefs_fresh),
        Workload("relocs-off", "session", ("cache_reloc_config", "load_info"), relocs_off),
        Workload("relocs-on", "session", ("cache_reloc_config", "load_info"), relocs_on),
        Workload("config-matrix", "session", ("cache_reloc_config", "analysis_output_config"), config_matrix),
        Workload("input-script", "session", ("batch_script", "functions", "disassembly", "xrefs"), input_script),
        Workload("parallel-analysis-4", "session", ("concurrency", "global_analysis"), parallel_analysis, parallel=True),
        Workload("decompile-pdg", "session", ("decompile",), pdg, optional="pdg", timeout=20),
        Workload("decompile-pdd", "session", ("decompile",), pdd, optional="pdd", timeout=20),
        Workload("parallel-pdg-4", "session", ("concurrency", "decompile"), parallel_pdg, optional="pdg", timeout=20, parallel=True),
        Workload("flag-sparse-nearest", "focused", ("flag_cache", "disassembly"), flag_sparse, timeout=30),
        Workload("flag-dense-nearest", "focused", ("flag_cache", "disassembly"), flag_dense, timeout=30),
        Workload("flag-mutation-churn", "focused", ("flag_cache", "mutation"), flag_churn, timeout=30),
        Workload("flag-space-move-invalidation", "focused", ("flag_cache", "invalidation"), flag_invalidation),
        Workload("flag-space-isolation", "focused", ("flag_cache", "invalidation"), flag_space_isolation),
    ]


def plugin_available(engine: Engine, context: Context, command: str, env: dict[str, str]) -> bool:
    if not context.allow_plugins:
        return False
    probe = r2_command(engine, context, f"{command}?;q")
    try:
        result = subprocess.run(probe, env=env, capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        return False
    combined = (result.stdout + result.stderr).lower()
    if result.returncode != 0:
        return False
    if (
        "unknown command" in combined
        or "invalid command" in combined
        or "you need to install" in combined
        or "not installed" in combined
    ):
        return False
    if command == "pdg":
        return "decompile" in combined or "ghidra" in combined
    return bool(combined.strip())


def rss_row(pid: int) -> dict[str, object] | None:
    result = subprocess.run(["ps", "-p", str(pid), "-o", "%cpu=,rss=,vsz=,state="], capture_output=True, text=True)
    parts = result.stdout.split()
    if len(parts) < 4:
        return None
    return {"cpu_percent": float(parts[0]), "rss_kib": int(parts[1]), "vsz_kib": int(parts[2]), "state": parts[3]}


def public_command(command: list[str], output_dir: Path, fixture: Path, engine: Engine) -> list[str]:
    result = []
    for index, argument in enumerate(command):
        value = str(argument)
        if index == 0 and value == str(engine.r2):
            result.append("$R2")
        elif index == 0 and value == str(engine.rabin2):
            result.append("$RABIN2")
        elif index == 0:
            result.append("$TOOL")
        elif value.startswith(str(output_dir.parent / "scratch")):
            result.append("$SCRATCH/" + Path(value).name)
        elif value == str(fixture):
            result.append("$FIXTURE")
        else:
            result.append(value)
    return result


def run_process(
    command: list[str],
    env: dict[str, str],
    output_dir: Path,
    stem: str,
    timeout: float,
    sample: bool,
    sample_duration: int,
    fixture: Path,
    engine: Engine,
) -> dict[str, object]:
    stdout_path = output_dir / f"{stem}.stdout"
    stderr_path = output_dir / f"{stem}.stderr"
    stdout = stdout_path.open("wb")
    stderr = stderr_path.open("wb")
    started = time.monotonic()
    process = subprocess.Popen(command, env=env, stdout=stdout, stderr=stderr, start_new_session=True)
    rows: list[dict[str, object]] = []
    stop = threading.Event()

    def monitor() -> None:
        while not stop.is_set():
            row = rss_row(process.pid)
            if row is None:
                return
            row["at_seconds"] = time.monotonic() - started
            rows.append(row)
            stop.wait(0.05)

    monitor_thread = None
    sample_result: dict[str, object] | None = None
    sample_thread = None

    def sampler() -> None:
        nonlocal sample_result
        if stop.wait(0.02):
            sample_result = {"status": "ended-before-sample"}
            return
        if platform.system() == "Darwin" and Path("/usr/bin/sample").is_file():
            sample_path = output_dir / f"{stem}.sample.txt"
            command_line = [
                "/usr/bin/sample", str(process.pid), str(sample_duration), "5",
                "-mayDie", "-fullPaths", "-file", str(sample_path),
            ]
            result = subprocess.run(command_line, capture_output=True, text=True)
            sample_result = {
                "status": "completed" if result.returncode == 0 and sample_path.exists() else "failed",
                "path": sample_path.name,
                "returncode": result.returncode,
            }
        elif platform.system() == "Linux" and shutil.which("perf"):
            perf_path = output_dir / f"{stem}.perf.data"
            command_line = ["perf", "record", "-g", "-o", str(perf_path), "-p", str(process.pid), "--", "sleep", str(sample_duration)]
            result = subprocess.run(command_line, capture_output=True, text=True)
            sample_result = {
                "status": "completed" if result.returncode == 0 and perf_path.exists() else "failed",
                "path": perf_path.name,
                "returncode": result.returncode,
            }
        else:
            sample_result = {"status": "unsupported"}

    if sample:
        monitor_thread = threading.Thread(target=monitor, daemon=True)
        monitor_thread.start()
        sample_thread = threading.Thread(target=sampler, daemon=True)
        sample_thread.start()

    timed_out = False
    status = None
    usage = None
    while True:
        pid, candidate_status, candidate_usage = os.wait4(process.pid, os.WNOHANG)
        if pid == process.pid:
            status, usage = candidate_status, candidate_usage
            break
        if time.monotonic() - started >= timeout:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                pid, candidate_status, candidate_usage = os.wait4(process.pid, os.WNOHANG)
                if pid == process.pid:
                    status, usage = candidate_status, candidate_usage
                    break
                time.sleep(0.02)
            if status is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status, usage = os.wait4(process.pid, 0)
            break
        time.sleep(0.01)
    process.returncode = os.waitstatus_to_exitcode(status)
    ended = time.monotonic()
    stop.set()
    if monitor_thread:
        monitor_thread.join(timeout=1)
    if sample_thread:
        sample_thread.join(timeout=sample_duration + 3)
    stdout.close()
    stderr.close()
    if platform.system() == "Darwin":
        maxrss_kib = int(usage.ru_maxrss / 1024) if usage else None
    else:
        maxrss_kib = int(usage.ru_maxrss) if usage else None
    return {
        "command": public_command(command, output_dir, fixture, engine),
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "wall_seconds": ended - started,
        "cpu_seconds": (usage.ru_utime + usage.ru_stime) if usage else None,
        "user_seconds": usage.ru_utime if usage else None,
        "system_seconds": usage.ru_stime if usage else None,
        "maxrss_kib": maxrss_kib,
        "peak_ps_rss_kib": max((int(row["rss_kib"]) for row in rows), default=None),
        "stdout_bytes": stdout_path.stat().st_size,
        "stdout_sha256": sha256_file(stdout_path),
        "stderr_bytes": stderr_path.stat().st_size,
        "stderr_sha256": sha256_file(stderr_path),
        "sample": sample_result,
        "artifacts": {"stdout": stdout_path.name, "stderr": stderr_path.name},
    }


def aggregate_run(
    parts: list[dict[str, object]],
    parallel: bool = False,
    accepted_exit_codes: tuple[int, ...] = (0,),
) -> dict[str, object]:
    stdout_digest = hashlib.sha256()
    stderr_digest = hashlib.sha256()
    for part in parts:
        stdout_digest.update(str(part["stdout_sha256"]).encode() + b"\n")
        stderr_digest.update(str(part["stderr_sha256"]).encode() + b"\n")
    bad_exit = next((int(part["exit_code"]) for part in parts if part["exit_code"] not in accepted_exit_codes), None)
    accepted_nonzero = next((int(part["exit_code"]) for part in parts if part["exit_code"] != 0), 0)
    return {
        "parts": parts,
        "exit_codes": [int(part["exit_code"]) for part in parts],
        "exit_code": bad_exit if bad_exit is not None else accepted_nonzero,
        "timed_out": any(bool(part["timed_out"]) for part in parts),
        "wall_seconds": (
            max((float(part["wall_seconds"]) for part in parts), default=0.0)
            if parallel else sum(float(part["wall_seconds"]) for part in parts)
        ),
        "cpu_seconds": sum(float(part["cpu_seconds"]) for part in parts),
        "maxrss_kib": (
            sum(int(part["maxrss_kib"]) for part in parts if part["maxrss_kib"] is not None)
            if parallel else max((int(part["maxrss_kib"]) for part in parts if part["maxrss_kib"] is not None), default=None)
        ),
        "stdout_bytes": sum(int(part["stdout_bytes"]) for part in parts),
        "stdout_sha256": stdout_digest.hexdigest(),
        "stderr_bytes": sum(int(part["stderr_bytes"]) for part in parts),
        "stderr_sha256": stderr_digest.hexdigest(),
        "sample_statuses": [part["sample"] for part in parts if part["sample"] is not None],
    }


def run_commands(
    engine: Engine,
    commands: list[list[str]],
    env: dict[str, str],
    case_dir: Path,
    stem: str,
    workload: Workload,
    sample: bool,
    sample_duration: int,
    fixture: Path,
) -> dict[str, object]:
    parts: list[dict[str, object] | None] = [None] * len(commands)

    def run_one(index: int, command: list[str]) -> None:
        parts[index] = run_process(
            command, env, case_dir, f"{stem}-{index}", workload.timeout,
            sample, sample_duration, fixture, engine,
        )

    if workload.parallel and len(commands) > 1:
        threads = [threading.Thread(target=run_one, args=(index, command)) for index, command in enumerate(commands)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    else:
        for index, command in enumerate(commands):
            run_one(index, command)
    completed = [part for part in parts if part is not None]
    if len(completed) != len(commands):
        raise RuntimeError(f"{workload.name}: missing process result")
    result = aggregate_run(
        completed,
        parallel=workload.parallel,
        accepted_exit_codes=workload.accepted_exit_codes,
    )
    result["valid"] = result["exit_code"] in workload.accepted_exit_codes and not result["timed_out"]
    return result


def median_mad(values: list[float]) -> tuple[float, float]:
    median = statistics.median(values)
    mad = statistics.median(abs(value - median) for value in values)
    return median, mad


def summarize(runs: list[dict[str, object]]) -> dict[str, object]:
    valid = [run for run in runs if run.get("valid", True)]
    if not valid:
        return {
            "runs": len(runs), "valid_runs": 0, "invalid_runs": len(runs),
            "wall_median_seconds": None, "wall_mad_seconds": None,
            "cpu_median_seconds": None, "cpu_mad_seconds": None,
            "maxrss_median_kib": None, "maxrss_peak_kib": None,
            "stdout_sha256_values": [], "stderr_sha256_values": [],
        }
    walls = [float(run["wall_seconds"]) for run in valid]
    cpus = [float(run["cpu_seconds"]) for run in valid]
    rss = [int(run["maxrss_kib"]) for run in valid if run["maxrss_kib"] is not None]
    wall_median, wall_mad = median_mad(walls)
    cpu_median, cpu_mad = median_mad(cpus)
    return {
        "runs": len(runs),
        "valid_runs": len(valid),
        "invalid_runs": len(runs) - len(valid),
        "wall_median_seconds": wall_median,
        "wall_mad_seconds": wall_mad,
        "cpu_median_seconds": cpu_median,
        "cpu_mad_seconds": cpu_mad,
        "maxrss_median_kib": statistics.median(rss) if rss else None,
        "maxrss_peak_kib": max(rss) if rss else None,
        "stdout_sha256_values": sorted(set(str(run["stdout_sha256"]) for run in valid)),
        "stderr_sha256_values": sorted(set(str(run["stderr_sha256"]) for run in valid)),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, default=ROOT / "build" / "fixture")
    parser.add_argument("--engine", action="append", required=True, help="LABEL=/path/to/radare2; repeat to compare")
    parser.add_argument("--suite", choices=("focused", "session", "all"), default="all")
    parser.add_argument("--case", action="append", dest="cases", help="run only this case; repeatable")
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--sample-duration", type=int, default=3)
    parser.add_argument("--allow-plugins", action="store_true")
    args = parser.parse_args()
    if args.runs < 1 or args.warmups < 0:
        parser.error("invalid run count")
    fixture = args.fixture.resolve()
    if not fixture.is_file():
        parser.error(f"fixture not found: {fixture}; run make first")
    engines = [parse_engine(value) for value in args.engine]
    if len({engine.label for engine in engines}) != len(engines):
        parser.error("engine labels must be unique")
    all_workloads = workloads()
    selected = [
        item for item in all_workloads
        if (args.suite == "all" or item.suite == args.suite)
        and (not args.cases or item.name in args.cases)
    ]
    unknown = set(args.cases or []) - {item.name for item in all_workloads}
    if unknown:
        parser.error("unknown cases: " + ", ".join(sorted(unknown)))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    output = (args.output or ROOT / "results" / stamp).resolve()
    output.mkdir(parents=True, exist_ok=True)
    scratch = output / "scratch"
    context = resolve_context(engines[0], fixture, scratch, args.allow_plugins)
    envs = {
        engine.label: engine_env(engine, scratch / f"engine-{index}", args.allow_plugins)
        for index, engine in enumerate(engines)
    }
    fixture_source = fixture.with_suffix(".c")
    report: dict[str, object] = {
        "schema_version": 1,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": {
            "system": platform.system(), "release": platform.release(),
            "machine": platform.machine(), "python": platform.python_version(),
        },
        "fixture": {
            "path": "$FIXTURE", "bytes": fixture.stat().st_size,
            "sha256": sha256_file(fixture),
            "source_sha256": sha256_file(fixture_source) if fixture_source.is_file() else None,
            "arch": context.arch, "bits": context.bits,
        },
        "engines": [
            {
                "label": engine.label,
                "radare2": "$R2", "radare2_version": engine.version,
                "rabin2": "$RABIN2", "rabin2_version": engine.rabin2_version,
            }
            for engine in engines
        ],
        "settings": {
            "suite": args.suite, "runs": args.runs, "warmups": args.warmups,
            "sample": args.sample, "allow_plugins": args.allow_plugins,
            "engine_order_balanced": len(engines) != 2 or args.runs % 2 == 0,
        },
        "cases": [],
    }
    failures = []
    for workload_index, workload in enumerate(selected):
        print(f"[case] {workload.name}", flush=True)
        case_dir = output / workload.name
        case_dir.mkdir(parents=True, exist_ok=True)
        case: dict[str, object] = {
            "name": workload.name,
            "suite": workload.suite,
            "families": workload.families,
            "equivalence_required": workload.equivalent,
            "accepted_exit_codes": workload.accepted_exit_codes,
            "engines": {},
        }
        available: dict[str, bool] = {}
        if workload.optional:
            for engine in engines:
                available[engine.label] = plugin_available(
                    engine, context, workload.optional, envs[engine.label]
                )
            if not all(available.values()):
                case["status"] = "skipped"
                case["skip_reason"] = f"optional command {workload.optional} unavailable for: " + ", ".join(k for k, v in available.items() if not v)
                report["cases"].append(case)
                continue
        for warmup in range(args.warmups):
            for engine in engines:
                warm = run_commands(
                    engine, workload.commands(engine, context), envs[engine.label], case_dir,
                    f"warmup-{warmup}-{engine.label}", workload, False,
                    args.sample_duration, fixture,
                )
                if warm["exit_code"] not in workload.accepted_exit_codes or warm["timed_out"]:
                    failures.append(f"{workload.name}/{engine.label}: warmup failed")
        measured: dict[str, list[dict[str, object]]] = {engine.label: [] for engine in engines}
        case["engine_order"] = []
        for run_index in range(args.runs):
            order = engines if (run_index + workload_index) % 2 == 0 else list(reversed(engines))
            case["engine_order"].append([engine.label for engine in order])
            for engine in order:
                commands = workload.commands(engine, context)
                aggregate = run_commands(
                    engine, commands, envs[engine.label], case_dir, f"run-{run_index}-{engine.label}",
                    workload, False,
                    args.sample_duration, fixture,
                )
                measured[engine.label].append(aggregate)
                if aggregate["exit_code"] not in workload.accepted_exit_codes or aggregate["timed_out"]:
                    failures.append(f"{workload.name}/{engine.label}/run-{run_index}: failed")
        for engine in engines:
            runs = measured[engine.label]
            case["engines"][engine.label] = {"summary": summarize(runs), "measurements": runs}
        equivalent = True
        if workload.equivalent and len(engines) > 1:
            first_summary = case["engines"][engines[0].label]["summary"]
            stdout_reference = first_summary["stdout_sha256_values"]
            stderr_reference = first_summary["stderr_sha256_values"]
            deterministic = len(stdout_reference) == 1 and len(stderr_reference) == 1
            for engine in engines[1:]:
                summary = case["engines"][engine.label]["summary"]
                stdout_values = summary["stdout_sha256_values"]
                stderr_values = summary["stderr_sha256_values"]
                deterministic = deterministic and len(stdout_values) == 1 and len(stderr_values) == 1
                equivalent = equivalent and stdout_values == stdout_reference and stderr_values == stderr_reference
            case["output_deterministic"] = deterministic
            case["stdout_equivalent"] = all(
                case["engines"][engine.label]["summary"]["stdout_sha256_values"] == stdout_reference
                for engine in engines[1:]
            )
            case["stderr_equivalent"] = all(
                case["engines"][engine.label]["summary"]["stderr_sha256_values"] == stderr_reference
                for engine in engines[1:]
            )
            equivalent = equivalent and deterministic
            case["output_equivalent"] = equivalent
            if not equivalent:
                failures.append(f"{workload.name}: nondeterministic or mismatched output")
        if len(engines) == 2:
            left = case["engines"][engines[0].label]["summary"]
            right = case["engines"][engines[1].label]["summary"]
            values = (
                left["wall_median_seconds"], right["wall_median_seconds"],
                left["cpu_median_seconds"], right["cpu_median_seconds"],
                left["maxrss_median_kib"], right["maxrss_median_kib"],
            )
            if all(value is not None and float(value) > 0 for value in values):
                case["comparison"] = {
                    "wall_speedup_second_over_first": float(left["wall_median_seconds"]) / float(right["wall_median_seconds"]),
                    "cpu_speedup_second_over_first": float(left["cpu_median_seconds"]) / float(right["cpu_median_seconds"]),
                    "rss_ratio_second_over_first": float(right["maxrss_median_kib"]) / float(left["maxrss_median_kib"]),
                }
        if args.sample:
            case["samples"] = {}
            for engine in engines:
                case["samples"][engine.label] = run_commands(
                    engine, workload.commands(engine, context), envs[engine.label], case_dir,
                    f"sample-{engine.label}", workload, True,
                    args.sample_duration, fixture,
                )
        case_failed = any(failure.startswith(f"{workload.name}/") or failure.startswith(f"{workload.name}:") for failure in failures)
        case["status"] = "failed" if case_failed or not equivalent else "passed"
        report["cases"].append(case)
        (output / "report.partial.json").write_text(json.dumps(report, indent=2, default=str) + "\n")
    report["status"] = "failed" if failures else "passed"
    report["failures"] = failures
    report_path = output / "report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n")
    print(f"[result] {report['status']} {report_path}")
    if failures:
        for failure in failures:
            print(f"[failure] {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
