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
import re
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
    r2_sha256: str
    rabin2_sha256: str
    runtime_sha256: str
    runtime_file_count: int
    runtime_bytes: int
    runtime_unresolved_dependencies: int


@dataclasses.dataclass
class Context:
    fixture: Path
    arch: str
    bits: int
    entry: int
    complex_function: int
    marker: int
    policy_functions: tuple[int, ...]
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


@dataclasses.dataclass(frozen=True)
class WorkflowPair:
    name: str
    inefficient: str
    improved: str
    intent: str
    equivalent_stdout: bool


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_concatenated(paths: list[Path]) -> str:
    """Hash the exact byte stream produced by ordered process parts."""
    digest = hashlib.sha256()
    for path in paths:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def clean_base_env() -> dict[str, str]:
    """Remove settings that can silently mix two radare2 installations."""
    env = os.environ.copy()
    for name in tuple(env):
        if (
            name.startswith(("R2_", "R2PM_", "DYLD_", "LD_"))
            or name in ("R2RC", "SLEIGHHOME")
        ):
            env.pop(name)
    return env


def expand_macho_path(raw: str, loader_dir: Path, executable_dir: Path) -> Path | None:
    if raw.startswith("@loader_path/"):
        return loader_dir / raw.removeprefix("@loader_path/")
    if raw.startswith("@executable_path/"):
        return executable_dir / raw.removeprefix("@executable_path/")
    if raw.startswith("/"):
        return Path(raw)
    return None


def macho_rpaths(binary: Path, executable_dir: Path) -> tuple[Path, ...]:
    result = subprocess.run(
        ["otool", "-l", str(binary)], capture_output=True, text=True,
        env=clean_base_env(), check=False,
    )
    lines = result.stdout.splitlines()
    result_paths: list[Path] = []
    for index, line in enumerate(lines):
        if line.strip() != "cmd LC_RPATH":
            continue
        for candidate_line in lines[index + 1:index + 5]:
            stripped = candidate_line.strip()
            if not stripped.startswith("path "):
                continue
            raw = stripped.removeprefix("path ").split(" (offset", 1)[0]
            expanded = expand_macho_path(raw, binary.parent, executable_dir)
            if expanded is not None:
                result_paths.append(expanded.resolve())
            break
    return tuple(result_paths)


def dependency_paths(
    binary: Path,
    executable_dir: Path,
    inherited_rpaths: tuple[Path, ...],
) -> tuple[set[Path], int]:
    """Return readable dynamic dependencies without exposing them in reports."""
    paths: set[Path] = set()
    unresolved = 0
    if platform.system() == "Darwin" and shutil.which("otool"):
        rpaths = (*macho_rpaths(binary, executable_dir), *inherited_rpaths)
        result = subprocess.run(
            ["otool", "-L", str(binary)], capture_output=True, text=True,
            env=clean_base_env(), check=False,
        )
        for line in result.stdout.splitlines()[1:]:
            raw = line.strip().split(" (", 1)[0]
            candidates: list[Path] = []
            if raw.startswith("@rpath/"):
                suffix = raw.removeprefix("@rpath/")
                candidates.extend(rpath / suffix for rpath in rpaths)
            else:
                expanded = expand_macho_path(raw, binary.parent, executable_dir)
                if expanded is not None:
                    candidates.append(expanded)
            readable = next((candidate.resolve() for candidate in candidates if candidate.is_file()), None)
            if readable is not None:
                paths.add(readable)
            elif raw.startswith("@rpath/"):
                unresolved += 1
    elif platform.system() == "Linux" and shutil.which("ldd"):
        result = subprocess.run(
            ["ldd", str(binary)], capture_output=True, text=True,
            env=clean_base_env(), check=False,
        )
        for line in result.stdout.splitlines():
            if "not found" in line:
                unresolved += 1
                continue
            value = line.split("=>", 1)[-1].strip().split(" ", 1)[0]
            if value.startswith("/") and Path(value).is_file():
                paths.add(Path(value).resolve())
    return paths, unresolved


def file_set_fingerprint(paths: set[Path]) -> dict[str, object]:
    records = []
    for path in paths:
        if path.is_file():
            records.append((path.name, path.stat().st_size, sha256_file(path)))
    digest = hashlib.sha256()
    for name, size, file_hash in sorted(records):
        digest.update(name.encode() + b"\0" + str(size).encode() + b"\0" + file_hash.encode() + b"\n")
    return {
        "sha256": digest.hexdigest(),
        "file_count": len(records),
        "bytes": sum(size for _, size, _ in records),
    }


def runtime_fingerprint(binaries: tuple[Path, ...]) -> dict[str, object]:
    pending = list(binaries)
    files = {binary.resolve() for binary in binaries}
    inspected: set[Path] = set()
    executable_dir = binaries[0].parent
    inherited_rpaths = tuple(
        dict.fromkeys(
            path for binary in binaries
            for path in (
                macho_rpaths(binary, executable_dir)
                if platform.system() == "Darwin" and shutil.which("otool") else ()
            )
        )
    )
    unresolved = 0
    while pending:
        binary = pending.pop()
        if binary in inspected:
            continue
        inspected.add(binary)
        dependencies, missing = dependency_paths(binary, executable_dir, inherited_rpaths)
        unresolved += missing
        for dependency in dependencies:
            if dependency not in files:
                files.add(dependency)
                pending.append(dependency)
    result = file_set_fingerprint(files)
    result["unresolved_dependencies"] = unresolved
    return result


def tree_fingerprint(root: Path) -> dict[str, object] | None:
    if not root.is_dir():
        return None
    return file_set_fingerprint({path.resolve() for path in root.rglob("*") if path.is_file()})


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
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", label):
        raise ValueError("engine LABEL must contain only letters, digits, dot, underscore, or dash")
    resolved = shutil.which(raw) if "/" not in raw else raw
    if not resolved:
        raise FileNotFoundError(raw)
    r2 = Path(resolved).resolve()
    if not r2.is_file():
        raise FileNotFoundError(r2)
    env = clean_base_env()
    env["R2_NOPLUGINS"] = "1"
    version = subprocess.run([str(r2), "-v"], env=env, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    plugin_dir = Path(subprocess.run(
        [str(r2), "-H", "R2_LIBR_PLUGINS"], env=env,
        capture_output=True, text=True, check=True,
    ).stdout.strip()).resolve()
    rabin2 = find_rabin2(r2)
    rabin2_version = subprocess.run([str(rabin2), "-v"], env=env, capture_output=True, text=True, check=True).stdout.splitlines()[0]
    runtime = runtime_fingerprint((r2, rabin2))
    if int(runtime["unresolved_dependencies"]):
        raise RuntimeError(
            f"cannot fingerprint {int(runtime['unresolved_dependencies'])} unresolved dynamic dependencies for {label}"
        )
    return Engine(
        label=label, r2=r2, rabin2=rabin2, version=version,
        rabin2_version=rabin2_version, plugin_dir=plugin_dir,
        r2_sha256=sha256_file(r2), rabin2_sha256=sha256_file(rabin2),
        runtime_sha256=str(runtime["sha256"]),
        runtime_file_count=int(runtime["file_count"]),
        runtime_bytes=int(runtime["bytes"]),
        runtime_unresolved_dependencies=int(runtime["unresolved_dependencies"]),
    )


def isolated_env(scratch: Path, allow_plugins: bool) -> dict[str, str]:
    env = clean_base_env()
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
        policy_functions=(
            symbol_address("bench_func_00011"),
            symbol_address("bench_func_00023"),
        ),
        scratch=scratch,
        allow_plugins=allow_plugins,
    )


def r2_command(engine: Engine, context: Context, script: str, *, extra: list[str] | None = None, target: str | None = None) -> list[str]:
    return [
        str(engine.r2),
        "-q",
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

    def symbols_rabin_fresh(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.rabin2), "-s", str(c.fixture)] for _ in range(3)]

    def symbols_rabin_once(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.rabin2), "-s", str(c.fixture)]]

    def plugins_projects(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.r2), "-v"], r2_command(e, c, "?V;L;P?;Pl;q")]

    def strings_r2(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"izzq~{MARKER};izq~{MARKER};psz @ {c.marker};q")]

    def strings_rabin(e: Engine, c: Context) -> list[list[str]]:
        return [[str(e.rabin2), "-zzz", str(c.fixture)]]

    string_filters = (
        "PUBLIC_BENCH_STRING_00011",
        "PUBLIC_BENCH_STRING_00257",
        MARKER,
    )

    def strings_filter_fresh(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, f"izzq~{pattern};q") for pattern in string_filters]

    def strings_filter_batched(e: Engine, c: Context) -> list[list[str]]:
        script = ";".join(f"izzq~{pattern}" for pattern in string_filters)
        return [r2_command(e, c, f"{script};q")]

    def strings_global_r2(e: Engine, c: Context) -> list[list[str]]:
        return [r2_command(e, c, "izzq;q")]

    def strings_global_rabin(e: Engine, c: Context) -> list[list[str]]:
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

    def search_marker_wide(e: Engine, c: Context) -> list[list[str]]:
        script = f"e search.in=io.maps;e search.maxhits=0;/x {MARKER_HEX};q"
        return [r2_command(e, c, script)]

    def search_marker_bounded(e: Engine, c: Context) -> list[list[str]]:
        script = f"e search.in=bin.sections;e search.maxhits=1;/x {MARKER_HEX};q"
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
        return [[str(e.r2), "-q", "-N", "-i", str(script), str(c.fixture)]]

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

    def pdg_fresh(e: Engine, c: Context) -> list[list[str]]:
        targets = (c.complex_function, *c.policy_functions)
        return [
            r2_command(e, c, f"s {address};af;e r2ghidra.timeout=10000;pdg;q")
            for address in targets
        ]

    def pdg_batched(e: Engine, c: Context) -> list[list[str]]:
        targets = (c.complex_function, *c.policy_functions)
        script = ";".join(
            f"s {address};af;e r2ghidra.timeout=10000;pdg" for address in targets
        )
        return [r2_command(e, c, f"{script};q")]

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
        return [[str(e.r2), "-q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://100000"]]

    def flag_invalidation(e: Engine, c: Context) -> list[list[str]]:
        script = script_path(c, "flag-invalidation", [
            "fs main", "f a @ 0x100", "fs other", "f b @ 0x200",
            "fs main", "s 0x300", "fdq", "fsm 0x200", "fdq", "q",
        ])
        return [[str(e.r2), "-q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://1024"]]

    def flag_space_isolation(e: Engine, c: Context) -> list[list[str]]:
        lines = ["fs alpha"]
        for index in range(1, 4001):
            lines.append(f"f alpha.{index} @ {index * 8}")
        lines.extend(["fs beta", "f beta.anchor @ 0x100", "s 0x7000", "fdq"])
        for index in range(32):
            lines.extend(["fs alpha", f"f alpha.mutation.{index} @ {0x9000 + index * 8}", "fs beta", "fdq"])
        lines.append("q")
        script = script_path(c, "flag-space-isolation", lines)
        return [[str(e.r2), "-q", "-N", "-e", "scr.color=false", "-i", str(script), "malloc://65536"]]

    return [
        Workload("load-info", "session", ("tooling", "load_info", "io_maps", "expression_help"), load_info),
        Workload("rabin-info", "session", ("load_info",), rabin_info, accepted_exit_codes=(0, 1)),
        Workload("symbols-rabin-fresh-3", "session", ("load_info", "fresh_process_loop"), symbols_rabin_fresh),
        Workload("symbols-rabin-once", "session", ("load_info", "batch_script"), symbols_rabin_once),
        Workload("plugins-projects", "session", ("plugins_projects", "expression_help"), plugins_projects, equivalent=False),
        Workload("strings-r2", "session", ("strings",), strings_r2),
        Workload("strings-rabin", "session", ("strings", "load_info"), strings_rabin),
        Workload("strings-filter-fresh", "session", ("strings", "fresh_process_loop"), strings_filter_fresh),
        Workload("strings-filter-batched", "session", ("strings", "batch_script"), strings_filter_batched),
        Workload("strings-global-r2", "session", ("strings",), strings_global_r2),
        Workload("strings-global-rabin", "session", ("strings", "load_info"), strings_global_rabin),
        Workload("memory", "session", ("memory",), memory),
        Workload("search", "session", ("search",), search),
        Workload("search-marker-wide", "session", ("search",), search_marker_wide),
        Workload("search-marker-bounded", "session", ("search", "analysis_output_config"), search_marker_bounded),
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
        Workload("decompile-pdg-fresh-3", "session", ("decompile", "fresh_process_loop"), pdg_fresh, optional="pdg", timeout=20),
        Workload("decompile-pdg-batched-3", "session", ("decompile", "batch_script"), pdg_batched, optional="pdg", timeout=45),
        Workload("flag-sparse-nearest", "focused", ("flag_cache", "disassembly"), flag_sparse, timeout=30),
        Workload("flag-dense-nearest", "focused", ("flag_cache", "disassembly"), flag_dense, timeout=30),
        Workload("flag-mutation-churn", "focused", ("flag_cache", "mutation"), flag_churn, timeout=30),
        Workload("flag-space-move-invalidation", "focused", ("flag_cache", "invalidation"), flag_invalidation),
        Workload("flag-space-isolation", "focused", ("flag_cache", "invalidation"), flag_space_isolation),
    ]


def workflow_pairs() -> list[WorkflowPair]:
    """Return policy comparisons derived from the observed command shapes."""
    return [
        WorkflowPair(
            "xref-process-amortization", "xrefs-fresh", "xrefs-batched",
            "Reuse one analyzed process for independent xref queries.", True,
        ),
        WorkflowPair(
            "string-filter-process-amortization", "strings-filter-fresh", "strings-filter-batched",
            "Reuse one loaded process for repeated filtered string queries.", True,
        ),
        WorkflowPair(
            "analysis-vars-policy", "analysis-aa", "analysis-aa-no-vars",
            "Disable variable recovery only when the requested result is a function count or xrefs.", True,
        ),
        WorkflowPair(
            "marker-search-scope", "search-marker-wide", "search-marker-bounded",
            "Constrain a marker search to binary sections and one hit; duplicate map hits are intentionally removed.", False,
        ),
        WorkflowPair(
            "string-inventory-route", "strings-global-r2", "strings-global-rabin",
            "Use the narrower metadata tool when only a raw string inventory is required.", False,
        ),
        WorkflowPair(
            "duplicate-symbol-inventory", "symbols-rabin-fresh-3", "symbols-rabin-once",
            "Read the symbol table once when one inventory can serve several lookups.", False,
        ),
        WorkflowPair(
            "duplicate-analysis-fanout", "parallel-analysis-4", "analysis-aa-no-vars",
            "Avoid four duplicate whole-binary analyses when one result is sufficient.", False,
        ),
        WorkflowPair(
            "decompiler-process-amortization", "decompile-pdg-fresh-3", "decompile-pdg-batched-3",
            "Reuse one plugin process for three independent decompilations.", True,
        ),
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


def cleanup_process_group(pgid: int) -> bool:
    """Terminate descendants left after the process-group leader exits."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    try:
        os.killpg(pgid, signal.SIGINT)
    except ProcessLookupError:
        return False
    time.sleep(0.1)
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return True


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
        time.sleep(0.002)
    process.returncode = os.waitstatus_to_exitcode(status)
    ended = time.monotonic()
    residual_process_group = cleanup_process_group(process.pid)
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
        "residual_process_group": residual_process_group,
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
    output_dir: Path,
    parallel: bool = False,
    parallel_wall_seconds: float | None = None,
    accepted_exit_codes: tuple[int, ...] = (0,),
) -> dict[str, object]:
    stdout_digest = hashlib.sha256()
    stderr_digest = hashlib.sha256()
    for part in parts:
        stdout_digest.update(str(part["stdout_sha256"]).encode() + b"\n")
        stderr_digest.update(str(part["stderr_sha256"]).encode() + b"\n")
    bad_exit = next((int(part["exit_code"]) for part in parts if part["exit_code"] not in accepted_exit_codes), None)
    accepted_nonzero = next((int(part["exit_code"]) for part in parts if part["exit_code"] != 0), 0)
    stdout_paths = [output_dir / str(part["artifacts"]["stdout"]) for part in parts]
    stderr_paths = [output_dir / str(part["artifacts"]["stderr"]) for part in parts]
    return {
        "parts": parts,
        "exit_codes": [int(part["exit_code"]) for part in parts],
        "exit_code": bad_exit if bad_exit is not None else accepted_nonzero,
        "timed_out": any(bool(part["timed_out"]) for part in parts),
        "residual_process_group": any(bool(part["residual_process_group"]) for part in parts),
        "wall_seconds": (
            parallel_wall_seconds if parallel_wall_seconds is not None else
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
        "stdout_concat_sha256": sha256_concatenated(stdout_paths),
        "stderr_bytes": sum(int(part["stderr_bytes"]) for part in parts),
        "stderr_sha256": stderr_digest.hexdigest(),
        "stderr_concat_sha256": sha256_concatenated(stderr_paths),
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

    parallel_wall_seconds = None
    if workload.parallel and len(commands) > 1:
        parallel_started = time.monotonic()
        threads = [threading.Thread(target=run_one, args=(index, command)) for index, command in enumerate(commands)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        parallel_wall_seconds = time.monotonic() - parallel_started
    else:
        for index, command in enumerate(commands):
            run_one(index, command)
    completed = [part for part in parts if part is not None]
    if len(completed) != len(commands):
        raise RuntimeError(f"{workload.name}: missing process result")
    result = aggregate_run(
        completed,
        case_dir,
        parallel=workload.parallel,
        parallel_wall_seconds=parallel_wall_seconds,
        accepted_exit_codes=workload.accepted_exit_codes,
    )
    result["valid"] = (
        result["exit_code"] in workload.accepted_exit_codes
        and not result["timed_out"]
        and not result["residual_process_group"]
    )
    return result


def median_mad(values: list[float]) -> tuple[float, float]:
    median = statistics.median(values)
    mad = statistics.median(abs(value - median) for value in values)
    return median, mad


def effect_exceeds_noise(left: dict[str, object], right: dict[str, object], metric: str) -> bool | None:
    """Use a conservative descriptive gate, not a statistical significance test."""
    if int(left.get("valid_runs", 0)) < 2 or int(right.get("valid_runs", 0)) < 2:
        return None
    left_median = float(left[f"{metric}_median_seconds"])
    right_median = float(right[f"{metric}_median_seconds"])
    combined_mad = float(left[f"{metric}_mad_seconds"]) + float(right[f"{metric}_mad_seconds"])
    return abs(left_median - right_median) > 2.0 * combined_mad


def summarize(runs: list[dict[str, object]]) -> dict[str, object]:
    valid = [run for run in runs if run.get("valid", True)]
    if not valid:
        return {
            "runs": len(runs), "valid_runs": 0, "invalid_runs": len(runs),
            "wall_median_seconds": None, "wall_mad_seconds": None,
            "cpu_median_seconds": None, "cpu_mad_seconds": None,
            "maxrss_median_kib": None, "maxrss_peak_kib": None,
            "stdout_sha256_values": [], "stderr_sha256_values": [],
            "stdout_concat_sha256_values": [], "stderr_concat_sha256_values": [],
            "exit_code_vectors": [],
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
        "stdout_concat_sha256_values": sorted(set(str(run["stdout_concat_sha256"]) for run in valid)),
        "stderr_concat_sha256_values": sorted(set(str(run["stderr_concat_sha256"]) for run in valid)),
        "exit_code_vectors": [
            list(vector) for vector in sorted({tuple(int(code) for code in run["exit_codes"]) for run in valid})
        ],
    }


def build_workflow_comparisons(
    cases: list[dict[str, object]],
    engines: list[Engine],
    pairs: list[WorkflowPair],
) -> tuple[list[dict[str, object]], list[str]]:
    """Compare inefficient and improved command plans within each engine."""
    by_name = {str(case["name"]): case for case in cases}
    comparisons: list[dict[str, object]] = []
    failures: list[str] = []
    for pair in pairs:
        item: dict[str, object] = {
            "name": pair.name,
            "inefficient_case": pair.inefficient,
            "improved_case": pair.improved,
            "intent": pair.intent,
            "equivalent_stdout_required": pair.equivalent_stdout,
            "engines": {},
        }
        before_case = by_name.get(pair.inefficient)
        after_case = by_name.get(pair.improved)
        if before_case is None or after_case is None:
            item["status"] = "not-run"
            comparisons.append(item)
            continue
        if before_case.get("status") == "skipped" or after_case.get("status") == "skipped":
            item["status"] = "skipped"
            item["skip_reason"] = "one or both policy cases are unavailable"
            comparisons.append(item)
            continue
        if before_case.get("status") != "passed" or after_case.get("status") != "passed":
            item["status"] = "failed"
            item["failure_reason"] = "one or both policy cases failed"
            comparisons.append(item)
            continue
        item_failed = False
        for engine in engines:
            before = before_case["engines"][engine.label]["summary"]
            after = after_case["engines"][engine.label]["summary"]
            values = (
                before["wall_median_seconds"], after["wall_median_seconds"],
                before["cpu_median_seconds"], after["cpu_median_seconds"],
                before["maxrss_median_kib"], after["maxrss_median_kib"],
            )
            engine_item: dict[str, object] = {}
            if all(value is not None and float(value) > 0 for value in values):
                engine_item["comparison"] = {
                    "wall_speedup_improved_over_inefficient": float(before["wall_median_seconds"]) / float(after["wall_median_seconds"]),
                    "cpu_speedup_improved_over_inefficient": float(before["cpu_median_seconds"]) / float(after["cpu_median_seconds"]),
                    "rss_ratio_improved_over_inefficient": float(after["maxrss_median_kib"]) / float(before["maxrss_median_kib"]),
                    "wall_effect_exceeds_2x_combined_mad": effect_exceeds_noise(before, after, "wall"),
                    "cpu_effect_exceeds_2x_combined_mad": effect_exceeds_noise(before, after, "cpu"),
                }
            else:
                engine_item["comparison"] = None
                item_failed = True
            if pair.equivalent_stdout:
                before_stdout = before["stdout_concat_sha256_values"]
                after_stdout = after["stdout_concat_sha256_values"]
                before_stderr = before["stderr_concat_sha256_values"]
                after_stderr = after["stderr_concat_sha256_values"]
                deterministic = all(
                    len(values) == 1
                    for values in (before_stdout, after_stdout, before_stderr, after_stderr)
                )
                equivalent = (
                    deterministic
                    and before_stdout == after_stdout
                )
                engine_item["output_deterministic"] = deterministic
                engine_item["stdout_equivalent"] = equivalent
                engine_item["stderr_equivalent"] = (
                    deterministic and before_stderr == after_stderr
                )
                if not equivalent:
                    item_failed = True
                    failures.append(f"workflow/{pair.name}/{engine.label}: output mismatch")
            item["engines"][engine.label] = engine_item
        item["status"] = (
            "failed" if item_failed else
            ("passed" if pair.equivalent_stdout else "informational")
        )
        comparisons.append(item)
    return comparisons, failures


def paired_ratio(runs_before: list[dict[str, object]], runs_after: list[dict[str, object]], metric: str) -> dict[str, object]:
    ratios = [
        float(before[metric]) / float(after[metric])
        for before, after in zip(runs_before, runs_after)
        if before.get("valid", True) and after.get("valid", True)
        and float(before[metric]) > 0 and float(after[metric]) > 0
    ]
    if not ratios:
        return {"median": None, "mad": None, "effect_exceeds_2x_mad": None, "pairs": 0}
    median, mad = median_mad(ratios)
    return {
        "median": median,
        "mad": mad,
        "effect_exceeds_2x_mad": abs(median - 1.0) > 2.0 * mad if len(ratios) >= 2 else None,
        "pairs": len(ratios),
    }


def run_interleaved_workflow_comparisons(
    selected: list[Workload],
    case_status: dict[str, str],
    engines: list[Engine],
    pairs: list[WorkflowPair],
    context: Context,
    envs: dict[str, dict[str, str]],
    output: Path,
    fixture: Path,
    runs: int,
    warmups: int,
    sample_duration: int,
) -> tuple[list[dict[str, object]], list[str]]:
    """Measure the workflow axis with AB/BA variant order in every repetition."""
    selected_by_name = {workload.name: workload for workload in selected}
    results: list[dict[str, object]] = []
    failures: list[str] = []
    for pair_index, pair in enumerate(pairs):
        base = {
            "name": pair.name,
            "inefficient_case": pair.inefficient,
            "improved_case": pair.improved,
            "intent": pair.intent,
            "equivalent_stdout_required": pair.equivalent_stdout,
            "engines": {},
            "measurement_source": "dedicated-interleaved",
        }
        if pair.inefficient not in selected_by_name or pair.improved not in selected_by_name:
            base["status"] = "not-run"
            results.append(base)
            continue
        statuses = (case_status.get(pair.inefficient), case_status.get(pair.improved))
        if "skipped" in statuses:
            base["status"] = "skipped"
            base["skip_reason"] = "one or both policy cases are unavailable"
            results.append(base)
            continue
        if any(status != "passed" for status in statuses):
            base["status"] = "failed"
            base["failure_reason"] = "one or both policy cases failed before paired measurement"
            results.append(base)
            continue
        variants = (
            selected_by_name[pair.inefficient],
            selected_by_name[pair.improved],
        )
        pair_dir = output / f"workflow-{pair.name}"
        pair_dir.mkdir(parents=True, exist_ok=True)
        for warmup_index in range(warmups):
            warmup_order = variants if (warmup_index + pair_index) % 2 == 0 else tuple(reversed(variants))
            for variant_position, workload in enumerate(warmup_order):
                engine_order = engines if (warmup_index + pair_index + variant_position) % 2 == 0 else list(reversed(engines))
                for engine in engine_order:
                    result = run_commands(
                        engine, workload.commands(engine, context), envs[engine.label], pair_dir,
                        f"warmup-{warmup_index}-{workload.name}-{engine.label}", workload,
                        False, sample_duration, fixture,
                    )
                    if not result["valid"]:
                        failures.append(f"workflow/{pair.name}/{engine.label}: warmup failed")
        measured = {
            engine.label: {pair.inefficient: [], pair.improved: []}
            for engine in engines
        }
        schedule = []
        pair_started = time.monotonic()
        for run_index in range(runs):
            variant_order = variants if (run_index + pair_index) % 2 == 0 else tuple(reversed(variants))
            schedule_item: dict[str, object] = {
                "run": run_index,
                "started_offset_seconds": time.monotonic() - pair_started,
                "variant_order": [workload.name for workload in variant_order],
                "engine_order": {},
            }
            for variant_position, workload in enumerate(variant_order):
                engine_order = engines if (run_index + pair_index + variant_position) % 2 == 0 else list(reversed(engines))
                schedule_item["engine_order"][workload.name] = [engine.label for engine in engine_order]
                for engine in engine_order:
                    result = run_commands(
                        engine, workload.commands(engine, context), envs[engine.label], pair_dir,
                        f"run-{run_index}-{workload.name}-{engine.label}", workload,
                        False, sample_duration, fixture,
                    )
                    measured[engine.label][workload.name].append(result)
                    if not result["valid"]:
                        failures.append(f"workflow/{pair.name}/{engine.label}/run-{run_index}/{workload.name}: failed")
            schedule.append(schedule_item)
        pseudo_cases = []
        for workload in variants:
            pseudo_cases.append({
                "name": workload.name,
                "status": "passed" if all(
                    result["valid"]
                    for engine in engines
                    for result in measured[engine.label][workload.name]
                ) else "failed",
                "engines": {
                    engine.label: {"summary": summarize(measured[engine.label][workload.name])}
                    for engine in engines
                },
            })
        comparison_items, comparison_failures = build_workflow_comparisons(
            pseudo_cases, engines, [pair]
        )
        item = comparison_items[0]
        item["measurement_source"] = "dedicated-interleaved"
        item["schedule"] = schedule
        for engine in engines:
            before_runs = measured[engine.label][pair.inefficient]
            after_runs = measured[engine.label][pair.improved]
            before_summary = summarize(before_runs)
            after_summary = summarize(after_runs)
            engine_item = item["engines"].setdefault(engine.label, {})
            engine_item["inefficient_summary"] = before_summary
            engine_item["improved_summary"] = after_summary
            wall = paired_ratio(before_runs, after_runs, "wall_seconds")
            cpu = paired_ratio(before_runs, after_runs, "cpu_seconds")
            rss = paired_ratio(after_runs, before_runs, "maxrss_kib")
            if engine_item.get("comparison") is not None:
                engine_item["comparison"].update({
                    "wall_speedup_improved_over_inefficient": wall["median"],
                    "wall_speedup_mad": wall["mad"],
                    "wall_effect_exceeds_2x_combined_mad": wall["effect_exceeds_2x_mad"],
                    "cpu_speedup_improved_over_inefficient": cpu["median"],
                    "cpu_speedup_mad": cpu["mad"],
                    "cpu_effect_exceeds_2x_combined_mad": cpu["effect_exceeds_2x_mad"],
                    "rss_ratio_improved_over_inefficient": rss["median"],
                    "rss_ratio_mad": rss["mad"],
                    "paired_runs": wall["pairs"],
                })
        failures.extend(comparison_failures)
        results.append(item)
    return results, failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture", type=Path, default=ROOT / "build" / "fixture")
    parser.add_argument("--engine", action="append", required=True, help="LABEL=/path/to/radare2; repeat to compare")
    parser.add_argument("--suite", choices=("focused", "session", "workflow", "all"), default="all")
    parser.add_argument("--case", action="append", dest="cases", help="run only this case; repeatable")
    parser.add_argument("--runs", type=int, default=4)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sample", action="store_true")
    parser.add_argument("--sample-duration", type=int, default=3)
    parser.add_argument("--allow-plugins", action="store_true")
    parser.add_argument("--strict-stderr", action="store_true", help="require byte-identical stderr across engine versions")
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
    pairs = workflow_pairs()
    workflow_names = {
        name for pair in pairs for name in (pair.inefficient, pair.improved)
    }
    selected = [
        item for item in all_workloads
        if (
            args.suite == "all"
            or item.suite == args.suite
            or (args.suite == "workflow" and item.name in workflow_names)
        )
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
        "schema_version": 2,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": {
            "system": platform.system(), "release": platform.release(),
            "machine": platform.machine(), "python": platform.python_version(),
            "logical_cpus": os.cpu_count(),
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
                "radare2_sha256": engine.r2_sha256,
                "rabin2_sha256": engine.rabin2_sha256,
                "runtime_closure": {
                    "sha256": engine.runtime_sha256,
                    "file_count": engine.runtime_file_count,
                    "bytes": engine.runtime_bytes,
                    "unresolved_dependencies": engine.runtime_unresolved_dependencies,
                },
                "plugin_tree": tree_fingerprint(engine.plugin_dir) if args.allow_plugins else None,
            }
            for engine in engines
        ],
        "settings": {
            "suite": args.suite, "runs": args.runs, "warmups": args.warmups,
            "sample": args.sample, "allow_plugins": args.allow_plugins,
            "strict_stderr": args.strict_stderr,
            "engine_order_balanced": len(engines) == 1 or args.runs % 2 == 0,
            "workflow_variant_order_balanced": args.runs % 2 == 0,
            "environment_policy": "isolated HOME/XDG/TMP; R2, R2PM, loader overrides, locale, and timezone pinned",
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
                if not warm["valid"]:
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
                if not aggregate["valid"]:
                    failures.append(f"{workload.name}/{engine.label}/run-{run_index}: failed")
        for engine in engines:
            runs = measured[engine.label]
            case["engines"][engine.label] = {"summary": summarize(runs), "measurements": runs}
        equivalent = True
        if workload.equivalent and len(engines) > 1:
            first_summary = case["engines"][engines[0].label]["summary"]
            stdout_reference = first_summary["stdout_sha256_values"]
            stderr_reference = first_summary["stderr_sha256_values"]
            exit_reference = first_summary["exit_code_vectors"]
            deterministic = (
                len(stdout_reference) == 1
                and len(stderr_reference) == 1
                and len(exit_reference) == 1
            )
            for engine in engines[1:]:
                summary = case["engines"][engine.label]["summary"]
                stdout_values = summary["stdout_sha256_values"]
                stderr_values = summary["stderr_sha256_values"]
                exit_values = summary["exit_code_vectors"]
                deterministic = (
                    deterministic
                    and len(stdout_values) == 1
                    and len(stderr_values) == 1
                    and len(exit_values) == 1
                )
                equivalent = (
                    equivalent
                    and stdout_values == stdout_reference
                    and exit_values == exit_reference
                    and (not args.strict_stderr or stderr_values == stderr_reference)
                )
            case["output_deterministic"] = deterministic
            case["stdout_equivalent"] = all(
                case["engines"][engine.label]["summary"]["stdout_sha256_values"] == stdout_reference
                for engine in engines[1:]
            )
            case["stderr_equivalent"] = all(
                case["engines"][engine.label]["summary"]["stderr_sha256_values"] == stderr_reference
                for engine in engines[1:]
            )
            case["exit_codes_equivalent"] = all(
                case["engines"][engine.label]["summary"]["exit_code_vectors"] == exit_reference
                for engine in engines[1:]
            )
            equivalent = equivalent and deterministic
            case["functional_output_equivalent"] = (
                case["stdout_equivalent"] and case["exit_codes_equivalent"]
            )
            case["output_equivalent"] = equivalent
            if not equivalent:
                failures.append(f"{workload.name}: nondeterministic or mismatched functional output")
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
                    "wall_effect_exceeds_2x_combined_mad": effect_exceeds_noise(left, right, "wall"),
                    "cpu_effect_exceeds_2x_combined_mad": effect_exceeds_noise(left, right, "cpu"),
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
    workflow_selected = selected if args.suite in ("workflow", "all") else []
    workflow_results, workflow_failures = run_interleaved_workflow_comparisons(
        workflow_selected,
        {str(case["name"]): str(case["status"]) for case in report["cases"]},
        engines, pairs, context, envs, output, fixture,
        args.runs, args.warmups, args.sample_duration,
    )
    report["workflow_comparisons"] = workflow_results
    failures.extend(workflow_failures)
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
