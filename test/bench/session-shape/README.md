# Sanitized session-shape benchmark

This benchmark reproduces the **command shapes** of two large Mach-O analysis
sessions without their binaries, paths, addresses, symbols, strings, or output.
It also contains focused tests for the per-flagspace closest-flag cache.

The public fixture is generated C code. It is a structural surrogate. It does
not claim to reproduce the absolute cost or the decompiler tail behavior of a
specific private binary.

## Design

The suite has two independent tiers:

- `focused`: sparse and dense closest-flag lookup, mutation churn, flagspace
  movement, and per-space invalidation.
- `session`: metadata, `rabin2`, strings, memory reads, search, disassembly,
  `aa`/`aaa`/`aaaa`/`-A`, targeted functions and graphs, xrefs, config variants,
  input scripts, fresh versus batched processes, four-process fan-out, and
  optional `pdg`/`pdd`.

`provenance.json` contains only aggregate source-literal counts. It removes
session IDs, product names, paths, addresses, symbols, search terms, hashes, and
timestamps. Counts are lower bounds because shell loops are not expanded.

The original sessions did **not** select a flagspace. Therefore, the cache is a
no-op in session-faithful cases. The session tier is a parity guard, not evidence
that the cache fixes all observed CPU hotspots. The focused tier measures the
cache path directly.

## Build

```sh
make -j
```

The generator uses a fixed seed. The result records both source and fixture
SHA-256. Do not commit `build/` outputs. Large test binaries belong in the
separate test-binary repository.

`make` also runs `check_sanitized.py`. A local private-token file can extend the
denylist before publication:

```sh
python3 check_sanitized.py --private-token-file /private/token-list.txt
```

Keep this token file outside the repository. It can contain product names,
session identifiers, user names, host names, and other source-specific terms.

Useful scale controls:

```sh
make -j FUNCTIONS=1024 STRINGS=8192
```

## Compare two builds

```sh
python3 bench.py \
  --engine baseline=/path/to/baseline/radare2 \
  --engine candidate=/path/to/candidate/radare2 \
  --suite focused --warmups 1 --runs 4
```

Run all sanitized command families:

```sh
python3 bench.py \
  --engine baseline=/path/to/baseline/radare2 \
  --engine candidate=/path/to/candidate/radare2 \
  --suite session --warmups 1 --runs 4
```

Use `--sample` for a separate stack-sampling pass. It uses `sample(1)` on macOS
and `perf record` on Linux when available. Sampling runs are excluded from timed
statistics.

Optional decompiler cases are `SKIPPED` unless both engines provide the command.
Use `--allow-plugins` only with identically pinned plugin installations.

## Measurement contract

- Each engine gets a separate temporary `HOME` and XDG state. Commands use
  `LC_ALL=C` and `TZ=UTC`; user plugins and inherited `R2_*` settings are
  disabled by default.
- Each `radare2` must have a build-paired `rabin2` beside it or in the matching
  build-tree directory. The harness does not fall back to `PATH`.
- Engine order alternates by repetition. The report gives median and MAD for
  wall and CPU time plus normalized peak RSS.
- macOS `ru_maxrss` bytes and Linux `ru_maxrss` KiB are normalized to KiB.
- Semantic cases require deterministic, equal stdout and stderr hashes.
- Version/plugin discovery is not hash-compared because build metadata differs.
- Timeouts are failures, not observations equal to the timeout.
- Stack sampling runs after all timed repetitions. The 50 ms `ps` monitor is
  active only in that sampled pass, not in timed runs.
- Raw stdout/stderr stay under the local result directory. The JSON report uses
  `$R2`, `$RABIN2`, `$FIXTURE`, `$SCRATCH`, and fallback `$TOOL` placeholders.

## Focused cache cases

| Case | Purpose |
|---|---|
| `flag-sparse-nearest` | Dense global flags, selected sparse flagspace, 1000-instruction disassembly. |
| `flag-dense-nearest` | Dense selected flagspace; guards the common fast path. |
| `flag-mutation-churn` | 5000 set/query cycles; rejects eager rebuilds. |
| `flag-space-move-invalidation` | Moves a flag across spaces and checks output. |
| `flag-space-isolation` | Mutates one space while querying another. |

Run a single case with repeated `--case NAME` options.

## Limits

- Absolute results are comparable only on the same host, fixture, build mode,
  and plugin set.
- A custom `--fixture` path is redacted in JSON, but its raw command output can
  contain private binary metadata. Do not publish result artifacts from private
  fixtures.
- The generated binary is small enough for normal CI. It cannot model a
  multi-minute decompiler outlier or a 272 MB loader exactly.
- `bin.relocs.apply` is exercised, but relocation density depends on the local
  platform linker.
- Four-process fan-out is an explicit pressure test. It does not reproduce the
  historical 10-process fan-out by default.
