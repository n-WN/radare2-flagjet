# Command-policy review

This review looks at the command shapes in the sanitized aggregate. It does not
label every expensive command as an error. A command is inefficient when its
cost is larger than required for the stated result.

## Main problems

| Pattern | Why it is costly or fragile | Better default | Benchmark evidence |
|---|---|---|---|
| Start one r2 process per xref, string filter, or function | Reloads the binary, plugins, maps, flags, and analysis state. Whole-binary analysis is then repeated. | Load once. Send a script with all independent queries. | `xref-process-amortization`, `string-filter-process-amortization`, `decompiler-process-amortization` |
| Repeat `izz` for each filter | Each request can scan or format the global string set again. Filtering the displayed table does not make the underlying scan cheap. | Obtain one inventory, then filter it outside r2. Use `rabin2 -zzz` only when its different string semantics are acceptable. | `string-inventory-route` is cost-only because the output formats and decoding rules differ. |
| Start `rabin2 -s` again for each symbol lookup | Re-parses and reprints the same symbol table. | Request one symbol inventory, then index or filter it once. | `duplicate-symbol-inventory` is cost-only because the inefficient shape emits three duplicate inventories. |
| Escalate from `aa` to `aaa`, `aaaa`, or `-A` without a result contract | Repeats and expands whole-binary analysis. The deeper tiers can change the analysis result, not only its cost. | Start with targeted `af`, `pdf`, or `axt`. Escalate once when a missing result requires it. | The session tier records each analysis depth separately. It does not claim semantic equivalence. |
| Recover variables when only function counts or xrefs are needed | Variable analysis adds CPU and allocations that do not contribute to the requested result. | Use `anal.vars=false` only for a result that does not require variables. | `analysis-vars-policy` requires equal function-count output before reporting the ratio. |
| Run broad mixed searches over all maps | Instruction and reference searches repeatedly decode large ranges. Aliased maps can also return duplicate hits. | Set `search.in`, `search.maxhits`, and a justified range. Split unlike search types so that each can have its own limit. | `marker-search-scope` records cost and duplicate-hit removal. It is not an output-equivalence pair. |
| Fan out duplicate `aa` or decompiler work | Wall time can fall, but total CPU and the sum of process RSS grow. Several workers can compete for the same memory bandwidth. | Share analysis state. Use one worker by default and a small bounded pool for independent targets. | `duplicate-analysis-fanout` reports wall, total CPU, and the sum of per-process peak RSS. |
| Decompile without a per-request limit | A hard function can hold a worker and retain a large plugin state. Killing only the parent can leave descendants. | Set the plugin timeout after plugin load. Apply a harness timeout to the process group. Record timeout as failure. | Optional `pdg` cases use both limits. Sampling is outside timed runs. |
| Force architecture, bits, or base address on a normal executable | Bypasses or conflicts with loader facts and makes results hard to compare. | Let the loader select them. Force values only for raw input or a documented loader defect. | `raw-arch-map` is isolated from normal loader cases. |
| Mix user plugins, rc files, and loader variables between builds | A version comparison can load the wrong plugin or shared library. Persistent state can also change output. | Use separate HOME/XDG/TMP roots and build-paired tools/plugins. Remove inherited r2 and dynamic-loader overrides. | The harness enforces this policy and fingerprints executables, readable libraries, and enabled plugin trees. |
| Treat profiler data as benchmark timing | `sample`, `perf`, and frequent `ps` polling perturb short runs. A timeout value is not an observation. | Time first with `wait4`. Sample in a separate pass. Exclude failed and timed-out runs. | Enforced by the runner. |

## Important non-equivalences

- `aa`, `aaa`, `aaaa`, and `-A` are not interchangeable optimization levels.
- `izz` and `rabin2 -zzz` can use different discovery and output semantics.
- A bounded search can intentionally omit hits.
- `anal.vars=false` is incorrect when variable or type recovery is required.
- Four concurrent results are not the same output contract as one result.

For these cases, the report gives cost ratios but does not assert output
equivalence. Strict workflow pairs compare the exact concatenation of requested
stdout from all process parts. Stderr remains captured and must be deterministic,
but it is reported separately because batching and policy changes intentionally
change process-count and analysis-progress messages.

Across engine versions, stdout and exit-code vectors form the default functional
contract. Stderr equality is diagnostic because INFO and WARN text can change
without changing the requested result. `--strict-stderr` makes it mandatory.

## Benchmark structure

The suite has three independent questions:

1. **Engine axis:** Did a radare2 version change wall time, CPU time, RSS, or
   deterministic output for one fixed workload?
2. **Workflow axis:** Does a narrower command plan preserve the requested output
   while using fewer resources?
3. **Focused axis:** Does the flagspace cache improve its direct lookup path and
   preserve invalidation behavior?

Do not merge these claims. The source sessions did not select a flagspace, so
the cache is not an explanation for their global-analysis, string, search, or
decompiler costs.

Ratios are descriptive. The report also marks whether the median difference is
larger than twice the combined MAD. This flag is a noise screen, not a
statistical significance test.

## Recommended run

Use installed builds with the same compiler mode on one idle host:

```sh
python3 bench.py \
  --engine old=/installed/old/bin/radare2 \
  --engine new=/installed/new/bin/radare2 \
  --suite workflow --warmups 1 --runs 8 \
  --output results/workflow-ab

python3 report_table.py results/workflow-ab/report.json
```

Use an even run count. The runner alternates engine order. Do not compare
absolute numbers from different hosts, fixture hashes, build modes, or plugin
sets.

The workflow view performs an additional paired pass. It alternates the bad and
improved plans as AB/BA within each repetition. Thus a workflow speedup is the
median of paired ratios, not a ratio from two ordered phases.
