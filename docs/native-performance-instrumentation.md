# Opt-in native performance instrumentation

The bounded instrumentation phase follows the resolved `native_perf` runtime
setting. **Emit native performance receipts** in Settings > Developer can
select it, and saving the control persists `native_perf` in `options.json`.
An explicit `D810_NATIVE_PERF` environment variable overrides that saved value.
When the resolved setting is disabled, the hot path checks a provider-local
boolean and does not read a clock, increment a counter, allocate an
instrumentation snapshot object, or call into the registry. Optional modules
may still import and register providers at module load; this guarantee is
limited to the instrumented hot path and does not prohibit unrelated Python
allocations. The `clock_reads` counter is exposed so the disabled-path contract
can be tested directly.

## Operator controls

Open the D-810 configuration dialog and choose **Settings > Developer**. The
developer tab contains the performance controls:

- **Emit native performance receipts** selects the `D810_NATIVE_PERF` behavior.
- **Use non-mutating pattern matcher** selects the `D810_NOMUT_MATCHING`
  behavior.
- **Do not use Cython speedups** selects the current IDA session's Python
  dispatchers when compatible compiled speedups are installed.

The first two controls are runtime settings. Saving them writes
`native_perf` and `nomut_matching` to D810's `options.json`; they are restored
on the next D810 load. An explicitly set environment variable remains
authoritative over its saved value:

| Setting | Saved key | Environment override |
| --- | --- | --- |
| Native performance receipts | `native_perf` | `D810_NATIVE_PERF` |
| Non-mutating pattern matcher | `nomut_matching` | `D810_NOMUT_MATCHING` |

When an override is present, the dialog may still save the checkbox value, but
that saved value is not effective until the environment variable is unset.

The Cython checkbox has a different boundary. Its value is session-only and is
never written to `options.json`. `D810_NO_CYTHON` determines the initial policy
when IDA starts; when it explicitly disables Cython (`1`, `true`, or `yes`),
the checkbox is disabled and the dialog reports `Disabled by D810_NO_CYTHON`.
On the next IDA launch, the session choice again comes from the environment.

Changing the Cython checkbox and saving schedules D810's supported
`D810:reload_plugin` action after the dialog closes. The full plugin reload is
required because the AST and pattern-engine dispatchers select their Python or
Cython implementations at import time. The main D-810 configuration title
reports the implementations from the last completed load as exactly
`SPEEDUPS ENABLED`, `SPEEDUPS DISABLED`, or `SPEEDUPS UNAVAILABLE`.

If compatible compiled speedups cannot be imported, the Cython checkbox is
disabled and the exact availability copy is **`Speedups not installed`**. A
missing optional extension is retained as diagnostic detail; it does not add a
partial or degraded title state.

`D810_CYTHON_PROFILE=1` is build-time instrumentation. The Cython extensions
must be rebuilt with that flag so they contain tracing support; the Developer
settings dialog cannot retrofit line tracing into an extension that was already
built. This is separate from `D810_NATIVE_PERF`, which controls runtime
receipts in the loaded plugin.

## Lifecycle and receipt

At `SESSION_STARTED`, the manager begins the outer lifecycle session and
resets providers first, then applies the resolved runtime configuration and
discovers/validates providers. The outer `SESSION_FINISHED` emits one line when
`native_perf` is enabled:

```
D810_NATIVE_PERF_RECEIPT={...}
```

The core-owned registry keeps this boundary below the optional Cython modules.
Providers register snapshot/configure/reset callbacks under stable names. A
new provider with the same name first disables the previous callback, then is
configured to the current enabled state. This makes fallback-to-Cython import
order and reloads safe without retaining a native object. Provider callback
exceptions are isolated and reported in `provider_errors`; `complete` is false
when an error has been observed. Provider, discovery, and lifecycle errors are
sticky for the current session even if a later configure/reset succeeds; the
next outermost session begins a new error epoch.

Receipts use schema version 1 and deterministic sorted JSON. They include the
enabled flag, aggregate backend, provider names and identities, reset/session
generation, safe session metadata, clock provenance, the
`D810_CYTHON_PROFILE=1` trace-request flag, provider completeness, and provider
errors. Values are copied through a JSON-safe boundary; unknown IDA/SWIG
objects become a type marker and are never retained in the receipt.

Sessions are process-local lifecycle events. The outermost `begin_session`
resets providers and captures function EA, database identity, top-level epoch,
and session id. Nested owners share that generation and counters, and their
work is included in the single outer receipt. `end_session` validates the
optional primitive session token; a mismatch or underflow records a lifecycle
error without emitting a receipt. Only the matching outermost end emits the
receipt; lifecycle errors are cleared when the next outermost session begins.
The receipt is not a cross-process aggregation format.

## Counter domains and actual paths

The `pattern_match` provider is a C struct in `c_pattern_match.pyx` when the
Cython backend is selected, and a matching Python dictionary provider in
`pattern_speedups.py` otherwise. The production matcher remains the legacy
mutating path by default, but indexed storage and its fingerprint/bucket
lookup counters are also on by default. `D810_LEGACY_STORAGE=1` selects the
legacy `PatternStorage` lookup and bypasses those indexed lookup counters.
When the resolved `nomut_matching` setting is enabled, the non-mutating
`match_pattern_nomut` final matcher and its match/node/binding counters are
used. The **Use non-mutating pattern matcher** control in Settings > Developer
persists `nomut_matching` in `options.json`; an explicit `D810_NOMUT_MATCHING`
environment variable overrides that saved value. The indexed path records
fingerprint calls/time, bucket lookups/hits/misses,
entries scanned/accepted, repeated-binding equality checks/time, and
result-list and `to_dict` materialization counts. The legacy `PatternStorage`
path is not instrumented.

The production AST path is not the standalone Cython `mop_to_ast` helper. It
is `minsn_utils.minsn_to_ast` -> Python `mop_utils.mop_to_ast` and its recursive
`mop_to_ast_internal` builder. `mop_utils` counts owner-scope key creation,
global `MOP_TO_AST_CACHE` lookups/hits/misses, local builder-cache lookups and
hits/misses, AST constructions, and proxy-return boundaries. The selected AST
backend (`c_ast.pyx` or `p_ast.py`) counts structural `get_mop_key` work and
`AstProxy` construction. The global key includes `mop_mba_owner_scope`; the
owner-scope counter is separate from structural-key calls so these boundaries
are not conflated.

## Timing interpretation

Cython providers use a portable native `std::chrono::steady_clock` helper;
Python providers use `time.perf_counter_ns`. Fingerprint and matcher timings
are inclusive spans. Matcher spans include recursive node walks and repeated
binding equality work; fingerprint spans include recursive Python object
accesses. Therefore timing fields overlap and must not be added together.
Clock-read overhead is not calibrated in this phase. The counters are for
attribution and comparative diagnosis, not microsecond-level acceptance
thresholds. `D810_CYTHON_PROFILE=1` remains a separate trace-enabled build and
cProfile attribution mode; its traced timings must not be used for optimized
benchmark comparisons.

## Known limits

This phase does not rewrite native containers or instrument the legacy matcher.
It also does not repair the existing `CMatchBindings`/`minsn` destination
borrowed-object seam. Counters and receipts avoid adding new retained SWIG
objects, but that pre-existing ownership boundary remains a limitation for
future work. The provider registry and lifecycle callbacks are intentionally
IDA-main-thread-only for this bounded phase. Concurrent registration,
configuration, and snapshot calls are unsupported; the registry lock is not a
promise of thread-safe semantics.

## MBA residual rule discovery

The MBA residual path captures unresolved provider observations only when an
activated provider inspected a supported native island but did not produce an
accepted replacement. The capture records bounded immutable evidence: the
canonical term, source anchors, candidate fingerprint, provider status, costs,
and refusal metadata. Capture callbacks must not run synthesis, SMT, source
generation, or publication. Persist the report first, then perform those
operations offline.

Schema 2 groups observations by `canonical_term` and mines the explicitly
recorded `raw_term` evidence. Each raw term must canonicalize to the group term;
when several raw associations share one canonical identity, the miner selects
the evidence term deterministically. Schema 1 is strict legacy-readable input:
its observations contain only `canonical_term`, never `raw_term`, and are not
silently reinterpreted as schema 2. New capture emits only the metadata key that
matches the corpus wire version: `mba_residual_corpus_v2` for schema 2 or
`mba_residual_corpus_v1` for legacy schema 1.

An extension provider uses the portable host contract by calling
`capture_instruction` or `capture_ast`, passing the resulting candidate to
`atomize_native_candidate`, and giving the atomized term to its provider. The
provider returns a fixed-width `TypedBvTerm`; the caller restores it through
`restore_replacement`, rebuilds with `rebuild` (or `rebuild_ast`), and invokes
the host proof method before any mutation. Unknown reserved atoms are rejected
before reconstruction. A failed proof or reconstruction leaves the original
instruction unchanged.

The current offline miner consumes the plugin's SQLite discovery database.
The corpus metadata formats above describe evidence serialization, not the
current CLI input. Run from the repository root, substituting the actual
database path:

```bash
PYTHONPATH=src python tools/scripts/mba_residual_rule_miner.py \
  mine --db /actual/log/directory/d810_mba_discovery.sqlite3 --limit 10
```

See [Offline MBA rule synthesis](features/offline-mba-rule-synthesis.md) for
capture settings, status queries, proposal selection, materialization, and
explicit catalogue admission. The retired `--input` invocation is unsupported.

Witness signatures and provider outcomes nominate candidates; they are not
proof. Catalogue admission requires the same source/replacement identity to be
proved at 8, 16, 32, and 64 bits. The current generated
`MbaResidualRule_2aa7de9f2ef4` is admitted under that four-width authority.
Measured proof timings remain truthful telemetry but are excluded from the
stable proposal fingerprint.

The D810 portable core supplies this atomization, restoration, corpus, miner,
and proof contract. The external `d810-cobra` and `d810-egglog` repositories
have not adopted it in this change; their adapters require separate repository
changes and must independently preserve the callback/evidence boundary.

For acceptance, run local tests and architecture checks from the worktree:

```bash
PYTHONPATH=src pytest -q tests/unit/mba
sg scan --config sgconfig.yml --report-style short
PYTHONPATH=src lint-imports --config .importlinter
graphify update .
```

Run IDA-dependent checks from the main repository root using the worktree
selector:

```bash
./tools/scripts/run_system_tests_docker.sh test \
  -w mba-residual-rule-discovery \
  -o mba-residual-rule-unit-docker.txt -- \
  tests/unit/mba -q

./tools/scripts/run_system_tests_docker.sh test \
  -w mba-residual-rule-discovery \
  -o mba-residual-rule-system-docker.txt -- \
  tests/system/runtime/backends/test_mba_extension_host.py \
  tests/system/runtime/backends/test_mba_provider_outcome_matrix.py -q

./tools/scripts/run_system_tests_docker.sh system \
  -w mba-residual-rule-discovery \
  -l \
  -o mba-residual-rule-system-broad.txt -- \
  -k 'mba or egraph or cobra'
```

The runner writes these outputs under the worktree `.tmp` directory. Classify
broad-slice failures as feature-caused, baseline-existing,
environment/fixture, or unrelated; fix only feature-caused failures in this
change.

## Mistakes that made D810 slow, and what now catches them

| Mistake | What catches it |
|-|-|
| A property that builds a new map is read inside a loop | `rules/no-rebuilt-map-read-in-loop.yml` |
| IDA objects are compared or remembered by `id()` | `rules/no-python-id-of-ida-object.yml` |
| The same input is processed again by every caller | `tests/system/e2e/test_decompile_work_budget.py` |

Count calls instead of comparing times. On a busy machine the same code can take
twice as long, but the number of Python calls in one decompile stays the same to
within about 15 in several million. The budget test prints the most called
functions, so a failure shows where the extra work is.

When a new mistake of this kind turns up, compare the number of calls with the
number of distinct inputs. If the ratio is large, compute the value once per
callback. Never keep IDA objects, or snapshots that own them, after the callback.
