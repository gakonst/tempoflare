# Node source inventory

> **Scope correction:** the historical 16-file / 628-line shell ledger below is
> not a complete runtime dependency inventory. The [expanded f19 inventory](expanded-runtime/README.md)
> records 24 files / 988 lines across the four reviewed entrypoint closures,
> 34 files / 1506 lines including operational/optional roots, and 11 executable
> jq programs embedded in TL. Dynamic targets remain unresolved; neither table
> establishes whole-repository zero foreign runtime policy.

This inventories node source and the shell scripts that start it in `tempoxyz/tempolang`.
Tempolang is the language used to implement this blockchain node. A follower
replays blocks received from another node; its live fetcher polls an RPC
endpoint and streams blocks and optional state proofs to that follower. This
inventory distinguishes checked implementation from code still requiring trust.
Checked functions satisfy the compiler's span/memory obligations; trusted
functions rely on explicit declared contracts. Legacy functions are not yet
checked. The global meter lexically counts the physical function-line spans
in these categories; it does not prove runtime correctness.
An ABI exception to that accounting covers an unavoidable operating-system or
CPU interface, not an application or orchestration algorithm.

Baseline snapshot: **2026-11-18 PST (America/Los_Angeles)**, merged source
`77054008f7341dd8bc5a3cf0543c44fd0af81bf5`. That commit's Git tree,
`1386b699574ff2b7c8e08326ff9615d2502059d9`, is identical to the tree of the
source commit originally inventoried, `a1581fc36e728e203b126b501851680c83adf9c5`.
This is a source-inventory milestone, not a performance result.

The four ports discussed here are DEX price calculation (a decentralized-exchange
kernel), the live RPC fetcher, validator startup orchestration (launcher), and
mixnet follower orchestration (RPC failover, snapshot resume and restart).
The global meter counts checked/trusted/legacy function-line spans across
runtime sources and rejects a checked share below 34.9% or changed trusted
contracts. The offline nested seam test runs launcher → mixnet → fetch together:
a cold phase builds cached executables; a warm phase must reuse them unchanged.

This local integration composes the final mixnet follower port from
`ebe75b975cc7cabb47669f9680e8ecd375e1d059` onto landed PR 663,
`c6d6d298e917a45e29d803f849842f2135cb6015`. The DEX, live-fetch and
validator-launcher acceptance below predates this four-port composition.
**This combined candidate passed the local native gate and offline nested
launcher/mixnet/fetch cold/warm seam.** The unchanged global meter passed;
see the four-port integration section below for scope and exact receipts.
Its machine tables are a targeted static union, not a fresh build-graph capture,
merge, deployment or performance result. The mixnet-only receipt on base
`94376129e5d4ae5729ae25fd2e843f663b33bb4f` does not certify this integration.

## Counts and ledger

TIP-403 is the token transfer-policy registry: tokens refer to numbered rules
that control which transfers are allowed. The historical
counter-read change in PR 657 concerns reading that registry's policy-ID
allocation counter.
Evidence for this landed change is the external JSON
validation record `counter-publication-20261118/counter-results.json`
(the “counter receipt” below); its location and gate commands are listed in
Reproduction and evidence. It records generation/proof checks and native
regressions for TIP-403 policy-ID counter reads in the guarded transfer-policy
update path, not execution-metrics counters.

TL means Tempolang. The core builds are the validator and `FIN=1` full-state
follower. The [scorecard](../scorecard.txt) uses `@legacy` for unchecked
function spans outside its checked subset. `gen0` is the repository model-to-node
Tempolang generator: it checks model obligations and emits source comments
identifying generated functions. The ledger counts those comments only with the
regeneration and model-check evidence described below. Generated-marker functions are
classified by generated-source comments emitted by `gen0`, which alone are not proof. Here
“generated/proven” means generated output accepted by the generation/proof gates.

The historical counter snapshot's **62094 unchecked TL function-line spans** are
`@legacy` Tempolang spans excluding generated-marker functions: **not C/Rust
LOC and not total physical source lines**. Spans include comments/blanks within
functions. Physical counts below instead cover complete, unique input files.
Checked, declared-trusted and unchecked spans are separate categories. A
declared-trusted function contract (not a smart contract) is assumed, not proved.
`@total` marks a function for checking even inside an `@legacy` module; a
checked leaf here means a scoped helper, not the entire calling algorithm.
File-level physical counts also include declarations and text outside functions,
so they need not equal the sum of checked and unchecked function spans.

| Landed change | Unchecked TL spans before → after | Generated/proven spans before → after | Samples | Interval |
| --- | --- | --- | --- | --- |
| [PR 657](https://github.com/tempoxyz/tempolang/pull/657), merged `77054008f7341dd8bc5a3cf0543c44fd0af81bf5` | 62108 → 62094 | 5892 → 5912 | 1 deterministic count | N/A |

The historical static inventory alone finds **5912 generated-marker function lines**; it
does not establish proof or regeneration. Separately, the counter
receipt records **5912 generated/proven function lines** after passing all five
historical gate commands listed in Reproduction and evidence (including generation, parity and checker gates). Its finite
regressions covered 698 native counter parity calls against handwritten
implementations and 1468 precompile-vector cases against recorded references,
not exhaustive semantic equivalence. Neither count measures runtime speed.

## Machine tables

The original inventory rows are preserved except for the targeted DEX source
refresh, the fetch/launcher/mixnet additions and shared build memberships.
CSV line endings are repository-style LF. A lexical function span includes
attributes, internal comments and blanks through its closing brace, but not
file-level declarations. A foreign-boundary site is a textual invocation of
an external interface found by the static inventory lexer described under
Reproduction and evidence; `syscall6` invokes Linux with up to six arguments.
These are source occurrences, not runtime call counts or correctness proofs.

- [runtime-sources.csv](runtime-sources.csv): **214 unique TL inputs / 183917
  physical lines**. The two core builds use **196 unique inputs / 177195
  physical lines**, including the generated DEX price kernel. Separate fetcher,
  launcher and mixnet inputs share one canonical `fetch_live/bytes.tl` row; existing
  shared runtime inputs gain build memberships, not duplicate rows or lines.
  The build-written `sf_exec_full` adapter remains separate, not an input file.
- [runtime-orchestration.csv](runtime-orchestration.csv): the original **13 shell
  entrypoints/helpers now total 573 physical lines**: launcher **240 → 29**,
  fetch-live **157 → 34**, mixnet **76 → 26**, and witness-fix **145 → 43**.
  Thus 1059 − (240−29) − (157−34) − (76−26) − (145−43) = 573.
  Three additional cold-cache recipes remain visible:
  **35-line `scripts/node-devnet/build-launcher.sh`**,
  **10-line `build-fetch-live.sh`** and **10-line `build-mixnet-follow.sh`**,
  classified separately as `runtime_bootstrap_build_nonlinked`.
  The expanded table is **16 files / 628 physical lines**, a net **431 fewer
  shell lines** than the original 1059: the recipes add 55 lines back.
  Four optional sparse-state witness shell helpers now account for 193 lines.
  These are nonlinked runtime/build dependencies, not automatically ABI
  exceptions. This table does not count every pre-existing transitive build
  script or external program.
- [foreign-boundary-sites.csv](foreign-boundary-sites.csv): **736 lexical sites**:
  original 620 + 32 fetch + 72 launcher + 12 mixnet. Fetch adds 25 in `fetch_live/linux.tl`,
  2 in `fetch_live/live.tl` and 5 in `drivers/fetch_live.tl`, under `src-tl/`.
  Shared runtime sites appear once. Distinct calls on one source line remain
  distinct sites; this is not a complete dynamic-target proof.
- [opaque-x86-literals.csv](opaque-x86-literals.csv): unchanged, 19 literal-word
  rows totaling 152 identified bytes embedded in TL; a lower bound on opaque
  machine-code content, not separate assembly files.

### DEX candidate accounting, separate from foreign shell

The DEX candidate tightens the core scorecard to **62046 maximum unchecked
handwritten TL / 6088 minimum generated-proven function spans**, from the
historical 62094 / 5912. It removes **48 unchecked TL spans**, not shell or
C/Rust lines: `pc_dex.tl` drops 11 unchecked spans and `pc_lg.tl` drops 37.
Its generated price module contributes 176 generated function spans and one
nine-span declared-trusted workspace allocator. The global meter includes
that allocator; the core scorecard excludes regenerated modules from its
handwritten/trusted categories. The exact contract remains in
[ARCHITECTURE.md](../ARCHITECTURE.md), alongside the four narrow launcher ABI
contracts. All other ratchets are unchanged.

The price model itself is **not x86 translation-validated**; canonical
generation and compiler safety checks are distinct evidence, not an
arbitrary-input or whole-node proof. CSV generated-source markers alone establish none of those
gates. DEX removes no foreign shell lines.

### Fetch-only candidate addendum

The former 157-line fetch shell algorithm moves to a separate handwritten TL
ELF (native executable); its 34-line shell entrypoint locates the repository,
hashes build inputs, reuses or builds a cached ELF, then executes it. The cold-cache 10-line build recipe is additional shell, not erased code.
The six-file accounting for accepted commit `f2552c71` is:

| Fetch input | Physical lines | Checked function spans | Unchecked function spans |
| --- | ---: | ---: | ---: |
| `src-tl/fetch_live/config.tl` | 136 | 0 | 0 |
| `src-tl/fetch_live/bytes.tl` | 202 | 174 | 0 |
| `src-tl/fetch_live/linux.tl` | 301 | 64 | 195 |
| `src-tl/fetch_live/live.tl` | 355 | 53 | 247 |
| `src-tl/drivers/fetch_live.tl` | 74 | 0 | 66 |
| `src-tl/fetch_live/state_units.tl` | 2 | 0 | 0 |
| **Total** | **1070** | **291** | **508** |

These are static lexer function-line counts, not physical lines of proved
behavior. The `bytes.tl` kernels are checked; Linux/live modules retain
`@legacy` with explicitly checked leaves. The config file has no functions;
the last file is only the optional witness `Nonce` unit declaration. There are
**zero new trusted or generated/proven function spans**. These inputs are
outside the default core graph: the historical core **62094 unchecked / 5912
generated-proven** ledger is unchanged by this fetch-only change, not re-proven.
Existing runtime/syscall adapters (`rt.tl`/`sys.tl`) are not counted again. Existing shared
`rlp.tl` is included in the two optional witness build input lists; `state_units.tl` belongs
only to `witness_node_state`.

The current fetch checker receipt (`check0.stdout` in the accepted-run directory
listed below) accepts **27 scoped helpers**, each with zero
unproved safety obligations and zero raw operations (unchecked memory or
low-level operations): 15 byte/number kernels, six Linux
leaves (error classification, environment parsing, read/write, clock and signal
handling), and six live-loop leaves (line/space scanning, seen-cache access and
updates, proof normalization and selection). That does not make the whole
fetcher checked: the full composition still reports 377 unproven obligations
and 33 raw operations. In particular, the real token-extraction and trailing-newline-trimming
wrappers (`fl_token`/`fl_trim`) remain legacy despite their byte-span annotations; their five native
regressions are tests, not proofs. Process supervision, allocation adapters,
external curl/jq behavior and orchestration policy remain outside this checked
scope. No new trusted contracts are added.

For optional witness builds, the `TLC` environment variable names a compiler
frontend accepting `build0 FILES... -o OUTPUT` arguments. The `TL0C` variable
instead names a compiler accepting framed source on standard input. Nonempty
`TLC` retains the original argument-based contract. Only explicit `TL0C` with
no `TLC` selects the framed-input adapter `scripts/build0.sh`; there is no
compiler-name guessing or failed-build retry in another mode.
The shared RLP and Nonce declarations are build inputs, not new proofs.

The accepted fetch validation run, separate from the historical counter gates,
records a production checker run, full fetcher ELF
build, 22 byte-kernel assertions, 31 native edge assertions, real nonblocking
write retry, 17 shell/TL differential cases, both real witness compiler modes,
and the repository-wide meter ratchet (the minimum checked-source percentage
and declared-trusted table). The 22 cases live in `bytes_cases.tl`. The 31
edge cases comprise 26 checked-helper cases (1–25 and 31) in
`bounded_cases.tl` and the five legacy token/trim regressions (26–30) in
`write_retry.tl`, all under `tests/node/fetch_live/`. The write-retry case exercises Linux
EAGAIN (a nonblocking write that must be retried), a zero-descriptor 10 ms poll
used as a retry delay,
and an unchanged 256-byte buffer. All stages passed. These finite offline tests
do not establish live RPC/onchain behavior, exhaustive semantic equivalence or
performance.

Current external receipts (paths relative to
`/home/hand/pyramid-workspace/`, outside the repository). Directory names are
run identifiers; the supervision records track cleanup as well as exit status:

- `artifacts/fetch-checked-kernels-native-agent30-10-supervision/FINAL.json`
  and `gate.stdout`: PASS, command exit 0, unchanged frozen inputs, preserved
  wrapper environment, 33 process identities belonging to the run, no survivors,
  no TERM/KILL cleanup signals, and release of the file lock that serializes
  validation runs.
- `artifacts/fetch-checked-kernels-native-agent30-10/{check0.stdout,meter.stdout}`:
  checker details and global meter PASS; `fetch-live.sha256` in that same
  directory binds the full ELF
  to SHA256 `53b14857977ddca0937ebb66032c2164e87000be842ceb8b89f7268ca88843a8`.
- `artifacts/fetch-checked-kernels-native-agent30-10-supervision/ROOT-RELEASE.json`:
  independent release check of 579 source hashes and 34 process identities
  (the same 33 plus the supervisor), all absent, with the original lock free.

From the repository root, the finite fetch regression command uses the committed
bootstrap compiler `seed/tlc` and disables remote builds with
`SHIPPY_REMOTE_BUILD=0`:

```sh
SHIPPY_REMOTE_BUILD=0 sh tests/node/fetch_live/run.sh "$PWD/seed/tlc"
```

It runs the static bootstrap/model controls, builds and executes the edge
fixtures and fetcher, then compares offline fixture output and builds/executes
both real witness helpers through both compiler interfaces. The production
checker and repository-wide meter were additional stages of the accepted gate,
not part of this command. The accepted gate ran once on 2026-11-18 PST;
statistical intervals do not apply to this finite check. Earlier
`artifacts/fetch-live-current-source-agent30-1-supervision/` and
`artifacts/fetch-publication-ci-entry-{1,2}-supervision/` receipts describe historical
source/compiler snapshots, not the newly checked helper extension.

`tests/node/fetch_live/reference.sh` preserves the original 157-line fetch shell
as the output-comparison oracle,
not an active fallback; test fixtures are excluded from runtime counts.

## Launcher candidate addendum: historical acceptance and current composition

The stable `scripts/node-devnet/tl-validator-full.sh` path now selects a
content-keyed cache entry and execs a separate native TL program. Existing
callers still invoke that shell path with `sh`; they never pass the ELF to
`sh`. This entrypoint selects launcher orchestration; the separate fetch
entrypoint is also present in this local composition. Neither is deployment
or default-branch merge evidence.

### Historical native7 source snapshot

The three launcher files and the canonical shared byte kernels (bounded
copy, concatenation, formatting and parsing helpers) are outside
the original validator/follower core scorecard. Counts below are physical
source lines and lexical function spans for the historical 175-line-kernel
acceptance snapshot, not current-composition totals, runtime or proof counts:

| New TL input | Physical lines | Checked-class spans | Unchecked spans | Declared-trusted spans |
| --- | ---: | ---: | ---: | ---: |
| `src-tl/launcher/linux.tl` | 806 | 258 | 415 | 16 |
| `src-tl/launcher/config.tl` | 341 | 181 | 14 | 0 |
| `src-tl/drivers/validator_launcher.tl` | 471 | 0 | 438 | 0 |
| `src-tl/fetch_live/bytes.tl` | 175 | 152 | 0 | 0 |
| Total | 1793 | 526 | 932 | 16 |

The three launcher files retain file-level `@legacy`; their `@total` and
`@trusted` functions override that classification. The byte-kernel file has
no legacy or trusted exception. Its native7 snapshot SHA256 was
`faf261c2af98203bb961a40251ee0bb635ae297eba9f164b0186da9321289378`.
The current shared `src-tl/fetch_live/bytes.tl` retains that exact 175-line
prefix and the fetch candidate's 27-line extension: **202 lines / 174
checked-class spans**, SHA256
`36ed05e072937a8a465a832af83b881d0fee9ebe79f417ebb76a4a02cb3e5202`.
Thus the current four-input launcher composition is **1820 physical lines /
613 checked-class / 867 unchecked / 16 declared-trusted spans**. Relative to the
earlier composed table, the additional 65 checked lines come from the three
launcher cleanup/registry functions in Combined acceptance, not from the
27-line shared-byte extension alone. These four port inputs exclude common
runtime/compiler dependencies; the eight compiler inputs below include them. Its shared
kernel is counted once across fetch and launcher in the CSV, not twice.
`tests/launcher/build_contract_test.py` explicitly pins the new full-file hash;
its assertion is retained. The recipe automatically hashes the extended input
into a new cache key. Historical native7 translation-unit/ELF hashes below do
not cover this composition; later four-port local acceptance is recorded below.

The source CSV records all eight ordered launcher compiler inputs exactly
once: `rt.tl`, `sys.tl`, `fetch_live/bytes.tl`, `exec/span.tl`, `lib/json.tl`,
`launcher/linux.tl`, `launcher/config.tl`, `drivers/validator_launcher.tl`.
The four pre-existing shared rows gain build membership, not duplicate lines.
The build recipe's `--key` hashes itself, `seed/tlc` and that same ordered input
list. The cache defaults to `$XDG_CACHE_HOME/tempolang/launcher` or
`$HOME/.cache/tempolang/launcher`; `TL_LAUNCHER_CACHE` overrides it. The
entrypoint locks the content key, rechecks it before and after a
cold build, and execs the cached ELF. The slot, genesis and journal paths remain relative
to the caller;
the repository root is resolved from the actual script, not inherited cwd,
PATH or a stale exported root. Compiler input is stdin `build0`, not the
file-list frontend used by some other tests.

The entrypoint SHA256 remains
`47ff11e90454b43ebf4b0fc88c506b5c015ac04c51d1d8aac15df294d98af1ff`.
The CSVs bind current source/build-recipe rows to exact hashes.

### Recorded native7 acceptance; current-main meter passed, full CI pending

The global meter lexically counts checked, trusted and legacy function spans
across `src-tl` excluding tests and benchmarks. Its checked share is
checked / (checked + trusted + legacy); the ratchet floors this to tenths of
a percent and requires at least 34.9%. It also compares every trusted contract
with the architecture table. This broader scope is not the core scorecard.


Native7 names the seventh local acceptance run. Its completed functional
gates and first meter check ran on base
`76628c9e3dd6d6417d703ff6ef66f06beb2c4659`, before current-main integration.
After acceptance, the worktree was fast-forwarded to
`94376129e5d4ae5729ae25fd2e843f663b33bb4f` ([PR 660](https://github.com/tempoxyz/tempolang/pull/660)). That integration changed
two RPC diagnostic files, not the launcher build inputs. A subsequent
isolated meter check on this integrated main also passed
(details below). **Full CI on the integrated launcher branch is pending**;
the base functional result and isolated meter do not stand in for full CI.
At that launcher-only receipt's snapshot the core thresholds were
**62094 maximum unchecked / 5912 minimum generated-proven spans**. The DEX
candidate's 62046 / 6088 thresholds are present in the current local source,
but are not part of that historical launcher result.

Native7 evidence is retained privately under the integration worktree's
`.launcher-reduction-agent50/`, not shipped as repository inputs. Paths in the
following bullets are relative to that private directory. The acceptance
supervisor bounds resource use and tracks process identities; its exclusive
run lock and status marker must be released after the workload ends:

- `native7/stages.json` records **PASS** for the actual production translation
  unit's `check0` source-checker mode, edge/lifecycle source checks, static
  composition and reduction
  checks, full production build, native fixtures and the global meter. The
  production checker and builder consumed byte-identical translation units
  (SHA256 `6e91e774d2757419d76d33f4c63ccc8e861ad1c38594dd7253f96ca23a1a37e7`).
  All **32 required launcher `@total` helpers** (the fixed list in
  `prep7/gate.py`) reported zero unproven and raw
  obligations. This is bounded source-checker evidence, not proof of the
  remaining legacy orchestration or external helpers.
- The built launcher ELF SHA256 is
  `f195d31c8ad1b9369febd241f90303d0199151e89f5f3f51204c55b802b007c9`.
  **53 native edge groups** passed (25 preserved, 28 reduction groups).
  **60 complete ownership receipts** record child processes and cleanup
  signals for 20 original-shell, 20 direct-TL
  and 20 actual-bootstrap cases. All 34 surviving fixture descendants and
  34 harness cleanup signals belong to the original shell; direct TL and
  bootstrap each had zero survivors, signals or failures.
- **26 production-adapter lifecycle cases** passed using genuine `strace`,
  synthetic keys and fake validators, not real signing credentials or age
  cryptography. Each case reports no cleanup needed. Outer supervision used
  **TERM 0 / KILL 0** (zero termination signals sent), with no resource
  violations or retained identities.
  `supervision7/FINAL.json` records unchanged source hashes;
  `supervision7/ROOT-RELEASE.json` independently verifies **631 source hashes**,
  **93 known process identities absent**, the original physical lock free
  and its marker **clean**. This was an observed release, not inferred from
  the fixture runner returning zero.
- `native7/globalmeter.stdout` records **102971 checked, 8958 declared-trusted,
  183025 legacy; total 294954**, with **34.9% >= the unchanged 34.9% ratchet**
  and an exact matching architecture trusted table. These are base-766
  (commit `76628c9e` above) lexical
  classifications, not all-input proof or current-main counts. The four narrow
  trusted ABI functions for the `age` key-decryption PTY bridge are
  `lp_age_dupfd_abi`, `lp_age_default`,
  `lp_age_waitid_abi` and `lp_age_kill_abi` (16 function lines), with exact
  contracts in [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md). Guard, timing and
  ownership logic are not covered by a blanket trust exemption.

The subsequent current-main meter receipt is external:
`/home/hand/pyramid-workspace/artifacts/launcher-main943-meter-v1/` contains
`FINAL.json`, `stdout` and `ROOT-RELEASE.json`. It records **PASS** on
`94376129e5d4ae5729ae25fd2e843f663b33bb4f`: **102971 checked / 8958 trusted /
183034 legacy / 294963 total**, **34.9% >= 34.9%**, trusted table current.
The nine additional legacy lines are from that RPC diagnostic change, not
launcher changes.
The exact inner command was `TL0C=$PWD/seed/tlc sh scripts/meter.sh --check`.
Independent release verification matched **557 input hashes** before/after,
found both known process identities absent, and confirmed the original lock
free with the exact owner's marker clean. Resource violations and cleanup
signals were zero. This check ran once on 2026-11-18 PST (N=1, interval N/A).
It is an actual integrated-main meter result, not a new functional-suite run.

The global checked-share meter (`scripts/meter.sh`) scans all TL under
`src-tl` except tests and benchmarks,
not just the core node graph. Its legacy count therefore differs from the
historical core scorecard's 62094 unchecked spans. Neither shell-line deletion, lexical
classification nor native regression results add generated-proven coverage.
No meter exclusion, ratchet reduction or test fallback was added for this port.
Each recorded native7 stage ran once on 2026-11-18 PST: N=1, interval N/A
(finite fixtures and deterministic source counts, not performance samples).

### Behavioral limits and intentional changes

This is not an all-input parity claim. Separately from the compiled-launcher
build cache, the validator caches its startup input stream in `CACHE`
(default `JOURNAL.input`). The checked scanner reads that stream in chunks
and extracts the last `B` record's decimal block height to decide whether
startup can reuse the cached input. It deliberately
fixes the previous intermediate-overflow trap for near-max decimal cache
heights: `B 18446744073709551600` is accepted, while the old negative-control
ELF actually terminated with SIGILL (return code -4). The strict
digit threshold (accumulate only while the prior value is below
1844674407370955161) is retained; nonstandard awk numeric coercions are not.
Launcher decimal environment policy remains decimal-only full-u64, empty to
zero, distinct from the shared fetch parser's signed-63 decimal/hex policy.

Formatting comma-separated peer/gossip values as tagged input lines now
allocates one genuine LP_CAP-byte arena span (LP_CAP = 1 MiB)
per call, even for empty values, instead of repeated concatenation allocations.
Normal-domain bytes and output bounds are retained; allocation footprint and
failure timing are intentionally not identical. Explicit bounded loop counters
make progress obligations visible. Exhausting the 1073741824 write-attempt
budget returns failure rather than falling through to a fuel-exhaustion trap.
Strings remain bounded by LP_CAP (1 MiB), environment/argv tables by 8192
entries, and JSON bodies to less than the existing 268435456-byte parser
capacity; oversized JSON is an
explicit failure, not permission to select a lower RPC head. These limits and
legacy allocation/ownership policies prevent an exhaustive parity claim.

### CI wiring and reproduction

`scripts/test.sh` dispatches `node/launcher` with `$TL0C`, the environment
variable selecting a compiler that reads concatenated source on stdin;
the existing node shard rules place it in shard 3/3. The workflow's existing
node matrix reaches it without a new opt-in or exclusion. Its runner executes
static composition, real native edge fixtures, the full production build and
the 20-case shell/TL/bootstrap differential. The deeper lifecycle and static
reduction gates were run separately in native7, **not added to default CI**.
Combined-source CI has not run here and must pass before publication.

From the repository root, with `SHIPPY_REMOTE_BUILD=0` disabling remote builds
(these are reproduction commands, not additional runs performed by this
documentation refresh; authorize the native workload before running):

```sh
SHIPPY_REMOTE_BUILD=0 sh tests/node/launcher/run.sh "$PWD/seed/tlc"
SHIPPY_REMOTE_BUILD=0 timeout -k 5 360 python3 -B tests/launcher/process_lifecycle.py \
  --authorized-run --compiler "$PWD/seed/tlc" --strace /usr/bin/strace \
  --source-root "$PWD" --artifacts /tmp/launcher-lifecycle-NEW --compile-timeout 90
SHIPPY_REMOTE_BUILD=0 TL0C="$PWD/seed/tlc" sh scripts/meter.sh --check
```

### Superseded historical failure

The earlier external receipt under
`/home/hand/pyramid-workspace/artifacts/launcher-globalmeter-1-supervision/`
failed:
102445 checked / 8983 trusted / 183224 legacy, total 294652, below the unchanged
34.9% ratchet, with five undocumented trusted functions. That was a real failed
gate for the initial three-file, 1419-line launcher snapshot, not the current
candidate's status. The current three launcher files total 1618 lines; adding
the shared 175-line byte kernel gives the 1793-line table above. Subsequent
reductions moved guard/ownership helpers into the checked subset and confined
trust to four documented syscall boundaries, producing native7 acceptance.
That historical meter failure no longer blocks this candidate; the
current-main meter has also passed. Full integrated-branch CI remains pending.


No standalone foreign-language linked inputs were identified in the default
validator/full-state follower input graph. That is **not zero non-TL runtime
code**: shell adapters, external programs and handwritten machine-code emitters
remain.

## Exceptions and scope gaps

Only the minimal OS/CPU ABI substrate (process entry, syscalls, instruction
encoding/call convention) and the hashed bootstrap compiler are exceptions.
The current `seed/tlc` SHA256 is
`bf4a1e9eaef1b7b09ec4878439978f3d671d457d00b3659d6ef02e93ba2a80ca`.
It starts the compiler trust chain and is not node-linked. The old seed hash
`0524d16f992d465ff9f00e776e875de6e7e90c1a619dda51b5030b0e52931415`
is historical counter-gate evidence only, not the current bootstrap identity.
There is no blanket exception for shell bootstrap policy, build recipes,
curl/jq/sleep/env, external helper algorithms, JIT crypto algorithms or opaque
cursor-walk payloads. Syscall use does not exempt the fetcher's orchestration,
retry/timeout/cancellation, parsing or state-selection policies; embedded jq
program strings still execute jq semantics, not machine-checked TL semantics.

The launcher still delegates to `git`, `nice`, `mkdir`, `curl`, configured
`age`, shell build/input/feed/follower helpers and node ELFs. Its shell
bootstrap root/hash/cache/lock/build/exec policy remains visible in the ledger.
Neither those external algorithms nor unchecked retry, ownership, cache or
key-handling policy is a minimal-ABI exception.

Default core inputs were captured using a compiler stub and sed wrapper that
record inputs rather than compile, not by building or inspecting node binaries.
Optional helpers are `p2p_fetch` (peer-to-peer fetching) and `WITNESS=1`
`node_state`/`grind` (sparse-state processing); their inputs
were added from static source lists. Arbitrary source/compiler/command
overrides are outside scope. Reachability, dead-code elimination, runtime
tracing, exhaustive indirect-target provenance and emitted-opcode semantics
were not established. External sh/jq/curl/coreutils/age, kernel sources,
bootstrap reproduction, foreign oracles and fixture generators are outside
node-linked counts, not absent from the trust chain.

## Reproduction and evidence

Static inventory: sample count N=1, deterministic; statistical interval N/A
because this is a source count, not a sampled runtime measurement. Original external artifacts
are under `/home/hand/pyramid-workspace/artifacts/`: source evidence is
`node-language-inventory-20261118/{conclusions.json,checks.json,summary.json}`;
verified counter evidence is `counter-publication-20261118/counter-results.json`
(gate receipt SHA256
`14fcbcfd048c6026ac560b729771ba2cab4b72dd373cda8fd9ec18d4702ba193`).
They are external evidence, not files shipped with this directory.

Historical external baseline table-generation command:

```sh
python3 /home/hand/pyramid-workspace/artifacts/node-language-inventory-20261118/inventory.py
```

That script is **not a portable repository evaluation command**: it hardcodes
the audited `a1581fc` source in a worktree named `tempolang-counter-main656`
and consumes `scorecard-files.txt` beside the script: the earlier captured
per-build input lists. It is not included here. Copying these
tables does not rerun that capture or the compiler.

The fetch addendum reuses only that script's `TOKEN`, `lex` and `functions`
definitions (tokenization and function-span counting) against the six
hash-pinned fetch inputs; it does not rerun the
hardcoded baseline graph capture or invoke a compiler to count source. It
refreshes the 32 scoped lexical syscall sites and fetch shell/bootstrap
metadata. Exact source hashes and per-file counts are in the CSVs. Historical
before copies and lexer metadata are under
`/home/hand/pyramid-workspace/artifacts/fetch-ledger-agent31/`;
that record predates the checked-helper extension. Checker/native evidence for
the extension is the accepted fetch-only gate listed above. The launcher
addendum likewise reused the lexer on its four inputs and appended 72 sites;
its historical ledger metadata is under
`/home/hand/pyramid-workspace/artifacts/launcher-ledger-agent31/`.

This local integration unions the pinned candidate CSVs, retains one extended
shared-byte row, refreshes `pc_dex.tl` and `pc_lg.tl`, and adds the generated
DEX input. It reads only the baseline script's lexer definitions, not its
hardcoded old source-graph capture or output-writing code. Physical counts
and source hashes were checked statically at that refresh. The later historical three-port Combined
acceptance section supersedes that snapshot's then-unrun compiler/checker/native/meter
status. The four-port section below records the later mixnet acceptance. Remote CI remains separate from the static refresh and local runs.

Historical scorecard command, from the repository root (`TL0C` selects the compiler;
`SHIPPY_REMOTE_BUILD=0` disables remote builds):

```sh
SHIPPY_REMOTE_BUILD=0 TL0C="$PWD/seed/tlc" sh scripts/scorecard.sh --check
```

Together with the scorecard command above, the verified counter receipt
records five full-gate commands. The four additional commands are
also from the repository root: `gen0` generation/proof and parity checks,
`pcvec` precompile-vector regression, `check0` node checker, and `meter` ratchet:

```sh
SHIPPY_REMOTE_BUILD=0 TL0C="$PWD/seed/tlc" sh tests/gen0/run.sh
SHIPPY_REMOTE_BUILD=0 sh tests/node/pcvec/run.sh "$PWD/seed/tlc"
SHIPPY_REMOTE_BUILD=0 TL0C="$PWD/seed/tlc" sh tests/node/check0/run.sh
SHIPPY_REMOTE_BUILD=0 TL0C="$PWD/seed/tlc" sh scripts/meter.sh --check
```

These are historical receipt commands, **not rerun for this documentation**.

## Historical three-port combined acceptance — 2026-11-18 PST

The DEX, live-fetch and validator-launcher candidate passed one combined local
acceptance run after the historical refresh above. N=1 deterministic; statistical
interval N/A. The complete local command, from the hosted workspace, was:

```sh
python3 -B /home/hand/pyramid-workspace/artifacts/ports-integration-supervisor-v3.py
```

This external guarded driver is not shipped. It ran the fetch and launcher
checkers, the ordinary follower, full-state follower and validator checker
builds, native DEX/fetch/launcher tests, gen0
checks and byte-exact regeneration, scorecard, unchanged global meter, DEX and
precompile vectors, general precompile tests, the unchanged default translation-
validation corpus (not new x86 validation of the DEX model), and Linux
process-lifecycle tests. All 16 stages passed. The actual checker also accepted
`lp_sleep`, `lp_reap` and `lp_age_cleanup`: 65 existing legacy function lines now
checked, without adding trust for those three routines or lowering the threshold.
The combined declared-trusted total below includes the DEX allocator and four
launcher ABI stubs already described above. This is not whole-port proof.

Core unchecked TL spans remain 62046 and generated/proven spans 6088. The global
meter reports 103238 checked, 8967 declared-trusted and 183596 legacy function
lines; its unchanged 34.9% floor passes. Before the three-function repair, the
same combined tree had 103173 checked and 183661 legacy lines, with the same
8967 trusted lines and 295801 total. Separate historical launcher-only totals
above are a different composition, not the baseline for that 65-line move.
The scorecard and meter commands in the
preceding section rerun those source counts from the repository root.

All 3998 tracked repository input hashes matched after the run; 202 observed process/start
identities were absent at independent release, with no cleanup signals or
resource-event changes. External receipts are
`artifacts/ports-integration-native-v3/{FINAL.json,ROOT-RELEASE.json,gates/stages.json}`
under the hosted workspace. Only this factual inventory update followed release.
CI and merge are separate gates. No TPS, replay speed, deployment or witness-port
completion is implied.

## Four-port mixnet integration — local native and offline seam accepted

The four incremental mixnet TL inputs add 550 physical lines, with 236 checked
and 205 legacy function-span lines, and no new trust. The canonical 202-line
byte module remains one source row shared by fetcher, launcher and mixnet;
core membership stays 196 files / 177195 physical lines. Core ratchets remain
62046 handwritten maximum / 6088 generated-proven minimum, and the global
checked-share floor remains 34.9%. No threshold or trust-table changes.

The original exact PR664 composition projected below that floor. The recovery
bounds environment record lookup/decode/install, argv tables, allocation and
string policy against the actual owned arena. Nine arena helpers have production
callers. KEY=VALUE is formed in one allocation; two single-caller forwarding
functions were removed. C-string discovery for argv/literals and Linux
provenance remain legacy. The first actual c6 gate failed five proof obligations;
the retained failure was not accepted. A narrow repair froze span lengths and
added explicit separator/terminator bounds, leaving loops and contracts intact.
The accepted checked.tl SHA256 is
`4e07bf64213b20abcdc7c534c8e09058bc80a3a071abfcb650e974a57e7a4fb6`.
No shared byte source, DEX, fetcher, launcher, seed or checker changed.

On 2026-11-19 UTC, the repaired candidate passed one guarded native run:
production and edge check0 summaries report zero violations, with all 36 / 37
required scoped rows at zero unproven/raw sites. Fresh production and edge ELFs,
all 63 finite TL assertions, and all 17 offline original-shell/ELF parity cases
passed. The actual unchanged global meter reports **103474 checked / 8967
trusted / 183801 legacy, total 296242**; its 34.9% floor passes. The full
production TU still has 108 unproven and 9 raw sites outside the required scope:
this is not whole-port proof. These are deterministic checks, N=1; statistical
intervals do not apply.

A separate guarded run passed the unchanged
`tests/mixnet/follow/integration_seam.py` fixture. It traversed the actual
launcher → mixnet → fetch shell entrypoints and cold-build recipes from a
private fixture source copy, retaining real jq/genesis/forks/fetch conversion.
All three cold-cache ELFs were present; their hashes and mtimes were identical
on the warm snapshot-resume phase. Literal cwd/argv and inherited environment
checks passed. Explicit curl/sleep and validator/follower backends keep it
**offline, FIN=0 and WITNESS=0**. The controlled follower status 7 ends the
otherwise infinite chain. It does not validate fresh validator status-3/key
handling, authentic node execution, finalization, snapshot authentication,
witness execution, live RPC, deployment or TPS.

Both runs retained unchanged source/meter membership and source hashes, reported
no cleanup survivors or resource-event deltas, and have independent root records
confirming the original validation lock was free. External evidence, relative
to `/home/hand/pyramid-workspace/` (not shipped repository files):

- `artifacts/mixnet-c6-native-actual-v3/{GATE.json,FINAL.json,ROOT-RELEASE.json}`;
  `gates/production.check0`, `gates/edges.check0`, `gates/meter.log` and compiler
  captures bind the actual source, compiler, translation units and ELFs.
- `artifacts/mixnet-c6-seam-actual-v1/{GATE.json,FINAL.json,ROOT-RELEASE.json}`;
  `seam/RESULT.json` records the 26 input/compiler bindings and both cache phases.

The dispatcher keeps DEX/fetch/launcher in shard 3/3 and adds mixnet follow in
shard 2/3, using raw stdin compiler `$TL0C`; file-list `TLC` remains a separate
helper contract. Local and default-CI mixnet adapters call the same bounded body.
Remote CI and PR merge remain separate gates. Reuse these local receipts only
under exact runtime source, compiler, dependency, framing and harness identity;
this publication refresh changes documentation/inventory metadata only.

Future authorized seam reproduction requires the existing external resource
and descendant guard, a fresh output path and a new explicit root GO:

```sh
MF_SEAM_ROOT_GO=1 timeout --signal=TERM --kill-after=5s 400s \
  python3 -B tests/mixnet/follow/integration_seam.py --authorized-run \
  --compiler "$PWD/seed/tlc" --artifacts /absolute/new/seam-output
```

### Witness-fix activation based on c07e4ca7

This change builds on landed Mixnet commit
`c07e4ca7aef2333e762429b99418c01a73ab8080`, preserving its dispatcher and
inventory entries. The optional witness-fix entrypoint is a 43-line bootstrap
for a separate 15-input Tempolang executable. The original 145-line shell is
preserved verbatim in test-only `tests/node/witness_fix/reference.sh`.

The 16-file table earlier in this document already includes this witness
change and totals **628 physical shell/recipe lines**. Its landed Mixnet parent
contained **730**; replacing the 145-line helper with the 43-line bootstrap
accounts for the 102-line reduction, counted once. This is a foreign-shell
count, not the checker result. The broader TL-source and call-site tables above
retain their documented prior scope; this change does not claim to recount
those tables or make bootstrap/syscall code proof-exempt.

The first combined-tree native run exposed a same-group descendant-completion
race and remains a failed attempt. The repair adopts and reaps tool descendants
before returning. On November 18, 2026 PST, the repaired combined tree passed
54 model controls, the original 40 native and 24 malformed-command-line cases
through each direct/stdin/file-list path, and 12 extra held-pipe cases. Both
canonical compiler interfaces passed real cold/warm cache checks. The unchanged
meter and scorecard passed; no trust or ratchet was relaxed. Outer resource and
ownership checks verified signal-free release.

This is finite offline acceptance, not live RPC, exhaustive equivalence,
consensus/finalization or throughput proof. Main-branch CI and merge remain
separate shipment gates. Reproduction and boundaries are in
[the witness test README](../../tests/node/witness_fix/README.md).
