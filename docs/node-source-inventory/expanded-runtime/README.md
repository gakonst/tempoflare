# Expanded node runtime-language inventory

TL means Tempolang, the implementation language of this blockchain node. Here **foreign policy** means our executable policy written
in another language, including shell and jq programs—not external tools' own
implementations. The historical [16-file / 628-line ledger](../runtime-orchestration.csv)
is a subset of the 24-file inventory below, not a complete runtime inventory.
The historical CSV remains unchanged.

This snapshot pins
[f19ffd3abacddc610e3eacff540e0c5eaa51b027](https://github.com/tempoxyz/tempolang/commit/f19ffd3abacddc610e3eacff540e0c5eaa51b027),
tree `1ea53b2d626ccb65f283ebcb4131645981204b3c`. No implementation or accounting
rules change: the **checked share** is the fraction of TL function-line spans
accepted by the safety checker; **trusted contracts** are assumed rather than
proved; **ratchets** are CI thresholds preventing regressions in those counts.

## Counts are different scopes

An entrypoint is a launch script. Its reviewed **closure** is the known set of
scripts it can reach, including optional branches and **cold builds** that compile
missing cached executables. This is a static set, not every invocation's workload.

| Scope | Unique files | Physical lines |
| --- | ---: | ---: |
| Historical targeted shell/recipe ledger, subset of next row | 16 | 628 |
| Four reviewed entrypoint closures, including cold builds | 24 | 988 |
| Additional operational replay/live and local follower roots | 4 | 213 |
| Optional snapshot/sparse preparation and supervision | 6 | 305 |
| **Known runtime union: 24 + 4 + 6 files** | **34** | **1506** |
| Explicitly configured additional compiler frontend, separate | 1 | 14 |
| Adjacent deployment/config generators, separate | 5 | 449 |
| Non-executable source manifests, separate | 10 | 126 |
| Inspected offline tools, excluded from runtime totals | 5 | 123 |

Do not sum every row: the historical row overlaps the 24-file row, and the union is the subtotal of the 24-file, 4-file, and 6-file rows. Physical lines count whole files, including comments, blanks,
and shell-embedded jq/awk—not proved function spans or execution frequency.

The four entrypoints are
[`tl-validator-full.sh`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/scripts/node-devnet/tl-validator-full.sh),
[`tl-follow.sh`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/scripts/mixnet/tl-follow.sh),
[`node-follow/run.sh`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/scripts/node-follow/run.sh), and
[`p2p.sh`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/scripts/node-follow/p2p.sh).
Operational replay processes history then follows live blocks; it is not merely
a benchmark. Optional sparse preparation assembles partial-state proofs;
supervision handles node-process restart and snapshot retention.

Source-generation scripts and the default compiler frontend
[`tests/crypto/tlc.sh`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/tests/crypto/tlc.sh)
remain counted despite their names. The `bootstrap_candidate` field in files.csv flags a cache/build/exec wrapper
for possible boundary review; it grants no exemption. An allowable **FFI** (foreign-function interface) boundary
covers an unavoidable OS/CPU interface, not arbitrary orchestration or JSON policy.

## Machine tables and embedded policy

[files.csv](files.csv) records paths, scope tiers, roles, physical line/byte counts,
SHA256 hashes, historical-ledger membership, boundary-review flags, and reasons.
[edges.csv](edges.csv) records **59 curated call relationships**, with conditions
and pinned source evidence—not runtime call counts or exhaustive discovery.
[counts.json](counts.json) contains the subtotals;
[inventory.json](inventory.json) combines these records, embedded programs,
exclusions, and unresolved targets.

[embedded-jq.csv](embedded-jq.csv) records **11 executable jq programs**: nine in
[`fetch_live/config.tl`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/src-tl/fetch_live/config.tl#L35)
and two in
[`mixnet_follow/follow.tl`](https://github.com/tempoxyz/tempolang/blob/f19ffd3abacddc610e3eacff540e0c5eaa51b027/src-tl/mixnet_follow/follow.tl#L37).
Their **625 decoded payload bytes** are UTF-8 query bytes after string unescaping,
not the size of the surrounding TL files. Declaration and argument-use sites
are pinned. Extraction, finalization selection, and proof retry/deduplication
remain foreign policy even as TL strings. All 11 need porting; none is an
approved exception. They are separate from shell totals; whole TL containers
are not counted as foreign files. The TL function-span meter does not inventory
these payloads.

## Unknown targets prevent a whole-repository zero claim

In [inventory.json](inventory.json), `closure_proven` is **false** and
`whole_repo_foreign_runtime_total` is **null**. Environment/argument overrides can
select unpinned compilers, executables, source modules, PATH wrappers, and snapshot
converters; static defaults cannot determine those runtime targets. Generated
mixed-client commands are shell text in a deployment's per-node command registry,
also dynamically extensible. These six unresolved groups have source-site evidence.
Unknown does not mean absent: targets need pinning/allowlisting or rejection.

External tool/library implementations, ordinary tests, Rust reference oracles,
benchmark/load/fault/CI tools, and the separate Rust devnet are excluded. Our
wrappers and embedded programs are not. No default call to our C/Rust/Python
runtime implementation was found in this scope; this is not an all-repository
absence proof. Opaque machine-code literals and unchecked/trusted TL remain
separate inventories.

## Reproduce without workloads

With the pinned commit already in local Git objects, run from the tempoxyz/tempolang repository root:

```sh
python3 -B scripts/inventory-runtime.py
python3 -B scripts/inventory-runtime.py --check
```

The current standard-library generator fixes the historical commit in its BASE
constant and reads its Git objects, not uncommitted working-tree files. `--check`
compares regenerated bytes with the five checked-in machine files without writing. It is an audit tool excluded from production runtime, and regenerates the
five machine files above without fetching, importing production modules,
compiling, or launching a node. Output has no host paths or timestamps. These
static checks establish neither native behavior nor acceptance of future ports.
