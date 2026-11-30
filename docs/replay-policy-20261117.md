# Replay policy result — 2026-11-17

On the historical **PRE-foundation6b** build, the compiled tempolang node's
six-worker policy was **5.38757% faster** than its 22-worker policy across
three fresh pairs (95% CI **[0.910999%, 9.864144%]**). This whole-policy
comparison does not isolate worker count or change node defaults.

## Setup and result

Both arms replayed the same synthetic seed-7 chain: **600 blocks, 2,404,000
transactions, 104,110,026,987 gas**, on an **AMD EPYC 9254**, using CPU IDs
0–23: 24 physical cores, one hardware thread per core, one socket.

`TL_PARX` selects execution-worker count: A used 22, B used 6.
Both set `TL_PARX_D=1` (one state-root verifier worker), with a separate
receipt-root verifier process. The fixed sequence was unscored warm-up A,
unscored warm-up B, then **AB, BA, AB**. No historical samples were pooled.
Throughput is the native `FINAL` summary after pending root verification
finishes, in millions of gas per second (Mgas/s).

| Pair | Order | A: 22 workers | B: 6 workers |
| --- | --- | ---: | ---: |
| 1 | AB | 4310.43 | 4502.43 |
| 2 | BA | 4284.15 | 4465.95 |
| 3 | AB | 4187.49 | 4500.08 |

Fresh means (95% CI): A **4260.69** [4099.8655, 4421.5145];
B **4489.4867** [4438.7676, 4540.2058] Mgas/s.
Paired gain: **228.7967** [48.0852, 409.5081] Mgas/s.
Intervals use Student-t, n=3, df=2; percentage samples are `100 × (B/A − 1)`.
Three pairs give limited precision.

All eight invocations passed native hash/linkage/execution/gas/receipt/bloom/state
checks for all 600 blocks; asynchronous roots reported `checked=600 bad=0`.
Resource violations were zero (40 GB memory, no swap, 256 tasks, no CPU quota).
A separate raw-log reread rederived all pairs and checked all eight summaries.

## Scope and evidence

Observed affinity masks for both root-verifier processes were CPU 23 in A,
versus CPUs 7–23 in B—not proof of continuous CPU residency. Reported automatic replay-window caps
were 360448 transactions (7 windows) versus 98304 (26 windows).
Worker count also changes modulo-worker ownership, state/log copying,
barriers and scheduling. This is **not current-main performance, sustainable
network capacity or independent EVM-conformance proof**.

The [JSON appendix](replay-policy-20261117.json) retains all pairs, flags and
identities: measured source `6b2933376dd1b303cafd7ad07e310ba12b517264`, source
archive SHA-256 `fc727e4663175fa3b6f29d7dc43efe23430d7e00732093039f9149f0e7641651`,
ELF SHA-256 `65b6dd949089f363c84e6f2467ea0ddae1eae4da537fb4fecb4cbb9cc3c68172`.

A private work log
holds full raw evidence: `artifacts/replay-parxpair-attempt1-evidence.tar.gz`
(447877 bytes), SHA-256
`07b9673a06ba62cc0157edad0566ad9ecd28756fe7ffcc9e648b007515d43bad`.
Thread access is required; evidence is not versioned here. The run completed
November 17 Pacific (November 18 UTC).
