#!/usr/bin/env python3
"""Per-transaction CPU budget check over storage results (docs/ENGINE.md section 4).

  python3 -I scripts/bench-box/budget.py <results.jsonl>... [--impl tempolang@disk3]

For each load run (one run id: a cold and a warm phase on one node) it
derives node CPU per included transaction. Rows since 2026-11-30 carry each
phase's own (scripts/storage/load_sum.py cpu_us_tx: the node cgroup's CPU
between the first and the last block the phase's tps counts, over the
transactions it counts), weighted here by each phase's txs:

  cpu_us_per_tx = sum(load_<phase>.cpu_us_tx * load_<phase>.txs) / sum(load_<phase>.txs)

Older rows only have the node's CPU over its whole life (load.cpu_ms, since
renamed load.cpu_ms_life: startup, both phases, drains), taken as

  cpu_us_per_tx = load.cpu_ms * 1000 / ((load_cold.tps + load_warm.tps) * DURATION)

(each phase including tps * DURATION transactions, DURATION 90 s unless the
environment says otherwise), marked "life" in the output. The budget comes from scripts/bench-box/budget.txt
(ENGINE.md's 80 us of CPU per transaction: 100,000 tx/s on 8 cores). Exit 1
when the median over the runs of an implementation the check covers exceeds
its budget; Rust rows are printed for reference and never fail.
"""
import json, os, statistics, sys

here = os.path.dirname(os.path.abspath(__file__))
budget = {}
for line in open(os.path.join(here, "budget.txt")):
    line = line.split("#", 1)[0].split()
    if len(line) == 2:
        budget[line[0]] = float(line[1])
cap = budget["node_cpu_us_per_tx"]
dur = float(os.environ.get("DURATION", "90"))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
check = [a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--impl=")] or ["tempolang@disk3"]
if not args:
    sys.exit("usage: budget.py <results.jsonl>... [--impl=<impl>]")
runs = {}
for f in args:
    for line in open(f):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        key = (f, d.get("impl"), d.get("dataset"), d.get("run"))
        m = d.get("axis", "") + "." + d.get("metric", "")
        if m in ("load.cpu_ms", "load.ok", "load_cold.tps", "load_warm.tps",
                 "load_cold.cpu_us_tx", "load_warm.cpu_us_tx", "load_cold.txs", "load_warm.txs"):
            runs.setdefault(key, {})[m] = d.get("value")
per = {}
how = {}
for (f, impl, ds, run), r in runs.items():
    if r.get("load.ok") != 1:
        continue
    k = (os.path.basename(f), impl, ds)
    w = [(r.get("load_%s.cpu_us_tx" % p), r.get("load_%s.txs" % p)) for p in ("cold", "warm")]
    if all(c is not None and t for c, t in w):
        per.setdefault(k, []).append(sum(c * t for c, t in w) / sum(t for _, t in w))
        how.setdefault(k, set()).add("window")
        continue
    if not all(x in r for x in ("load.cpu_ms", "load_cold.tps", "load_warm.tps")):
        continue
    txs = (r["load_cold.tps"] + r["load_warm.tps"]) * dur
    if txs > 0:
        per.setdefault(k, []).append(r["load.cpu_ms"] * 1000.0 / txs)
        how.setdefault(k, set()).add("life")
bad = 0
for (f, impl, ds), v in sorted(per.items()):
    med = statistics.median(v)
    gated = impl in check
    over = gated and med > cap
    bad += over
    print("budget: %-10s %-16s %-10s node CPU %6.1f us/tx (%s) [%s] n=%d, budget %g%s" % (
        f, impl, ds, med, "+".join(sorted(how[(f, impl, ds)])), "-".join("%.1f" % x for x in (min(v), max(v))), len(v), cap,
        ": OVER %.2fx" % (med / cap) if over else (": ok" if gated else " (reference)")))
sys.exit(1 if bad else 0)
