#!/usr/bin/env python3
"""analyze.py <run-dir>...: per-phase metrics and chain checks of downloaded runs."""
import glob, json, os, subprocess, sys

def phase_rows(d):
    res = os.path.join(d, "results")
    rows = []
    for ph in sorted(glob.glob(os.path.join(res, "*-[0-9]"))):
        rep = os.path.join(ph, "txgen-report.json")
        if not os.path.exists(rep):
            continue
        r = json.load(open(rep)); rs = r.get("run_stats", {}); el = r.get("elapsed_secs") or 90
        md = r.get("metadata", {})
        label = os.path.basename(ph)
        row = {"run": os.path.basename(d.rstrip("/")), "phase": label, "ref": json.load(open(os.path.join(ph, "report.json"))).get("tempo_tag"),
               "included_tps": round(rs.get("avg_tps", 0), 1), "sent_per_s": round(r["sent"] / el, 1),
               "accepted_per_s": round(r["success"] / el, 1), "refused": r["failed"], "sent": r["sent"], "accepted": r["success"],
               "incl_p50_ms": r["inclusion_latency"]["overall"]["p50_ms"], "incl_p99_ms": r["inclusion_latency"]["overall"]["p99_ms"],
               "block_p50_ms": rs.get("block_time_p50_ms"), "blocks": rs.get("total_blocks"),
               "tx_per_block": round(rs.get("total_txs", 0) / max(rs.get("total_blocks", 1), 1)),
               "rpc_p99_ms": round(r["latency"]["p99_ms"], 1), "mgas_per_s": round(rs.get("avg_gas_per_second", 0)/1e6, 1), "max_pending": md.get("max_pending"),
               "start_block": rs.get("start_block"), "end_block": rs.get("end_block"), "total_txs": rs.get("total_txs")}
        # chain checks
        ca = glob.glob(os.path.join(res, "cloud-artifacts", "*"))
        hs = {}
        for v in range(8):
            for c in ca:
                f = os.path.join(c, f"validator-{v}", "chain", f"{label}.heights")
                if os.path.exists(f):
                    hs[v] = [l.split() for l in open(f)]
        if hs:
            common = min(len(x) for x in hs.values())
            disagree = [i for i in range(common) if len({tuple(h[i][:4]) for h in hs.values()}) > 1]
            row["chain_validators"] = len(hs); row["chain_common_heights"] = common
            row["chain_disagree"] = len(disagree); row["chain_first_disagree"] = disagree[0] if disagree else None
            h0 = hs.get(0) or next(iter(hs.values()))
            row["chain_txs_v0"] = sum(int(x[4]) for x in h0 if len(x) > 4)
            row["chain_missing_v0"] = sum(1 for x in h0 if len(x) < 5)
            if rs.get("start_block") is not None:
                row["chain_txs_window"] = sum(int(x[4]) for x in h0 if len(x) > 4 and rs["start_block"] <= int(x[0]) <= rs["end_block"])
        for c in ca:
            ej = os.path.join(c, "validator-0", "chain", f"{label}.export.json")
            if os.path.exists(ej):
                row["export"] = json.load(open(ej))
        rows.append(row)
    return rows

out = []
for d in sys.argv[1:]:
    out += phase_rows(d)
for r in out:
    print(json.dumps(r))
