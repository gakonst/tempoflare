#!/usr/bin/env python3
# aggregate.py DIR...: per (set, arm) the runs' load_sum tps (harness window), busy-window tps, CPU us/tx (harness window), block p50/p99, cgroup peak, offered/sent/refused, txs landed
import json, sys, glob, os, re, statistics as st, collections
rows = collections.defaultdict(list)
for d in sys.argv[1:]:
    for f in sorted(glob.glob(os.path.join(d, '*.vf.json'))):
        try: j = json.load(open(f))
        except Exception: continue
        tag = j['tag']; m = re.match(r'^(.*)-r(\d+)-(.*)$', tag)
        if not m: continue
        s, r, arm = m.groups()
        for ph in ('cold', 'warm'):
            if ph not in j: continue
            p = j[ph]
            rows[(s, arm, ph)].append(dict(run=int(r), tps=float(p.get('sum_tps') or 0), busy=p.get('busy_tps'), cpu=p.get('harness_cpu_us_per_tx'), cores=p.get('harness_cores_busy'),
              p50=p.get('sum_block_p50_ms'), p99=p.get('sum_block_p99_ms'), txs=p.get('sum_txs'), all_txs=p.get('all_txs_in_phase_blocks'), sent=p.get('offer_sent'), refused=p.get('offer_send_failed'), peak=j.get('cg_memory_peak')))
        if not any(ph in j for ph in ('cold', 'warm')):
            rows[(s, arm, 'none')].append(dict(run=int(r), peak=j.get('cg_memory_peak')))
out = []
for k in sorted(rows):
    v = sorted(rows[k], key=lambda x: x['run'])
    if k[2] == 'none':
        out.append(dict(set=k[0], arm=k[1], phase='-', n=len(v), note='no phase (node failed: see oom/node_exit)', peaks=[x['peak'] for x in v])); continue
    t = [x['tps'] for x in v]
    out.append(dict(set=k[0], arm=k[1], phase=k[2], n=len(v), tps_runs=t, tps_median=st.median(t), busy_runs=[x['busy'] for x in v],
      cpu_us_tx=[x['cpu'] for x in v], cores=[x['cores'] for x in v], p50=[x['p50'] for x in v], p99=[x['p99'] for x in v], txs=[x['txs'] for x in v],
      all_txs=[x['all_txs'] for x in v], sent=[x['sent'] for x in v], refused=[x['refused'] for x in v], cg_peak_gb=[round((x['peak'] or 0) / 1e9, 2) for x in v]))
for o in out: print(json.dumps(o))
