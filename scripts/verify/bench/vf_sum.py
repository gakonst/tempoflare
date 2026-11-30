#!/usr/bin/env python3
# vf_sum.py TAG: per phase, landed tx/s from the chain (load.sh's window and the busy window: blocks with >=1000 txs),
# node cgroup CPU us/tx over the busy window, block p50/p99, offered.
import json, sys, os
R = '/data/storage/results'; tag = sys.argv[1]
cg = []
for l in open(R + '/' + tag + '.cg.txt'):
    p = l.split()
    if len(p) >= 3 and p[2].isdigit(): cg.append((int(p[0]), p[1], int(p[2]), int(p[3]) if len(p) > 3 and p[3].isdigit() else 0, int(p[4]) if len(p) > 4 and p[4].isdigit() else 0))
tot = {}
for t, c, u, m, pk in cg: tot[c] = max(tot.get(c, 0), u)
node = max(tot, key=tot.get) if tot else None
ser = [(t, u, m, pk) for t, c, u, m, pk in cg if c == node]
def cpu_at(ms):
    best = None
    for t, u, m, pk in ser:
        if t <= ms: best = u
    return best
out = {'tag': tag, 'node_cg': node, 'mem_current_max': max((m for _, _, m, _ in ser), default=0), 'cg_memory_peak': max((pk for _, _, _, pk in ser), default=0)}
for ph in ('cold', 'warm'):
    f = R + '/' + tag + '.blocks-' + ph + '.jsonl'
    if not os.path.exists(f): continue
    bl = [json.loads(l) for l in open(f)]
    d = {}
    idx = [i for i, b in enumerate(bl) if b['txs'] >= 1000]
    if len(idx) > 1:
        seg = bl[idx[0]:idx[-1] + 1]
        span = (seg[-1]['timestamp_ms'] - seg[0]['timestamp_ms']) / 1000
        tx = sum(b['txs'] for b in seg[1:])
        d['busy_blocks'] = len(seg); d['busy_span_s'] = span; d['busy_txs'] = tx
        d['busy_tps'] = round(tx / span, 1) if span else None
        bt = sorted(b['timestamp_ms'] - a['timestamp_ms'] for a, b in zip(seg, seg[1:]))
        d['busy_block_p50_ms'] = bt[len(bt) // 2]; d['busy_block_p99_ms'] = bt[min(len(bt) - 1, int(len(bt) * .99))]
        d['txs_per_block_mean'] = round(tx / (len(seg) - 1), 1)
        c0 = cpu_at(seg[0]['timestamp_ms']); c1 = cpu_at(seg[-1]['timestamp_ms'])
        if c0 is not None and c1 is not None and tx:
            d['node_cpu_us_per_tx'] = round((c1 - c0) / tx, 2); d['node_cores_busy'] = round((c1 - c0) / 1e6 / span, 2)
    d['all_txs_in_phase_blocks'] = sum(b['txs'] for b in bl)
    # load_sum.py's window: (LOAD_TRIM_IDLE: from the first block with a tx) drop 5, trim trailing empties; txs after the first kept block
    k = bl
    if os.environ.get('WORKLOAD') == 'cold':
        k = bl[next((i for i, b in enumerate(bl) if b['txs']), len(bl)):]
    k = k[5:]
    while k and k[-1]['txs'] == 0: k.pop()
    if len(k) > 1:
        ktx = sum(b['txs'] for b in k[1:]); kspan = (k[-1]['timestamp_ms'] - k[0]['timestamp_ms']) / 1000
        c0 = cpu_at(k[0]['timestamp_ms']); c1 = cpu_at(k[-1]['timestamp_ms'])
        d['harness_txs'] = ktx; d['harness_span_s'] = kspan
        if c0 is not None and c1 is not None and ktx:
            d['harness_cpu_us_per_tx'] = round((c1 - c0) / ktx, 2); d['harness_cores_busy'] = round((c1 - c0) / 1e6 / kspan, 2) if kspan else None
    for k in ('sum', 'offer'):
        p = R + '/' + tag + '.' + k + '-' + ph
        if os.path.exists(p):
            for l in open(p):
                s = l.split()
                if len(s) == 2: d[k + '_' + s[0]] = s[1]
    out[ph] = d
print(json.dumps(out))
