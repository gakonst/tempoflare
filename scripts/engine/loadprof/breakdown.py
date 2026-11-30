#!/usr/bin/env python3
# breakdown.py RESULTS_DIR TAG NODE_LOG SYMS [--full]: per-transaction breakdown of one
# profiled load (run.sh), per phase (the cold and warm runs of busy blocks): the
# P and F lines stage timers summed per transaction, every node process's CPU
# per transaction from psamp.py's snapshots (labelled by the function its
# blocked syscall returns to), and the serial thread's states.
import sys, json, bisect, re, collections
rd, tag, log, syms = sys.argv[1:5]
S = []
for l in open(syms):
    f = l.split()
    if len(f) >= 2 and all(c in "0123456789abcdef" for c in f[0]): S.append((int(f[0], 16), f[1]))
S.sort(); SA = [a for a, _ in S]
def fn(pc):
    i = bisect.bisect_right(SA, pc) - 1
    return S[i][1] if i >= 0 else '?'
HZ = 100
P = []; F = []
for l in open(log, errors='replace'):
    if l.startswith('P ') and ' b=' in l:
        kv = dict(re.findall(r'(\w+)=(\d+)', l)); kv.setdefault('t', '0'); P.append({k: int(v) for k, v in kv.items()})
    elif l.startswith('F ') and 'fin_us=' in l:
        kv = dict(re.findall(r'(\w+)=(\d+)', l)); F.append({k: int(v) for k, v in kv.items()})
snaps = [json.loads(l) for l in open('%s/%s.tree.jsonl' % (rd, tag))]
ts = [x['t'] for x in snaps]
SER = []
for l in open('%s/%s.serial.txt' % (rd, tag)):
    if not l.startswith('#'): SER.append(l.split())
def at(t):
    i = bisect.bisect_left(ts, t)
    c = [j for j in (i - 1, i) if 0 <= j < len(ts)]
    return snaps[min(c, key=lambda j: abs(ts[j] - t))]
def cpu(sn):
    r = {}
    for p in sn['p']:
        for th in p['th']: r[(p['pid'], th[0])] = (th[2] + th[3], p['ppid'], p['rss'])
    return r
def run(ph, w0, w1):
    inw = [p for p in P if w0 <= p['w'] <= w1]
    txs = sum(p['t'] for p in inw); span = (w1 - w0) / 1000.0
    fins = [f for f in F if w0 <= f['w'] <= w1]
    out = {'tag': tag, 'phase': ph, 'blocks': len(inw), 'txs': txs, 'span_s': round(span, 1), 'tps': round(txs / span)}
    def s(k): return sum(p.get(k, 0) for p in inw)
    pl = {'build': s('b') * 1000, 'selection': s('s') * 1000, 'classify': s('cls_us'), 'lane_merge': s('merge_us'), 'lres': s('lres_us'),
          'execution_incl_root': s('x') * 1000, 'root': s('root_us'), 'seal': s('seal_us'), 'send': s('send_us'),
          'pace_wait': s('pace_ms') * 1000, 'finalize': sum(f['fin_us'] for f in fins)}
    out['us_tx'] = {k: round(v / txs, 2) for k, v in pl.items()}
    out['ms_block'] = {k: round(v / 1000 / max(1, len(inw)), 1) for k, v in pl.items()}
    out['tx_block'] = round(txs / max(1, len(inw)))
    a, b = at(w0 / 1000.0), at(w1 / 1000.0); dt = b['t'] - a['t']; main = b['main']
    ca, cb = cpu(a), cpu(b)
    lab = collections.defaultdict(collections.Counter)
    for sn in snaps:
        if not (a['t'] <= sn['t'] <= b['t']): continue
        for p in sn['p']:
            for th in p['th']:
                f = th[6].split()
                lab[p['pid']][(f[0] + ':' + fn(int(f[8], 16))) if len(f) >= 9 else th[6][:10]] += 1
    rows = []; tot = 0
    for k, (c, pp, rss) in cb.items():
        d = (c - ca.get(k, (0,))[0]) / HZ; tot += d
        rows.append({'pid': k[0], 'ppid': pp, 'cpu_s': round(d, 2), 'us_tx': round(d * 1e6 / txs, 2), 'core': round(d / dt, 2),
                     'rss_mb': rss >> 20, 'main': k[0] == main, 'waits': lab[k[0]].most_common(3)})
    rows.sort(key=lambda r: -r['cpu_s'])
    out['window_s'] = round(dt, 1); out['node_cpu_s'] = round(tot, 1); out['node_us_tx'] = round(tot * 1e6 / txs, 2); out['node_cores'] = round(tot / dt, 2)
    out['procs'] = rows
    st = collections.Counter(); n = 0; sel = [f for f in SER if w0 / 1000.0 <= float(f[0]) <= w1 / 1000.0]
    for f in sel:
        n += 1
        if f[1] == 'R': st['R'] += 1
        else:
            sc = f[5].split(',')
            st[('%s nr%s %s' % (f[1], sc[0], fn(int(sc[8], 16)))) if len(sc) >= 9 else ('%s %s' % (f[1], f[5][:12]))] += 1
    out['serial_states'] = [(k, round(100.0 * v / n, 1)) for k, v in st.most_common(6)]
    if sel:
        sc = (int(sel[-1][2]) + int(sel[-1][3]) - int(sel[0][2]) - int(sel[0][3])) / HZ
        out['serial_cpu_s'] = round(sc, 1); out['serial_us_tx'] = round(sc * 1e6 / txs, 2); out['serial_busy'] = round(sc / (float(sel[-1][0]) - float(sel[0][0])), 3)
    return out
busy = [p for p in P if p['t'] >= 100]
cl = [[busy[0]]]
for p in busy[1:]:
    if p['w'] - cl[-1][-1]['w'] > 3000: cl.append([p])
    else: cl[-1].append(p)
cl = [c for c in cl if len(c) >= 20]
names = ['cold', 'warm'] + ['p%d' % i for i in range(2, 9)]
for i, c in enumerate(cl):
    o = run(names[i], c[0]['w'] - c[0]['b'], c[-1]['w'])
    if '--full' not in sys.argv:
        o['procs'] = [{k: r[k] for k in ('pid', 'ppid', 'cpu_s', 'us_tx', 'core', 'rss_mb')} | {'w': r['waits'][0][0] if r['waits'] else ''} for r in o['procs'] if r['cpu_s'] > 0.05]
    print(json.dumps(o))
