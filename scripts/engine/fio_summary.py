#!/usr/bin/env python3
# fio_summary.py OUT: one row per fio job name over its rounds (NAME.rR.json):
# IOPS, MB/s, and completion latency p50/p99 (us; for psync+fdatasync jobs
# the write lat + the fdatasync lat p50/p99), median [min-max] over rounds.
import json, sys, glob, os, re, statistics as st
d = sys.argv[1]
jobs = {}
for f in sorted(glob.glob(os.path.join(d, '*.r*.json'))):
    m = re.match(r'(.*)\.r(\d+)\.json$', os.path.basename(f))
    if not m: continue
    try:
        txt = open(f).read(); txt = txt[txt.index('{'):]
        j = json.loads(txt)['jobs'][0]
    except Exception as e:
        print('skip', f, e, file=sys.stderr); continue
    rec = {}
    nj = int(j['job options'].get('numjobs', 1))
    tot_iops = sum(j[s]['iops'] for s in ('read', 'write'))
    rec['cpu'] = (j['usr_cpu'] + j['sys_cpu']) / 100 * nj * 1e6 / tot_iops if tot_iops else 0
    for side in ('read', 'write'):
        s = j[side]
        if s['io_bytes'] == 0: continue
        pc = s['clat_ns'].get('percentile', {})
        rec[side] = dict(iops=s['iops'], mbs=s['bw_bytes'] / 1e6,
                         p50=pc.get('50.000000', 0) / 1e3, p99=pc.get('99.000000', 0) / 1e3,
                         mean=s['clat_ns']['mean'] / 1e3)
    sy = j.get('sync', {})
    if sy and sy.get('lat_ns', {}).get('N', 0):
        pc = sy['lat_ns'].get('percentile', {})
        rec['sync'] = dict(p50=pc.get('50.000000', 0) / 1e3, p99=pc.get('99.000000', 0) / 1e3, mean=sy['lat_ns']['mean'] / 1e3)
    jobs.setdefault(m.group(1), []).append(rec)
def agg(vals, fmt='{:.0f}'):
    if not vals: return '-'
    return (fmt + ' [' + fmt + '-' + fmt + ']').format(st.median(vals), min(vals), max(vals))
print('| job | side | rounds | IOPS | MB/s | clat p50 us | clat p99 us | fdatasync p50/p99 us | CPU us/IO |')
print('|---|---|---|---|---|---|---|---|---|')
def key(n):
    m = re.match(r'rand4k_qd(\d+)_j(\d+)', n)
    return (0, int(m.group(2)), int(m.group(1))) if m else (1, 0, n)
for n in sorted(jobs, key=lambda n: (key(n)[0], key(n)[1], key(n)[2] if isinstance(key(n)[2], int) else 0, n)):
    rs = jobs[n]
    for side in ('read', 'write'):
        xs = [r[side] for r in rs if side in r]
        if not xs: continue
        sync = ''
        if side == 'write' and any('sync' in r for r in rs):
            ys = [r['sync'] for r in rs if 'sync' in r]
            sync = agg([y['p50'] for y in ys], '{:.1f}') + ' / ' + agg([y['p99'] for y in ys], '{:.1f}')
        print('| %s | %s | %d | %s | %s | %s | %s | %s | %s |' % (n, side, len(xs), agg([x['iops'] for x in xs]), agg([x['mbs'] for x in xs]),
              agg([x['p50'] for x in xs], '{:.1f}'), agg([x['p99'] for x in xs], '{:.1f}'), sync, agg([r['cpu'] for r in rs], '{:.2f}')))
