#!/usr/bin/env python3
# faults.py TREE.jsonl [BLOCKS_PER_S]: page faults per second and per block of the
# tempolang node's processes over a run's steady window, from psamp.py's
# per-thread minflt/majflt (scripts/engine/loadprof/psamp.py, which
# scripts/engine/xe_box.sh run starts for every load). The window skips the
# first SKIP seconds (default 10) after the node's first sample and ends at
# its last; with BLOCKS_PER_S (the run's blocks metric over its phase, from
# xe_box.sh show) each rate is also given per block. Prints one line per process (pid, parent, start, rss, minor
# and major faults per second, per block) sorted by minor faults, the
# leader (the tree's root) first, and the totals.
import sys, json, os
tree = sys.argv[1]
bps = float(sys.argv[2]) if len(sys.argv) > 2 else None
skip = float(os.environ.get('SKIP', '10'))
snaps = [json.loads(l) for l in open(tree) if l.strip()]
# only the samples that saw the node (psamp.py keeps writing after it exits)
snaps = [s for s in snaps if s.get('p')]
if not snaps:
    sys.exit('faults: no samples in ' + tree)
main = snaps[-1]['main']
t0 = snaps[0]['t'] + skip
win = [s for s in snaps if s['t'] >= t0 and s['main'] == main]
if len(win) < 2:
    sys.exit('faults: fewer than 2 samples after the first %.0f s' % skip)
def tot(s):
    r = {}
    for p in s['p']:
        mn = sum(t[4] for t in p['th']); mj = sum(t[5] for t in p['th'])
        r[p['pid']] = (mn, mj, p['ppid'], p['start'], p['rss'])
    return r
a, b = tot(win[0]), tot(win[-1])
dt = win[-1]['t'] - win[0]['t']
rows = []
for pid, (mn, mj, pp, st, rss) in b.items():
    mn0, mj0 = (a[pid][0], a[pid][1]) if pid in a else (0, 0)
    rows.append((pid, pp, st, rss, (mn - mn0) / dt, (mj - mj0) / dt, pid in a))
rows.sort(key=lambda r: (r[0] != main, -r[4]))
print('faults: window %.1f s, %d processes, leader %d%s' % (dt, len(rows), main, ', %.2f blocks/s' % bps if bps else ''))
smn = smj = 0
for pid, pp, st, rss, mn, mj, whole in rows:
    smn += mn; smj += mj
    pb = ' minor/block %.0f' % (mn / bps) if bps else ''
    print('pid %d ppid %d start %d rss %.0f MiB minor/s %.0f major/s %.1f%s%s' % (pid, pp, st, rss / 2**20, mn, mj, pb, '' if whole else ' (started in window)'))
print('total minor/s %.0f major/s %.1f%s' % (smn, smj, ' minor/block %.0f' % (smn / bps) if bps else ''))
