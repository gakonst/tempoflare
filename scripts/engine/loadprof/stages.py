#!/usr/bin/env python3
# stages.py SYMS PERF_DATA NODE_LOG OFF [TOP]: the serial thread's on-CPU
# samples (perf record -e cpu-clock -F 499 -t <validator tid>, no -g: -g
# halves disk3's rate, as it did disk2's) assigned to the build stage running at
# each sample's time, from the node log's P lines (build start w-b, then
# selection s, execution x, seal) and F lines (finalize: fin_us before w),
# each stage's functions by area and name, over the cold phase. OFF is
# wall clock minus perf's clock in seconds: 0 for perf record -k realtime;
# perf's default clock ran 1.51 s off CLOCK_MONOTONIC on the bench box, so
# an offset from /proc/uptime smears every stage into the same profile.
# Run where the perf.data was recorded (perf versions differ).
import sys, bisect, collections, subprocess, re
syms, data, log, off = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
top = int(sys.argv[5]) if len(sys.argv) > 5 else 15
S = []
for l in open(syms):
    f = l.split()
    if len(f) >= 2 and all(c in "0123456789abcdef" for c in f[0]): S.append((int(f[0], 16), f[1]))
S.sort(); SA = [a for a, _ in S]
def fn(pc):
    i = bisect.bisect_right(SA, pc) - 1
    return S[i][1] if i >= 0 else '?'
iv = []  # (start, end, stage)
P = []
for l in open(log, errors='replace'):
    kv = dict(re.findall(r'(\w+)=(\d+)', l))
    if l.startswith('P ') and ' b=' in l:
        w = int(kv['w']) / 1000.0; b = int(kv['b']) / 1000.0; s = int(kv['s']) / 1000.0; x = int(kv['x']) / 1000.0
        t = int(kv.get('t', 0)); st = w - b
        P.append((w, t, b))
        if t > 0:
            iv.append((st, st + s, 'selection')); iv.append((st + s, st + s + x, 'execution+root')); iv.append((st + s + x, w, 'seal'))
    elif l.startswith('F ') and 'fin_us=' in l:
        w = int(kv['w']) / 1000.0; iv.append((w - int(kv['fin_us']) / 1e6, w, 'finalize'))
iv.sort(); IS = [a for a, _, _ in iv]
busy = [p for p in P if p[1] >= 100]
w0 = busy[0][0] - busy[0][2]; cold_end = busy[0][0]
for a, b in zip(busy, busy[1:]):
    if b[0] - a[0] > 3: break
    cold_end = b[0]
def cat(name):
    for pre, c in (('v3t_', 'store: disk3 record table (v3t)'), ('v3p_', 'store: disk3 provider/pages (v3p)'), ('v3_', 'store: disk3 (v3)'), ('d3', 'store: disk3 node glue (d3*)'),
                   ('v2', 'store: v2 layers/WAL/finalize (v2*)'), ('r3_', 'r3 (on thread)'), ('mpt_', 'trie/mpt'),
                   ('pr_', 'selection/propose (pr_)'), ('mp_', 'mempool (mp_)'), ('hd_', 'execution handler (hd_)'), ('imp_', 'execution driver (imp_)'),
                   ('dec_', 'codec decode'), ('enc_', 'codec encode'), ('rlp', 'codec rlp'), ('sx_', 'consensus/sx'), ('np_', 'network (np_)'), ('vt_', 'voter (vt_)'), ('vg', 'validator glue (vg)'),
                   ('keccak', 'keccak'), ('bs_', 'bloom/bitset (bs_)'), ('jr_', 'journal (jr_)'), ('tp_', 'tip20 precompile (tp_)'), ('pp_', 'pipe/pp_'), ('pf_', 'pages pf_'), ('rv_', 'revm-ish rv_')):
        if name.startswith(pre): return c
    return 'other'
out = subprocess.run(['perf', 'script', '-i', data, '-F', 'time,ip'], capture_output=True, text=True).stdout
st = collections.defaultdict(collections.Counter); sc = collections.defaultdict(collections.Counter); n = 0
for l in out.splitlines():
    f = l.replace(':', ' ').split()
    if len(f) < 2: continue
    t = float(f[0]) + off; ip = int(f[1], 16)
    if not (w0 <= t <= cold_end): continue
    n += 1
    i = bisect.bisect_right(IS, t) - 1
    stage = iv[i][2] if i >= 0 and iv[i][0] <= t <= iv[i][1] else 'other (consensus, poll, preclassify)'
    if ip >= 0xffff800000000000: name = '[kernel]'
    elif ip < 0x400000 or ip > SA[-1] + 0x100000: name = '[jit: keccak etc]'
    else: name = fn(ip)
    st[stage][name] += 1; sc[stage][name if name.startswith('[') else cat(name)] += 1
print('cold samples', n)
for stage in sorted(st, key=lambda k: -sum(st[k].values())):
    tot = sum(st[stage].values())
    print('== %s %.1f%%' % (stage, 100.0 * tot / n))
    print('   by area: ' + ', '.join('%s %.1f' % (k, 100.0 * v / n) for k, v in sc[stage].most_common(10)))
    print('   top fns: ' + ', '.join('%s %.1f' % (k, 100.0 * v / n) for k, v in st[stage].most_common(top)))
all_ = collections.Counter(); allf = collections.Counter()
for stage in sc:
    all_.update(sc[stage]); allf.update(st[stage])
print('== ALL by area: ' + ', '.join('%s %.1f' % (k, 100.0 * v / n) for k, v in all_.most_common(25)))
print('== ALL top fns: ' + ', '.join('%s %.2f' % (k, 100.0 * v / n) for k, v in allf.most_common(40)))
