#!/usr/bin/env python3
# procprof.py SYMS PERF_DATA [TOP]: functions by process of a perf record -p
# over several of the node's processes (the mempool process and its front
# workers), no callchains; generated code reads [jit].
import sys, bisect, collections, subprocess
syms, data = sys.argv[1], sys.argv[2]; top = int(sys.argv[3]) if len(sys.argv) > 3 else 30
S = []
for l in open(syms):
    f = l.split()
    if len(f) >= 2 and all(c in "0123456789abcdef" for c in f[0]): S.append((int(f[0], 16), f[1]))
S.sort(); SA = [a for a, _ in S]
def fn(pc):
    i = bisect.bisect_right(SA, pc) - 1
    return S[i][1] if i >= 0 else '?'
out = subprocess.run(['perf', 'script', '-i', data, '-F', 'pid,time,ip'], capture_output=True, text=True).stdout
c = collections.defaultdict(collections.Counter); t0 = t1 = None
for l in out.splitlines():
    f = l.replace(':', ' ').split()
    if len(f) < 3: continue
    pid = f[0]; t = float(f[1]); ip = int(f[2], 16)
    t0 = t if t0 is None else t0; t1 = t
    name = '[kernel]' if ip >= 0xffff800000000000 else ('[jit]' if ip < 0x400000 or ip > SA[-1] + 0x100000 else fn(ip))
    c[pid][name] += 1
print('span', t1 - t0)
for pid in sorted(c, key=lambda p: -sum(c[p].values())):
    n = sum(c[pid].values())
    print('== pid', pid, n, 'samples', round(n / 499.0 / (t1 - t0), 2), 'cores')
    print('   ' + ', '.join('%s %.1f' % (k, 100.0 * v / n) for k, v in c[pid].most_common(top)))
