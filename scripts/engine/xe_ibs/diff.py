"""xe_ibs.sh's differ: the kernel alone, as one parts mask's run minus
another's (default parts=7 minus parts=0, the same binary and account count),
per tx: counters from perf stat, and IBS op samples per function scaled to
ops per tx (each sample stands for PERIOD retired ops).
usage: diff.py SYMS A.stat A.ibs.txt B.stat B.ibs.txt NT
env: PERIOD (IBS op period the runs used, 100000)"""
import bisect, os, sys

syms_f, sa, ia, sb, ib, nt = sys.argv[1:7]
nt = int(nt)
period = int(os.environ.get("PERIOD", "100000"))
KERNEL = 0x800000000000

starts, names = [], []
for line in open(syms_f):
    p = line.split()
    if len(p) >= 2:
        starts.append(int(p[0], 16)); names.append(p[1])
order = sorted(range(len(starts)), key=lambda i: starts[i])
starts = [starts[i] for i in order]; names = [names[i] for i in order]

def fn(ip):
    i = bisect.bisect_right(starts, ip) - 1
    return names[i] if i >= 0 else "?"

def stat(f):
    d = {}
    for line in open(f):
        p = line.strip().split(",")
        if len(p) >= 3 and p[0].replace(".", "").isdigit():
            d[p[2]] = float(p[0])
    return d

def ops(f):
    d = {}
    for line in open(f):
        p = line.split()
        if len(p) < 3:
            continue
        try:
            ip = int(p[-1], 16)
        except ValueError:
            continue
        if ip >= KERNEL:
            continue
        k = fn(ip)
        d[k] = d.get(k, 0) + 1
    return d

a, b = stat(sa), stat(sb)
print("# counters per tx: A, B, A minus B (NT %d)" % nt)
for k in a:
    va, vb = a[k] / nt, b.get(k, 0.0) / nt
    print("  %-50s %10.1f %10.1f %10.1f" % (k, va, vb, va - vb))
oa, ob = ops(ia), ops(ib)
print("# ops per tx by function (samples x PERIOD %d / NT): A, B, A minus B" % period)
rows = []
for k in set(oa) | set(ob):
    va, vb = oa.get(k, 0) * period / nt, ob.get(k, 0) * period / nt
    rows.append((va - vb, k, va, vb))
for dlt, k, va, vb in sorted(rows, reverse=True)[:25]:
    print("  %-28s %8.1f %8.1f %8.1f" % (k, va, vb, dlt))
print("# note: perf may throttle IBS at small PERIOD (fewer samples than ops/PERIOD); check the A column's total against instructions per tx")
