"""xe_ibs.sh's aggregator: IBS op samples and mispredict samples, mapped to
tl0c functions (tlc build0 syms) and instructions (objdump of the text).
usage: agg.py SYMS DIS IBS MISP STAT NT TOP"""
import bisect, re, sys

syms_f, dis_f, ibs_f, misp_f, stat_f, nt, top = sys.argv[1:8]
nt = int(nt); top = int(top)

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

dis = {}
for line in open(dis_f):
    m = re.match(r"\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*(.*)", line)
    if m:
        dis[int(m.group(1), 16)] = m.group(2).strip()

LV = [("L1", "L1"), ("LFB", "L1"), ("L2", "L2"), ("L3", "L3"), ("Remote", "far"), ("RAM", "DRAM"), ("Local RAM", "DRAM"), ("PMEM", "DRAM"), ("I/O", "io"), ("Uncached", "io")]
def level(src):
    m = re.search(r"\|LVL ([^|]*)", src)
    if not m:
        return None
    s = m.group(1)
    if "hit" not in s and "Hit" not in s:
        return None
    for k, v in LV:
        if k in s:
            return v
    return "other"

per_ip, per_fn = {}, {}
nsamp = 0
KERNEL = 0x800000000000
def ibs_line(line):
    """perf script -F ip,weight,data_src prints the data source (hex, then
    its |OP ..|LVL ..| text), then the weight, then the ip last."""
    p = line.split()
    if len(p) < 3:
        return None
    try:
        ip = int(p[-1], 16); w = int(p[-2])
    except ValueError:
        return None
    return ip, w, " ".join(p[:-2])

for line in open(ibs_f):
    r = ibs_line(line)
    if r is None:
        continue
    ip, w, src = r
    if ip >= KERNEL:
        continue
    nsamp += 1
    d = per_ip.setdefault(ip, {"n": 0, "w": 0, "ld": 0, "lw": 0, "lv": {}})
    d["n"] += 1
    is_load = "|OP LOAD" in src
    if is_load:
        d["ld"] += 1; d["lw"] += w
        lv = level(src)
        if lv:
            d["lv"][lv] = d["lv"].get(lv, 0) + 1
    f = fn(ip)
    e = per_fn.setdefault(f, {"n": 0, "lw": 0, "ld": 0})
    e["n"] += 1
    if is_load:
        e["ld"] += 1; e["lw"] += w

stat = {}
for line in open(stat_f):
    p = line.strip().split(",")
    if len(p) >= 3 and p[0].replace(".", "").isdigit():
        stat[p[2]] = float(p[0])

print("# counters per tx (whole run / %d)" % nt)
for k, v in stat.items():
    print("  %-50s %10.1f" % (k, v / nt))
print("# ibs op samples: %d" % nsamp)
print("# functions by op samples (share of retired ops sampled), loads sampled, mean load latency (cycles)")
for f, e in sorted(per_fn.items(), key=lambda kv: -kv[1]["n"])[:20]:
    ml = e["lw"] / e["ld"] if e["ld"] else 0
    print("  %-28s %6.2f%%  loads %6d  lat %6.1f" % (f, 100.0 * e["n"] / max(nsamp, 1), e["ld"], ml))
print("# top %d instructions by summed load latency (the dependent-load costs), then by samples" % top)
rows = sorted(per_ip.items(), key=lambda kv: (-kv[1]["lw"], -kv[1]["n"]))[:top]
for ip, d in rows:
    ml = d["lw"] / d["ld"] if d["ld"] else 0
    mix = " ".join("%s:%d" % (k, v) for k, v in sorted(d["lv"].items(), key=lambda kv: -kv[1]))
    print("  %x %-22s n %5d loads %5d lat %6.1f sum %8d  %-24s %s" % (ip, fn(ip), d["n"], d["ld"], ml, d["lw"], mix, dis.get(ip, "?")))
def far(d):
    return sum(v for k, v in d["lv"].items() if k in ("L3", "DRAM", "far"))
print("# top %d instructions by loads served past L2 (L3, DRAM, remote)" % top)
for ip, d in sorted(per_ip.items(), key=lambda kv: (-far(kv[1]), -kv[1]["lw"]))[:top]:
    if not far(d):
        break
    ml = d["lw"] / d["ld"] if d["ld"] else 0
    mix = " ".join("%s:%d" % (k, v) for k, v in sorted(d["lv"].items(), key=lambda kv: -kv[1]))
    print("  %x %-22s loads %5d past-L2 %5d lat %6.1f  %-24s %s" % (ip, fn(ip), d["ld"], far(d), ml, mix, dis.get(ip, "?")))
mis = {}
for line in open(misp_f):
    p = line.split()
    if p:
        try:
            ip = int(p[-1], 16)
        except ValueError:
            continue
        if ip >= KERNEL:
            continue
        mis[ip] = mis.get(ip, 0) + 1
tot = sum(mis.values())
print("# mispredicting branches (samples, every 2000 mispredicts; skid: the branch is at or just before the ip)")
for ip, n in sorted(mis.items(), key=lambda kv: -kv[1])[:15]:
    print("  %x %-22s %6d %5.1f%%  %s" % (ip, fn(ip), n, 100.0 * n / max(tot, 1), dis.get(ip, "?")))
