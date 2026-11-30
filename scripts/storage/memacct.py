#!/usr/bin/env python3
# memacct.py: resident memory of the disk node by allocation (written for disk2: docs/REAL_STATE.md,
# "disk2 memory"). scripts/storage/stage100.sh runs it with ACCT=1.
#   python3 -I scripts/storage/memacct.py STRACE_DIR OUT_DIR [interval_s]
# STRACE_DIR holds strace -f -e trace=mmap,munmap,mremap output (one file, or
# strace -ff files); the node is every process whose cmdline names
# sx_validator_full. Every interval it reads each node process's smaps; every
# 6th time (and at exit) it also splits each VMA by the mmap regions inside
# it through /proc/PID/pagemap (present pages), writing OUT_DIR/snap-<t>.json:
# per region (seq, size, flags) the resident bytes, private summed over the
# processes and shared counted once, plus each process's totals.
import os, re, sys, json, time, glob, struct
SD, OUT = sys.argv[1], sys.argv[2]
IV = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
os.makedirs(OUT, exist_ok=True)
R = re.compile(r'^(?:\[pid\s+)?(\d+)\]?\s+(mmap|munmap|mremap)\((.*)\)\s+=\s+(0x[0-9a-f]+|-?\d+)')
def regions():
    regs = {}; seq = 0
    # the node's own trace: the largest file (the wrapper also traces
    # short "node --help" runs, whose addresses would collide)
    files = sorted(glob.glob(os.path.join(SD, '*')), key=lambda f: -os.path.getsize(f))[:1]
    for f in files:
        try: lines = open(f, errors='replace').read().splitlines()
        except OSError: continue
        for l in lines:
            m = R.match(l)
            if not m: continue
            pid, call, args, ret = m.groups()
            if not ret.startswith('0x'): continue
            a = [x.strip() for x in args.split(',')]
            if call == 'mmap':
                try: n = int(a[1], 0)
                except ValueError: continue
                addr = int(ret, 16); seq += 1
                regs[(addr, n)] = dict(seq=seq, pid=int(pid), size=n, flags=a[3], fd=a[4])
    return sorted(regs.items())
def node_pids():
    out = []
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try: c = open('/proc/%s/cmdline' % p, 'rb').read()
        except OSError: continue
        if b'sx_validator_full' in c: out.append(int(p))
    return sorted(out)
def smaps(pid):
    vm = []; cur = None
    try: f = open('/proc/%d/smaps' % pid)
    except OSError: return vm
    for l in f:
        if re.match(r'^[0-9a-f]+-[0-9a-f]+ ', l):
            s, e = l.split()[0].split('-'); cur = dict(s=int(s, 16), e=int(e, 16), name=l.split()[-1] if len(l.split()) > 5 else '')
            vm.append(cur)
        elif cur is not None:
            k, _, v = l.partition(':')
            if k in ('Rss', 'Pss', 'Shared_Clean', 'Shared_Dirty', 'Private_Clean', 'Private_Dirty', 'Anonymous'):
                cur[k] = int(v.split()[0]) * 1024
    return vm
def present(pid, s, e):
    # pages present in [s, e): pagemap bit 63
    n = 0
    try:
        with open('/proc/%d/pagemap' % pid, 'rb') as f:
            a = s
            while a < e:
                b = min(e, a + 4096 * 65536)
                f.seek(a // 4096 * 8); d = f.read((b - a) // 4096 * 8)
                for (v,) in struct.iter_unpack('<Q', d):
                    if v >> 63: n += 1
                a = b
    except OSError: pass
    return n * 4096
def snap(detail, t):
    regs = regions(); pids = node_pids()
    starts = [k[0] for k, _ in regs]
    tot = {}; per = {}
    for pid in pids:
        vm = smaps(pid)
        try: st = open('/proc/%d/stat' % pid).read().rsplit(')', 1)[1].split()
        except OSError: st = ['?', '0']
        tot[pid] = dict(ppid=int(st[1]), rss=sum(v.get('Rss', 0) for v in vm), pss=sum(v.get('Pss', 0) for v in vm),
                        priv=sum(v.get('Private_Clean', 0) + v.get('Private_Dirty', 0) for v in vm),
                        anon=sum(v.get('Anonymous', 0) for v in vm))
        if not detail: continue
        for v in vm:
            if v.get('Rss', 0) == 0: continue
            inside = [(k, r) for k, r in regs if k[0] < v['e'] and k[0] + k[1] > v['s']]
            shared = (v.get('Shared_Clean', 0) + v.get('Shared_Dirty', 0)) > 0 and 'MAP_SHARED' in ' '.join(r['flags'] for _, r in inside)
            # Pss / Rss: a page shared by n processes (copy on write after a
            # fork, or MAP_SHARED) counts 1/n in each, so the sum over the
            # processes is what the cgroup is charged
            w = v.get('Pss', 0) / v['Rss']
            if len(inside) == 1:
                parts = [(inside[0], v['Pss'])]
            elif not inside:
                parts = [((('vma', v['s'], v['e'] - v['s']), dict(seq=0, size=v['e'] - v['s'], flags=v['name'], fd='')), v['Rss'])]
            else:
                parts = [((k, r), w * present(pid, max(k[0], v['s']), min(k[0] + k[1], v['e']))) for k, r in inside]
            for (k, r), b in parts:
                key = '%d:%d' % (r['seq'], r['size'])
                e = per.setdefault(key, dict(seq=r['seq'], size=r['size'], flags=r['flags'], first_pid=r.get('pid'), pss=0, procs=0, by_pid={}))
                if b > 0: e['procs'] += 1; e['by_pid'][str(pid)] = int(b)
                e['pss'] += b
    out = dict(t=t, pids=pids, totals=tot, sum_rss=sum(x['rss'] for x in tot.values()), sum_pss=sum(x['pss'] for x in tot.values()))
    if detail: out['regions'] = sorted(per.values(), key=lambda e: -e['pss'])
    return out
t0 = time.time(); i = 0; best = 0; seen = False
with open(os.path.join(OUT, 'totals.jsonl'), 'a') as tl:
    while True:
        pids = node_pids()
        if not pids:
            if seen: break
            time.sleep(1); continue
        seen = True
        detail = (i % 3 == 0)
        s = snap(detail, round(time.time() - t0, 1))
        tl.write(json.dumps(dict(t=s['t'], n=len(s['pids']), sum_rss=s['sum_rss'], sum_pss=s['sum_pss'])) + '\n'); tl.flush()
        if detail:
            json.dump(s, open(os.path.join(OUT, 'snap-%06.0f.json' % s['t']), 'w'))
        i += 1; time.sleep(IV)
