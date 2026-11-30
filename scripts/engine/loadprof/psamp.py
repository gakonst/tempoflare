#!/usr/bin/env python3
# psamp.py OUT [DUR_S] [IV_S]: /proc sampler of the tempolang node's process tree
# (every process whose exe is sx_validator_full): every 1 s each thread's
# state/utime/stime/minflt/majflt/syscall, each process's ppid/start/RSS;
# every IV_S (0.01) the serial thread's (the validator's main thread) state,
# utime, stime, wchan and syscall line (nr and user sp, pc when blocked).
# Re-finds the validator when it exits. Writes OUT.tree.jsonl, OUT.serial.txt.
import os, sys, time, json
out = sys.argv[1]; dur = float(sys.argv[2]) if len(sys.argv) > 2 else 600
iv = float(sys.argv[3]) if len(sys.argv) > 3 else 0.01
def rd(p):
    try:
        with open(p, 'rb') as f: return f.read().decode('latin1')
    except Exception: return None
def node_pids():
    r = []
    for d in os.listdir('/proc'):
        if not d.isdigit(): continue
        try: e = os.readlink('/proc/%s/exe' % d)
        except Exception: continue
        if 'sx_validator_full' in e: r.append(int(d))
    return r
def parse_stat(s):
    i = s.rfind(')'); return s[s.find('(') + 1:i], s[i + 2:].split()
def find_main():
    st = {}
    for p in node_pids():
        s = rd('/proc/%d/stat' % p)
        if s: st[p] = parse_stat(s)
    roots = [p for p in st if int(st[p][1][1]) not in st]
    return min(roots) if roots else None
t_end = time.time() + dur
tf = open(out + '.tree.jsonl', 'w'); sf = open(out + '.serial.txt', 'w')
while time.time() < t_end:
    main = find_main()
    if main is None:
        time.sleep(0.2); continue
    sf.write('# main %d %.3f\n' % (main, time.time()))
    nxt = 0
    while time.time() < t_end:
        now = time.time()
        if not os.path.exists('/proc/%d' % main): break
        if now >= nxt:
            nxt = now + 1.0
            snap = {'t': round(now, 3), 'main': main, 'p': []}
            for p in node_pids():
                s = rd('/proc/%d/stat' % p)
                if not s: continue
                comm, f = parse_stat(s)
                th = []
                try: tids = os.listdir('/proc/%d/task' % p)
                except Exception: tids = []
                for t in tids:
                    ts = rd('/proc/%d/task/%s/stat' % (p, t))
                    if not ts: continue
                    c2, g = parse_stat(ts)
                    sc = rd('/proc/%d/task/%s/syscall' % (p, t)) or ''
                    th.append([int(t), g[0], int(g[11]), int(g[12]), int(g[7]), int(g[9]), sc.strip()[:120]])
                snap['p'].append({'pid': p, 'ppid': int(f[1]), 'start': int(f[19]), 'rss': int(f[21]) * 4096, 'th': th})
            tf.write(json.dumps(snap) + '\n'); tf.flush()
        st = rd('/proc/%d/task/%d/stat' % (main, main))
        wc = rd('/proc/%d/task/%d/wchan' % (main, main)) or ''
        sc = rd('/proc/%d/task/%d/syscall' % (main, main)) or ''
        if st:
            comm, f = parse_stat(st)
            sf.write('%.3f %s %s %s %s %s\n' % (time.time(), f[0], f[11], f[12], wc.strip() or '-', sc.strip().replace(' ', ',')))
        time.sleep(iv)
tf.close(); sf.close()
