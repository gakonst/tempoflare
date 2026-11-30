#!/usr/bin/env python3
# fwpd.py OUT [DUR_S] [IV_S]: the largest Private_Dirty (smaps_rollup, kB) any
# front worker of the tempolang node reaches during a run, sampled every IV_S
# (2) seconds. A front worker is a sx_validator_full process mapping its
# connections' request and answer buffers (node/rpc_fw.tl fw_ib and fw_ob:
# shared mappings of FW_IBT and FW_OBT bytes). Writes OUT.fwpd: "fw_private_dirty_max_kb N", "workers W".
# scripts/engine/xe_box.sh run fails a run over FWPD_MAX_KB (32 MiB): a front
# worker keeps only its buffers' few touched pages (4301f28f's huge pages on
# fw_ib once took 264 MB each).
import os, sys, time
out = sys.argv[1]; dur = float(sys.argv[2]) if len(sys.argv) > 2 else 900
iv = float(sys.argv[3]) if len(sys.argv) > 3 else 2
FW_IBT = 2147483648
FW_OBT = 134217728          # and fw_ob: r3's 2 GiB pool alone is not a front worker
def node_pids():
    r = []
    for d in os.listdir('/proc'):
        if not d.isdigit(): continue
        try: e = os.readlink('/proc/%s/exe' % d)
        except Exception: continue
        if 'sx_validator_full' in e: r.append(d)
    return r
def is_front(p):
    ib = ob = False
    try:
        for l in open('/proc/%s/maps' % p):
            a = l.split()
            s, e = (int(x, 16) for x in a[0].split('-'))
            if a[1].startswith('rw-s'):
                ib = ib or e - s == FW_IBT
                ob = ob or e - s == FW_OBT
    except Exception: pass
    return ib and ob
def pdirty(p):
    try:
        for l in open('/proc/%s/smaps_rollup' % p):
            if l.startswith('Private_Dirty:'): return int(l.split()[1])
    except Exception: pass
    return 0
mx = 0; seen = set(); t_end = time.time() + dur
while time.time() < t_end and not os.path.exists(out + '.fwpd.stop'):
    for p in node_pids():
        if p in seen or is_front(p):
            seen.add(p); mx = max(mx, pdirty(p))
    with open(out + '.fwpd', 'w') as f:
        f.write('fw_private_dirty_max_kb %d\nworkers %d\n' % (mx, len(seen)))
    time.sleep(iv)
