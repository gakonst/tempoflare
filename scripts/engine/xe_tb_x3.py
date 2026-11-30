#!/usr/bin/env python3
# xe_tb_x3.py FILE: patch a copy of src-tl/xe/xe_x3.tl for scripts/engine/xe_tb.sh's
# node mode (docs/engine/xe_tigerbeetle.md): TL_XE3_KB=W replaces the TL_XE=3
# kernel loop's own prefetch (each candidate's state 8 ahead, its record 24
# ahead, the ring 8 ahead) with TigerBeetle's prefetch phase: at every W-th
# candidate, the next W candidates' records, then their state cells, then the
# ring slots they mark with the seen cells of the hashes those hold, before
# the first of them runs. TL_XE3_KB unset or 0 is the loop as it is. Only the
# prefetches differ: results, state and chains are the same. Exits 1 when an
# anchor no longer matches (update the patch with xe_x3.tl).
import sys

p = sys.argv[1]
s = open(p).read()


def sub(old, new):
    global s
    if s.count(old) != 1:
        sys.stderr.write("xe_tb_x3: anchor not found once: %r\n" % old[:80])
        sys.exit(1)
    s = s.replace(old, new)


sub('var x3_k4: [u8; 16] = "TL_XE3_R3E_N=";\n',
    'var x3_k4: [u8; 16] = "TL_XE3_R3E_N=";\n'
    'var x3_k5: [u8; 16] = "TL_XE3_KB=";\n'
    'var x3_kbw: u64;                   // TL_XE3_KB: candidates a prefetch phase covers, 0 the loop\'s own prefetch\n')
sub('''    x3_r3n = xe_getenv(bufaddr(x3_k4), 13);
''', '''    x3_r3n = xe_getenv(bufaddr(x3_k4), 13);
    x3_kbw = xe_getenv(bufaddr(x3_k5), 10);
    if x3_kbw > PR_MAXTX {
        x3_kbw = PR_MAXTX;
    }
''')
sub('''fn x3_init() -> u64 {
''', '''// TigerBeetle's prefetch phase over candidates j .. j + x3_kbw - 1 of nc:
// their records' lines, then the state cells they name, then the ring
// slots from p on that they mark, with the seen cells of the hashes the
// slots hold.
@span(mm, XE_BYTES) fn x3_kbpf(mm: u64, j: u64, nc: u64, p: u64) -> u64 {
    let e = wadd(j, x3_kbw);
    if e > nc {
        e = nc;
    }
    let k = j;
    while k < e && k < PR_MAXTX fuel PR_MAXTX {
        if x3_cand[k] < PR_MAXTX {
            xe_pf_rec(x3_rec(x3_cand[k]));
        }
        k = k + 1;
    }
    k = j;
    while k < e && k < PR_MAXTX fuel PR_MAXTX {
        if x3_cand[k] < PR_MAXTX {
            xe_pf_tx(mm, x3_rec(x3_cand[k]));
        }
        k = k + 1;
    }
    let q = p;
    k = j;
    while k < e && k < PR_MAXTX && q < XE_RN fuel PR_MAXTX {
        xe_pf_ring(mm, q);
        q = q + 1;
        if q >= XE_RN {
            q = 0;
        }
        k = k + 1;
    }
    return 0;
}

fn x3_init() -> u64 {
''')
sub('''            let j1 = wadd(j, 8);
            if j1 < nc && j1 < PR_MAXTX && x3_cand[j1] < PR_MAXTX {
                xe_pf_tx(mm, x3_rec(x3_cand[j1]));
            }
            let j2 = wadd(j, 24);
            if j2 < nc && j2 < PR_MAXTX && x3_cand[j2] < PR_MAXTX {
                xe_pf_rec(x3_rec(x3_cand[j2]));
            }
            let p = load64(xe_misc() + XM_PTR);
            if p >= XE_RN {
                rt_fatal(92);
                return 0;
            }
            let pq = p + 8;
            if pq >= XE_RN {
                pq = pq - XE_RN;
            }
            if pq < XE_RN {
                xe_pf_ring(mm, pq);
            }
''', '''            let p = load64(xe_misc() + XM_PTR);
            if p >= XE_RN {
                rt_fatal(92);
                return 0;
            }
            if x3_kbw == 0 {
                let j1 = wadd(j, 8);
                if j1 < nc && j1 < PR_MAXTX && x3_cand[j1] < PR_MAXTX {
                    xe_pf_tx(mm, x3_rec(x3_cand[j1]));
                }
                let j2 = wadd(j, 24);
                if j2 < nc && j2 < PR_MAXTX && x3_cand[j2] < PR_MAXTX {
                    xe_pf_rec(x3_rec(x3_cand[j2]));
                }
                let pq = p + 8;
                if pq >= XE_RN {
                    pq = pq - XE_RN;
                }
                if pq < XE_RN {
                    xe_pf_ring(mm, pq);
                }
            } else if j % x3_kbw == 0 {
                x3_kbpf(mm, j, nc, p);
            }
''')
open(p, 'w').write(s)
