// xe_topo.tl: the xe engine's process topology (prefix xn_): which
// processes the node runs, on which CPU, and how they start, hand work to
// each other and stop. tl0 has no threads, so every core's work is a
// long-lived process forked once at startup and pinned to one CPU; they
// talk only through shared memory mapped before the forks (rings, arenas
// and barriers of src-tl/xe/xe_ring.tl, and this file's control page,
// counters and shard pool), every shared word with one writer.
//
// Roles. Each process has one role: a kind and its index among that kind.
//   L  leader: block building, the order of blocks, the shard pool's driver
//   S  shard k: phase A of the parallel scheduler on its stripe, phase B
//      merge of the credit deltas it owns (docs/engine/xe_parallel.md)
//   A  admission: front workers' records in, slot refs to L out
//   Z  sealer / finalizer: sealed blocks in order
//   F  front worker i: RPC bytes in, decoded records to A
//   R  r3 root worker j: hashing at the block's close
//   P  persister: the cold tier's writes
// (codes 8..15 are free for more). L, S and A are hot: each spins on its
// rings and needs a core of its own. F (waits on the network), Z, R and P
// are cold: they sleep on a futex (or in the kernel) between bursts, never
// spin, and may share a core with each other, never with a hot role.
// Role ids run 1..XN_RMAX - 1 by kind in the order above (L is id 1, the
// shards are contiguous, so a barrier over them is role0 + k); 0 is the
// supervisor, which has no role.
//
// The table comes from XE_TOPO in the environment, else the default
//   L:0 S:1,2,3 A:4 Z:5 P:5 R:5,6,7 F:6,7
// for CPUS=0-7 on the bench box (EPYC 9254: CPUs 0-5 are CCD0, 6-11 CCD1):
// the per-block chain L -> S x3 (command, two barriers, merge) and A -> L
// stay inside CCD0 (a line moves in ~15-40 ns there, ~100-200 ns across);
// the front workers, whose rings to A carry batches of 64-256 records (one
// line transfer per batch, not per record), take the far CCD; the cold
// roles fill CPU 5 and share 6-7 with F. A list item is a CPU or a range
// a-b; one item per process of that kind.
//
// Pinning: when a CPU of the table is not among the CPUs this process may
// run on (a small Hand), the role takes allowed CPU (cpu mod n): the table
// is folded, xn_folded says so, and once two roles share a CPU where one
// is hot (xn_crowded) every wait spins a few polls only and then sleeps on
// its futex, so nothing spins against a process it waits for.
//
// Rings: xn_qnew makes a ring like xq_new and adds XQ_O_NT (or
// xn_set_xopt's options) when its two ends are pinned behind different L3
// caches (xn_cross, from
// sysfs at xn_init: CPUs 0-5 vs 6-11 on the bench box). The shard pool
// (xn_pool) has the phase-A barrier and the shards' credit-delta rings;
// xn_pool_ws adds one write-set ring per shard to L (xe_st.tl's XS_SLE
// slots, taken with xw_take).
//
// Startup (xn_init, then the caller maps its rings with the role ids, then
// xn_start): everything shared is mapped before the first fork; each role
// is forked exactly once, sets PR_SET_PDEATHSIG (it dies with the
// supervisor), pins itself, sets its role in xe_ring.tl's MADV_WIPEONFORK
// page (xq_set_role), prefaults its own page tables over the shared
// memory (xe_mem.tl xm_attach: fork does not copy a shared mapping's page
// tables, so an unattached child faults on every first touch) and waits
// for every sibling to be up. xn_start
// returns its role id in each child, 0 in the parent, which becomes the
// supervisor (xn_supervise) rather than L: it holds no role, sleeps, reaps
// every child with wait4 and, when one exits before L asked for the stop
// (any status) or fails after it, kills and reaps every other role and
// returns XN_DEAD naming the dead role. L stays a pinned hot loop with no
// syscalls for supervision, a dead L is caught like any other role, and
// with every role the supervisor's child, PR_SET_PDEATHSIG takes the whole
// topology down if the supervisor itself dies.
//
// Tokens never cross a process: rings carry plain ids (block numbers,
// slot refs, byte offsets, ring ids) and each process mints its own
// tokens from them after its fork (docs/TYPESTATE.md): XnMe (the role,
// until fork), xe_ring.tl's endpoints, and the shard pool's XnEpoch (a
// shard's block) and XnBlock (L's block). A token's value carries its
// role; a step in a process of another role halts (XN_HALT) naming the pid
// and the call site.

@deterministic;

const XN_HALT = 96;       // a topology call in the wrong process, or a bad table
const XN_DEAD = 97;       // the supervisor stopped the topology: a role died

const XN_RMAX = 64;       // role ids 0..63 (0: the supervisor)
const XN_KMAX = 16;       // kind codes 0..15
const XN_SMAX = 16;       // shards
const XN_CPUMAX = 1024;

enum XnRole {
    Lead = 1,
    Shard,
    Adm,
    Seal,
    Front,
    Root,
    Persist,
}

// The shared mapping: the control page, one counter block per role, the
// shard pool's lines.
const XN_C_STOP = 0;      // L: nonzero once L asked every role to stop
const XN_C_GO = 64;       // the supervisor: 1 once every role is up
const XN_C_DEAD = 128;    // the supervisor: the id of the role that died
const XN_C_N = 192;       // roles (read-only after xn_init)
const XN_CB = 4096;       // counter blocks
const XN_CW = 1024;       // bytes per role's block, written only by that role
const XN_POOL = 69632;    // XN_CB + XN_RMAX * XN_CW
const XN_SHB = 77824;     // XN_POOL + 128 * (XN_SMAX + 2) rounded up to 4 KiB

// A role's counter block (only that role writes it).
const XN_W_PID = 0;
const XN_W_CPU = 8;       // the CPU it pinned itself to
const XN_W_READY = 16;
const XN_W_STATE = 24;    // 1 running, 2 left (xn_leave)
const XN_W_BUSY = 32;     // ns between xn_busy0 and xn_busy1
const XN_W_IDLE = 40;     // polls that found nothing
const XN_W_FWAIT = 48;    // futex waits
const XN_W_FTMO = 56;     // of which timed out (the backstop)
const XN_W_WAKE = 64;     // futex wakes sent
const XN_W_T0 = 72;       // monotonic ns at start
const XN_W_T1 = 80;       // and at xn_leave
const XN_W_CPUNS = 88;    // process CPU time at xn_leave
const XN_W_PIN = 96;      // sched_setaffinity's result (0, or a negative errno)
const XN_W_RING = 256;    // XN_NRS slots of (ring tag, entries)
const XN_NRS = 24;
const XN_W_USER = 768;    // XN_NUSER words of the role's own results
const XN_NUSER = 32;

// The shard pool: L's command line, then one line per shard, then L's own.
//   command @0 gen | @8 block | @16 refs base (an id: offset or ring index)
//           @24 n | @32 kind (0 run, 1 stop)
//   shard k @XN_PL + 128 k: done gen @0 | phase-A gen @8 | sleeping @64
//   L       @XN_PLL: sleeping @0
const XN_PL = 128;
const XN_PLL = 2176;      // XN_PL + 128 * XN_SMAX
const XN_TMO = 200000;    // futex timeout backstop, ns
const XN_PMAX = 65536;    // polls a hot wait spins before it sleeps

var xn_klet: [u8; 16] = "?LSAZFRP????????";
var xn_dflt: [u8; 48] = "L:0 S:1,2,3 A:4 Z:5 P:5 R:5,6,7 F:6,7";
var xn_envk: [u8; 8] = "XE_TOPO=";

// The role table (private, the same in every process: filled before the forks).
@range(64) var xn_nrole: u64;           // roles 1..xn_nrole
var xn_ntot: u64;            // roles parsed so far
var xn_kind: [u64; 64];
var xn_idx: [u64; 64];
var xn_cpu: [u64; 64];                  // asked
var xn_pcpu: [u64; 64];                 // pinned (folded when not allowed)
var xn_kn: [u64; 16];                   // roles per kind
var xn_k0: [u64; 16];                   // first role id of each kind
var xn_kc: [u64; 1024];                 // kind * 64 + k: CPUs as parsed
var xn_folded: u64;
var xn_crowded: u64;
var xn_ncpu: u64;                       // CPUs allowed at xn_init
var xn_specb: [u8; 256];
@range(256) var xn_specn: u64;
var xn_envb: [u8; 32768];

var xn_sh0: u64;                        // the shared mapping (xn_init)
var xn_spid: u64;                       // the supervisor's pid
var xn_started: u64;
var xn_opid: u64;                       // the process whose children xn_pid names

var xn_m_bad: [u8; 24] = "\nxe_topo: bad table at ";
var xn_m_role: [u8; 40] = "\nxe_topo: a call outside its role: pid ";
var xn_m_dead: [u8; 24] = "\nxe_topo: role ";
var xn_m_fold: [u8; 32] = "xe_topo: pin folded onto ";

// ---- the shared mapping ----

@span(return, XN_SHB) fn xn_sh() -> u64 {
    if xn_sh0 == 0 {
        exit(XN_HALT);
    }
    return xn_sh0;
}

// sh[i..i + 8) as a u64, and its store, checked against the mapping.
@halts("unreviewed") fn xn_r(i: u64) -> u64 {
    if i > XN_SHB - 8 {
        exit(XN_HALT);
        return 0;
    }
    return load64(xn_sh() + i);
}

@halts("unreviewed") fn xn_w(i: u64, v: u64) -> u64 {
    if i > XN_SHB - 8 {
        exit(XN_HALT);
        return 0;
    }
    store64(xn_sh() + i, v);
    return 0;
}

@span(return, 8) fn xn_wp(i: u64) -> u64 {
    if i > XN_SHB - 8 {
        exit(XN_HALT);
    }
    return xn_sh() + i;
}

// Role r's counter word k.
@total fn xn_cbo(r: u64, k: u64) -> u64 {
    return XN_CB + (r % XN_RMAX) * XN_CW + (k % XN_CW);
}

// ---- output ----


@total fn xn_name(r: u64) -> u64 {
    put(xn_klet[xn_kind[r % XN_RMAX] % XN_KMAX]);
    put_num(xn_idx[r % XN_RMAX]);
    return 0;
}

// ---- the role table ----

@total fn xn_kof(c: u64) -> u64 {
    let k = 1;
    while k < XN_KMAX fuel 16 {
        if xn_klet[k] == c && c != '?' {
            return k;
        }
        k = k + 1;
    }
    return 0;
}

// 1 for the kinds that spin (L, S, A).
@total fn xn_hot(kind: XnRole) -> u64 {
    if kind == XnRole.Lead || kind == XnRole.Shard || kind == XnRole.Adm {
        return 1;
    }
    return 0;
}

@total fn xn_bad(at: u64) -> u64 {
    flush();
    let i = 0;
    while i < 24 fuel 24 {
        let c = xn_m_bad[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    put_num(at);
    put(':');
    put(' ');
    i = 0;
    while i < xn_specn && i < 256 fuel 256 {
        put(xn_specb[i]);
        i = i + 1;
    }
    put(10);
    flush();
    return 1;
}

// A digit's value, 10 for any other byte.
@total fn xn_dval(c: u64) -> u64 {
    if c < '0' {
        return 10;
    }
    if c > '9' {
        return 10;
    }
    return c - '0';
}

// Role CPUs a..b of kind into the lists; 0, or 1 when the table is full.
@total fn xn_emit(kind: u64, a: u64, b: u64) -> u64 {
    let x = a;
    while x <= b && x < XN_CPUMAX fuel 1024 {
        let t = xn_ntot;
        if t >= XN_RMAX - 1 {
            return 1;
        }
        let kk = kind % XN_KMAX;
        let m = xn_kn[kk];
        if m >= XN_RMAX - 1 {
            return 1;
        }
        xn_ntot = t + 1;
        xn_kc[kk * XN_RMAX + m] = x;
        xn_kn[kk] = m + 1;
        x = x + 1;
    }
    return 0;
}

// Parse xn_specb[0..xn_specn) into per-kind CPU lists (xn_kn, xn_kc):
// groups K:items separated by spaces or ';', items a CPU or a range a-b
// separated by ','. 0, or 1 after a message naming the offset.
@total fn xn_parse() -> u64 {
    let k = 0;
    while k < XN_KMAX fuel 16 {
        xn_kn[k] = 0;
        k = k + 1;
    }
    xn_ntot = 0;
    // st: 0 before a group, 1 after its letter, 2 before an item, 3 in a,
    // 4 after '-', 5 in b
    let st = 0;
    let kind = 0;
    let a = 0;
    let b = 0;
    let i = 0;
    while i <= xn_specn && i < 257 fuel 257 {
        let c = 0;
        if i < xn_specn && i < 256 {
            c = xn_specb[i];
        }
        let sep = c == ' ' || c == ';' || c == 0;
        let d = xn_dval(c);
        if st == 0 {
            if sep == 0 {
                kind = xn_kof(c);
                if kind == 0 || xn_kn[kind % XN_KMAX] != 0 {
                    return xn_bad(i);
                }
                st = 1;
            }
        } else if st == 1 {
            if c != ':' {
                return xn_bad(i);
            }
            st = 2;
        } else if st == 2 || st == 4 {
            if d >= 10 {
                return xn_bad(i);
            }
            if st == 2 {
                a = d;
                st = 3;
            } else {
                b = d;
                st = 5;
            }
        } else {
            if d < 10 {
                if st == 3 {
                    if a >= XN_CPUMAX {
                        return xn_bad(i);
                    }
                    a = a * 10 + d;
                } else {
                    if b >= XN_CPUMAX {
                        return xn_bad(i);
                    }
                    b = b * 10 + d;
                }
            } else if c == '-' && st == 3 {
                st = 4;
            } else if c == ',' || sep == 1 {
                if st == 3 {
                    b = a;
                }
                if a >= XN_CPUMAX || b >= XN_CPUMAX || b < a || xn_emit(kind, a, b) != 0 {
                    return xn_bad(i);
                }
                st = 2;
                if sep == 1 {
                    st = 0;
                }
            } else {
                return xn_bad(i);
            }
        }
        i = i + 1;
    }
    if st != 0 || xn_kn[XnRole.Lead] != 1 || xn_kn[XnRole.Shard] > XN_SMAX {
        return xn_bad(xn_specn);
    }
    return 0;
}

var xn_m_hot: [u8; 40] = "\nxe_topo: bad table: a hot role shares ";

// Roles a and b asked for one CPU, and one of them spins.
@total fn xn_bad_hot(a: u64, b: u64) -> u64 {
    flush();
    let i = 0;
    while i < 40 fuel 40 {
        let c = xn_m_hot[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    put('c'); put('p'); put('u'); put(' ');
    put_num(xn_cpu[a % XN_RMAX]);
    put(':'); put(' ');
    xn_name(a);
    put(' ');
    xn_name(b);
    put(10);
    flush();
    return 1;
}

// Role ids by kind (L first), each hot role's CPU its own, and the pinned
// CPU of each (folded when not allowed). 0, or 1 after a message.
@total fn xn_assign() -> u64 {
    let r = 1;
    let kind = 1;
    while kind < XN_KMAX fuel 16 {
        xn_k0[kind] = r;
        let k = 0;
        while k < xn_kn[kind] && k < XN_RMAX fuel 64 {
            if r >= XN_RMAX {
                return xn_bad(r);
            }
            xn_kind[r] = kind;
            xn_idx[r] = k;
            xn_cpu[r] = xn_kc[kind * XN_RMAX + k];
            r = r + 1;
            k = k + 1;
        }
        kind = kind + 1;
    }
    xn_nrole = r - 1;
    // a hot role's CPU is nobody else's
    let a = 1;
    while a <= xn_nrole && a < XN_RMAX fuel 64 {
        let b = a + 1;
        while b <= xn_nrole && b < XN_RMAX fuel 64 {
            if xn_cpu[a] == xn_cpu[b] && (xn_hot(XnRole(xn_kind[a])) == 1 || xn_hot(XnRole(xn_kind[b])) == 1) {
                return xn_bad_hot(a, b);
            }
            b = b + 1;
        }
        a = a + 1;
    }
    // pin: the asked CPU when allowed, else allowed CPU (cpu mod n)
    xn_ncpu = xo_allowed();
    xn_folded = 0;
    xn_crowded = 0;
    a = 1;
    while a <= xn_nrole && a < XN_RMAX fuel 64 {
        let c = xn_cpu[a];
        if xn_ncpu == 0 {
            xn_pcpu[a] = c;
        } else if xo_cpu_ok(c) == 1 {
            xn_pcpu[a] = c;
        } else {
            xn_pcpu[a] = xo_cpu_nth(c % xn_ncpu);
            xn_folded = 1;
        }
        xn_l3[a] = xo_l3id(xn_pcpu[a]);
        a = a + 1;
    }
    a = 1;
    while a <= xn_nrole && a < XN_RMAX fuel 64 {
        let b = a + 1;
        while b <= xn_nrole && b < XN_RMAX fuel 64 {
            if xn_pcpu[a] == xn_pcpu[b] && (xn_hot(XnRole(xn_kind[a])) == 1 || xn_hot(XnRole(xn_kind[b])) == 1) {
                xn_crowded = 1;
            }
            b = b + 1;
        }
        a = a + 1;
    }
    return 0;
}

// XE_TOPO's value from the environment into xn_specb; 0 when unset.
@total fn xn_env() -> u64 {
    let n = xo_environ(bufaddr(xn_envb), 32768);
    // m: bytes of "XE_TOPO=" matched at the current entry's start (9: a
    // mismatch, skip to the next entry; 8: copying the value)
    let m = 0;
    let v = 0;
    let i = 0;
    while i < n && i < 32768 fuel 32768 {
        let c = xn_envb[i];
        if m == 8 {
            if c == 0 {
                xn_specn = v;
                return 1;
            }
            if v < 255 {
                xn_specb[v] = c;
                v = v + 1;
            }
        } else if c == 0 {
            m = 0;
        } else if m < 8 {
            if c == xn_envk[m] {
                m = m + 1;
            } else {
                m = 9;
            }
        }
        i = i + 1;
    }
    if m == 8 {
        xn_specn = v;
        return 1;
    }
    return 0;
}

// The table's text: byte i of a caller's spec (tests build one this way).
@total fn xn_spec_put(i: u64, c: u64) -> u64 {
    if i < 255 {
        xn_specb[i] = c & 255;
        xn_specn = i + 1;
    }
    return 0;
}

@total fn xn_spec_default() -> u64 {
    let i = 0;
    while i < 48 && xn_dflt[i] != 0 fuel 48 {
        xn_specb[i] = xn_dflt[i];
        i = i + 1;
    }
    xn_specn = i;
    return 0;
}

// The table (a spec set by xn_spec_put, else XE_TOPO, else the default),
// and the shared mapping. Before any fork; 0, or 1 when the table is bad
// (a message says where).
fn xn_init() -> u64 {
    if xn_sh0 != 0 {
        return 1;
    }
    if xn_specn == 0 {
        if xn_env() == 0 {
            xn_spec_default();
        }
    }
    if xn_parse() != 0 {
        return 1;
    }
    if xn_assign() != 0 {
        return 1;
    }
    xo_jit_init();
    xq_roleinit();
    xn_sh0 = xo_map(XN_SHB, XO_POP);
    xn_w(XN_C_N, xn_nrole);
    if xn_folded == 1 {
        let i = 0;
        while i < 32 fuel 32 {
            let c = xn_m_fold[i];
            if c == 0 {
                break;
            }
            put(c);
            i = i + 1;
        }
        put_num(xn_ncpu);
        put(' '); put('C'); put('P'); put('U'); put('s');
        if xn_crowded == 1 {
            put(' '); put('(');  put('c'); put('r'); put('o'); put('w'); put('d'); put('e'); put('d'); put(')');
        }
        put(10);
        flush();
    }
    return 0;
}

// ---- the table, read ----

@total fn xn_roles() -> u64 { return xn_nrole; }
@total fn xn_count(kind: XnRole) -> u64 { return xn_kn[kind % XN_KMAX]; }
// Role id of the k-th role of kind (0 when there is none).
@total fn xn_rid(kind: XnRole, k: u64) -> u64 {
    if k >= xn_kn[kind % XN_KMAX] {
        return 0;
    }
    return (xn_k0[kind % XN_KMAX] % XN_RMAX + k % XN_RMAX) % XN_RMAX;
}
@total fn xn_kind_of(r: u64) -> XnRole { return XnRole(xn_kind[r % XN_RMAX]); }
@total fn xn_index_of(r: u64) -> u64 { return xn_idx[r % XN_RMAX]; }
@total fn xn_cpu_of(r: u64) -> u64 { return xn_pcpu[r % XN_RMAX]; }
@total fn xn_is_folded() -> u64 { return xn_folded; }
@total fn xn_is_crowded() -> u64 { return xn_crowded; }

// Polls before a wait sleeps: a hot role spins (with pause) unless the
// table is crowded; a cold role sleeps at once.
@total fn xn_polls(r: u64) -> u64 {
    if xn_hot(XnRole(xn_kind[r % XN_RMAX])) == 0 {
        return 0;
    }
    if xn_crowded == 1 {
        return 16;
    }
    return XN_PMAX;
}


// ---- the role's token ----

// The process's role, a fact of the process (MADV_WIPEONFORK: a fork's
// child starts with none). Every role step takes one; xn_me mints it after
// reading the role xn_start set, and halts in a process with no role.
unit XnMe = xn_me until fork;

// A topology call in a process whose role does not allow it: a message
// naming the pid, its role and the call site, then exit XN_HALT.
@halts("halt primitive: stops the process") fn xn_wrong(r: u64, site: u64) -> ! {
    flush();
    let i = 0;
    while i < 40 fuel 40 {
        let c = xn_m_role[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    put_num(xo_getpid());
    put(' '); put('r'); put('o'); put('l'); put('e'); put(' ');
    if r == 0 || r > xn_nrole {
        put('-');
    } else {
        xn_name(r);
    }
    put(' '); put('s'); put('i'); put('t'); put('e'); put(' ');
    put_num(site);
    put(10);
    flush();
    exit(XN_HALT);
    return 0;
}

@insns(27)  // target: one load of the role word + a range check (~10)
@halts("unreviewed") fn xn_me(site: u64) -> XnMe {
    let r = xq_role();
    if r == 0 || r > xn_nrole {
        xn_wrong(r, site);
        return 0;
    }
    return 1;
}

// The calling process's role id, halting unless it is of kind (site names
// the caller).
@halts("unreviewed") fn xn_need(kind: XnRole, site: u64) -> u64 {
    let r = xq_role();
    if r == 0 || r > xn_nrole || xn_kind[r % XN_RMAX] != kind {
        xn_wrong(r, site);
        return 0;
    }
    return r;
}

// ---- the children (the supervisor's pid table) ----
//
// Each role's pid waits in xn_pid[r] from its fork until the supervisor
// reaps it (xn_reaped) or kills and reaps it (xn_kill); a role's copy of
// the table names its siblings and is forgotten right after its fork
// (xn_not_ours). Every exit of code that reaches the table goes through
// xn_exit, which kills and reaps whatever the table still holds in the
// supervisor, so no role outlives it even without its death signal.
session XnChild {
    -> XnLive by xn_live;
    XnLive -> by xn_park;
    -> XnLive by xn_unpark;
    XnLive -> by xn_reaped;
    XnLive -> by xn_kill;
    XnLive -> by xn_not_ours;
    parks xn_pid;
    drain xn_exit;
    callers;
    outlives;
}
var xn_pid: [u64; XN_RMAX];
@halts("unreviewed") fn xn_live(p: u64) -> XnLive { return p; }
@total fn xn_park(r: u64, c: XnLive) -> u64 { xn_pid[r % XN_RMAX] = c; xn_opid = xo_getpid(); return 0; }
@total fn xn_unpark(r: u64) -> XnLive { let c = xn_pid[r % XN_RMAX]; xn_pid[r % XN_RMAX] = 0; return c; }
@total fn xn_reaped(c: XnLive) -> u64 { return 0; }
@total fn xn_kill(c: XnLive) -> u64 { let p = c | 0; xo_kill(p, 9); xo_wait4(p, 0); return 0; }
@total fn xn_not_ours(c: XnLive) -> u64 { return 0; }

// The drain: every exit of the supervisor's code, and of each role (whose
// copy holds nothing), goes through here.
@halts("halt primitive: stops the process") fn xn_exit(code: u64) -> ! {
    let own = xn_opid == xo_getpid();
    let r = 0;
    while r < XN_RMAX fuel 64 {
        let c = xn_unpark(r);
        if c != 0 {
            if own {
                xn_kill(c);
            } else {
                xn_not_ours(c);
            }
        }
        r = r + 1;
    }
    return xo_exit(code);
}

// ---- startup ----

// Role r's life from its fork to its entry: forget the siblings, die with
// the supervisor, pin, take the role, report, wait for every sibling.
fn xn_child(r: u64) -> u64 {
    let w = 0;
    while w < XN_RMAX fuel 64 {
        let c = xn_unpark(w);
        if c != 0 {
            xn_not_ours(c);
        }
        w = w + 1;
    }
    xo_pdeath(xn_spid);
    let cpu = xn_pcpu[r % XN_RMAX];
    let pr = 0;
    if cpu < XN_CPUMAX {
        pr = xo_pin(cpu);
    }
    xq_set_role(r);
    // this process's own page tables over the shared memory it uses (fork
    // does not copy a shared mapping's): the control page, and the
    // xe_mem.tl regions of its mask, so its hot loop takes no minor fault
    xo_populate(xn_sh(), XN_SHB);
    if xm_base != 0 {
        let m = xn_am[r % XN_RMAX];
        if m == 0 {
            m = 4294967295;
        }
        xm_attach(m);
    }
    xn_w(xn_cbo(r, XN_W_PID), xo_getpid());
    xn_w(xn_cbo(r, XN_W_CPU), cpu);
    xn_w(xn_cbo(r, XN_W_PIN), pr);
    xn_w(xn_cbo(r, XN_W_STATE), 1);
    xn_w(xn_cbo(r, XN_W_READY), 1);
    let i = 0;
    while xn_r(XN_C_GO) == 0 && i < 1099511627776 fuel 1099511627776 {
        xo_wait(xn_wp(XN_C_GO), 0, 1000000);
        i = i + 1;
    }
    xn_w(xn_cbo(r, XN_W_T0), xo_now());
    return r;
}

// The xe_mem.tl regions role r attaches after its fork (bit id; 0, the
// default: every planned region). Before xn_start.
var xn_am: [u64; 64];
@total fn xn_mem(r: u64, mask: u64) -> u64 {
    xn_am[r % XN_RMAX] = mask;
    return 0;
}

// Fork every role once (xn_init first, and every ring and barrier the
// roles use mapped by now). In each child: its role id, pinned, with its
// role set and every sibling up. In the parent: 0; it is the supervisor
// (xn_supervise next).
fn xn_start() -> u64 {
    if xn_sh0 == 0 || xn_started != 0 {
        return xn_exit(XN_HALT);
    }
    xn_started = 1;
    xn_spid = xo_getpid();
    let r = 1;
    while r <= xn_nrole && r < XN_RMAX fuel 64 {
        let pid = xo_fork();
        if pid == 0 {
            return xn_child(r);
        }
        if xo_bad(pid) == 1 {
            return xn_exit(XN_HALT);
        }
        let c = xn_live(pid);
        if c != 0 {
            xn_park(r, c);
        }
        r = r + 1;
    }
    return 0;
}

// The role whose pid is p (0: none).
@total fn xn_role_of(p: u64) -> u64 {
    let r = 1;
    while r <= xn_nrole && r < XN_RMAX fuel 64 {
        if xn_pid[r] == p && p != 0 {
            return r;
        }
        r = r + 1;
    }
    return 0;
}

// Role r died with wait status st: say so, kill and reap every other role.
fn xn_died(r: u64, st: u64) -> u64 {
    xn_w(XN_C_DEAD, r);
    flush();
    let i = 0;
    while i < 24 fuel 24 {
        let c = xn_m_dead[i];
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    xn_name(r);
    put(' '); put('('); put('i'); put('d'); put(' ');
    put_num(r);
    put(','); put(' '); put('c'); put('p'); put('u'); put(' ');
    put_num(xn_pcpu[r % XN_RMAX]);
    put(')'); put(' ');
    if (st & 127) != 0 {
        put('k'); put('i'); put('l'); put('l'); put('e'); put('d'); put(' '); put('b'); put('y'); put(' ');
        put('s'); put('i'); put('g'); put('n'); put('a'); put('l'); put(' ');
        put_num(st & 127);
    } else {
        put('e'); put('x'); put('i'); put('t'); put('e'); put('d'); put(' ');
        put_num((st >> 8) & 255);
        if xn_r(XN_C_STOP) == 0 {
            put(' '); put('b'); put('e'); put('f'); put('o'); put('r'); put('e'); put(' ');
            put('t'); put('h'); put('e'); put(' '); put('s'); put('t'); put('o'); put('p');
        }
    }
    put(';'); put(' '); put('s'); put('t'); put('o'); put('p'); put('p'); put('i'); put('n'); put('g'); put(' ');
    put('t'); put('h'); put('e'); put(' '); put('t'); put('o'); put('p'); put('o'); put('l'); put('o'); put('g'); put('y');
    put(10);
    flush();
    let w = 0;
    while w < XN_RMAX fuel 64 {
        let c = xn_unpark(w);
        if c != 0 {
            xn_kill(c);
        }
        w = w + 1;
    }
    return XN_DEAD;
}

// The supervisor: gates the start until every role is up, then sleeps and
// reaps. 0 once every role exited 0 after L's stop; XN_DEAD once a role
// exited before the stop or failed (every other role killed and reaped);
// XN_DEAD as well past deadline_ns (0: none) with roles still running.
fn xn_supervise(deadline_ns: u64) -> u64 {
    let t0 = xo_now();
    let up = 0;
    let it = 0;
    while it < 1099511627776 fuel 1099511627776 {
        it = it + 1;
        if up == 0 {
            up = 1;
            let r = 1;
            while r <= xn_nrole && r < XN_RMAX fuel 64 {
                if xn_r(xn_cbo(r, XN_W_READY)) == 0 {
                    up = 0;
                }
                r = r + 1;
            }
            if up == 1 {
                xn_w(XN_C_GO, 1);
                xo_wake(xn_wp(XN_C_GO), 2147483647);
            }
        }
        let p = xo_wait4(18446744073709551615, 1);
        if xo_bad(p) == 1 {
            // no child left
            return 0;
        }
        if p != 0 {
            let r = xn_role_of(p);
            let st = xo_wstat;
            if r != 0 {
                let c = xn_unpark(r);
                if c != 0 {
                    xn_reaped(c);
                }
                if st != 0 || xn_r(XN_C_STOP) == 0 {
                    return xn_died(r, st);
                }
            }
            continue;
        }
        if deadline_ns != 0 && wsub(xo_now(), t0) > deadline_ns {
            let r = 1;
            while r <= xn_nrole && r < XN_RMAX fuel 64 {
                if xn_pid[r] != 0 {
                    return xn_died(r, 9);
                }
                r = r + 1;
            }
            return XN_DEAD;
        }
        // sleep up to 1 ms (the DEAD word never changes under us)
        xo_wait(xn_wp(XN_C_DEAD), xn_r(XN_C_DEAD), 1000000);
    }
    return XN_DEAD;
}

// ---- stopping ----

// L: every role may leave now (xn_leave returns them), and the shard pool
// stops.
@insns(1050)
@total fn xn_stop(me: XnMe) -> u64 {
    let r = xn_need(XnRole.Lead, 1);
    if r == 0 {
        return 0;
    }
    xn_w(XN_C_STOP, 1);
    xo_fence();
    xo_wake(xn_wp(XN_C_STOP), 2147483647);
    if xn_kn[XnRole.Shard] > 0 {
        xn_pool_stop(r);
    }
    return 0;
}

@total fn xn_stopped() -> u64 {
    return xn_r(XN_C_STOP);
}

// The role the supervisor found dead (0: none).
@total fn xn_dead() -> u64 {
    return xn_r(XN_C_DEAD);
}

// A role's end: its clocks into its counter block; with code 0 it waits
// (asleep) for L's stop first, so a role done early is not taken for dead.
// Never returns.
@halts("halt primitive: stops the process") fn xn_leave(me: XnMe, code: u64) -> ! {
    let r = xq_role();
    if r != 0 && r <= xn_nrole {
        xn_w(xn_cbo(r, XN_W_T1), xo_now());
        xn_w(xn_cbo(r, XN_W_CPUNS), xo_cpu());
        xn_w(xn_cbo(r, XN_W_STATE), 2);
    }
    let i = 0;
    while code == 0 && xn_r(XN_C_STOP) == 0 && i < 1099511627776 fuel 1099511627776 {
        xo_wait(xn_wp(XN_C_STOP), 0, 1000000);
        i = i + 1;
    }
    return xn_exit(code);
}

// ---- counters (each role writes only its own block) ----

@total fn xn_add(r: u64, k: u64, v: u64) -> u64 {
    let o = xn_cbo(r, k);
    return xn_w(o, wadd(xn_r(o), v));
}

// The start of a busy stretch, and its end (busy += now - t0; the new now).
@insns(49)  // target: one clock_gettime: the syscall wrapper (~50); the kernel side is not counted
@total fn xn_busy0(me: XnMe) -> u64 {
    return xo_now();
}

@insns(108)  // target: one clock_gettime + one counter add (~60)
@total fn xn_busy1(me: XnMe, t0: u64) -> u64 {
    let t = xo_now();
    xn_add(xq_role(), XN_W_BUSY, wsub(t, t0));
    return t;
}

@insns(62)  // target: one counter add: a load and a store in the role's own line (~10)
@total fn xn_idle(me: XnMe, polls: u64) -> u64 {
    return xn_add(xq_role(), XN_W_IDLE, polls);
}

// A futex wait the caller made (xe_ring.tl's or its own), timed out or not.
@total fn xn_fwait(me: XnMe, timedout: u64) -> u64 {
    let r = xq_role();
    xn_add(r, XN_W_FWAIT, 1);
    if timedout != 0 {
        xn_add(r, XN_W_FTMO, 1);
    }
    return 0;
}

@total fn xn_woke(me: XnMe, n: u64) -> u64 {
    return xn_add(xq_role(), XN_W_WAKE, n);
}

// The counter slot of ring q in direction dir (0: entries taken, 1:
// entries published) for the calling role, made on first use; XN_NRS when
// every slot is taken.
@total fn xn_cq(me: XnMe, q: u64, dir: u64) -> u64 {
    let r = xq_role();
    let tag = wadd(wmul(q, 2), (dir & 1) + 2);
    let s = 0;
    while s < XN_NRS fuel 24 {
        let o = xn_cbo(r, XN_W_RING + 16 * s);
        let t = xn_r(o);
        if t == tag {
            return s;
        }
        if t == 0 {
            xn_w(o, tag);
            return s;
        }
        s = s + 1;
    }
    return XN_NRS;
}

@insns(75)  // target: one counter add per batch (~10)
@total fn xn_cq_add(me: XnMe, s: u64, n: u64) -> u64 {
    if s >= XN_NRS {
        return 0;
    }
    return xn_add(xq_role(), XN_W_RING + 16 * s + 8, n);
}

// The role's own result words (i < XN_NUSER), and anyone's read of them.
@total fn xn_user_set(me: XnMe, i: u64, v: u64) -> u64 {
    return xn_w(xn_cbo(xq_role(), XN_W_USER + 8 * (i % XN_NUSER)), v);
}

@total fn xn_user(r: u64, i: u64) -> u64 {
    return xn_r(xn_cbo(r, XN_W_USER + 8 * (i % XN_NUSER)));
}

@total fn xn_counter(r: u64, k: u64) -> u64 {
    return xn_r(xn_cbo(r, k));
}

var xn_s_prof: [u8; 16] = "xe_topo role=";

@total fn xn_kv(a: u64, b: u64, c: u64, v: u64) -> u64 {
    put(' ');
    put(a);
    if b != 0 {
        put(b);
    }
    if c != 0 {
        put(c);
    }
    put('=');
    put_num(v);
    return 0;
}

// One line per role: its CPU, busy and wall ms, the share busy, idle
// polls, futex waits and timeouts, wakes sent, CPU ms, and entries per
// ring (qN< taken, qN> published), so a profile can put CPU per stage.
@total fn xn_prof() -> u64 {
    let r = 1;
    while r <= xn_nrole && r < XN_RMAX fuel 64 {
        let i = 0;
        while i < 16 fuel 16 {
            let c = xn_s_prof[i];
            if c == 0 {
                break;
            }
            put(c);
            i = i + 1;
        }
        xn_name(r);
        xn_kv('c', 'p', 'u', xn_counter(r, XN_W_CPU));
        let busy = xn_counter(r, XN_W_BUSY);
        let t0 = xn_counter(r, XN_W_T0);
        let t1 = xn_counter(r, XN_W_T1);
        let wall = 0;
        if t1 > t0 {
            wall = t1 - t0;
        }
        xn_kv('b', 'm', 's', busy / 1000000);
        xn_kv('w', 'm', 's', wall / 1000000);
        if wall > 0 {
            xn_kv('b', '%', 0, wmul(busy, 100) / wall);
        }
        xn_kv('c', 'm', 's', xn_counter(r, XN_W_CPUNS) / 1000000);
        xn_kv('i', 'd', 'l', xn_counter(r, XN_W_IDLE));
        xn_kv('f', 'w', 0, xn_counter(r, XN_W_FWAIT));
        xn_kv('f', 't', 0, xn_counter(r, XN_W_FTMO));
        xn_kv('w', 'k', 0, xn_counter(r, XN_W_WAKE));
        let s = 0;
        while s < XN_NRS fuel 24 {
            let tag = xn_counter(r, XN_W_RING + 16 * s);
            if tag >= 2 {
                put(' ');
                put('q');
                put_num(tag / 2 - 1);
                if (tag & 1) == 1 {
                    put('>');
                } else {
                    put('<');
                }
                put_num(xn_counter(r, XN_W_RING + 16 * s + 8));
                // the ring's own sleeps and backstop timeouts at this end
                let q = tag / 2 - 1;
                put('/');
                put('s');
                if (tag & 1) == 1 {
                    put_num(xq_stat(q, 3));
                    put('t');
                    put_num(xq_stat(q, 4));
                } else {
                    put_num(xq_stat(q, 0));
                    put('t');
                    put_num(xq_stat(q, 1));
                }
            }
            s = s + 1;
        }
        put(10);
        r = r + 1;
    }
    flush();
    return 0;
}

// ---- waits on the shared page ----
//
// A waiter on a word of the shared page spins polls times (pause between
// polls), then marks its sleeping word with the word's offset + 1, fences,
// looks again, and sleeps on the word (XN_TMO backstop). A writer stores,
// fences, and wakes the word when a sleeper marked it (xn_post). The
// sleepers of the pool's words are the shards and L (their lines' sleeping
// words).

// One bounded step of a wait until the word at off is at least v: at most
// polls reads with a pause between (polls <= XN_PMAX), then, if it is
// still short, one futex sleep (at most the XN_TMO backstop). The word's
// value: the caller loops while it is short. r is the waiter's role
// (counters), slp its sleeping word.
@insns(466 + 127 * polls)  // target: polls x (one load + pause), then one sleep; the pause is a call2 (150) until tl0c has it inline (~3)
@total @pre(polls <= XN_PMAX) fn xn_wait1(r: u64, off: Off, v: u64, polls: u64, slp: u64) -> u64 {
    let x = xn_r(off);
    let k = 0;
    while k < polls fuel 65536 {
        if x >= v {
            break;
        }
        xo_pause();
        x = xn_r(off);
        k = k + 1;
    }
    if k > 0 {
        xn_add(r, XN_W_IDLE, k);
    }
    if x >= v {
        return x;
    }
    xn_w(slp, off + 1);
    xo_fence();
    x = xn_r(off);
    if x < v {
        let e = xo_wait(xn_wp(off), x, XN_TMO);
        xn_add(r, XN_W_FWAIT, 1);
        if e == 18446744073709551506 {
            xn_add(r, XN_W_FTMO, 1);
        }
    }
    xn_w(slp, 0);
    return xn_r(off);
}

// Store v at off (a pool word), then wake its sleepers.
@insns(802)  // target: one index store + one fence + one load of each sleeper flag (~10 + 3 per shard; the fence is a call2, 150, until inline)
@total fn xn_post(r: u64, off: Off, v: u64) -> u64 {
    xn_w(off, v);
    xo_fence();
    let ns = xn_kn[XnRole.Shard];
    let k = 0;
    let woke = 0;
    while k < 17 fuel 17 {
        if k > ns {
            break;
        }
        let slp = XN_POOL + XN_PLL;
        if k < ns {
            slp = XN_POOL + XN_PL + 128 * k + 64;
        }
        if xn_r(slp) == off + 1 {
            woke = 1;
        }
        k = k + 1;
    }
    if woke == 1 {
        xo_wake(xn_wp(off), 2147483647);
        xn_add(r, XN_W_WAKE, 1);
    }
    return 0;
}

// ---- the shard pool ----
//
// P shards forked once, driven by L one block at a time: L posts a
// command (block, refs base, n) and bumps its generation; each shard takes
// it (asleep between blocks), runs phase A on its stripe, meets the other
// shards at the phase-A barrier, runs phase B (the merge: credit deltas
// to the owner shard over the delta rings, xn_dring), and marks the block
// done; L joins when every shard is done. Within a block every wait spins
// (pause) and sleeps only past its polls (crowded tables: at once).

var xn_lgen: u64;         // the last command generation this shard took
var xn_pgen: u64;         // L: the last generation posted
var xn_dq: [u64; 256];    // delta ring from shard i to shard j at 16 i + j (+1; 0: none)
var xn_bar: u64;          // the phase-A barrier (xn_pool)
var xn_ws: [u64; 16];     // shard k's write-set ring to L (+1; 0: none)

@total fn xn_shl(k: u64) -> u64 {
    return XN_POOL + XN_PL + 128 * (k % XN_SMAX);
}

// A shard's block: minted in the shard's process from the command L
// posted (once xn_epoch_wait says it is there), then phase A, the
// barrier (arrive, then xn_phase_wait until every shard arrived), phase B
// and the end.
session XnEpoch {
    -> XnShOwn by xn_epoch_begin;
    XnShOwn: xn_ep_block;
    XnShOwn: xn_ep_base;
    XnShOwn: xn_ep_n;
    XnShOwn -> XnShMerge by xn_phase_a;
    XnShMerge: xn_phase_wait;
    XnShMerge -> by xn_epoch_end;
}

// L's block: posted to the pool, then joined once xn_blk_wait says every
// shard ended it.
session XnBlock {
    -> XnPosted by xn_blk_post;
    XnPosted -> by xn_blk_join;
}

// A token's process check: its high byte is the role that minted it.
@insns(31)  // target: one role load, a shift and a compare (~8)
@halts("unreviewed") fn xn_tok(t: u64, site: u64) -> u64 {
    let r = xq_role();
    if (t >> 56) != r || r == 0 {
        xn_wrong(r, site);
        return 0;
    }
    return t & 72057594037927935;
}

// One bounded step of a shard's wait for L's next command (asleep between
// blocks): 1 once L posted a command (a block or the stop) after the last
// one this shard took, else 0 (the caller loops).
@insns(519 + 127 * polls)  // target: one xn_wait1 (polls x (load + pause) + one sleep)
@total @pre(polls <= XN_PMAX) fn xn_epoch_wait(me: XnMe, polls: u64) -> u64 {
    let r = xq_role();
    let k = xn_idx[r % XN_RMAX];
    let g = xn_wait1(r, XN_POOL, wadd(xn_lgen, 1), polls, xn_shl(k) + 64);
    if g >= wadd(xn_lgen, 1) {
        return 1;
    }
    return 0;
}

// The posted command for this shard (xn_epoch_wait said it is there; a
// call before halts); 0 once L stopped the pool.
@insns(76)  // target: role check, 3 loads (~30)
@halts("unreviewed") fn xn_epoch_begin(me: XnMe, site: u64) -> XnShOwn {
    let r = xn_need(XnRole.Shard, site);
    if r == 0 {
        return 0;
    }
    let g = xn_r(XN_POOL);
    if g != wadd(xn_lgen, 1) {
        xn_wrong(r, site);
        return 0;
    }
    xn_lgen = g;
    if xn_r(XN_POOL + 32) != 0 {
        return 0;
    }
    return (r << 56) | g;
}

@insns(46)  // target: token check + one load (~15)
@total fn xn_ep_block(t: XnShOwn) -> u64 {
    xn_tok(t | 0, 2);
    return xn_r(XN_POOL + 8);
}

@insns(46)  // target: token check + one load (~15)
@total fn xn_ep_base(t: XnShOwn) -> u64 {
    xn_tok(t | 0, 3);
    return xn_r(XN_POOL + 16);
}

@insns(46)  // target: token check + one load (~15)
@total fn xn_ep_n(t: XnShOwn) -> u64 {
    xn_tok(t | 0, 4);
    return xn_r(XN_POOL + 24);
}

var xn_bg: u64;           // this shard's phase-A generation (xn_phase_a)

// Phase A done on this shard: it arrives at the pool's xe_ring.tl barrier
// (b: this shard's token of xn_pool_bar(), minted in its own process);
// xn_phase_wait then waits for the others. Nothing with one shard.
@insns(1890)  // target: barrier arrive ~10 + one fence (the fence is a call2, 150, until inline)
@total fn xn_phase_a(t: XnShOwn, b: XqB) -> XnShMerge {
    xn_tok(t | 0, 5);
    if xn_kn[XnRole.Shard] > 1 {
        xn_bg = xq_barrive(b);
    }
    return t;
}

// One bounded step of the phase-A wait: 1 once every shard arrived, else
// 0 (the caller loops): xe_ring.tl's xq_bstep, at most polls spins and one
// sleep.
@insns(2481 + 111 * polls)  // target: polls x (load + pause) on the first shard short + one sleep (xe_ring.tl xq_bstep)
@total @pre(polls <= XN_PMAX) fn xn_phase_wait(m: XnShMerge, b: XqB, polls: u64) -> u64 {
    xn_tok(m | 0, 9);
    if xn_kn[XnRole.Shard] < 2 {
        return 1;
    }
    return xq_bstep(b, xn_bg, polls);
}

// Phase B (the merge) done: the block is this shard's no more.
@insns(864)  // target: one index store + one fence + the sleeper scan (~60; the fence is a call2, 150, until inline)
@total fn xn_epoch_end(t: XnShMerge) -> u64 {
    let g = xn_tok(t | 0, 6);
    let r = xq_role();
    xn_post(r, xn_shl(xn_idx[r % XN_RMAX]), g);
    return 0;
}

// L: block blk's command (its refs at base, n of them) to every shard.
@insns(911)  // target: 4 stores + one index store + one fence + the sleeper scan (~60; the fence is a call2, 150, until inline)
@total fn xn_blk_post(me: XnMe, blk: u64, base: u64, n: u64) -> XnPosted {
    let r = xn_need(XnRole.Lead, 7);
    if r == 0 || xn_kn[XnRole.Shard] == 0 {
        return 0;
    }
    xn_w(XN_POOL + 8, blk);
    xn_w(XN_POOL + 16, base);
    xn_w(XN_POOL + 24, n);
    xn_w(XN_POOL + 32, 0);
    xn_pgen = wadd(xn_pgen, 1);
    xn_post(r, XN_POOL, xn_pgen);
    return (r << 56) | xn_pgen;
}

// L: one bounded step of the wait for the posted block: 1 once every shard
// ended it, else 0 (the caller loops; at most one xn_wait1 per shard).
@insns(7893 + 2032 * polls)  // target: per shard still running, polls x (load + pause) + one sleep
@total @pre(polls <= XN_PMAX) fn xn_blk_wait(me: XnMe, polls: u64) -> u64 {
    let r = xq_role();
    let ns = xn_kn[XnRole.Shard];
    let k = 0;
    let all = 1;
    while k < XN_SMAX fuel 16 {
        if k >= ns {
            break;
        }
        if xn_wait1(r, xn_shl(k), xn_pgen, polls, XN_POOL + XN_PLL) < xn_pgen {
            all = 0;
        }
        k = k + 1;
    }
    return all;
}

// L: the posted block, which every shard ended (xn_blk_wait said so; a
// call before halts).
@insns(501)  // target: token check + one load per shard (~15 + 5 per shard)
@halts("unreviewed") fn xn_blk_join(t: XnPosted) -> u64 {
    let g = xn_tok(t | 0, 8);
    let r = xq_role();
    let ns = xn_kn[XnRole.Shard];
    let k = 0;
    while k < XN_SMAX fuel 16 {
        if k >= ns {
            break;
        }
        if xn_r(xn_shl(k)) < g {
            xn_wrong(r, 10);
        }
        k = k + 1;
    }
    return 0;
}

@insns(832)
@total fn xn_pool_stop(r: u64) -> u64 {
    xn_w(XN_POOL + 32, 1);
    xn_pgen = wadd(xn_pgen, 1);
    return xn_post(r, XN_POOL, xn_pgen);
}

// Shard i's delta ring to shard j (a plain ring id), 0 when none was made.
@total fn xn_dring(i: u64, j: u64) -> u64 {
    let v = xn_dq[(16 * (i % XN_SMAX) + (j % XN_SMAX)) % 256];
    if v == 0 {
        return 0;
    }
    return v - 1;
}

// Shard k's write-set ring to L (a plain ring id), XQ_NONE when none was
// made (xn_pool_ws).
@insns(16)  // target: one table load (~5)
@total fn xn_wsring(k: u64) -> u64 {
    let v = xn_ws[k % XN_SMAX];
    if v == 0 {
        return XQ_NONE;
    }
    return v - 1;
}

// One write-set ring per shard, before xn_start: cap entries of esz bytes
// (XS_SLE for xe_st.tl's entries), produced by shard k, consumed by L
// (xe_st.tl xw_take). 0, or 1 without shards or L, after the start, or
// when a ring cannot be made.
fn xn_pool_ws(cap: u64, esz: u64) -> u64 {
    let ns = xn_kn[XnRole.Shard];
    let l = xn_rid(XnRole.Lead, 0);
    if ns == 0 || l == 0 || xn_started != 0 {
        return 1;
    }
    let k = 0;
    while k < ns && k < XN_SMAX fuel 16 {
        let q = xn_qnew(cap, esz, xn_rid(XnRole.Shard, k), l);
        if q == XQ_NONE {
            return 1;
        }
        xn_ws[k] = q + 1;
        k = k + 1;
    }
    return 0;
}

// ---- rings across L3 caches ----
//
// Each role's pinned CPU has an L3 id (sysfs cache/index3/id, read at
// xn_init; on Zen one L3 per CCD). A ring whose ends sit behind different
// L3s moves every line across the fabric, so xn_qnew gives such rings
// xe_ring.tl's non-temporal payload option XQ_O_NT (stores that skip the
// producer's cache, then one sfence before the index), unless
// xn_set_xopt chose other options.

var xn_l3: [u64; 64];     // L3 id of each role's pinned CPU (XO_NOL3: unknown)
var xn_xopt: u64;         // options xn_qnew adds to a cross-L3 ring
var xn_xset: u64;         // 1 once xn_set_xopt chose them (else XQ_O_NT)

// 1 when roles r1 and r2 are pinned behind different L3 caches (both
// known), else 0.
@insns(26)  // target: two table loads and a compare (~8)
@total fn xn_cross(r1: u64, r2: u64) -> u64 {
    let a = xn_l3[r1 % XN_RMAX];
    let b = xn_l3[r2 % XN_RMAX];
    if a == XO_NOL3 || b == XO_NOL3 || a == b {
        return 0;
    }
    return 1;
}

@total fn xn_l3_of(r: u64) -> u64 {
    return xn_l3[r % XN_RMAX];
}

@total fn xn_set_xopt(opt: u64) -> u64 {
    xn_xopt = opt;
    xn_xset = 1;
    return 0;
}

// xq_new(cap, esz, prole, crole, opt) with xn_set_xopt's options when the
// two roles' CPUs are behind different L3 caches. Before xn_start.
fn xn_qnew(cap: u64, esz: u64, prole: u64, crole: u64) -> u64 {
    let opt = 0;
    if xn_cross(prole, crole) == 1 {
        opt = XQ_O_NT;
        if xn_xset == 1 {
            opt = xn_xopt;
        }
    }
    return xq_new(cap, esz, prole, crole, opt);
}

// The pool's phase-A barrier (an xe_ring.tl barrier id; XQ_NONE with
// fewer than two shards).
@total fn xn_pool_bar() -> u64 {
    return xn_bar;
}

// The shard pool's shared regions, before xn_start: the phase-A barrier
// over the shards (kind XQ_FLAT or XQ_CENTRAL) and, when cap is not 0, a
// delta ring of cap entries of esz bytes from every shard to every other.
// 0, or 1 without shards, after the start, or when a region cannot be made.
fn xn_pool(cap: u64, esz: u64, kind: u64) -> u64 {
    let ns = xn_kn[XnRole.Shard];
    if ns == 0 || xn_started != 0 {
        return 1;
    }
    xn_bar = XQ_NONE;
    if ns > 1 {
        xn_bar = xq_bnew(ns, xn_rid(XnRole.Shard, 0), kind);
        if xn_bar == XQ_NONE {
            return 1;
        }
    }
    if cap == 0 {
        return 0;
    }
    let i = 0;
    while i < ns && i < XN_SMAX fuel 16 {
        let j = 0;
        while j < ns && j < XN_SMAX fuel 16 {
            if i != j {
                let q = xn_qnew(cap, esz, xn_rid(XnRole.Shard, i), xn_rid(XnRole.Shard, j));
                if q == XQ_NONE {
                    return 1;
                }
                xn_dq[16 * i + j] = q + 1;
            }
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

unitless xn_fwait.timedout "1 when the caller's futex wait timed out, else 0: a flag, not a time";
