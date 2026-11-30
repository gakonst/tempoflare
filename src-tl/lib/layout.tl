// layout.tl: the one place that sizes the node's worker pools (prefix ly_).
//
// Nothing in the node hard-codes how many workers a pool runs. At startup
// ly_probe reads the machine the process may use:
//   - the CPUs of its affinity mask (sched_getaffinity: taskset, cpusets),
//   - each one's core (the first CPU of topology/thread_siblings_list, so
//     SMT siblings share a core) and L3 (cache/index3/id: a CCD on Zen),
//   - the cgroup's cpu.max (a CFS quota, rounded up to whole CPUs) and
//     memory.max, this cgroup's and every ancestor's (the smallest wins),
//     and the machine's RAM (/proc/meminfo),
// and every pool's default comes from ly_count(pool) (ly_r3 for r3's
// workers, which also weighs memory). A pool's own environment variable
// (TL_RPCW, TL_FULL_R3_W, ...) still wins: the caller reads it with this
// default. Its value goes back through ly_use, so the startup line
// (ly_report, "layout: ...") prints what each pool really runs.
//
// Hot roles. The consensus process (the leader, L) and, where the build
// has them, admission (A) and the sealer (Z) spin and want a core each.
// A build that pins them reserves them (ly_hot, before its workers fork;
// today xe's intake, xe/xe_in.tl, L and A): with at least LY_HOTMIN cores,
// each takes the next free core of the L3 with the most allowed cores, L
// first (another L3 only once that one is full; at most a third of the
// cores), each with its SMT siblings. The pool mask (ly_pm) is the allowed
// CPUs minus the reserved cores: every forked pool worker narrows itself to
// it (ly_child), so nothing a pool runs shares a core with a hot role.
// With fewer cores (a small Hand), or in a build that reserves nothing,
// everything floats, as before.
//
// Counts. n is the allowed CPUs (at most the quota), f the pool's CPUs
// (n less the reserved cores' CPUs), m the memory in MiB:
//   front workers   f, 2 to 16           (node/rpc_fw.tl FW_MAX)
//   admission       1
//   r3 (full / xe)  n/2, 1 to 16, at most m / the build's MiB per worker
//   r3 (disk3)      n/2, 1 to 16, at most m/4 / 1536 MiB
//   v2 roots        n, 1 to 16
//   v2 import       n, 1 to 32, at most m / 512 MiB
//   TL_PAR          n/4 (0 below 2), at most 16
//   verify senders  n/2, 1 to 16         (node/voter.tl TL_VSW)
//   recovery        n/4, 2 to 16         (node/propose.tl, the W line)
//   pipelined forks n/2, 1 to 16         (drivers/node_follow.tl O line)
//   bstore writer   1 from 4 CPUs        (net/bstore.tl TL_BS_W)
//   RPC pool slots  the power of two from 131,072 that holds both subpools'
//                   caps with room to spare, at most node/rpc_pool.tl's
//                   PL_N and at most what m/8 holds at its bytes a slot
//                   (ly_slots; pl_init prints it, "pool: ...")
//   net senders     (f - R)/4, 1 to 16, at most ceil(p/4) and p for p
//                   other members (ly_nsend; R the hot roles, 3, less the
//                   cores already reserved, which f excludes)
//                                        (net/peers.tl, TL_NSEND_N)
// xe's roles (xe/xe_topo.tl) and the L3 of any CPU (ly_l3) come from here
// too.

// The world seam (tl0c/det.tl): the machine is the environment, the masks
// set are the processes' placement, the startup line is output.
world layout { env: ly_probe; spawn: ly_aff; out: ly_report_to, ly_pool_report_to; }

const LY_NONE = 18446744073709551615;
const LY_CMAX = 1024;          // CPUs a 128-byte mask names
const LY_HOTMIN = 6;           // cores before hot roles get their own
const LY_RMAX = 4;             // hot roles: L, A, Z and one more

// hot roles (ly_hot, ly_hot_cpu, ly_pin)
const LY_R_LEADER = 0;
const LY_R_ADM = 1;
const LY_R_SEAL = 2;

// pools (ly_count, ly_use)
const LY_FRONT = 0;            // RPC front workers (node/val_rpc.tl, xe/xe_in.tl; TL_RPCW)
const LY_ADM = 1;              // xe admission processes (xe/xe_in.tl; TL_XE_ADM_PROC)
const LY_R3 = 2;               // r3 root workers of the in-memory node (store/state_r3.tl; TL_FULL_R3_W)
const LY_R3D3 = 3;             // r3 root workers under disk3 (node/state_disk3_r3.tl; TL_D3_R3_W)
const LY_V2ROOT = 4;           // v2 root workers (store/v2_root.tl; TL_V2_ROOTW)
const LY_V2IMP = 5;            // datadir v2 import workers (store/v2_import.tl; TL_V2_WORKERS)
const LY_PAR = 6;              // per-block verify workers (node/import.tl, vpx.tl, fpx.tl; TL_PAR)
const LY_VSW = 7;              // block-verify sender workers (node/voter.tl; TL_VSW)
const LY_RCW = 8;              // sender recovery workers (node/propose.tl; the W line)
const LY_PIPE = 9;             // pipelined verifier forks (drivers/node_follow.tl; the O line)
const LY_BSW = 10;             // the block-store writer, 0 or 1 (net/bstore.tl; TL_BS_W)
const LY_NSEND = 11;           // network sender processes (net/peers.tl np_nq_start; TL_NSEND_N)
const LY_NP = 12;

// memory budgets (ly_budget, ly_mem_use), MiB
const LY_M_D3TAB = 0;          // disk3's record table (node/state_disk3.tl; TL_V3_RT_MIB)
const LY_NM = 1;

var ly_done: u64;              // 1 once probed
var ly_am: [u8; 128];          // the allowed CPUs
var ly_pm: [u8; 128];          // the pool's CPUs: allowed less the reserved cores
var ly_lm: [u8; 128];          // the pool's and the leader's (ly_child_l)
var ly_rm: [u8; 128];          // scratch mask (ly_aff)
var ly_n: u64;                 // allowed CPUs
var ly_nc: u64;                // their cores
var ly_nl3: u64;               // their L3s
var ly_q: u64;                 // cpu.max in CPUs, rounded up (0: no quota)
var ly_mem: u64;               // MiB: memory.max (any ancestor) or the RAM, the smaller
var ly_cg: u64;                // 1 when a memory.max set it
var ly_cpu: [u64; 1024];       // the k-th allowed CPU
var ly_core: [u64; 1024];      // its core (its first SMT sibling)
var ly_l3v: [u64; 1024];       // its L3 id (0 when unknown)
var ly_rcpu: [u64; 4];         // each hot role's CPU, LY_NONE when none
var ly_rcore: [u64; 4];        // its core
var ly_nr: u64;                // cores reserved
var ly_l3l: u64;               // the leader's L3
var ly_act: [u64; 12];         // a pool's count as used, plus 1 (0: not started)
var ly_mact: [u64; 1];         // a memory budget as used (MiB), plus 1 (0: not set)

// ---- probing ---------------------------------------------------------------

var ly_path: [u8; 4096];
var ly_fb: [u8; 4096];
var ly_cgp: [u8; 4096];        // the cgroup's path under /sys/fs/cgroup
var ly_s_cpu: [u8; 32] = "/sys/devices/system/cpu/cpu";
var ly_s_sib: [u8; 40] = "/topology/thread_siblings_list";
var ly_s_l3: [u8; 24] = "/cache/index3/id";
var ly_s_cgself: [u8; 24] = "/proc/self/cgroup";
var ly_s_cgroot: [u8; 16] = "/sys/fs/cgroup";
var ly_s_cpumax: [u8; 16] = "/cpu.max";
var ly_s_memmax: [u8; 16] = "/memory.max";
var ly_s_meminfo: [u8; 16] = "/proc/meminfo";

// Byte c at i of ly_path (the path ends at the first NUL; byte 4095 stays 0).
@total fn ly_pp(i: u64, c: u64) -> u64 {
    if i < 4095 {
        ly_path[i] = c & 255;
    }
    return wadd(i, 1);
}

// The NUL-terminated string of a k-byte global at s appended at i of ly_path.
@total @span(s, k) fn ly_pps(i: u64, s: u64, k: u64) -> u64 {
    let j = 0;
    let p = i;
    while j < k && j < 64 fuel 64 {
        let c = load8(s + j);
        if c == 0 {
            break;
        }
        p = ly_pp(p, c);
        j = j + 1;
    }
    return p;
}

// v's decimal digits at the end of ly_dg: where they start (0 to 19).
var ly_dg: [u8; 20];
@total fn ly_digits(v: u64) -> u64 {
    let s = 20;
    let x = v;
    while s > 0 fuel 20 {
        s = s - 1;
        ly_dg[s] = '0' + x % 10;
        x = x / 10;
        if x == 0 {
            break;
        }
    }
    return s;
}

// v's decimal digits appended at i of ly_path.
@total fn ly_ppn(i: u64, v: u64) -> u64 {
    let k = ly_digits(v);
    let p = i;
    while k < 20 fuel 20 {
        p = ly_pp(p, ly_dg[k]);
        k = k + 1;
    }
    return p;
}

// The file named by ly_path into ly_fb: its length (at most 4095, the rest
// zeroed), 0 when it cannot be read.
@total fn ly_read() -> u64 {
    ly_path[4095] = 0;
    let i = 0;
    while i < 4096 fuel 4096 {
        ly_fb[i] = 0;
        i = i + 1;
    }
    let fd = syscall6(2, bufaddr(ly_path), 0, 0, 0, 0, 0);
    if fd >= 0xfffffffffffff000 {
        return 0;
    }
    let r = syscall6(0, fd, bufaddr(ly_fb), 4095, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if r > 4095 {
        return 0;
    }
    return r;
}

// The decimal number at byte at of ly_fb (after spaces), LY_NONE when there
// is none.
@total fn ly_num(at: u64) -> u64 {
    let i = at;
    while i < 4096 && ly_fb[i] == ' ' fuel 4096 {
        i = i + 1;
    }
    let v = 0;
    let got = 0;
    let dg = 0;
    while dg < 18 && i < 4096 && ly_fb[i] >= '0' && ly_fb[i] <= '9' fuel 18 {
        v = wadd(wmul(v, 10), wsub(ly_fb[i], '0'));
        got = 1;
        i = i + 1;
        dg = dg + 1;
    }
    if got == 0 {
        return LY_NONE;
    }
    return v;
}

// A number from /sys/devices/system/cpu/cpu<cpu><tail>, LY_NONE when unread.
@total @span(tail, k) fn ly_cpu_file(cpu: u64, tail: u64, k: u64) -> u64 {
    let p = ly_pps(0, bufaddr(ly_s_cpu), 32);
    p = ly_ppn(p, cpu);
    p = ly_pps(p, tail, k);
    ly_pp(p, 0);
    if ly_read() == 0 {
        return LY_NONE;
    }
    return ly_num(0);
}

// The affinity mask into ly_am, its CPUs into ly_cpu: how many.
@total fn ly_affinity() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        ly_am[i] = 0;
        i = i + 1;
    }
    let r = syscall6(204, 0, 128, bufaddr(ly_am), 0, 0, 0);
    if r >= 0xfffffffffffff000 {
        return 0;
    }
    let n = 0;
    let c = 0;
    while c < LY_CMAX fuel 1024 {
        if ((ly_am[c / 8] >> (c % 8)) & 1) == 1 && n < LY_CMAX {
            ly_cpu[n] = c;
            n = n + 1;
        }
        c = c + 1;
    }
    return n;
}

// The cgroup's path (cgroup v2: the "0::" line of /proc/self/cgroup) into
// ly_cgp: its length, 0 when there is none.
@total fn ly_cgpath() -> u64 {
    let p = ly_pps(0, bufaddr(ly_s_cgself), 24);
    ly_pp(p, 0);
    let n = ly_read();
    let i = 0;
    while i < 4096 fuel 4096 {
        ly_cgp[i] = 0;
        i = i + 1;
    }
    i = 0;
    while i < n && i < 4093 fuel 4096 {
        if (i == 0 || ly_fb[i - 1] == 10) && ly_fb[i] == '0' && ly_fb[i + 1] == ':' && ly_fb[i + 2] == ':' {
            let j = i + 3;
            let k = 0;
            while j < n && j < 4096 && ly_fb[j] != 10 && k < 4000 fuel 4096 {
                ly_cgp[k] = ly_fb[j];
                k = k + 1;
                j = j + 1;
            }
            return k;
        }
        i = i + 1;
    }
    return 0;
}

// /sys/fs/cgroup, the first k bytes of ly_cgp and the file tail into
// ly_path, then read: its length.
@total @span(tail, 16) fn ly_cgfile(k: u64, tail: u64) -> u64 {
    let p = ly_pps(0, bufaddr(ly_s_cgroot), 16);
    let j = 0;
    while j < k && j < 4000 fuel 4096 {
        p = ly_pp(p, ly_cgp[j]);
        j = j + 1;
    }
    p = ly_pps(p, tail, 16);
    ly_pp(p, 0);
    return ly_read();
}

// cpu.max and memory.max of the cgroup and each ancestor: the smallest
// quota (whole CPUs, rounded up) into ly_q, the smallest memory.max (MiB)
// into ly_mem when below it.
@total fn ly_cgroup() -> u64 {
    let k = ly_cgpath();
    let lvl = 0;
    while lvl < 64 fuel 64 {
        if ly_cgfile(k, bufaddr(ly_s_cpumax)) > 0 && ly_fb[0] != 'm' {
            let quota = ly_num(0);
            let sp = 0;
            while sp < 64 && ly_fb[sp] != ' ' && ly_fb[sp] != 0 fuel 64 {
                sp = sp + 1;
            }
            let period = ly_num(sp);
            if quota != LY_NONE && period != LY_NONE && period > 0 && quota < 1000000000000 && period < 1000000000000 {
                let c = (quota + period - 1) / period;
                if c == 0 {
                    c = 1;
                }
                if ly_q == 0 || c < ly_q {
                    ly_q = c;
                }
            }
        }
        if ly_cgfile(k, bufaddr(ly_s_memmax)) > 0 && ly_fb[0] != 'm' {
            let b = ly_num(0);
            if b != LY_NONE {
                let mib = b / 1048576;
                if mib < ly_mem {
                    ly_mem = mib;
                    ly_cg = 1;
                }
            }
        }
        // up one level: drop the last /name
        if k <= 1 || k >= 4096 {
            break;
        }
        let j = k - 1;
        while j > 0 && ly_cgp[j] != '/' fuel 4096 {
            j = j - 1;
        }
        k = j;
        lvl = lvl + 1;
    }
    return 0;
}

// The machine's RAM in MiB (/proc/meminfo's MemTotal), LY_NONE when
// unknown.
@total fn ly_ram() -> u64 {
    let p = ly_pps(0, bufaddr(ly_s_meminfo), 16);
    ly_pp(p, 0);
    let n = ly_read();
    let i = 0;
    while i < n && i < 4080 fuel 4096 {
        if (i == 0 || ly_fb[i - 1] == 10) && ly_fb[i] == 'M' && ly_fb[i + 1] == 'e' && ly_fb[i + 2] == 'm' && ly_fb[i + 3] == 'T' && ly_fb[i + 4] == 'o' {
            let k = ly_num(i + 9);
            if k == LY_NONE {
                return LY_NONE;
            }
            return k / 1024;
        }
        i = i + 1;
    }
    return LY_NONE;
}

// The probe, once (the first ly_ call in any process; a forked child has
// its parent's): CPUs, cores, L3s, quota and memory, then the leader's
// core and the pool mask.
fn ly_probe() -> u64 {
    if ly_done == 1 {
        return 0;
    }
    ly_done = 1;
    let r = 0;
    while r < LY_RMAX fuel 4 {
        ly_rcpu[r] = LY_NONE;
        ly_rcore[r] = LY_NONE;
        r = r + 1;
    }
    ly_n = ly_affinity();
    ly_mem = ly_ram();
    ly_cgroup();
    if ly_n == 0 {
        // no mask: one CPU, nothing reserved
        ly_n = 1;
        ly_nc = 1;
        ly_nl3 = 1;
        ly_cpu[0] = 0;
        ly_core[0] = 0;
        ly_l3v[0] = 0;
        ly_pool_mask();
        return 0;
    }
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        let c = ly_cpu[k];
        let co = ly_cpu_file(c, bufaddr(ly_s_sib), 40);
        if co == LY_NONE {
            co = c;
        }
        let l3 = ly_cpu_file(c, bufaddr(ly_s_l3), 24);
        if l3 == LY_NONE {
            l3 = 0;
        }
        ly_core[k] = co;
        ly_l3v[k] = l3;
        k = k + 1;
    }
    ly_topo();
    return 0;
}

// After ly_n, ly_cpu, ly_core and ly_l3v are set (by the probe, or by a
// test with a made-up machine): the counts of cores and L3s, the leader's
// core and the pool mask.
@total fn ly_topo() -> u64 {
    ly_nc = ly_distinct(0);
    ly_nl3 = ly_distinct(1);
    return ly_plan_leader();
}

// How many distinct cores (what 0) or L3s (1) the allowed CPUs have.
@total fn ly_distinct(what: u64) -> u64 {
    let d = 0;
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        let v = ly_core[k];
        if what == 1 {
            v = ly_l3v[k];
        }
        let seen = 0;
        let j = 0;
        while j < k fuel 1024 {
            let w = ly_core[j];
            if what == 1 {
                w = ly_l3v[j];
            }
            if w == v {
                seen = 1;
                break;
            }
            j = j + 1;
        }
        if seen == 0 {
            d = wadd(d, 1);
        }
        k = k + 1;
    }
    return d;
}

// 1 when allowed CPU k is the first allowed CPU of its core.
@total fn ly_first_of_core(k: u64) -> u64 {
    if k >= LY_CMAX {
        return 0;
    }
    let j = 0;
    while j < k fuel 1024 {
        if ly_core[j] == ly_core[k] {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

// 1 when a hot role holds core co.
@total fn ly_core_held(co: u64) -> u64 {
    let r = 0;
    while r < LY_RMAX fuel 4 {
        if ly_rcore[r] == co {
            return 1;
        }
        r = r + 1;
    }
    return 0;
}

// Allowed cores behind L3 id l that no hot role holds.
@total fn ly_l3_free(l: u64) -> u64 {
    let n = 0;
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        if ly_l3v[k] == l && ly_core_held(ly_core[k]) == 0 && ly_first_of_core(k) == 1 {
            n = wadd(n, 1);
        }
        k = k + 1;
    }
    return n;
}

// The L3 with the most free cores (ties: the first CPU's), LY_NONE when none.
@total fn ly_l3_most() -> u64 {
    let best = LY_NONE;
    let bn = 0;
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        let f = ly_l3_free(ly_l3v[k]);
        if f > bn {
            bn = f;
            best = ly_l3v[k];
        }
        k = k + 1;
    }
    return best;
}

// The leader's L3: the one with the most allowed cores, where the hot
// roles go (ly_hot). Then the pool mask (all allowed CPUs until a hot role
// is reserved): its CPUs.
@total fn ly_plan_leader() -> u64 {
    let best = ly_l3_most();
    if best != LY_NONE {
        ly_l3l = best;
    }
    return ly_pool_mask();
}

// Reserves the next free core for hot role r: on the leader's L3 while it
// has one, else on the L3 with the most free cores. Its CPU, LY_NONE when
// none (too few cores, or a third of them held already).
@total fn ly_take(r: u64) -> u64 {
    if r >= LY_RMAX {
        return LY_NONE;
    }
    if ly_rcpu[r] != LY_NONE {
        return ly_rcpu[r];
    }
    if ly_nc < LY_HOTMIN || wmul(wadd(ly_nr, 1), 3) > ly_nc {
        return LY_NONE;
    }
    let l = ly_l3l;
    if ly_l3_free(l) == 0 {
        l = ly_l3_most();
        if l == LY_NONE {
            return LY_NONE;
        }
    }
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        if ly_l3v[k] == l && ly_core_held(ly_core[k]) == 0 && ly_first_of_core(k) == 1 {
            ly_rcpu[r] = ly_cpu[k];
            ly_rcore[r] = ly_core[k];
            ly_nr = wadd(ly_nr, 1);
            return ly_cpu[k];
        }
        k = k + 1;
    }
    return LY_NONE;
}

// ly_pm: the allowed CPUs whose core no hot role holds; ly_lm the same
// with the leader's core. ly_pm's CPUs.
@total fn ly_pool_mask() -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        ly_pm[i] = 0;
        ly_lm[i] = 0;
        i = i + 1;
    }
    let n = 0;
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        let c = ly_cpu[k];
        if c < LY_CMAX && ly_core_held(ly_core[k]) == 0 {
            ly_pm[c / 8] = ly_pm[c / 8] | (1 << (c % 8));
            n = wadd(n, 1);
        }
        if c < LY_CMAX && (ly_core_held(ly_core[k]) == 0 || ly_core[k] == ly_rcore[LY_R_LEADER]) {
            ly_lm[c / 8] = ly_lm[c / 8] | (1 << (c % 8));
        }
        k = k + 1;
    }
    return n;
}

// ---- the plan ----------------------------------------------------------------

// Allowed CPUs, at most the cgroup's quota.
fn ly_cpus() -> u64 {
    ly_probe();
    if ly_q != 0 && ly_q < ly_n {
        return ly_q;
    }
    return ly_n;
}

// The pool's CPUs: the allowed ones less the reserved cores' CPUs (at most
// the quota less one per reserved core), at least 1.
fn ly_pool() -> u64 {
    ly_probe();
    let f = 0;
    let c = 0;
    while c < LY_CMAX fuel 1024 {
        f = wadd(f, (ly_pm[c / 8] >> (c % 8)) & 1);
        c = c + 1;
    }
    if ly_q != 0 && ly_q > ly_nr && ly_q - ly_nr < f {
        f = ly_q - ly_nr;
    }
    if f == 0 {
        f = 1;
    }
    return f;
}

@total fn ly_clamp(v: u64, lo: u64, hi: u64) -> u64 {
    if v < lo {
        return lo;
    }
    if v > hi {
        return hi;
    }
    return v;
}

// MiB of memory this process's cgroup (or the machine) has.
fn ly_mib() -> u64 {
    ly_probe();
    return ly_mem;
}

// Pool p's default worker count (the table at the top of this file).
fn ly_count(p: u64) -> u64 {
    let n = ly_cpus();
    let m = ly_mib();
    if p == LY_FRONT {
        return ly_clamp(ly_pool(), 2, 16);
    }
    if p == LY_ADM {
        return 1;
    }
    if p == LY_R3 {
        return ly_r3(0);
    }
    if p == LY_R3D3 {
        let w = ly_clamp(n / 2, 1, 16);
        let mw = m / 4 / 1536;
        if mw < w {
            w = ly_clamp(mw, 1, 16);
        }
        return w;
    }
    if p == LY_V2ROOT {
        return ly_clamp(n, 1, 16);
    }
    if p == LY_V2IMP {
        let w = ly_clamp(n, 1, 32);
        let mw = m / 512;
        if mw < w {
            w = ly_clamp(mw, 1, 32);
        }
        return w;
    }
    if p == LY_PAR {
        let w = n / 4;
        if w < 2 {
            return 0;
        }
        return ly_clamp(w, 2, 16);
    }
    if p == LY_VSW {
        return ly_clamp(n / 2, 1, 16);
    }
    if p == LY_RCW {
        return ly_clamp(n / 4, 2, 16);
    }
    if p == LY_PIPE {
        return ly_clamp(n / 2, 1, 16);
    }
    if p == LY_BSW {
        if n >= 4 {
            return 1;
        }
        return 0;
    }
    if p == LY_NSEND {
        return ly_nsend(0);
    }
    return 1;
}

// The network senders for p other members (0: no member cap; docs/engine/
// sender.md, "Sizing"): one per LY_NS_K pool CPUs beyond the hot roles
// (the consensus thread, the leader and the sealer: LY_NS_RES, less the
// cores ly_hot reserved, which the pool's CPUs already exclude), and no
// more than one per LY_NS_M members, rounded up; at least 1, at most p
// and 16 (net/peers.tl NQ_SMAX). A member costs its sender ~0.12 us/tx of
// seal and write (AWS: 0.37 us/tx for 3 members), so LY_NS_M members are
// ~0.5 us/tx, half a core at 1M tx/s (est.); more senders than that only
// add wake-ups (each sleeps between entries).
const LY_NS_RES = 3;
const LY_NS_K = 4;
const LY_NS_M = 4;
fn ly_nsend(p: u64) -> u64 {
    let f = ly_pool();
    let r = 0;
    if ly_nr < LY_NS_RES {
        r = LY_NS_RES - ly_nr;
    }
    let s = 1;
    if f > r {
        s = (f - r) / LY_NS_K;
    }
    if p > 0 {
        let w = p / LY_NS_M;
        if p % LY_NS_M != 0 {
            w = wadd(w, 1);
        }
        if s > w {
            s = w;
        }
        if s > p {
            s = p;
        }
    }
    return ly_clamp(s, 1, 16);
}

// r3's workers in the in-memory node when each costs mib MiB of the
// cgroup's memory (the build's figure, 0: no limit; the full node mirrors
// its state into the mempool process, xe does not): n/2, 1 to 16, no more
// than fit.
fn ly_r3(mib: u64) -> u64 {
    let w = ly_clamp(ly_cpus() / 2, 1, 16);
    if mib > 0 {
        let mw = ly_mib() / mib;
        if mw < w {
            w = ly_clamp(mw, 1, 16);
        }
    }
    return w;
}

// The RPC pool's store (node/rpc_pool.tl pl_init): slots for two subpools
// of at most need entries each, each with 1,024 to spare for a promotion's
// overflow (2 * (need + 1024)): the smallest power of two from lo that holds
// them, at most hi (a power of two), and no more than an eighth of the
// memory holds at b bytes a slot, but never below lo.
fn ly_slots(need: u64, b: u64, lo: u64, hi: u64) -> u64 {
    let want = wmul(wadd(need, 1024), 2);
    let s = lo;
    let k = 0;
    while k < 64 && s < want && s < hi fuel 64 {
        s = wmul(s, 2);
        k = k + 1;
    }
    if s > hi {
        s = hi;
    }
    let fit = LY_NONE;
    if b > 0 {
        fit = wmul(ly_mib() / 8, 1048576) / b;
    }
    k = 0;
    while k < 64 && s > lo && s > fit fuel 64 {
        s = s / 2;
        k = k + 1;
    }
    return s;
}

// MiB of the memory cgroup's limit (memory.max, this cgroup's or an
// ancestor's, the smallest, when below the RAM), 0 when none limits it.
fn ly_cgmib() -> u64 {
    ly_probe();
    if ly_cg == 1 {
        return ly_mem;
    }
    return 0;
}

// Memory budget b's default, MiB:
//   d3tab  disk3's record table (its entries and indexes, shared memory
//          charged to the cgroup): 8192, or under a memory cgroup a sixth
//          of its limit when that is less, at least 1024 (4096 at a 24 GiB
//          cap), so it leaves room for r3's workers, the other processes
//          and the page cache (docs/REAL_STATE.md: at 8192 the cold-heavy
//          load filled it beside r3 until the cgroup killed the node)
fn ly_budget(b: u64) -> u64 {
    if b == LY_M_D3TAB {
        let c = ly_cgmib();
        let d = 8192;
        if c > 0 && c / 6 < d {
            d = c / 6;
            if d < 1024 {
                d = 1024;
            }
        }
        return d;
    }
    return 0;
}

// Budget b is v MiB (its env or ly_budget): v, kept for the startup line.
@total fn ly_mem_use(b: u64, v: u64) -> u64 {
    if b < LY_NM {
        ly_mact[b] = wadd(v, 1);
    }
    return v;
}

// Pool p runs v workers (its env or ly_count): v, kept for the startup line.
@total fn ly_use(p: u64, v: u64) -> u64 {
    if p < LY_NP {
        ly_act[p] = wadd(v, 1);
    }
    return v;
}

// Reserves a core for hot role r (LY_R_LEADER first, then LY_R_ADM,
// LY_R_SEAL), in the parent before the workers fork: its CPU, or LY_NONE
// (too few cores). The pool mask loses that core.
fn ly_hot(r: u64) -> u64 {
    ly_probe();
    let c = ly_take(r);
    ly_pool_mask();
    return c;
}

// Hot role r's CPU, LY_NONE when it has none.
fn ly_hot_cpu(r: u64) -> u64 {
    ly_probe();
    if r >= LY_RMAX {
        return LY_NONE;
    }
    return ly_rcpu[r];
}

// The L3 id of CPU cpu (0 when unknown or not allowed): xe_topo's rings
// across L3s take non-temporal stores.
fn ly_l3(cpu: u64) -> u64 {
    ly_probe();
    let k = 0;
    while k < ly_n && k < LY_CMAX fuel 1024 {
        if ly_cpu[k] == cpu {
            return ly_l3v[k];
        }
        k = k + 1;
    }
    return 0;
}

// sched_getaffinity (op 0) or sched_setaffinity (op 1) of process pid (0:
// this one) with the mask ly_rm, or sched_setaffinity with the pool's mask
// ly_pm (op 2) or the pool's and the leader's, ly_lm (op 3): the syscall's
// result (a negative errno when it fails).
@trusted("raw syscalls: sched_getaffinity(2) or sched_setaffinity(2) of process pid with one of its own 128-byte global masks, ly_rm, ly_pm or ly_lm") fn ly_aff(op: u64, pid: u64) -> u64 {
    if op == 0 {
        return syscall6(204, pid, 128, bufaddr(ly_rm), 0, 0, 0);
    }
    if op == 2 {
        return syscall6(203, pid, 128, bufaddr(ly_pm), 0, 0, 0);
    }
    if op == 3 {
        return syscall6(203, pid, 128, bufaddr(ly_lm), 0, 0, 0);
    }
    return syscall6(203, pid, 128, bufaddr(ly_rm), 0, 0, 0);
}

// In a forked pool worker, first thing: run on the pool's CPUs only (it
// inherited its parent's mask: a pinned leader's one CPU perhaps). Does
// nothing when no core is reserved (or this process never probed: a child
// has its parent's plan, so a parent that reserved nothing forked it).
@total fn ly_child() -> u64 {
    if ly_nr == 0 {
        return 0;
    }
    return ly_aff(2, 0);
}

// ly_child for a worker that runs while the leader waits for it (r3's at a
// block's close; TL_FULL_R3_ONL=0 keeps them on the pool's): the pool's CPUs
// and the leader's.
@total fn ly_child_l() -> u64 {
    if ly_nr == 0 {
        return 0;
    }
    return ly_aff(3, 0);
}

// ly_rm holding CPU c alone.
@total fn ly_rm_one(c: u64) -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        ly_rm[i] = 0;
        i = i + 1;
    }
    if c < LY_CMAX {
        ly_rm[c / 8] = 1 << (c % 8);
    }
    return 0;
}

// Pins this process to hot role r's CPU (the leader once its workers have
// forked; admission in its own process): 0, or LY_NONE when the role has
// no core.
fn ly_pin(r: u64) -> u64 {
    let c = ly_hot_cpu(r);
    if c >= LY_CMAX {
        return LY_NONE;
    }
    ly_rm_one(c);
    ly_aff(1, 0);
    return 0;
}

// Process pid (0: this one) onto the i-th CPU (mod their count) of its own
// current mask, when that mask has at least need CPUs (node/import.tl
// imp_rc_pin: the follower's root processes). 0.
@total fn ly_pin_nth(pid: u64, i: u64, need: u64) -> u64 {
    let j = 0;
    while j < 128 fuel 128 {
        ly_rm[j] = 0;
        j = j + 1;
    }
    let r = ly_aff(0, pid);
    if r == 0 || r >= 0xfffffffffffff000 {
        return 0;
    }
    let n = 0;
    let c = 0;
    while c < LY_CMAX fuel 1024 {
        n = wadd(n, (ly_rm[c / 8] >> (c % 8)) & 1);
        c = c + 1;
    }
    if n < 2 || n < need {
        return 0;
    }
    let want = i % n;
    let k = 0;
    let cpu = 0;
    c = 0;
    while c < LY_CMAX fuel 1024 {
        if ((ly_rm[c / 8] >> (c % 8)) & 1) == 1 {
            if k == want {
                cpu = c;
            }
            k = wadd(k, 1);
        }
        c = c + 1;
    }
    ly_rm_one(cpu);
    ly_aff(1, pid);
    return 0;
}

// ---- the startup line ----------------------------------------------------------

var ly_ob: [u8; 512];
var ly_on: u64;
var ly_k: [u8; 144] = "layout: cpus= cores= l3= quota= mem= leader= adm= seal= pool= front= adms= r3= r3d3= v2root= v2imp= par= vsw= rcw= pipe= bsw= nsend= d3tab=";

@total fn ly_oc(c: u64) -> u64 {
    if ly_on < 511 {
        ly_ob[ly_on] = c & 255;
        ly_on = ly_on + 1;
    }
    return 0;
}

// v in decimal, "-" for LY_NONE.
@total fn ly_onum(v: u64) -> u64 {
    if v == LY_NONE {
        ly_oc('-');
        return 0;
    }
    let k = ly_digits(v);
    while k < 20 fuel 20 {
        ly_oc(ly_dg[k]);
        k = k + 1;
    }
    return 0;
}

// The i-th label of ly_k, through its '=' (label 0 is "layout: cpus=").
@total fn ly_label(i: u64) -> u64 {
    let w = 0;
    let j = 0;
    while j < 144 && ly_k[j] != 0 fuel 144 {
        let c = ly_k[j];
        if w == i {
            ly_oc(c);
        }
        if c == '=' {
            w = wadd(w, 1);
            if w > i {
                return 0;
            }
        }
        j = j + 1;
    }
    return 0;
}

// The pool's CPUs as ranges (a-b,c).
@total fn ly_omask() -> u64 {
    let c = 0;
    let first = 1;
    let run = LY_NONE;
    while c < LY_CMAX fuel 1024 {
        let on = (ly_pm[c / 8] >> (c % 8)) & 1;
        if on == 1 && run == LY_NONE {
            run = c;
        }
        let nx = 0;
        if c + 1 < LY_CMAX {
            nx = (ly_pm[(c + 1) / 8] >> ((c + 1) % 8)) & 1;
        }
        if on == 1 && nx == 0 {
            if first == 0 {
                ly_oc(',');
            }
            first = 0;
            ly_onum(run);
            if c > run {
                ly_oc('-');
                ly_onum(c);
            }
            run = LY_NONE;
        }
        c = c + 1;
    }
    return 0;
}

// A pool's field: its count as used, else its default and '*' (a pool this
// process has not started).
fn ly_opool(p: u64) -> u64 {
    if p < LY_NP && ly_act[p] != 0 {
        ly_onum(wsub(ly_act[p], 1));
        return 0;
    }
    ly_onum(ly_count(p));
    ly_oc('*');
    return 0;
}

// Budget b as used, else its default starred, then M.
fn ly_obud(b: u64) -> u64 {
    if b < LY_NM && ly_mact[b] != 0 {
        ly_onum(wsub(ly_mact[b], 1));
    } else {
        ly_onum(ly_budget(b));
        ly_oc('*');
    }
    ly_oc('M');
    return 0;
}

// The startup line, on stderr: what the probe found, the reserved hot
// cores, the pool's CPUs and every pool's count (starred: the default of a
// pool not started here).
fn ly_report() -> u64 {
    return ly_report_to(2);
}

// The same on file descriptor fd.
fn ly_report_to(fd: u64) -> u64 {
    ly_probe();
    ly_on = 0;
    ly_label(0);
    ly_onum(ly_n);
    ly_label(1);
    ly_onum(ly_nc);
    ly_label(2);
    ly_onum(ly_nl3);
    ly_label(3);
    if ly_q == 0 {
        ly_onum(LY_NONE);
    } else {
        ly_onum(ly_q);
    }
    ly_label(4);
    ly_onum(ly_mem);
    ly_oc('M');
    if ly_cg == 1 {
        ly_oc('c');
    }
    ly_label(5);
    ly_onum(ly_rcpu[LY_R_LEADER]);
    ly_label(6);
    ly_onum(ly_rcpu[LY_R_ADM]);
    ly_label(7);
    ly_onum(ly_rcpu[LY_R_SEAL]);
    ly_label(8);
    ly_omask();
    let p = 0;
    while p < LY_NP fuel 12 {
        ly_label(9 + p);
        ly_opool(p);
        p = p + 1;
    }
    ly_label(9 + LY_NP);
    ly_obud(LY_M_D3TAB);
    ly_oc(10);
    syscall6(1, fd, bufaddr(ly_ob), ly_on, 0, 0, 0);
    return 0;
}

// The RPC pool's startup line (node/rpc_pool.tl pl_init) on file
// descriptor fd: its slots, each subpool's count cap as in effect, with the
// value its environment asked for when the store clamped it, and the byte
// caps in MiB:
//   pool: slots=262144 pending=120000 queued=50000 pending_mib=64 queued_mib=64
//   pool: slots=524288 pending=261120(clamped TL_POOL_PENDING=900000) ...
var ly_ps0: [u8; 16] = "pool: slots=";
var ly_ps1: [u8; 16] = " pending=";
var ly_ps2: [u8; 16] = " queued=";
var ly_ps3: [u8; 16] = " pending_mib=";
var ly_ps4: [u8; 16] = " queued_mib=";
var ly_ps5: [u8; 32] = "(clamped TL_POOL_PENDING=";
var ly_ps6: [u8; 32] = "(clamped TL_POOL_QUEUED=";

// The NUL-terminated string of a k-byte global at s onto the line.
@total @span(s, k) fn ly_ostr(s: u64, k: u64) -> u64 {
    let j = 0;
    while j < k && j < 64 fuel 64 {
        let c = load8(s + j);
        if c == 0 {
            break;
        }
        ly_oc(c);
        j = j + 1;
    }
    return 0;
}

fn ly_pool_report_to(fd: u64, slots: u64, cp: u64, rp: u64, cq: u64, rq: u64, mbp: u64, mbq: u64) -> u64 {
    ly_on = 0;
    ly_ostr(bufaddr(ly_ps0), 16);
    ly_onum(slots);
    ly_ostr(bufaddr(ly_ps1), 16);
    ly_onum(cp);
    if rp != cp {
        ly_ostr(bufaddr(ly_ps5), 32);
        ly_onum(rp);
        ly_oc(')');
    }
    ly_ostr(bufaddr(ly_ps2), 16);
    ly_onum(cq);
    if rq != cq {
        ly_ostr(bufaddr(ly_ps6), 32);
        ly_onum(rq);
        ly_oc(')');
    }
    ly_ostr(bufaddr(ly_ps3), 16);
    ly_onum(mbp);
    ly_ostr(bufaddr(ly_ps4), 16);
    ly_onum(mbq);
    ly_oc(10);
    syscall6(1, fd, bufaddr(ly_ob), ly_on, 0, 0, 0);
    return 0;
}
@kinds("outside the node: compares its LY_ kinds as numbers");
