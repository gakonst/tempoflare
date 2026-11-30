// Cross-block optimistic execution for a replay of a block file (the
// follower's Y lines): TL_PARX=<n> workers (1 to 64) run the transactions of
// the next window ahead of the in-order importer, Block-STM style,
// partitioned by sender. A window takes blocks (at most TL_PARX_WIN, default
// 1024) while their transactions fit pax_txmax (the driver counts them), so
// every transaction of the Y line goes through a window.
//
// The importer (the committer) forks the n workers once, at its first
// window, over its state after that window's parent block; they live until
// the Y line ends. For each window the committer copies the window's blocks
// into a staging buffer and publishes the window's generation. Each worker
// decodes every block of the window in place. Phase 1: worker w recovers
// the senders of the window's transactions g with g % n == w and names each
// one's owner, 1 + (the sender's first 8 bytes mod n), in its header. Phase
// 2 (after every worker finished phase 1): worker w opens each block over
// its own state (state_begin_block without a root, stacked on the window's
// first, exec_block_begin with that block's env) and runs the transactions
// it owns in order, recording every node read with the value it saw and
// every write (exec_par_run), then applies the record to its own state
// (exec_par_commit), so a sender's later transactions see its earlier ones.
// What the worker never sees (other senders' writes, system transactions, a
// block's end) shows up as a read that no longer matches.
//
// Keeping a worker on the committer's state without forking again: every
// node write the committer makes while workers live (node/rpc_trace_state.tl
// calls pax_lg_*) is appended to the window's write log, a shared buffer,
// and published block by block as the committer commits (an aborted block's
// writes are cut off again). A worker that ran its part of window g drops
// its own writes (state_abort: they were journaled since the window's first
// block) and replays the committer's log of window g as it grows, until the
// committer publishes window g + 1 (the log of g is then final), so its
// state is the committer's after g's last block, its tries left behind
// (state_par_settle: a worker never asks for a root). Staging buffers and
// logs alternate by the window's parity; the committer starts window g + 2
// only once every worker replayed the log of g. Anything the log cannot
// follow (a block left open, a log over PAX_LOGCAP, a write that failed, a
// dead worker, a window that ends early) has the next window fork the
// workers afresh.
//
// The committer imports each block as before; a non-system transaction
// whose header holds a record of this window goes through import.tl
// imp_px_exec: the record is replayed when every read still answers the
// same from the committer's state, else the transaction runs there. One
// whose record is not in yet runs there at once (its sender recovered
// there when no worker has yet): the committer publishes the transaction it
// is at (PAX_POS) and the workers skip what it passed. Roots,
// receipts, gas and the order of writes are the sequential ones whatever
// the workers did.
//
// Placement (pax_place, unless TL_PARX_PIN=0): the committer keeps a core
// to itself and the workers go one per core. The first CPU the process may
// run on is the committer's; its SMT siblings take no worker, so a busy
// worker never shares the committer's core. Each worker is pinned to one
// other core of the committer's package (its first thread; TL_PARX_SMT=1
// lets workers take the siblings as well), and TL_PARX is capped at the
// cores there are: past one worker per core a worker adds no records the
// committer would not have had, only one more copy of the state written
// page by page (every worker replays the whole log into its own copy) and
// a thread on a core the committer or another worker needs. A worker with
// nothing to do yields a few times, then sleeps 50 us between looks, so
// idle workers leave their cores (and an SMT sibling's share) alone; the
// committer keeps spinning for its records.
//
// Shared mapping (MAP_SHARED, forked into the workers): the control page
// (a phase-1 word per worker at 0, a log-replayed word per worker at
// PAX_ACK, the window words from PAX_GEN), then PAX_CAP transaction headers
// of PX_HDR bytes (import.tl's layout: the window's generation << 8 |
// state, record offset, record length, owner + 1 once the sender is
// recovered, sender, timing), then a PAX_WREG region per worker for its
// records. Two staging buffers (blocks, then their slots) and two logs are
// mappings of their own.
@deterministic;

const PAX_MAXW = 64;
const PAX_CAP = 1048576;
const PAX_HDR0 = 20480;      // the control page, then the transactions-root words (import.tl IMP_PA_TROOT, 2 x IMP_PA_TRB)
const PAX_ACK = 512;         // per worker: the last window whose log it replayed
const PAX_GEN = 1024;        // the window the committer runs
const PAX_CNT = 1032;        // blocks of window g, at PAX_CNT + 8 * (g % 2)
const PAX_LOGN = 1048;       // committed log bytes of window g, at PAX_LOGN + 8 * (g % 2)
const PAX_FIN = 1064;        // the last window whose log is final
const PAX_QUIT = 1072;       // 1: workers exit
const PAX_POS = 1080;        // the committer's window << 32 | the window transaction it is at (import.tl imp_px_exec)
const PAX_POSB = 1088;       // the committer's window << 32 | its block in the window
const PAX_TXN = 1096;        // transactions of window g, at PAX_TXN + 8 * (g % 2)
const PAX_RMAX = 1536;       // per worker: the most record bytes it used in a window
const PAX_WT = 2048;         // per worker (TL_PAR_TIME): microseconds in phase 1, the window, the log, idle (4 words)
const PAX_STAGE = 134217728; // block bytes a window stages (drivers/node_follow.tl YF_CAP)
const PAX_SSZ = 135266304;   // a staging buffer: PAX_STAGE bytes, then 65536 slots of 16
const PAX_LOGCAP = 1073741824;
const PAX_WREG = 1073741824;   // record bytes per worker and window (touched as used)
const PAX_NONE = 18446744073709551615;
const PAX_TABW = 13634048;   // words of the control page, the headers and the helper's senders: PAX_REG0 / 8
const PAX_SIDE0 = 75517952;  // PAX_HDR0 + PX_HDR * PAX_CAP: per header, the senders helper's sender and its window (pax_rhelp, 4 words)
const PAX_REG0 = 109072384;  // PAX_SIDE0 + 32 * PAX_CAP: worker w's record region at PAX_REG0 + w * PAX_WREG
const PAX_HW = 9;            // words per header (PX_HDR / 8)
const PAX_BAD = 96;          // exit code of the halting checks below
@range(64) var pax_w: u64;   // workers (0: off)
@range(65536) var pax_win: u64;  // blocks per window
@range(140737488355328) @mode(contended) var pax_tab: u64;  // the shared mapping (MAP_SHARED: contended, tl0c/modes.tl)
@range(140737488355328) var pax_stg: u64;  // the two staging buffers
@range(140737488355328) var pax_lgm: u64;  // the two write logs
var pax_off: u64;            // per window block: offset, length (worker: in its staging buffer)
@range(65536) var pax_cnt: u64;  // blocks in this window
var pax_i: u64;              // window blocks the committer consumed
var pax_g: u64;              // window transactions before block pax_i
@range(64) var pax_live: u64;    // workers forked and running
var pax_base: u64;           // the window's first byte (worker: in its staging buffer)
var pax_snd: u64;            // worker: sender scratch (32 bytes)
var pax_gen: u64;            // window generation (headers of older ones are pending)
var pax_fork_us: u64;        // committer: starting windows (forks, staging, waiting for workers)
var pax_forks: u64;          // times the workers were forked
var pax_wl: u64;             // committer: 1 while writes go to the log
@range(1) var pax_lp: u64;   // the log being written (parity)
@range(1073741824) var pax_ln: u64;  // its bytes, the open block's too
var pax_lb: u64;             // the open block's first byte (PAX_NONE: none)
var pax_lbad: u64;           // 1: the log missed something (fork afresh)
var pax_open: u64;           // worker: a window block is open over its state
var pax_lbl: [u8; 128] = " parx_windows= parx_fork_us= parx_rep= parx_run= parx_wait_us= parx_commit_us= parx_local_us= parx_forks= parx_workers=";
var pax_lbl3: [u8; 32] = " parx_hint= parx_hoff= parx_xn=";
var pax_lbl2: [u8; 128] = " parx_txs= parx_late= parx_self= parx_inv= parx_rec_max= parx_log_max= parx_win_txs= parx_wr_us= parx_wx_us=";
var pax_k7: [u8; 16] = "TL_PARX_TXS=";
var pax_k8: [u8; 16] = "TL_PARX_REC=";
var pax_k9: [u8; 16] = "TL_PX_SCHED=";
var pax_k10: [u8; 24] = "TL_PX_SCHED_CAP=";
const PAX_SCHED = 1112;      // TL_PX_SCHED: the window << 24 | its slices worker 0 grouped (pax_sched_try)
const PAX_SKEW = 4;          // side-table words per window transaction (import.tl PXS_EW)
var pax_sched: u64;          // TL_PX_SCHED (default 1): conflict groups decide the owners (2: tests, groups spread round robin)
var pax_scap: u64;           // TL_PX_SCHED_CAP (default 400): a group's cap, percent of a worker's share of a slice
@range(140737488355328) var pax_skm: u64;  // the side table of predicted keys (shared)
var pax_wid: u64;            // worker: its index
var pax_cf: u64;            // worker: slices it did phase 1 of
var pax_csub: u64;            // worker: blocks per slice
var pax_ccnt: u64;            // worker: blocks in the window
var pax_sn: u64;            // worker 0: slices grouped
var pax_sg: u64;             // worker 0: window transactions before slice pax_sn
var pax_rec: u64;            // TL_PARX_REC (default 1): workers record transactions (0: senders only)
var pax_txw: u64;            // transactions a window takes (TL_PARX_TXS, else pax_auto)
var pax_txs: u64;            // committer: window transactions so far
var pax_lnmax: u64;          // committer: the longest window log
var pax_txn: u64;            // window transactions the driver counted (pax_start)
var pax_k1: [u8; 16] = "TL_PARX=";
var pax_k2: [u8; 16] = "TL_PARX_WIN=";
var pax_k3: [u8; 16] = "TL_PARX_WAIT=";
var pax_k4: [u8; 16] = "TL_PARX_PIN=";
var pax_k5: [u8; 16] = "TL_PARX_SMT=";
const PAX_NCPU = 1024;       // CPUs a mask holds
var pax_pin: u64;            // 1: the workers are pinned (pax_cpu)
var pax_cpu: [u64; 64];      // worker w's CPU
var pax_cm: [u8; 128];       // the committer's CPUs (the allowed ones less the workers')
var pax_am: [u8; 128];       // scratch masks
var pax_sm: [u8; 128];
var pax_tm: [u8; 128];
var pax_pm: [u8; 128];
var pax_path: [u8; 96];
var pax_rd: [u8; 512];
var pax_sp: [u8; 32] = "/sys/devices/system/cpu/cpu";
var pax_st: [u8; 32] = "/topology/thread_siblings_list";
var pax_sc: [u8; 32] = "/topology/core_siblings_list";
var pax_ts: [u8; 16];        // nanosleep
var pax_k6: [u8; 16] = "TL_PARX_D=";
var pax_k11: [u8; 16] = "TL_NOCOW=";
var pax_k12: [u8; 16] = "TL_PARX_OWN=";
var pax_k13: [u8; 16] = "TL_PARX_SPEC=";
var pax_spec: u64;           // TL_PARX_SPEC (default 1): workers speculate a sender's nonce (handler.tl exec_par_run)
var pax_lbl5: [u8; 32] = " parx_spec= parx_specbad=";
var pax_k14: [u8; 16] = "TL_PX_PERSIST=";
var pax_k15: [u8; 16] = "TL_PX_EARLY=";
var pax_k16: [u8; 16] = "TL_PX_EARLY_S=";
var pax_k17: [u8; 16] = "TL_PX_W0CUT=";
var pax_k18: [u8; 16] = "TL_PX_RHELP=";
var pax_lbl7: [u8; 16] = " parx_early=";
// TL_PX_EARLY=e (default 3, 0 off): with e window blocks left the committer
// stages the next window (pax_stage, into the staging buffer of its
// parity, free since the workers replayed the log two windows back) and
// publishes it at PAX_NXT; a worker idle in the log of its window
// (pax_follow) once its part of it ran does phase 1 of the next window's
// first TL_PX_EARLY_S slices (default 2; pax_early), and worker 0 groups
// them, so at the window's start phase 2 waits only for the log's tail.
// Window g's headers then start at (g % 2) * PAX_HALF (pax_hb): the
// committer still reads window g's while the next one's are written.
const PAX_NXT = 1200;        // TL_PX_EARLY: the window staged ahead (pax_stage)
const PAX_HALF = 524288;     // TL_PX_EARLY: headers per window parity
var pax_ex: u64;             // TL_PX_EARLY
var pax_es: u64;             // TL_PX_EARLY_S
var pax_nx: u64;             // committer: the window staged ahead, 0 none
var pax_ncnt: u64;           // its blocks
var pax_ntx: u64;            // its transactions
var pax_ntry: u64;           // the window whose next one was staged or tried (1 + generation)
var pax_npre: u64;           // windows published staged ahead
var pax_cok: u64;            // worker: 1 when its part of the window ran whole (pax_child)
var pax_eg: u64;             // worker: the window phase 1 ran early for (0 none)
var pax_ef: u64;             // its slices done
var pax_efg: u64;            // window transactions (from pax_hb) before slice pax_ef
var pax_esn: u64;            // worker 0: its slices grouped
var pax_esg: u64;            // worker 0: window transactions before slice pax_esn
var pax_exn: u64;            // the expiring-nonce count so far (pax_xn)
var pax_ebad: u64;           // 1: a block of it did not decode
var pax_lbl6: [u8; 48] = " parx_wwait_us= parx_waits=";
// An unset TL_PARX_WAIT waits for each record once pax_place has put the
// committer and every worker on a CPU of its own with at least 8 CPUs
// allowed: the committer's spin then takes no worker's time, and running a
// late record itself costs it more than the wait (box 1d7b, 16 cores, synth
// 200 x 16000, N=3: 6,887 +-29 to 7,342 +-14 Mgas/s, every root checked).
// On a host short of CPUs (the Hand's 4-CPU quota) the spin takes the
// workers' quota, so it stays off there; TL_PARX_WAIT=0 or 1 overrides.
var pax_wdef: u64;           // 1: TL_PARX_WAIT unset
var pax_wauto: u64;          // 1: pax_place gave the committer and each worker a CPU, 8+ allowed
var pax_ps: u64;             // TL_PX_PERSIST (default 0): the committer forks worker 0 alone, the rest fork in a tree (pax_tree); 2 the canary (no death signal in the tree)
var pax_pp: u64;             // TL_PX_PERSIST: shared pid slots, worker w's in word w (0 not yet forked, PAX_NONE its fork failed)
var pax_cpid: u64;           // the committer's pid (every worker and the roots helper die with it)
var pax_hpid: u64;           // committer: the roots helper's pid, 0 none (pax_helper)
var pax_rh: u64;             // TL_PX_RHELP (default 1, 0 off): the senders helper beside the roots helper (pax_rhelp)
var pax_rpid: u64;           // committer: the senders helper's pid, 0 none
var pax_rg: [u64; 65536];    // senders helper: per window block, its first header
var pax_lbl4: [u8; 48] = " parx_oskip= parx_ochk= parx_ooff= parx_otaint=";
var pax_shw: [u64; 2];       // TL_NOCOW: staging bytes populated, per buffer (pax_spop)
var pax_nc: u64;             // TL_NOCOW (default 1): store/state.tl st_x_on, handler.tl exec_nocow_fresh
var pax_d: u64;              // TL_PARX_D (default 1): roots on another core with the workers (k >= 2: on k)
var pax_dauto: u64;          // set before pax_init: 1 lets an unset TL_PARX_D split each root over 3 when 16 to 23 CPUs are allowed, over 4 from 24 (drivers/node_follow.tl, no D line)
var pax_dm: [u8; 128];       // pax_droots: the CPUs allowed; pax_dpin: the verifier's
var pax_co: [u8; 128];       // pax_dpin: the committer's (its core)
var pax_dp: u64;             // 1: the verifier is pinned beside the committer's core
var pax_dwant: u64;          // set before pax_init: 1 when a verifier runs or will (drivers/node_follow.tl)
var pax_dline: u64;          // set before pax_init: a D line's root processes (0: none)

// Halts on a state the committer and workers never reach (each check stands
// where the unchecked code trapped or read past a buffer).
fn pax_bad() -> ! {
    rt_fatal(PAX_BAD);
    return 0;
}

// The shared and per-process tables as spans of their lengths. Each halts
// while its table is unmapped (0).
@trusted("pax_tab is 0 or the nd_shm map pax_init makes (its only assignment) of PAX_REG0 + w * PAX_WREG bytes, at least PAX_TABW * 8; halts on 0") @span(return, PAX_TABW * 8) @mode(return: contended) @atomic fn pax_g_tab() -> u64 {
    if pax_tab == 0 {
        return pax_bad();
    }
    return pax_tab;
}

@trusted("pax_off is 0, pax_init's rt_alloc(16 * 65536) or a worker's pax_stg + p * PAX_SSZ + PAX_STAGE (the 16 * 65536 slot bytes ending its PAX_SSZ staging buffer); halts on 0") @span(return, 131072 * 8) fn pax_g_off() -> u64 {
    if pax_off == 0 {
        return pax_bad();
    }
    return pax_off;
}

@span(return, 65536 * 8) fn pax_g_bn() -> u64 {
    if pax_bn == 0 {
        return pax_bad();
    }
    return pax_bn;
}

@halts("unreviewed") @span(return, 64) fn pax_g_snd() -> u64 {
    if pax_snd == 0 {
        return pax_bad();
    }
    return pax_snd;
}

// Word o / 8 (o a multiple of 8) of the control page and headers.
@atomic @pre(o < 75501568) fn pax_tld(o: u64) -> u64 {
    return span_ld64(pax_g_tab(), PAX_TABW, o / 8);
}

@atomic @pre(o < 75501568) fn pax_tst(o: u64, v: u64) -> u64 {
    return span_st64(pax_g_tab(), PAX_TABW, o / 8, v);
}

// Word f of transaction header gk (import.tl's PX_HDR layout).
@atomic @pre(gk < PAX_CAP && f < PAX_HW) fn pax_hld(gk: u64, f: u64) -> u64 {
    return span_ld64(pax_g_tab(), PAX_TABW, PAX_HDR0 / 8 + PAX_HW * gk + f);
}

@atomic @pre(gk < PAX_CAP && f < PAX_HW) fn pax_hst(gk: u64, f: u64, v: u64) -> u64 {
    return span_st64(pax_g_tab(), PAX_TABW, PAX_HDR0 / 8 + PAX_HW * gk + f, v);
}

// Word f of header gk's entry in the senders helper's table (pax_rhelp):
// the sender in words 0 to 2 (20 bytes), the window it is for plus 1 in 3.
@atomic @pre(gk < PAX_CAP && f < 4) fn pax_sld(gk: u64, f: u64) -> u64 {
    return span_ld64(pax_g_tab(), PAX_TABW, PAX_SIDE0 / 8 + 4 * gk + f);
}

@atomic @pre(gk < PAX_CAP && f < 4) fn pax_sst(gk: u64, f: u64, v: u64) -> u64 {
    return span_st64(pax_g_tab(), PAX_TABW, PAX_SIDE0 / 8 + 4 * gk + f, v);
}

// An owned slice of the shared mapping at byte o (tl0c/modes.tl: an @atomic
// accessor's declared result is its audited claim): worker w's record
// region and its senders' slots (only w writes them, by the partition
// g % n == w), the headers worker 0 groups between the phase-1 barrier and
// PAX_SCHED's publish, and the committer's reads of headers the workers
// published (import.tl imp_pa_*). Everything else goes through the word
// accessors above.
@mode(return: uncontended) @atomic fn pax_own(o: u64) -> u64 {
    return pax_tab + o;
}

// The same claim over the whole table, as a span (the summary's counters,
// which only the committer reads after the window's barrier).
@span(return, PAX_TABW * 8) @mode(return: uncontended) @atomic fn pax_g_own() -> u64 {
    return pax_g_tab();
}

// The node codec's pool (node/codec.tl) as the block decoder left it: a
// slot past the pool halts where its read trapped.
fn pax_l(i: u64) -> u64 {
    if i < POOL { return pl[i]; }
    return pax_bad();
}

// ---- placement (TL_PARX_PIN) ----

// Bit c of the 128-byte CPU mask m.
@pre(c < PAX_NCPU) fn pax_bit(m: u64, c: u64) -> u64 {
    return (span_ld8(m, 128, c / 8) >> (c % 8)) & 1;
}

@pre(c < PAX_NCPU) fn pax_set(m: u64, c: u64) -> u64 {
    span_st8(m, 128, c / 8, (span_ld8(m, 128, c / 8) | (1 << (c % 8))) & 255);
    return 0;
}

fn pax_zero(m: u64) -> u64 {
    let i = 0;
    while i < 128 fuel 128 {
        span_st8(m, 128, i, 0);
        i = i + 1;
    }
    return 0;
}

// The CPUs listed in CPU c's sysfs file f (fl bytes, at most 30, from a
// 32-byte buffer) into mask m: 1 when it reads.
@pre(c < PAX_NCPU && fl <= 30) fn pax_cpus(c: u64, f: u64, fl: u64, m: u64) -> u64 {
    pax_zero(m);
    let i = 0;
    while i < 27 fuel 27 {
        pax_path[i] = pax_sp[i];
        i = i + 1;
    }
    let n = 27;                  // c in decimal (below PAX_NCPU: at most four digits)
    if c >= 1000 {
        pax_path[n] = 48 + (c / 1000) % 10;
        n = n + 1;
    }
    if c >= 100 {
        pax_path[n] = 48 + (c / 100) % 10;
        n = n + 1;
    }
    if c >= 10 {
        pax_path[n] = 48 + (c / 10) % 10;
        n = n + 1;
    }
    pax_path[n] = 48 + c % 10;
    n = n + 1;
    i = 0;
    while i < fl fuel 30 {
        pax_path[n + i] = span_ld8(f, 32, i) & 255;
        i = i + 1;
    }
    pax_path[n + fl] = 0;
    let r = pax_read();
    if r == 0 {
        return 0;
    }
    if r > 511 {
        return pax_bad();        // read(2) of at most 511 bytes
    }
    let k = 0;
    let a = 0;                   // the number being read
    let got = 0;
    let lo = PAX_NONE;           // a range's first CPU
    while k <= r fuel 512 {
        let ch = 10;
        if k < r {
            ch = pax_rd[k];
        }
        if ch >= 48 && ch <= 57 {
            if a > 1844674407370955160 {
                return pax_bad();    // a * 10 + 9 overflows
            }
            a = a * 10 + (ch - 48);
            got = 1;
        } else if ch == 45 {
            lo = a;
            a = 0;
            got = 0;
        } else {
            if got == 1 {
                let s = a;
                if lo != PAX_NONE && lo < a {
                    s = lo;
                }
                while s <= a && s < PAX_NCPU fuel PAX_NCPU {
                    pax_set(m, s);
                    s = s + 1;
                }
            }
            a = 0;
            got = 0;
            lo = PAX_NONE;
        }
        k = k + 1;
    }
    return 1;
}

// 1 when CPU c is the first thread of its core.
@pre(c < PAX_NCPU) fn pax_first(c: u64) -> u64 {
    let t = bufaddr(pax_tm);
    if pax_cpus(c, bufaddr(pax_st), 30, t) == 0 {
        return 1;
    }
    let j = 0;
    while j < c fuel PAX_NCPU {
        if pax_bit(t, j) == 1 {
            return 0;
        }
        j = j + 1;
    }
    return 1;
}

@pre(w <= PAX_MAXW) fn pax_place(w: u64, smt: u64) -> u64 {
    let m = bufaddr(pax_am);
    pax_zero(m);
    let nb = nd_getaff(m);
    if slt(nb, 1) == 1 {
        return w;
    }
    let c0 = PAX_NONE;
    let na = 0;                  // CPUs allowed
    let c = 0;
    while c < PAX_NCPU fuel PAX_NCPU {
        if pax_bit(m, c) == 1 {
            if c0 == PAX_NONE {
                c0 = c;
            }
            if na < PAX_NCPU {
                na = na + 1;
            }
        }
        c = c + 1;
    }
    if c0 >= PAX_NCPU {
        return w;                // no CPU allowed (c0 is a CPU or PAX_NONE)
    }
    let wmax = 1;                // unplaced: at most one worker per other CPU
    if na > 2 {
        wmax = na - 1;
    }
    if w > wmax {
        w = wmax;
    }
    // An unset TL_PARX_D on 24 or more allowed CPUs splits each root over
    // 4 processes (Moderato 350001-355000 replay, median Mgas/s: 6,173
    // against 5,184 with one root process at 16 cores, 6,051 against 5,458
    // at 48), on 16 to 23 over 3: 12 workers leave the verifier, its
    // helpers and the receipts verifier three cores (synth 200x16000 at 16
    // cores, Nov 25: 13 workers no longer bound it, 14 or 15 gain nothing;
    // 2 root cores carried ~31 s of root work: 14,326 -> 14,571 Mgas/s).
    if pax_dauto == 1 && na >= 16 {
        pax_d = 4;
        if na < 24 {
            pax_d = 3;
        }
    }
    let s = bufaddr(pax_sm);     // the committer's core
    pax_cpus(c0, bufaddr(pax_st), 30, s);
    pax_set(s, c0);
    let pk = bufaddr(pax_pm);    // its package (all of them when unknown)
    if pax_cpus(c0, bufaddr(pax_sc), 28, pk) == 0 {
        let i = 0;
        while i < 128 fuel 128 {
            pax_pm[i] = 255;
            i = i + 1;
        }
    }
    let n = 0;
    let pass = 0;
    while pass < 2 && n < w fuel 2 {
        c = 0;
        while c < PAX_NCPU && n < w fuel PAX_NCPU {
            if pax_bit(m, c) == 1 && pax_bit(s, c) == 0 && pax_bit(pk, c) == 1 && pax_first(c) == 1 - pass {
                pax_cpu[n] = c;
                n = n + 1;
            }
            c = c + 1;
        }
        if smt == 0 {
            break;
        }
        pass = pass + 1;
    }
    if n == 0 {
        return w;
    }
    if n > PAX_MAXW {
        return pax_bad();        // n < w <= PAX_MAXW
    }
    if na >= 8 {
        pax_wauto = 1;           // the committer and each worker on a CPU of their own
    }
    pax_cmask(n);
    // the roots verifier (TL_PARX_D) needs a core of its own: when the
    // workers took every other one, the last worker's goes to it, from three
    // workers on (the workers but one run a few percent of the records; the
    // roots are a third of the committer's time). TL_PARX_D=k (k >= 2)
    // splits each root between k processes (store/trie_async.tl pv_): the
    // last workers' cores go to them until k are free or two workers are left
    while pax_d != 0 && pax_dwant == 1 && n >= 3 && pax_nfree() < pax_d fuel PAX_MAXW {
        n = n - 1;
        pax_cmask(n);
    }
    pax_pin = 1;
    return n;
}

// pax_cm: the allowed CPUs (pax_am) less the cores of the first n workers
// (the committer's core, pax_sm, kept).
@pre(n <= PAX_MAXW) fn pax_cmask(n: u64) -> u64 {
    let j = 0;
    while j < 128 fuel 128 {
        pax_cm[j] = pax_am[j];
        j = j + 1;
    }
    let t = bufaddr(pax_tm);
    let i = 0;
    while i < n fuel PAX_MAXW {
        let ci = pax_cpu[i];
        if ci >= PAX_NCPU {
            return pax_bad();    // set from c < PAX_NCPU above
        }
        if pax_cpus(ci, bufaddr(pax_st), 30, t) == 0 {
            pax_zero(t);
        }
        pax_set(t, ci);
        j = 0;
        while j < 128 fuel 128 {
            pax_cm[j] = pax_cm[j] & (255 - (pax_tm[j] & (255 - pax_sm[j])));
            j = j + 1;
        }
        i = i + 1;
    }
    return 0;
}

// The CPUs of pax_cm outside the committer's core.
fn pax_nfree() -> u64 {
    let c = 0;
    let k = 0;
    while c < PAX_NCPU fuel PAX_NCPU {
        if pax_bit(bufaddr(pax_cm), c) == 1 && pax_bit(bufaddr(pax_sm), c) == 0 && k < PAX_NCPU {
            k = k + 1;
        }
        c = c + 1;
    }
    return k;
}

// 1 when pax_cm holds a CPU outside the committer's core.
fn pax_free() -> u64 {
    let c = 0;
    while c < PAX_NCPU fuel PAX_NCPU {
        if pax_bit(bufaddr(pax_cm), c) == 1 && pax_bit(bufaddr(pax_sm), c) == 0 {
            return 1;
        }
        c = c + 1;
    }
    return 0;
}

// The roots verifier (pid, forked before the workers) onto the CPUs the
// committer has outside its own core, and the committer then onto its core
// alone (pax_start), so neither takes the other's (placed only).
fn pax_dpin(pid: u64) -> u64 {
    if pax_pin == 0 || pid == 0 || pax_free() == 0 {
        return 0;
    }
    let j = 0;
    while j < 128 fuel 128 {
        pax_dm[j] = pax_cm[j] & (255 - pax_sm[j]);
        pax_co[j] = pax_cm[j] & pax_sm[j];
        j = j + 1;
    }
    pax_affine_pid(pid, bufaddr(pax_dm));
    pax_dp = 1;
    return 0;
}

@pre(w < PAX_MAXW) fn pax_pinw(w: u64) -> u64 {
    if pax_pin == 0 {
        return 0;
    }
    let ci = pax_cpu[w];
    if ci >= PAX_NCPU {
        return pax_bad();
    }
    let t = bufaddr(pax_tm);
    pax_zero(t);
    pax_set(t, ci);
    pax_affine(t);
    return 0;
}

// The nap counter of a waiting loop: pax_nap only tells i < 64 apart.
fn pax_napn(i: u64) -> u64 {
    if i < 64 {
        return i + 1;
    }
    return i;
}

@mem_once("its first statement sets pax_off to an arena block, and pax_off only ever moves within the stage it points into (pax_base + PAX_STAGE) or back to a value saved from it, never to 0: tl0c/mem.tl proves neither") fn pax_init() -> u64 {
    if pax_off != 0 {
        return 0;
    }
    pax_off = rt_alloc(16 * 65536);
    pax_snd = rt_alloc(64);
    pax_bn = rt_alloc(8 * 65536);
    pax_lb = PAX_NONE;
    let w = imp_env(bufaddr(pax_k1), 8, 0);
    let win = imp_env(bufaddr(pax_k2), 12, 1024);
    imp_pa_wait = imp_env(bufaddr(pax_k3), 13, 2);
    pax_wdef = 0;
    if imp_pa_wait == 2 {
        imp_pa_wait = 0;         // unset: waiting when pax_place gives every worker its own core (pax_wauto)
        pax_wdef = 1;
    }
    let pin = imp_env(bufaddr(pax_k4), 12, 1);
    let smt = imp_env(bufaddr(pax_k5), 12, 0);
    pax_d = imp_env(bufaddr(pax_k6), 10, 1099511627776);
    if pax_d == 1099511627776 {
        pax_d = 1;               // unset: pax_place may raise it to 3 or 4 (pax_dauto)
        if imp_rc != 0 && pax_dline > pax_d {
            pax_d = pax_dline;   // TL_RC (default on): a core for each of a D line's root processes
        }
    } else {
        pax_dauto = 0;
    }
    pax_txw = imp_env(bufaddr(pax_k7), 12, 0);
    pax_rec = imp_env(bufaddr(pax_k8), 12, 1);
    pax_sched = imp_env(bufaddr(pax_k9), 12, 1);
    pax_scap = imp_env(bufaddr(pax_k10), 16, 400);
    pax_nc = imp_env(bufaddr(pax_k11), 9, 1);
    exec_par_omode(imp_env(bufaddr(pax_k12), 12, 1));
    pax_spec = imp_env(bufaddr(pax_k13), 13, 1);
    pax_ps = imp_env(bufaddr(pax_k14), 14, 0);
    pax_ex = imp_env(bufaddr(pax_k15), 12, 3);
    pax_es = imp_env(bufaddr(pax_k16), 14, 2);
    let cut = imp_env(bufaddr(pax_k17), 12, 100);
    pax_rh = imp_env(bufaddr(pax_k18), 12, 1);
    exec_par_smode(pax_spec, 0);
    if win == 0 {
        win = 1;
    }
    if win > 65536 {
        win = 65536;
    }
    pax_win = win;
    if w > PAX_MAXW {
        w = PAX_MAXW;
    }
    if w == 0 || pax_settle() != 0 {
        return 0;                // (the workers need the full state)
    }
    if pin != 0 {
        w = pax_place(w, smt);
        if w > PAX_MAXW {
            return pax_bad();    // pax_place only lowers w
        }
    }
    if pax_wdef == 1 && pax_wauto == 1 {
        imp_pa_wait = 1;
    }
    if cut == 100 {
        cut = 0;                 // unset: worker 0 groups for 8 or more (pax_sched_try)
        if w >= 8 {
            cut = 30;
        }
    }
    pxs_cut = cut % 100;
    let m = nd_shm(PAX_REG0 + w * PAX_WREG);
    let s = nd_shm(2 * PAX_SSZ);
    let l = nd_shm(2 * PAX_LOGCAP);
    if m == 0 || s == 0 || l == 0 {
        return 0;
    }
    if m >= 140737488355328 || s >= 140737488355328 || l >= 140737488355328 {
        return pax_bad();        // user mappings lie below 2^47
    }
    pax_tab = m;
    pax_stg = s;
    pax_lgm = l;
    if pax_ps != 0 {
        let q = nd_shm(8 * PAX_MAXW);
        if q == 0 || q >= 140737488355328 {
            pax_ps = 0;
        } else {
            pax_pp = q;
        }
    }
    if pax_sched != 0 && w >= 2 {
        let k = nd_shm(8 * PAX_SKEW * PAX_CAP);
        if k == 0 || k >= 140737488355328 {
            pax_sched = 0;
        } else {
            pax_skm = k;
        }
    } else {
        pax_sched = 0;
    }
    pax_w = w;
    return 0;
}

// 1 when TL_PARX runs with the state roots on another core (TL_PARX_D,
// default 1): drivers/node_follow.tl then starts the D line's verifier
// before the first window of a replay (Q line) unless a D line did. Only
// while a core is left beside the committer's and the workers' (placed:
// a CPU the committer may run on outside its own core; unplaced: two CPUs
// more than workers), since a verifier that takes a worker's core costs
// more than it saves.
fn pax_droots() -> u64 {
    if pax_w == 0 || pax_d == 0 {
        return 0;
    }
    if pax_pin == 1 {
        return pax_free();
    }
    let m = bufaddr(pax_dm);
    pax_zero(m);
    if slt(nd_getaff(m), 1) == 1 {
        return 0;
    }
    let na = 0;
    let c = 0;
    while c < PAX_NCPU fuel PAX_NCPU {
        if pax_bit(m, c) == 1 && na < PAX_NCPU {
            na = na + 1;
        }
        c = c + 1;
    }
    if na < pax_w + 2 {
        return 0;
    }
    return 1;
}

// Workers (0: off), the most blocks a window takes, the slots the driver
// fills before pax_start (per block: offset from the window's first byte,
// length).
fn pax_on() -> u64 {
    return pax_w;
}

fn pax_max() -> u64 {
    return pax_win;
}

fn pax_slots() -> u64 {
    return pax_off;
}

// The most transactions the next window takes, given its first block's
// (b0): TL_PARX_TXS when set, else pax_auto. A window always takes its
// first block whole, so with at most PAX_CAP - IMP_MAX_TX here every
// window transaction gets a header and none runs outside a window.
fn pax_txmax(b0: u64) -> u64 {
    let t = pax_txw;
    if t == 0 {
        t = pax_auto(b0);
    }
    if t > PAX_CAP - IMP_MAX_TX {
        t = PAX_CAP - IMP_MAX_TX;
    }
    if pax_ex != 0 && t > PAX_HALF - IMP_MAX_TX {
        t = PAX_HALF - IMP_MAX_TX;
    }
    if t == 0 {
        t = 1;
    }
    return t;
}

// The window's size in transactions when TL_PARX_TXS is unset:
// PAX_WTX per worker and at least two blocks like its first. Small windows
// keep the workers' state close to the committer's (a worker sees the
// committer's writes only at a window's end, so a record's reads go stale
// as the window goes on), while each worker still gets a few slices of
// senders and records per window. On the synthetic heavy chain (16,000
// txs a block) at 4 cores (2 workers): 32,768 against 65,536 and 131,072,
// 2,585 against 2,299 and 2,257 Mgas/s over 50 blocks.
const PAX_WTX = 16384;
fn pax_auto(b0: u64) -> u64 {
    let t = PAX_WTX * pax_w;
    if pax_ps != 0 {
        t = pax_adapt(t);
    }
    if b0 <= IMP_MAX_TX && t < 2 * b0 {
        t = 2 * b0;
    }
    return t;
}

// TL_PX_PERSIST: the window size adapts to which of the two ways records
// fail costs the committer more over the last window. A refused record
// (parx_inv) read what another worker wrote earlier in the window, which
// a shorter window avoids, since every worker's state catches up with the
// committer's at each window's end; a late one (parx_late) is a worker
// still behind, which a longer window avoids, since at a window's start the
// workers have no lead on the committer. So the next window halves when
// the last one refused more records than it found late (down to
// PAX_AMIN), and doubles when it found more late than refused (up to the
// size without TL_PX_PERSIST, mx). The first window is PAX_AMIN.
const PAX_AMIN = 4096;
var pax_aw: u64;             // TL_PX_PERSIST: the adapted window size (0 before the first)
var pax_ag: u64;             // the window generation it was adapted at
var pax_al: u64;             // imp_px_late then
var pax_ai: u64;             // imp_px_inv then
fn pax_adapt(mx: u64) -> u64 {
    if mx < PAX_AMIN {
        return mx;
    }
    if pax_aw == 0 {
        pax_aw = PAX_AMIN;
    } else if pax_ag != pax_gen && imp_px_late >= pax_al && imp_px_inv >= pax_ai {
        let dl = imp_px_late - pax_al;
        let di = imp_px_inv - pax_ai;
        if di > dl && pax_aw >= 2 * PAX_AMIN {
            pax_aw = pax_aw / 2;
        } else if dl > di && pax_aw <= mx / 2 {
            pax_aw = pax_aw * 2;
        }
    }
    if pax_aw > mx {
        pax_aw = mx;
    }
    pax_ag = pax_gen;
    pax_al = imp_px_late;
    pax_ai = imp_px_inv;
    return pax_aw;
}

// 1 when a worker exited (reaped).
fn pax_anydead() -> u64 {
    let w = 0;
    while w < pax_live fuel PAX_MAXW {
        if pax_dead(w) == 1 {
            return 1;
        }
        w = w + 1;
    }
    return 0;
}

// Until every worker replayed the log of window g: 0 when one died.
fn pax_await(g: u64) -> u64 {
    let w = 0;
    let i = 0;
    while w < pax_live fuel 18446744073709551615 {
        let a = pax_tld(PAX_ACK + 8 * w);
        if a == 18446744073709551615 {
            return pax_bad();    // a + 1 overflows
        }
        if a + 1 >= g + 1 {
            w = w + 1;
        } else {
            i = (i & 255) + 1;
            if (i & 255) == 0 && pax_anydead() == 1 {
                cr_resume();
                return 0;
            }
            cr_wk(CR_SPIN, CR_WSLOT + w);
            nd_yield();
        }
    }
    cr_resume();
    return 1;
}

// Starts a window of cnt blocks from base (pax_off's slots): stages them
// for the workers (forking them first when none run); the committer then
// imports them in order with pax_before / pax_after around each.
fn pax_start(base: u64, cnt: u64, txs: u64) -> u64 {
    if pax_w != 0 && pax_live != 0 && pax_i < pax_cnt {
        return pax_stage(base, cnt, txs);    // TL_PX_EARLY: the window still runs
    }
    let pre = 0;
    let g1 = pax_gen;
    if g1 == PAX_NONE {
        return pax_bad();
    }
    if base == 0 && pax_nx != 0 && pax_nx == g1 + 1 {
        pre = 1;                 // staged ahead (pax_stage)
        cnt = pax_ncnt;
        txs = pax_ntx;
    }
    pax_nx = 0;
    pax_i = 0;
    pax_g = 0;
    pax_cnt = 0;
    pax_txn = txs;
    if cnt == 0 || pax_w == 0 {
        return 0;
    }
    if cnt > 65536 {
        return pax_bad();        // pax_off holds 65536 slots
    }
    let t0 = pax_us();
    exec_par_oclear(0);          // no window owners in forked workers; this window's start afresh
    if pax_live != 0 && (pax_lbad == 1 || pax_lb != PAX_NONE || pax_anydead() == 1) {
        pax_stop();
    }
    if pax_gen == 18446744073709551615 {
        return pax_bad();
    }
    let ng = pax_gen + 1;
    if pax_live != 0 && ng >= 2 && pax_await(ng - 2) == 0 {
        pax_stop();
    }
    let p = ng % 2;
    if pre == 0 && pax_copy(ng, base, cnt, txs) == 0 {
        return 0;
    }
    let np = pax_npre;
    if np < 4294967296 {
        pax_npre = np + pre;
    }
    pax_g = pax_hb(ng);
    pax_gen = ng;
    cr_mark(CR_WIN, ng);
    // the committer's written-key notes stay off (they would miss the
    // block-level writes since the workers' state), so every read is checked
    exec_par_begin(0);
    if pax_live == 0 {
        pax_tst(PAX_QUIT, 0);
        let i = 0;
        while i < PAX_MAXW fuel PAX_MAXW {
            pax_tst(8 * i, 0);
            pax_tst(PAX_ACK + 8 * i, ng - 1);
            i = i + 1;
        }
        pax_tst(PAX_FIN, ng - 1);
        pax_tst(PAX_GEN, ng);
        flush();
        if pax_nc != 0 {
            pax_x_on();
        }
        let w = 0;
        let tr = 0;
        exec_par_dspan(pax_hint_info(1), pax_hint_info(2));   // the slot records every worker shares (handler_par_tail.tl px_dso)
        if pax_ps != 0 && pax_w >= 2 {
            w = pax_tree(ng);    // 0 when the tree failed: no workers, as a failed fork below
            tr = 1;
        }
        pax_cpid = nd_getpid();
        while w < pax_w && tr == 0 fuel PAX_MAXW {
            let pid = nd_fork();
            if pid == 0 {
                let a = imp_pdeath(pax_cpid);    // first: a killed committer takes it (#518)
                pax_pinw(w);
                if pax_nc != 0 {
                    pax_fresh();
                }
                pax_worker(w, ng, a);
            }
            if slt(pid, 0) == 1 {
                break;
            }
            px_set(w, pid);
            w = w + 1;
        }
        pax_live = w;
        imp_px_nk = w;
        if pax_dp == 1 && w == pax_w && pax_hpid == 0 {
            let hp = nd_fork();
            if hp == 0 {
                pax_helper(ng, imp_pdeath(pax_cpid));
            }
            if slt(hp, 0) == 0 {
                pax_hpid = hp;
            }
        }
        if pax_dp == 1 && w == pax_w && pax_rpid == 0 && pax_rh != 0 {
            let rp = nd_fork();
            if rp == 0 {
                pax_rhelp(ng, imp_pdeath(pax_cpid));
            }
            if slt(rp, 0) == 0 {
                pax_rpid = rp;
            }
        }
        if pax_nc != 0 {
            pax_fresh();
        }
        let nf = pax_forks;
        if nf == 18446744073709551615 {
            return pax_bad();
        }
        pax_forks = nf + 1;
        if pax_dp == 1 {
            pax_affine(bufaddr(pax_co));
        } else if pax_pin == 1 {
            pax_affine(bufaddr(pax_cm));
        }
        if w < pax_w {
            pax_stop();
            return 0;
        }
    } else {
        // the log of window ng - 1 was published at its last commit
        pax_tst(PAX_FIN, ng - 1);
        pax_tst(PAX_GEN, ng);
    }
    pax_wl = 1;
    pax_lp = p;
    pax_ln = 0;
    pax_lb = PAX_NONE;
    pax_lbad = 0;
    pax_cnt = cnt;
    // window owners (node/handler.tl): from here every node write is noted
    // with this log, and the workers start window ng on the state as of now
    px_oqon = 1;                 // the committer's owner notes wait for their cells (handler_par_tail.tl px_oq)
    exec_par_oclear(1);
    imp_po_clear();
    let d = pax_since(t0);
    let fu = pax_fork_us;
    if d >= 4294967296 || fu >= 18446744069414584320 {
        return pax_bad();        // microseconds of a run stay far below 2^63
    }
    pax_fork_us = fu + d;
    return 0;
}

// Window g's first header (TL_PX_EARLY: by its parity).
fn pax_hb(g: u64) -> u64 {
    if pax_ex == 0 {
        return 0;
    }
    return (g % 2) * PAX_HALF;
}

// Window ng's cnt blocks from base (pax_off's slots) into the staging
// buffer of its parity: 0 when they do not fit.
fn pax_copy(ng: u64, base: u64, cnt: u64, txs: u64) -> u64 {
    if cnt == 0 || cnt > 65536 {
        return 0;
    }
    let o = span_ld64(pax_g_off(), 131072, 2 * (cnt - 1));
    let ol = span_ld64(pax_g_off(), 131072, 2 * (cnt - 1) + 1);
    if o > PAX_STAGE || ol > PAX_STAGE - o {
        return 0;
    }
    let len = o + ol;
    let p = ng % 2;
    let sb = pax_stg + p * PAX_SSZ;
    pax_spop(p, len);
    sx_bytes_copy(sb, base, len);
    sx_bytes_copy(sb + PAX_STAGE, pax_off, 16 * cnt);
    pax_tst(PAX_CNT + 8 * p, cnt);
    pax_tst(PAX_TXN + 8 * p, txs);
    pax_tst(PAX_LOGN + 8 * p, 0);
    return 1;
}

// 1 when every worker replayed the log of window g.
fn pax_acked(g: u64) -> u64 {
    let w = 0;
    while w < pax_live fuel PAX_MAXW {
        if pax_tld(PAX_ACK + 8 * w) < g {
            return 0;
        }
        w = w + 1;
    }
    return 1;
}

// TL_PX_EARLY: the next window staged while this one runs (pax_start from
// pax_next's yf_window); published at PAX_NXT for the workers' phase 1.
fn pax_stage(base: u64, cnt: u64, txs: u64) -> u64 {
    if pax_gen >= 18446744073709551614 {
        return pax_bad();
    }
    let ng = pax_gen + 1;
    if ng < 2 || pax_acked(ng - 2) == 0 || pax_copy(ng, base, cnt, txs) == 0 {
        return 0;
    }
    pax_ncnt = cnt;
    pax_ntx = txs;
    pax_nx = ng;
    pax_tst(PAX_NXT, ng);
    return 0;
}

// The window blocks the committer has not imported yet.
fn pax_left() -> u64 {
    if pax_i >= pax_cnt {
        return 0;
    }
    return pax_cnt - pax_i;
}

// The driver's window step before each block (drivers/node_follow.tl):
// 0 nothing to read; 1 the window ended (or none runs) and the next is read
// from the next block (yf_window, then pax_start); 1 + q (TL_PX_EARLY) the
// window has pax_ex blocks left, q bytes of them, and the next window is
// read past them and staged now. A window staged ahead starts here. Off
// (0) without workers or when piped (off != 0: pipelined verification).
fn pax_next(off: u64) -> u64 {
    if pax_w == 0 || off != 0 {
        return 0;
    }
    let g1 = pax_gen;
    if g1 == PAX_NONE {
        return pax_bad();
    }
    if pax_after() == 1 {
        if pax_nx != 0 && pax_nx == g1 + 1 {
            pax_start(0, 0, 0);
            return 0;
        }
        return 1;
    }
    let left = pax_left();
    if pax_ex == 0 || pax_nx != 0 || pax_live == 0 || left == 0 || left > pax_ex || pax_ntry == g1 + 1 {
        return 0;
    }
    if g1 < 1 || pax_acked(g1 - 1) == 0 || pax_cnt > 65536 || pax_cnt == 0 || pax_i >= pax_cnt {
        return 0;
    }
    pax_ntry = g1 + 1;
    let a = span_ld64(pax_g_off(), 131072, 2 * pax_i);
    let o = span_ld64(pax_g_off(), 131072, 2 * (pax_cnt - 1));
    let ol = span_ld64(pax_g_off(), 131072, 2 * (pax_cnt - 1) + 1);
    if o > PAX_STAGE || ol > PAX_STAGE - o || a > o {
        return 0;
    }
    let d = o - a;
    let e = d + ol;
    return e + 1;
}

// Ends the workers (the Y line's end, or a log they cannot follow).
fn pax_stop() -> u64 {
    pax_nx = 0;
    if pax_tab != 0 {
        pax_tst(PAX_QUIT, 1);
    }
    let w = 0;
    // TL_PX_PERSIST: every worker is signalled before any is waited for,
    // so their exits (unmapping their copies) run side by side
    while w < pax_live && pax_ps != 0 fuel PAX_MAXW {
        if imp_px_pid[w] != 0 {
            pax_kill(imp_px_pid[w]);
        }
        w = w + 1;
    }
    w = 0;
    while w < pax_live fuel PAX_MAXW {
        let pid = imp_px_pid[w];
        if pid != 0 {
            nd_reap(pid, bufaddr(imp_px_st));
            px_gone(w);
        }
        w = w + 1;
    }
    if pax_hpid != 0 {
        nd_reap(pax_hpid, bufaddr(imp_px_st));
        pax_hpid = 0;
    }
    if pax_rpid != 0 {
        nd_reap(pax_rpid, bufaddr(imp_px_st));
        pax_rpid = 0;
    }
    pax_live = 0;
    imp_px_nk = 0;
    pax_cnt = 0;
    imp_pa_on = 0;
    pax_wl = 0;
    pax_lb = PAX_NONE;
    return 0;
}

// TL_PX_PERSIST: worker pid slot w.
@trusted("pax_pp is 0 or the nd_shm map pax_init makes (its only assignment) of 8 * PAX_MAXW bytes; halts on 0") @span(return, PAX_MAXW * 8) fn pax_g_pp() -> u64 {
    if pax_pp == 0 {
        return pax_bad();
    }
    return pax_pp;
}

// The worker that forks worker x >= 1 in pax_spawn: x less its highest
// power of two.
fn pax_forker(x: u64) -> u64 {
    let b = 1;
    let s = 0;
    while s < 7 fuel 8 {
        let t = 2 << s;
        if t > x {
            break;
        }
        b = t;
        s = s + 1;
    }
    let h = b;
    if h > x {
        return 0;
    }
    return x - h;
}

// TL_PX_PERSIST: the committer forks worker 0 alone and worker 0 forks the
// rest in a doubling tree (pax_spawn), each a child of the committer
// (CLONE_PARENT), so the committer pays one copy of its page tables instead
// of pax_w and the others are copied beside it, all after about
// log2(pax_w) fork times. The committer naps until every pid is in its slot;
// a fork that failed, or a forker that exited before giving its child's
// pid, fails the start: the workers forked so far are stopped and 0
// returned. Else pax_w.
fn pax_tree(ng: u64) -> u64 {
    let i = 0;
    while i < PAX_MAXW fuel PAX_MAXW {
        span_st64(pax_g_pp(), PAX_MAXW, i, 0);
        i = i + 1;
    }
    pax_cpid = nd_getpid();
    let pid = nd_fork();
    if pid == 0 {
        pax_spawn(ng);
    }
    if slt(pid, 0) == 1 {
        return 0;
    }
    px_set(0, pid);
    let ok = 1;
    let w = 1;
    while w < pax_w && w < PAX_MAXW fuel PAX_MAXW {
        let f = pax_forker(w);
        if f >= w {
            return pax_bad();    // pax_forker lowers w
        }
        let p = span_ld64(pax_g_pp(), PAX_MAXW, w);
        let n = 0;
        while p == 0 fuel 18446744073709551615 {
            if imp_px_pid[f] == 0 || pax_dead(f) == 1 {
                // its forker failed or exited: its slot is final now
                p = span_ld64(pax_g_pp(), PAX_MAXW, w);
                if p == 0 {
                    p = PAX_NONE;
                }
            } else {
                pax_nap(n);
                n = pax_napn(n);
                p = span_ld64(pax_g_pp(), PAX_MAXW, w);
            }
        }
        if p == PAX_NONE {
            ok = 0;
            p = 0;
        }
        px_set(w, p);
        w = w + 1;
    }
    if ok == 0 {
        let lw = pax_w;
        if lw > PAX_MAXW {
            return pax_bad();
        }
        pax_live = lw;
        pax_stop();
        return 0;
    }
    return pax_w;
}

// A worker of pax_tree, never returning: worker 0 forks workers 1, 2, 4,
// 8, ...; a worker c forks c + b for each power of two b above c. Each
// child's pid goes to its slot before anything else (PAX_NONE when the
// fork failed, whose subtree then never forks); then it works, its death
// signal set after its last fork (a fork clears it in the child, so a
// PdArmed made before one is stale: tl0c 118). A child the committer dies
// before it arms exits there (imp_pdeath's getppid check).
fn pax_spawn(ng: u64) -> u64 {
    let me = 0;
    let s = 0;
    while s < 7 fuel 8 {
        let m = me;
        let b = 1 << s;
        if m >= PAX_MAXW || b > PAX_MAXW {
            break;
        }
        let c = m + b;
        if c >= pax_w || c >= PAX_MAXW {
            break;
        }
        let pid = pax_clonep();
        if pid == 0 {
            me = c;
        } else {
            if slt(pid, 0) == 1 {
                pid = PAX_NONE;
            }
            span_st64(pax_g_pp(), PAX_MAXW, c, pid);
        }
        s = s + 1;
    }
    if me >= PAX_MAXW {
        return pax_bad();
    }
    // the canary TL_PX_PERSIST=2: the tree's workers but worker 0 unarmed
    if pax_ps == 2 && me != 0 {
        imp_pd_canary = 1;
    }
    let a = imp_pdeath(pax_cpid);
    pax_pinw(me);
    if pax_nc != 0 {
        pax_fresh();
    }
    pax_worker(me, ng, a);
    return 0;
}

// Before the committer's next block: 1 when it is a window block.
// Its transactions are then kept as their bytes (node/codec.tl dec_lazy),
// decoded only where they run, for the committer the few it runs itself.
fn pax_before() -> u64 {
    imp_pa_on = 0;
    dec_lazy = 0;
    if pax_w == 0 || pax_i >= pax_cnt {
        return 0;
    }
    imp_pa_on = 1;
    dec_lazy = 1;
    imp_pa_tab = pax_own(0);
    imp_pa_hdr = pax_own(PAX_HDR0);
    imp_pa_g = pax_g;
    imp_pa_cap = PAX_CAP;
    imp_pa_gen = pax_gen;
    imp_pa_bi = pax_i;
    imp_pa_n = 18446744073709551615;
    pax_tst(PAX_POS, (pax_gen << 32) | pax_g);
    pax_tst(PAX_POSB, (pax_gen << 32) | pax_i);
    return 1;
}

// After it: the next window block, or the end of the window (also when the
// block never reached its transactions: the workers are ended, their
// window's records no longer line up). 1 when no window is open.
fn pax_after() -> u64 {
    dec_lazy = 0;
    if imp_pa_on == 1 {
        imp_pa_on = 0;
        if imp_pa_n == 18446744073709551615 {
            pax_stop();
        } else {
            let n = imp_pa_n;
            let g = pax_g;
            let i = pax_i;
            if n > IMP_MAX_TX || g >= 18446744069414584320 || i >= pax_cnt {
                return pax_bad();    // a block's transactions; pax_before checked pax_i
            }
            pax_g = g + n;
            pax_i = i + 1;
            if pax_txs < 18446744069414584320 {
                pax_txs = pax_txs + n;
            }
        }
    }
    if pax_i >= pax_cnt {
        return 1;
    }
    return 0;
}

// ---- the committer's write log (node/rpc_trace_state.tl) ----
// Entries: kind, length (8-aligned), then 1 account: address (24), nonce,
// balance, code hash; 2 slot: address, slot, value; 3 code: address, code
// length, code; 4 config commitment: address, value; 5 destroyed: address.

// The n bytes at offset off of the two write logs (pax_lgm, 2 * PAX_LOGCAP
// bytes). Halts unless the logs are mapped and the n bytes lie inside them.
@trusted("pax_lgm is 0 or the 2 * PAX_LOGCAP-byte nd_shm map pax_init makes (its only assignment); halts unless it is mapped, off <= 2 * PAX_LOGCAP and n <= 2 * PAX_LOGCAP - off") @span(return, n) fn pax_lg_at(off: Off, n: u64) -> u64 {
    if pax_lgm == 0 || off > 2 * PAX_LOGCAP || n > 2 * PAX_LOGCAP - off {
        return pax_bad();
    }
    return pax_lgm + off;
}

// Entry e (a pax_lg_put result, not 0) as a span of its n bytes. Halts
// unless e lies in the write logs with n bytes after it.
@halts("unreviewed") @span(return, n) fn pax_lg_ent(e: u64, n: u64) -> u64 {
    if e < pax_lgm {
        return pax_bad();
    }
    return pax_lg_at(e - pax_lgm, n);
}

// An entry of len bytes (8-aligned, at least 40): its address, 0 when the
// log is full.
@pre(len >= 40) fn pax_lg_put(kind: u64, len: Len) -> u64 {
    let ln = pax_ln;
    if len > PAX_LOGCAP - ln {
        pax_lbad = 1;
        pax_wl = 0;
        exec_par_ooff();
        return 0;
    }
    let off = pax_lp * PAX_LOGCAP + ln;
    let h = pax_lg_at(off, 16);
    span_st64(h, 2, 0, kind);
    span_st64(h, 2, 1, len);
    let e = pax_lg_at(off, len);
    let nl = ln + len;
    if nl > PAX_LOGCAP {
        return pax_bad();        // len fits, checked above
    }
    pax_ln = nl;
    return e;
}

fn pax_lg_begin(r: u64) -> u64 {
    if pax_lb != PAX_NONE || r != IfRes.Ok {
        pax_lbad = 1;            // a block left open, or stacked
        exec_par_ooff();
    }
    pax_lb = pax_ln;
    return 0;
}

fn pax_lg_commit() -> u64 {
    pax_lb = PAX_NONE;
    if pax_ln > pax_lnmax {
        pax_lnmax = pax_ln;
    }
    pax_tst(PAX_LOGN + 8 * pax_lp, pax_ln);
    return 0;
}

fn pax_lg_abort() -> u64 {
    let n = pax_tld(PAX_LOGN + 8 * pax_lp);
    if n > PAX_LOGCAP {
        return pax_bad();        // pax_lg_commit stores pax_ln
    }
    pax_ln = n;
    pax_lb = PAX_NONE;
    return 0;
}

fn pax_lg_failed(r: u64) -> u64 {
    if r != IfRes.Ok {
        pax_lbad = 1;
        exec_par_ooff();
    }
    return 0;
}

// An account's and a slot's entries end with the committer's state record
// of the key (node/iface.tl if_rec): a worker applying the entry offers it
// to its state (state_hint_set), which takes it, without the table probes,
// only when its own record at that address holds the key (one made before
// the workers' fork).
fn pax_lg_acct(a20: u64, nonce: Nonce, bal32: u64, ch32: u64) -> u64 {
    pax_onote(a20, 0, 0);
    let p = pax_lg_put(1, 120);
    if p != 0 {
        let e = pax_lg_ent(p, 120);
        sx_bytes_copy(e + 16, a20, 20);
        span_st64(e, 15, 5, nonce);
        sx_bytes_copy(e + 48, bal32, 32);
        sx_bytes_copy(e + 80, ch32, 32);
        span_st64(e, 15, 14, if_rec);
    }
    return 0;
}

fn pax_lg_slot(a20: u64, k32: u64, v32: u64) -> u64 {
    pax_onote(a20, k32, if_rec);
    let p = pax_lg_put(2, 112);
    if p != 0 {
        let e = pax_lg_ent(p, 112);
        sx_bytes_copy(e + 16, a20, 20);
        sx_bytes_copy(e + 40, k32, 32);
        sx_bytes_copy(e + 72, v32, 32);
        span_st64(e, 14, 13, if_rec);
    }
    return 0;
}

fn pax_lg_code(a20: u64, code: u64, n: u64) -> u64 {
    pax_onote(a20, 0, 0);
    if n > PAX_LOGCAP {
        pax_lbad = 1;            // pax_lg_put's full log
        pax_wl = 0;
        return 0;
    }
    let len = 48 + (n + 7) / 8 * 8;
    let p = pax_lg_put(3, len);
    if p != 0 {
        let e = pax_lg_ent(p, len);
        sx_bytes_copy(e + 16, a20, 20);
        span_st64(e, 6, 5, n);
        sx_bytes_copy(e + 48, code, n);
    }
    return 0;
}

fn pax_lg_cc(a20: u64, h32: u64) -> u64 {
    pax_onote(a20, 0, 2);
    let p = pax_lg_put(4, 72);
    if p != 0 {
        let e = pax_lg_ent(p, 72);
        sx_bytes_copy(e + 16, a20, 20);
        sx_bytes_copy(e + 40, h32, 32);
    }
    return 0;
}

// The committer's node write, noted with its writer (node/handler.tl
// exec_par_onote, the window owners).
@trusted("handler.tl's exec_par_onote of a node write's address (20 bytes) and slot (32), px_onote_a when the slot is 0") fn pax_onote(a20: u64, k32: u64, what: u64) -> u64 {
    if k32 == 0 { return px_onote_a(a20, what); }
    return exec_par_onote(a20, k32, what);
}

fn pax_lg_destroy(a20: u64) -> u64 {
    pax_onote(a20, 0, 1);
    let p = pax_lg_put(5, 40);
    if p != 0 {
        let e = pax_lg_ent(p, 40);
        sx_bytes_copy(e + 16, a20, 20);
    }
    return 0;
}

// ---- workers ----

// Window block i decoded in place (the parse tables' block 0; lazy 1: its
// transactions decoded when read, codec.tl dec_txl): its transaction count, or
// 2^64 - 1 when it does not decode.
// (lazy 2: phase 2's, which takes each of its own transactions' spans
// from phase 1's pax_tsp instead of walking the list again.)
@pre(i < 65536) fn pax_decode(i: u64, lazy: u64) -> u64 {
    let o = span_ld64(pax_g_off(), 131072, 2 * i);
    let len = span_ld64(pax_g_off(), 131072, 2 * i + 1);
    if o > PAX_STAGE || len > PAX_STAGE - o {
        return pax_bad();        // the committer staged the window's blocks inside PAX_STAGE
    }
    dec_lazy = lazy;             // its transactions kept as their bytes (codec.tl)
    dec_lz_n = span_ld64(pax_g_bn(), 65536, i);   // lazy 2: phase 1's count of them
    let d = pax_dec(pax_base + o, len);
    dec_lazy = 0;
    if d != 0 {
        return 18446744073709551615;
    }
    return pax_l(fld(0, B_TXS));
}

// Worker w (forked for window g0) until the committer ends it: runs its
// part of each window it reaches before the committer moved past it, then
// replays the window's log; never flushes anything.
@pre(w < PAX_MAXW) fn pax_worker(w: u64, g0: u64, armed: PdArmed) -> u64 {
    if_txquiet = 1;
    cr_self(CR_WSLOT + w);
    pax_wl = 0;
    exec_par_keep(1);            // a record's writes go to this worker's state as it runs
    st_hlazy = 1;                // no root here: new slot records keep unhashed trie keys (store/mpt.tl st_hslot)
    let g = g0;
    while 1 == 1 fuel 18446744073709551615 {
        n_out = 0;
        let cur = pax_tld(PAX_GEN);
        let i = 0;
        let t0 = pax_us();
        while cur < g fuel 18446744073709551615 {
            pax_quit();
            cr_nap(i, 0);
            pax_nap(i);
            i = pax_napn(i);
            cur = pax_tld(PAX_GEN);
        }
        pax_wt(w, 3, t0);
        t0 = pax_us();
        cr_ev(CR_WEXEC, g);
        if cur == g {
            let p = g % 2;
            pax_gen = g;
            pax_base = pax_stg + p * PAX_SSZ;
            pax_off = pax_base + PAX_STAGE;
            pax_open = 0;
            pax_child(w, pax_tld(PAX_CNT + 8 * p));
            if pax_pos > pax_tld(PAX_RMAX + 8 * w) {
                pax_tst(PAX_RMAX + 8 * w, pax_pos);
            }
            if pax_open == 1 {
                pax_abort();
                pax_open = 0;
            }
        }
        pax_wt(w, 1, t0);
        t0 = pax_us();
        pax_follow(g);
        pax_wt(w, 2, t0);
        pax_tst(PAX_ACK + 8 * w, g);
        if g == 18446744073709551615 {
            return pax_bad();
        }
        g = g + 1;
    }
    return 0;
}

// Worker w's timer i: the microseconds since t0 added (TL_PAR_TIME only).
@pre(w < PAX_MAXW && i < 4) fn pax_wt(w: u64, i: u64, t0: u64) -> u64 {
    if t0 == 0 {
        return 0;
    }
    let o = PAX_WT + 32 * w + 8 * i;
    let v = pax_tld(o);
    let d = pax_since(t0);
    if v < 9223372036854775808 && d < 9223372036854775808 {
        pax_tst(o, v + d);
    }
    return 0;
}

fn pax_quit() -> u64 {
    if pax_tld(PAX_QUIT) != 0 {
        rt_fatal(0);
    }
    return 0;
}

// 1 once the committer moved past window g.
fn pax_past(g: u64) -> u64 {
    if pax_tld(PAX_GEN) > g {
        return 1;
    }
    return 0;
}

// The committer's log of window g over this worker's state, as it grows,
// until it is final.
fn pax_follow(g: u64) -> u64 {
    let p = g % 2;
    let lb = pax_lgm + p * PAX_LOGCAP;
    let off = 0;
    let begun = 0;
    let i = 0;
    while 1 == 1 fuel 18446744073709551615 {
        let fin = 0;
        let f = pax_tld(PAX_FIN);
        if f == 18446744073709551615 || g == 18446744073709551615 {
            return pax_bad();    // f + 1 or g + 1 overflows
        }
        if f + 1 >= g + 1 {
            fin = 1;
        }
        let n = pax_tld(PAX_LOGN + 8 * p);
        if off < n {
            cr_ev(CR_WAPPLY, g);
            if begun == 0 {
                pax_sbegin0();
                begun = 1;
                state_nojr(1);   // the log is committed, never undone: no journal, no dirty marks (store/state.tl st_nojr)
            }
            off = pax_apply(lb, off, n);
            i = 0;
        } else if fin == 1 {
            break;
        } else if g < 18446744073709551615 && pax_early(g + 1) == 1 {
            i = 0;
        } else if i < 64 || pax_tri(pax_w) == 0 {
            pax_quit();
            cr_nap(i, 0);
            pax_nap(i);
            i = pax_napn(i);
        }
    }
    cr_ev(CR_WAPPLY, g);
    state_nojr(0);
    pax_settle();
    return 0;
}

// The transactions root of the next block of the window this process
// checks (pax_trn, then every nw-th: a worker idle in the log of its
// window, pax_follow, takes blocks pax_wid, + pax_w, ...; the roots
// helper, pax_helper, every block) ahead of the committer's, off the
// committer; a match leaves the window in the block's word (import.tl
// imp_pa_txok). 1 when it checked one.
var pax_trn: u64;            // the next block (pax_child, pax_helper)
fn pax_tri(nw: u64) -> u64 {
    let cp = pax_tld(PAX_POSB);
    let cb = 0;
    if (cp >> 32) > pax_gen {
        return 0;
    }
    if (cp >> 32) == pax_gen {
        cb = cp & 4294967295;
    }
    let i = pax_trn;
    let cn = pax_ccnt;
    if cn > IMP_PA_TRB {
        cn = IMP_PA_TRB;
    }
    let lo = cb + 1;
    if i < lo && nw > 0 && nw <= PAX_MAXW {
        i = i + (lo - i + nw - 1) / nw * nw;     // still this worker's: i % nw
    }
    if i >= cn || nw == 0 || nw > PAX_MAXW {
        pax_trn = i;
        return 0;
    }
    pax_trn = i + nw;
    if pax_decode(i, 1) != 18446744073709551615 && pax_blk(0, 1) == 1 {
        pax_tst(IMP_PA_TROOT + 8 * ((pax_gen % 2) * IMP_PA_TRB + i), pax_gen);
    }
    return 1;
}

// The roots helper (pax_start forks it beside the workers when a roots
// verifier was placed, onto that verifier's CPUs, idle most of a replay):
// from each window the committer publishes, the transactions roots of its
// blocks ahead of the committer's (pax_tri), until pax_stop. A window's
// staging buffer is overwritten only for window g + 2, when the committer
// is past every block of g, so a root it gives late is never read.
fn pax_helper(g0: u64, armed: PdArmed) -> u64 {
    pax_affine(bufaddr(pax_dm));
    let g = g0;
    let i = 0;
    while 1 == 1 fuel 18446744073709551615 {
        pax_quit();
        let cur = pax_tld(PAX_GEN);
        if cur >= g && cur != PAX_NONE {
            let p = cur % 2;
            pax_gen = cur;
            pax_base = pax_stg + p * PAX_SSZ;
            pax_off = pax_base + PAX_STAGE;
            pax_ccnt = pax_tld(PAX_CNT + 8 * p);
            pax_trn = 0;
            while pax_tri(1) == 1 && pax_tld(PAX_GEN) == cur fuel 18446744073709551615 {
                pax_quit();
            }
            g = cur + 1;
            i = 0;
        } else {
            pax_nap(i);
            i = pax_napn(i);
        }
    }
    return 0;
}

// The senders helper (pax_start forks it beside the roots helper, onto the
// verifier's CPUs, which the roots leave idle for about half of a replay):
// the plain senders of each window the committer runs or stages ahead
// (TL_PX_EARLY), from its last block back, into its table (pax_sld), until
// it meets the blocks phase 1 already did. Phase 1 takes a sender found
// there for the window it runs (pax_rtake) instead of recovering it: the
// workers start the window from its first block, so the two seldom do the
// same one. An entry's window word is cleared before its sender is written
// and set after, and read before and after the sender, so a reader never
// takes a sender the helper is writing for a later window of its parity.
fn pax_rhelp(g0: u64, armed: PdArmed) -> u64 {
    pax_affine(bufaddr(pax_dm));
    let g = g0;
    let i = 0;
    while 1 == 1 fuel 18446744073709551615 {
        pax_quit();
        let cur = pax_tld(PAX_GEN);
        let t = PAX_NONE;
        if cur >= g && cur != PAX_NONE {
            t = cur;
        } else if pax_ex != 0 && g > 0 && g != PAX_NONE && cur == g - 1 && pax_tld(PAX_NXT) == g {
            t = g;
        }
        if t != PAX_NONE {
            pax_rwin(t);
            g = t + 1;
            i = 0;
        } else {
            pax_nap(i);
            i = pax_napn(i);
        }
    }
    return 0;
}

// The senders helper over window t (its staging buffer and headers by parity).
fn pax_rwin(t: u64) -> u64 {
    let p = t % 2;
    pax_gen = t;
    pax_base = pax_stg + p * PAX_SSZ;
    pax_off = pax_base + PAX_STAGE;
    let cnt = pax_tld(PAX_CNT + 8 * p);
    if cnt == 0 || cnt > 65536 || t == PAX_NONE {
        return 0;
    }
    let g = pax_hb(t);
    let i = 0;
    while i < cnt fuel 65536 {
        let n = pax_decode(i, 1);
        if n > IMP_MAX_TX || g >= PAX_CAP {
            cnt = i;             // not decoded, or past the headers: the blocks before it only
            break;
        }
        pax_rg[i] = g;
        g = g + n;
        i = i + 1;
    }
    let arm = 0;
    if pax_sigbatch() > 1 {
        arm = 1;
    }
    pax_sqn = 0;
    let b = cnt;
    while b > 0 fuel 65536 {
        b = b - 1;
        let g0 = pax_rg[b];
        if pax_tld(PAX_GEN) > t || g0 >= PAX_CAP || pax_hld(g0, 8) == t {
            break;               // the committer left the window, or phase 1 reached this block
        }
        let n = pax_decode(b, 1);
        if n > IMP_MAX_TX {
            break;
        }
        let txs = fld(0, B_TXS);
        let k = 0;
        while k < n fuel IMP_MAX_TX {
            let gk = g0 + k;
            let tx = fld(txs, k);
            if gk < PAX_CAP && pax_hld(gk, 8) != t && dec_txl(tx) == 0 && (imp_px_meta(tx, 0) & 1) == 0 {
                pax_sst(gk, 3, 0);
                let rq = pax_recover_q(tx, pax_own(PAX_SIDE0 + 32 * gk), arm);
                if rq >= 256 && pax_sqn < 256 {
                    pax_sq_g[pax_sqn] = gk;
                    pax_sq_p[pax_sqn] = rq - 256;
                    pax_sqn = pax_sqn + 1;
                } else if rq == IfRes.Ok {
                    pax_sst(gk, 3, t + 1);
                }
                if pax_sqn >= 256 {
                    pax_rflush(t);
                }
            }
            k = k + 1;
        }
    }
    pax_rflush(t);
    return 0;
}

// The senders helper's queued recoveries, each published for window t.
fn pax_rflush(t: u64) -> u64 {
    let m = pax_sqn;
    pax_sqn = 0;
    if m == 0 || t == PAX_NONE {
        return 0;
    }
    pax_sq_flush();
    let i = 0;
    while i < m && i < 256 fuel 256 {
        let gk = pax_sq_g[i];
        @ignore("a failed receipt leaves the entry unmarked: only success sets state 3") if gk < PAX_CAP && pax_sq_rc(pax_sq_p[i]) == IfRes.Ok {
            pax_sst(gk, 3, t + 1);
        }
        i = i + 1;
    }
    return 0;
}

// Phase 1: header gk's sender from the senders helper's table when it holds
// one for this window, written where recover_sender would (bytes 32 to 51):
// 1, else 0.
@pre(gk < PAX_CAP) fn pax_rtake(gk: u64) -> u64 {
    if pax_rh == 0 || pax_gen == PAX_NONE {
        return 0;
    }
    let s = pax_sld(gk, 3);
    if s != pax_gen + 1 {
        return 0;
    }
    let a = pax_sld(gk, 0);
    let b = pax_sld(gk, 1);
    let c = pax_sld(gk, 2);
    if pax_sld(gk, 3) != s {
        return 0;
    }
    pax_hst(gk, 4, a);
    pax_hst(gk, 5, b);
    pax_hst(gk, 6, (pax_hld(gk, 6) & 18446744069414584320) | (c & 4294967295));
    return 1;
}

// Log entries [off, n) of log lb written to this worker's state: n.
fn pax_apply(lb: u64, off: Off, n: u64) -> u64 {
    if n > PAX_LOGCAP {
        return pax_bad();        // the committer's log stays inside PAX_LOGCAP
    }
    let pf = off;                // entries before pf had their state records prefetched
    while off < n fuel 18446744073709551615 {
        let c = 0;
        while pf < n && pf < wadd(off, PAX_PFB) && c < 64 fuel 64 {
            pf = wadd(pf, pax_pf1(lb, pf));
            c = c + 1;
        }
        off = off + pax_apply1(lb, off);
    }
    return off;
}

// The log entry at lb + off: its hint (the committer's state record of the
// key, store/state.tl) prefetched so pax_apply1's write finds it in cache:
// its length. Entries this far ahead of the one applied are.
const PAX_PFB = 1024;
fn pax_pf1(lb: u64, off: Off) -> u64 {
    let e = pax_lg_ent(lb + off, 16);
    let k = span_ld64(e, 2, 0);
    let len = span_ld64(e, 2, 1);
    if len > PAX_LOGCAP || len < 16 {
        return pax_bad();        // pax_lg_put writes 8-aligned entries of at least 40 bytes
    }
    let h = 0;
    if k == 1 {
        h = span_ld64(pax_lg_ent(lb + off, 120), 15, 14);
    } else if k == 2 {
        h = span_ld64(pax_lg_ent(lb + off, 112), 14, 13);
    }
    if h != 0 {
        prefetch(h);
        prefetch(wadd(h, 64));
    }
    return len;
}

// Log entry lb + off written to this worker's state: its length.
fn pax_apply1(lb: u64, off: Off) -> u64 {
    let e = pax_lg_ent(lb + off, 16);
    let k = span_ld64(e, 2, 0);
    let len = span_ld64(e, 2, 1);
    if len > PAX_LOGCAP || len < 16 {
        return pax_bad();        // pax_lg_put writes 8-aligned entries of at least 40 bytes
    }
    if k == 1 {
        let ea = pax_lg_ent(lb + off, 120);
        let nonce = span_ld64(ea, 15, 5);
        state_hint_set(span_ld64(ea, 15, 14));
        fk_if_set_account(e + 16, nonce, e + 48, e + 80);
    } else if k == 2 {
        state_hint_set(span_ld64(pax_lg_ent(lb + off, 112), 14, 13));
        fk_if_sstore(e + 16, e + 40, e + 72);
    } else if k == 3 {
        let ec = pax_lg_ent(lb + off, 48);
        let cn = span_ld64(ec, 6, 5);
        fk_if_set_code(e + 16, e + 48, cn);
    } else if k == 4 {
        pax_set_cc(e + 16, e + 40);
    } else if k == 5 {
        state_nojr(0);           // a destroy's WIPED mark is cleared at the commit from the journal (state.tl st_commit_one): journal the rest
        pax_destroy(e + 16);
    }
    return len;
}

// Worker w over cnt window blocks in slices of about PAX_SUBTX
// transactions (1 to PAX_SUB blocks, from the window's transactions the
// committer counted, the same in every worker). Phase 1 of a slice (every
// worker its share of the senders) runs ahead: past the slice phase 2 is
// in, and two slices past the committer's block, so the committer seldom
// recovers a sender itself while workers run records. Phase 2 of a block
// waits until every worker did phase 1 of its slice (the owners are known)
// and skips a block the committer is past. Stops early once the committer
// moved past the window.
const PAX_SUB = 32;
const PAX_SUBTX = 4096;
@range(1073741824) var pax_pos: u64;  // worker: bytes of its region used
var pax_bad_blk: u64;       // worker: a block did not decode or open
var pax_bn: u64;            // worker: per window block, its transactions (phase 1)

// Blocks per slice of a window of cnt blocks and tn transactions.
fn pax_subof(cnt: u64, tn: u64) -> u64 {
    let sub = PAX_SUB;
    if tn > 0 && tn <= PAX_CAP && cnt <= 65536 {
        sub = PAX_SUBTX * cnt / tn;
        if sub == 0 {
            sub = 1;
        }
        if sub > PAX_SUB {
            sub = PAX_SUB;
        }
    }
    return sub;
}

@pre(w < PAX_MAXW) fn pax_child(w: u64, cnt: u64) -> u64 {
    pax_pos = 0;
    pax_bad_blk = 0;
    pax_cok = 0;
    if cnt > 65536 {
        return pax_bad();        // a window holds at most 65536 blocks
    }
    let sub = pax_subof(cnt, pax_tld(PAX_TXN + 8 * (pax_gen % 2)));
    let ns = (cnt + sub - 1) / sub;
    pax_xn = 0;
    pax_x0v = 0;
    exec_par_smode(pax_spec, 1);
    pax_wid = w;
    pax_trn = w;
    pax_csub = sub;
    pax_ccnt = cnt;
    pax_sn = 0;
    pax_sg = pax_hb(pax_gen);
    let la = 0;                  // TL_PX_SCHED: phase 1 a slice ahead of phase 2
    if pax_sched != 0 {
        la = sub;
    }
    let f = 0;                   // slices this worker did phase 1 of
    let fg = pax_sg;             // window transactions before slice f
    let pb = 0;                  // the next block of phase 2
    let pg = fg;                 // window transactions before it
    if pax_eg != 0 && pax_eg == pax_gen {
        f = pax_ef;              // TL_PX_EARLY: done before the window started (pax_early)
        fg = pax_efg;
        pax_sn = pax_esn;
        pax_sg = pax_esg;
        pax_xn = pax_exn;
        pax_bad_blk = pax_ebad;
    }
    pax_eg = 0;
    pax_cf = f;
    while pb < cnt && pax_bad_blk == 0 fuel 18446744073709551615 {
        let cb = 0;
        let cp = pax_tld(PAX_POSB);
        if (cp >> 32) == pax_gen {
            cb = cp & 4294967295;
        }
        if w == 0 {
            pax_sched_try();
        }
        if f < ns && (f * sub <= pb + la || f * sub < cb + 2 * sub) {
            let e = f * sub + sub;
            if e > cnt {
                e = cnt;
            }
            let t1 = pax_us();
            fg = pax_p1(w, f * sub, e, fg);
            pax_wt(w, 0, t1);
            f = f + 1;
            pax_cf = f;
            pax_tst(8 * w, (pax_gen << 24) | f);
        } else {
            if pax_bar(pb / sub + 1) == 0 {
                return 0;
            }
            if pax_sbar(pb / sub + 1) == 0 {
                return 0;
            }
            if pb >= cb && pax_rec != 0 {
                pax_p2(w, pb, pb + 1, pg);
            }
            let bn = span_ld64(pax_g_bn(), 65536, pb);
            if bn > IMP_MAX_TX || pg >= 18446744069414584320 {
                return pax_bad();    // pax_p1 stored the block's transaction count
            }
            pg = pg + bn;
            pb = pb + 1;
            if pax_past(pax_gen) == 1 {
                return 0;
            }
        }
    }
    if pb >= cnt && pax_bad_blk == 0 {
        pax_cok = 1;
    }
    return 0;
}

// TL_PX_EARLY: a worker idle in the log of window ng - 1 (pax_follow) once
// its part of that window ran whole: phase 1 of the next slice of window
// ng (at most pax_es), which the committer staged ahead (pax_stage), and
// worker 0 groups what every worker did of it. pax_child takes it up from
// there. 1 when it did any.
fn pax_early(ng: u64) -> u64 {
    if pax_ex == 0 || pax_cok == 0 || ng == 0 || pax_tld(PAX_NXT) != ng {
        return 0;
    }
    if pax_tld(PAX_GEN) != ng - 1 {
        return 0;
    }
    let p = ng % 2;
    let cnt = pax_tld(PAX_CNT + 8 * p);
    if cnt == 0 || cnt > 65536 {
        return 0;
    }
    let sub = pax_subof(cnt, pax_tld(PAX_TXN + 8 * p));
    let ns = (cnt + sub - 1) / sub;
    if pax_eg != ng {
        pax_eg = ng;
        pax_ef = 0;
        pax_efg = pax_hb(ng);
        pax_esn = 0;
        pax_esg = pax_efg;
        pax_exn = 0;
        pax_ebad = 0;
    }
    let lim = pax_es;
    if lim > ns {
        lim = ns;
    }
    let run = 0;
    if pax_ef < lim && pax_ebad == 0 {
        run = 1;
    }
    if run == 0 && (pax_wid != 0 || pax_esn >= pax_ef) {
        return 0;
    }
    let g0 = pax_gen;
    let b0 = pax_base;
    let o0 = pax_off;
    let c0 = pax_ccnt;
    let s0 = pax_csub;
    let n0 = pax_sn;
    let sg0 = pax_sg;
    let f0 = pax_cf;
    let x0 = pax_xn;
    pax_gen = ng;
    pax_base = pax_stg + p * PAX_SSZ;
    pax_off = pax_base + PAX_STAGE;
    pax_ccnt = cnt;
    pax_csub = sub;
    pax_sn = pax_esn;
    pax_sg = pax_esg;
    pax_cf = pax_ef;
    pax_xn = pax_exn;
    pax_bad_blk = 0;
    let did = 0;
    let f = pax_ef;
    let w = pax_wid;
    if f >= 65536 || sub == 0 || sub > PAX_SUB || w >= PAX_MAXW {
        return pax_bad();        // f < ns, a slice holds 1 to PAX_SUB blocks
    }
    if run == 1 {
        cr_ev(CR_WEXEC, ng);
        let e = f * sub + sub;
        if e > cnt {
            e = cnt;
        }
        let fg = pax_p1(w, f * sub, e, pax_efg);
        if pax_bad_blk != 0 {
            pax_ebad = 1;
        } else {
            pax_efg = fg;
            pax_ef = f + 1;
            pax_cf = f + 1;
            pax_tst(8 * w, (ng << 24) | (f + 1));
        }
        did = 1;
    }
    if pax_wid == 0 {
        pax_sched_try();
        if pax_sn != pax_esn {
            did = 1;
        }
    }
    pax_esn = pax_sn;
    pax_esg = pax_sg;
    pax_exn = pax_xn;
    pax_gen = g0;
    pax_base = b0;
    pax_off = o0;
    pax_ccnt = c0;
    pax_csub = s0;
    pax_sn = n0;
    pax_sg = sg0;
    pax_cf = f0;
    pax_xn = x0;
    pax_bad_blk = 0;
    if did == 1 {
        cr_ev(CR_WAPPLY, g0);
    }
    return did;
}

// TL_PX_SCHED, worker 0: groups (import.tl imp_px_sched) every slice that
// every worker did phase 1 of, and publishes them at PAX_SCHED. The owners
// phase 1 wrote (pax_owner) are overwritten before any worker runs phase 2
// of the slice (pax_sbar).
fn pax_sched_try() -> u64 {
    if pax_sched == 0 || pax_w < 2 || pax_wid != 0 {
        return 0;
    }
    let sub = pax_csub;
    let cnt = pax_ccnt;
    if sub > 65536 || cnt > 65536 {
        return pax_bad();        // pax_child keeps a window inside 65536 blocks
    }
    let it = 0;
    while pax_sn < pax_cf && it < 65536 fuel 65536 {
        it = it + 1;
        let sn = pax_sn;
        if sn >= 65536 {
            return pax_bad();    // a slice holds at least one block
        }
        let v = 0;
        while v < pax_w fuel PAX_MAXW {
            if pax_tld(8 * v) < ((pax_gen << 24) | (sn + 1)) {
                return 0;
            }
            v = v + 1;
        }
        let b = sn * sub;
        let e = b + sub;
        if e > cnt {
            e = cnt;
        }
        let n = 0;
        while b < e && b < 65536 fuel 65536 {
            let x = span_ld64(pax_g_bn(), 65536, b);
            if x > IMP_MAX_TX || n > PAX_CAP {
                return pax_bad();    // pax_p1 stored each block's transaction count
            }
            n = n + x;
            b = b + 1;
        }
        let g = pax_sg;
        if n > PAX_CAP || g > PAX_CAP {
            return pax_bad();        // a window's transactions have headers
        }
        pax_sslice(g, n);
        pax_sg = g + n;
        pax_sn = sn + 1;
        pax_tst(PAX_SCHED, (pax_gen << 24) | (sn + 1));
    }
    return 0;
}

// TL_PX_SCHED: until worker 0 grouped slices below s (worker 0 groups them
// itself); 0 when the committer moved past the window.
fn pax_sbar(s: u64) -> u64 {
    if pax_sched == 0 || pax_w < 2 {
        return 1;
    }
    let i = 0;
    while pax_tld(PAX_SCHED) < ((pax_gen << 24) | s) fuel 18446744073709551615 {
        if pax_past(pax_gen) == 1 {
            cr_resume();
            return 0;
        }
        if pax_wid == 0 {
            pax_sched_try();
        }
        if pax_tld(PAX_SCHED) < ((pax_gen << 24) | s) {
            pax_quit();
            cr_nap(i, CR_WSLOT);
            pax_nap(i);
            i = pax_napn(i);
        }
    }
    cr_resume();
    return 1;
}

// Until every worker did phase 1 of slices below s; 0 when the committer
// moved past the window.
fn pax_bar(s: u64) -> u64 {
    let v = 0;
    let i = 0;
    while v < pax_w fuel 18446744073709551615 {
        if pax_tld(8 * v) >= ((pax_gen << 24) | s) {
            v = v + 1;
        } else {
            if pax_past(pax_gen) == 1 {
                cr_resume();
                return 0;
            }
            pax_quit();
            cr_nap(i, CR_WSLOT + v);
            pax_nap(i);
            i = pax_napn(i);
        }
    }
    cr_resume();
    return 1;
}

// Plain secp256k1 senders are queued (pax_recover_q: crypto/hooks.tl
// srq_arm, into the header's sender) and recovered TL_SIGBATCH at a time
// across the window's blocks (pax_sq_resolve), each header written as for
// one recovered at once when its batch is in.
// The expiring ring pointer guess (TL_PAR_XPTR, as import.tl's TL_PAR
// workers do): the Nonce precompile's slot 3 counts every expiring-nonce
// transaction, so a worker running one reads the pointer as its own state
// left it, without the other workers' increments, and the record was
// refused. Phase 1 counts the window's expiring-nonce transactions before
// each one (every worker decodes every block); before running one, phase 2
// stores the window start's pointer plus that count in its own state, which
// the window's state_abort drops. The committer checks every read of such a
// record (import.tl imp_px_exec: full), so a wrong guess (a ring wrap, an
// expiring transaction that failed) only sends it back.
var pax_xc: [u64; 1048576];  // per window transaction: expiring-nonce transactions before it
var pax_tsp: [u64; 1048576]; // per window transaction: its span in its block's list (codec.tl dec_txl_off), for phase 2
@capacity(PAX_CAP, drop) var pax_xn: u64;   // phase 1 running count; full (never: one per window transaction) stops counting
var pax_x0: u64;             // the pointer at the window's start
var pax_x0v: u64;            // 1 once pax_x0 is read
var pax_xa: [u8; 32];        // the Nonce precompile's address (20 bytes)
var pax_xk: [u8; 32];        // slot 3
var pax_xv: [u8; 32];
@pre(gk < PAX_CAP) fn pax_xguess(gk: u64) -> u64 {
    if pax_x0v == 0 {
        // no transaction of this window ran here yet: the state is the window start's
        let i = 0;
        while i < 32 fuel 32 {
            pax_xa[i] = 0;
            pax_xk[i] = 0;
            i = i + 1;
        }
        pax_xa[0] = 0x4e;
        pax_xa[1] = 0x4f;
        pax_xa[2] = 0x4e;
        pax_xa[3] = 0x43;
        pax_xa[4] = 0x45;
        pax_xk[31] = 3;
        tp_if_sload(bufaddr(pax_xa), bufaddr(pax_xk), bufaddr(pax_xv));
        let v = 0;
        let j = 24;
        while j < 32 fuel 32 {
            v = (v << 8) | pax_xv[j];
            j = j + 1;
        }
        pax_x0 = v;
        pax_x0v = 1;
    }
    let p = wadd(pax_x0, pax_xc[gk]);
    let q = 0;
    while q < 32 fuel 32 {
        let b = 0;
        if q >= 24 {
            b = (p >> (8 * (31 - q))) & 255;
        }
        pax_xv[q] = b;
        q = q + 1;
    }
    return fk_if_sstore(bufaddr(pax_xa), bufaddr(pax_xk), bufaddr(pax_xv));
}

var pax_sq_g: [u64; 256];
var pax_sq_p: [u64; 256];
// The parse slot is gone by then, so its owner (pax_owner) is kept as a
// word and a flag: 1, the word itself (a TIP-20 recipient); 0, the word
// xor the sender (0 by sender, else its nonce key's word).
var pax_sq_o: [u64; 256];
var pax_sq_f: [u64; 256];
@capacity(256, drop) var pax_sqn: u64;

fn pax_sq_resolve() -> u64 {
    let gen = pax_gen << 8;
    let nw = pax_w;
    let m = pax_sqn;
    pax_sqn = 0;
    if m == 0 {
        return 0;
    }
    pax_sq_flush();
    if nw == 0 {
        return pax_bad();
    }
    let i = 0;
    while i < m && i < 256 fuel 256 {
        let gk = pax_sq_g[i];
        if gk >= PAX_CAP {
            return pax_bad();
        }
        if pax_sq_rc(pax_sq_p[i]) != IfRes.Ok {
            pax_hst(gk, 3, 0);
            pax_hst(gk, 0, gen | 3);
        } else if pax_sq_f[i] == 1 {
            pax_hst(gk, 3, 1 + pax_sq_o[i] % nw);
        } else {
            pax_hst(gk, 3, 1 + (pax_sq_o[i] ^ pax_hld(gk, 4)) % nw);
        }
        pax_hst(gk, 8, pax_gen);    // the sender is in
        i = i + 1;
    }
    return 0;
}

// Phase 1 of blocks [i, e) (transactions from g): the senders and owners of
// g % pax_w == w; the window transactions after block e - 1.
@pre(e <= 65536) fn pax_p1(w: u64, i: u64, e: u64, g: u64) -> u64 {
    let gen = pax_gen << 8;
    let nw = pax_w;
    if nw == 0 {
        return pax_bad();        // workers run only with pax_w workers
    }
    let nb = pax_sigbatch();
    if nb > 1 {
        nb = 256;                // batching on: phase 1 fills the whole queue (pax_sq_*), the engine's cheapest batch
    }
    pax_sqn = 0;
    let past = 0;
    while i < e fuel 65536 {
        let n = pax_decode(i, 1);
        if n == 18446744073709551615 {
            pax_bad_blk = 1;
            pax_sq_resolve();
            return g;
        }
        span_st64(pax_g_bn(), 65536, i, n);
        if pax_sched != 0 {
            pax_blk(1, 0);
        }
        let txs = fld(0, B_TXS);
        if n > IMP_MAX_TX || g >= 18446744069414584320 {
            return pax_bad();    // a block holds at most IMP_MAX_TX transactions
        }
        let k = 0;
        while k < n fuel IMP_MAX_TX {
            let gk = g + k;
            if gk < PAX_CAP {
                pax_tsp[gk] = dec_txl_off(fld(txs, k));
                pax_xc[gk] = pax_xn;     // expiring-nonce transactions before gk in the window
                if pax_xn < PAX_CAP && pax_tkind(fld(txs, k)) == 2 {
                    pax_xn = pax_xn + 1;   // at most one per window transaction
                }
            }
            if gk % nw == w && dec_txl(fld(txs, k)) != 0 {
                pax_bad_blk = 1;         // this worker's transaction does not decode
                pax_sq_resolve();
                return g;
            }
            if gk < PAX_CAP && gk % nw == w && gk >= past {
                // the committer's transaction, read again only once it
                // could have moved past this one
                let cp = pax_tld(PAX_POS);
                if (cp >> 32) == pax_gen {
                    past = cp & 4294967295;
                }
            }
            if gk < PAX_CAP && gk % nw == w && gk < past {
                pax_hst(gk, 3, 0);           // the committer recovered it: no owner
            } else if gk < PAX_CAP && gk % nw == w {
                pax_hst(gk, 7, 0);
                let t = fld(txs, k);
                let qd = 0;
                if pax_sched != 0 && (imp_px_meta(t, 0) & 1) == 0 {
                    pax_keys(t, gk);
                }
                if (imp_px_meta(t, 0) & 1) == 1 {
                    pax_hst(gk, 3, 0);
                    pax_hst(gk, 0, gen | 2);
                } else if pax_rtake(gk) == 1 {
                    pax_hst(gk, 3, 1 + pax_owner(t, pax_hld(gk, 4)) % nw);
                } else {
                    let arm = 0;
                    if nb > 1 && pax_sqn < 256 {
                        arm = 1;
                    }
                    let rq = pax_recover_q(t, pax_own(PAX_HDR0 + PX_HDR * gk + 32), arm);
                    if rq >= 256 && pax_sqn < 256 {
                        pax_sq_g[pax_sqn] = gk;
                        pax_sq_p[pax_sqn] = rq - 256;
                        let o0 = pax_owner(t, 0);
                        pax_sq_o[pax_sqn] = o0;
                        pax_sq_f[pax_sqn] = 0;
                        if pax_owner(t, 18446744073709551615) == o0 {
                            pax_sq_f[pax_sqn] = 1;
                        }
                        pax_sqn = pax_sqn + 1;
                        qd = 1;
                    } else if rq != IfRes.Ok {
                        pax_hst(gk, 3, 0);
                        pax_hst(gk, 0, gen | 3);
                    } else {
                        pax_hst(gk, 3, 1 + pax_owner(t, pax_hld(gk, 4)) % nw);
                    }
                }
                if qd == 0 {
                    pax_hst(gk, 8, pax_gen);    // the sender is in: import.tl runs the tx without its record
                }
                if pax_sqn >= nb {
                    pax_sq_resolve();
                }
            }
            k = k + 1;
        }
        g = g + n;
        i = i + 1;
    }
    pax_sq_resolve();
    return g;
}

// Phase 2 of blocks [i, e): this worker's senders, block by block over its
// own state.
@pre(w < PAX_MAXW && e <= 65536) fn pax_p2(w: u64, i: u64, e: u64, g: u64) -> u64 {
    while i < e fuel 65536 {
        let n = pax_decode(i, 2);
        if n == 18446744073709551615 {
            pax_bad_blk = 1;
            return 0;
        }
        if n > IMP_MAX_TX || g >= 18446744069414584320 {
            return pax_bad();    // window transactions stay far below 2^64
        }
        let cp = pax_tld(PAX_POS);
        let past = 0;
        if (cp >> 32) == pax_gen {
            past = cp & 4294967295;      // window transactions the committer is past
        }
        if g + n > past {
            if pax_p2_block(w, n, g, past) == 0 {
                return 0;
            }
        }
        g = g + n;
        i = i + 1;
    }
    return 0;
}

// Phase 2 of the decoded block of n transactions from g: 0 when it does not
// open.
@pre(w < PAX_MAXW && n <= IMP_MAX_TX) fn pax_p2_block(w: u64, n: u64, g: u64, past: u64) -> u64 {
    let ro = PAX_REG0 + w * PAX_WREG;   // the worker's region, from pax_tab
    let gen = pax_gen << 8;
    if g >= 18446744069414584320 {
        return pax_bad();
    }
    let hdr = fld(0, 0);
    let txs = fld(0, B_TXS);
    let env = pax_blk_open(hdr);
    if env == 0 {
        pax_bad_blk = 1;
        return 0;
    }
    pax_open = 1;
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        let gk = g + k;
        if w == 0 && (k & 255) == 255 {
            pax_sched_try();
        }
        if gk < PAX_CAP && gk >= past && pax_hld(gk, 3) == w + 1 {
            let cp = pax_tld(PAX_POS);
            if (cp >> 32) == pax_gen && (cp & 4294967295) > past {
                past = cp & 4294967295;  // the committer moved on meanwhile
            }
        }
        if gk < PAX_CAP && gk >= past && pax_hld(gk, 3) == w + 1 {
            let c0 = pax_us();
            sx_bytes_copy(pax_snd, pax_own(PAX_HDR0 + PX_HDR * gk + 32), 20);
            let z = 0;
            while z < 12 fuel 12 {
                span_st8(pax_g_snd(), 64, 20 + z, 0);
                z = z + 1;
            }
            let len = 0;
            let sp = pax_tsp[gk];        // phase 1 walked the list (pax_decode lazy 2)
            if dec_txl_at(fld(txs, k), sp >> 24, sp & 16777215) != 0 || dec_txl(fld(txs, k)) != 0 {
                pax_bad_blk = 1;         // phase 1 decoded only its own worker's
                return 0;
            }
            let tk = pax_tkind(fld(txs, k));
            if tk == 2 {
                pax_xguess(gk);
            }
            exec_par_sync();
            let pos = pax_pos;
            if PAX_WREG - pos > 65536 {
                len = pax_par_run(fld(txs, k), pax_snd, env, pax_own(ro + pos), PAX_WREG - pos);
            }
            if len == 0 {
                pax_hst(gk, 2, exec_par_rok());   // 1: ran with its writes kept (window owners)
                pax_hst(gk, 0, gen | 2);
            } else {
                if len > PAX_WREG - pos {
                    return pax_bad();    // exec_par_run writes at most its cap
                }
                pax_hst(gk, 1, ro + pos);
                pax_hst(gk, 2, len);
                pax_hst(gk, 7, pax_since(c0) << 32);
                // its facts the committer reads instead of decoding it (import.tl imp_px_meta): byte 52, past the sender
                pax_hst(gk, 6, (pax_hld(gk, 6) & 4294967295) | ((tk | imp_px_meta(fld(txs, k), 1)) << 32));
                pax_hst(gk, 0, gen | 1);
                let np = pos + len;
                if np > PAX_WREG {
                    return pax_bad();    // len fits, checked above
                }
                pax_pos = np;
            }
        }
        k = k + 1;
    }
    return 1;
}

// Microseconds since t0 (import.tl's clock never runs backwards).
fn pax_since(t0: u64) -> u64 {
    let t = pax_us();
    if t < t0 {
        return pax_bad();
    }
    return t - t0;
}

// The summary's fields (with TL_PARX only).
@pre(i <= 128 && n <= 128) fn pax_put(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 128 {
        let x = i + j;
        if x < 128 {
            put(pax_lbl[x]);
        }
        j = j + 1;
    }
    return 0;
}

fn pax_summary() -> u64 {
    if pax_w == 0 {
        return 0;
    }
    pax_put(0, 14);
    put_num(pax_gen);
    pax_put(14, 14);
    put_num(pax_fork_us);
    pax_put(28, 10);
    put_num(imp_px_rep);
    pax_put(38, 10);
    put_num(imp_px_run);
    pax_put(48, 14);
    put_num(imp_px_tw);
    pax_put(62, 16);
    put_num(imp_px_tc);
    pax_put(78, 15);
    put_num(imp_px_tl);
    pax_put(93, 12);
    put_num(pax_forks);
    pax_put(105, 14);
    put_num(pax_w);
    pax_put2(0, 10);
    put_num(pax_txs);
    pax_put2(10, 11);
    put_num(imp_px_late);
    pax_put2(21, 11);
    put_num(imp_px_self);
    pax_put2(32, 10);
    put_num(imp_px_inv);
    let rm = 0;
    let w = 0;
    while w < pax_w fuel PAX_MAXW {
        let x = pax_tld(PAX_RMAX + 8 * w);
        if x > rm {
            rm = x;
        }
        w = w + 1;
    }
    pax_put2(42, 14);
    put_num(rm);
    pax_put2(56, 14);
    put_num(pax_lnmax);
    pax_put2(70, 14);
    put_num(pax_txmax(0));
    if pax_ex != 0 {
        let q = 0;
        while q < 12 fuel 12 {
            put(pax_lbl7[q]);
            q = q + 1;
        }
        put_num(pax_npre);
    }
    let ti = 0;
    while ti < 4 fuel 4 {
        put(32); put(119); put(116); put(48 + ti); put(61);    // " wt<i>="
        let s = 0;
        let v = 0;
        while v < pax_w fuel PAX_MAXW {
            let x = pax_tld(PAX_WT + 32 * v + 8 * ti);
            if s < 9223372036854775808 && x < 9223372036854775808 {
                s = s + x;
            }
            v = v + 1;
        }
        put_num(s);
        ti = ti + 1;
    }
    pax_put2(84, 12);
    put_num(imp_px_wr);
    pax_put2(96, 12);
    put_num(imp_px_wx);
    pax_put3(0, 11);
    put_num(pax_hint_info(0));
    pax_put3(11, 11);
    put_num(exec_par_stat(8));
    pax_put3(22, 9);
    put_num(pax_xcount());
    pax_put4(0, 12);
    put_num(exec_par_ostat(0));
    pax_put4(12, 11);
    put_num(exec_par_ostat(1));
    pax_put4(23, 11);
    put_num(exec_par_ostat(2));
    pax_put4(34, 13);
    put_num(imp_po_nt);
    pax_put5(0, 11);
    put_num(exec_par_ostat(3));
    pax_put5(11, 14);
    put_num(exec_par_ostat(4));
    pax_put6(0, 15);
    put_num(imp_px_ww);
    pax_put6(15, 12);
    put_num(imp_px_wn);
    pax_sched_put();
    return 0;
}

@pre(i <= 48 && n <= 48) fn pax_put6(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 48 {
        let x = i + j;
        if x < 48 {
            put(pax_lbl6[x]);
        }
        j = j + 1;
    }
    return 0;
}

@pre(i <= 48 && n <= 48) fn pax_put4(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 48 {
        let x = i + j;
        if x < 48 {
            put(pax_lbl4[x]);
        }
        j = j + 1;
    }
    return 0;
}

@pre(i <= 32 && n <= 32) fn pax_put5(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 32 {
        let x = i + j;
        if x < 32 {
            put(pax_lbl5[x]);
        }
        j = j + 1;
    }
    return 0;
}

@pre(i <= 32 && n <= 32) fn pax_put3(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 32 {
        let x = i + j;
        if x < 32 {
            put(pax_lbl3[x]);
        }
        j = j + 1;
    }
    return 0;
}

@pre(i <= 128 && n <= 128) fn pax_put2(i: u64, n: u64) -> u64 {
    let j = 0;
    while j < n fuel 128 {
        let x = i + j;
        if x < 128 {
            put(pax_lbl2[x]);
        }
        j = j + 1;
    }
    return 0;
}

// ---- system calls and the node's unchecked code ----

// The OS seam of the parallel importer (tl0c/det.tl): thin syscall wrappers.
world par_ahead_os {
    env: pax_read;
    spawn: pax_affine, pax_affine_pid, pax_clonep, pax_kill;
    clock: pax_nap;
}

@trusted("open, read of at most 511 bytes into pax_rd and close of the sysfs path in pax_path: the bytes read, 0 when unreadable") fn pax_read() -> u64 {
    let fd = syscall6(2, bufaddr(pax_path), 0, 0, 0, 0, 0);
    if slt(fd, 0) == 1 {
        return 0;
    }
    let r = syscall6(0, fd, bufaddr(pax_rd), 511, 0, 0, 0);
    syscall6(3, fd, 0, 0, 0, 0, 0);
    if slt(r, 1) == 1 {
        return 0;
    }
    return r;
}

@trusted("sched_setaffinity(2) of this process to the 128-byte mask m") fn pax_affine(m: u64) -> u64 {
    syscall6(203, 0, 128, m, 0, 0, 0);
    return 0;
}

@trusted("sched_setaffinity(2) of process pid to the 128-byte mask m") fn pax_affine_pid(pid: u64, m: u64) -> u64 {
    syscall6(203, pid, 128, m, 0, 0, 0);
    return 0;
}

@total fn pax_nap(i: u64) -> u64 {
    if i < 64 {
        syscall6(24, 0, 0, 0, 0, 0, 0);
        return 0;
    }
    store64(bufaddr(pax_ts), 0);
    store64(bufaddr(pax_ts) + 8, 50000);
    syscall6(35, bufaddr(pax_ts), 0, 0, 0, 0, 0);
    return 0;
}

// New slot entries in fresh pages while the workers live (store/state.tl st_x_on).
fn pax_x_on() -> u64 {
    return st_x_on();
}

@total fn pax_xcount() -> u64 {
    return st_x_count();
}

@trusted("madvise(2) MADV_POPULATE_WRITE of exec's caches and the slots overlay: handler.tl exec_nocow_fresh, store/state.tl st_x_fresh") fn pax_fresh() -> u64 {
    exec_nocow_fresh();
    return st_x_fresh();
}

// TL_NOCOW: staging buffer p's pages up to n bytes made present in one call
// (madvise MADV_POPULATE_WRITE) before the committer copies a window into
// it, past the ones an earlier window already brought in, instead of a fault
// per 4 KiB page of the copy.
@trusted("madvise(2) MADV_POPULATE_WRITE of staging buffer p below n bytes, n at most PAX_STAGE") fn pax_spop(p: u64, n: u64) -> u64 {
    if pax_nc == 0 || p > 1 || n > PAX_STAGE {
        return 0;
    }
    let hw = pax_shw[p];
    if n <= hw {
        return 0;
    }
    let lo = hw / 4096 * 4096;
    let hi = (n + 4095) / 4096 * 4096;
    syscall6(28, pax_stg + p * PAX_SSZ + lo, hi - lo, 23, 0, 0, 0);
    if hw == 0 {
        syscall6(28, pax_stg + p * PAX_SSZ + PAX_STAGE, PAX_SSZ - PAX_STAGE, 23, 0, 0, 0);
    }
    pax_shw[p] = hi;
    return 0;
}

@total fn pax_clonep() -> u64 {
    return syscall6(56, 32785, 0, 0, 0, 0, 0);
}


@total fn pax_kill(pid: u64) -> u64 {
    return syscall6(62, pid, 9, 0, 0, 0, 0);
}

fn pax_dead(w: u64) -> u64 {
    return imp_px_dead(w);
}

fn pax_us() -> u64 {
    return imp_px_us();
}

fn pax_settle() -> u64 {
    return state_par_settle();
}

fn pax_abort() -> u64 {
    return state_abort();
}

fn pax_sbegin0() -> u64 {
    return state_begin_block(0, 0);
}

@trusted("node state interface: the backend's state_set_config_commitment") fn pax_set_cc(addr20: u64, h32: u64) -> u64 {
    return state_set_config_commitment(addr20, h32);
}

@trusted("node state interface: the backend's state_destroy") fn pax_destroy(addr20: u64) -> u64 {
    return state_destroy(addr20);
}

// Opens window block hdr over the worker's state: import.tl's env of the
// header, state_begin_block of its number, exec_block_begin; the env, or 0
// when the state cannot open it.
fn pax_blk_open(hdr: u64) -> u64 {
    let env = imp_block_env(hdr);
    if imp_st_begin(imp_u(hdr, I_NUMBER), 0) != IfRes.Ok {
        return 0;
    }
    exec_block_begin(env);
    return env;
}

@trusted("node codec's dec_field over the len bytes at p into the parse tables' block 0: 0 when the block decodes whole") fn pax_dec(p: u64, len: Len) -> u64 {
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, p, len);
    if e != 0 || rd_end != p + len {
        return 1;
    }
    return 0;
}

// The word a transaction's owner is taken from: its sender's first 8 bytes
// (s), except for a 0x76 transaction on a 2D nonce. Two of those from one
// sender share no nonce, so they need not run on one worker: one whose only
// call is a TIP-20 transfer or mint (with or without a memo) goes to the
// recipient's owner, so the recipient's balance and reward state stay on
// the worker that runs the recipient's own transactions; any other goes by
// its sender and nonce key. On Moderato 350001-355000 one sender (the
// faucet) sends 82% of the transactions, each a mint on a nonce key of its
// own, and keyed by sender alone one worker ran all of them. The account
// nonce (key 0) and the expiring nonces (key 2^256-1, one ring for every
// sender) stay by sender.
fn pax_owner(t: u64, s: u64) -> u64 {
    return imp_px_owner(t, s);
}

fn pax_blk(keys: u64, root: u64) -> u64 {
    return imp_pa_blk(keys, root);
}

@trusted("import.tl's imp_px_keys: parse slot t's predicted keys into side-table entry gk") @pre(gk < PAX_CAP) fn pax_keys(t: u64, gk: u64) -> u64 {
    return imp_px_keys(t, pax_skm + 8 * PAX_SKEW * gk);
}

@trusted("import.tl's imp_px_sched: owners for window transactions [g, g + n) from their headers and side-table entries") fn pax_sslice(g: u64, n: u64) -> u64 {
    return imp_px_sched(pax_own(PAX_HDR0), pax_skm, g, n, pax_w, pax_scap, pax_gen, pax_own(0), pax_sched);
}

fn pax_sched_put() -> u64 {
    return imp_px_sched_put(pax_g_own());
}

// 1 for a system transaction; with TL_PAR_XPTR, 2 for an expiring-nonce
// one (its record the committer checks in full); 0 otherwise
var pax_xpv: u64;            // imp_px_meta of a 0x76 kept as its bytes with an expiring nonce key, + 1 (0: none decoded yet)
fn pax_tkind(t: u64) -> u64 {
    let ty = dec_txl_type(t);
    if ty != 0 && ty != 0x76 && ty < 256 {
        return 0;                // neither legacy (a system tx) nor 0x76 (an expiring nonce)
    }
    let kx = 0;
    if ty == 0x76 && pool_k(t) == FieldKind.TxL {
        // phase 1 asks of every window transaction: a 0x76 one kept as its
        // bytes is never a system tx, and its nonce key, read in place,
        // says whether it can be an expiring one
        if dec_txl_texp(t) == 0 {
            return 0;
        }
        let xv = pax_xpv;
        if xv != 0 {
            // every such one decoding answers the same (imp_px_meta: not
            // system, PX_TEXP), so the other workers' ones are not decoded;
            // one that does not decode fails its own worker's block, and the
            // count stays a guess the committer checks
            return xv - 1;
        }
        kx = 1;
    }
    if dec_txl(t) != 0 {
        return 0;                // its worker (phase 1) finds it does not decode
    }
    let m = imp_px_meta(t, 0);
    if kx == 1 {
        pax_xpv = wadd(m, 1);
    }
    return m;
}

@trusted("sighash.tl's recover_sender of parse slot t into out20; with arm 1 a plain secp256k1 recovery is queued (crypto/hooks.tl srq_arm): 256 + its queue position") fn pax_recover_q(t: u64, out20: u64, arm: u64) -> u64 {
    let pos = srq_n;
    if arm == 1 {
        pos = srq_arm(out20);
    }
    let rc = recover_sender(t, out20);
    srq_disarm();
    if arm == 1 && srq_n > pos {
        return 256 + pos;
    }
    return rc;
}

@total fn pax_sq_flush() -> u64 {
    return srq_flush();
}

@total fn pax_sq_rc(p: u64) -> u64 {
    if p >= 256 {
        return 2;
    }
    return srq_rc[p];
}

fn pax_sigbatch() -> u64 {
    return imp_sigbatch();
}

@total fn pax_hint_info(i: u64) -> u64 {
    return state_hint_info(i);
}
@trusted("handler.tl's exec_par_run: tx t's record into cap bytes at rec") fn pax_par_run(t: u64, sender: u64, env: u64, rec: u64, cap: u64) -> u64 {
    return exec_par_run(t, sender, env, rec, cap);
}
unitless pax_off "the address of the per-window-block table of (offset, length) word pairs, not an offset itself";
unitless pax_g_off "returns pax_off, the address of the per-block (offset, length) table, not an offset";
unitless pax_bn "the address of the per-window-block table of transaction counts, not a block number";
unitless pax_g_bn "returns pax_bn, the address of the per-block transaction-count table, not a block number";
unitless pax_next.off "a 0/nonzero flag (the caller passes pe | pipe_child: pipelined verification), not an offset";
unitless pax_blk.root "a 0/1 flag asking imp_pa_blk to check the transactions root, not a root";
