// Persistent TL_PAR workers for the follower's replay (drivers/node_follow.tl,
// full state), as node/vpx.tl keeps them for the validator.
//
// With TL_PAR=<n> each block of TL_PAR_MIN transactions or more ran in n
// workers forked for that block (node/import.tl imp_px_start): on the s749
// replay (38 parallel blocks, TL_PAR=8) the forks and the pages they copied
// took some 1.27M page faults and 4.4 s of system time. Here the n workers
// are forked once, at the first block they can take, and kept on the
// committer's state:
//
//   mirror  every state_commit of the committer logs the block's write set
//           (its journal's accounts and slots, after values, changed ones
//           only: state_full.tl sf_ml_commit, op 5) to a shared ring; each
//           worker applies it to its own copy (state_begin_block,
//           ovl_ws_apply, state_par_settle), so it holds the committer's
//           committed state without executing anything.
//   hand    before imp_execute, a block of TL_PAR_MIN transactions goes to
//           the workers (fpx_hand: its raw bytes and sender hints, op 4).
//           A worker decodes it, runs import.tl's imp_execute with
//           imp_px_role set up to where the per-block workers were forked
//           (senders, pre-execution, the block's env), does a forked
//           worker's part (imp_px_child), aborts the open block and writes
//           its done word. The committer imports the block as before:
//           imp_px_start takes the handed block instead of forking,
//           imp_px_exec replays each record whose reads still match its own
//           state and runs everything else, so roots, receipts and verdicts
//           are the sequential ones whatever a worker did.
//
// The committer checks only the reads of keys the block wrote (handler.tl
// px_skip), which holds while a worker's state is the committer's at the
// block's start, so whatever the mirror cannot carry exactly forks the
// workers afresh at the next block: a destroy in a committed block, or a
// changed code hash whose code is not in the committer's code table
// (sf_mlbad; a deployed contract's code goes with the write set, kind 3),
// a full ring, a worker that died, stopped
// short or did not finish the block handed before within FPX_WAIT_MS, and
// any overlay operation (the follower never seals one). A worker's
// BLOCKHASH ring is emptied before each block, so every BLOCKHASH it
// records is a state read the committer checks. The sharded commit
// (import.tl imp_px_shard, TL_PAR_SHARD=2 and 3 or TL_PAR_TRUST=0) runs
// in the workers as after per-block forks, its barriers keyed by the
// hand's generation (imp_px_ep). Idle workers sleep on the ring's length
// (FUTEX_WAIT), woken when a block is handed (fpx_wake) or when the
// commits they have not replayed take an eighth of the ring (fpx_lag),
// so between parallel blocks they take no CPU. TL_VPX=0 keeps the per-block forks; TL_VPX_CANARY=1
// (tests) has the workers skip the mirror, which must break the replay.
// Not with TL_PARX (exec/par_ahead.tl has its own long-lived workers), and
// only in the process that started the workers.
//
// Control page (shared): 0 the ring's logged length (state_full.tl writes
// it), 64 + 8 w worker w's replayed length; done words in import.tl's
// mapping (imp_px_slots() + PX_DONE_OFF + 8 w). Ring entry 4 (a block):
// generation u64, raw length u64, hints u64 (0 or the block's transaction
// count), the raw block padded to 8, the hints (21 bytes a transaction).

@deterministic;

const FPX_LOG = 536870912;       // mirror ring bytes (shared, touched as used)
const FPX_BUF = 268435456;       // an entry's payload scratch
const FPX_WAIT_MS = 400;         // the block handed before must be done by then
const FPX_HDR = 88;              // state_full.tl SF_MLE
const FPX_EP = 1099511627776;    // 2^40: barrier epochs apart from the per-block forks' block counts
var fpx_ppid: u64;               // the follower's pid: the workers die with it
var fpx_on: u64;                 // 1 while the workers live
var fpx_cool: u64;        // blocks left before the workers may start again (a hot block stopped them)
var fpx_ctl: u64;
var fpx_log: u64;
var fpx_n: u64;
var fpx_gen: u64;                // the last generation handed
var fpx_pid: u64;                // the process that runs the workers
var fpx_rd: u64;                 // worker: its replayed length
var fpx_buf: u64;                // worker: an entry's payload
var fpx_eh: u64;                 // worker: an entry's header
var fpx_stale: u64;              // worker: its copy no longer follows the committer's
var fpx_ts: [u8; 16];
var fpx_pay: u64;                // committer: a block entry's payload scratch
var fpx_forks: u64;
var fpx_hands: u64;
var fpx_waits: u64;              // hands that waited for the block before
var fpx_restarts: u64;
var fpx_r_bad: u64;              // of those, the mirror missed an operation
var fpx_lbl: [u8; 64] = " fpx_forks= fpx_hands= fpx_waits= fpx_restarts= fpx_r_bad=";

// World seam (tl0c/det.tl): the persistent workers' sleep.
world fpx_os { clock: fpx_nap; }
@total fn fpx_nap(us: u64) -> u64 {
    store64(bufaddr(fpx_ts), 0);
    store64(bufaddr(fpx_ts) + 8, wmul(us, 1000));
    syscall6(35, bufaddr(fpx_ts), 0, 0, 0, 0, 0);
    return 0;
}

@halts("unreviewed") @span(return, 8) fn fpx_done_w(w: u64) -> u64 {
    if w >= PX_MAXW {
        exit(95);
    }
    return imp_px_slots() + PX_DONE_OFF + 8 * w;
}

// The mappings, once, at the first block the workers could take.
@mem_once("its rest runs only with fpx_ctl == 0 and imp_px_vpx != 0, and leaves fpx_ctl nonzero (never cleared elsewhere) or imp_px_vpx 0 (set nonzero only by imp_px_init, once): tl0c/mem.tl proves neither two-flag shape") fn fpx_init() -> u64 {
    if imp_px_w == 0 || imp_px_mem == 0 || imp_px_vpx == 0 || fpx_ctl != 0 || ovl_on() == 0 {
        return 0;
    }
    fpx_ctl = nd_shm(4096);
    fpx_log = nd_shm(FPX_LOG);
    fpx_pay = rt_mmap(FPX_BUF);
    fpx_buf = rt_mmap(FPX_BUF);
    fpx_eh = rt_alloc(FPX_HDR);
    ovl_mirror_init();
    if fpx_ctl == 0 || fpx_log == 0 || fpx_pay == 0 || fpx_buf == 0 {
        imp_px_vpx = 0;          // a mapping failed: the follower runs without workers
        fpx_ctl = 0;
    }
    return 0;
}
// The mappings fpx_init made (each 0 before it).
@halts("unreviewed") @span(return, 4096) fn fpx_ctlm() -> u64 {
    if fpx_ctl == 0 { exit(95); }
    return fpx_ctl;
}
@halts("unreviewed") @span(return, FPX_LOG) fn fpx_logm() -> u64 {
    if fpx_log == 0 { exit(95); }
    return fpx_log;
}
@halts("unreviewed") @span(return, FPX_BUF) fn fpx_paym() -> u64 {
    if fpx_pay == 0 { exit(95); }
    return fpx_pay;
}
@halts("unreviewed") @span(return, FPX_BUF) fn fpx_bufm() -> u64 {
    if fpx_buf == 0 { exit(95); }
    return fpx_buf;
}
@halts("unreviewed") @span(return, FPX_HDR) fn fpx_ehm() -> u64 {
    if fpx_eh == 0 { exit(95); }
    return fpx_eh;
}

// Wakes the workers sleeping on the ring's length (fpx_worker).
@total fn fpx_wake() -> u64 {
    imp_px_futex(fpx_ctlm(), 1, 2147483647, 0);   // FUTEX_WAKE (shared)
    return 0;
}

// Wakes the workers when the commits they have not replayed take an
// eighth of the ring, so it never fills between hands.
@total fn fpx_lag() -> u64 {
    let c = fpx_ctlm();
    let lo = load64(c);
    let w = 0;
    while w < fpx_n && w < 64 fuel 64 {
        let x = load64(c + 64 + 8 * w);
        if x < lo {
            lo = x;
        }
        w = w + 1;
    }
    if wsub(load64(c), lo) > FPX_LOG / 8 {
        fpx_wake();
    }
    return 0;
}

// Ends the workers.
@nondeterministic("SIGKILLs and reaps (wait4) the persistent import workers and clears the pool state: process management, not block results") @total fn fpx_stop() -> u64 {
    let w = 0;
    while w < fpx_n && w < 64 fuel 64 {
        let pid = imp_px_pid[w];
        if pid != 0 {
            syscall6(62, pid, 9, 0, 0, 0, 0);
            let i = 0;
            while syscall6(61, pid, bufaddr(imp_px_st), 0, 0, 0, 0) == wsub(0, 4) && i < 1048576 fuel 1048576 {
                i = i + 1;
            }
            px_gone(w);
        }
        w = w + 1;
    }
    ovl_mirror(0, 0, 0, 0, 0);
    imp_px_pool = 0;
    imp_px_pub = 0;
    fpx_on = 0;
    return 0;
}

// Forks the workers over the committer's committed state (between blocks);
// 1 started.
@nondeterministic("forks the persistent import workers over shared memory; when fewer start than asked it stops them and blocks run without them, with the same results") fn fpx_start() -> u64 {
    if fpx_ctl == 0 {
        return 0;
    }
    let c = fpx_ctlm();
    fpx_n = imp_px_wcap();
    let i = 0;
    while i < 512 fuel 512 {
        store64(c + 8 * i, 0);
        i = i + 1;
    }
    let w = 0;
    while w < fpx_n && w < PX_MAXW fuel 64 {
        store64(fpx_done_w(w), wmul(2, fpx_gen));
        w = w + 1;
    }
    imp_px_pgen = fpx_gen;
    flush();
    fpx_ppid = nd_getpid();
    w = 0;
    while w < fpx_n && w < PX_MAXW fuel 64 {
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            fpx_worker(w, imp_pdeath_lfd(fpx_ppid));
        }
        if slt(pid, 0) == 1 {
            break;
        }
        px_set(w, pid);
        w = w + 1;
    }
    fpx_forks = wadd(fpx_forks, 1);
    st_pop_arm();
    if w < fpx_n {
        fpx_n = w;
        fpx_stop();
        imp_px_vpx = 0;
        return 0;
    }
    ovl_mirror(fpx_logm(), FPX_LOG, c, c + 64, fpx_n);
    ovl_mirror_commits(1);
    imp_px_pool = 1;
    fpx_on = 1;
    return 1;
}

// 1 when every worker finished the block handed last, waiting at most
// FPX_WAIT_MS; 0 when one is still on it, stopped short or died.
@nondeterministic("waits for the persistent import workers to finish the last block: polls their done slots with sched_yield and gives up after FPX_WAIT_MS of the monotonic clock, and the block then runs without them") @total fn fpx_idle() -> u64 {
    imp_px_pgen = fpx_gen;
    let t0 = imp_now_ms();
    let waited = 0;
    let w = 0;
    let i = 0;
    while w < fpx_n fuel 18446744073709551615 {
        imp_px_bad = 0;
        if imp_px_pdone(w) == 1 {
            if imp_px_bad == 1 {
                imp_px_bad = 0;
                return 0;
            }
            w = w + 1;
        } else {
            if waited == 0 {
                waited = 1;
                fpx_waits = wadd(fpx_waits, 1);
            }
            i = wadd(i, 1);
            if (i & 63) == 0 {
                if wsub(imp_now_ms(), t0) > FPX_WAIT_MS {
                    return 0;
                }
                fpx_nap(50);
            } else {
                syscall6(24, 0, 0, 0, 0, 0, 0);
            }
        }
    }
    imp_px_bad = 0;
    return 1;
}

// Hands the block decoded and sealed now (rl raw bytes at raw; its parent
// the committed head) to the workers, before imp_execute; 1 handed.
fn fpx_hand(raw: u64, rl: u64) -> u64 {
    if imp_px_w == 0 || imp_px_vpx == 0 || pax_on() != 0 {
        return 0;
    }
    if fpx_ctl == 0 {
        fpx_init();
        if fpx_ctl == 0 {
            return 0;
        }
        fpx_pid = nd_getpid();
    }
    if nd_getpid() != fpx_pid {
        return 0;
    }
    if fpx_on == 1 {
        fpx_lag();
    }
    let n = pool_l(fld(0, B_TXS));
    if n < imp_px_min || n > IMP_MAX_TX || n == 0 {
        return 0;
    }
    let hot = imp_px_hot(fld(0, B_TXS), n);
    if hot == 2 {
        return 0;                // system txs only: serial (node/import.tl)
    }
    if hot == 1 {
        // the workers' state mirror costs the committer page faults on
        // every commit: stop them, and start them again only after 8
        // blocks in a row that are not hot
        if fpx_on == 1 {
            fpx_stop();
        }
        fpx_cool = 8;
        return 0;                // one chain: run serially (node/import.tl)
    }
    if fpx_cool > 0 {
        fpx_cool = fpx_cool - 1;
        return 0;
    }
    if fpx_on == 1 && ovl_mirror_bad() == 1 {
        fpx_stop();
        fpx_restarts = wadd(fpx_restarts, 1);
        fpx_r_bad = wadd(fpx_r_bad, 1);
    }
    if fpx_on == 1 && fpx_idle() == 0 {
        fpx_stop();
        fpx_restarts = wadd(fpx_restarts, 1);
    }
    if fpx_on == 0 && fpx_start() == 0 {
        return 0;
    }
    let nh = 0;
    if imp_hint_n == n {
        nh = n;
    }
    let k = 0;
    while k < n fuel IMP_MAX_TX {
        ipx_hclear(k);
        k = k + 1;
    }
    if rl > FPX_BUF {
        return 0;
    }
    let pad = (rl + 7) / 8 * 8;
    let pn = 24 + pad + 21 * nh;
    if pn > FPX_BUF {
        return 0;
    }
    let g = wadd(fpx_gen, 1);
    let pay = fpx_paym();
    store64(pay, g);
    store64(pay + 8, rl);
    store64(pay + 16, nh);
    mem_copy(pay + 24, raw, rl);
    if nh > 0 {
        mem_copy(pay + 24 + pad, imp_hint, 21 * nh);
    }
    if ovl_mirror_op(4, bufaddr(imp_hash), bufaddr(imp_hash), 0, pay, pn) == 0 {
        fpx_stop();
        fpx_restarts = wadd(fpx_restarts, 1);
        return 0;
    }
    fpx_gen = g;
    fpx_wake();
    imp_px_pgen = g;
    mem_copy(bufaddr(imp_px_pdig), bufaddr(imp_hash), 32);
    imp_px_pub = 1;
    fpx_hands = wadd(fpx_hands, 1);
    return 1;
}

// The summary's counters, once the workers ran.
@total fn fpx_summary() -> u64 {
    if fpx_forks == 0 {
        return 0;
    }
    let l = bufaddr(fpx_lbl);
    imp_px_put(l, 11);
    put_num(fpx_forks);
    imp_px_put(l + 11, 11);
    put_num(fpx_hands);
    imp_px_put(l + 22, 11);
    put_num(fpx_waits);
    imp_px_put(l + 33, 14);
    put_num(fpx_restarts);
    imp_px_put(l + 47, 11);
    put_num(fpx_r_bad);
    return 0;
}

// ---- worker ----

// n bytes of the ring at position p into dst.
@total fn fpx_get(p: u64, dst: u64, n: u64) -> u64 {
    let lg = fpx_logm();
    let o = p % FPX_LOG;
    let a = n;
    if a > FPX_LOG - o {
        a = FPX_LOG - o;
    }
    mem_copy(dst, lg + o, a);
    if a < n {
        mem_copy(wadd(dst, a), lg, n - a);
    }
    return 0;
}

// A committed block's write set (op 5, wn bytes): 0 applied.
fn fpx_w_commit(wn: u64) -> u64 {
    if wn > FPX_BUF {
        return 1;
    }
    if state_begin_block(load64(fpx_ehm() + 80), 0) != IfRes.Ok {
        return 1;
    }
    let r = ovl_ws_apply(fpx_bufm(), wn);
    state_par_settle();
    if r != IfRes.Ok {
        return 1;
    }
    return 0;
}

// Its part of a handed block: 0 done, 1 stopped short.
fn fpx_w_exec(w: u64) -> u64 {
    let p = fpx_bufm();
    let rl = load64(p + 8);
    let nh = load64(p + 16);
    if rl > FPX_BUF - 24 {
        return 1;
    }
    let pad = (rl + 7) / 8 * 8;
    pn = 1;
    codec_err = 0;
    cap_full = 0;
    let e = dec_field(DEC_DEP, FieldKind.Struct, S_BLOCK, 0, p + 24, rl);
    if e != 0 || rd_end != p + 24 + rl {
        return 1;
    }
    imp_seal(0);
    imp_hint_n = 0;
    if nh > 0 && nh <= IMP_MAX_TX && nh == pool_l(fld(0, B_TXS)) {
        mem_copy(imp_hint, p + 24 + pad, 21 * nh);
        imp_hint_n = nh;
    }
    let i = 0;
    while i < 256 fuel 256 {
        if_bh_num[i] = 0;
        i = i + 1;
    }
    let j = 0;
    while j < PX_HTN && imp_px_ht != 0 fuel PX_HTN {
        ipx_ht_st(j, 0);
        j = j + 1;
    }
    j = 0;
    while j < PX_MAXW fuel PX_MAXW {
        imp_px_cnt[j] = 0;
        j = j + 1;
    }
    imp_px_ep = FPX_EP | load64(p);      // the sharded commit's barriers: this generation
    let rd = imp_root_deferred;
    imp_root_deferred = 1;           // no parent root check: a worker has no tries
    imp_build = 0;
    e = imp_execute(0);
    imp_root_deferred = rd;
    exec_par_keep(0);
    if imp_trie_open == 1 {
        trie_root(imp_tmp_m());
        imp_trie_open = 0;
    }
    state_abort();
    state_par_settle();
    if e == ImpErr.UnavPxw {
        return 0;
    }
    return 1;
}

@nondeterministic("a persistent import worker's loop in its forked process: spins with sched_yield and waits on a shared futex for the next block; what it computes goes to shared memory, where the committer checks it") fn fpx_worker(w: u64, armed: PdArmed) -> u64 {
    if w >= PX_MAXW {
        px_exit(95);
        return 0;
    }
    if_txquiet = 1; if_nohist = 1;   // no RPC here: no older blocks' proofs to file
    ovl_mirror(0, 0, 0, 0, 0);
    state_pool_prefault();
    imp_px_role = w + 1;
    imp_px_pool = 0;
    fpx_rd = 0;
    fpx_stale = 0;
    let c = fpx_ctlm();
    let idle = 0;
    while 1 fuel 18446744073709551615 {
        let wl = load64(c);
        if wl == fpx_rd {
            idle = wadd(idle, 1);
            if idle < 64 {
                syscall6(24, 0, 0, 0, 0, 0, 0);
            } else {
                if nd_getppid() != fpx_ppid {
                    syscall6(60, 0, 0, 0, 0, 0, 0);
                }
                // FUTEX_WAIT (shared) while the ring's length is still wl:
                // fpx_wake at the next hand, or a second at most
                imp_px_futex(c, 0, wl, 1000000000);
            }
            continue;
        }
        idle = 0;
        let eh = fpx_ehm();
        fpx_get(fpx_rd, eh, FPX_HDR);
        let len = load64(eh);
        let op = load64(eh + 8);
        if len < FPX_HDR || len - FPX_HDR > FPX_BUF {
            syscall6(60, 9, 0, 0, 0, 0, 0);
        }
        let n = wsub(len, FPX_HDR);
        if n > 0 {
            fpx_get(wadd(fpx_rd, FPX_HDR), fpx_bufm(), n);
        }
        if op == 5 {
            // TL_VPX_CANARY=1 (tests): the commits are skipped, the worker
            // staying on its old state
            if fpx_stale == 0 && tcy_vpx() == 0 && fpx_w_commit(n) != 0 {
                fpx_stale = 1;
            }
        } else if op == 4 {
            let g = load64(fpx_bufm());
            let f = 1;
            if fpx_stale == 0 {
                f = fpx_w_exec(w);
            }
            store64(fpx_done_w(w), wadd(wmul(2, g), f));
        } else {
            fpx_stale = 1;           // an overlay operation: no longer followed
        }
        fpx_rd = wadd(fpx_rd, len);
        store64(c + 64 + 8 * w, fpx_rd);
    }
    return 0;
}
