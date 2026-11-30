// d3w_front.tl: tests/node/state_disk/build.sh's verifier-worker front for
// the disk3 state driver (node/state_disk3_par.tl, d3w_*; full mode's d_kid
// answers 0). With TL_D3W_T set, the driver's d_kid (src-tl/tests/
// d3c_front.tl) comes here. Each mode forks N = 2..4 workers on blocks of
// the random phase that open on a sealed block 1 to 3 pending slots above
// the committed head; every worker reads its share of every key the
// workload can touch (the address pool's accounts, slots 0-63 of each, the
// genesis slots: k % N == its index, and every 7th key) and compares each
// with the value this process read at that position before the hand
// (d3c_front.tl dkc_take, dkc_key); a difference exits 78 (or, for a
// persistent worker, answers 78) with the key's index.
//
//   1  verify: this process hands the position (d3w_hand) with the block
//      open and empty, arms, forks and parks the workers, which claim with
//      the hand (the base applied, a block opened on it), and waits for
//      them; worker 0 then executes the block itself (the driver's d_block)
//      and dumps its write set (ovl_dump), which this process loads
//      (ovl_load) as the block, so every later root matches full mode's
//      only if worker 0 read the state at P through the base.
//   2  watchers: as 1, but half the time this process writes into the
//      open block before the hand (the open block's writes go into the
//      export; reverted after the forks, so the driver executes the block
//      as full mode does), and it does not wait: the workers read in three rounds (each a block
//      begun and given up: each pins the newest epoch) while the workload
//      goes on (commits of the path's slots, evictions, drops; a commit off
//      the path kills them first: node/state_disk3_par.tl d3w_commit).
//      Polled at each block.
//   3  persistent: three workers forked once (d3w_arm0, d3w_claim0); each later job posts a hand id and the values at
//      P in shared memory; each worker takes the hand (d3w_hand_of),
//      d3w_begin, reads, d3w_end, and answers 0 alike, 78 bad, 81 its base
//      refused (moved), 3 no such hand, or 4 void (a commit left the path
//      while it read: d3w_end gave 0, so what it read is not checked).
//      Half the time the workload waits for the answers, else it goes on
//      under them; half the hands carry writes of the open block, as in 2.
//      Stopped and reaped at the random phase's end.
//
// Exits counted: 0 ok, 78 bad, 81 moved (the ring or the export moved
// under the base's reads, or a commit left the path first), 82 a
// has_storage the worker cannot answer exactly, 137 killed by a commit off
// its hand's path (d3w_hand_ok 0), anything else other (the last kept):
// tests/node/state_disk3/run.sh requires none, so no worker reached the
// table's writes (92) or r3's stream (100). "par hands= forks= ok= bad=
// moved= hs= killed= other= last= first_bad= loaded= void= jobs= refused=
// path_commits= ring_hands=" once, after the random phase.
// TL_D3W_BENCH=N (smoke): at the first block that opens on a sealed one,
// chains of K = 1, 2, 3 blocks of N writes each from the committed head,
// rooted and sealed (kept), a hand on the top one, 4 workers that claim
// with it and exit; the chain dropped. Three rounds; a "parbench k= n= w=
// exit= export_ops= hand_us= base_us_max= base_us_sum= ops= ring_bytes=
// ring=" line each.
// Never linked into a node.

const DKW_CB = 4096;              // the workers' words (shared)
const DKW_MAXW = 8;

var dkw_ready: u64;
var dkw_on: u64;                  // TL_D3W_T
var dkw_k: [u8; 16] = "TL_D3W_T=";
var dkw_cp: u64;
var dkw_sv: u64;                  // the values at P (shared: persistent workers)
var dkw_res: u64;                 // workers reserved
var dkw_kid: u64;                 // 1 in a worker
var dkw_wst: [u8; 16];
var dkw_said: u64;
var dkw_pids: [u64; 8];
// counters
var dkw_hands: u64;
var dkw_forks: u64;
var dkw_ok: u64;
var dkw_bad: u64;
var dkw_moved: u64;
var dkw_hs: u64;
var dkw_killed: u64;
var dkw_other: u64;
var dkw_last: u64;
var dkw_first: u64;
var dkw_loaded: u64;
var dkw_void: u64;
var dkw_jobs: u64;
var dkw_refused: u64;
var dkw_pcom: u64;                // path slots committed under workers that read alike
var dkw_rhands: u64;              // hands with ring segments
// the watchers' group (TL_D3W_T=2)
var dkw_wh: u64;
var dkw_wn: u64;
// the persistent workers (TL_D3W_T=3)
var dkw_pn: u64;
var dkw_job: u64;
var dkw_jh: u64;
// the bench
var dkw_bn: u64;
var dkw_bk: [u8; 16] = "TL_D3W_BENCH=";
var dkw_bdone: u64;

@span(return, DKW_CB) fn dkw_c() -> u64 {
    if dkw_cp == 0 {
        exit(95);
    }
    return mpt_sl(dkw_cp, DKW_CB, 0, DKW_CB);
}

@span(return, DKC_VB) fn dkw_s() -> u64 {
    if dkw_sv == 0 {
        exit(95);
    }
    return mpt_sl(dkw_sv, DKC_VB, 0, DKC_VB);
}

// 1 when TL_D3W_T or TL_D3W_BENCH is set (this process: the driver's).
fn dkw_init() -> u64 {
    if dkw_ready == 1 {
        if dkw_on != 0 || dkw_bn != 0 {
            return 1;
        }
        return 0;
    }
    dkw_ready = 1;
    dkw_on = d3_env_num(bufaddr(dkw_k), 9, 0, 0);
    dkw_bn = d3_env_num(bufaddr(dkw_bk), 13, 0, 0);
    if dkw_on == 0 && dkw_bn == 0 {
        return 0;
    }
    dkw_cp = v2l_shm(DKW_CB);
    dkw_sv = v2l_shm(DKC_VB);
    if dkc_vh == 0 {
        dkc_vh = mpt_block(DKC_VB, 1);
    }
    if dkc_cp == 0 {
        dkc_cp = v2l_shm(DKC_CB);
    }
    if dkc_wb == 0 {
        dkc_wb = v2l_shm(DKC_WB);
    }
    dkw_res = d3w_reserve(4);
    return 1;
}

// Worker w of nw: its share of the keys against the values at P (vals: a
// DKC_VB span, n keys): 0, or the first bad key's index + 1.
@span(vals, DKC_VB) fn dkw_check(vals: u64, n: u64, w: u64, nw: u64) -> u64 {
    if nw == 0 {
        return 0;
    }
    let k = 0;
    while k < n && k < DKC_NK fuel DKC_NK {
        if k % nw == w || k % 7 == 0 {
            if dkc_key(k) != pf_r64(vals, DKC_VB, wmul(k, 8)) {
                return wadd(k, 1);
            }
        }
        k = k + 1;
    }
    return 0;
}

// A claimed worker forked by modes 1 and 2: its reads; worker 0 of mode 1
// then executes the block (2: the driver runs d_block, then d_kid_end).
fn dkw_worker(step: u64, w: u64, nw: u64) -> u64 {
    dkw_kid = 1;
    let r = 0;
    let rounds = 1;
    if dkw_on == 2 {
        rounds = 3;
    }
    while r < rounds && r < 3 fuel 3 {
        if r > 0 {
            // back to the base, and the newest epoch pinned
            bk_state_abort();
            bk_state_begin_block(step, 0);
        }
        let bad = dkw_check(dkc_v(), dkc_nk, w, nw);
        if bad != 0 {
            pf_w64(dkw_c(), DKW_CB, 512 + 8 * (w % DKW_MAXW), bad);
            flush();
            exit(78);
        }
        if dkw_on == 2 {
            v2wd_nap(2000);
        }
        r = r + 1;
    }
    if dkw_on == 1 && w == 0 {
        return 2;
    }
    flush();
    exit(0);
    return 0;
}

// Worker 0 of mode 1 after the driver executed the block: its write set
// left for this process; it exits.
fn dkw_kid_end(step: u64) -> ! {
    let c = dkc_c();
    let wn = ovl_dump(0, dkc_w(), DKC_WB);
    pf_w64(c, DKC_CB, 0, wn);
    pf_w64(c, DKC_CB, 8, d_rng);
    pf_w64(c, DKC_CB, 16, d_sum);
    pf_w64(c, DKC_CB, 24, d_writes);
    flush();
    if wn > DKC_WB {
        exit(84);
    }
    exit(0);
    return 0;
}

// A worker's exit counted (w its index, h its hand).
fn dkw_count(code: u64, w: u64, h: u64) -> u64 {
    if code == 0 {
        dkw_ok = wadd(dkw_ok, 1);
        dkw_pcom = wadd(dkw_pcom, d3w_path_commits(h));
    } else if code == 78 {
        dkw_bad = wadd(dkw_bad, 1);
        if dkw_first == 0 {
            dkw_first = pf_r64(dkw_c(), DKW_CB, 512 + 8 * (w % DKW_MAXW));
        }
    } else if code == 81 {
        dkw_moved = wadd(dkw_moved, 1);
    } else if code == 82 {
        dkw_hs = wadd(dkw_hs, 1);
    } else if code == 137 && d3w_hand_ok(h) == 0 {
        dkw_killed = wadd(dkw_killed, 1);
    } else {
        dkw_other = wadd(dkw_other, 1);
        dkw_last = code;
    }
    return 0;
}

// The exit status of pid as an exit code (128 + its signal when killed);
// wait 0 does not block: 255 then when it still runs.
fn dkw_wait(pid: u64, wait: u64) -> u64 {
    let b = bufaddr(dkw_wst);
    pf_zero(b, 16);
    let fl = 1;
    if wait == 1 {
        fl = 0;
    }
    let it = 0;
    while it < 1000 fuel 1000 {
        let got = syscall6(61, pid, b, fl, 0, 0, 0);
        if got == pid {
            let st = pf_r64(b, 16, 0) & 0xFFFFFFFF;
            if (st & 127) == 0 {
                return (st >> 8) & 255;
            }
            return 128 + (st & 127);
        }
        if wait == 0 {
            return 255;
        }
        it = it + 1;
    }
    return 255;
}

// Workers forked on hand h (the position's tip): the count forked (their
// pids in dkw_pids); 2 or 3 in a worker (its dkw_worker's answer), which
// the caller returns as d_kid's.
fn dkw_fork(step: u64, h: D3wHand, nw: u64) -> u64 {
    let got = 0;
    let w = 0;
    while w < nw && w < DKW_MAXW fuel DKW_MAXW {
        let a = d3w_arm(h, w);
        if a == 0 {
            break;
        }
        flush();
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            v2wd_pdeath(d3_pid);
            d3w_claim(a, h);
            dkw_worker(step, w, nw);
            return 1000;
        }
        if pid >= 9223372036854775808 {
            d3w_unarm(a);
            break;
        }
        d3w_park(a, pid);
        dkw_pids[w] = pid;
        dkw_forks = wadd(dkw_forks, 1);
        got = got + 1;
        w = w + 1;
    }
    return got;
}

// Mode 1's step.
fn dkw_verify(step: u64) -> u64 {
    let dp = dkc_depth();
    if dp < 1 || dp > 3 || dkc_rand() % 2 == 0 || dkw_res < 2 {
        return 0;
    }
    dkc_take();
    let h = d3w_hand(d3c_tip());
    if h == 0 {
        dkw_refused = wadd(dkw_refused, 1);
        return 0;
    }
    dkw_hands = wadd(dkw_hands, 1);
    if d3w_hand_ring(h) != 0 {
        dkw_rhands = wadd(dkw_rhands, 1);
    }
    let nw = 2 + dkc_rand() % 3;
    if nw > dkw_res {
        nw = dkw_res;
    }
    let got = dkw_fork(step, h, nw);
    if got == 1000 {
        // worker 0 of this hand: the driver executes the block
        return 2;
    }
    let w0 = 255;
    let i = 0;
    while i < got && i < DKW_MAXW fuel DKW_MAXW {
        let code = dkw_wait(dkw_pids[i], 1);
        d3w_reaped(i);
        dkw_count(code, i, h);
        if i == 0 {
            w0 = code;
        }
        i = i + 1;
    }
    if w0 != 0 {
        return 0;
    }
    let c = dkc_c();
    let wn = pf_r64(c, DKC_CB, 0);
    if wn > DKC_WB || ovl_load(dkc_w(), wn) != IfRes.Ok {
        put_num(step);
        put(10);
        flush();
        exit(77);
    }
    d_rng = pf_r64(c, DKC_CB, 8);
    d_sum = pf_r64(c, DKC_CB, 16);
    d_writes = pf_r64(c, DKC_CB, 24);
    dkw_loaded = wadd(dkw_loaded, 1);
    return 1;
}

// Mode 2: the parked group polled (wait 1: until all are gone); 1 while
// one is parked.
fn dkw_poll(wait: u64) -> u64 {
    if dkw_wn == 0 {
        return 0;
    }
    let left = 0;
    let i = 0;
    while i < dkw_wn && i < DKW_MAXW fuel DKW_MAXW {
        if d3w_pid(i) != 0 {
            let code = dkw_wait(dkw_pids[i], wait);
            if code == 255 && wait == 0 && dkc_rand() % 2 == 0 {
                // now and then the workload waits for it a while
                let it = 0;
                while code == 255 && it < 200 fuel 200 {
                    v2wd_nap(1000);
                    code = dkw_wait(dkw_pids[i], 0);
                    it = it + 1;
                }
            }
            if code == 255 {
                left = 1;
            } else {
                d3w_reaped(i);
                dkw_count(code, i, dkw_wh);
            }
        }
        i = i + 1;
    }
    if left == 1 {
        return 1;
    }
    dkw_wn = 0;
    dkw_wh = 0;
    return 0;
}

// Mode 2's step: a group forked on the position when none is parked; half
// the time the block is executed here first (1: the driver does not).
fn dkw_watch(step: u64) -> u64 {
    if dkw_poll(0) == 1 {
        return 0;
    }
    let dp = dkc_depth();
    if dp < 1 || dp > 3 || dkc_rand() % 4 != 0 || dkw_res < 2 {
        return 0;
    }
    let cp = dkw_scrib0();
    dkc_take();
    let h = d3w_hand(d3c_tip());
    if h == 0 {
        dkw_refused = wadd(dkw_refused, 1);
        return dkw_scrib1(cp);
    }
    dkw_hands = wadd(dkw_hands, 1);
    if d3w_hand_ring(h) != 0 {
        dkw_rhands = wadd(dkw_rhands, 1);
    }
    let nw = 2 + dkc_rand() % 3;
    if nw > dkw_res {
        nw = dkw_res;
    }
    let got = dkw_fork(step, h, nw);
    if got == 1000 {
        return 0;
    }
    dkw_wh = h;
    dkw_wn = got;
    return dkw_scrib1(cp);
}

// Half the time, writes into the open block before a hand (accounts made,
// destroyed or set, slots of the watched keys), under a checkpoint: they
// go into the hand's export (the open block's slot) and the workers read
// them; dkw_scrib1 reverts them once the hand was made, so the driver then
// executes the block as full mode does. The checkpoint + 1, or 0.
fn dkw_scrib0() -> u64 {
    if dkc_rand() % 2 == 0 {
        return 0;
    }
    let cp = state_checkpoint();
    let v = bufaddr(dkc_bv);
    let n = 1 + dkc_rand() % 24;
    let i = 0;
    while i < n && i < 24 fuel 24 {
        let ad = mpt_sl(dkc_addrs(), D_ADDRB, wmul(dkc_rand() % 256, 20), 20);
        pf_zero(v, 96);
        let r = dkc_rand() % 8;
        if r == 0 {
            bk_state_destroy(ad);
        } else if r == 1 {
            pf_w64(v, 96, 32, wadd(dkc_rand() % 4096, 1));
            bk_state_set_account(ad, dkc_rand() % 7, mpt_sl(v, 96, 32, 32), bufaddr(d3_kempty));
        } else {
            pf_w64(v, 96, 0, dkc_rand() % 64);
            if dkc_rand() % 4 != 0 {
                pf_w64(v, 96, 32, dkc_rand());
            }
            bk_state_sstore(ad, mpt_sl(v, 96, 0, 32), mpt_sl(v, 96, 32, 32));
        }
        i = i + 1;
    }
    return wadd(cp, 1);
}

// dkw_scrib0's writes reverted (cp its answer); 0, d_kid's answer.
fn dkw_scrib1(cp: u64) -> u64 {
    if cp != 0 {
        state_revert(cp - 1);
    }
    return 0;
}

// --- mode 3: persistent workers -----------------------------------------------------

// The shared words: 0 the job, 8 its hand id, 16 stop, 24 keys, 32 workers;
// 64 + 16 w: worker w's last job and its answer.
fn dkw_pworker(w: u64) -> ! {
    dkw_kid = 1;
    let c = dkw_c();
    let seen = 0;
    let it = 0;
    while it < 4000000000 fuel 4000000000 {
        if pf_r64(c, DKW_CB, 16) == 1 {
            flush();
            exit(0);
        }
        let j = pf_r64(c, DKW_CB, 0);
        if j != seen && j != 0 {
            seen = j;
            let code = dkw_pjob(w, pf_r64(c, DKW_CB, 8), pf_r64(c, DKW_CB, 24), pf_r64(c, DKW_CB, 32));
            pf_w64(c, DKW_CB, 72 + 16 * (w % DKW_MAXW), code);
            pf_w64(c, DKW_CB, 64 + 16 * (w % DKW_MAXW), j);
        } else {
            v2wd_nap(200);
        }
        it = it + 1;
    }
    exit(0);
    return 0;
}

fn dkw_pjob(w: u64, id: u64, n: u64, nw: u64) -> u64 {
    let h = d3w_hand_of(id);
    if h == 0 {
        return 3;
    }
    let b = d3w_begin(h);
    if b == 0 {
        return 81;
    }
    let bad = 0;
    if nw != 0 {
        bad = dkw_check(dkw_s(), n, w, nw);
    }
    if d3w_end(b) == 0 {
        return 4;
    }
    if bad != 0 {
        pf_w64(dkw_c(), DKW_CB, 512 + 8 * (w % DKW_MAXW), bad);
        return 78;
    }
    return 0;
}

// The answers to the current job, when every worker gave one (1), else 0.
fn dkw_answers() -> u64 {
    let c = dkw_c();
    let i = 0;
    while i < dkw_pn && i < DKW_MAXW fuel DKW_MAXW {
        if pf_r64(c, DKW_CB, 64 + 16 * i) != dkw_job {
            return 0;
        }
        i = i + 1;
    }
    i = 0;
    while i < dkw_pn && i < DKW_MAXW fuel DKW_MAXW {
        let code = pf_r64(c, DKW_CB, 72 + 16 * i);
        if code == 3 {
            dkw_refused = wadd(dkw_refused, 1);
        } else if code == 4 {
            dkw_void = wadd(dkw_void, 1);
        } else {
            dkw_count(code, i, dkw_jh);
        }
        i = i + 1;
    }
    dkw_jh = 0;
    return 1;
}

fn dkw_pers(step: u64) -> u64 {
    if dkw_pn == 0 {
        if dkw_res < 3 {
            return 0;
        }
        let w = 0;
        while w < 3 fuel 3 {
            let a = d3w_arm0(w);
            if a == 0 {
                break;
            }
            flush();
            let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
            if pid == 0 {
                v2wd_pdeath(d3_pid);
                d3w_claim0(a);
                return dkw_pworker(w);
            }
            if pid >= 9223372036854775808 {
                d3w_unarm(a);
                break;
            }
            d3w_park(a, pid);
            dkw_pids[w] = pid;
            dkw_forks = wadd(dkw_forks, 1);
            w = w + 1;
        }
        dkw_pn = w;
        if w == 0 {
            return 0;
        }
    }
    if dkw_jh != 0 {
        let wt = 0;
        if dkc_rand() % 2 == 0 {
            wt = 2000;
        }
        let it = 0;
        while dkw_answers() == 0 && it <= wt && it < 2001 fuel 2001 {
            v2wd_nap(500);
            it = it + 1;
        }
        if dkw_jh != 0 {
            return 0;
        }
    }
    let dp = dkc_depth();
    if dp < 1 || dp > 3 || dkc_rand() % 3 != 0 {
        return 0;
    }
    let cp = dkw_scrib0();
    dkc_take();
    let h = d3w_hand(d3c_tip());
    if h == 0 {
        dkw_refused = wadd(dkw_refused, 1);
        return dkw_scrib1(cp);
    }
    dkw_hands = wadd(dkw_hands, 1);
    if d3w_hand_ring(h) != 0 {
        dkw_rhands = wadd(dkw_rhands, 1);
    }
    rlp_copy_from(dkw_s(), DKC_VB, 0, dkc_v(), DKC_VB, 0, DKC_VB);
    let c = dkw_c();
    pf_w64(c, DKW_CB, 8, h);
    pf_w64(c, DKW_CB, 24, dkc_nk);
    pf_w64(c, DKW_CB, 32, dkw_pn);
    dkw_job = wadd(dkw_job, 1);
    dkw_jh = h;
    dkw_jobs = wadd(dkw_jobs, 1);
    pf_w64(c, DKW_CB, 0, dkw_job);
    return dkw_scrib1(cp);
}

// The persistent workers stopped and reaped (the random phase's end).
fn dkw_pstop() -> u64 {
    if dkw_pn == 0 {
        return 0;
    }
    let it = 0;
    while dkw_jh != 0 && it < 20000 fuel 20000 {
        if dkw_answers() == 0 {
            v2wd_nap(500);
        }
        it = it + 1;
    }
    pf_w64(dkw_c(), DKW_CB, 16, 1);
    let i = 0;
    while i < dkw_pn && i < DKW_MAXW fuel DKW_MAXW {
        let code = dkw_wait(dkw_pids[i], 1);
        d3w_reaped(i);
        if code != 0 {
            dkw_other = wadd(dkw_other, 1);
            dkw_last = code;
        }
        i = i + 1;
    }
    dkw_pn = 0;
    return 0;
}

// --- the bench ----------------------------------------------------------------------

// One row: a chain of k blocks of n writes from the head, a hand on its
// top, 4 workers claimed with it, the chain dropped.
fn dkw_bench1(k: u64, n: u64, step: u64) -> u64 {
    let v = bufaddr(dkc_bv);
    let d = bufaddr(dkc_bdig);
    ovl_open(0);
    let b = 0;
    while b < k && b < 3 fuel 3 {
        if bk_state_begin_block(wadd(step, b), 0) != IfRes.Ok {
            exit(77);
        }
        let i = 0;
        while i < n && i < 1048576 fuel 1048576 {
            let ad = mpt_sl(dkc_addrs(), D_ADDRB, wmul(dkc_rand() % 256, 20), 20);
            pf_zero(v, 96);
            pf_w64(v, 96, 0, dkc_rand());
            pf_w64(v, 96, 8, dkc_rand());
            pf_w64(v, 96, 32, wadd(dkc_rand() % 4096, 1));
            if i % 16 == 15 {
                bk_state_set_account(ad, dkc_rand() % 7, mpt_sl(v, 96, 32, 32), bufaddr(d3_kempty));
            } else {
                bk_state_sstore(ad, mpt_sl(v, 96, 0, 32), mpt_sl(v, 96, 32, 32));
            }
            i = i + 1;
        }
        let dg = mpt_sl(d, 96, wmul(b, 32), 32);
        pf_zero(dg, 32);
        pf_w64(dg, 32, 0, 0xBE7C4B1E);
        pf_w64(dg, 32, 8, wadd(wmul(step, 4), b));
        state_root(mpt_sl(v, 96, 64, 32));
        if ovl_seal(dg) != IfRes.Ok || ovl_open(dg) != IfRes.Ok {
            exit(77);
        }
        b = b + 1;
    }
    let x0 = d3w_stat(4);
    let t0 = r3s_now();
    let h = d3w_hand(d3c_tip());
    let hand_ns = wsub(r3s_now(), t0);
    if h == 0 {
        ovl_home();
        ovl_drop(d);
        return 0;
    }
    let got = 0;
    let w = 0;
    while w < 4 && w < dkw_res fuel 4 {
        let a = d3w_arm(h, w);
        if a == 0 {
            break;
        }
        flush();
        let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
        if pid == 0 {
            d3w_claim(a, h);
            let c = dkw_c();
            pf_w64(c, DKW_CB, 1024 + 32 * w, d3w_stat(11));
            pf_w64(c, DKW_CB, 1032 + 32 * w, d3w_stat(12));
            pf_w64(c, DKW_CB, 1040 + 32 * w, d3w_stat(13));
            flush();
            exit(0);
        }
        if pid >= 9223372036854775808 {
            d3w_unarm(a);
            break;
        }
        d3w_park(a, pid);
        dkw_pids[w] = pid;
        got = got + 1;
        w = w + 1;
    }
    let code = 0;
    let mx = 0;
    let sum = 0;
    let i = 0;
    while i < got && i < 4 fuel 4 {
        let e = dkw_wait(dkw_pids[i], 1);
        d3w_reaped(i);
        if e != 0 {
            code = e;
        }
        let ns = pf_r64(dkw_c(), DKW_CB, 1024 + 32 * i);
        if ns > mx {
            mx = ns;
        }
        sum = wadd(sum, ns);
        i = i + 1;
    }
    let c2 = dkw_c();
    put_pbench(k, n, got, code, wsub(d3w_stat(4), x0), hand_ns, mx, sum, pf_r64(c2, DKW_CB, 1032), pf_r64(c2, DKW_CB, 1040), d3w_hand_ring(h));
    ovl_home();
    ovl_drop(d);
    return 0;
}

var dkw_bwords: [u8; 112] = "parbench k=| n=| w=| exit=| export_ops=| hand_us=| base_us_max=| base_us_sum=| ops=| ring_bytes=| ring=|";
fn put_pbench(k: u64, n: u64, w: u64, code: u64, xo: u64, hand_ns: u64, mx: u64, sum: u64, ops: u64, rb: u64, ring: u64) -> u64 {
    let i = 0;
    let j = 0;
    while j < 11 fuel 11 {
        while i < 112 && dkw_bwords[i] != '|' fuel 112 {
            put(dkw_bwords[i]);
            i = i + 1;
        }
        if i < 112 {
            i = i + 1;
        }
        let x = k;
        if j == 1 {
            x = n;
        } else if j == 2 {
            x = w;
        } else if j == 3 {
            x = code;
        } else if j == 4 {
            x = xo;
        } else if j == 5 {
            x = hand_ns / 1000;
        } else if j == 6 {
            x = mx / 1000;
        } else if j == 7 {
            x = sum / 1000;
        } else if j == 8 {
            x = ops;
        } else if j == 9 {
            x = rb;
        } else if j == 10 {
            x = ring;
        }
        put_num(x);
        j = j + 1;
    }
    put(10);
    return flush();
}

fn dkw_bench(step: u64) -> u64 {
    if dkw_bdone == 1 || dkc_depth() < 1 || dkw_res < 1 {
        return 0;
    }
    dkw_bdone = 1;
    let t = d3c_tip();
    if t == 0 {
        return 0;
    }
    v3t_cp32(bufaddr(dkc_bpos), 32, 0, d3_raw(t, 32), 32, 0);
    bk_state_abort();
    let r = 0;
    while r < 3 fuel 3 {
        let k = 1;
        while k <= 3 fuel 3 {
            dkw_bench1(k, dkw_bn, wadd(2000000, wadd(wmul(r, 8), wmul(k, 2))));
            k = k + 1;
        }
        r = r + 1;
    }
    ovl_open(bufaddr(dkc_bpos));
    bk_state_begin_block(step, 0);
    return 0;
}

// --- the driver's hooks (from d3c_front.tl) ----------------------------------------------

// d_kid's answer in a TL_D3W_T run (0 executed here, 1 executed or loaded
// already, 2 in worker 0 of mode 1).
fn dkw_step(step: u64) -> u64 {
    if dkw_bn != 0 {
        dkw_bench(step);
    }
    if dkw_on == 1 {
        return dkw_verify(step);
    }
    if dkw_on == 2 {
        return dkw_watch(step);
    }
    if dkw_on == 3 {
        return dkw_pers(step);
    }
    return 0;
}

var dkw_words: [u8; 192] = "par hands=| forks=| ok=| bad=| moved=| hs=| killed=| other=| last=| first_bad=| loaded=| void=| jobs=| refused=| path_commits=| ring_hands=|";
fn dkw_line() -> u64 {
    if dkw_on == 0 || dkw_said == 1 || dkw_kid == 1 {
        return 0;
    }
    dkw_said = 1;
    dkw_poll(1);
    dkw_pstop();
    let k = 0;
    let i = 0;
    while k < 16 fuel 16 {
        while i < 192 && dkw_words[i] != '|' fuel 192 {
            put(dkw_words[i]);
            i = i + 1;
        }
        if i < 192 {
            i = i + 1;
        }
        put_num(dkw_val(k));
        k = k + 1;
    }
    put(10);
    return flush();
}

fn dkw_val(k: u64) -> u64 {
    if k == 0 {
        return dkw_hands;
    }
    if k == 1 {
        return dkw_forks;
    }
    if k == 2 {
        return dkw_ok;
    }
    if k == 3 {
        return dkw_bad;
    }
    if k == 4 {
        return dkw_moved;
    }
    if k == 5 {
        return dkw_hs;
    }
    if k == 6 {
        return dkw_killed;
    }
    if k == 7 {
        return dkw_other;
    }
    if k == 8 {
        return dkw_last;
    }
    if k == 9 {
        return dkw_first;
    }
    if k == 10 {
        return dkw_loaded;
    }
    if k == 11 {
        return dkw_void;
    }
    if k == 12 {
        return dkw_jobs;
    }
    if k == 13 {
        return dkw_refused;
    }
    if k == 14 {
        return dkw_pcom;
    }
    return dkw_rhands;
}
