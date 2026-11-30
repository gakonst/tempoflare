// d3c_front.tl: tests/node/state_disk/build.sh's build-child front for the
// disk3 state driver (drivers/node_state_disk.tl's d_kid; full mode's
// build answers 0 there). With TL_D3C_T=1, half the blocks of the
// workload's random phase that open on a sealed block 1 to 3 pending slots
// above the committed head are built by a forked child
// (node/state_disk3_kid.tl): the empty block is given up, the child armed
// on the position (d3c_arm) and forked; it claims its reader slot with the
// path preloaded (d3c_claim), executes the block (the workload's draws,
// d_block) as a forked reader, dumps its write set (ovl_dump) into shared
// memory with the driver's generator, checksum and write count after the
// block, and exits; this process reaps it, opens the block again and loads
// the write set (ovl_load), and the driver roots and seals it as its own.
// Every later root and checksum then matches full mode's only if the child
// read the state at P and its write set is the block's. A child that
// stops on a named exit (81 the ring moved, 82 a has_storage it cannot
// answer exactly) has its block executed here instead (a write set that
// does not load stops the run, 77); any other exit is
// counted (tests/node/state_disk3/run.sh requires none, so a child that
// reached the table's writes, 92, or r3's stream, 100, fails the run).
// "kid forks= loaded= moved= hs= other= ..." once, after the random phase.
// With TL_D3C_T=2, watchers instead: a child armed and forked the same way
// reads every key the workload can touch (the address pool's accounts,
// slots 0-63 of each, the genesis slots) in rounds, each a block opened and
// given up (so each pins the newest epoch), against the values this process
// read at P before the fork, while this process goes on with the workload
// (commits of the path's slots, evictions, drops; a commit off the path
// kills the watcher first: node/state_disk3_kid.tl d3c_commit). One that
// read every round alike exits 0; a difference exits 78 with the key's
// index. Polled at each block; "watch ok= bad= killed= other= first_bad="
// with the kid line. A run needs some ok and none bad.
// TL_D3C_BENCH=N (smoke): at the first block that opens on a sealed one,
// chains of K = 1, 2, 3 blocks of N writes each (slots of the address pool
// at random keys, an account every 16th) are built from the committed head,
// rooted and sealed (so kept), a child armed on the top one and forked; it
// claims (copies and applies the base) and exits; this process reaps it,
// drops the chain and goes back to where the workload stood (no committed
// state changes, so the run stays alike). Three rounds of K = 1, 2, 3
// interleaved, a "kidbench k= n= ring= export_ops= arm_us= pre_us= ops=
// ring_bytes=" line each.
// Never linked into a node.

const DKC_WB = 67108864;          // the write set's buffer (shared)
const DKC_CB = 4096;              // the child's words (shared)

var dkc_ready: u64;
var dkc_on: u64;                  // TL_D3C_T
var dkc_k: [u8; 16] = "TL_D3C_T=";
var dkc_cp: u64;
var dkc_wb: u64;
var dkc_rng: u64;
var dkc_wst: [u8; 16];
var dkc_said: u64;
// counters
var dkc_forks: u64;
var dkc_loaded: u64;
var dkc_moved: u64;
var dkc_hs: u64;
var dkc_other: u64;
var dkc_last: u64;                // the last other exit status
var dkc_pre_ns: u64;
var dkc_pre_ops: u64;
var dkc_rbytes: u64;
var dkc_slots: u64;
var dkc_rslots: u64;
var dkc_clm_ns: u64;              // the children's claim views (d3r_start), ns
var dkc_clm_rl: u64;              // the claims that loaded another generation's index
var dkc_run_ns: u64;              // the children's time from their claim's end to their write set
var dkc_miss: u64;                // their reads that missed the table
var dkc_wbytes: u64;
// the watchers (TL_D3C_T=2)
const DKC_NK = 17408;             // keys at most: 256 accounts, 256 x 64 slots, 512 genesis slots
const DKC_VB = 139264;            // DKC_NK * 8
const DKC_ROUNDS = 3;
var dkc_vh: u64;                  // the values at P, a hash per key (private)
var dkc_nk: u64;
var dkc_wok: u64;
var dkc_wbad: u64;
var dkc_wkill: u64;
var dkc_wother: u64;
var dkc_wfirst: u64;              // the first bad key's index + 1
var dkc_wpath: u64;               // path slots committed while ok watchers read
var dkc_kb: [u8; 96];
var dkc_sl: [u8; 32];
// the bench (TL_D3C_BENCH)
var dkc_bn: u64;
var dkc_bk: [u8; 16] = "TL_D3C_BENCH=";
var dkc_bdone: u64;
var dkc_bdig: [u8; 96];           // the chain's digests
var dkc_bpos: [u8; 32];           // where the workload stood
var dkc_bv: [u8; 96];

@span(return, DKC_CB) fn dkc_c() -> u64 {
    if dkc_cp == 0 {
        exit(95);
    }
    return mpt_sl(dkc_cp, DKC_CB, 0, DKC_CB);
}

@span(return, DKC_WB) fn dkc_w() -> u64 {
    if dkc_wb == 0 {
        exit(95);
    }
    return mpt_sl(dkc_wb, DKC_WB, 0, DKC_WB);
}

fn dkc_init() -> u64 {
    if dkc_ready == 1 {
        return 0;
    }
    dkc_ready = 1;
    dkc_on = d3_env_num(bufaddr(dkc_k), 9, 0, 0);
    if dkc_on != 0 {
        dkc_cp = v2l_shm(DKC_CB);
        dkc_wb = v2l_shm(DKC_WB);
        dkc_vh = mpt_block(DKC_VB, 1);
    }
    dkc_bn = d3_env_num(bufaddr(dkc_bk), 13, 0, 0);
    if dkc_bn != 0 && dkc_cp == 0 {
        dkc_cp = v2l_shm(DKC_CB);
    }
    return 0;
}

fn dkc_rand() -> u64 {
    let x = dkc_rng;
    if x == 0 {
        x = 0x9E3779B97F4A7C15;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    dkc_rng = x;
    return x;
}

// Pending slots from the position's sealed tip down to the committed head.
fn dkc_depth() -> u64 {
    let n = 0;
    let x = v3t_tip_slot();
    while x != V3T_NONE && n < 1041 fuel 1041 {
        x = v3t_par(x);
        n = n + 1;
    }
    return n;
}

// The child, claimed, after the driver executed the block (d_kid gave it
// 2): its write set left for the parent; it exits.
fn d_kid_end(step: u64) -> u64 {
    if dkw_kid == 1 {
        return dkw_kid_end(step);
    }
    let c = dkc_c();
    let wn = ovl_dump(0, dkc_w(), DKC_WB);
    pf_w64(c, DKC_CB, 0, wn);
    pf_w64(c, DKC_CB, 8, d_rng);
    pf_w64(c, DKC_CB, 16, d_sum);
    pf_w64(c, DKC_CB, 24, d_writes);
    let i = 0;
    while i < 5 fuel 5 {
        pf_w64(c, DKC_CB, 32 + 8 * i, d3c_stat(9 + i));
        i = i + 1;
    }
    pf_w64(c, DKC_CB, 72, d3c_stat(16));
    pf_w64(c, DKC_CB, 80, d3c_stat(17));
    pf_w64(c, DKC_CB, 88, d3c_stat(18));
    pf_w64(c, DKC_CB, 96, d3c_stat(19));
    if wn > DKC_WB {
        exit(84);
    }
    exit(0);
    return 0;
}

// The child's exit code (128 + its signal when killed).
fn dkc_wait(pid: u64) -> u64 {
    let b = bufaddr(dkc_wst);
    pf_zero(b, 16);
    let it = 0;
    while it < 1000 fuel 1000 {
        if syscall6(61, pid, b, 0, 0, 0, 0) == pid {
            let st = pf_r64(b, 16, 0) & 0xFFFFFFFF;
            if (st & 127) == 0 {
                return (st >> 8) & 255;
            }
            return 128 + (st & 127);
        }
        it = it + 1;
    }
    return 255;
}

// The driver's pools (drivers/node_state_disk.tl, rt_alloc'd in its main
// before the first block): its addresses and its genesis slots.
@trusted("d_addrs is the driver's D_ADDRB-byte rt_alloc of its address pool, set before any block") @span(return, D_ADDRB) fn dkc_addrs() -> u64 {
    return d_addrs;
}

@trusted("d_gs is the driver's D_GSB-byte rt_alloc of its genesis slots, set before any block") @span(return, D_GSB) fn dkc_gs() -> u64 {
    return d_gs;
}

@span(return, DKC_VB) fn dkc_v() -> u64 {
    if dkc_vh == 0 {
        exit(95);
    }
    return mpt_sl(dkc_vh, DKC_VB, 0, DKC_VB);
}

// FNV over n bytes of p.
@span(p, n) fn dkc_fold(h: u64, p: u64, n: u64) -> u64 {
    let x = h;
    let i = 0;
    while i < n && i < 64 fuel 64 {
        x = wmul(x ^ load8(p + i), 0x100000001B3);
        i = i + 1;
    }
    return x;
}

// Key k's value as the position (this process) or the child's overlay
// sees it, hashed: an account's existence, nonce, balance, code hash and
// commitment, or a slot's value.
fn dkc_key(k: u64) -> u64 {
    let b = bufaddr(dkc_kb);
    let s = bufaddr(dkc_sl);
    let h = 0xCBF29CE484222325;
    if k < 256 {
        let a = mpt_sl(dkc_addrs(), D_ADDRB, wmul(k, 20), 20);
        h = wadd(h, bk_state_exists(a));
        bk_state_account(a, mpt_sl(b, 96, 0, 32), mpt_sl(b, 96, 32, 32));
        bk_state_config_commitment(a, mpt_sl(b, 96, 64, 32));
        h = dkc_fold(wadd(h, if_nonce), b, 96);
        return h;
    }
    let j = k - 256;
    if j < 16384 {
        pf_zero(s, 32);
        pf_w64(s, 32, 0, j % 64);
        bk_state_sload(mpt_sl(dkc_addrs(), D_ADDRB, wmul(j / 64, 20), 20), s, mpt_sl(b, 96, 0, 32));
        return dkc_fold(h, b, 32);
    }
    let g = j - 16384;
    if g >= d_gsn || g >= D_NGS {
        return h;
    }
    let gp = mpt_sl(dkc_gs(), D_GSB, wmul(g, 52), 52);
    bk_state_sload(mpt_sl(gp, 52, 0, 20), mpt_sl(gp, 52, 20, 32), mpt_sl(b, 96, 0, 32));
    return dkc_fold(h, b, 32);
}

// The watched keys' values at P (this process, before the fork).
fn dkc_take() -> u64 {
    let n = 16640;
    if d_gsn <= D_NGS {
        n = wadd(n, d_gsn);
    }
    dkc_nk = n;
    let v = dkc_v();
    let k = 0;
    while k < dkc_nk && k < DKC_NK fuel DKC_NK {
        pf_w64(v, DKC_VB, wmul(k, 8), dkc_key(k));
        k = k + 1;
    }
    return 0;
}

// The watcher, claimed: its rounds; it exits.
fn dkc_watch(step: u64) -> ! {
    let v = dkc_v();
    let r = 0;
    while r < DKC_ROUNDS fuel DKC_ROUNDS {
        bk_state_begin_block(step, 0);
        let k = 0;
        while k < dkc_nk && k < DKC_NK fuel DKC_NK {
            if dkc_key(k) != pf_r64(v, DKC_VB, wmul(k, 8)) {
                pf_w64(dkc_c(), DKC_CB, 128, wadd(k, 1));
                exit(78);
            }
            k = k + 1;
        }
        bk_state_abort();
        v2wd_nap(2000);
        r = r + 1;
    }
    exit(0);
    return 0;
}

// A parked watcher that exited: reaped and counted (killed: a commit off its
// path while it read, so what it saw is not checked). 1 while one is parked.
fn dkc_poll(wait: u64) -> u64 {
    let pid = d3c_child();
    if pid == 0 {
        return 0;
    }
    let b = bufaddr(dkc_wst);
    pf_zero(b, 16);
    let fl = 1;
    if wait == 1 {
        fl = 0;
    }
    let got = syscall6(61, pid, b, fl, 0, 0, 0);
    if got != pid && wait == 0 && dkc_rand() % 2 == 0 {
        // now and then the workload waits for it a while (some watchers
        // finish, through the path's commits and evictions before this)
        let it = 0;
        while got != pid && it < 200 fuel 200 {
            v2wd_nap(1000);
            got = syscall6(61, pid, b, 1, 0, 0, 0);
            it = it + 1;
        }
    }
    if got != pid {
        return 1;
    }
    let st = pf_r64(b, 16, 0) & 0xFFFFFFFF;
    let code = 128 + (st & 127);
    if (st & 127) == 0 {
        code = (st >> 8) & 255;
    }
    let killed = 1 - d3c_ws_ok();
    d3c_reaped();
    if killed == 1 {
        dkc_wkill = wadd(dkc_wkill, 1);
    } else if code == 0 {
        dkc_wok = wadd(dkc_wok, 1);
        dkc_wpath = wadd(dkc_wpath, d3c_stat(15));
    } else if code == 78 {
        dkc_wbad = wadd(dkc_wbad, 1);
        if dkc_wfirst == 0 {
            dkc_wfirst = pf_r64(dkc_c(), DKC_CB, 128);
        }
    } else if code == 82 {
        dkc_hs = wadd(dkc_hs, 1);
    } else if code == 81 {
        // its path's kept entries cut under its copy (another fork sealed)
        dkc_moved = wadd(dkc_moved, 1);
    } else {
        dkc_wother = wadd(dkc_wother, 1);
        dkc_last = code;
    }
    return 0;
}

// TL_D3C_T=2's step: a watcher forked on the position when none is parked
// (the block, open and empty, stays: the driver executes it).
fn dkc_watcher(step: u64) -> u64 {
    if dkc_poll(0) == 1 {
        return 0;
    }
    let dp = dkc_depth();
    if dp < 1 || dp > 3 || dkc_rand() % 4 != 0 {
        return 0;
    }
    dkc_take();
    let a = d3c_arm(d3c_tip());
    if a == 0 {
        return 0;
    }
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        d3c_claim(a);
        return dkc_watch(step);
    }
    if pid >= 9223372036854775808 {
        d3c_unarm(a);
        return 0;
    }
    d3c_park(a, pid);
    dkc_forks = wadd(dkc_forks, 1);
    return 0;
}

// One bench row: a chain of k blocks of n writes from the head, a child
// armed on its top and claimed, the chain dropped.
fn dkc_bench1(k: u64, n: u64, step: u64) -> u64 {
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
        pf_w64(dg, 32, 0, 0xBE7C4B1D);
        pf_w64(dg, 32, 8, wadd(wmul(step, 4), b));
        state_root(mpt_sl(v, 96, 64, 32));
        if ovl_seal(dg) != IfRes.Ok || ovl_open(dg) != IfRes.Ok {
            exit(77);
        }
        b = b + 1;
    }
    let t0 = r3s_now();
    let x0 = d3c_stat(4);
    let a = d3c_arm(d3c_tip());
    let arm_ns = wsub(r3s_now(), t0);
    if a == 0 {
        ovl_home();
        ovl_drop(d);
        return 0;
    }
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        d3c_claim(a);
        let c = dkc_c();
        pf_w64(c, DKC_CB, 256, d3c_stat(9));
        pf_w64(c, DKC_CB, 264, d3c_stat(10));
        pf_w64(c, DKC_CB, 272, d3c_stat(11));
        pf_w64(c, DKC_CB, 280, d3c_stat(13));
        exit(0);
    }
    if pid >= 9223372036854775808 {
        d3c_unarm(a);
        ovl_home();
        ovl_drop(d);
        return 0;
    }
    d3c_park(a, pid);
    let code = dkc_wait(pid);
    d3c_reaped();
    let c2 = dkc_c();
    put_bench(k, n, code, wsub(d3c_stat(4), x0), arm_ns, pf_r64(c2, DKC_CB, 256), pf_r64(c2, DKC_CB, 264), pf_r64(c2, DKC_CB, 272), pf_r64(c2, DKC_CB, 280));
    ovl_home();
    ovl_drop(d);
    return 0;
}

var dkc_bwords: [u8; 96] = "kidbench k=| n=| exit=| export_ops=| arm_us=| pre_us=| ops=| ring_bytes=| ring=|";
fn put_bench(k: u64, n: u64, code: u64, xo: u64, arm_ns: u64, pre_ns: u64, ops: u64, rb: u64, ring: u64) -> u64 {
    let i = 0;
    let j = 0;
    while j < 9 fuel 9 {
        while i < 96 && dkc_bwords[i] != '|' fuel 96 {
            put(dkc_bwords[i]);
            i = i + 1;
        }
        if i < 96 {
            i = i + 1;
        }
        let x = k;
        if j == 1 {
            x = n;
        } else if j == 2 {
            x = code;
        } else if j == 3 {
            x = xo;
        } else if j == 4 {
            x = arm_ns / 1000;
        } else if j == 5 {
            x = pre_ns / 1000;
        } else if j == 6 {
            x = ops;
        } else if j == 7 {
            x = rb;
        } else if j == 8 {
            x = ring;
        }
        put_num(x);
        j = j + 1;
    }
    put(10);
    return flush();
}

// TL_D3C_BENCH: the rows, once, from a block opened on a sealed one (its
// digest kept to go back to).
fn dkc_bench(step: u64) -> u64 {
    if dkc_bdone == 1 || dkc_depth() < 1 {
        return 0;
    }
    dkc_bdone = 1;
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
            dkc_bench1(k, dkc_bn, wadd(1000000, wadd(wmul(r, 8), wmul(k, 2))));
            k = k + 1;
        }
        r = r + 1;
    }
    ovl_open(bufaddr(dkc_bpos));
    bk_state_begin_block(step, 0);
    return 0;
}

// The driver's block step (after state_begin_block): 1 when a build child
// executed it and its write set is loaded, 0 when the driver executes it,
// 2 in the child (claimed, its block open: the driver executes it, then
// d_kid_end).
fn d_kid(step: u64) -> u64 {
    // TL_D3C_XB: the child-against-owner bench (src-tl/tests/d3c_xb.tl)
    dxb_run(step);
    // TL_D3W_T / TL_D3W_BENCH: the verifier workers' front instead
    // (src-tl/tests/d3w_front.tl)
    if dkw_init() == 1 {
        return dkw_step(step);
    }
    dkc_init();
    if dkc_bn != 0 {
        dkc_bench(step);
    }
    if dkc_on == 0 {
        return 0;
    }
    if dkc_on == 2 {
        return dkc_watcher(step);
    }
    let dp = dkc_depth();
    if dp < 1 || dp > 3 || dkc_rand() % 2 == 0 {
        return 0;
    }
    // forked with no block open, as the take forks
    bk_state_abort();
    let a = d3c_arm(d3c_tip());
    if a == 0 {
        bk_state_begin_block(step, 0);
        return 0;
    }
    flush();
    let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
    if pid == 0 {
        d3c_claim(a);
        bk_state_begin_block(step, 0);
        return 2;
    }
    if pid >= 9223372036854775808 {
        d3c_unarm(a);
        bk_state_begin_block(step, 0);
        return 0;
    }
    d3c_park(a, pid);
    dkc_forks = wadd(dkc_forks, 1);
    let code = dkc_wait(pid);
    d3c_reaped();
    bk_state_begin_block(step, 0);
    if code == 81 {
        dkc_moved = wadd(dkc_moved, 1);
        return 0;
    }
    if code == 82 {
        dkc_hs = wadd(dkc_hs, 1);
        return 0;
    }
    if code != 0 {
        dkc_other = wadd(dkc_other, 1);
        dkc_last = code;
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
    dkc_pre_ns = wadd(dkc_pre_ns, pf_r64(c, DKC_CB, 32));
    dkc_pre_ops = wadd(dkc_pre_ops, pf_r64(c, DKC_CB, 40));
    dkc_rbytes = wadd(dkc_rbytes, pf_r64(c, DKC_CB, 48));
    dkc_slots = wadd(dkc_slots, pf_r64(c, DKC_CB, 56));
    dkc_rslots = wadd(dkc_rslots, pf_r64(c, DKC_CB, 64));
    dkc_clm_ns = wadd(dkc_clm_ns, pf_r64(c, DKC_CB, 72));
    dkc_clm_rl = wadd(dkc_clm_rl, pf_r64(c, DKC_CB, 80));
    dkc_run_ns = wadd(dkc_run_ns, pf_r64(c, DKC_CB, 88));
    dkc_miss = wadd(dkc_miss, pf_r64(c, DKC_CB, 96));
    dkc_wbytes = wadd(dkc_wbytes, wn);
    dkc_loaded = wadd(dkc_loaded, 1);
    return 1;
}

// "kid forks= loaded= moved= hs= other= last= slots= ring= pre_us= pre_ops=
// ring_bytes= ws_bytes= export_ops= export_us= refused= claim_us= reloads= run_us= misses=
// folded_a= folded_s= fold_held=" once (the shim's eng_kept_fast, right after the random phase;
// the last three: the children's reads node/state_disk3_kid.tl d3c_fold put
// into the table, and those whose key it held).
var dkc_words: [u8; 256] = "kid forks=| loaded=| moved=| hs=| other=| last=| slots=| ring=| pre_us=| pre_ops=| ring_bytes=| ws_bytes=| export_ops=| export_us=| refused=| claim_us=| reloads=| run_us=| misses=| folded_a=| folded_s=| fold_held=|";
fn dkc_line() -> u64 {
    dkw_line();
    if dkc_on == 0 || dkc_said == 1 {
        return 0;
    }
    dkc_said = 1;
    if dkc_on == 2 {
        dkc_poll(1);
        put_str_w();
    }
    let k = 0;
    let i = 0;
    while k < 22 fuel 22 {
        while i < 256 && dkc_words[i] != '|' fuel 256 {
            put(dkc_words[i]);
            i = i + 1;
        }
        if i < 256 {
            i = i + 1;
        }
        put_num(dkc_val(k));
        k = k + 1;
    }
    put(10);
    return flush();
}

// "watch ok= bad= killed= other= first_bad= path_commits=" (TL_D3C_T=2).
var dkc_wwords: [u8; 64] = "watch ok=| bad=| killed=| other=| first_bad=| path_commits=|";
fn put_str_w() -> u64 {
    let k = 0;
    let i = 0;
    while k < 6 fuel 6 {
        while i < 64 && dkc_wwords[i] != '|' fuel 64 {
            put(dkc_wwords[i]);
            i = i + 1;
        }
        if i < 64 {
            i = i + 1;
        }
        let x = dkc_wok;
        if k == 1 {
            x = dkc_wbad;
        } else if k == 2 {
            x = dkc_wkill;
        } else if k == 3 {
            x = dkc_wother;
        } else if k == 4 {
            x = dkc_wfirst;
        } else if k == 5 {
            x = dkc_wpath;
        }
        put_num(x);
        k = k + 1;
    }
    put(10);
    return 0;
}

fn dkc_val(k: u64) -> u64 {
    if k == 0 {
        return dkc_forks;
    }
    if k >= 19 {
        return d3c_fstat(k - 17);
    }
    if k == 1 {
        return dkc_loaded;
    }
    if k == 2 {
        return dkc_moved;
    }
    if k == 3 {
        return dkc_hs;
    }
    if k == 4 {
        return dkc_other;
    }
    if k == 5 {
        return dkc_last;
    }
    if k == 6 {
        return dkc_slots;
    }
    if k == 7 {
        return dkc_rslots;
    }
    if k == 8 {
        return dkc_pre_ns / 1000;
    }
    if k == 9 {
        return dkc_pre_ops;
    }
    if k == 10 {
        return dkc_rbytes;
    }
    if k == 11 {
        return dkc_wbytes;
    }
    if k == 12 {
        return d3c_stat(4);
    }
    if k == 13 {
        return d3c_stat(6) / 1000;
    }
    if k == 15 {
        return dkc_clm_ns / 1000;
    }
    if k == 16 {
        return dkc_clm_rl;
    }
    if k == 17 {
        return dkc_run_ns / 1000;
    }
    if k == 18 {
        return dkc_miss;
    }
    return d3c_stat(1);
}
