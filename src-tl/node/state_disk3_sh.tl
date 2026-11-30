// state_disk3_sh.tl: TL_D3_SHADOW=k, a measurement of disk3's forked
// readers against the owner on the same block (prefix d3sh_;
// docs/engine/disk3.md section 15). Off by default (k = 0): nothing forks.
//
// Every k-th block with at least D3SH_MINTX transactions that node/import.tl
// runs (built or verified), right after the validator opened it on its
// parent P (bk_state_begin_block), the validator arms the forked build
// child on P (node/state_disk3_kid.tl d3c_arm: the path's writes as the
// child's base), forks, and waits: the child claims (d3c_claim), opens its
// reader's block and returns into the same block's execution, as the
// streamed verify's child and the build child execute one; at its first
// root, seal or deferral it writes its time, page faults and reader counters
// into a shared page and exits, so it never roots, writes the table or
// streams to r3 (a reader's root answers unavailable anyway). The
// validator, once it reaped the child, folds the child's reads into the
// record table (d3c_fold, TL_D3_KFOLD) and executes the block itself.
// Lines (stdout):
//   "state_disk3: sh C blk tx us claim_us flt reads miss chit side pf lg st
//   fork_us base_us base_ops ring_bytes path_slots ring_slots run_ns claimed_ns
//   open_ns waits lag" (claim_us from
//   before the fork to the child's block open; the base: its preload)
//   the child; "state_disk3: sh A blk tx us flt fills store_reads" the
//   validator on the same block after it, "state_disk3: sh L ..." the
//   validator on a block with no child: the comparison is C against L.
// The child runs alone (the validator waits, folding what it logged), so
// its reads are its own and the table is the one the validator had at the
// block's begin.

@deterministic;

const D3SH_MINTX = 64;             // smaller blocks are not shadowed
const D3SH_B = 4096;               // the shared result page

var d3sh_ready: u64;
var d3sh_k: u64;                   // TL_D3_SHADOW: every k-th block (0 off)
var d3sh_kk: [u8; 16] = "TL_D3_SHADOW=";
var d3sh_pg: u64;                  // D3SH_B bytes, shared (mapped at the store's open)
var d3sh_kid: u64;                 // 1 in a shadow child
var d3sh_t0: u64;                  // the timed block's start (ns), 0 none
var d3sh_f0: u64;
var d3sh_s0: u64;
var d3sh_x0: u64;
var d3sh_blk: u64;
var d3sh_ntx: u64;
var d3sh_after: u64;               // 1: the timed block ran after its child (A)
var d3sh_r0: [u64; 8];             // the child's counters at its block's start
var d3sh_nref: u64;                // arms refused
var d3sh_m: [u8; 16] = "state_disk3: sh ";

// Page faults: not counted in the shipped build (getrusage would be one more
// trusted function); the column stays, 0, so the lines keep their shape.
// The section 15 numbers counted them with a getrusage(2) call here.
@total fn d3sh_faults() -> u64 {
    return 0;
}

// Word i of the shared page. Only an armed shadow reads or writes it, and
// arming needs the page (d3sh_begin); without one a read is 0 and a write
// does nothing.
@pre(i < 512) fn d3sh_r(i: u64) -> u64 {
    if d3sh_pg == 0 {
        return 0;
    }
    return pf_r64(mpt_sl(d3sh_pg, D3SH_B, 0, D3SH_B), D3SH_B, i * 8);
}

@pre(i < 512) fn d3sh_w(i: u64, v: u64) -> u64 {
    if d3sh_pg != 0 {
        pf_w64(mpt_sl(d3sh_pg, D3SH_B, 0, D3SH_B), D3SH_B, i * 8, v);
    }
    return 0;
}

// At the store's open (node/state_disk3.tl sb_store_load), before anything
// forks: the knob, and the shared page when it is on.
fn d3sh_open() -> u64 {
    if d3sh_ready == 1 {
        return 0;
    }
    d3sh_ready = 1;
    d3sh_k = d3_env_num(bufaddr(d3sh_kk), 13, 0, 0);
    if d3sh_k != 0 && d3sh_pg == 0 {
        d3sh_pg = v2wd_shm(D3SH_B);
    }
    return 0;
}

// The reader's counters a child line reports: reads, store misses, epoch
// cache hits, side table answers, keys its block-begin batch read, fill-log
// records (node/state_disk3_rd.tl, node/state_disk3_kid.tl).
fn d3sh_ctr(i: u64) -> u64 {
    if i == 0 {
        return d3r_n_reads;
    }
    if i == 1 {
        return d3r_n_miss;
    }
    if i == 2 {
        return d3r_n_chit;
    }
    if i == 3 {
        return d3r_n_side;
    }
    if i == 4 {
        return d3r_n_bfill;
    }
    return d3c_n_lg;
}

// bk_state_begin_block, the block open on its parent in the validator: a
// shadowed block first runs in the child (which returns from here into the
// block's execution), then the validator's own run is timed.
fn d3sh_begin(number: BlockNum) -> u64 {
    if d3sh_k == 0 || d3sh_pg == 0 || d3sh_kid == 1 || v3t_isown() == 0 {
        return 0;
    }
    // a begin stacked on the timed block's (they share its slot), or a
    // block node/import.tl does not run (no transactions published)
    let n = d3pf_ntx();
    if d3sh_t0 != 0 || n < D3SH_MINTX {
        return 0;
    }
    d3sh_after = 0;
    if number % d3sh_k == 0 {
        d3sh_run(number, n);
        if d3sh_kid == 1 {
            return 0;
        }
        // the build's deadline does not count the child's time
        d3pf_nocut();
    }
    d3sh_blk = number;
    d3sh_ntx = n;
    d3sh_f0 = d3sh_faults();
    d3sh_s0 = wadd(d3_n_store_a, d3_n_store_s);
    d3sh_x0 = wadd(d3_n_fills_a, d3_n_fills_s);
    d3sh_t0 = r3s_now();
    if d3sh_t0 == 0 {
        d3sh_t0 = 1;
    }
    return 0;
}

// The child forked on the block's parent and waited for; 1 when it ran.
fn d3sh_run(number: BlockNum, n: u64) -> u64 {
    flush();
    let a = d3c_arm(d3c_tip());
    if a == 0 {
        d3sh_nref = wadd(d3sh_nref, 1);
        return 0;
    }
    d3sh_w(0, 1);
    d3sh_w(1, number);
    d3sh_w(2, n);
    let t0 = r3s_now();
    let pid = v2wd_fork();
    if pid == 0 {
        let tc0 = r3s_now();
        d3c_claim(a);
        let tc1 = r3s_now();
        d3r_begin_block(number);
        d3sh_kid = 1;
        // the claim's parts: the child running, claimed, its block open
        // (from before the fork), and whether its pins waited for the stager
        d3sh_w(18, wsub(tc0, t0));
        d3sh_w(19, wsub(tc1, t0));
        d3sh_w(20, wsub(r3s_now(), t0));
        d3sh_w(21, d3r_n_wait);
        d3sh_w(22, d3r_lag);
        // every transaction runs (a build's deadline cuts none here)
        d3pf_nocut();
        let i = 0;
        while i < 8 fuel 8 {
            d3sh_r0[i] = d3sh_ctr(i);
            i = i + 1;
        }
        d3sh_f0 = d3sh_faults();
        d3sh_t0 = r3s_now();
        d3sh_w(4, wsub(d3sh_t0, t0));
        // its base: ns, ops, ring bytes, path slots, of them ring entries
        let j = 0;
        while j < 5 fuel 5 {
            d3sh_w(13 + j, d3c_stat(9 + j));
            j = j + 1;
        }
        return 1;
    }
    d3c_park(a, pid);
    // the fork's time on this thread (its page tables copied)
    let fork_ns = wsub(r3s_now(), t0);
    let st = V2WD_RUN;
    let it = 0;
    while st == V2WD_RUN && it < 100000000 fuel 100000000 {
        st = v2wd_wait(pid, 1);
        if st == V2WD_RUN {
            // the child's reads, folded into the table as they come
            if d3c_fold(256) == 0 {
                v2wd_nap(20);
            }
        }
        it = it + 1;
    }
    d3c_reaped();
    d3c_fold(18446744073709551615);
    if d3sh_r(0) == 2 {
        d3sh_line(67, d3sh_r(1), d3sh_r(2), d3sh_r(5));
        put(' ');
        put_num(d3sh_r(4) / 1000);
        let j = 6;
        while j < 13 fuel 7 {
            put(' ');
            put_num(d3sh_r(j));
            j = j + 1;
        }
        put(' ');
        put_num(st);
        put(' ');
        put_num(fork_ns / 1000);
        put(' ');
        put_num(d3sh_r(13) / 1000);
        let q = 14;
        while q < 23 fuel 9 {
            put(' ');
            put_num(d3sh_r(q));
            q = q + 1;
        }
        put(10);
        flush();
        d3sh_after = 1;
    }
    return 1;
}

// "state_disk3: sh K blk tx us" (us from ns).
fn d3sh_line(k: u64, blk: u64, n: u64, ns: u64) -> u64 {
    d3_say(bufaddr(d3sh_m), 16);
    put(k);
    put(' ');
    put_num(blk);
    put(' ');
    put_num(n);
    put(' ');
    put_num(ns / 1000);
    return 0;
}

// The block's end as the store sees it (its first root, deferral or seal):
// in the child its numbers into the shared page and the exit; in the
// validator its own line.
fn d3sh_end() -> u64 {
    if d3sh_t0 == 0 {
        return 0;
    }
    let t1 = r3s_now();
    let ns = wsub(t1, d3sh_t0);
    let f = wsub(d3sh_faults(), d3sh_f0);
    d3sh_t0 = 0;
    if d3sh_kid == 1 {
        d3sh_w(5, ns);
        d3sh_w(6, f);
        let i = 0;
        while i < 6 fuel 6 {
            d3sh_w(7 + i, wsub(d3sh_ctr(i), d3sh_r0[i]));
            i = i + 1;
        }
        d3sh_w(0, 2);
        v2wd_exit(0);
        return 0;
    }
    let k = 76;
    if d3sh_after == 1 {
        k = 65;
    }
    d3sh_line(k, d3sh_blk, d3sh_ntx, ns);
    put(' ');
    put_num(f);
    put(' ');
    put_num(wsub(wadd(d3_n_fills_a, d3_n_fills_s), d3sh_x0));
    put(' ');
    put_num(wsub(wadd(d3_n_store_a, d3_n_store_s), d3sh_s0));
    put(10);
    return 0;
}
