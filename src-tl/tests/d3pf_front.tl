// d3pf_front.tl: tests/node/state_disk/build.sh's front for the disk3 state
// driver (in place of node/state_api.tl): every node/iface.tl state call
// forwards to the backend's bk_state_* as there; with TL_V3_PF=1 or 2 (or
// 8, the canary) each block also starts with a prefetch
// (node/state_disk3_pfb.tl's d3_prefetch) of keys drawn from the ones
// drivers/node_state_disk.tl's workload reads and writes: accounts of its
// address pool, slots 0-63 of them and its genesis slots, drawn by a
// generator of this file's own (the workload's draws stay as they are).
// tests/node/state_disk3/run.sh: alike with STATE_FILES=full with the
// prefetch on (a prefetch changes no result), fewer misses than without
// (TL_V3_PF=3 counts them with no prefetch), and the canary caught.
// TL_V3_PF_SPLIT=1 (with TL_SPLITVAL=1, which reserves the reader slot and
// maps the side table): admission's prefetch as the split mempool process
// makes it. A child forked at the first block reads the table as a forked
// reader (st_fork_rd 3, node/state_disk3_rd.tl) and, before every block,
// reads the keys that block's draw names ahead into the side table
// (node/state_disk3_pfb.tl's d3pf_admit_list) while this process waits; the
// block then takes them (TL_V3_PF_BLK=1: its batch asks the side table
// first; 0: no batch, the misses ask it).
// Never linked into a node.

var dpf_rng: u64;
var dpf_sl: [u8; 32];
var dpf_sp: u64;                  // TL_V3_PF_SPLIT; 2 once the child runs
var dpf_sready: u64;
var dpf_cp: u64;                  // shared: 0 request | 8 done | 16 seed
var dpf_cpid: u64;                // the child's pid
var dpf_wst: [u8; 16];            // its wait4 status (unused)
var dpf_spk: [u8; 16] = "TL_V3_PF_SPLIT=";

fn dpf_rand() -> u64 {
    let x = dpf_rng;
    if x == 0 {
        x = 0x2545F4914F6CDD1D;
    }
    x = x ^ (x << 13);
    x = x ^ (x >> 7);
    x = x ^ (x << 17);
    dpf_rng = x;
    return x;
}

// Word off of the shared page (dpf_cp, v2l_shm's 4096 bytes); nothing
// before it is mapped.
@pre(off <= 4088) fn dpf_ld(off: u64) -> u64 {
    if dpf_cp == 0 {
        return 0;
    }
    return load64(dpf_cp + off);
}

@pre(off <= 4088) fn dpf_st(off: u64, v: u64) -> u64 {
    if dpf_cp == 0 {
        return 0;
    }
    store64(dpf_cp + off, v);
    return 0;
}

fn dpf_keys() -> u64 {
    dpf_list();
    return d3_prefetch();
}

// The child: admission's reads ahead of each block the parent asks for,
// until the parent is gone.
fn dpf_child() -> ! {
    st_fork_rd = 3;
    let pp = nd_getppid();
    let it = 0;
    while it < 4000000000 fuel 4000000000 {
        let rq = dpf_ld(0);
        if rq != dpf_ld(8) {
            dpf_rng = dpf_ld(16);
            dpf_list();
            d3pf_admit_list();
            dpf_reads();
            v3k_reset();
            if (rq & 15) == 0 {
                dpf_counts();
            }
            dpf_st(8, rq);
        } else {
            if nd_getppid() != pp {
                dpf_counts();
                exit(0);
            }
            v2wd_nap(20);
        }
        it = it + 1;
    }
    exit(0);
    return 0;
}

// The child: the list read again through the mempool process's own reads
// (bk_state_account / bk_state_sload, node/state_disk3_rd.tl's d3r_ path:
// resident values, the epoch's cache, misses from the store under its rule,
// TL_D3R_LAG's included), so a run halts on a view that never holds.
var dpf_b: [u8; 64];
fn dpf_reads() -> u64 {
    let b = bufaddr(dpf_b);
    let i = 0;
    while i < v3k_n && i < V3K_CAP fuel V3K_CAP {
        let e = v3k_ep(i);
        let a = mpt_sl(e, V3K_E, 8, 20);
        if pf_r64(e, V3K_E, 0) == 1 {
            bk_state_account(a, b, b + 32);
        } else {
            bk_state_sload(a, mpt_sl(e, V3K_E, 32, 32), b);
        }
        i = i + 1;
    }
    return 0;
}

// The child's read counters every 16th block and at its end
// (node/state_disk3_rd.tl d3r_stat): "d3r reads= misses= repins= waits=
// lagged= ahead=" (waits: pins that waited for the stager; lagged: misses
// answered from a view behind the pinned epoch; ahead: keys its batches put
// into the epoch's cache, d3r_batch_fill).
var dpf_m: [u8; 64] = "d3r reads= misses= repins= waits= lagged= ahead=";
fn dpf_counts() -> u64 {
    let k = 0;
    let at = 0;
    while k < 6 fuel 6 {
        while at < 64 && dpf_m[at] != 0 && dpf_m[at] != 61 fuel 64 {
            put(dpf_m[at]);
            at = at + 1;
        }
        put(61);
        at = wadd(at, 1);
        let id = k;
        if k >= 3 {
            id = k + 3;
        }
        put_num(d3r_stat(id));
        k = k + 1;
    }
    put(10);
    return flush();
}

// With TL_V3_PF_SPLIT=1: the child reads this block's draw ahead (the same
// generator from the same seed) while this process waits. 1 when it did.
fn dpf_split() -> u64 {
    if dpf_sready == 0 {
        dpf_sready = 1;
        dpf_sp = d3_env_num(bufaddr(dpf_spk), 15, 0, 0);
        if dpf_sp == 1 && st_fork_rd == 1 {
            dpf_cp = v2l_shm(4096);
            // nothing buffered twice
            flush();
            let pid = syscall6(57, 0, 0, 0, 0, 0, 0);
            if pid == 0 {
                dpf_child();
            }
            dpf_cpid = pid;
            dpf_sp = 2;
        }
    }
    if dpf_sp != 2 {
        return 0;
    }
    dpf_st(16, dpf_rng);
    let rq = wadd(dpf_ld(0), 1);
    dpf_st(0, rq);
    let it = 0;
    while dpf_ld(8) != rq && it < 100000000 fuel 100000000 {
        v2wd_nap(10);
        it = it + 1;
        // the child gone (a check mode's halt, TL_D3R_CCHK): stop with it
        // rather than wait out the loop
        if (it & 1023) == 0 && syscall6(61, dpf_cpid, bufaddr(dpf_wst), 1, 0, 0, 0) == dpf_cpid {
            flush();
            exit(75);
        }
    }
    return 1;
}

fn dpf_list() -> u64 {
    v3k_reset();
    // the driver's pools (its callers only draw once d_addrs is set)
    if d_addrs == 0 {
        return v3k_n;
    }
    let s = bufaddr(dpf_sl);
    let i = 0;
    while i < 48 fuel 48 {
        let a = d_addrs + 20 * (dpf_rand() % D_NADDR);
        v3k_acct(a);
        let j = 0;
        while j < 32 fuel 32 { store8(s + j, 0); j = j + 1; }
        store8(s + 31, dpf_rand() % 64);
        v3k_add(2, a, s);
        if d_gsn > 0 && d_gs != 0 {
            let g = d_gs + 52 * (dpf_rand() % d_gsn);
            v3k_add(2, g, g + 20);
        }
        i = i + 1;
    }
    return v3k_n;
}

fn state_begin_block(number: u64, parent_root32: u64) -> u64 {
    let r = bk_state_begin_block(number, parent_root32);
    // the forked seen-slot reader (src-tl/tests/d3rs_front.tl, TL_D3RS_T)
    drs_tick();
    d3pf_init();
    if r == IfRes.Ok && d3pf_on != 0 && d3pf_on != 3 && d_addrs != 0 {
        dpf_split();
        if d3pf_blk == 0 {
            // the draw made all the same, so later blocks draw as without
            dpf_list();
            v3k_reset();
        } else {
            dpf_keys();
        }
    }
    if r == IfRes.Ok && d3pf_on != 0 && d3pf_may() == 1 {
        d3pf_tick();
    }
    return r;
}
fn state_commit() -> u64 { return bk_state_commit(); }
fn state_abort() -> u64 { return bk_state_abort(); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_account(addr20: u64, bal32: u64, codehash32: u64) -> u64 { return bk_state_account(addr20, bal32, codehash32); }
@span(addr20, 20, bal32, 32, codehash32, 32) fn state_set_account(addr20: u64, nonce: Nonce, bal32: u64, codehash32: u64) -> u64 { return bk_state_set_account(addr20, nonce, bal32, codehash32); }
@span(addr20, 20, slot32, 32, out32, 32) fn state_sload(addr20: u64, slot32: u64, out32: u64) -> u64 { return bk_state_sload(addr20, slot32, out32); }
@span(addr20, 20, slot32, 32, val32, 32) fn state_sstore(addr20: u64, slot32: u64, val32: u64) -> u64 { return bk_state_sstore(addr20, slot32, val32); }

// The write-back's trie-key offer (exec/tempo.tl tp_hk), to the backend.
@total @span(k32, 32, h32, 32) fn state_hslot_offer(k32: u64, h32: u64) -> u64 { return bk_state_hslot_offer(k32, h32); }
@span(codehash32, 32) fn state_code(codehash32: u64) -> u64 { return bk_state_code(codehash32); }
@span(addr20, 20, code, code_len) fn state_set_code(addr20: u64, code: u64, code_len: u64) -> u64 { return bk_state_set_code(addr20, code, code_len); }
@span(addr20, 20, out32, 32) fn state_config_commitment(addr20: u64, out32: u64) -> u64 { return bk_state_config_commitment(addr20, out32); }
@span(addr20, 20, h32, 32) fn state_set_config_commitment(addr20: u64, h32: u64) -> u64 { return bk_state_set_config_commitment(addr20, h32); }
@span(addr20, 20) fn state_exists(addr20: u64) -> u64 { return bk_state_exists(addr20); }
@span(addr20, 20) fn state_has_storage(addr20: u64) -> u64 { return bk_state_has_storage(addr20); }
@span(addr20, 20) fn state_destroy(addr20: u64) -> u64 { return bk_state_destroy(addr20); }
